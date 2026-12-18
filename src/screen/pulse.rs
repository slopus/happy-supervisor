//! Audio capture over the PulseAudio native protocol, in safe Rust (screens.md, Audio): records
//! the monitor of the default sink of the server the supervisor's session reaches, PulseAudio or
//! PipeWire through pipewire-pulse. No libpulse.
//!
//! The client speaks protocol version 15 over the Unix socket, without shared memory: a packet
//! is a 20-byte descriptor (length, channel, a seek offset and flags, each u32 big-endian) and a
//! payload. Commands travel on channel `0xFFFFFFFF` as tagstructs; recorded audio arrives on the
//! stream's channel as plain float32le.

use std::io::{IoSlice, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::audio::{PcmRing, f32le_frames};
use super::platform::{AUDIO_FRAME_SAMPLES, AudioSource};
use crate::error::{Error, ErrorKind, Result};

/// Version 15 has every record-stream field the host needs; servers accept older clients.
const VERSION: u32 = 15;
const COMMAND_CHANNEL: u32 = u32::MAX;
const DESCRIPTOR: usize = 20;
const MAX_PACKET: usize = 4 << 20;
const COOKIE_LEN: usize = 256;
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// The record stream asks for 10 ms per delivery: 480 frames of 8 bytes.
const FRAGMENT_BYTES: u32 = 480 * 8;

const ERROR: u32 = 0;
const REPLY: u32 = 2;
const CREATE_RECORD_STREAM: u32 = 5;
const AUTH: u32 = 8;
const SET_CLIENT_NAME: u32 = 9;
const RECORD_STREAM_KILLED: u32 = 65;

const SAMPLE_FLOAT32LE: u8 = 5;
const FRONT_LEFT: u8 = 1;
const FRONT_RIGHT: u8 = 2;
const NO_INDEX: u32 = u32::MAX;
/// The source both servers resolve to the default sink's monitor.
const DEFAULT_MONITOR: &str = "@DEFAULT_MONITOR@";

/// A tagstruct being written.
#[derive(Debug, Default)]
struct Tags(Vec<u8>);

impl Tags {
    fn command(command: u32, tag: u32) -> Self {
        let mut tags = Self::default();
        tags.u32(command).u32(tag);
        tags
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.0.push(b'L');
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn bool(&mut self, value: bool) -> &mut Self {
        self.0.push(if value { b'1' } else { b'0' });
        self
    }

    fn string(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(text) => {
                self.0.push(b't');
                self.0.extend_from_slice(text.as_bytes());
                self.0.push(0);
            }
            None => self.0.push(b'N'),
        }
        self
    }

    fn arbitrary(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.push(b'x');
        self.0
            .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    fn sample_spec(&mut self, format: u8, channels: u8, rate: u32) -> &mut Self {
        self.0.extend_from_slice(&[b'a', format, channels]);
        self.0.extend_from_slice(&rate.to_be_bytes());
        self
    }

    fn channel_map(&mut self, positions: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&[b'm', positions.len() as u8]);
        self.0.extend_from_slice(positions);
        self
    }

    /// String properties, each value with its NUL as libpulse writes them.
    fn proplist(&mut self, properties: &[(&str, &str)]) -> &mut Self {
        self.0.push(b'P');
        for (key, value) in properties {
            let mut data = value.as_bytes().to_vec();
            data.push(0);
            self.string(Some(key))
                .u32(data.len() as u32)
                .arbitrary(&data);
        }
        self.string(None)
    }
}

/// A tagstruct being read; the host only needs its leading u32s.
struct TagReader<'a>(&'a [u8]);

impl TagReader<'_> {
    fn u32(&mut self) -> Result<u32> {
        match self.0 {
            [b'L', a, b, c, d, rest @ ..] => {
                self.0 = rest;
                Ok(u32::from_be_bytes([*a, *b, *c, *d]))
            }
            _ => Err(protocol("expected a u32")),
        }
    }
}

fn protocol(what: &str) -> Error {
    Error::new(
        ErrorKind::Io,
        format!("the sound server broke the protocol: {what}"),
    )
}

fn gone(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Io, format!("the sound server went away: {what}"))
}

/// A PulseAudio error code as text.
fn error_name(code: u32) -> &'static str {
    match code {
        1 => "access denied",
        2 => "unknown command",
        3 => "invalid argument",
        5 => "no such entity",
        6 => "connection refused",
        7 => "protocol error",
        8 => "timeout",
        9 => "no authentication key",
        10 => "internal error",
        12 => "killed",
        19 => "not supported",
        _ => "error",
    }
}

/// The packet `payload` on `channel`, with its descriptor.
fn packet(channel: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DESCRIPTOR + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(payload);
    out
}

/// Where the server listens: `PULSE_SERVER` (its first `unix:` entry or path), then the
/// session's runtime directory, then the system-wide socket.
fn socket_path() -> Option<PathBuf> {
    if let Ok(servers) = std::env::var("PULSE_SERVER") {
        for entry in servers.split_whitespace() {
            let path = entry.strip_prefix("unix:").unwrap_or(entry);
            if path.starts_with('/') {
                return Some(PathBuf::from(path));
            }
        }
    }
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("PULSE_RUNTIME_PATH") {
        candidates.push(PathBuf::from(dir).join("native"));
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.push(PathBuf::from(dir).join("pulse/native"));
    }
    candidates.push(PathBuf::from(format!(
        "/run/user/{}/pulse/native",
        nix::unistd::getuid()
    )));
    candidates.push(PathBuf::from("/var/run/pulse/native"));
    candidates.into_iter().find(|path| path.exists())
}

/// Whether a sound server's socket is there to record from; nothing is opened.
pub fn available() -> bool {
    socket_path().is_some()
}

/// The auth cookie, or zeros: a server on the same account accepts the peer's credentials.
fn cookie() -> [u8; COOKIE_LEN] {
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("PULSE_COOKIE") {
        paths.push(PathBuf::from(path));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        paths.push(PathBuf::from(dir).join("pulse/cookie"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(&home).join(".config/pulse/cookie"));
        paths.push(PathBuf::from(&home).join(".pulse-cookie"));
    }
    let mut cookie = [0; COOKIE_LEN];
    if let Some(bytes) = paths
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .find(|bytes| bytes.len() >= COOKIE_LEN)
    {
        cookie.copy_from_slice(&bytes[..COOKIE_LEN]);
    }
    cookie
}

/// A record stream of the default sink's monitor.
pub struct Pulse {
    socket: UnixStream,
    inbox: Vec<u8>,
    next_tag: u32,
    channel: u32,
    ring: PcmRing,
    carry: Vec<u8>,
    samples: Vec<f32>,
}

impl Pulse {
    /// Connects to the session's sound server and starts recording.
    pub fn open() -> Result<Self> {
        let path = socket_path().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                "no PulseAudio or PipeWire server: set PULSE_SERVER or XDG_RUNTIME_DIR",
            )
        })?;
        Self::open_at(&path)
    }

    /// Connects to the server at `path` and starts recording.
    pub fn open_at(path: &Path) -> Result<Self> {
        let socket = UnixStream::connect(path).map_err(|e| {
            Error::new(
                ErrorKind::NotFound,
                format!("the sound server at {} refused: {e}", path.display()),
            )
        })?;
        Self::handshake(socket)
    }

    /// Authenticates on a connected socket and starts recording.
    fn handshake(socket: UnixStream) -> Result<Self> {
        let mut pulse = Self {
            socket,
            inbox: Vec::new(),
            next_tag: 0,
            channel: 0,
            ring: PcmRing::default(),
            carry: Vec::new(),
            samples: Vec::new(),
        };

        let tag = pulse.tag();
        let mut auth = Tags::command(AUTH, tag);
        auth.u32(VERSION).arbitrary(&cookie());
        pulse.send_with_credentials(&packet(COMMAND_CHANNEL, &auth.0))?;
        let reply = pulse.reply(tag)?;
        let server = TagReader(&reply).u32()? & 0xFFFF;
        if server < 13 {
            return Err(Error::new(
                ErrorKind::NotSupported,
                format!("the sound server speaks protocol {server}; 13 or later is needed"),
            ));
        }

        let tag = pulse.tag();
        let mut name = Tags::command(SET_CLIENT_NAME, tag);
        name.proplist(&[("application.name", "happy-supervisor")]);
        pulse.request(name, tag)?;

        let tag = pulse.tag();
        let mut create = Tags::command(CREATE_RECORD_STREAM, tag);
        create
            .sample_spec(SAMPLE_FLOAT32LE, 2, 48_000)
            .channel_map(&[FRONT_LEFT, FRONT_RIGHT])
            .u32(NO_INDEX)
            .string(Some(DEFAULT_MONITOR))
            .u32(u32::MAX) // maxlength: the server's default
            .bool(false) // corked
            .u32(FRAGMENT_BYTES);
        // Version 12: no_remap, no_remix, fix_format, fix_rate, fix_channels, no_move,
        // variable_rate. The server converts to the spec asked for.
        for _ in 0..7 {
            create.bool(false);
        }
        create
            .bool(false) // peak_detect
            .bool(true) // adjust_latency: fragsize is the latency to aim for
            .proplist(&[("media.name", "screen stream")])
            .u32(NO_INDEX) // direct_on_input
            .bool(false) // early_requests
            .bool(true) // dont_inhibit_auto_suspend: an idle sink may sleep
            .bool(false); // fail_on_suspend
        let reply = pulse.request(create, tag)?;
        pulse.channel = TagReader(&reply).u32()?;
        Ok(pulse)
    }

    fn tag(&mut self) -> u32 {
        self.next_tag += 1;
        self.next_tag
    }

    /// AUTH goes with the client's credentials, which a server on the same account accepts in
    /// place of a cookie.
    fn send_with_credentials(&mut self, bytes: &[u8]) -> Result<()> {
        use nix::sys::socket::{ControlMessage, MsgFlags, UnixCredentials, sendmsg};
        let credentials = UnixCredentials::new();
        let sent = sendmsg::<()>(
            self.socket.as_raw_fd(),
            &[IoSlice::new(bytes)],
            &[ControlMessage::ScmCredentials(&credentials)],
            MsgFlags::empty(),
            None,
        )
        .map_err(gone)?;
        self.socket.write_all(&bytes[sent..]).map_err(gone)
    }

    /// Sends a command and waits for its reply.
    fn request(&mut self, tags: Tags, tag: u32) -> Result<Vec<u8>> {
        self.socket
            .write_all(&packet(COMMAND_CHANNEL, &tags.0))
            .map_err(gone)?;
        self.reply(tag)
    }

    /// The reply to `tag`, past it, or the server's error.
    fn reply(&mut self, tag: u32) -> Result<Vec<u8>> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some((channel, payload)) = self.next_packet(left)? else {
                return Err(Error::new(
                    ErrorKind::Io,
                    "the sound server did not answer in 5 s",
                ));
            };
            if channel != COMMAND_CHANNEL {
                continue;
            }
            let mut reader = TagReader(&payload);
            let command = reader.u32()?;
            if reader.u32()? != tag {
                continue;
            }
            match command {
                REPLY => return Ok(reader.0.to_vec()),
                ERROR => {
                    let code = reader.u32().unwrap_or(0);
                    return Err(Error::new(
                        ErrorKind::Io,
                        format!("the sound server refused: {} ({code})", error_name(code)),
                    ));
                }
                _ => return Err(protocol("an unexpected answer")),
            }
        }
    }

    /// The next whole packet, or `None` when `timeout` passes first.
    fn next_packet(&mut self, timeout: Duration) -> Result<Option<(u32, Vec<u8>)>> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.inbox.len() >= DESCRIPTOR {
                let len = u32::from_be_bytes(self.inbox[..4].try_into().unwrap_or_default());
                let len = len as usize;
                if len > MAX_PACKET {
                    return Err(protocol("a packet over 4 MiB"));
                }
                if self.inbox.len() >= DESCRIPTOR + len {
                    let channel =
                        u32::from_be_bytes(self.inbox[4..8].try_into().unwrap_or_default());
                    let payload = self.inbox[DESCRIPTOR..DESCRIPTOR + len].to_vec();
                    self.inbox.drain(..DESCRIPTOR + len);
                    return Ok(Some((channel, payload)));
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.socket.set_read_timeout(Some(left)).map_err(gone)?;
            let mut chunk = [0u8; 16 * 1024];
            match self.socket.read(&mut chunk) {
                Ok(0) => return Err(gone("it closed the connection")),
                Ok(n) => self.inbox.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(gone(e)),
            }
        }
    }

    /// Recorded bytes, into the ring.
    fn record(&mut self, bytes: &[u8]) {
        self.samples.clear();
        f32le_frames(&mut self.carry, bytes, &mut self.samples);
        self.ring.push(&self.samples, super::mono_us());
    }
}

impl AudioSource for Pulse {
    fn read(&mut self, pcm: &mut [f32], timeout: Duration) -> Result<Option<u64>> {
        debug_assert_eq!(pcm.len(), AUDIO_FRAME_SAMPLES);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(at) = self.ring.pop(pcm) {
                return Ok(Some(at));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let Some((channel, payload)) = self.next_packet(left)? else {
                return Ok(None);
            };
            if channel == self.channel {
                self.record(&payload);
            } else if channel == COMMAND_CHANNEL
                && TagReader(&payload).u32().ok() == Some(RECORD_STREAM_KILLED)
            {
                return Err(gone("it ended the record stream"));
            }
        }
    }

    fn take_dropped(&mut self) -> u64 {
        self.ring.take_dropped()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagstructs_are_written_as_libpulse_writes_them() {
        let mut tags = Tags::command(AUTH, 1);
        tags.u32(VERSION)
            .bool(true)
            .string(Some("ab"))
            .string(None)
            .arbitrary(&[9, 8])
            .sample_spec(SAMPLE_FLOAT32LE, 2, 48_000)
            .channel_map(&[FRONT_LEFT, FRONT_RIGHT])
            .proplist(&[("k", "v")]);
        assert_eq!(
            tags.0,
            [
                b'L', 0, 0, 0, 8, b'L', 0, 0, 0, 1, b'L', 0, 0, 0, 15, b'1', b't', b'a', b'b', 0,
                b'N', b'x', 0, 0, 0, 2, 9, 8, b'a', 5, 2, 0, 0, 0xbb, 0x80, b'm', 2, 1, 2, b'P',
                b't', b'k', 0, b'L', 0, 0, 0, 2, b'x', 0, 0, 0, 2, b'v', 0, b'N',
            ]
        );
    }

    #[test]
    fn packets_carry_a_20_byte_descriptor() {
        assert_eq!(
            packet(COMMAND_CHANNEL, &[1, 2, 3]),
            [
                0, 0, 0, 3, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3
            ]
        );
    }

    /// Talks to a fake server over a socket pair: the client's handshake, then audio.
    #[test]
    fn a_record_stream_turns_packets_into_10_ms_frames() {
        let (client, mut socket) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut commands = Vec::new();
            for answer in [vec![35u32], vec![7], vec![4, 99]] {
                let mut descriptor = [0u8; DESCRIPTOR];
                socket.read_exact(&mut descriptor).unwrap();
                let len = u32::from_be_bytes(descriptor[..4].try_into().unwrap()) as usize;
                let mut payload = vec![0; len];
                socket.read_exact(&mut payload).unwrap();
                let mut reader = TagReader(&payload);
                let command = reader.u32().unwrap();
                let tag = reader.u32().unwrap();
                commands.push((command, payload));
                let mut reply = Tags::command(REPLY, tag);
                for value in answer {
                    reply.u32(value);
                }
                socket
                    .write_all(&packet(COMMAND_CHANNEL, &reply.0))
                    .unwrap();
            }
            // 15 ms of audio on the stream's channel, split mid-frame, and noise elsewhere.
            let audio: Vec<u8> = (0..720 * 2)
                .flat_map(|i| (i as f32).to_le_bytes())
                .collect();
            socket.write_all(&packet(3, &[0; 8])).unwrap();
            socket.write_all(&packet(4, &audio[..1001])).unwrap();
            socket.write_all(&packet(4, &audio[1001..])).unwrap();
            let mut killed = Tags::command(RECORD_STREAM_KILLED, u32::MAX);
            killed.u32(99);
            socket
                .write_all(&packet(COMMAND_CHANNEL, &killed.0))
                .unwrap();
            commands
        });

        let mut pulse = Pulse::handshake(client).unwrap();
        let mut pcm = vec![0.0; AUDIO_FRAME_SAMPLES];
        let at = pulse
            .read(&mut pcm, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert!(at > 0);
        assert_eq!(pcm[0], 0.0);
        assert_eq!(pcm[AUDIO_FRAME_SAMPLES - 1], 959.0);
        let err = pulse.read(&mut pcm, Duration::from_secs(5)).unwrap_err();
        assert_eq!(
            err.message,
            "the sound server went away: it ended the record stream"
        );

        let commands = server.join().unwrap();
        assert_eq!(
            commands.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
            [AUTH, SET_CLIENT_NAME, CREATE_RECORD_STREAM]
        );
        let (_, auth) = &commands[0];
        assert_eq!(auth.len(), 15 + 5 + COOKIE_LEN);
        assert_eq!(&auth[10..15], &[b'L', 0, 0, 0, 15]);
        let (_, create) = &commands[2];
        let mut expected = Tags::command(CREATE_RECORD_STREAM, 3);
        expected
            .sample_spec(SAMPLE_FLOAT32LE, 2, 48_000)
            .channel_map(&[FRONT_LEFT, FRONT_RIGHT])
            .u32(NO_INDEX)
            .string(Some("@DEFAULT_MONITOR@"))
            .u32(u32::MAX)
            .bool(false)
            .u32(3840);
        assert!(create.starts_with(&expected.0));
        // The proplist's end, direct_on_input, early_requests and the two version 15 booleans.
        assert!(create.ends_with(&[b'N', b'L', 0xff, 0xff, 0xff, 0xff, b'0', b'1', b'0']));
    }
}
