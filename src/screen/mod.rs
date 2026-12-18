//! Screen streams (api.md, Screens; screens.md): capture, encode, seal and publish a display or
//! an app's windows as one happy-stream-v1 broadcast on a MoQ relay, and apply viewers' input.
//!
//! `wire`, `input`, `rate`, `convert` and `keymap` are sans-IO. `stream` runs one stream on any
//! OS through the traits of `platform`; `linux` (X11, uinput) and `macos` (ScreenCaptureKit,
//! VideoToolbox, CGEvent) implement them. Windows answers `not_supported`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::error::{Error, ErrorKind, Result};
use crate::link::Outbox;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::protocol::MAX_SCREENS;
#[cfg(not(target_os = "macos"))]
use crate::protocol::ScreenInput;
use crate::protocol::{
    Event, ScreenActParams, ScreenEnded, ScreenId, ScreenInfo, ScreenRelayParams, ScreenSnapshot,
    ScreenSnapshotParams, ScreenStartParams, ScreenStartResult, ScreenStats, ScreenStopParams,
    ScreenViewersParams,
};

pub mod act;
pub mod convert;
pub mod image;
pub mod input;
pub mod keymap;
pub mod rate;
pub mod wire;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod audio;
#[cfg(target_os = "macos")]
pub mod bundle;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod encode;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub mod permissions;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod platform;
#[cfg(target_os = "linux")]
pub mod pulse;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod seal;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod stream;
#[cfg(target_os = "linux")]
mod uinput;
#[cfg(target_os = "macos")]
pub mod worker;
#[cfg(target_os = "linux")]
pub mod x11;

/// The host clock of every timestamp a stream sends: monotonic microseconds since this process
/// first asked, plus one second.
pub fn mono_us() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_micros() as u64
        + 1_000_000
}

pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Why `screen.act` cannot drive a stream that applies no input.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const NO_INPUT: &str =
    "this stream applies no input: on macOS, grant Accessibility to Happy Supervisor";

/// Where a stream's events go: the link, or (in the macOS screen worker) the daemon.
#[derive(Clone)]
pub enum Events {
    Link(Outbox),
    Channel(tokio::sync::mpsc::UnboundedSender<Event>),
}

impl Events {
    pub fn screen_ended(&self, event: ScreenEnded) {
        match self {
            Events::Link(outbox) => outbox.screen_ended(event),
            Events::Channel(tx) => {
                let _ = tx.send(Event::ScreenEnded(event));
            }
        }
    }

    pub fn screen_stats(&self, event: ScreenStats) {
        match self {
            Events::Link(outbox) => outbox.screen_stats(event),
            Events::Channel(tx) => {
                let _ = tx.send(Event::ScreenStats(Box::new(event)));
            }
        }
    }
}

/// What this node can stream (NodeInfo `screen`). It never opens a display or asks for a
/// permission.
pub fn info() -> ScreenInfo {
    #[cfg(target_os = "linux")]
    {
        let gamepad = linux::gamepads_available();
        let audio = pulse::available();
        ScreenInfo {
            capture: true,
            sources: vec![crate::protocol::ScreenSourceKind::X11],
            encoder: Some(crate::protocol::ScreenEncoder::HappyH264),
            input: ScreenInput {
                keyboard: true,
                mouse: true,
                gamepad,
            },
            audio,
            reason: Some(
                [
                    (!gamepad).then_some("gamepads need a writable /dev/uinput"),
                    (!audio).then_some("no PulseAudio or PipeWire server to record"),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; "),
            )
            .filter(|reason| !reason.is_empty()),
            permissions: None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        worker::info()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ScreenInfo {
            capture: false,
            sources: Vec::new(),
            encoder: None,
            input: ScreenInput::default(),
            audio: false,
            reason: Some(format!(
                "screen streaming is not supported on {} yet",
                if cfg!(windows) {
                    "Windows"
                } else {
                    std::env::consts::OS
                }
            )),
            permissions: None,
        }
    }
}

/// How a stream ends when its source goes away: the X11 display on Linux, the app on macOS.
#[cfg(target_os = "linux")]
const SOURCE_GONE: crate::protocol::ScreenEndReason = crate::protocol::ScreenEndReason::DisplayGone;
#[cfg(target_os = "macos")]
const SOURCE_GONE: crate::protocol::ScreenEndReason = crate::protocol::ScreenEndReason::AppQuit;

/// Whether an error means the captured display or app went away.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_source_gone(err: &Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        x11::is_gone(err)
    }
    #[cfg(target_os = "macos")]
    {
        macos::is_gone(err)
    }
}

/// The video encoder of one layer.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn new_encoder(
    width: u32,
    height: u32,
    fps: u32,
    bitrate: u32,
) -> Result<Box<dyn encode::VideoEncoder>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(encode::HappyH264::new(
            width, height, fps, bitrate,
        )?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::VideoToolbox::new(
            width, height, fps, bitrate,
        )?))
    }
}

/// The Opus encoder of a stream's audio (screens.md, Audio): happy-opus, 48 kHz stereo, 10 ms
/// frames, 128 kbit/s constrained VBR. `None` only if it refuses that configuration; then no
/// audio is captured and the catalog has no audio rendition.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn new_audio_encoder() -> Option<Box<dyn platform::AudioEncoder>> {
    match happy_opus::Encoder::new(happy_opus::Config::default()) {
        Ok(encoder) => Some(Box::new(Opus(encoder))),
        Err(err) => {
            tracing::warn!("screen audio is off: {err}");
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct Opus(happy_opus::Encoder);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl platform::AudioEncoder for Opus {
    fn encode(&mut self, pcm: &[f32], out: &mut Vec<u8>) -> Result<()> {
        self.0
            .encode_float(pcm, out)
            .map(drop)
            .map_err(|e| Error::new(ErrorKind::Io, format!("Opus: {e}")))
    }
}

/// The node's screen streams.
pub struct ScreenManager {
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    outbox: Events,
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    streams: Arc<Mutex<HashMap<ScreenId, Slot>>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    connect: stream::DialConfig,
    /// A macOS daemon's screen worker, which runs its streams (worker.rs).
    #[cfg(target_os = "macos")]
    worker: Option<Arc<worker::Worker>>,
}

/// A stream starting (its ID taken), or running.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
enum Slot {
    Starting,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Running(Arc<stream::Handle>),
}

impl ScreenManager {
    pub fn new(outbox: Outbox) -> ScreenManager {
        ScreenManager::with_events(Events::Link(outbox))
    }

    /// A manager whose streams send their events to `events`.
    pub fn with_events(events: Events) -> ScreenManager {
        ScreenManager {
            outbox: events,
            streams: Arc::default(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            connect: stream::DialConfig::default(),
            #[cfg(target_os = "macos")]
            worker: None,
        }
    }

    /// Runs every stream in the screen worker that `config` describes (macOS, worker.rs).
    #[cfg(target_os = "macos")]
    pub fn attach_worker(&mut self, config: worker::Config) -> Result<()> {
        self.worker = Some(worker::Worker::start(config, self.outbox.clone())?);
        Ok(())
    }

    /// Stops every stream, as the worker's daemon goes away.
    pub async fn stop_all(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let handles: Vec<Arc<stream::Handle>> = self
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .filter_map(|slot| match slot {
                    Slot::Running(handle) => Some(handle.clone()),
                    Slot::Starting => None,
                })
                .collect();
            for handle in handles {
                handle.stop().await;
            }
        }
    }

    /// Dials relays as `connect` says (a pinned certificate, for tests).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn with_connect(mut self, connect: stream::DialConfig) -> ScreenManager {
        self.connect = connect;
        self
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn handle(&self, id: &ScreenId) -> Result<Arc<stream::Handle>> {
        match self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
        {
            Some(Slot::Running(handle)) => Ok(handle.clone()),
            _ => Err(Error::not_found(format!("no screen stream {id}"))),
        }
    }

    pub async fn start(&self, params: ScreenStartParams) -> Result<ScreenStartResult> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.start_stream(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let id = params.stream_id.clone();
            {
                let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
                if streams.contains_key(&id) {
                    return Err(Error::new(
                        ErrorKind::AlreadyExists,
                        format!("screen stream {id} exists"),
                    ));
                }
                if streams.len() >= MAX_SCREENS {
                    return Err(Error::too_large(format!(
                        "a node runs at most {MAX_SCREENS} screen streams"
                    )));
                }
                streams.insert(id.clone(), Slot::Starting);
            }
            let source = params.source.clone();
            let (launch, window) = (params.launch.clone(), params.window.clone());
            let started = async {
                let platform = tokio::task::spawn_blocking(move || {
                    #[cfg(target_os = "linux")]
                    {
                        if launch.is_some() || window.is_some() {
                            return Err(Error::new(
                                ErrorKind::NotSupported,
                                "launch and window are macOS's: Linux captures a whole display",
                            ));
                        }
                        linux::open(source)
                    }
                    #[cfg(target_os = "macos")]
                    {
                        macos::open(source, launch.as_ref(), window.as_deref())
                    }
                })
                .await
                .map_err(|e| {
                    Error::new(ErrorKind::Io, format!("opening the source failed: {e}"))
                })??;
                let streams = self.streams.clone();
                let ended = id.clone();
                stream::start(
                    params,
                    platform,
                    self.outbox.clone(),
                    self.connect.clone(),
                    move || {
                        streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&ended);
                    },
                )
                .await
            };
            let started = started.await;
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            match started {
                // A stream that already ended has removed itself: it stays out.
                Ok((result, handle)) => {
                    if handle.is_running() {
                        streams.insert(id, Slot::Running(Arc::new(handle)));
                    }
                    Ok(result)
                }
                Err(err) => {
                    streams.remove(&id);
                    Err(err)
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = params;
            Err(Error::new(
                ErrorKind::NotSupported,
                info().reason.unwrap_or_default(),
            ))
        }
    }

    pub async fn relay(&self, params: ScreenRelayParams) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.relay(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.handle(&params.stream_id)?.relay(params.relay)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::not_found(format!(
                "no screen stream {}",
                params.stream_id
            )))
        }
    }

    pub async fn viewers(&self, params: ScreenViewersParams) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.viewers(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.handle(&params.stream_id)?.viewers(params.set)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::not_found(format!(
                "no screen stream {}",
                params.stream_id
            )))
        }
    }

    pub async fn stop(&self, params: ScreenStopParams) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.stop(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.handle(&params.stream_id)?.stop().await;
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::not_found(format!(
                "no screen stream {}",
                params.stream_id
            )))
        }
    }

    pub async fn snapshot(&self, params: ScreenSnapshotParams) -> Result<ScreenSnapshot> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.snapshot(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.handle(&params.stream_id)?.snapshot(&params).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::not_found(format!(
                "no screen stream {}",
                params.stream_id
            )))
        }
    }

    pub async fn act(&self, params: ScreenActParams) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(worker) = &self.worker {
            return worker.act(params).await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.handle(&params.stream_id)?.act(&params).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::not_found(format!(
                "no screen stream {}",
                params.stream_id
            )))
        }
    }
}
