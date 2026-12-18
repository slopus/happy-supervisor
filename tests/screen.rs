//! A screen stream end to end on Linux (screens.md): the real binary against
//! `testing::ControlPlane`, an `Xvfb` display with an animation, a local `moq-relay`, and a test
//! viewer that subscribes to the broadcast, opens and decodes its frames, answers its cursor and
//! pongs, and drives the display with sealed input.
//!
//! It needs `Xvfb` and `moq-relay` (`HAPPY_MOQ_RELAY`, or on `PATH`; `cargo install moq-relay
//! --version 0.22.3`). Without them it says so and passes. The audio test needs `pulseaudio`.
#![cfg(target_os = "linux")]

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use happy_supervisor::protocol::{Event, ScreenEndReason};
use happy_supervisor::screen::encode::nal_units;
use happy_supervisor::screen::seal::{Opener, Sealer, input_key, unix_micros};
use happy_supervisor::screen::wire::{
    CursorShape, CursorState, Feedback, HostStats, IdrReason, InputBatch, InputEvent, Pong,
};
use happy_supervisor::testing::ControlPlane;
use happy_supervisor::testkit::{cbor, json};
use serde_json::{Value as Json, json};
use tokio::process::{Child, Command};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{self, ConnectionExt as _};

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");
const WAIT: Duration = Duration::from_secs(30);
const PREVIEW: &str = "pv1";
const VIEWER: &str = "8f14e45fceea167a5a36dedd4bea2543";
const MEDIA_KEY: [u8; 32] = [1; 32];
const CONTROL_KEY: [u8; 32] = [2; 32];

fn which(binary: &str) -> Option<String> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|dir| Path::new(dir).join(binary))
        .find(|path| path.is_file())
        .map(|path| path.to_string_lossy().into_owned())
}

fn free_port() -> u16 {
    for _ in 0..50 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no port free for both TCP and UDP");
}

/// The display's size: `HAPPY_SCREEN_SIZE` (`WxH`), 1280×720 by default.
fn screen_size() -> (u32, u32) {
    std::env::var("HAPPY_SCREEN_SIZE")
        .ok()
        .and_then(|s| {
            let (w, h) = s.split_once('x')?;
            Some((w.parse().ok()?, h.parse().ok()?))
        })
        .unwrap_or((1280, 720))
}

/// The pixel a MoveAbs of `v` lands on, and the cursor track's value for that pixel.
fn abs_pixel(v: u16, size: u32) -> (i16, u16) {
    let span = size - 1;
    let pixel = (u32::from(v) * span + 32767) / 65535;
    (pixel as i16, ((pixel * 65535 + span / 2) / span) as u16)
}

/// `Xvfb` on a free display, [`screen_size`].
struct Display {
    child: Child,
    name: String,
}

impl Display {
    async fn start(xvfb: &str) -> Display {
        let number = (100..200)
            .find(|n| !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists())
            .unwrap();
        let name = format!(":{number}");
        let child = Command::new(xvfb)
            .args([
                name.as_str(),
                "-screen",
                "0",
                &format!("{}x{}x24", screen_size().0, screen_size().1),
                "-nolisten",
                "tcp",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if x11rb::connect(Some(&name)).is_ok() {
                return Display { child, name };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("Xvfb never listened on {name}");
    }
}

/// Draws a moving box over the whole screen at 60 Hz until `stop`.
fn animate(display: String, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (conn, screen) = x11rb::connect(Some(&display)).unwrap();
        let screen = conn.setup().roots[screen].clone();
        let window = conn.generate_id().unwrap();
        conn.create_window(
            screen.root_depth,
            window,
            screen.root,
            0,
            0,
            screen.width_in_pixels,
            screen.height_in_pixels,
            0,
            xproto::WindowClass::INPUT_OUTPUT,
            0,
            &xproto::CreateWindowAux::new()
                .background_pixel(0x203040)
                .event_mask(xproto::EventMask::KEY_PRESS),
        )
        .unwrap();
        conn.map_window(window).unwrap();
        let gc = conn.generate_id().unwrap();
        conn.create_gc(gc, window, &xproto::CreateGCAux::new())
            .unwrap();
        let mut frame = 0u32;
        while !stop.load(Ordering::Relaxed) {
            let x = (frame * 8 % u32::from(screen.width_in_pixels - 180)) as i16;
            let color = 0x00ff_0000u32.rotate_right(frame % 24);
            let _ = conn.change_gc(gc, &xproto::ChangeGCAux::new().foreground(0x203040));
            let _ = conn.poly_fill_rectangle(
                window,
                gc,
                &[xproto::Rectangle {
                    x: x.saturating_sub(8),
                    y: 200,
                    width: 8,
                    height: 160,
                }],
            );
            let _ = conn.change_gc(gc, &xproto::ChangeGCAux::new().foreground(color | 0x40));
            let _ = conn.poly_fill_rectangle(
                window,
                gc,
                &[xproto::Rectangle {
                    x,
                    y: 200,
                    width: 160,
                    height: 160,
                }],
            );
            let _ = conn.flush();
            frame += 1;
            std::thread::sleep(Duration::from_micros(16_667));
        }
    })
}

/// A `moq-relay` admitting anyone, its certificate fetched over HTTP.
struct Relay {
    child: Child,
    url: String,
}

impl Relay {
    async fn start(binary: &str) -> Relay {
        let port = free_port();
        let listen = format!("127.0.0.1:{port}");
        let child = Command::new(binary)
            .args(["--listen", &listen, "--web-http-listen", &listen])
            .args(["--listen-tls-generate", "localhost"])
            .args(["--auth-public", ""])
            .args(["--log-level", "warn"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Relay {
                    child,
                    url: format!("http://127.0.0.1:{port}/"),
                };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the relay never listened");
    }
}

/// A joined node running `happy-supervisor run`.
struct Node {
    cp: ControlPlane,
    dir: tempfile::TempDir,
    _child: Child,
    seen: Vec<Event>,
}

impl Node {
    /// A node whose sound server is `pulse`, or none it can reach.
    async fn start(pulse: Option<&Path>) -> Node {
        let cp = ControlPlane::start().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let joined = Command::new(BIN)
            .args(["join", "--url", &cp.join_url()])
            .env("HAPPY_JOIN_TOKEN", cp.issue_join_token())
            .args(["--name", "screen-node", "--state-dir"])
            .arg(&state)
            .output()
            .await
            .unwrap();
        assert!(joined.status.success(), "join failed: {joined:?}");
        let log = std::fs::File::create(dir.path().join("run.log")).unwrap();
        let child = Command::new(BIN)
            .arg("run")
            .arg("--state-dir")
            .arg(&state)
            .env_remove("DISPLAY")
            .env(
                "PULSE_SERVER",
                match pulse {
                    Some(socket) => format!("unix:{}", socket.display()),
                    None => "unix:/nonexistent/pulse/native".into(),
                },
            )
            .env("RUST_LOG", "happy_supervisor=debug")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut node = Node {
            cp,
            dir,
            _child: child,
            seen: Vec::new(),
        };
        node.event(|e| matches!(e, Event::NodeReady(_))).await;
        node
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("run.log")).unwrap_or_default()
    }

    async fn call(&self, kind: &str, body: Json) -> Result<Json, happy_supervisor::Error> {
        let reply = tokio::time::timeout(WAIT, self.cp.command(kind, cbor(body)))
            .await
            .unwrap_or_else(|_| panic!("no reply to {kind}; node log:\n{}", self.log()));
        reply.map(json)
    }

    async fn event(&mut self, wanted: impl Fn(&Event) -> bool) -> Event {
        if let Some(at) = self.seen.iter().position(&wanted) {
            return self.seen.remove(at);
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let event = tokio::time::timeout_at(deadline, self.cp.next_event())
                .await
                .unwrap_or_else(|_| panic!("no such event; node log:\n{}", self.log()))
                .unwrap();
            if wanted(&event) {
                return event;
            }
            self.seen.push(event);
        }
    }
}

fn hex_key(key: &[u8; 32]) -> String {
    format!(
        "h'{}'",
        key.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn now_ms() -> u64 {
    unix_micros() / 1000
}

/// The test viewer's relay session: it follows the host broadcast and publishes its own.
struct Viewer {
    _connection: moq_tokio::Connection,
    host: moq_net::broadcast::Consumer,
    route: moq_net::origin::Route,
    input: (moq_net::track::Producer, Sealer),
    ping: (moq_net::track::Producer, Sealer),
    feedback: (moq_net::track::Producer, Sealer),
    seq: u64,
}

fn moq_frame(timestamp_us: u64, object: bytes::Bytes) -> moq_net::frame::Frame {
    moq_net::frame::Frame::new(
        moq_net::Timestamp::from_micros(timestamp_us).unwrap(),
        object,
    )
}

fn send_one(track: &mut (moq_net::track::Producer, Sealer), plain: &[u8]) {
    let now = viewer_clock();
    let object = track.1.object(now, plain);
    let group = track.0.append_group(moq_frame(now, object)).unwrap();
    group.finish().unwrap();
}

/// The viewer's own clock, µs.
fn viewer_clock() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64 + 5_000_000
}

impl Viewer {
    async fn connect(url: &str) -> Viewer {
        let broadcast = format!("streams/{PREVIEW}");
        let publish = moq_tokio::origin::spawn();
        let route = publish
            .route(
                format!("{broadcast}/v/{VIEWER}").as_str(),
                moq_net::origin::RouteOptions::default(),
            )
            .unwrap();
        let track = |name: &str| {
            route
                .broadcast()
                .create_track(name, hang::container::track_info(90))
                .unwrap()
        };
        let input_key = input_key(&CONTROL_KEY, VIEWER);
        let input = (track("input"), Sealer::now(&input_key, VIEWER, "input"));
        let ping = (track("ping"), Sealer::now(&MEDIA_KEY, VIEWER, "ping"));
        let feedback = (
            track("feedback"),
            Sealer::now(&MEDIA_KEY, VIEWER, "feedback"),
        );

        let subscribe = moq_tokio::origin::spawn();
        let prefix = moq_net::path::Prefix::try_from(broadcast.as_str()).unwrap();
        let subscribed = subscribe
            .scope(moq_net::Path::empty(), &prefix.into())
            .unwrap();
        let mut config = moq_tokio::connect::Config::default();
        config.version = vec!["moq-transport-18".parse().unwrap()];
        let client = config
            .init(Default::default())
            .unwrap()
            .with_publisher(&publish)
            .with_subscriber(subscribed.clone());
        let connection = client.connect(url::Url::parse(url).unwrap()).await.unwrap();
        let mut following = subscribed
            .consume()
            .follow(broadcast.as_str(), None)
            .unwrap();
        let host = tokio::time::timeout(WAIT, following.available())
            .await
            .expect("the host broadcast never appeared")
            .unwrap()
            .unwrap();
        Viewer {
            _connection: connection,
            host,
            route,
            input,
            ping,
            feedback,
            seq: 0,
        }
    }

    fn send_input(&mut self, events: Vec<InputEvent>) {
        let batch = InputBatch {
            seq: self.seq,
            viewer_time: viewer_clock(),
            events,
        };
        self.seq += 1;
        send_one(&mut self.input, &batch.encode());
    }

    /// Subscribes to a host track from the live edge, every group.
    async fn subscribe(&self, name: &str) -> moq_net::track::Subscriber {
        let track = self.host.track(name).unwrap();
        let subscription =
            moq_net::track::Subscription::default().with_ranges([moq_net::track::Range::from(
                moq_net::track::Start::Live {
                    min: Some(Duration::ZERO),
                    max: None,
                },
            )]);
        tokio::time::timeout(WAIT, track.subscribe(subscription))
            .await
            .unwrap_or_else(|_| panic!("no subscription to {name}"))
            .unwrap()
    }
}

/// The next object of a track, as `(container timestamp, plain payload, first of its group)`.
async fn next_object(
    subscriber: &mut moq_net::track::Subscriber,
    group: &mut Option<moq_net::group::Consumer>,
    opener: &Opener,
) -> (u64, Vec<u8>, bool) {
    let mut first = false;
    loop {
        if let Some(current) = group.as_mut()
            && let Some(frame) = tokio::time::timeout(WAIT, current.read_frame())
                .await
                .expect("a group stalled")
                .unwrap()
        {
            let (timestamp, _, plain) = opener
                .open_object(&frame.payload)
                .expect("a host object does not open with the media key");
            return (timestamp, plain, first);
        }
        *group = Some(
            tokio::time::timeout(WAIT, subscriber.recv_group())
                .await
                .expect("no group")
                .unwrap()
                .expect("the track ended"),
        );
        first = true;
    }
}

fn percentile(values: &mut [f64], q: f64) -> f64 {
    values.sort_by(f64::total_cmp);
    values[((values.len() - 1) as f64 * q).round() as usize]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_display_streams_to_a_viewer_through_the_relay() {
    let (Some(xvfb), Some(relay_bin)) = (
        which("Xvfb"),
        std::env::var("HAPPY_MOQ_RELAY")
            .ok()
            .or_else(|| which("moq-relay")),
    ) else {
        eprintln!("skipped: needs Xvfb and moq-relay (HAPPY_MOQ_RELAY)");
        return;
    };
    let (width, height) = screen_size();
    let display = Display::start(&xvfb).await;
    let stop = Arc::new(AtomicBool::new(false));
    let animation = animate(display.name.clone(), stop.clone());
    let relay = Relay::start(&relay_bin).await;
    // A sound server playing a 1 kHz sine, when pulseaudio is installed.
    let pulse = which("pulseaudio").map(|binary| Pulse::start(&binary));
    let audio = pulse.is_some();
    let mut node = Node::start(pulse.as_ref().map(|p| p.dir.join("native")).as_deref()).await;

    let info = node.call("node.info", json!({})).await.unwrap();
    assert_eq!(info["screen"]["capture"], true);
    assert_eq!(info["screen"]["sources"], json!(["x11"]));
    assert_eq!(info["screen"]["audio"], true, "PULSE_SERVER names a socket");

    let start = json!({
        "streamId": PREVIEW, "source": { "display": display.name }, "maxFps": 60,
        "relay": { "url": relay.url, "protocols": ["moq-transport-18"], "expiresAt": now_ms() + 600_000 },
        "broadcast": format!("streams/{PREVIEW}"), "mediaKey": hex_key(&MEDIA_KEY),
        "controlKey": hex_key(&CONTROL_KEY), "sender": PREVIEW
    });
    let started = node.call("screen.start", start.clone()).await;
    let started = started.unwrap_or_else(|e| panic!("screen.start: {e}; log:\n{}", node.log()));
    assert_eq!(
        started,
        json!({ "width": width, "height": height, "source": { "display": display.name }, "audio": audio,
                "input": { "keyboard": true, "mouse": true, "gamepad": false } })
    );
    let again = node.call("screen.start", start).await.unwrap_err();
    assert_eq!(again.kind, happy_supervisor::ErrorKind::AlreadyExists);
    node.call(
        "screen.viewers",
        json!({ "streamId": PREVIEW, "set": [
            { "viewerId": VIEWER, "control": true, "expiresAt": now_ms() + 600_000 } ] }),
    )
    .await
    .unwrap();

    let mut viewer = Viewer::connect(&relay.url).await;

    // The catalog: plaintext, H.264 in band, sealed renditions.
    let catalog = viewer.host.track("catalog.json").unwrap();
    let mut catalog = tokio::time::timeout(WAIT, catalog.subscribe(None))
        .await
        .unwrap()
        .unwrap();
    let mut group = catalog.recv_group().await.unwrap().unwrap();
    let catalog: Json =
        serde_json::from_slice(&group.read_frame().await.unwrap().unwrap().payload).unwrap();
    eprintln!("catalog: {catalog}");
    assert_eq!(catalog["happyStream"], 1);
    let renditions = catalog["video"]["renditions"].as_object().unwrap();
    let layers: &[&str] = if height > 720 {
        &["video/0", "video/1", "video/2"]
    } else {
        &["video/0", "video/2"]
    };
    assert_eq!(
        renditions.keys().collect::<Vec<_>>(),
        layers,
        "720p and below have no separate 720p layer"
    );
    let top = &renditions["video/0"];
    assert_eq!(top["encryption"], "happy-calls-frame-v1");
    assert_eq!(
        (top["codedWidth"].as_u64(), top["codedHeight"].as_u64()),
        (Some(u64::from(width)), Some(u64::from(height)))
    );
    assert!(
        top["codec"].as_str().unwrap().starts_with("avc3.42"),
        "{top}"
    );

    // Video: subscribe, ask for an IDR, read two seconds of frames.
    let mut video = viewer.subscribe("video/0").await;
    send_one(
        &mut viewer.feedback,
        &serde_json::to_vec(&Feedback::Idr {
            layer: 0,
            reason: IdrReason::Join,
        })
        .unwrap(),
    );
    let opener = Opener::new(&MEDIA_KEY, PREVIEW, "video/0");
    let mut decoder = kodecs_h264::Decoder::new();
    let mut unit_index = 0u64;
    let mut group = None;
    let mut arrivals: Vec<(u64, u64)> = Vec::new();
    let mut last_ts = 0;
    let mut decoded = 0;
    let mut idrs = 0;
    let started_at = Instant::now();
    while started_at.elapsed() < Duration::from_secs(4) {
        let (timestamp, unit, new_group) = next_object(&mut video, &mut group, &opener).await;
        let arrived = viewer_clock();
        let types: Vec<u8> = nal_units(&unit).map(|n| n[0] & 0x1f).collect();
        if new_group {
            assert_eq!(&types[..2], &[7, 8], "a group starts with SPS, PPS");
            assert!(types.contains(&5), "a group starts at an IDR: {types:?}");
            idrs += 1;
        } else {
            assert!(
                types.iter().all(|&t| t == 1),
                "P slices within a group: {types:?}"
            );
        }
        assert!(timestamp > last_ts, "timestamps go up");
        last_ts = timestamp;
        arrivals.push((timestamp, arrived));
        // kodecs-h264 decodes it strictly: any error fails the test.
        for nal in nal_units(&unit) {
            let mut d = decoder.unit(unit_index);
            unit_index += 1;
            d.push(nal).unwrap_or_else(|e| panic!("kodecs: {e:?}"));
            d.finish().unwrap_or_else(|e| panic!("kodecs: {e:?}"));
        }
        while let Some(picture) = decoder.next_picture() {
            let luma = picture.plane(0);
            assert_eq!((luma.width, luma.height), (width as usize, height as usize));
            decoded += 1;
        }
    }
    let fps = arrivals.len() as f64 / 4.0;
    eprintln!(
        "video/0: {} frames in 4 s ({fps:.1} fps), {decoded} decoded, {idrs} groups",
        arrivals.len()
    );
    // The animation runs at 60 fps; an unoptimized build converts too slowly to keep up.
    let floor = if cfg!(debug_assertions) { 15.0 } else { 40.0 };
    assert!(fps > floor, "the animation runs at 60 fps: {fps}");
    assert!(decoded + 2 >= arrivals.len(), "frames decode");

    // Clock sync: ping, and the pong comes back on the host broadcast.
    let mut pongs = viewer.subscribe("pong").await;
    let pong_opener = Opener::new(&MEDIA_KEY, PREVIEW, "pong");
    let mut offsets = Vec::new();
    let mut pong_group = None;
    for _ in 0..10 {
        let t0 = viewer_clock();
        send_one(&mut viewer.ping, &t0.to_le_bytes());
        let (_, plain, _) = next_object(&mut pongs, &mut pong_group, &pong_opener).await;
        let t1 = viewer_clock();
        let pong = Pong::decode(&plain).unwrap();
        assert_eq!(pong.viewer_t0, t0);
        let rtt = (t1 - t0) - (pong.host_send - pong.host_recv);
        let offset =
            ((pong.host_recv as i64 - t0 as i64) + (pong.host_send as i64 - t1 as i64)) / 2;
        offsets.push((rtt, offset));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (rtt, offset) = *offsets.iter().min_by_key(|(rtt, _)| *rtt).unwrap();
    eprintln!("clock: rtt {rtt} µs, host − viewer {offset} µs");

    // Capture → viewer, through encode, sealing, the relay and opening.
    let mut latency: Vec<f64> = arrivals
        .iter()
        .map(|(ts, arrived)| (*arrived as i64 + offset - *ts as i64) as f64 / 1000.0)
        .collect();
    let (p50, p95) = (
        percentile(&mut latency, 0.5),
        percentile(&mut latency, 0.95),
    );
    eprintln!("capture→viewer: p50 {p50:.2} ms, p95 {p95:.2} ms");

    // Audio: Opus of the sink's monitor, 10 ms a packet, five to a group.
    if audio {
        assert_eq!(
            catalog["audio"]["renditions"]["audio"],
            json!({ "codec": "opus", "sampleRate": 48000, "numberOfChannels": 2,
                    "bitrate": 128000, "container": { "kind": "legacy" },
                    "encryption": "happy-calls-frame-v1" })
        );
        let mut track = viewer.subscribe("audio").await;
        let opener = Opener::new(&MEDIA_KEY, PREVIEW, "audio");
        let mut decoder = happy_opus::Decoder::new(2).unwrap();
        let (mut group, mut stamps, mut firsts, mut left) = (None, Vec::new(), 0, Vec::new());
        let mut pcm = Vec::new();
        while stamps.len() < 100 {
            let (at, packet, first) = next_object(&mut track, &mut group, &opener).await;
            firsts += usize::from(first);
            stamps.push(at);
            pcm.clear();
            assert_eq!(decoder.decode_float(Some(&packet), &mut pcm).unwrap(), 480);
            left.extend(pcm.iter().step_by(2).copied());
        }
        let tail = &left[left.len() - 24_000..];
        let crossings = tail
            .windows(2)
            .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
            .count();
        eprintln!("audio: {crossings} zero crossings in 0.5 s, {firsts} groups in 1 s");
        assert!(
            (990..=1010).contains(&crossings),
            "a 1 kHz sine: {crossings}"
        );
        assert!((19..=22).contains(&firsts), "a group every 50 ms: {firsts}");
        let gaps: Vec<u64> = stamps.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(
            gaps.iter().filter(|&&g| g == 10_000).count() >= 90,
            "10 ms apart: {gaps:?}"
        );
    }

    // The cursor, its shape, then input: a move lands on the display.
    let mut cursor = viewer.subscribe("cursor").await;
    let cursor_opener = Opener::new(&MEDIA_KEY, PREVIEW, "cursor");
    viewer.send_input(vec![InputEvent::MoveAbs { x: 32768, y: 16384 }]);
    let ((px, cx), (py, cy)) = (abs_pixel(32768, width), abs_pixel(16384, height));
    let (conn, screen) = x11rb::connect(Some(&display.name)).unwrap();
    let root = conn.setup().roots[screen].root;
    let deadline = Instant::now() + WAIT;
    loop {
        let pointer = conn.query_pointer(root).unwrap().reply().unwrap();
        if (pointer.root_x, pointer.root_y) == (px, py) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the pointer never moved: at ({}, {}); log:\n{}",
            pointer.root_x,
            pointer.root_y,
            node.log()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut cursor_group = None;
    let deadline = Instant::now() + WAIT;
    let state = loop {
        let (_, plain, _) = next_object(&mut cursor, &mut cursor_group, &cursor_opener).await;
        let state = CursorState::decode(&plain).unwrap();
        // That pixel, to the nearest 1/65535.
        if (state.x, state.y) == (cx, cy) {
            break state;
        }
        assert!(
            Instant::now() < deadline,
            "the cursor never followed: {state:?}"
        );
    };
    assert!(state.visible);
    assert_ne!(state.shape_id, 0);
    let mut shapes = viewer.subscribe("cursor.shapes").await;
    let shapes_opener = Opener::new(&MEDIA_KEY, PREVIEW, "cursor.shapes");
    let mut shapes_group = None;
    let (_, plain, _) = next_object(&mut shapes, &mut shapes_group, &shapes_opener).await;
    let shape = CursorShape::decode(&plain).unwrap();
    assert_eq!(shape.id, state.shape_id, "the shape in use comes first");
    assert!(shape.width > 0 && shape.height > 0);

    // An agent looks (screen.snapshot) and acts (screen.act): the pointer lands on the pixel
    // the snapshot point stands for.
    let shot = node
        .call(
            "screen.snapshot",
            json!({ "streamId": PREVIEW, "maxWidth": 640, "format": "png" }),
        )
        .await
        .unwrap();
    assert_eq!(shot["width"], 640);
    let scale = shot["scale"].as_f64().unwrap();
    assert!((scale - f64::from(width) / 640.0).abs() < 0.01, "{shot}");
    assert!(
        shot["data"]
            .as_str()
            .unwrap()
            .starts_with("h'89504e470d0a1a0a")
    );
    let jpeg = node
        .call("screen.snapshot", json!({ "streamId": PREVIEW }))
        .await
        .unwrap();
    assert!(jpeg["data"].as_str().unwrap().starts_with("h'ffd8ff"));
    // An act reads its points in the scale of the latest snapshot: this one, at the default
    // width, which never scales up.
    let scale = jpeg["scale"].as_f64().unwrap();
    node.call(
        "screen.act",
        json!({ "streamId": PREVIEW, "actions": [
            { "move": { "x": 160, "y": 90 } }, { "click": { "x": 160, "y": 90 } }, { "key": "ctrl+a" } ] }),
    )
    .await
    .unwrap();
    let (ax, ay) = (
        (160.0 * scale).round() as i16,
        (90.0 * scale).round() as i16,
    );
    let pointer = conn.query_pointer(root).unwrap().reply().unwrap();
    assert_eq!((pointer.root_x, pointer.root_y), (ax, ay), "the act's move");
    let bad = node
        .call(
            "screen.act",
            json!({ "streamId": PREVIEW, "actions": [ { "key": "hyper+x" } ] }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad.kind, happy_supervisor::ErrorKind::InvalidParams);

    // Stats, from the host each second.
    let mut stats = viewer.subscribe("stats").await;
    let stats_opener = Opener::new(&MEDIA_KEY, PREVIEW, "stats");
    let mut stats_group = None;
    let (_, plain, _) = next_object(&mut stats, &mut stats_group, &stats_opener).await;
    let host: HostStats = serde_json::from_slice(&plain).unwrap();
    eprintln!("host stats: {}", serde_json::to_string(&host).unwrap());
    assert!(host.layers.iter().any(|l| l.layer == 0 && l.active));

    // screen.stats every 10 s, with capture→publish percentiles.
    let event = node.event(|e| matches!(e, Event::ScreenStats(_))).await;
    let Event::ScreenStats(stats) = event else {
        unreachable!()
    };
    eprintln!(
        "screen.stats: capture {:?} convert {:?} encode {:?} capture→publish {:?}",
        stats.capture_ms, stats.convert_ms, stats.encode_ms, stats.publish_ms
    );
    assert_eq!(stats.viewers, 1);
    assert!(stats.publish_ms.p50 > 0.0);

    // Leaving the allow-list releases input; stopping ends the stream.
    node.call("screen.viewers", json!({ "streamId": PREVIEW, "set": [] }))
        .await
        .unwrap();
    node.call("screen.stop", json!({ "streamId": PREVIEW }))
        .await
        .unwrap();
    let ended = node.event(|e| matches!(e, Event::ScreenEnded(_))).await;
    let Event::ScreenEnded(ended) = ended else {
        unreachable!()
    };
    assert_eq!(ended.reason, ScreenEndReason::Stopped);
    let gone = node
        .call("screen.stop", json!({ "streamId": PREVIEW }))
        .await;
    assert_eq!(
        gone.unwrap_err().kind,
        happy_supervisor::ErrorKind::NotFound
    );

    stop.store(true, Ordering::Relaxed);
    let _ = animation.join();
    drop(viewer.route);
    drop((display.child, relay.child));
}

/// A PulseAudio server of its own: one null sink, which is the default, playing a 1 kHz sine.
struct Pulse {
    child: std::process::Child,
    dir: std::path::PathBuf,
}

impl Pulse {
    fn start(binary: &str) -> Self {
        // A short directory: the socket path must fit in sockaddr_un.
        let dir = std::path::PathBuf::from(format!("/tmp/hs-pulse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let child = std::process::Command::new(binary)
            .args([
                "-n",
                "--daemonize=no",
                "--exit-idle-time=-1",
                "--use-pid-file=no",
                "--disable-shm",
                "--log-target=stderr",
                "-L",
                &format!(
                    "module-native-protocol-unix socket={}/native",
                    dir.display()
                ),
                "-L",
                "module-null-sink sink_name=out",
                "-L",
                "module-sine sink=out frequency=1000",
            ])
            .env("HOME", &dir)
            .env("XDG_RUNTIME_DIR", &dir)
            .env("XDG_CONFIG_HOME", &dir)
            .env("PULSE_RUNTIME_PATH", &dir)
            .env("PULSE_STATE_PATH", &dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + WAIT;
        while !dir.join("native").exists() {
            assert!(Instant::now() < deadline, "pulseaudio did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { child, dir }
    }
}

impl Drop for Pulse {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn audio_is_recorded_from_the_default_sinks_monitor() {
    use happy_supervisor::screen::platform::{AUDIO_FRAME_SAMPLES, AudioSource};
    let Some(binary) = which("pulseaudio") else {
        eprintln!("skipped: no pulseaudio");
        return;
    };
    let server = Pulse::start(&binary);
    // No cookie: the server takes the client's credentials.
    let mut pulse = happy_supervisor::screen::pulse::Pulse::open_at(&server.dir.join("native"))
        .expect("the record stream opens");
    let mut pcm = vec![0.0f32; AUDIO_FRAME_SAMPLES];
    let mut stamps = Vec::new();
    let mut left = Vec::new();
    while stamps.len() < 100 {
        let at = pulse
            .read(&mut pcm, Duration::from_secs(5))
            .unwrap()
            .expect("the monitor delivers audio");
        stamps.push(at);
        left.extend(pcm.iter().step_by(2).copied());
    }
    // The last half second: a 1 kHz sine crosses zero 2000 times a second, in both channels.
    let tail = &left[left.len() - 24_000..];
    let crossings = tail
        .windows(2)
        .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
        .count();
    let peak = tail.iter().fold(0.0f32, |m, s| m.max(s.abs()));
    eprintln!("pulse: {crossings} crossings in 0.5 s, peak {peak:.3}");
    assert!((990..=1010).contains(&crossings), "{crossings} crossings");
    assert!(peak > 0.01, "peak {peak}");
    let gaps: Vec<u64> = stamps.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps.iter().all(|&g| g > 0), "times only go up: {gaps:?}");
    let steady = gaps.iter().filter(|&&g| g == 10_000).count();
    assert!(steady >= 90, "frames 10 ms apart: {gaps:?}");
}
