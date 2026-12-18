//! A screen stream end to end on macOS (screens.md, The host): the real binary against
//! `testing::ControlPlane`, the screen worker in the logged-in user's GUI session started from
//! `Happy Supervisor.app`, Google Chrome launched by `screen.start` on an animated page, a local
//! `moq-relay`, and a test viewer that measures capture → viewer latency. Then an agent looks
//! (`screen.snapshot`) and acts (`screen.act`): it clicks into the address bar, types a URL and
//! presses Return, and a second snapshot shows the new page.
//!
//! It needs a person: Screen Recording and Accessibility granted to the bundle. So it runs only
//! with `HAPPY_SCREEN_MAC_E2E=1`, `HAPPY_SCREEN_WORKER_EXE` (the bundle's executable) and
//! `HAPPY_MOQ_RELAY`, as the user logged in on the Mac's screen. `HAPPY_SCREEN_OUT` names a
//! directory for the snapshots.
#![cfg(target_os = "macos")]

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::Stdio;
use std::time::{Duration, Instant};

use happy_supervisor::protocol::{Event, ScreenEndReason};
use happy_supervisor::screen::encode::nal_units;
use happy_supervisor::screen::seal::{Opener, Sealer, unix_micros};
use happy_supervisor::screen::wire::{Feedback, IdrReason, Pong};
use happy_supervisor::testing::ControlPlane;
use happy_supervisor::testkit::{cbor, json};
use serde_json::{Value as Json, json};
use tokio::process::{Child, Command};

/// The binary under test; `HAPPY_SUPERVISOR_BIN` runs a copy (a user who cannot read the build
/// directory runs the test from elsewhere).
fn bin() -> String {
    std::env::var("HAPPY_SUPERVISOR_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_happy-supervisor").to_owned())
}
const WAIT: Duration = Duration::from_secs(60);
const PREVIEW: &str = "pv1";
const VIEWER: &str = "8f14e45fceea167a5a36dedd4bea2543";
const MEDIA_KEY: [u8; 32] = [1; 32];
const CONTROL_KEY: [u8; 32] = [2; 32];

/// A page that animates at the display's rate: a box sweeping across and a frame counter.
const PAGE: &str = "data:text/html,<title>Happy Animation</title><body style='margin:0;\
    background:%23123'><canvas id=c></canvas><script>const c=document.getElementById('c');\
    const x=c.getContext('2d');let n=0;function f(){c.width=innerWidth;c.height=innerHeight;\
    x.fillStyle='%23fd0';x.fillRect((n*8)%25c.width,100,120,120);x.fillStyle='%23fff';\
    x.font='48px sans-serif';x.fillText('frame '+n,40,320);n++;requestAnimationFrame(f)}f()\
    </script>";
/// What the agent types into the address bar.
const NEXT: &str = "data:text/html,<title>Changed</title><body style=background:red><h1>Changed by screen.act</h1>";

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

struct Relay {
    _child: Child,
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
                    _child: child,
                    url: format!("http://127.0.0.1:{port}/"),
                };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the relay never listened");
    }
}

struct Node {
    cp: ControlPlane,
    dir: tempfile::TempDir,
    _child: Child,
    seen: Vec<Event>,
}

impl Node {
    async fn start(worker_exe: &str) -> Node {
        let cp = ControlPlane::start().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let joined = Command::new(bin())
            .args(["join", "--url", &cp.join_url()])
            .env("HAPPY_JOIN_TOKEN", cp.issue_join_token())
            .args(["--name", "mac-screen-node", "--state-dir"])
            .arg(&state)
            .output()
            .await
            .unwrap();
        assert!(joined.status.success(), "join failed: {joined:?}");
        let log = std::fs::File::create(dir.path().join("run.log")).unwrap();
        let child = Command::new(bin())
            .arg("run")
            .arg("--state-dir")
            .arg(&state)
            .env("HAPPY_SCREEN_WORKER_EXE", worker_exe)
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
        let run = std::fs::read_to_string(self.dir.path().join("run.log")).unwrap_or_default();
        let worker = std::fs::read_to_string(self.dir.path().join("state/screen/worker.log"))
            .unwrap_or_default();
        format!("{run}\n--- worker ---\n{worker}")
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

fn viewer_clock() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64 + 5_000_000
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

struct Viewer {
    _connection: moq_tokio::Connection,
    host: moq_net::broadcast::Consumer,
    _route: moq_net::origin::Route,
    ping: (moq_net::track::Producer, Sealer),
    feedback: (moq_net::track::Producer, Sealer),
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
            _route: route,
            ping,
            feedback,
        }
    }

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

/// The mean of one RGB channel of a snapshot, read back from its PNG: a rough picture of what is
/// on screen, enough to tell a dark blue page from a red one.
fn mean_rgb(png: &[u8]) -> [f64; 3] {
    use std::io::Read as _;
    let width = u32::from_be_bytes(png[16..20].try_into().unwrap()) as usize;
    let mut idat = Vec::new();
    let mut at = 8;
    while at + 8 <= png.len() {
        let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        if &png[at + 4..at + 8] == b"IDAT" {
            idat.extend_from_slice(&png[at + 8..at + 8 + len]);
        }
        at += 12 + len;
    }
    let mut rows = Vec::new();
    flate2::read::ZlibDecoder::new(&idat[..])
        .read_to_end(&mut rows)
        .unwrap();
    let stride = width * 3 + 1;
    let mut sums = [0f64; 3];
    let mut count = 0f64;
    for row in rows.chunks_exact(stride) {
        // Sub filter: each byte adds the one 3 to its left.
        let mut pixels = row[1..].to_vec();
        for i in 3..pixels.len() {
            pixels[i] = pixels[i].wrapping_add(pixels[i - 3]);
        }
        for p in pixels.as_chunks::<3>().0 {
            for k in 0..3 {
                sums[k] += f64::from(p[k]);
            }
            count += 1.0;
        }
    }
    sums.map(|s| s / count)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chrome_streams_and_an_agent_drives_it() {
    let (Ok(_), Ok(worker), Ok(relay_bin)) = (
        std::env::var("HAPPY_SCREEN_MAC_E2E"),
        std::env::var("HAPPY_SCREEN_WORKER_EXE"),
        std::env::var("HAPPY_MOQ_RELAY"),
    ) else {
        eprintln!(
            "skipped: needs HAPPY_SCREEN_MAC_E2E=1, HAPPY_SCREEN_WORKER_EXE and HAPPY_MOQ_RELAY"
        );
        return;
    };
    let out = std::env::var("HAPPY_SCREEN_OUT").ok();
    let relay = Relay::start(&relay_bin).await;
    let mut node = Node::start(&worker).await;

    // The worker comes up in the GUI session and reports its permissions.
    let deadline = Instant::now() + WAIT;
    let info = loop {
        let info = node.call("node.info", json!({})).await.unwrap();
        let screen = info["screen"].clone();
        if screen["permissions"].is_object() {
            break screen;
        }
        assert!(
            Instant::now() < deadline,
            "no worker: {screen}; log:\n{}",
            node.log()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    eprintln!("node.info screen: {info}");
    assert_eq!(
        info["permissions"],
        json!({ "screenRecording": true, "accessibility": true }),
        "grant both to Happy Supervisor"
    );

    // Chrome, launched by screen.start on the animated page, its one window captured.
    let profile = tempfile::tempdir().unwrap();
    let start = json!({
        "streamId": PREVIEW, "source": { "app": "com.google.Chrome" },
        "launch": { "args": [
            format!("--user-data-dir={}", profile.path().display()), "--no-first-run",
            "--no-default-browser-check", "--disable-features=Translate",
            "--window-position=0,0", "--window-size=1280,800", "--new-window", PAGE
        ], "fresh": true },
        "window": "Happy Animation", "maxFps": 60,
        "relay": { "url": relay.url, "protocols": ["moq-transport-18"], "expiresAt": now_ms() + 600_000 },
        "broadcast": format!("streams/{PREVIEW}"), "mediaKey": hex_key(&MEDIA_KEY),
        "controlKey": hex_key(&CONTROL_KEY), "sender": PREVIEW
    });
    let launched = Instant::now();
    let started = node
        .call("screen.start", start)
        .await
        .unwrap_or_else(|e| panic!("screen.start: {e}; log:\n{}", node.log()));
    eprintln!(
        "screen.start in {} ms: {started}",
        launched.elapsed().as_millis()
    );
    assert_eq!(started["source"], json!({ "app": "com.google.Chrome" }));
    assert_eq!(
        started["input"],
        json!({ "keyboard": true, "mouse": true, "gamepad": false })
    );
    let (width, height) = (
        started["width"].as_u64().unwrap(),
        started["height"].as_u64().unwrap(),
    );
    node.call(
        "screen.viewers",
        json!({ "streamId": PREVIEW, "set": [
            { "viewerId": VIEWER, "control": true, "expiresAt": now_ms() + 600_000 } ] }),
    )
    .await
    .unwrap();

    // A viewer: four seconds of video/0, then the clock, then capture → viewer latency.
    let mut viewer = Viewer::connect(&relay.url).await;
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
    let (mut group, mut arrivals, mut idrs, mut bytes) = (None, Vec::new(), 0, 0usize);
    let started_at = Instant::now();
    while started_at.elapsed() < Duration::from_secs(4) {
        let (timestamp, unit, new_group) = next_object(&mut video, &mut group, &opener).await;
        let arrived = viewer_clock();
        let types: Vec<u8> = nal_units(&unit).map(|n| n[0] & 0x1f).collect();
        if new_group {
            assert_eq!(&types[..2], &[7, 8], "a group starts with SPS, PPS");
            idrs += 1;
        }
        bytes += unit.len();
        arrivals.push((timestamp, arrived));
    }
    let fps = arrivals.len() as f64 / 4.0;
    eprintln!(
        "video/0 {width}x{height}: {} frames in 4 s ({fps:.1} fps), {idrs} groups, {} kbit/s",
        arrivals.len(),
        bytes * 8 / 4000
    );
    assert!(fps > 20.0, "an animated page streams: {fps} fps");
    let mut pongs = viewer.subscribe("pong").await;
    let pong_opener = Opener::new(&MEDIA_KEY, PREVIEW, "pong");
    let (mut offsets, mut pong_group) = (Vec::new(), None);
    for _ in 0..10 {
        let t0 = viewer_clock();
        send_one(&mut viewer.ping, &t0.to_le_bytes());
        let (_, plain, _) = next_object(&mut pongs, &mut pong_group, &pong_opener).await;
        let t1 = viewer_clock();
        let pong = Pong::decode(&plain).unwrap();
        let rtt = (t1 - t0) - (pong.host_send - pong.host_recv);
        let offset =
            ((pong.host_recv as i64 - t0 as i64) + (pong.host_send as i64 - t1 as i64)) / 2;
        offsets.push((rtt, offset));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (rtt, offset) = *offsets.iter().min_by_key(|(rtt, _)| *rtt).unwrap();
    let mut latency: Vec<f64> = arrivals
        .iter()
        .map(|(ts, arrived)| (*arrived as i64 + offset - *ts as i64) as f64 / 1000.0)
        .collect();
    eprintln!(
        "capture→viewer: p50 {:.2} ms, p95 {:.2} ms (clock rtt {rtt} µs)",
        percentile(&mut latency, 0.5),
        percentile(&mut latency, 0.95)
    );

    // The agent looks.
    let shot = |format: &'static str| {
        let node = &node;
        async move {
            let started = Instant::now();
            let shot = node
                .call(
                    "screen.snapshot",
                    json!({ "streamId": PREVIEW, "format": format }),
                )
                .await
                .unwrap_or_else(|e| panic!("screen.snapshot: {e}; log:\n{}", node.log()));
            let data = shot["data"].as_str().unwrap();
            let bytes: Vec<u8> = (2..data.len() - 1)
                .step_by(2)
                .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
                .collect();
            eprintln!(
                "screen.snapshot {format}: {}x{} scale {} in {} ms, {} bytes",
                shot["width"],
                shot["height"],
                shot["scale"],
                started.elapsed().as_millis(),
                bytes.len()
            );
            (shot, bytes)
        }
    };
    let (before, jpeg) = shot("jpeg").await;
    assert_eq!(&jpeg[..3], &[0xff, 0xd8, 0xff]);
    let (_, png_before) = shot("png").await;
    let scale = before["scale"].as_f64().unwrap();
    let snap_width = before["width"].as_f64().unwrap();
    if let Some(out) = &out {
        std::fs::write(format!("{out}/before.jpg"), &jpeg).unwrap();
        std::fs::write(format!("{out}/before.png"), &png_before).unwrap();
    }

    // The agent acts: the window is 1280 points wide, so its pixels per point are its width
    // over 1280; the address bar's middle is about 60 points down, 400 across.
    let per_point = width as f64 / 1280.0;
    let (x, y) = (
        (400.0 * per_point / scale).round(),
        (60.0 * per_point / scale).round(),
    );
    eprintln!("clicking the address bar at ({x}, {y}) of {snap_width} snapshot pixels");
    let acted = Instant::now();
    node.call(
        "screen.act",
        json!({ "streamId": PREVIEW, "actions": [
            { "click": { "x": x, "y": y } },
            { "key": "cmd+a" },
            { "type": NEXT },
            { "key": "Return" },
            { "wait": 1500 }
        ] }),
    )
    .await
    .unwrap_or_else(|e| panic!("screen.act: {e}; log:\n{}", node.log()));
    eprintln!("screen.act in {} ms", acted.elapsed().as_millis());
    let (_, png_after) = shot("png").await;
    let (_, jpeg_after) = shot("jpeg").await;
    if let Some(out) = &out {
        std::fs::write(format!("{out}/after.png"), &png_after).unwrap();
        std::fs::write(format!("{out}/after.jpg"), &jpeg_after).unwrap();
    }
    let (rgb_before, rgb_after) = (mean_rgb(&png_before), mean_rgb(&png_after));
    eprintln!("mean RGB before {rgb_before:?}, after {rgb_after:?}");
    assert!(
        rgb_after[0] > rgb_before[0] + 60.0,
        "the page turned red: {rgb_before:?} → {rgb_after:?}"
    );

    // Stopping ends the stream; quitting Chrome would end it with app_quit.
    node.call("screen.stop", json!({ "streamId": PREVIEW }))
        .await
        .unwrap();
    let Event::ScreenEnded(ended) = node.event(|e| matches!(e, Event::ScreenEnded(_))).await else {
        unreachable!()
    };
    assert_eq!(ended.reason, ScreenEndReason::Stopped);
}
