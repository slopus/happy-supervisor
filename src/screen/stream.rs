//! One screen stream (screens.md): the capture thread, one encoder thread per ladder layer with a
//! one-frame mailbox, the cursor thread, the input thread, and on Tokio the relay session, the
//! catalog, stats, demand and the viewers' broadcasts.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{
    Bytes, DEFAULT_SCREEN_SNAPSHOT_WIDTH, LayerStats, Percentiles, RelayCredentials,
    ScreenActParams, ScreenEndReason, ScreenEnded, ScreenId, ScreenImageFormat, ScreenInput,
    ScreenSnapshot, ScreenSnapshotParams, ScreenStartParams, ScreenStartResult, ScreenStats,
    ScreenViewer, ViewerId,
};

use super::Events as Outbox;
use super::act::{Geometry, Step, plan};
use super::image::{jpeg, png, snapshot_size, to_rgb};
use super::wire::InputEvent;

use super::convert::{I420, fit, scale};
use super::encode::{AccessUnit, Damage, VideoEncoder, codec_string, level_for};
use super::input::{Dropped, InputState};
use super::platform::{
    AUDIO_FRAME_SAMPLES, AudioEncoder, AudioSource, Captured, Controls, Platform, Pointer,
};
use super::rate::{Bitrate, Keyframes};
use super::seal::{Opener, Sealer, input_key};
use super::wire::{CursorShape, CursorState, Feedback, HostStats, Pong, decode_ping};
use super::{mono_us, unix_ms};

/// A frame is repeated this often when nothing changes.
const REPEAT: Duration = Duration::from_secs(1);
/// The cursor is sampled this often while anyone watches.
const CURSOR_PERIOD: Duration = Duration::from_micros(4_167);
/// The relay may stay unreachable this long before the stream ends.
const RELAY_GRACE: Duration = Duration::from_secs(30);
/// How long the first relay session may take.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Shapes restated in each `cursor.shapes` group.
const MAX_SHAPES: usize = 32;
/// How long `screen.snapshot` waits for a frame.
const SNAPSHOT_WAIT: Duration = Duration::from_secs(2);
/// The quality of `screen.snapshot`'s JPEGs.
const JPEG_QUALITY: u8 = 85;

/// A layer of the ladder (screens.md, Video).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerSpec {
    pub index: u8,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate: u32,
}

/// The ladder for a source: `video/0` at the source size capped at `max_height` and 2560×1440,
/// `video/1` 1280×720 and `video/2` 854×480, each left out unless smaller than the one above.
pub fn ladder(width: u32, height: u32, max_fps: u32, max_height: u32) -> Vec<LayerSpec> {
    let (w, h) = (width as usize, height as usize);
    let top = fit(w, h, 2560, max_height.min(1440) as usize);
    let pixels = |(w, h): (usize, usize)| (w * h) as u64;
    let top_rate = 20_000_000u64 * pixels(top) * u64::from(max_fps) / (2560 * 1440 * 60);
    let mut layers = vec![LayerSpec {
        index: 0,
        width: top.0 as u32,
        height: top.1 as u32,
        fps: max_fps,
        bitrate: top_rate.max(2_000_000) as u32,
    }];
    for (index, (mw, mh), fps, bitrate) in [
        (1u8, (1280, 720), 60u32, 6_000_000u32),
        (2, (854, 480), 30, 1_500_000),
    ] {
        let size = fit(w, h, mw, mh);
        if size.1 as u32 >= layers.last().map_or(u32::MAX, |l| l.height) {
            continue;
        }
        layers.push(LayerSpec {
            index,
            width: size.0 as u32,
            height: size.1 as u32,
            fps: fps.min(max_fps),
            bitrate,
        });
    }
    layers
}

/// The newest value, never a queue: a new one replaces one not yet taken.
struct Mailbox<T> {
    slot: Mutex<Option<T>>,
    ready: Condvar,
}

impl<T> Mailbox<T> {
    fn new() -> Mailbox<T> {
        Mailbox {
            slot: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn put(&self, value: T) {
        *lock(&self.slot) = Some(value);
        self.ready.notify_one();
    }

    fn take(&self, timeout: Duration) -> Option<T> {
        let slot = lock(&self.slot);
        let (mut slot, _) = self
            .ready
            .wait_timeout_while(slot, timeout, |s| s.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        slot.take()
    }

    fn wake(&self) {
        self.ready.notify_all();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A frame for the layers: shared between them.
struct Frame {
    frame: Arc<I420>,
    damage: Arc<Vec<Damage>>,
    timestamp_us: u64,
}

impl Clone for Frame {
    fn clone(&self) -> Frame {
        Frame {
            frame: self.frame.clone(),
            damage: self.damage.clone(),
            timestamp_us: self.timestamp_us,
        }
    }
}

/// One layer while the stream runs.
struct Layer {
    spec: LayerSpec,
    name: String,
    track: moq_net::track::Producer,
    /// Whether the relay forwards a subscription for it.
    active: AtomicBool,
    keyframes: Mutex<Keyframes>,
    bitrate: Mutex<Bitrate>,
    target: AtomicU32,
    mailbox: Mailbox<Frame>,
    /// The real codec string, from the first SPS.
    codec: Mutex<Option<String>>,
    frames: AtomicU32,
    bytes: AtomicU64,
}

/// Timing samples, in milliseconds, since the stats last took them.
#[derive(Default)]
struct Samples {
    capture: Vec<f32>,
    convert: Vec<f32>,
    encode: Vec<f32>,
    publish: Vec<f32>,
}

fn percentiles(values: &mut [f32]) -> Percentiles {
    if values.is_empty() {
        return Percentiles::default();
    }
    values.sort_by(f32::total_cmp);
    let at = |q: f32| values[((values.len() - 1) as f32 * q).round() as usize];
    Percentiles {
        p50: (at(0.5) * 100.0).round() / 100.0,
        p95: (at(0.95) * 100.0).round() / 100.0,
    }
}

/// What every part of a running stream shares.
struct Shared {
    id: ScreenId,
    sender: String,
    media_key: [u8; 32],
    control_key: [u8; 32],
    max_fps: u32,
    width: AtomicU32,
    height: AtomicU32,
    layers: Vec<Arc<Layer>>,
    stop: AtomicBool,
    /// Wakes the capture thread when demand changes.
    demand: (Mutex<()>, Condvar),
    samples: Mutex<Samples>,
    /// When a controller last sent input, so the grab probe keeps out of its way.
    last_input_ms: AtomicU64,
    ended: mpsc::UnboundedSender<(ScreenEndReason, String)>,
    dropped_objects: AtomicU32,
    ignored_broadcasts: AtomicU32,
    viewers: AtomicU32,
    audio: bool,
    /// Whether the relay forwards a subscription to `audio`.
    audio_active: AtomicBool,
    /// The newest frame captured, for `screen.snapshot`.
    latest: Mutex<Option<Frame>>,
    latest_ready: Condvar,
    /// A snapshot waits for a frame captured now, watched or not.
    snapshot_wanted: AtomicBool,
    /// Captured pixels per snapshot pixel of the latest snapshot, as f32 bits; 0 before one.
    snapshot_scale: AtomicU32,
}

impl Shared {
    fn watched(&self) -> bool {
        self.layers.iter().any(|l| l.active.load(Ordering::Relaxed))
    }

    fn end(&self, reason: ScreenEndReason, message: impl Into<String>) {
        let _ = self.ended.send((reason, message.into()));
    }

    fn wake_capture(&self) {
        self.demand.1.notify_all();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

/// What the manager holds of a running stream.
pub struct Handle {
    control: mpsc::UnboundedSender<Control>,
    shared: Arc<Shared>,
    input: std_mpsc::Sender<InputMsg>,
    /// Which input the stream applies.
    applies: ScreenInput,
    /// `screen.act` calls run one at a time.
    acting: tokio::sync::Mutex<()>,
}

enum Control {
    Relay(RelayCredentials),
    Viewers(Vec<ScreenViewer>),
    Stop(tokio::sync::oneshot::Sender<()>),
}

impl Handle {
    /// Whether the stream still runs.
    pub fn is_running(&self) -> bool {
        !self.control.is_closed()
    }

    pub fn relay(&self, relay: RelayCredentials) -> Result<()> {
        self.control
            .send(Control::Relay(relay))
            .map_err(|_| Error::not_found("the screen stream ended"))
    }

    pub fn viewers(&self, set: Vec<ScreenViewer>) -> Result<()> {
        self.control
            .send(Control::Viewers(set))
            .map_err(|_| Error::not_found("the screen stream ended"))
    }

    /// The newest frame, captured now when nobody watches (api.md, `screen.snapshot`).
    pub async fn snapshot(&self, params: &ScreenSnapshotParams) -> Result<ScreenSnapshot> {
        let shared = self.shared.clone();
        let (max_width, format) = (params.max_width as usize, params.format);
        let requested = mono_us();
        shared.snapshot_wanted.store(true, Ordering::Relaxed);
        shared.wake_capture();
        tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + SNAPSHOT_WAIT;
            let mut latest = lock(&shared.latest);
            loop {
                if latest.as_ref().is_some_and(|f| f.timestamp_us >= requested) {
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || shared.stopping() {
                    break;
                }
                latest = shared
                    .latest_ready
                    .wait_timeout(latest, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            let frame = latest
                .as_ref()
                .map(|f| f.frame.clone())
                .ok_or_else(|| Error::new(ErrorKind::Io, "no frame captured yet"))?;
            drop(latest);
            let rgb = to_rgb(&frame, max_width);
            let scale = frame.width as f32 / rgb.width.max(1) as f32;
            shared
                .snapshot_scale
                .store(scale.to_bits(), Ordering::Relaxed);
            let data = match format {
                ScreenImageFormat::Jpeg => jpeg(&rgb, JPEG_QUALITY),
                ScreenImageFormat::Png => png(&rgb),
            };
            Ok(ScreenSnapshot {
                width: rgb.width as u32,
                height: rgb.height as u32,
                scale,
                format,
                data: Bytes::new(data),
            })
        })
        .await
        .map_err(|e| Error::new(ErrorKind::Io, format!("the snapshot failed: {e}")))?
    }

    /// Applies an agent's actions (api.md, `screen.act`); returns once they are done.
    pub async fn act(&self, params: &ScreenActParams) -> Result<()> {
        if !self.applies.keyboard && !self.applies.mouse {
            return Err(Error::new(ErrorKind::PermissionDenied, super::NO_INPUT));
        }
        let _one_at_a_time = self.acting.lock().await;
        let (width, height) = (
            self.shared.width.load(Ordering::Relaxed),
            self.shared.height.load(Ordering::Relaxed),
        );
        let scale = match f32::from_bits(self.shared.snapshot_scale.load(Ordering::Relaxed)) {
            s if s >= 1.0 => s,
            _ => {
                let (w, _) = snapshot_size(
                    width as usize,
                    height as usize,
                    DEFAULT_SCREEN_SNAPSHOT_WIDTH as usize,
                );
                width as f32 / w.max(1) as f32
            }
        };
        let geometry = Geometry {
            width,
            height,
            scale,
        };
        let gone = || Error::not_found("the screen stream ended");
        self.input.send(InputMsg::AgentStart).map_err(|_| gone())?;
        for step in plan(&params.actions, geometry, 0) {
            match step {
                Step::Event(event) => self
                    .input
                    .send(InputMsg::Agent(event))
                    .map_err(|_| gone())?,
                Step::Wait(wait) => tokio::time::sleep(wait).await,
            }
            if self.shared.stopping() {
                return Err(gone());
            }
        }
        let (done, finished) = tokio::sync::oneshot::channel();
        self.input
            .send(InputMsg::AgentDone {
                release: !params.hold,
                done,
            })
            .map_err(|_| gone())?;
        finished.await.map_err(|_| gone())
    }

    /// Stops the stream; returns once it has.
    pub async fn stop(&self) {
        let (done, wait) = tokio::sync::oneshot::channel();
        if self.control.send(Control::Stop(done)).is_ok() {
            let _ = wait.await;
        }
    }
}

/// How streams dial the relay: the system's roots by default, a pinned certificate in tests.
pub type DialConfig = moq_tokio::connect::Config;

/// The relay session of a stream: a client offering exactly the session's versions.
async fn dial(
    connect: &DialConfig,
    relay: &RelayCredentials,
    publish: &moq_net::origin::Producer,
    subscribe: moq_net::origin::Producer,
) -> Result<moq_tokio::Connection> {
    let mut config = connect.clone();
    config.version = relay
        .protocols
        .iter()
        .filter_map(|p| p.parse().ok())
        .collect();
    if config.version.is_empty() {
        return Err(Error::invalid_params(format!(
            "no MoQ version this node speaks in {:?}",
            relay.protocols
        )));
    }
    let failed = |why: String| Error::new(ErrorKind::Io, format!("the relay: {why}"));
    let url = url::Url::parse(&relay.url).map_err(|_| failed("its URL does not parse".into()))?;
    let mut client = config
        .init(Default::default())
        .map_err(|e| failed(e.to_string()))?
        .with_publisher(publish)
        .with_subscriber(subscribe);
    if let Some(token) = &relay.token {
        let token = moq_net::auth::Token::try_from(token.clone())
            .map_err(|_| failed("its token is empty".into()))?;
        client = client.with_credentials(vec![token]);
    }
    match tokio::time::timeout(DIAL_TIMEOUT, client.connect(url)).await {
        Ok(Ok(connection)) => Ok(connection),
        // The error names the relay's host at most, never the URL's path or query.
        Ok(Err(err)) => Err(failed(redact(&err.to_string(), &relay.url))),
        Err(_) => Err(failed("the session did not open within 15 s".into())),
    }
}

/// `text` without the URL or its path.
fn redact(text: &str, url: &str) -> String {
    let mut text = text.replace(url, "<relay>");
    if let Ok(parsed) = url::Url::parse(url)
        && parsed.path().len() > 1
    {
        text = text.replace(parsed.path(), "/<redacted>");
    }
    text
}

/// The tracks of the host broadcast.
struct Tracks {
    catalog: moq_net::track::Producer,
    cursor: moq_net::track::Producer,
    shapes: moq_net::track::Producer,
    stats: moq_net::track::Producer,
    pong: moq_net::track::Producer,
}

/// Starts a stream: opens the platform, captures the first frame, dials the relay, and runs it
/// until it is stopped or ends. Replies once the first frame is captured and the relay is up.
pub async fn start(
    params: ScreenStartParams,
    platform: Platform,
    outbox: Outbox,
    connect: DialConfig,
    on_end: impl FnOnce() + Send + 'static,
) -> Result<(ScreenStartResult, Handle)> {
    let Platform {
        mut source,
        pointer,
        controls,
        audio,
        resolved,
        input,
    } = platform;
    // The first frame, which also proves the source works.
    let (mut source, first) = tokio::task::spawn_blocking(move || {
        let first = source.next(Duration::ZERO, true);
        (source, first)
    })
    .await
    .map_err(|e| Error::new(ErrorKind::Io, format!("capture failed: {e}")))?;
    let first = first?.ok_or_else(|| Error::new(ErrorKind::Io, "the first capture was empty"))?;
    let (width, height) = source.size();

    let origin = moq_tokio::origin::spawn();
    let route = origin
        .route(
            params.broadcast.as_str(),
            moq_net::origin::RouteOptions::hidden(),
        )
        .map_err(|e| Error::invalid_params(format!("bad broadcast path: {e}")))?;
    let broadcast = route.broadcast().clone();
    let track = |name: &str, priority: i8| {
        broadcast
            .create_track(name, hang::container::track_info(priority))
            .ok_or_else(|| Error::new(ErrorKind::Io, format!("track {name} exists")))
    };
    let tracks = Tracks {
        catalog: broadcast
            .create_track(
                hang::Catalog::<()>::DEFAULT_NAME,
                hang::Catalog::<()>::default_track_info(),
            )
            .ok_or_else(|| Error::new(ErrorKind::Io, "the catalog track exists"))?,
        cursor: track("cursor", 95)?,
        shapes: track("cursor.shapes", 94)?,
        stats: track("stats", 20)?,
        pong: track("pong", 99)?,
    };
    let now = unix_ms();
    let layers: Vec<Arc<Layer>> = ladder(width, height, params.max_fps, params.max_height)
        .into_iter()
        .map(|spec| {
            let name = format!("video/{}", spec.index);
            Ok(Arc::new(Layer {
                track: track(&name, hang::catalog::PRIORITY.video)?,
                name,
                active: AtomicBool::new(false),
                keyframes: Mutex::new(Keyframes::default()),
                bitrate: Mutex::new(Bitrate::new(spec.bitrate, now)),
                target: AtomicU32::new(spec.bitrate),
                mailbox: Mailbox::new(),
                codec: Mutex::new(None),
                frames: AtomicU32::new(0),
                bytes: AtomicU64::new(0),
                spec,
            }))
        })
        .collect::<Result<_>>()?;
    // Audio only with an encoder (screens.md, Audio): without one there is no track.
    let audio_track = match &audio {
        Some(_) => Some(track("audio", hang::catalog::PRIORITY.audio)?),
        None => None,
    };
    route
        .announce()
        .map_err(|e| Error::new(ErrorKind::Io, format!("the broadcast: {e}")))?;

    // Viewer broadcasts, `<broadcast>/v/<viewerId>`, seen from the relay.
    let viewers_root = format!("{}/v", params.broadcast);
    let viewer_origin = moq_tokio::origin::spawn();
    let prefix = moq_net::path::Prefix::try_from(viewers_root.as_str())
        .map_err(|e| Error::invalid_params(format!("bad broadcast path: {e}")))?;
    let subscribed = viewer_origin
        .scope(moq_net::Path::empty(), &prefix.into())
        .map_err(|e| Error::new(ErrorKind::Io, format!("the viewer scope: {e}")))?;
    let viewer_consumer = subscribed
        .consume()
        .scope(viewers_root.as_str(), &moq_net::path::Prefixes::all())
        .map_err(|e| Error::new(ErrorKind::Io, format!("the viewer scope: {e}")))?;
    let connection = dial(&connect, &params.relay, &origin, subscribed.clone()).await?;

    let (ended_tx, ended_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(Shared {
        id: params.stream_id.clone(),
        sender: params.sender.clone(),
        media_key: params.media_key.0,
        control_key: params.control_key.0,
        max_fps: params.max_fps,
        width: AtomicU32::new(width),
        height: AtomicU32::new(height),
        layers,
        stop: AtomicBool::new(false),
        demand: (Mutex::new(()), Condvar::new()),
        samples: Mutex::new(Samples::default()),
        last_input_ms: AtomicU64::new(0),
        ended: ended_tx,
        dropped_objects: AtomicU32::new(0),
        ignored_broadcasts: AtomicU32::new(0),
        viewers: AtomicU32::new(0),
        audio: audio_track.is_some(),
        audio_active: AtomicBool::new(false),
        latest: Mutex::new(None),
        latest_ready: Condvar::new(),
        snapshot_wanted: AtomicBool::new(false),
        snapshot_scale: AtomicU32::new(0),
    });

    let mut threads = Vec::new();
    let capture_shared = shared.clone();
    let mut first = Some(first);
    threads.push(spawn_thread("screen-capture", move || {
        capture_loop(&capture_shared, &mut *source, first.take())
    })?);
    for layer in &shared.layers {
        let (shared, layer) = (shared.clone(), layer.clone());
        let name = format!("screen-{}", layer.name.replace('/', "-"));
        threads.push(spawn_thread(&name, move || encode_loop(&shared, &layer))?);
    }
    let cursor_shared = shared.clone();
    let (cursor_track, shapes_track) = (tracks.cursor.clone(), tracks.shapes.clone());
    threads.push(spawn_thread("screen-cursor", move || {
        cursor_loop(&cursor_shared, pointer, cursor_track, shapes_track)
    })?);
    if let (Some((source, encoder)), Some(audio_track)) = (audio, audio_track.clone()) {
        let audio_shared = shared.clone();
        let track = AudioTrack::new(audio_track, &shared.media_key, &shared.sender);
        threads.push(spawn_thread("screen-audio", move || {
            audio_loop(&audio_shared, source, encoder, track)
        })?);
    }
    let (input_tx, input_rx) = std_mpsc::channel::<InputMsg>();
    let input_shared = shared.clone();
    threads.push(spawn_thread("screen-input", move || {
        input_loop(&input_shared, controls, input_rx)
    })?);

    let mut tasks = tokio::task::JoinSet::new();
    for layer in &shared.layers {
        tasks.spawn(watch_demand(shared.clone(), layer.clone()));
        tasks.spawn(watch_refresh(layer.clone()));
    }
    tasks.spawn(publish_catalog(shared.clone(), tracks.catalog.clone()));
    tasks.spawn(publish_stats(
        shared.clone(),
        tracks.stats.clone(),
        outbox.clone(),
    ));
    tasks.spawn(step_bitrates(shared.clone()));
    if let Some(audio_track) = audio_track {
        tasks.spawn(watch_audio_demand(shared.clone(), audio_track));
    }
    let pong = Arc::new(Mutex::new((
        tracks.pong.clone(),
        Sealer::now(&shared.media_key, &shared.sender, "pong"),
    )));
    let viewers = Viewers {
        shared: shared.clone(),
        consumer: viewer_consumer,
        input: input_tx.clone(),
        pong,
        following: HashMap::new(),
    };

    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let result = ScreenStartResult {
        width,
        height,
        source: resolved,
        audio: shared.audio,
        input,
    };
    let run = Run {
        shared,
        outbox,
        connect,
        origin,
        subscribed,
        connection: Some(connection),
        route,
        threads,
        tasks,
        input: input_tx,
        viewers,
    };
    let handle = Handle {
        control: control_tx,
        shared: run.shared.clone(),
        input: run.input.clone(),
        applies: input,
        acting: tokio::sync::Mutex::new(()),
    };
    tokio::spawn(async move {
        run.run(control_rx, ended_rx).await;
        on_end();
    });
    Ok((result, handle))
}

fn spawn_thread(
    name: &str,
    body: impl FnOnce() + Send + 'static,
) -> Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(body)
        .map_err(|e| Error::new(ErrorKind::Io, format!("could not start {name}: {e}")))
}

struct Run {
    shared: Arc<Shared>,
    outbox: Outbox,
    connect: DialConfig,
    origin: moq_net::origin::Producer,
    subscribed: moq_net::origin::Producer,
    connection: Option<moq_tokio::Connection>,
    route: moq_net::origin::Route,
    threads: Vec<std::thread::JoinHandle<()>>,
    tasks: tokio::task::JoinSet<()>,
    input: std_mpsc::Sender<InputMsg>,
    viewers: Viewers,
}

impl Run {
    async fn run(
        mut self,
        mut control: mpsc::UnboundedReceiver<Control>,
        mut ended: mpsc::UnboundedReceiver<(ScreenEndReason, String)>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut down_since: Option<Instant> = None;
        let mut announced = self.viewers.consumer.announced();
        let mut stopped: Option<tokio::sync::oneshot::Sender<()>> = None;
        let (reason, message) = loop {
            tokio::select! {
                message = control.recv() => match message {
                    Some(Control::Relay(relay)) => self.rotate(relay).await,
                    Some(Control::Viewers(set)) => self.viewers.set(set),
                    Some(Control::Stop(done)) => {
                        stopped = Some(done);
                        break (ScreenEndReason::Stopped, String::new());
                    }
                    None => break (ScreenEndReason::Stopped, String::new()),
                },
                Some((reason, message)) = ended.recv() => break (reason, message),
                event = announced.next() => {
                    if let Some(moq_net::announce::Event::Present(announce)) = event
                        && !self.viewers.allowed_path(announce.prefix.as_str())
                    {
                        self.shared.ignored_broadcasts.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ = tick.tick() => {
                    self.viewers.expire();
                    let _ = self.input.send(InputMsg::Tick);
                    if self.connection.as_ref().is_some_and(|c| c.connected()) {
                        down_since = None;
                    } else if down_since.get_or_insert_with(Instant::now).elapsed() >= RELAY_GRACE {
                        break (ScreenEndReason::RelayFailed, "the relay stayed unreachable for 30 s".to_string());
                    }
                }
            }
        };
        self.finish().await;
        let message = (!message.is_empty()).then_some(message);
        if reason != ScreenEndReason::Stopped {
            tracing::warn!(stream = %self.shared.id, ?reason, "a screen stream ended: {}", message.as_deref().unwrap_or_default());
        }
        self.outbox.screen_ended(ScreenEnded {
            stream_id: self.shared.id.clone(),
            reason,
            message,
        });
        if let Some(done) = stopped {
            let _ = done.send(());
        }
    }

    /// Fresh credentials: a new session alongside the old, then the old one closes. Every
    /// active layer starts again with an IDR.
    async fn rotate(&mut self, relay: RelayCredentials) {
        match dial(&self.connect, &relay, &self.origin, self.subscribed.clone()).await {
            Ok(connection) => {
                let old = self.connection.replace(connection);
                for layer in &self.shared.layers {
                    lock(&layer.keyframes).request();
                }
                if let Some(old) = old {
                    tokio::spawn(async move {
                        let _ = old.close().await;
                    });
                }
            }
            Err(err) => {
                tracing::warn!(stream = %self.shared.id, "the relay rotation failed: {err}")
            }
        }
    }

    async fn finish(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.wake_capture();
        for layer in &self.shared.layers {
            layer.mailbox.wake();
        }
        let _ = self.input.send(InputMsg::Stop);
        self.tasks.abort_all();
        self.viewers.following.clear();
        let threads = std::mem::take(&mut self.threads);
        let _ = tokio::task::spawn_blocking(move || {
            for thread in threads {
                let _ = thread.join();
            }
        })
        .await;
        self.route.withdraw();
        self.route.broadcast().close();
        if let Some(connection) = self.connection.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), connection.close()).await;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Threads

/// Captures while anyone watches: on damage, paced to `maxFps`, and once a second without it.
fn capture_loop(
    shared: &Shared,
    source: &mut dyn super::platform::Source,
    first: Option<Captured>,
) {
    let interval = Duration::from_secs_f64(1.0 / f64::from(shared.max_fps));
    let mut last: Option<(Instant, Frame)> = None;
    let mut first = first;
    let mut was_watched = false;
    while !shared.stopping() {
        // A snapshot takes a frame now, watched or not.
        let snapshot = shared.snapshot_wanted.swap(false, Ordering::Relaxed);
        if !shared.watched() && !snapshot {
            was_watched = false;
            let guard = lock(&shared.demand.0);
            let _ = shared
                .demand
                .1
                .wait_timeout(guard, Duration::from_millis(100));
            continue;
        }
        // A layer that just started needs a whole frame now.
        let force = !was_watched || first.is_some() || snapshot;
        was_watched = shared.watched();
        if let Some((at, _)) = &last {
            let since = at.elapsed();
            if since < interval {
                std::thread::sleep(interval - since);
            }
        }
        let idle = last.as_ref().map_or(Duration::ZERO, |(at, _)| at.elapsed());
        let wait = REPEAT.saturating_sub(idle).min(Duration::from_millis(100));
        let captured = match first.take() {
            Some(first) => Ok(Some(first)),
            None => source.next(wait, force),
        };
        let frame = match captured {
            Ok(Some(c)) => {
                let mut samples = lock(&shared.samples);
                samples.capture.push(c.capture_ms);
                samples.convert.push(c.convert_ms);
                drop(samples);
                let (w, h) = source.size();
                shared.width.store(w, Ordering::Relaxed);
                shared.height.store(h, Ordering::Relaxed);
                Frame {
                    frame: c.frame,
                    damage: Arc::new(c.damage),
                    timestamp_us: c.timestamp_us,
                }
            }
            Ok(None) => match &last {
                // Nothing changed for a second: the same picture again, a tiny P-frame.
                Some((at, frame)) if at.elapsed() >= REPEAT => Frame {
                    frame: frame.frame.clone(),
                    damage: Arc::new(Vec::new()),
                    timestamp_us: mono_us(),
                },
                _ => continue,
            },
            Err(err) => {
                let reason = if super::is_source_gone(&err) {
                    super::SOURCE_GONE
                } else {
                    ScreenEndReason::Error
                };
                shared.end(reason, err.message);
                return;
            }
        };
        for layer in &shared.layers {
            if layer.active.load(Ordering::Relaxed) {
                layer.mailbox.put(frame.clone());
            }
        }
        *lock(&shared.latest) = Some(frame.clone());
        shared.latest_ready.notify_all();
        last = Some((Instant::now(), frame));
    }
}

fn new_encoder(spec: &LayerSpec, bitrate: u32) -> Result<Box<dyn VideoEncoder>> {
    super::new_encoder(spec.width, spec.height, spec.fps, bitrate)
}

/// Scales, encodes, seals and publishes one layer, newest frame first, paced to its rate.
fn encode_loop(shared: &Shared, layer: &Layer) {
    let interval = Duration::from_secs_f64(1.0 / f64::from(layer.spec.fps));
    let mut encoder: Option<Box<dyn VideoEncoder>> = None;
    let mut sealer = Sealer::now(&shared.media_key, &shared.sender, &layer.name);
    let mut group: Option<moq_net::group::Producer> = None;
    let (mut scaled, mut scratch) = (I420::default(), I420::default());
    let mut last_encode: Option<Instant> = None;
    let mut bitrate = 0;
    while !shared.stopping() {
        if !layer.active.load(Ordering::Relaxed) {
            if encoder.take().is_some() {
                // Ends the open group; the next start is a new encoder and an IDR.
                if let Some(group) = group.take() {
                    let _ = group.finish();
                }
                lock(&layer.keyframes).reset();
            }
            let _ = layer.mailbox.take(Duration::from_millis(100));
            continue;
        }
        if let Some(at) = last_encode {
            let since = at.elapsed();
            if since < interval {
                std::thread::sleep(interval - since);
            }
        }
        let Some(frame) = layer.mailbox.take(Duration::from_millis(100)) else {
            continue;
        };
        let target = layer.target.load(Ordering::Relaxed);
        let encoder = match &mut encoder {
            Some(encoder) => encoder,
            None => match new_encoder(&layer.spec, target) {
                Ok(new) => {
                    bitrate = target;
                    encoder.insert(new)
                }
                Err(err) => {
                    shared.end(ScreenEndReason::Error, err.message);
                    return;
                }
            },
        };
        if target != bitrate {
            encoder.set_bitrate(target);
            bitrate = target;
        }
        let started = Instant::now();
        last_encode = Some(started);
        let (w, h) = (layer.spec.width as usize, layer.spec.height as usize);
        let picture: &I420 = if (frame.frame.width, frame.frame.height) == (w, h) {
            &frame.frame
        } else {
            // A source size that is not the ladder's (it changed) is fitted into it.
            scale(&frame.frame, w, h, &mut scaled, &mut scratch);
            &scaled
        };
        let damage = scale_damage(&frame.damage, frame.frame.width, frame.frame.height, w, h);
        if let Some(why) = lock(&layer.keyframes).next_idr(super::mono_us() / 1000) {
            encoder.force_idr(why);
        }
        let unit = match encoder.encode(picture, &damage, frame.timestamp_us) {
            Ok(Some(unit)) => unit,
            Ok(None) => continue,
            Err(err) => {
                shared.end(ScreenEndReason::Error, err.message);
                return;
            }
        };
        let encode_ms = started.elapsed().as_secs_f32() * 1000.0;
        if let Err(err) = publish_unit(layer, &mut group, &mut sealer, frame.timestamp_us, &unit) {
            tracing::debug!(layer = %layer.name, "a frame was not published: {err}");
            continue;
        }
        let publish_ms = (mono_us().saturating_sub(frame.timestamp_us)) as f32 / 1000.0;
        let mut samples = lock(&shared.samples);
        samples.encode.push(encode_ms);
        samples.publish.push(publish_ms);
        drop(samples);
        layer.frames.fetch_add(1, Ordering::Relaxed);
        layer
            .bytes
            .fetch_add(unit.data.len() as u64, Ordering::Relaxed);
    }
}

/// Damage rects in a layer's pixels, rounded outwards.
fn scale_damage(damage: &[Damage], sw: usize, sh: usize, w: usize, h: usize) -> Vec<Damage> {
    if (sw, sh) == (w, h) {
        return damage.to_vec();
    }
    let (sx, sy) = (w as f64 / sw as f64, h as f64 / sh as f64);
    damage
        .iter()
        .map(|d| {
            let x0 = (f64::from(d.x) * sx).floor() as u32;
            let y0 = (f64::from(d.y) * sy).floor() as u32;
            let x1 = (f64::from(d.x + d.width) * sx).ceil().min(w as f64) as u32;
            let y1 = (f64::from(d.y + d.height) * sy).ceil().min(h as f64) as u32;
            Damage {
                x: x0,
                y: y0,
                width: x1.saturating_sub(x0),
                height: y1.saturating_sub(y0),
            }
        })
        .collect()
}

fn timestamp(us: u64) -> Result<moq_net::Timestamp> {
    moq_net::Timestamp::from_micros(us).map_err(|e| Error::new(ErrorKind::Io, e.to_string()))
}

fn moq_err(err: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Io, err.to_string())
}

fn publish_unit(
    layer: &Layer,
    group: &mut Option<moq_net::group::Producer>,
    sealer: &mut Sealer,
    timestamp_us: u64,
    unit: &AccessUnit,
) -> Result<()> {
    if unit.idr {
        let mut codec = lock(&layer.codec);
        if codec.is_none() {
            *codec = codec_string(&unit.data);
        }
    }
    let object = sealer.object(timestamp_us, &unit.data);
    let frame = moq_net::frame::Frame::new(timestamp(timestamp_us)?, object);
    match group {
        Some(open) if !unit.idr => open.write_frame(frame).map_err(moq_err),
        _ => {
            if let Some(previous) = group.take() {
                let _ = previous.finish();
            }
            *group = Some(layer.track.append_group(frame).map_err(moq_err)?);
            Ok(())
        }
    }
}

/// Writes one object as a group of its own.
fn publish_one(
    track: &moq_net::track::Producer,
    sealer: &mut Sealer,
    timestamp_us: u64,
    plain: &[u8],
) -> Result<()> {
    let object = sealer.object(timestamp_us, plain);
    let group = track
        .append_group(moq_net::frame::Frame::new(timestamp(timestamp_us)?, object))
        .map_err(moq_err)?;
    group.finish().map_err(moq_err)?;
    Ok(())
}

/// Frames of 10 ms in one `audio` group: a new group every 50 ms (screens.md, Host broadcast).
const AUDIO_GROUP_FRAMES: usize = 5;

/// The `audio` track: Opus packets, sealed, [`AUDIO_GROUP_FRAMES`] to a group.
struct AudioTrack {
    track: moq_net::track::Producer,
    sealer: Sealer,
    group: Option<moq_net::group::Producer>,
    in_group: usize,
}

impl AudioTrack {
    fn new(track: moq_net::track::Producer, media_key: &[u8; 32], sender: &str) -> Self {
        Self {
            track,
            sealer: Sealer::now(media_key, sender, "audio"),
            group: None,
            in_group: 0,
        }
    }

    fn publish(&mut self, timestamp_us: u64, packet: &[u8]) -> Result<()> {
        let object = self.sealer.object(timestamp_us, packet);
        let frame = moq_net::frame::Frame::new(timestamp(timestamp_us)?, object);
        match &mut self.group {
            Some(open) => open.write_frame(frame).map_err(moq_err)?,
            None => {
                self.group = Some(self.track.append_group(frame).map_err(moq_err)?);
                self.in_group = 0;
            }
        }
        self.in_group += 1;
        if self.in_group == AUDIO_GROUP_FRAMES {
            self.pause();
        }
        Ok(())
    }

    /// Closes the open group, when the audio pauses or nobody listens.
    fn pause(&mut self) {
        if let Some(group) = self.group.take() {
            let _ = group.finish();
        }
    }
}

/// Reads the audio source all along, so it never backs up, and encodes and publishes it while
/// anyone listens. Losing the source or the encoder stops the audio, not the stream.
fn audio_loop(
    shared: &Shared,
    mut source: Box<dyn AudioSource>,
    mut encoder: Box<dyn AudioEncoder>,
    mut track: AudioTrack,
) {
    let mut pcm = vec![0.0; AUDIO_FRAME_SAMPLES];
    let mut packet = Vec::new();
    while !shared.stopping() {
        let at = match source.read(&mut pcm, Duration::from_millis(100)) {
            Ok(Some(at)) => at,
            Ok(None) => {
                track.pause();
                continue;
            }
            Err(err) => {
                tracing::warn!(stream = %shared.id, "screen audio stopped: {}", err.message);
                break;
            }
        };
        let dropped = source.take_dropped();
        if dropped > 0 {
            tracing::debug!(stream = %shared.id, dropped, "screen audio fell behind");
        }
        if !shared.audio_active.load(Ordering::Relaxed) {
            track.pause();
            continue;
        }
        packet.clear();
        if let Err(err) = encoder.encode(&pcm, &mut packet) {
            tracing::warn!(stream = %shared.id, "screen audio stopped: {}", err.message);
            break;
        }
        if let Err(err) = track.publish(at, &packet) {
            tracing::debug!(stream = %shared.id, "an audio frame was not published: {}", err.message);
        }
    }
    track.pause();
}

/// Publishes the cursor while anyone watches: its state on change (at most 240 Hz) and every
/// second, its shapes when one is new and every 2 s.
fn cursor_loop(
    shared: &Shared,
    mut pointer: Box<dyn Pointer>,
    track: moq_net::track::Producer,
    shapes_track: moq_net::track::Producer,
) {
    let mut sealer = Sealer::now(&shared.media_key, &shared.sender, "cursor");
    let mut shapes_sealer = Sealer::now(&shared.media_key, &shared.sender, "cursor.shapes");
    let mut shapes: VecDeque<CursorShape> = VecDeque::new();
    let mut last: Option<(CursorState, Instant)> = None;
    let mut shapes_at: Option<Instant> = None;
    while !shared.stopping() {
        if !shared.watched() {
            last = None;
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let started = Instant::now();
        let quiet = unix_ms().saturating_sub(shared.last_input_ms.load(Ordering::Relaxed)) > 250;
        let sample = match pointer.sample(quiet) {
            Ok(sample) => sample,
            Err(err) => {
                let reason = if super::is_source_gone(&err) {
                    super::SOURCE_GONE
                } else {
                    ScreenEndReason::Error
                };
                shared.end(reason, err.message);
                return;
            }
        };
        let new = pointer.take_new_shapes();
        let fresh = !new.is_empty();
        for shape in new {
            shapes.retain(|s| s.id != shape.id);
            shapes.push_front(shape);
            shapes.truncate(MAX_SHAPES);
        }
        // The shape in use goes first, so a group cut short still has it.
        if let Some(i) = shapes.iter().position(|s| s.id == sample.shape_id)
            && i != 0
            && let Some(current) = shapes.remove(i)
        {
            shapes.push_front(current);
        }
        if fresh || shapes_at.is_none_or(|at| at.elapsed() >= Duration::from_secs(2)) {
            shapes_at = Some(Instant::now());
            if !shapes.is_empty() {
                let now = mono_us();
                let result = (|| -> Result<()> {
                    let mut objects = shapes.iter();
                    let first = objects.next().map(CursorShape::encode).unwrap_or_default();
                    let object = shapes_sealer.object(now, &first);
                    let mut group = shapes_track
                        .append_group(moq_net::frame::Frame::new(timestamp(now)?, object))
                        .map_err(moq_err)?;
                    for shape in objects {
                        let object = shapes_sealer.object(now, &shape.encode());
                        group
                            .write_frame(moq_net::frame::Frame::new(timestamp(now)?, object))
                            .map_err(moq_err)?;
                    }
                    group.finish().map_err(moq_err)?;
                    Ok(())
                })();
                if let Err(err) = result {
                    tracing::debug!("cursor shapes were not published: {err}");
                }
            }
        }
        let (w, h) = (
            shared.width.load(Ordering::Relaxed).max(2),
            shared.height.load(Ordering::Relaxed).max(2),
        );
        let norm = |v: i32, size: u32| {
            let span = i64::from(size - 1);
            ((i64::from(v.clamp(0, size as i32 - 1)) * 65535 + span / 2) / span) as u16
        };
        let inside = (0..w as i32).contains(&sample.x) && (0..h as i32).contains(&sample.y);
        let state = CursorState {
            x: norm(sample.x, w),
            y: norm(sample.y, h),
            visible: !sample.hidden && inside,
            shape_id: sample.shape_id,
            captured: sample.hidden || sample.grabbed,
        };
        let due = match &last {
            None => true,
            Some((previous, at)) => *previous != state || at.elapsed() >= Duration::from_secs(1),
        };
        if due {
            match publish_one(&track, &mut sealer, mono_us(), &state.encode()) {
                Ok(()) => last = Some((state, Instant::now())),
                Err(err) => tracing::debug!("the cursor was not published: {err}"),
            }
        }
        if let Some(left) = CURSOR_PERIOD.checked_sub(started.elapsed()) {
            std::thread::sleep(left);
        }
    }
}

enum InputMsg {
    Viewers(Vec<ScreenViewer>),
    /// The start of a `screen.act`.
    AgentStart,
    /// An event of `screen.act`'s agent.
    Agent(InputEvent),
    /// The end of a `screen.act`: everything before it is applied.
    AgentDone {
        release: bool,
        done: tokio::sync::oneshot::Sender<()>,
    },
    Input {
        viewer: ViewerId,
        counter: u64,
        payload: Vec<u8>,
    },
    Tick,
    Stop,
}

/// Applies input in arrival order; releases what silent or departed viewers hold.
fn input_loop(
    shared: &Shared,
    mut controls: Option<Box<dyn Controls>>,
    messages: std_mpsc::Receiver<InputMsg>,
) {
    struct Ignore;
    impl super::input::InputSink for Ignore {
        fn move_abs(&mut self, _: u16, _: u16) {}
        fn move_rel(&mut self, _: i16, _: i16) {}
        fn button(&mut self, _: u8, _: bool) {}
        fn wheel(&mut self, _: i32, _: i32) {}
        fn key(&mut self, _: u16, _: bool) {}
        fn text(&mut self, _: &str) {}
        fn gamepad(&mut self, _: &super::wire::Gamepad) {}
    }
    let mut state = InputState::default();
    let mut size = (0, 0);
    loop {
        let message = messages.recv_timeout(Duration::from_millis(250));
        let now = unix_ms();
        let mut ignore = Ignore;
        let sink: &mut dyn super::input::InputSink = match controls.as_mut() {
            Some(controls) => {
                let current = (
                    shared.width.load(Ordering::Relaxed),
                    shared.height.load(Ordering::Relaxed),
                );
                if current != size {
                    size = current;
                    controls.set_size(current.0, current.1);
                }
                controls.as_mut()
            }
            None => &mut ignore,
        };
        match message {
            Ok(InputMsg::Viewers(set)) => state.set_viewers(&set, now, sink),
            Ok(InputMsg::Input {
                viewer,
                counter,
                payload,
            }) => match state.accept(&viewer, counter, &payload, now, sink) {
                Ok(()) => shared.last_input_ms.store(now, Ordering::Relaxed),
                Err(Dropped::NotAllowed) => {}
                Err(Dropped::Replayed | Dropped::Malformed) => {
                    shared.dropped_objects.fetch_add(1, Ordering::Relaxed);
                }
            },
            Ok(InputMsg::AgentStart) => {
                if let Some(c) = controls.as_mut() {
                    c.focus();
                }
            }
            Ok(InputMsg::Agent(event)) => {
                state.agent(event, sink);
                shared.last_input_ms.store(now, Ordering::Relaxed);
            }
            Ok(InputMsg::AgentDone { release, done }) => {
                if release {
                    state.release_agent(sink);
                }
                if let Some(c) = controls.as_mut() {
                    let _ = c.flush();
                }
                let _ = done.send(());
            }
            Ok(InputMsg::Tick) | Err(std_mpsc::RecvTimeoutError::Timeout) => state.tick(now, sink),
            Ok(InputMsg::Stop) | Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                state.release_all(sink);
                if let Some(controls) = controls.as_mut() {
                    let _ = controls.flush();
                }
                return;
            }
        }
        if let Some(c) = controls.as_mut()
            && let Err(err) = c.flush()
        {
            let reason = if super::is_source_gone(&err) {
                super::SOURCE_GONE
            } else {
                ScreenEndReason::Error
            };
            shared.end(reason, err.message);
            controls = None;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tasks

/// Follows whether the relay forwards a subscription for a layer.
async fn watch_demand(shared: Arc<Shared>, layer: Arc<Layer>) {
    let mut demand = layer.track.demand();
    while let Ok(wanted) = demand.wanted_changed().await {
        if wanted && !layer.active.swap(true, Ordering::Relaxed) {
            lock(&layer.keyframes).reset();
        }
        if !wanted {
            layer.active.store(false, Ordering::Relaxed);
        }
        shared.wake_capture();
        layer.mailbox.wake();
    }
}

/// Follows whether the relay forwards a subscription to `audio`.
async fn watch_audio_demand(shared: Arc<Shared>, track: moq_net::track::Producer) {
    let mut demand = track.demand();
    while let Ok(wanted) = demand.wanted_changed().await {
        shared.audio_active.store(wanted, Ordering::Relaxed);
    }
}

/// A new subscriber asks for a fresh group: an IDR, within the 250 ms limit.
async fn watch_refresh(layer: Arc<Layer>) {
    let demand = layer.track.demand();
    while demand.refresh().await.is_ok() {
        lock(&layer.keyframes).request();
        tokio::time::sleep(Duration::from_millis(super::rate::IDR_GAP_MS)).await;
    }
}

/// The catalog JSON (screens.md, Catalog).
fn catalog_json(shared: &Shared) -> Result<Vec<u8>> {
    let mut catalog = hang::catalog::Catalog::<()>::default();
    for layer in &shared.layers {
        let spec = &layer.spec;
        let codec = lock(&layer.codec).clone().unwrap_or_else(|| {
            format!(
                "avc3.42c0{:02x}",
                level_for(spec.width, spec.height, spec.fps)
            )
        });
        let codec: hang::catalog::VideoCodec = codec
            .parse()
            .map_err(|e| Error::new(ErrorKind::Io, format!("codec {codec}: {e:?}")))?;
        let mut config = hang::catalog::VideoConfig::new(codec);
        config.coded_width = Some(spec.width);
        config.coded_height = Some(spec.height);
        config.bitrate = Some(u64::from(layer.target.load(Ordering::Relaxed)));
        config.framerate = Some(f64::from(spec.fps));
        config.container = hang::catalog::Container::Legacy;
        catalog
            .video
            .insert(&layer.name, config)
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
    }
    if shared.audio {
        let mut config = hang::catalog::AudioConfig::new(
            hang::catalog::AudioCodec::Opus,
            super::audio::RATE as u32,
            super::audio::CHANNELS as u32,
        );
        config.bitrate = Some(128_000);
        config.container = hang::catalog::Container::Legacy;
        catalog
            .audio
            .insert("audio", config)
            .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
    }
    let json = catalog
        .to_json()
        .map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
    let mut value: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
    for section in ["video", "audio"] {
        if let Some(renditions) = value[section]["renditions"].as_object_mut() {
            for rendition in renditions.values_mut() {
                rendition["encryption"] = super::seal::SCHEME.into();
            }
        }
    }
    value["happyStream"] = 1.into();
    serde_json::to_vec(&value).map_err(|e| Error::new(ErrorKind::Io, e.to_string()))
}

/// The catalog, restated every second, at once when it changes or a new subscriber asks.
async fn publish_catalog(shared: Arc<Shared>, track: moq_net::track::Producer) {
    let demand = track.demand();
    let mut last: Option<Vec<u8>> = None;
    let mut restated = Instant::now();
    loop {
        let json = match catalog_json(&shared) {
            Ok(json) => json,
            Err(err) => {
                shared.end(ScreenEndReason::Error, err.message);
                return;
            }
        };
        if last.as_ref() != Some(&json) || restated.elapsed() >= Duration::from_secs(1) {
            let ms = mono_us() / 1000;
            let frame = moq_net::Timestamp::from_millis(ms)
                .map(|ts| moq_net::frame::Frame::new(ts, json.clone()));
            if let Ok(frame) = frame
                && let Ok(group) = track.append_group(frame)
            {
                let _ = group.finish();
            }
            last = Some(json);
            restated = Instant::now();
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            asked = demand.refresh() => {
                if asked.is_err() {
                    return;
                }
                restated = Instant::now() - Duration::from_secs(2);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Once a second: the `stats` track. Every 10 s: `screen.stats`.
async fn publish_stats(shared: Arc<Shared>, track: moq_net::track::Producer, outbox: Outbox) {
    let mut sealer = Sealer::now(&shared.media_key, &shared.sender, "stats");
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut window = Samples::default();
    let mut layer_totals: Vec<(u32, u64, u32)> = vec![(0, 0, 0); shared.layers.len()];
    let mut seconds = 0u32;
    tick.tick().await;
    loop {
        tick.tick().await;
        let mut samples = std::mem::take(&mut *lock(&shared.samples));
        let now = unix_ms();
        let layers: Vec<LayerStats> = shared
            .layers
            .iter()
            .zip(layer_totals.iter_mut())
            .map(|(layer, total)| {
                let frames = layer.frames.swap(0, Ordering::Relaxed);
                let bytes = layer.bytes.swap(0, Ordering::Relaxed);
                let idrs = lock(&layer.keyframes).take_count();
                total.0 += frames;
                total.1 += bytes;
                total.2 += idrs;
                LayerStats {
                    layer: layer.spec.index,
                    width: layer.spec.width,
                    height: layer.spec.height,
                    active: layer.active.load(Ordering::Relaxed),
                    fps: frames as f32,
                    kbps: (bytes * 8 / 1000) as u32,
                    target_kbps: layer.target.load(Ordering::Relaxed) / 1000,
                    idrs,
                    viewers: lock(&layer.bitrate).viewers(now),
                }
            })
            .collect();
        let stats = HostStats {
            capture_ms: percentiles(&mut samples.capture),
            convert_ms: percentiles(&mut samples.convert),
            encode_ms: percentiles(&mut samples.encode),
            publish_ms: percentiles(&mut samples.publish),
            layers: layers.clone(),
            viewers: shared.viewers.load(Ordering::Relaxed),
        };
        if shared.watched()
            && let Ok(json) = serde_json::to_vec(&stats)
            && let Err(err) = publish_one(&track, &mut sealer, mono_us(), &json)
        {
            tracing::debug!("stats were not published: {err}");
        }
        window.capture.append(&mut samples.capture);
        window.convert.append(&mut samples.convert);
        window.encode.append(&mut samples.encode);
        window.publish.append(&mut samples.publish);
        seconds += 1;
        if seconds == 10 {
            let layers = layers
                .into_iter()
                .zip(layer_totals.iter())
                .map(|(mut layer, total)| {
                    layer.fps = total.0 as f32 / 10.0;
                    layer.kbps = (total.1 * 8 / 10_000) as u32;
                    layer.idrs = total.2;
                    layer
                })
                .collect();
            outbox.screen_stats(ScreenStats {
                stream_id: shared.id.clone(),
                interval_ms: 10_000,
                capture_ms: percentiles(&mut window.capture),
                convert_ms: percentiles(&mut window.convert),
                encode_ms: percentiles(&mut window.encode),
                publish_ms: percentiles(&mut window.publish),
                layers,
                viewers: shared.viewers.load(Ordering::Relaxed),
                ignored_broadcasts: shared.ignored_broadcasts.swap(0, Ordering::Relaxed),
                dropped_objects: shared.dropped_objects.swap(0, Ordering::Relaxed),
                audio: shared.audio,
            });
            window = Samples::default();
            layer_totals.fill((0, 0, 0));
            seconds = 0;
        }
    }
}

/// Once a second, each layer's AIMD step.
async fn step_bitrates(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let now = unix_ms();
        for layer in &shared.layers {
            if let Some(target) = lock(&layer.bitrate).step(now) {
                layer.target.store(target, Ordering::Relaxed);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Viewers

/// The allow-list and the viewer broadcasts followed for it.
struct Viewers {
    shared: Arc<Shared>,
    consumer: moq_net::origin::Consumer,
    input: std_mpsc::Sender<InputMsg>,
    pong: Arc<Mutex<(moq_net::track::Producer, Sealer)>>,
    /// Each viewer followed: its entry, and the task reading its broadcast.
    following: HashMap<ViewerId, (ScreenViewer, tokio::task::AbortHandle)>,
}

impl Drop for Viewers {
    fn drop(&mut self) {
        for (_, task) in self.following.values() {
            task.abort();
        }
    }
}

impl Viewers {
    fn allowed_path(&self, path: &str) -> bool {
        ViewerId::try_from(path.trim_start_matches('/'))
            .is_ok_and(|id| self.following.contains_key(&id))
    }

    fn set(&mut self, set: Vec<ScreenViewer>) {
        let now = unix_ms();
        let set: Vec<ScreenViewer> = set.into_iter().filter(|v| v.expires_at > now).collect();
        let keep: HashMap<&ViewerId, &ScreenViewer> =
            set.iter().map(|v| (&v.viewer_id, v)).collect();
        self.following.retain(|id, (_, task)| {
            let stays = keep.contains_key(id);
            if !stays {
                task.abort();
            }
            stays
        });
        for viewer in &set {
            match self.following.get_mut(&viewer.viewer_id) {
                Some((entry, task)) if entry.control == viewer.control => {
                    *entry = viewer.clone();
                    let _ = task;
                }
                existing => {
                    if let Some((_, task)) = existing {
                        task.abort();
                    }
                    let task = tokio::spawn(follow_viewer(
                        self.shared.clone(),
                        self.consumer.clone(),
                        viewer.clone(),
                        self.input.clone(),
                        self.pong.clone(),
                    ))
                    .abort_handle();
                    self.following
                        .insert(viewer.viewer_id.clone(), (viewer.clone(), task));
                }
            }
        }
        self.shared
            .viewers
            .store(self.following.len() as u32, Ordering::Relaxed);
        let _ = self.input.send(InputMsg::Viewers(set));
    }

    /// Drops viewers past their expiry.
    fn expire(&mut self) {
        let now = unix_ms();
        if self.following.values().any(|(v, _)| v.expires_at <= now) {
            let set = self.following.values().map(|(v, _)| v.clone()).collect();
            self.set(set);
        }
    }
}

/// Follows one allow-listed viewer's broadcast: its input (when it controls), feedback and
/// pings, across every broadcast that serves its path.
async fn follow_viewer(
    shared: Arc<Shared>,
    consumer: moq_net::origin::Consumer,
    viewer: ScreenViewer,
    input: std_mpsc::Sender<InputMsg>,
    pong: Arc<Mutex<(moq_net::track::Producer, Sealer)>>,
) {
    let id = viewer.viewer_id.clone();
    let Ok(mut following) = consumer.follow(id.as_str(), None) else {
        return;
    };
    while let Ok(Some(broadcast)) = following.available().await {
        let mut readers = tokio::task::JoinSet::new();
        if viewer.control {
            let key = input_key(&shared.control_key, id.as_str());
            let opener = Opener::new(&key, id.as_str(), "input");
            let (input, id) = (input.clone(), id.clone());
            let shared = shared.clone();
            readers.spawn(read_track(
                broadcast.clone(),
                "input",
                opener,
                move |_, counter, plain| {
                    if input
                        .send(InputMsg::Input {
                            viewer: id.clone(),
                            counter,
                            payload: plain,
                        })
                        .is_err()
                    {
                        shared.dropped_objects.fetch_add(1, Ordering::Relaxed);
                    }
                },
            ));
        }
        {
            let opener = Opener::new(&shared.media_key, id.as_str(), "feedback");
            let (shared, id) = (shared.clone(), id.clone());
            readers.spawn(read_track(
                broadcast.clone(),
                "feedback",
                opener,
                move |_, _, plain| match serde_json::from_slice::<Feedback>(&plain) {
                    Ok(feedback) => on_feedback(&shared, &id, feedback),
                    Err(_) => {
                        shared.dropped_objects.fetch_add(1, Ordering::Relaxed);
                    }
                },
            ));
        }
        {
            let opener = Opener::new(&shared.media_key, id.as_str(), "ping");
            let (shared, id, pong) = (shared.clone(), id.clone(), pong.clone());
            readers.spawn(read_track(
                broadcast.clone(),
                "ping",
                opener,
                move |_, _, plain| {
                    let host_recv = mono_us();
                    let Some(viewer_t0) = decode_ping(&plain) else {
                        shared.dropped_objects.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    let mut pong = lock(&pong);
                    let host_send = mono_us();
                    let answer = Pong {
                        viewer: id.bytes(),
                        viewer_t0,
                        host_recv,
                        host_send,
                    };
                    let (track, sealer) = &mut *pong;
                    if let Err(err) = publish_one(track, sealer, host_send, &answer.encode()) {
                        tracing::debug!("a pong was not published: {err}");
                    }
                },
            ));
        }
        // Until another publisher takes the path over or it goes away.
        let next = following.available().await;
        readers.abort_all();
        match next {
            Ok(Some(_)) | Ok(None) => continue,
            Err(_) => return,
        }
    }
}

fn on_feedback(shared: &Shared, viewer: &ViewerId, feedback: Feedback) {
    let now = unix_ms();
    match feedback {
        Feedback::Idr { layer, .. } => {
            if let Some(layer) = shared.layers.iter().find(|l| l.spec.index == layer) {
                lock(&layer.keyframes).request();
            }
        }
        Feedback::Report(report) => {
            if let Some(layer) = shared.layers.iter().find(|l| l.spec.index == report.layer) {
                lock(&layer.bitrate).report(viewer, report, now);
            }
        }
    }
}

/// Reads every group of a viewer track from the live edge on, one object each, and hands each
/// object that opens to `each` with its timestamp and counter. Objects that do not open are
/// counted and dropped.
async fn read_track(
    broadcast: moq_net::broadcast::Consumer,
    name: &'static str,
    opener: Opener,
    mut each: impl FnMut(u64, u64, Vec<u8>) + Send + 'static,
) {
    let Ok(track) = broadcast.track(name) else {
        return;
    };
    let subscription =
        moq_net::track::Subscription::default().with_ranges([moq_net::track::Range::from(
            moq_net::track::Start::Live {
                min: Some(Duration::ZERO),
                max: None,
            },
        )]);
    let Ok(mut subscriber) = track.subscribe(subscription).await else {
        return;
    };
    while let Ok(Some(mut group)) = subscriber.recv_group().await {
        while let Ok(Some(frame)) = group.read_frame().await {
            match opener.open_object(&frame.payload) {
                Some((timestamp, counter, plain)) => each(timestamp, counter, plain),
                None => tracing::debug!(track = name, "dropped an object that does not open"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn audio_goes_out_sealed_five_frames_to_a_group() {
        let origin = moq_tokio::origin::spawn();
        let route = origin
            .route("streams/pv1", moq_net::origin::RouteOptions::hidden())
            .unwrap();
        let producer = route
            .broadcast()
            .create_track("audio", hang::container::track_info(80))
            .unwrap();
        let mut subscriber =
            producer.subscribe(moq_net::track::Subscription::default().with_ranges([
                moq_net::track::Range::from(moq_net::track::Start::Live {
                    min: Some(Duration::ZERO),
                    max: None,
                }),
            ]));
        let key = [3u8; 32];
        let mut track = AudioTrack::new(producer, &key, "pv1");
        for i in 0..12u64 {
            track
                .publish(1_000_000 + i * 10_000, &[i as u8; 3])
                .unwrap();
        }
        track.pause();

        let opener = Opener::new(&key, "pv1", "audio");
        let mut groups = Vec::new();
        for _ in 0..3 {
            let mut group = subscriber.recv_group().await.unwrap().unwrap();
            let mut objects = Vec::new();
            while let Some(frame) = group.read_frame().await.unwrap() {
                let (at, _, plain) = opener.open_object(&frame.payload).unwrap();
                objects.push((at, plain[0]));
            }
            groups.push(objects);
        }
        // A live subscriber may see the newest group first.
        groups.sort();
        assert_eq!(
            groups.iter().map(Vec::len).collect::<Vec<_>>(),
            [5, 5, 2],
            "a new group every 50 ms, and a pause closes the last"
        );
        assert_eq!(groups[1][0], (1_050_000, 5));
        assert_eq!(groups[2][1], (1_110_000, 11));
    }

    #[test]
    fn ladders_follow_the_source() {
        let sizes = |l: &[LayerSpec]| -> Vec<(u8, u32, u32, u32)> {
            l.iter()
                .map(|s| (s.index, s.width, s.height, s.fps))
                .collect()
        };
        assert_eq!(
            sizes(&ladder(1920, 1080, 60, 1440)),
            [(0, 1920, 1080, 60), (1, 1280, 720, 60), (2, 854, 480, 30)]
        );
        assert_eq!(
            sizes(&ladder(3840, 2160, 60, 1440)),
            [(0, 2560, 1440, 60), (1, 1280, 720, 60), (2, 854, 480, 30)]
        );
        assert_eq!(
            sizes(&ladder(1280, 720, 30, 1440)),
            [(0, 1280, 720, 30), (2, 854, 480, 30)]
        );
        assert_eq!(
            sizes(&ladder(1920, 1080, 60, 720)),
            [(0, 1280, 720, 60), (2, 854, 480, 30)]
        );
        assert_eq!(sizes(&ladder(640, 480, 60, 1440)), [(0, 640, 480, 60)]);
        let top = ladder(2560, 1440, 60, 1440);
        assert_eq!(top[0].bitrate, 20_000_000);
        assert_eq!(ladder(1920, 1080, 60, 1440)[0].bitrate, 11_250_000);
        assert_eq!(ladder(640, 480, 30, 1440)[0].bitrate, 2_000_000);
    }

    #[test]
    fn mailboxes_keep_only_the_newest() {
        let mailbox = Mailbox::new();
        mailbox.put(1);
        mailbox.put(2);
        assert_eq!(mailbox.take(Duration::ZERO), Some(2));
        assert_eq!(mailbox.take(Duration::from_millis(1)), None);
    }

    #[test]
    fn percentiles_pick_ranks() {
        let mut values: Vec<f32> = (1..=100).map(|v| v as f32).collect();
        assert_eq!(
            percentiles(&mut values),
            Percentiles {
                p50: 51.0,
                p95: 95.0
            }
        );
        assert_eq!(percentiles(&mut []), Percentiles::default());
    }

    #[test]
    fn damage_scales_outwards() {
        let damage = [Damage {
            x: 1,
            y: 1,
            width: 3,
            height: 3,
        }];
        assert_eq!(
            scale_damage(&damage, 1920, 1080, 960, 540),
            [Damage {
                x: 0,
                y: 0,
                width: 2,
                height: 2
            }]
        );
        assert_eq!(scale_damage(&damage, 8, 8, 8, 8), damage);
    }

    #[test]
    fn relay_errors_never_carry_the_url() {
        let url = "https://relay.example.com/s3cr3t-token?x=1";
        let text = format!("connect to {url} failed, path /s3cr3t-token");
        let redacted = redact(&text, url);
        assert!(!redacted.contains("s3cr3t"), "{redacted}");
    }
}
