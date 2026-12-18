//! The macOS screen worker (screens.md, The host): ScreenCaptureKit, launching apps and CGEvent
//! input only work inside a logged-in user's GUI session, with the privacy permissions granted
//! to a stable identity. The supervisor is a LaunchDaemon in the System domain, so its screen
//! streams run in a second process of this binary, `happy-supervisor screen-agent`, started from
//! `Happy Supervisor.app` as a launchd job in the system account's GUI session (`gui/<uid>`).
//!
//! The daemon listens on a Unix socket; the worker dials it, and the daemon accepts it only
//! from the account's uid, from the bundle's executable, with the token the daemon put in the
//! job's environment. Every `screen.*` command is then forwarded, and the worker's events
//! (`screen.ended`, `screen.stats`) and permissions come back.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use ciborium::Value;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{
    Event, ScreenActParams, ScreenEndReason, ScreenEnded, ScreenId, ScreenInfo, ScreenRelayParams,
    ScreenSnapshotParams, ScreenStartParams, ScreenStats, ScreenStopParams, ScreenViewersParams,
};

use super::{Events, ScreenManager};

/// The launchd label of the worker job.
pub const LABEL: &str = "engineering.happy.supervisor.screen";
/// Where the installer puts the app bundle.
pub const BUNDLE: &str = "/Applications/Happy Supervisor.app";
/// The bundle's identifier, which its privacy permissions are granted to.
pub const BUNDLE_ID: &str = "engineering.happy.supervisor";
/// Overrides the worker's executable (tests, and a bundle installed elsewhere).
pub const EXE_ENV: &str = "HAPPY_SCREEN_WORKER_EXE";
/// The environment variable that carries the token to the worker.
const TOKEN_ENV: &str = "HAPPY_SCREEN_TOKEN";
/// Daemon and worker speak the same messages while this matches. A bundle with another is
/// replaced by the daemon's own binary; one with this one is kept, with its permissions.
pub const PROTOCOL: u32 = 1;
/// The most bytes of one message on the socket.
const MAX_MESSAGE: usize = 48 << 20;
/// How long a call waits for a worker to connect.
const CONNECT_WAIT: Duration = Duration::from_secs(15);
/// How often the daemon looks at who is logged in.
const SUPERVISE_EVERY: Duration = Duration::from_secs(5);

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------
// Messages

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "t")]
enum Msg {
    /// The worker's first message.
    Hello {
        token: String,
        protocol: u32,
        version: String,
    },
    Call {
        id: u64,
        call: Call,
    },
    Reply {
        id: u64,
        #[serde(default)]
        ok: Option<Value>,
        #[serde(default)]
        error: Option<(String, String)>,
    },
    /// What the worker can do now: its NodeInfo `screen`, sent on change.
    Info {
        info: ScreenInfo,
    },
    Ended {
        event: ScreenEnded,
    },
    Stats {
        event: Box<ScreenStats>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "op", content = "params")]
enum Call {
    Start(Box<ScreenStartParams>),
    Relay(ScreenRelayParams),
    Viewers(ScreenViewersParams),
    Stop(ScreenStopParams),
    Snapshot(ScreenSnapshotParams),
    Act(ScreenActParams),
}

impl Call {
    fn timeout(&self) -> Duration {
        match self {
            // A launch, its first window and the relay session.
            Call::Start(_) => Duration::from_secs(45),
            // At most 30 s of waits and the steps between them.
            Call::Act(_) => Duration::from_secs(45),
            _ => Duration::from_secs(15),
        }
    }
}

async fn write_msg(stream: &mut (impl tokio::io::AsyncWrite + Unpin), msg: &Msg) -> Result<()> {
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body)
        .map_err(|e| Error::new(ErrorKind::Io, format!("encoding a worker message: {e}")))?;
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    stream.write_all(&frame).await.map_err(io)
}

async fn read_msg(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<Option<Msg>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(io(e)),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(Error::new(ErrorKind::Io, "a worker message is too large"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(io)?;
    ciborium::from_reader(&body[..])
        .map(Some)
        .map_err(|e| Error::new(ErrorKind::Io, format!("a bad worker message: {e}")))
}

fn io(err: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, err.to_string())
}

fn to_wire(err: &Error) -> (String, String) {
    (err.kind.as_str().to_owned(), err.message.clone())
}

fn from_wire((kind, message): (String, String)) -> Error {
    Error::new(
        ErrorKind::from_name(&kind).unwrap_or(ErrorKind::Io),
        message,
    )
}

// ---------------------------------------------------------------------------------------------
// The daemon's side

/// Who the worker runs as, where it comes from and where it dials.
#[derive(Clone, Debug)]
pub struct Config {
    /// The account: the system account under a root daemon, else the supervisor's own user.
    pub user: String,
    pub uid: u32,
    /// The worker's executable, normally inside [`BUNDLE`].
    pub exe: PathBuf,
    /// A directory only the daemon may write, holding the socket and the job's plist.
    pub dir: PathBuf,
    /// The daemon's own binary, copied into the bundle when the bundle speaks another protocol.
    pub own_exe: Option<PathBuf>,
}

impl Config {
    /// The worker of a service: the system account when the daemon is root and system access is
    /// enabled, else the supervisor's own user. `Err` says why there is none.
    pub fn for_service(
        state_dir: &Path,
        identity: &crate::identity::Identity,
    ) -> std::result::Result<Config, String> {
        let root = nix::unistd::geteuid().is_root();
        let user = if root {
            identity
                .system()
                .map(|system| system.user().to_owned())
                .map_err(|_| {
                    "screen streams on macOS run as the system account, and system access is \
                     off: enable it (docs/policy.md, System access)"
                        .to_owned()
                })?
        } else {
            nix::unistd::User::from_uid(nix::unistd::geteuid())
                .ok()
                .flatten()
                .map(|u| u.name)
                .ok_or("the supervisor's user has no name")?
        };
        let account = nix::unistd::User::from_name(&user)
            .ok()
            .flatten()
            .ok_or_else(|| format!("the account {user} does not exist"))?;
        if account.uid.is_root() {
            return Err(
                "screen streams cannot run as root: system access runs as root here, \
                 so set it to the Mac's user (system enable --user <name>)"
                    .to_owned(),
            );
        }
        let in_bundle = |bundle: &Path| bundle.join("Contents/MacOS/happy-supervisor");
        let exe = match std::env::var_os(EXE_ENV) {
            Some(exe) => PathBuf::from(exe),
            // A user install puts the bundle in ~/Applications when it may not write
            // /Applications (install.sh).
            None if !root && !Path::new(BUNDLE).exists() => {
                in_bundle(&Path::new(&account.dir).join("Applications/Happy Supervisor.app"))
            }
            None => in_bundle(Path::new(BUNDLE)),
        };
        Ok(Config {
            user,
            uid: account.uid.as_raw(),
            exe,
            dir: state_dir.join("screen"),
            own_exe: std::env::current_exe().ok(),
        })
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("worker.sock")
    }

    fn plist(&self) -> PathBuf {
        self.dir.join(format!("{LABEL}.plist"))
    }

    fn log(&self) -> PathBuf {
        self.dir.join("worker.log")
    }
}

/// Who is logged in to the Mac's screen: the owner of `/dev/console`.
fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/dev/console").ok().map(|m| m.uid())
}

/// The worker's launchd job (a property list).
fn plist(config: &Config, token: &str) -> String {
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{exe}</string><string>screen-agent</string><string>--socket</string><string>{socket}</string></array>
  <key>EnvironmentVariables</key><dict><key>{TOKEN_ENV}</key><string>{token}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        exe = escape(&config.exe.to_string_lossy()),
        socket = escape(&config.socket().to_string_lossy()),
        log = escape(&config.log().to_string_lossy()),
    )
}

/// One connected worker.
struct Conn {
    tx: mpsc::UnboundedSender<Msg>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>,
    /// The streams it runs, ended as `error` if it goes away.
    streams: Arc<Mutex<HashSet<ScreenId>>>,
    generation: u64,
}

#[derive(Default)]
struct WorkerState {
    conn: Option<Conn>,
    info: Option<ScreenInfo>,
    /// Why no worker runs, when none does.
    reason: Option<String>,
    started_at: Option<Instant>,
    next_id: u64,
    generation: u64,
}

/// The daemon's end: starts the worker in the account's GUI session, accepts it, and forwards.
pub struct Worker {
    config: Config,
    token: String,
    events: Events,
    state: Mutex<WorkerState>,
    connected: tokio::sync::Notify,
}

static WORKER: OnceLock<Arc<Worker>> = OnceLock::new();
/// Why a service has no worker at all, such as system access being off.
static UNAVAILABLE: OnceLock<String> = OnceLock::new();

/// Records why this service runs no screen worker, for NodeInfo.
pub fn set_unavailable(reason: String) {
    let _ = UNAVAILABLE.set(reason);
}

/// NodeInfo `screen` of a daemon: what its worker reports, or why there is none.
pub fn info() -> ScreenInfo {
    let Some(worker) = WORKER.get() else {
        return match UNAVAILABLE.get() {
            Some(reason) => unavailable(reason.clone()),
            None => super::macos::info(),
        };
    };
    let state = lock(&worker.state);
    if let (Some(info), Some(_)) = (&state.info, &state.conn) {
        return info.clone();
    }
    let reason = state
        .reason
        .clone()
        .unwrap_or_else(|| "the screen worker is starting".to_owned());
    unavailable(reason)
}

fn unavailable(reason: String) -> ScreenInfo {
    ScreenInfo {
        capture: false,
        sources: vec![crate::protocol::ScreenSourceKind::Sck],
        encoder: Some(crate::protocol::ScreenEncoder::Videotoolbox),
        input: crate::protocol::ScreenInput::default(),
        audio: false,
        reason: Some(reason),
        permissions: None,
    }
}

impl Worker {
    /// Listens for the worker and keeps it running while the account is logged in.
    pub fn start(config: Config, events: Events) -> Result<Arc<Worker>> {
        prepare_dir(&config)?;
        let socket = config.socket();
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).map_err(io)?;
        // The account dials it; the peer checks below decide who is accepted.
        set_mode(&socket, 0o666)?;
        let token = random_token()?;
        let worker = Arc::new(Worker {
            config,
            token,
            events,
            state: Mutex::default(),
            connected: tokio::sync::Notify::new(),
        });
        let _ = WORKER.set(worker.clone());
        tokio::spawn(accept_loop(worker.clone(), listener));
        tokio::spawn(supervise(worker.clone()));
        Ok(worker)
    }

    /// Runs one call in the worker, starting it first if needed.
    async fn call(&self, call: Call) -> Result<Value> {
        let (tx, pending, streams, id) = self.connection().await?;
        let started = match &call {
            Call::Start(params) => Some(params.stream_id.clone()),
            _ => None,
        };
        let timeout = call.timeout();
        let (reply_tx, reply_rx) = oneshot::channel();
        lock(&pending).insert(id, reply_tx);
        if tx.send(Msg::Call { id, call }).is_err() {
            lock(&pending).remove(&id);
            return Err(gone());
        }
        let result = match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(gone()),
            Err(_) => {
                lock(&pending).remove(&id);
                Err(Error::new(
                    ErrorKind::Io,
                    format!(
                        "the screen worker did not answer in {} s",
                        timeout.as_secs()
                    ),
                ))
            }
        };
        if let (Some(stream), Ok(_)) = (started, &result) {
            lock(&streams).insert(stream);
        }
        result
    }

    /// The connected worker, after starting one and waiting for it when there is none.
    #[allow(clippy::type_complexity)]
    async fn connection(
        &self,
    ) -> Result<(
        mpsc::UnboundedSender<Msg>,
        Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>,
        Arc<Mutex<HashSet<ScreenId>>>,
        u64,
    )> {
        let deadline = Instant::now() + CONNECT_WAIT;
        loop {
            let notified = self.connected.notified();
            {
                let mut state = lock(&self.state);
                state.next_id += 1;
                let id = state.next_id;
                if let Some(conn) = &state.conn {
                    return Ok((
                        conn.tx.clone(),
                        conn.pending.clone(),
                        conn.streams.clone(),
                        id,
                    ));
                }
            }
            if let Err(reason) = self.ensure_started() {
                return Err(Error::new(ErrorKind::NotSupported, reason));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || tokio::time::timeout(left, notified).await.is_err() {
                let reason = lock(&self.state).reason.clone();
                return Err(Error::new(
                    ErrorKind::NotSupported,
                    reason.unwrap_or_else(|| {
                        format!(
                            "the screen worker did not start in {} s: see {}",
                            CONNECT_WAIT.as_secs(),
                            self.config.log().display()
                        )
                    }),
                ));
            }
        }
    }

    /// Starts the worker job when the account is on the console and none runs. `Err` says why
    /// it cannot run.
    fn ensure_started(&self) -> std::result::Result<(), String> {
        let console = console_uid();
        let reason = match console {
            Some(uid) if uid == self.config.uid => None,
            None | Some(0) => Some("no user is logged in to the Mac".to_owned()),
            Some(uid) => Some(format!(
                "{} is logged in to the Mac, not {}, the account screen streams run as",
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map_or_else(|| format!("uid {uid}"), |u| u.name),
                self.config.user
            )),
        };
        let mut state = lock(&self.state);
        if let Some(reason) = reason {
            state.reason = Some(reason.clone());
            return Err(reason);
        }
        if state.conn.is_some()
            || state
                .started_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(20))
        {
            return Ok(());
        }
        if !self.config.exe.is_file() {
            let reason = format!(
                "{} is not installed: run the installer again",
                self.config.exe.display()
            );
            state.reason = Some(reason.clone());
            return Err(reason);
        }
        state.started_at = Some(Instant::now());
        drop(state);
        match bootstrap(&self.config, &self.token) {
            Ok(()) => {
                lock(&self.state).reason = None;
                Ok(())
            }
            Err(err) => {
                let reason = format!("the screen worker could not start: {err}");
                lock(&self.state).reason = Some(reason.clone());
                Err(reason)
            }
        }
    }

    /// Takes a verified worker connection.
    fn attach(self: &Arc<Self>, stream: UnixStream) {
        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>> = Arc::default();
        let streams: Arc<Mutex<HashSet<ScreenId>>> = Arc::default();
        let generation = {
            let mut state = lock(&self.state);
            state.generation += 1;
            let generation = state.generation;
            // A newer worker replaces an older one, whose streams end with it.
            if let Some(old) = state.conn.replace(Conn {
                tx: tx.clone(),
                pending: pending.clone(),
                streams: streams.clone(),
                generation,
            }) {
                drop(old.tx);
            }
            state.reason = None;
            generation
        };
        self.connected.notify_waiters();
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if write_msg(&mut writer, &msg).await.is_err() {
                    break;
                }
            }
        });
        let worker = self.clone();
        tokio::spawn(async move {
            loop {
                match read_msg(&mut reader).await {
                    Ok(Some(Msg::Reply { id, ok, error })) => {
                        if let Some(reply) = lock(&pending).remove(&id) {
                            let _ = reply.send(match error {
                                Some(error) => Err(from_wire(error)),
                                None => Ok(ok.unwrap_or(Value::Null)),
                            });
                        }
                    }
                    Ok(Some(Msg::Info { info })) => {
                        worker.write_status(&info);
                        lock(&worker.state).info = Some(info);
                    }
                    Ok(Some(Msg::Ended { event })) => {
                        lock(&streams).remove(&event.stream_id);
                        worker.events.screen_ended(event);
                    }
                    Ok(Some(Msg::Stats { event })) => worker.events.screen_stats(*event),
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            let mut state = lock(&worker.state);
            if state
                .conn
                .as_ref()
                .is_some_and(|c| c.generation == generation)
            {
                state.conn = None;
                state.info = None;
                state.started_at = None;
            }
            drop(state);
            for (_, reply) in lock(&pending).drain() {
                let _ = reply.send(Err(gone()));
            }
            for stream_id in lock(&streams).drain() {
                worker.events.screen_ended(ScreenEnded {
                    stream_id,
                    reason: ScreenEndReason::Error,
                    message: Some("the screen worker stopped".to_owned()),
                });
            }
        });
    }

    /// `status.json` next to the socket: the worker's NodeInfo `screen`, for the installer to
    /// say what is still missing.
    fn write_status(&self, info: &ScreenInfo) {
        let path = self.config.dir.join("status.json");
        let tmp = self.config.dir.join(".status.json");
        if let Ok(json) = serde_json::to_vec_pretty(info)
            && std::fs::write(&tmp, json).is_ok()
        {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    pub async fn start_stream(
        &self,
        params: ScreenStartParams,
    ) -> Result<crate::protocol::ScreenStartResult> {
        decode(self.call(Call::Start(Box::new(params))).await?)
    }

    pub async fn relay(&self, params: ScreenRelayParams) -> Result<()> {
        self.call(Call::Relay(params)).await.map(drop)
    }

    pub async fn viewers(&self, params: ScreenViewersParams) -> Result<()> {
        self.call(Call::Viewers(params)).await.map(drop)
    }

    pub async fn stop(&self, params: ScreenStopParams) -> Result<()> {
        self.call(Call::Stop(params)).await.map(drop)
    }

    pub async fn snapshot(
        &self,
        params: ScreenSnapshotParams,
    ) -> Result<crate::protocol::ScreenSnapshot> {
        decode(self.call(Call::Snapshot(params)).await?)
    }

    pub async fn act(&self, params: ScreenActParams) -> Result<()> {
        self.call(Call::Act(params)).await.map(drop)
    }
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    value
        .deserialized()
        .map_err(|e| Error::new(ErrorKind::Io, format!("a bad worker reply: {e}")))
}

fn gone() -> Error {
    Error::new(ErrorKind::Io, "the screen worker went away")
}

/// The directory of the socket, plist and log: the daemon's alone, which the account may
/// enter. The log is the account's, for launchd to open as it.
fn prepare_dir(config: &Config) -> Result<()> {
    std::fs::create_dir_all(&config.dir).map_err(io)?;
    set_mode(&config.dir, 0o755)?;
    let log = config.log();
    if std::fs::symlink_metadata(&log).is_ok_and(|m| !m.is_file()) {
        std::fs::remove_file(&log).map_err(io)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(io)?;
    if nix::unistd::geteuid().is_root() {
        nix::unistd::chown(&log, Some(nix::unistd::Uid::from_raw(config.uid)), None)
            .map_err(|e| Error::new(ErrorKind::Io, format!("chown {}: {e}", log.display())))?;
    }
    set_mode(&log, 0o600)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(io)
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| Error::new(ErrorKind::Io, "no randomness for the worker token"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// (Re)loads the worker job into the account's GUI session, `gui/<uid>`.
fn bootstrap(config: &Config, token: &str) -> std::result::Result<(), String> {
    refresh_bundle(config);
    let plist_path = config.plist();
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::remove_file(&plist_path);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&plist_path)
            .map_err(|e| format!("writing {}: {e}", plist_path.display()))?;
        file.write_all(plist(config, token).as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let domain = format!("gui/{}", config.uid);
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["bootout", &format!("{domain}/{LABEL}")])
        .output();
    let out = std::process::Command::new("/bin/launchctl")
        .arg("bootstrap")
        .arg(&domain)
        .arg(&plist_path)
        .output()
        .map_err(|e| format!("launchctl: {e}"))?;
    if out.status.success() {
        tracing::info!("started the screen worker in {domain}");
        Ok(())
    } else {
        Err(format!(
            "launchctl bootstrap {domain} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Replaces the bundle's binary with the daemon's own when the bundle speaks another protocol,
/// or has none. A root daemon only, and only for the installed bundle: replacing it resets its
/// permissions unless it is signed with a stable identity (screens.md, Permissions).
fn refresh_bundle(config: &Config) {
    let (Some(own), true) = (&config.own_exe, nix::unistd::geteuid().is_root()) else {
        return;
    };
    let Some(bundle) = config.exe.ancestors().nth(3).map(Path::to_path_buf) else {
        return;
    };
    if bundle != Path::new(BUNDLE) {
        return;
    }
    let current = std::process::Command::new(&config.exe)
        .args(["screen-agent", "--protocol"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|out| out.trim().parse::<u32>().ok());
    if current == Some(PROTOCOL) {
        return;
    }
    match super::bundle::install(own, &bundle) {
        Ok(()) => tracing::info!("updated {}", bundle.display()),
        Err(err) => tracing::warn!("updating {} failed: {}", bundle.display(), err.message),
    }
}

async fn accept_loop(worker: Arc<Worker>, listener: UnixListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let worker = worker.clone();
        tokio::spawn(async move {
            match verify(&worker, stream).await {
                Ok(stream) => worker.attach(stream),
                Err(err) => tracing::warn!("refused a screen worker connection: {}", err.message),
            }
        });
    }
}

/// Accepts a worker only from the account's uid, from the configured executable, with the
/// token.
async fn verify(worker: &Worker, mut stream: UnixStream) -> Result<UnixStream> {
    let refuse = |why: String| Error::new(ErrorKind::PermissionDenied, why);
    let (uid, pid) = peer(&stream)?;
    if uid != worker.config.uid {
        return Err(refuse(format!("uid {uid} is not {}", worker.config.uid)));
    }
    let path = pid_path(pid).ok_or_else(|| refuse(format!("pid {pid} has no path")))?;
    let expected = std::fs::canonicalize(&worker.config.exe).unwrap_or(worker.config.exe.clone());
    if std::fs::canonicalize(&path).unwrap_or(path.clone()) != expected {
        return Err(refuse(format!("{} is not the worker", path.display())));
    }
    let hello = tokio::time::timeout(Duration::from_secs(5), read_msg(&mut stream))
        .await
        .map_err(|_| refuse("no hello in 5 s".to_owned()))??;
    match hello {
        Some(Msg::Hello {
            token,
            protocol,
            version,
        }) => {
            if !constant_eq(token.as_bytes(), worker.token.as_bytes()) {
                return Err(refuse("a wrong token".to_owned()));
            }
            if protocol != PROTOCOL {
                return Err(refuse(format!(
                    "worker {version} speaks protocol {protocol}, not {PROTOCOL}"
                )));
            }
            Ok(stream)
        }
        _ => Err(refuse("no hello".to_owned())),
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The peer's uid and pid.
fn peer(stream: &UnixStream) -> Result<(u32, i32)> {
    use std::os::fd::AsRawFd as _;
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: `fd` is an open socket; getpeereid writes two ids.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io(std::io::Error::last_os_error()));
    }
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes one pid_t into `pid`, of the size passed.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io(std::io::Error::last_os_error()));
    }
    Ok((uid, pid))
}

fn pid_path(pid: i32) -> Option<PathBuf> {
    let mut buf = vec![0u8; 4 * libc::PATH_MAX as usize];
    // SAFETY: proc_pidpath writes at most `buf.len()` bytes into `buf`.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (len > 0).then(|| {
        buf.truncate(len as usize);
        PathBuf::from(std::ffi::OsString::from(
            String::from_utf8_lossy(&buf).into_owned(),
        ))
    })
}

/// Starts the worker when the account logs in, and keeps the reason current when it cannot.
async fn supervise(worker: Arc<Worker>) {
    loop {
        if let Err(reason) = worker.ensure_started() {
            tracing::debug!("no screen worker: {reason}");
        }
        tokio::time::sleep(SUPERVISE_EVERY).await;
    }
}

// ---------------------------------------------------------------------------------------------
// The worker's side

/// `happy-supervisor screen-agent`: dials the daemon at `socket` and serves its screen calls
/// until it goes away for good. Returns when there is no daemon for 5 minutes.
pub async fn serve(socket: PathBuf) -> Result<()> {
    let token = std::env::var(TOKEN_ENV)
        .map_err(|_| Error::invalid_params(format!("{TOKEN_ENV} is not set")))?;
    let mut alone_since = Instant::now();
    loop {
        match UnixStream::connect(&socket).await {
            Ok(stream) => {
                tracing::info!("connected to the supervisor");
                if let Err(err) = serve_one(stream, &token).await {
                    tracing::warn!("the supervisor connection ended: {}", err.message);
                }
                alone_since = Instant::now();
            }
            Err(err) => {
                if alone_since.elapsed() > Duration::from_secs(300) {
                    tracing::info!("no supervisor for 5 minutes: exiting");
                    return Ok(());
                }
                tracing::debug!("dialing {}: {err}", socket.display());
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn serve_one(stream: UnixStream, token: &str) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();
    tx.send(Msg::Hello {
        token: token.to_owned(),
        protocol: PROTOCOL,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    })
    .map_err(|_| gone())?;
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_msg(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });
    let (events_tx, mut events_rx) = mpsc::unbounded_channel::<Event>();
    let manager = Arc::new(ScreenManager::with_events(Events::Channel(events_tx)));
    let forward = tx.clone();
    let events_task = tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            let msg = match event {
                Event::ScreenEnded(event) => Msg::Ended { event },
                Event::ScreenStats(event) => Msg::Stats { event },
                _ => continue,
            };
            if forward.send(msg).is_err() {
                break;
            }
        }
    });
    let info_tx = tx.clone();
    let info_task = tokio::spawn(async move {
        let mut last = None;
        loop {
            let info = tokio::task::spawn_blocking(super::macos::info).await;
            if let Ok(info) = info
                && last.as_ref() != Some(&info)
            {
                last = Some(info.clone());
                if info_tx.send(Msg::Info { info }).is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
    let result = loop {
        match read_msg(&mut reader).await {
            Ok(Some(Msg::Call { id, call })) => {
                let (manager, tx) = (manager.clone(), tx.clone());
                tokio::spawn(async move {
                    let result = run_call(&manager, call).await;
                    let reply = match result {
                        Ok(ok) => Msg::Reply {
                            id,
                            ok: Some(ok),
                            error: None,
                        },
                        Err(err) => Msg::Reply {
                            id,
                            ok: None,
                            error: Some(to_wire(&err)),
                        },
                    };
                    let _ = tx.send(reply);
                });
            }
            Ok(Some(_)) => {}
            Ok(None) => break Ok(()),
            Err(err) => break Err(err),
        }
    };
    info_task.abort();
    manager.stop_all().await;
    events_task.abort();
    writer_task.abort();
    result
}

async fn run_call(manager: &ScreenManager, call: Call) -> Result<Value> {
    match call {
        Call::Start(params) => value(&manager.start(*params).await?),
        Call::Relay(params) => manager.relay(params).await.map(|()| Value::Null),
        Call::Viewers(params) => manager.viewers(params).await.map(|()| Value::Null),
        Call::Stop(params) => manager.stop(params).await.map(|()| Value::Null),
        Call::Snapshot(params) => value(&manager.snapshot(params).await?),
        Call::Act(params) => manager.act(params).await.map(|()| Value::Null),
    }
}

fn value<T: Serialize>(body: &T) -> Result<Value> {
    Value::serialized(body)
        .map_err(|e| Error::new(ErrorKind::Io, format!("encoding a worker reply: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_runs_the_bundle_with_the_token_in_its_environment() {
        let config = Config {
            user: "me".to_owned(),
            uid: 501,
            exe: PathBuf::from(
                "/Applications/Happy Supervisor.app/Contents/MacOS/happy-supervisor",
            ),
            dir: PathBuf::from("/Library/Application Support/happy-supervisor/screen"),
            own_exe: None,
        };
        let plist = plist(&config, "abc");
        assert!(plist.contains(
            "<string>/Applications/Happy Supervisor.app/Contents/MacOS/happy-supervisor</string>\
             <string>screen-agent</string><string>--socket</string>\
             <string>/Library/Application Support/happy-supervisor/screen/worker.sock</string>"
        ));
        assert!(plist.contains("<key>HAPPY_SCREEN_TOKEN</key><string>abc</string>"));
        assert!(
            plist.contains("<key>Label</key><string>engineering.happy.supervisor.screen</string>")
        );
    }

    #[tokio::test]
    async fn messages_round_trip_through_frames() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        write_msg(
            &mut a,
            &Msg::Reply {
                id: 7,
                ok: None,
                error: Some(("permission_denied".to_owned(), "no".to_owned())),
            },
        )
        .await
        .unwrap();
        let Some(Msg::Reply { id, error, .. }) = read_msg(&mut b).await.unwrap() else {
            panic!("not a reply");
        };
        assert_eq!(id, 7);
        let err = from_wire(error.unwrap());
        assert_eq!(
            (err.kind, err.message.as_str()),
            (ErrorKind::PermissionDenied, "no")
        );
        drop(a);
        assert!(read_msg(&mut b).await.unwrap().is_none());
        assert!(constant_eq(b"abc", b"abc") && !constant_eq(b"abc", b"abd"));
    }

    #[tokio::test]
    async fn a_peer_is_known_by_uid_pid_and_path() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (uid, pid) = peer(&a).unwrap();
        assert_eq!(uid, nix::unistd::geteuid().as_raw());
        assert_eq!(pid, std::process::id() as i32);
        assert_eq!(
            pid_path(pid).map(|p| std::fs::canonicalize(p).unwrap()),
            std::env::current_exe()
                .ok()
                .map(|p| std::fs::canonicalize(p).unwrap())
        );
    }
}
