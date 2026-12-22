//! The message boundary: parses each command's body, resolves `access` once, and calls the
//! module that owns the command. Stream messages from the control plane go to the proxy.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{Error, ErrorKind, Result};
use crate::exec::ExecManager;
use crate::exec::TunnelRoute;
use crate::fs::{self, FsRequest};
use crate::identity::{Identity, System, Workload};
use crate::link::Outbox;
use crate::personal::access::{Gate, Grant, Grants, denied};
use crate::policy::{Confinement, Network, ResolvedPolicy};
use crate::protocol::{
    Access, CommandKind, Empty, ExecId, ExecKillParams, ExecListResult, ExecLogParams,
    ExecResizeParams, ExecStartParams, ExecSummary, ExecWriteParams, FsMkdirParams, FsPathParams,
    FsReadParams, FsRemoveParams, FsRenameParams, FsWriteParams, NodeInfo, NodeUpdate, NodeUpgrade,
    PersonalAccessParams, PersonalInfo, ProxyMessage, ProxySpec, SandboxInfo, SystemMonitorSample,
    TcpMessage, TcpOpenParams, TcpTarget, Value, WatchId, WatchStartParams, WatchStopParams,
    WithAccess,
};
use crate::proxy::egress::{self, CommandProxy, CommandProxyConfig, ListenOn};
use crate::proxy::{NodeCa, ProxyManager};
use crate::state::StateDir;
use crate::tunnel::TunnelManager;
use crate::watch::WatchManager;

/// The longest path a Unix socket address holds on Linux, without its terminating NUL.
const MAX_SOCKET_PATH: usize = 107;

/// Everything one supervisor serves. Lives across connections and sessions.
pub struct Node {
    state: StateDir,
    installation_id: String,
    /// The joined name. `None` before joining, when NodeInfo falls back to the hostname.
    name: Option<String>,
    sandbox: SandboxInfo,
    identity: Arc<Identity>,
    exec: ExecManager,
    watch: WatchManager,
    proxy: ProxyManager,
    tunnels: TunnelManager,
    monitor: Arc<crate::node_info::Monitor>,
    /// Names the next directory under `private/net` for an isolated exec's proxy sockets.
    net_dirs: AtomicU64,
    /// One link of a personal supervisor (personal.md), which refuses system access.
    personal: Option<Arc<Gate>>,
}

impl Node {
    /// Reads the installation ID and the joined name from `state`, resolves the workload user,
    /// loads the proxy CA (writing `public/ca-bundle.pem`) and probes the sandbox. Blocking.
    pub fn open(state: StateDir, outbox: Outbox) -> Result<Node> {
        let identity = Identity::open(&state)?;
        if identity.workload().is_some() {
            state.open_to_workload()?;
        }
        let installation_id = state.installation_id()?;
        // A personal link stores no secret: its name is in `link.json`, its CA in memory.
        let (name, ca) = if state.is_link() {
            let name = state.link_settings()?.name;
            (name, NodeCa::ephemeral(&state.public_dir())?)
        } else {
            let name = state.credentials()?.map(|c| c.name);
            let ca = NodeCa::load_or_create(&state.private_dir(), &state.public_dir())?;
            (name, ca)
        };
        let denied = outbox.clone();
        let proxy = ProxyManager::new(outbox.clone(), ca, move |event| denied.net_denied(event));
        let records = crate::sandbox::placeholder_records(&state.private_dir());
        if let Err(err) = crate::sandbox::Placeholders::sweep(&records) {
            tracing::warn!("removing a previous run's placeholders failed: {err}");
        }
        let _ = std::fs::remove_dir_all(state.private_dir().join("net"));
        let sandbox = crate::sandbox::probe();
        Ok(Node::new(
            state,
            installation_id,
            name,
            sandbox,
            identity,
            outbox,
            proxy,
        ))
    }

    pub fn new(
        state: StateDir,
        installation_id: String,
        name: Option<String>,
        sandbox: SandboxInfo,
        identity: Identity,
        outbox: Outbox,
        proxy: ProxyManager,
    ) -> Node {
        Node {
            state,
            installation_id,
            name,
            sandbox,
            exec: ExecManager::new(outbox.clone()),
            identity: Arc::new(identity),
            watch: WatchManager::new(outbox),
            tunnels: TunnelManager::new(&proxy),
            proxy,
            monitor: Arc::new(crate::node_info::Monitor::new()),
            net_dirs: AtomicU64::new(0),
            personal: None,
        }
    }

    /// Makes this a personal link's node (personal.md).
    pub fn personal(self) -> Node {
        self.with_gate(Gate::locked())
    }

    pub(crate) fn with_gate(mut self, access: Arc<Gate>) -> Node {
        self.personal = Some(access);
        // A service is a way out of the sandbox, and here it leads to the person's own files.
        self.sandbox.withhold_services();
        self
    }

    pub(crate) fn grants(&self) -> Option<Grants> {
        self.personal.as_ref()?.grants()
    }

    fn stop_work(&self) {
        self.exec.kill_all();
        self.proxy.streams().reset_all("personal access ended");
        self.watch.stop_all();
    }

    pub(crate) async fn enforce_expiry(&self) {
        match &self.personal {
            Some(gate) => gate.enforce_expiry(|| self.stop_work()).await,
            None => std::future::pending().await,
        }
    }

    pub fn sandbox(&self) -> &SandboxInfo {
        &self.sandbox
    }

    /// A freshly collected NodeInfo.
    pub async fn info(&self) -> Result<NodeInfo> {
        let installation_id = self.installation_id.clone();
        let name = self.name.clone();
        let sandbox = self.sandbox.clone();
        let identity = self.identity.clone();
        let personal = self
            .personal
            .is_some()
            .then_some(PersonalInfo { tasks: true });
        tokio::task::spawn_blocking(move || {
            let mut info =
                crate::node_info::collect(&installation_id, name.as_deref(), &sandbox, &identity);
            info.personal = personal;
            info
        })
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("node info collection failed: {err}")))
    }

    /// A live sample of the machine (api.md, `node.monitor`).
    pub async fn monitor(&self) -> Result<SystemMonitorSample> {
        let monitor = self.monitor.clone();
        tokio::task::spawn_blocking(move || monitor.sample())
            .await
            .map_err(|err| Error::new(ErrorKind::Io, format!("system monitor failed: {err}")))?
    }

    /// The processes and watches a new session's `node.ready` lists, with fresh NodeInfo. The
    /// driver passes them to [`Session::ready`](crate::link::Session::ready).
    pub async fn ready_state(&self) -> Result<(NodeInfo, Vec<ExecSummary>, Vec<WatchId>)> {
        Ok((self.info().await?, self.exec.list(), self.watch.ids()))
    }

    /// The session was lost (api.md, Lost sessions): every open proxy stream ends.
    pub fn session_lost(&self) {
        self.proxy.session_lost();
        self.tunnels.session_lost();
    }

    /// Kills every running command, for a normal exit.
    pub async fn shutdown(&self) {
        if let Some(gate) = &self.personal {
            gate.close();
            self.stop_work();
        } else {
            self.exec.shutdown().await;
        }
    }

    /// What an operation runs under, and as whom. `what` names it in the log line every system
    /// operation writes.
    async fn confine(&self, access: Access, what: impl FnOnce() -> String) -> Result<Work> {
        let workload = |confinement| Work {
            confinement,
            user: self.identity.workload().cloned(),
            system: None,
        };
        match access {
            Access::Raw {} => Ok(workload(Confinement::Raw)),
            Access::System {} if self.personal.is_some() => Err(Error::new(
                ErrorKind::PermissionDenied,
                "system access is not available on a personal node",
            )),
            Access::System {} => {
                let identity = self.identity.clone();
                let system = tokio::task::spawn_blocking(move || identity.system())
                    .await
                    .map_err(|err| {
                        Error::new(ErrorKind::Io, format!("system access failed: {err}"))
                    })??;
                tracing::info!("system access as {}: {}", system.user(), what());
                Ok(Work {
                    confinement: Confinement::Raw,
                    user: system.account().cloned(),
                    system: Some(system),
                })
            }
            Access::Sandboxed { policy } => {
                self.sandbox.require_available()?;
                self.sandbox.require_services(&policy.services)?;
                let hidden = self.state.hidden_dir();
                let temp = policy
                    .write_temp
                    .then(|| self.identity.temp_dir().map(PathBuf::from))
                    .flatten();
                let resolved = tokio::task::spawn_blocking(move || {
                    let mut resolved = ResolvedPolicy::resolve(&policy, &hidden)?;
                    if let Some(temp) = temp {
                        resolved.allow_write_temp(&temp)?;
                    }
                    Ok::<_, Error>(resolved)
                })
                .await
                .map_err(|err| {
                    Error::new(ErrorKind::Io, format!("policy resolution failed: {err}"))
                })??;
                Ok(workload(Confinement::Sandboxed(resolved)))
            }
        }
    }

    /// Starts an exec's command proxy, when its policy isolates its network or it has a
    /// credential route (proxy.md). A credential route's CA bundle becomes readable.
    async fn command_proxy(
        &self,
        exec_id: &ExecId,
        credential: Option<ProxySpec>,
        confinement: &mut Confinement,
    ) -> Result<Option<CommandProxy>> {
        let egress = match &*confinement {
            Confinement::Sandboxed(policy) => match policy.network() {
                Network::Isolated { egress, ports, .. } => Some((egress.clone(), ports.clone())),
                Network::Host { .. } => None,
            },
            Confinement::Raw => None,
        };
        if egress.is_none() && credential.is_none() {
            return Ok(None);
        }
        let config = CommandProxyConfig {
            exec_id: exec_id.clone(),
            listen: self.proxy_listen(egress.is_some())?,
            egress,
            credential,
        };
        let proxy = egress::start(config, &self.proxy).await?;
        if self.identity.workload().is_some() {
            open_sockets_to_sandbox(&proxy)?;
        }
        if let (Confinement::Sandboxed(policy), Some(bundle)) = (confinement, proxy.ca_bundle()) {
            policy.allow_read_file(bundle);
        }
        Ok(Some(proxy))
    }

    /// An isolated Linux sandbox has its own loopback, so it reaches its proxies through Unix
    /// sockets the helper bridges. A socket's path must fit the 108 bytes of a socket address,
    /// so their directory is a counter. An isolated Windows sandbox reaches only the loopback
    /// ports its firewall filters permit, which `install-sandbox` fixed.
    fn proxy_listen(&self, isolated: bool) -> Result<ListenOn> {
        #[cfg(windows)]
        if isolated {
            return crate::sandbox::windows::proxy_ports()
                .map(ListenOn::LoopbackRange)
                .ok_or_else(|| {
                    Error::sandbox_unavailable(
                        "the sandbox is not installed: run `happy-supervisor install-sandbox` \
                         as an administrator",
                    )
                });
        }
        if !(cfg!(target_os = "linux") && isolated) {
            return Ok(ListenOn::Loopback);
        }
        let n = self.net_dirs.fetch_add(1, Ordering::Relaxed);
        let dir = self.state.private_dir().join("net").join(n.to_string());
        let longest = dir.join("socks.sock").as_os_str().len();
        if longest > MAX_SOCKET_PATH {
            return Err(Error::sandbox_unavailable(format!(
                "the state directory's path is too long for the proxy sockets of isolated \
                 networking: {} is {longest} bytes, over {MAX_SOCKET_PATH}",
                dir.join("socks.sock").display()
            )));
        }
        Ok(ListenOn::UnixDir(dir))
    }

    async fn update(&self, update: NodeUpdate) -> Result<()> {
        if self.personal.is_some() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "a personal node stores no credential: its endpoint and connect tokens come from \
                 the app",
            ));
        }
        if let Some(endpoint) = &update.endpoint {
            crate::enroll::check_url(endpoint, "wss", "ws")?;
        }
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut credentials = state
                .credentials()?
                .ok_or_else(|| Error::new(ErrorKind::Io, "this node has no credentials"))?;
            if let Some(node_token) = update.node_token {
                credentials.node_token = node_token;
            }
            if let Some(endpoint) = update.endpoint {
                credentials.endpoint = endpoint;
            }
            state.store_credentials(&credentials)
        })
        .await
        .map_err(|err| Error::new(ErrorKind::Io, format!("node.update failed: {err}")))?
    }

    async fn fs(&self, request: FsRequest, access: Access, grant: Option<&Grant>) -> Result<Value> {
        let Work {
            confinement, user, ..
        } = self.confine(access, || describe(&request)).await?;
        Ok(fs::handle_guarded(request, confinement, user, grant)
            .await?
            .into_value())
    }
}

/// A file operation and its path, for the log.
fn describe(request: &FsRequest) -> String {
    let (kind, path) = match request {
        FsRequest::Stat(p) => ("fs.stat", &p.path),
        FsRequest::List(p) => ("fs.list", &p.path),
        FsRequest::Read(p) => ("fs.read", &p.path),
        FsRequest::Write(p) => ("fs.write", &p.path),
        FsRequest::Mkdir(p) => ("fs.mkdir", &p.path),
        FsRequest::Remove(p) => ("fs.remove", &p.path),
        FsRequest::Rename(p) => {
            return format!("fs.rename {} {}", p.from.as_str(), p.to.as_str());
        }
    };
    format!("{kind} {}", path.as_str())
}

/// An operation's confinement and user, decided once from its `access`.
struct Work {
    confinement: Confinement,
    /// `None` runs it as the supervisor.
    user: Option<Arc<Workload>>,
    /// The account of `{"mode": "system"}`, whose environment a command gets.
    system: Option<System>,
}

/// With a workload user, the sandbox's bridge connects to the proxy sockets as that user. They
/// stay in `private/`, which only the supervisor's user can reach; that one sandbox's helper
/// connects to them through descriptors the node passes it (policy.md, Workload user).
fn open_sockets_to_sandbox(proxy: &CommandProxy) -> Result<()> {
    #[cfg(unix)]
    for endpoint in [&proxy.http, &proxy.socks] {
        use std::os::unix::fs::PermissionsExt as _;
        if let crate::sandbox::Endpoint::Unix(path) = endpoint {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        }
    }
    #[cfg(windows)]
    let _ = proxy;
    Ok(())
}

/// Handles one message from the control plane. A command's result is the reply's `ok` or
/// `error`. A `proxy.*` stream message goes to the proxy and gets no reply (`None`); the node
/// drops one it cannot parse, and `proxy.request`, which only the node sends. Any other kind,
/// including an event the node does not know, is `unknown_kind` (api.md, Errors).
pub async fn dispatch(node: &Node, kind: &str, body: Value) -> Option<Result<Value>> {
    dispatch_received(node, kind, body, node.grants()).await
}

/// The driver snapshots the grant before queuing a message in its lane. A message queued
/// while locked, or under a previous grant, cannot use a later approval.
pub(crate) async fn dispatch_received(
    node: &Node,
    kind: &str,
    body: Value,
    grants: Option<Grants>,
) -> Option<Result<Value>> {
    if !TcpMessage::KINDS.contains(&kind) && !ProxyMessage::KINDS.contains(&kind) {
        return Some(command(node, kind, body, grants).await);
    }
    if node.personal.is_some() && !grants.is_some_and(|g| g.any_valid()) {
        return None;
    }
    if TcpMessage::KINDS.contains(&kind) {
        match TcpMessage::parse(kind, body) {
            Ok(message) => node.tunnels.on_event(message),
            Err(err) => tracing::warn!("dropped a malformed {kind}: {err}"),
        }
        return None;
    }
    match ProxyMessage::parse(kind, body) {
        Ok(ProxyMessage::Request(_)) => {
            tracing::warn!("dropped a proxy.request from the control plane");
        }
        Ok(message) => node.proxy.on_event(message),
        Err(err) => tracing::warn!("dropped a malformed {kind}: {err}"),
    }
    None
}

async fn command(node: &Node, kind: &str, body: Value, grants: Option<Grants>) -> Result<Value> {
    let kind = CommandKind::from_name(kind).ok_or_else(|| {
        Error::new(
            ErrorKind::UnknownKind,
            format!("unknown message kind `{kind}`"),
        )
    })?;
    if let Some(gate) = &node.personal {
        match kind {
            CommandKind::PersonalAccess => {
                // Duplicate keys collapse in serde, so refuse them on the original map.
                let well_formed = matches!(&body, Value::Map(fields)
                if fields.iter().all(|(key, value)| match key.as_text() {
                    Some("task") => matches!(value, Value::Map(_)),
                    _ => matches!(value, Value::Bool(_)),
                }) && fields.iter().enumerate().all(|(i, (key, _))| {
                    fields[..i].iter().all(|(earlier, _)| earlier != key)
                }));
                if !well_formed {
                    return Err(Error::invalid_params(
                        "personal.access needs request and privateTask booleans, and may name a task",
                    ));
                }
                let params: PersonalAccessParams = parse(body)?;
                return to_value(gate.query(params, || node.stop_work()));
            }
            CommandKind::NodeInfo
            | CommandKind::NodeMonitor
            | CommandKind::ExecList
            | CommandKind::ExecKill
            | CommandKind::WatchStop => {}
            CommandKind::NodeUpdate | CommandKind::NodeUpgrade => {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "a personal node stores no credential: its endpoint and connect tokens come from the app",
                ));
            }
            _ => {
                let private_task = private_task(&body)?;
                let task = task_id(&body)?;
                let grant = grants
                    .and_then(|grants| grants.for_work(private_task, task.as_deref()))
                    .ok_or_else(denied)?;
                grant.check()?;
                let result = tokio::select! {
                    biased;
                    () = grant.revoked() => return Err(denied()),
                    result = perform(node, kind, body, Some(&grant)) => result,
                };
                grant.check()?;
                return result;
            }
        }
    }
    perform(node, kind, body, None).await
}

/// Read the original CBOR map, where duplicate keys are still visible. Never treat absent
/// context, a string, or a nested flag as a task classification, even for `anywhere`.
fn private_task(body: &Value) -> Result<bool> {
    let fields = body.as_map().ok_or_else(denied)?;
    let mut task = fields
        .iter()
        .filter(|(key, _)| key.as_text() == Some("privateTask"));
    match (task.next(), task.next()) {
        (Some((_, Value::Bool(private))), None) => Ok(*private),
        _ => Err(denied()),
    }
}

/// `taskId` beside `privateTask`, from a control plane that knows this node approves tasks.
/// Absent is no task; repeated or not text refuses, as `privateTask` does.
fn task_id(body: &Value) -> Result<Option<String>> {
    let fields = body.as_map().ok_or_else(denied)?;
    let mut task = fields
        .iter()
        .filter(|(key, _)| key.as_text() == Some("taskId"));
    match (task.next(), task.next()) {
        (None, _) => Ok(None),
        (Some((_, Value::Text(id))), None) => Ok(Some(id.clone())),
        _ => Err(denied()),
    }
}

async fn perform(
    node: &Node,
    kind: CommandKind,
    params: Value,
    grant: Option<&Grant>,
) -> Result<Value> {
    match kind {
        CommandKind::PersonalAccess => Err(Error::new(
            ErrorKind::UnknownKind,
            "unknown message kind `personal.access`",
        )),
        CommandKind::NodeInfo => {
            let Empty {} = parse(params)?;
            to_value(node.info().await?)
        }
        CommandKind::NodeMonitor => {
            let Empty {} = parse(params)?;
            to_value(node.monitor().await?)
        }
        CommandKind::NodeUpdate => {
            node.update(parse(params)?).await?;
            to_value(Empty {})
        }
        CommandKind::NodeUpgrade => {
            let NodeUpgrade { version } = parse(params)?;
            crate::boot::upgrade(&version)?;
            to_value(Empty {})
        }
        CommandKind::ExecStart => {
            let WithAccess { mut params, access } = parse::<WithAccess<ExecStartParams>>(params)?;
            let what = || format!("exec.start {} {}", params.exec_id, params.argv.program());
            let Work {
                mut confinement,
                user,
                system,
            } = node.confine(access, what).await?;
            if let Some(system) = system {
                system.apply_env(&mut params.env);
            }
            let proxy = node
                .command_proxy(&params.exec_id, params.proxy.take(), &mut confinement)
                .await?;
            to_value(
                node.exec
                    .start_guarded(params, confinement, proxy, user, grant.cloned())
                    .await?,
            )
        }
        CommandKind::ExecWrite => {
            node.exec.write(parse::<ExecWriteParams>(params)?).await?;
            to_value(Empty {})
        }
        CommandKind::ExecKill => {
            let ExecKillParams { exec_id, signal } = parse(params)?;
            node.exec.kill(&exec_id, signal)?;
            to_value(Empty {})
        }
        CommandKind::ExecList => {
            let Empty {} = parse(params)?;
            to_value(ExecListResult {
                execs: node.exec.list(),
            })
        }
        CommandKind::ExecResize => {
            node.exec.resize(parse::<ExecResizeParams>(params)?)?;
            to_value(Empty {})
        }
        CommandKind::ExecLog => to_value(node.exec.log(parse::<ExecLogParams>(params)?).await?),
        CommandKind::FsStat => {
            let WithAccess { params, access } = parse::<WithAccess<FsPathParams>>(params)?;
            node.fs(FsRequest::Stat(params), access, grant).await
        }
        CommandKind::FsList => {
            let WithAccess { params, access } = parse::<WithAccess<FsPathParams>>(params)?;
            node.fs(FsRequest::List(params), access, grant).await
        }
        CommandKind::FsRead => {
            let WithAccess { params, access } = parse::<WithAccess<FsReadParams>>(params)?;
            node.fs(FsRequest::Read(params), access, grant).await
        }
        CommandKind::FsWrite => {
            let WithAccess { params, access } = parse::<WithAccess<FsWriteParams>>(params)?;
            node.fs(FsRequest::Write(params), access, grant).await
        }
        CommandKind::FsMkdir => {
            let WithAccess { params, access } = parse::<WithAccess<FsMkdirParams>>(params)?;
            node.fs(FsRequest::Mkdir(params), access, grant).await
        }
        CommandKind::FsRemove => {
            let WithAccess { params, access } = parse::<WithAccess<FsRemoveParams>>(params)?;
            node.fs(FsRequest::Remove(params), access, grant).await
        }
        CommandKind::FsRename => {
            let WithAccess { params, access } = parse::<WithAccess<FsRenameParams>>(params)?;
            node.fs(FsRequest::Rename(params), access, grant).await
        }
        CommandKind::WatchStart => {
            let WithAccess { params, access } = parse::<WithAccess<WatchStartParams>>(params)?;
            let what = || format!("watch.start {} {}", params.watch_id, params.path.as_str());
            let Work {
                confinement, user, ..
            } = node.confine(access, what).await?;
            node.watch
                .start_guarded(params, confinement, user, grant)
                .await?;
            to_value(Empty {})
        }
        CommandKind::TcpOpen => {
            let params: TcpOpenParams = parse(params)?;
            let route = match &params.target {
                TcpTarget::Loopback {
                    exec_id: Some(exec_id),
                    ..
                } => node.exec.tunnel_route(exec_id)?,
                _ => TunnelRoute::Loopback,
            };
            node.tunnels.open_guarded(params, route, grant).await?;
            to_value(Empty {})
        }
        CommandKind::WatchStop => {
            let WatchStopParams { watch_id } = parse(params)?;
            node.watch.stop(&watch_id)?;
            to_value(Empty {})
        }
    }
}

/// An absent body (`null`) parses as `{}`.
fn parse<T: DeserializeOwned>(params: Value) -> Result<T> {
    let params = match params {
        Value::Null => Value::Map(Vec::new()),
        other => other,
    };
    crate::wire::from_value(params).map_err(Error::invalid_params)
}

fn to_value(value: impl Serialize) -> Result<Value> {
    Ok(crate::wire::to_value(&value))
}

#[cfg(all(test, unix))]
mod tests {
    use serde_json::json;

    use crate::testkit::cbor;

    use super::*;
    use crate::link::{ManualClock, NodeIdentity, Role, Session};
    use crate::protocol::{Mechanism, SandboxStatus};

    /// A node in a fresh state directory, which lives as long as the returned guard.
    fn node() -> (Node, tempfile::TempDir) {
        node_with(SandboxInfo {
            mechanism: Mechanism::None,
            status: SandboxStatus::Unavailable {
                reason: "no sandbox in this test".to_string(),
            },
            baseline_read: vec![],
            gaps: vec![],
            services: vec![],
        })
    }

    fn node_with(sandbox: SandboxInfo) -> (Node, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::at(dir.path().to_path_buf());
        std::fs::create_dir(state.private_dir()).unwrap();
        std::fs::create_dir(state.public_dir()).unwrap();
        let identity = NodeIdentity {
            node_id: "n_1".to_string(),
            installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
        };
        let (_session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
        let ca = NodeCa::load_or_create(&state.private_dir(), &state.public_dir()).unwrap();
        let proxy = ProxyManager::new(outbox.clone(), ca, |_| {});
        let installation_id = "tz4a98xxat96iws9zmbrgj3a".to_string();
        let identity = Identity::resolve(None).unwrap();
        let node = Node::new(
            state,
            installation_id,
            None,
            sandbox,
            identity,
            outbox,
            proxy,
        );
        (node, dir)
    }

    async fn call(method: &str, params: serde_json::Value) -> Result<Value> {
        let (node, _dir) = node();
        dispatch(&node, method, cbor(params))
            .await
            .expect("a command gets a reply")
    }

    #[tokio::test]
    async fn stream_messages_get_no_reply() {
        let (node, _dir) = node();
        let stream = "u'0193a3b4-0000-7000-8000-000000000001'";
        for (kind, body) in [
            (
                "proxy.response",
                json!({ "streamId": stream, "status": 200, "headers": [] }),
            ),
            ("proxy.body", json!({ "streamId": stream, "data": "h'00'" })),
            ("proxy.end", json!({ "streamId": stream })),
            (
                "proxy.reset",
                json!({ "streamId": stream, "reason": "gone" }),
            ),
            ("proxy.credit", json!({ "streamId": stream, "bytes": 1 })),
            ("proxy.end", json!({ "streamId": "not a uuid" })),
            ("proxy.request", json!({})),
        ] {
            assert_eq!(dispatch(&node, kind, cbor(body)).await, None, "{kind}");
        }
    }

    #[tokio::test]
    async fn service_nodes_do_not_implement_personal_access() {
        let err = call(
            "personal.access",
            json!({"request":true,"privateTask":true}),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            Error::new(
                ErrorKind::UnknownKind,
                "unknown message kind `personal.access`"
            )
        );
    }

    #[tokio::test]
    async fn unknown_kind() {
        assert_eq!(
            call("exec.nope", json!({})).await,
            Err(Error::new(
                ErrorKind::UnknownKind,
                "unknown message kind `exec.nope`"
            ))
        );
        assert_eq!(
            call("reply", json!({})).await.unwrap_err().kind,
            ErrorKind::UnknownKind
        );
    }

    #[tokio::test]
    async fn bodies_are_parsed_at_the_boundary() {
        let err = call("exec.kill", json!({ "execId": "bad id", "signal": "kill" }))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidParams);
        assert_eq!(
            err.message,
            r#"execId must be 1 to 64 characters of [A-Za-z0-9_.-], got "bad id""#
        );
        let err = call("fs.stat", json!({ "path": "/x" })).await.unwrap_err();
        assert_eq!(err, Error::invalid_params("missing field `access`"));
        let err = call("node.update", json!({})).await.unwrap_err();
        assert_eq!(
            err,
            Error::invalid_params("node.update needs nodeToken, endpoint or both")
        );
    }

    #[tokio::test]
    async fn node_monitor_replies_with_a_sample() {
        let sample = call("node.monitor", json!({})).await.unwrap();
        let sample: SystemMonitorSample = crate::wire::from_value(sample).unwrap();
        assert_eq!((sample.interval_ms, sample.history.len()), (2000, 1));
    }

    #[tokio::test]
    async fn exec_list_answers_from_the_manager() {
        assert_eq!(
            call("exec.list", serde_json::Value::Null).await,
            Ok(cbor(json!({ "execs": [] })))
        );
    }

    #[tokio::test]
    async fn sandboxed_access_is_refused_when_the_node_cannot_enforce_it() {
        let access = json!({
            "mode": "sandboxed",
            "policy": {
                "filesystem": {
                    "read": { "default": "allow", "allow": [], "deny": [] },
                    "write": { "default": "deny", "allow": [], "deny": [] }
                },
                "network": { "mode": "host", "localBind": false, "unixSockets": false }
            }
        });
        let err = call("fs.stat", json!({ "path": "/", "access": access }))
            .await
            .unwrap_err();
        assert_eq!(err, Error::sandbox_unavailable("no sandbox in this test"));
        let err = call(
            "watch.start",
            json!({ "watchId": "w-1", "path": "/", "recursive": true, "access": access }),
        )
        .await
        .unwrap_err();
        assert_eq!(err, Error::sandbox_unavailable("no sandbox in this test"));
    }

    #[tokio::test]
    async fn a_service_is_granted_only_where_the_node_lists_it() {
        use crate::policy::Service;
        let available = |services: Vec<Service>| SandboxInfo {
            mechanism: Mechanism::Seatbelt,
            status: SandboxStatus::Available,
            baseline_read: vec![],
            gaps: services.iter().map(|s| s.gap().to_string()).collect(),
            services,
        };
        let access: Access = crate::wire::from_value(cbor(json!({
            "mode": "sandboxed",
            "policy": {
                "filesystem": {
                    "read": { "default": "allow", "allow": [], "deny": [] },
                    "write": { "default": "deny", "allow": [], "deny": [] }
                },
                "network": { "mode": "host", "localBind": false, "unixSockets": false },
                "services": ["simulators"]
            }
        })))
        .unwrap();
        let refused =
            Error::invalid_params("this node cannot grant a sandbox the service `simulators`");
        let confined = async |node: &Node| node.confine(access.clone(), String::new).await;

        let (node, _dir) = node_with(available(vec![Service::Simulators]));
        let Confinement::Sandboxed(policy) = confined(&node).await.unwrap().confinement else {
            panic!("not sandboxed");
        };
        assert_eq!(policy.services(), [Service::Simulators]);

        let (node, _dir) = node_with(available(vec![]));
        assert_eq!(confined(&node).await.err(), Some(refused.clone()));

        // A personal node withholds it, whatever its platform can grant.
        let (node, _dir) = node_with(available(vec![Service::Simulators]));
        let node = node.personal();
        assert_eq!(confined(&node).await.err(), Some(refused));
        let info = node.info().await.unwrap().sandbox;
        assert_eq!((info.services, info.gaps), (vec![], vec![]));
    }
}
