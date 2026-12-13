//! Optional typed node events. The node's command schemas live with the application.
use super::*;
use std::collections::BTreeMap;
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 << 10;

pub const MAX_PROXY_BODY_BYTES: usize = 64 << 10;

pub const MAX_CHANGES_PER_EVENT: usize = 256;

// ---------------------------------------------------------------------------------------------
// Validated primitives

/// Defines a control-plane-chosen ID: 1 to 64 characters of `[A-Za-z0-9_.-]`.
macro_rules! id_type {
    ($name:ident, $what:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(id: String) -> Result<Self, Error> {
                let valid = (1..=64).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
                if valid {
                    Ok($name(id))
                } else {
                    Err(Error::invalid_params(format!(
                        "{} must be 1 to 64 characters of [A-Za-z0-9_.-], got {id:?}",
                        $what
                    )))
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;

            fn try_from(id: &str) -> Result<Self, Error> {
                $name::try_from(id.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(ExecId, "execId");
id_type!(WatchId, "watchId");

/// What happy-supervisor-boot reports (boot.md, The channel): NodeInfo `boot`, and the event
/// `node.boot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootStatus {
    pub boot_version: String,
    /// The version running, or starting when `state` is `starting`.
    pub running: Option<String>,
    /// The version kept to go back to.
    pub previous: Option<String>,
    /// The version last asked for, until it runs.
    pub target: Option<String>,
    pub state: BootState,
    /// With `failed`, why the last change failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// How many times `running` was restarted after exiting on its own.
    pub restarts: u32,
    /// How it last exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BootState {
    Idle,
    Downloading,
    Verifying,
    Starting,
    Failed,
}

/// `node.ready`, the node's first message in every new session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeReady {
    pub info: NodeInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_session: Option<SessionId>,
    pub execs: Vec<ExecSummary>,
    pub watches: Vec<WatchId>,
}

/// What happens when a timeout elapses. `{"kind": …}` in `exec.start`, a bare string in
/// `exec.timedOut`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeoutAction {
    /// Kill the tree; the exit is `timedOut`.
    Kill,
    /// Keep running, stop streaming `exec.output`, keep logging.
    Background,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecSummary {
    pub exec_id: ExecId,
    #[serde(flatten)]
    pub state: ExecState,
    pub log_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ExecState {
    Running,
    Exited { exit: ExitStatus },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ExitStatus {
    Exited {
        code: i32,
    },
    Signaled {
        signal: i32,
    },
    TimedOut,
    /// Linux: the tree went over `limits.memoryBytes`, and the kernel killed all of it.
    MemoryLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecOutput {
    pub exec_id: ExecId,
    pub stream: Stream,
    pub data: Bytes,
    pub dropped_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecExit {
    pub exec_id: ExecId,
    pub exit: ExitStatus,
    pub log_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecTimedOut {
    pub exec_id: ExecId,
    pub action: TimeoutAction,
    pub log_bytes: u64,
}

/// A command proxy refused one of the process's connections (proxy.md, Egress proxy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetDenied {
    pub exec_id: ExecId,
    pub host: String,
    pub port: u16,
    pub via: Via,
    pub reason: DenyReason,
    /// Refusals not reported since the last event, over the rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
}

/// A process's sandbox refused to bind a TCP or UDP port, because its policy has
/// `localBind: false` (api.md, `net.bindDenied`). `host` is the local address it asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetBindDenied {
    pub exec_id: ExecId,
    pub host: String,
    pub port: u16,
    /// Refusals not reported since the last event, over the rate limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    Http,
    Socks5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DenyReason {
    Egress,
    Port,
    Address,
    Resolve,
    Credential,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

/// A `[name, value]` pair: the name lowercase, the value bytes.
pub type Header = (String, Bytes);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRequest {
    pub stream_id: StreamId,
    pub exec_id: ExecId,
    pub token: ProxyToken,
    pub method: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<Header>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyResponse {
    pub stream_id: StreamId,
    pub status: u16,
    pub headers: Vec<Header>,
}

/// A piece of a request or response body, at most [`MAX_PROXY_BODY_BYTES`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBody {
    pub stream_id: StreamId,
    pub data: Bytes,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEnd {
    pub stream_id: StreamId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyReset {
    pub stream_id: StreamId,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyCredit {
    pub stream_id: StreamId,
    pub bytes: u64,
}

/// One `proxy.*` stream message, in either direction, as `{"kind": …, "body": …}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body")]
pub enum ProxyMessage {
    #[serde(rename = "proxy.request")]
    Request(ProxyRequest),
    #[serde(rename = "proxy.response")]
    Response(ProxyResponse),
    #[serde(rename = "proxy.body")]
    Body(ProxyBody),
    #[serde(rename = "proxy.end")]
    End(ProxyEnd),
    #[serde(rename = "proxy.reset")]
    Reset(ProxyReset),
    #[serde(rename = "proxy.credit")]
    Credit(ProxyCredit),
}

impl ProxyMessage {
    pub const KINDS: [&str; 6] = PROXY_KINDS;

    pub fn kind(&self) -> &'static str {
        match self {
            ProxyMessage::Request(_) => "proxy.request",
            ProxyMessage::Response(_) => "proxy.response",
            ProxyMessage::Body(_) => "proxy.body",
            ProxyMessage::End(_) => "proxy.end",
            ProxyMessage::Reset(_) => "proxy.reset",
            ProxyMessage::Credit(_) => "proxy.credit",
        }
    }

    pub fn stream_id(&self) -> StreamId {
        match self {
            ProxyMessage::Request(m) => m.stream_id,
            ProxyMessage::Response(m) => m.stream_id,
            ProxyMessage::Body(m) => m.stream_id,
            ProxyMessage::End(m) => m.stream_id,
            ProxyMessage::Reset(m) => m.stream_id,
            ProxyMessage::Credit(m) => m.stream_id,
        }
    }

    /// Parses a received message of one of [`ProxyMessage::KINDS`] as a stream message.
    pub fn parse(kind: &str, body: Value) -> Result<ProxyMessage, String> {
        crate::wire::from_value(tagged(kind, body))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub watch_id: WatchId,
    #[serde(flatten)]
    pub body: WatchEventBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WatchEventBody {
    Changes { changes: Vec<Change> },
    Overflow { overflow: True },
}

/// The literal `true`, for `"overflow": true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct True;

impl Serialize for True {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if bool::deserialize(d)? {
            Ok(True)
        } else {
            Err(serde::de::Error::custom("expected `true`"))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub kind: ChangeKind,
    pub path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Created,
    Modified,
    Removed,
    Renamed,
}

// ---------------------------------------------------------------------------------------------
// NodeInfo (docs/node-info.md)

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeInfo {
    pub installation_id: String,
    pub name: String,
    pub hostname: String,
    pub supervisor_version: String,
    pub os: OsInfo,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub disks: Vec<DiskInfo>,
    pub gpus: Vec<GpuInfo>,
    pub sandbox: SandboxInfo,
    pub identity: IdentityInfo,
    pub limits: LimitSupport,
    pub default_env: BTreeMap<String, String>,
    pub collected_at_ms: u64,
    /// What happy-supervisor-boot reports, when it started this supervisor (boot.md). `null`
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<BootStatus>,
    /// Present only on a node in personal mode (personal.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal: Option<PersonalInfo>,
    /// Exact destinations offered on this team link. An absent list offers none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_routes: Vec<NetworkRoute>,
    /// Supported local inference adapters on a personal link. No credential status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_inference: Vec<InferenceProvider>,
}

/// The fixed adapters usable by a consented personal inference stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InferenceProvider {
    Codex,
    Openai,
}

/// A team network route, advertised only by a locally configured supervisor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRoute {
    pub host: String,
    pub port: u16,
}

/// The largest list a supervisor can advertise.
pub const MAX_NETWORK_ROUTES: usize = 64;

/// NodeInfo's `personal`: this node is one link of a personal supervisor (personal.md). It has
/// no fields yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalInfo {}

/// NodeInfo's `limits`: which `exec.start` limits this node enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitSupport {
    pub memory_bytes: bool,
    pub processes: bool,
    pub cpu_seconds: bool,
}

/// NodeInfo's `identity`: who the supervisor runs as, and who its work runs as.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityInfo {
    pub supervisor_user: String,
    /// `--workload-user`: every command, file operation and watch runs as this user. `null`
    /// when they run as the supervisor's user.
    pub workload_user: Option<String>,
    /// The supervisor runs as root (Unix) or with an elevated administrator token (Windows).
    pub root: bool,
    /// The work user's own temp directory (macOS: its `DARWIN_USER_TEMP_DIR`), which a
    /// policy's `filesystem.writeTemp` makes writable. `null` elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_dir: Option<String>,
    /// The account `{"mode": "system"}` work runs as. `null` when this node refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemInfo>,
}

/// NodeInfo's `identity.system`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub user: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsInfo {
    pub family: OsFamily,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    pub arch: Arch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Linux,
    Macos,
    Windows,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Arch {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_cores: Option<u32>,
    pub logical_cores: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub swap_total_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub removable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuInfo {
    pub name: String,
    pub vendor: GpuVendor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Apple,
    Other,
}

/// NodeInfo's `sandbox`. On the wire it is the flat object of node-info.md. In Rust the
/// availability and the bubblewrap version are sum types, so "available with a reason" or
/// "seatbelt with a bubblewrap version" cannot be built.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "SandboxInfoWire", try_from = "SandboxInfoWire")]
pub struct SandboxInfo {
    pub mechanism: Mechanism,
    pub status: SandboxStatus,
    pub baseline_read: Vec<String>,
    /// What the sandbox does not enforce here, one sentence each. Empty when unavailable.
    pub gaps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mechanism {
    /// `version` is what `bwrap --version` printed.
    Bubblewrap {
        version: Option<String>,
    },
    Seatbelt,
    Windows,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxStatus {
    Available,
    Unavailable { reason: String },
}

impl SandboxInfo {
    /// `Ok` when sandboxed requests can run here, else the `sandbox_unavailable` to answer.
    pub fn require_available(&self) -> crate::Result<()> {
        match &self.status {
            SandboxStatus::Available => Ok(()),
            SandboxStatus::Unavailable { reason } => Err(Error::sandbox_unavailable(reason)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxInfoWire {
    mechanism: MechanismName,
    available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    baseline_read: Vec<String>,
    #[serde(default)]
    gaps: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum MechanismName {
    Bubblewrap,
    Seatbelt,
    Windows,
    None,
}

impl From<SandboxInfo> for SandboxInfoWire {
    fn from(info: SandboxInfo) -> SandboxInfoWire {
        let (mechanism, version) = match info.mechanism {
            Mechanism::Bubblewrap { version } => (MechanismName::Bubblewrap, version),
            Mechanism::Seatbelt => (MechanismName::Seatbelt, None),
            Mechanism::Windows => (MechanismName::Windows, None),
            Mechanism::None => (MechanismName::None, None),
        };
        let (available, reason) = match info.status {
            SandboxStatus::Available => (true, None),
            SandboxStatus::Unavailable { reason } => (false, Some(reason)),
        };
        SandboxInfoWire {
            mechanism,
            available,
            reason,
            version,
            baseline_read: info.baseline_read,
            gaps: info.gaps,
        }
    }
}

impl TryFrom<SandboxInfoWire> for SandboxInfo {
    type Error = Error;

    fn try_from(wire: SandboxInfoWire) -> Result<SandboxInfo, Error> {
        let mechanism = match (wire.mechanism, wire.version) {
            (MechanismName::Bubblewrap, version) => Mechanism::Bubblewrap { version },
            (MechanismName::Seatbelt, None) => Mechanism::Seatbelt,
            (MechanismName::Windows, None) => Mechanism::Windows,
            (MechanismName::None, None) => Mechanism::None,
            (_, Some(_)) => {
                return Err(Error::invalid_params(
                    "version is set for a mechanism other than bubblewrap",
                ));
            }
        };
        let status = match (wire.available, wire.reason) {
            (true, None) => SandboxStatus::Available,
            (false, Some(reason)) => SandboxStatus::Unavailable { reason },
            (true, Some(_)) => {
                return Err(Error::invalid_params("an available sandbox has a reason"));
            }
            (false, None) => {
                return Err(Error::invalid_params(
                    "an unavailable sandbox has no reason",
                ));
            }
        };
        if matches!(mechanism, Mechanism::None) && status == SandboxStatus::Available {
            return Err(Error::invalid_params("mechanism none cannot be available"));
        }
        Ok(SandboxInfo {
            mechanism,
            status,
            baseline_read: wire.baseline_read,
            gaps: wire.gaps,
        })
    }
}
pub const MAX_PROXY_TOKEN_BYTES: usize = 4096;
/// The opaque proxy token: 1 to 4096 bytes. Never logged, so `Debug` hides it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProxyToken(String);

impl ProxyToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ProxyToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyToken(<redacted>)")
    }
}

impl TryFrom<String> for ProxyToken {
    type Error = Error;

    fn try_from(token: String) -> Result<Self, Error> {
        if (1..=MAX_PROXY_TOKEN_BYTES).contains(&token.len()) {
            Ok(ProxyToken(token))
        } else {
            Err(Error::invalid_params(format!(
                "a proxy token is 1 to {MAX_PROXY_TOKEN_BYTES} bytes, got {}",
                token.len()
            )))
        }
    }
}

impl TryFrom<&str> for ProxyToken {
    type Error = Error;

    fn try_from(token: &str) -> Result<Self, Error> {
        ProxyToken::try_from(token.to_owned())
    }
}

impl From<ProxyToken> for String {
    fn from(token: ProxyToken) -> String {
        token.0
    }
}
