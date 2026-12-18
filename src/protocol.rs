//! Everything on the wire: docs/api.md and docs/node-info.md as serde types: link frames, the
//! body of every message kind, the join exchange, and NodeInfo.
//!
//! Incoming values are parsed into these types at the dispatcher, so code past it can trust them:
//! IDs, argv and absolute paths are validated by their `TryFrom` impls, and policies by
//! [`Policy`]'s.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::Error;
pub use crate::policy::Policy;
pub use crate::wire::Value;

/// The largest WebSocket message, after decompression (api.md, Limits).
pub const MAX_FRAME_BYTES: usize = 1 << 20;
/// The most of a message's CBOR body one `part` carries, and the largest body sent as one `msg`.
pub const MAX_PART_BYTES: usize = 64 << 10;
/// The largest reassembled message.
pub const MAX_MESSAGE_BYTES: usize = 32 << 20;
/// The incomplete messages a receiver holds per session.
pub const MAX_PARTIAL_BYTES: usize = 64 << 20;
pub const MAX_FS_DATA_BYTES: usize = 16 << 20;
pub const MAX_EXEC_WRITE_BYTES: usize = 1 << 20;
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 << 10;
pub const RETAINED_EXITED_EXECS: usize = 256;
pub const MAX_EXEC_LOG_READ_BYTES: u64 = 1 << 20;
pub const DEFAULT_MEMORY_LOG_BYTES: u64 = 1 << 20;
pub const MAX_MEMORY_LOG_BYTES: u64 = 16 << 20;
pub const MEMORY_LOG_BUDGET_BYTES: u64 = 256 << 20;
pub const DEFAULT_FILE_LOG_BYTES: u64 = 64 << 20;
pub const MAX_FILE_LOG_BYTES: u64 = 1 << 30;
pub const MAX_WATCHES: usize = 64;
pub const MAX_LIST_ENTRIES: usize = 10_000;
pub const MAX_PROXY_TOKEN_BYTES: usize = 4096;
pub const MAX_PROXY_HOSTS: usize = 256;
pub const MAX_PROXY_BODY_BYTES: usize = 64 << 10;
pub const MAX_TCP_DATA_BYTES: usize = 64 << 10;
/// Open proxy streams and tunnels together (proxy.md, tunnels.md).
pub const MAX_STREAMS: usize = 1024;
/// Each direction of a proxy stream or tunnel (proxy.md, Flow control).
pub const STREAM_WINDOW_BYTES: u64 = 1 << 20;
pub const TCP_CONNECT_TIMEOUT_MS: u64 = 10_000;
pub const MAX_CHANGES_PER_EVENT: usize = 256;
pub const ACK_DELAY_MS: u64 = 200;
pub const ACK_EVERY_MSGS: u32 = 64;
pub const DROPPABLE_QUEUE_BYTES: usize = 16 << 20;
pub const RETAINED_QUEUE_BYTES: usize = 64 << 20;

// ---------------------------------------------------------------------------------------------
// Link frames (api.md, Link protocol)

/// Reads a CBOR byte string and nothing else: a text string or an array of numbers is rejected,
/// where a generic byte buffer would take either.
fn byte_string<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    struct Visitor;

    impl serde::de::Visitor<'_> for Visitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a byte string")
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
    }

    d.deserialize_byte_buf(Visitor)
}

/// Defines a UUID newtype carried as a 16-byte CBOR byte string.
macro_rules! uuid_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub Uuid);

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_bytes(self.0.as_bytes())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let bytes = byte_string(d)?;
                Uuid::from_slice(&bytes).map($name).map_err(|_| {
                    serde::de::Error::custom(format!(
                        "a UUID is 16 bytes, got {}",
                        bytes.len()
                    ))
                })
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

uuid_type!(
    /// A message ID: a UUIDv7, strictly increasing per sender within a session.
    MsgId
);
uuid_type!(
    /// A session ID: a UUIDv7 chosen by the control plane.
    SessionId
);

/// The body of one frame (api.md, Frame layout). The frame ID is the prefix before it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Frame {
    Hello(Hello),
    Welcome(Welcome),
    Msg(Msg),
    Part(Part),
    Ack(Ack),
    Bye(Bye),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hello {
    /// The session to resume, or `None` for a new one.
    pub session: Option<SessionId>,
    pub cursor: Option<MsgId>,
    pub node_id: String,
    pub installation_id: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Welcome {
    pub session: SessionId,
    pub resumed: bool,
    /// The control plane's cursor. Always `None` when `resumed` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<MsgId>,
    pub resume_window_ms: u64,
}

/// A message. Its ID is the frame's.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Msg {
    pub kind: String,
    #[serde(default = "null")]
    pub body: Value,
}

fn null() -> Value {
    Value::Null
}

/// One piece of a message whose body is over [`MAX_PART_BYTES`] (api.md, Lanes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    /// The ID of the message's first part, which is the message's ID.
    pub of: MsgId,
    pub last: bool,
    /// The next piece of the `msg` frame's CBOR body.
    pub data: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub cursor: MsgId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bye {
    pub reason: ByeReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByeReason {
    Shutdown,
    Revoked,
    QueueOverflow,
    ProtocolError,
}

/// The message kind of a reply.
pub const REPLY_KIND: &str = "reply";

/// A reply's body: `{"to": …, "ok": …}` or `{"to": …, "error": {"kind", "message"}}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub to: MsgId,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok(Value),
    Error(Error),
}

impl From<crate::Result<Value>> for Outcome {
    fn from(result: crate::Result<Value>) -> Outcome {
        match result {
            Ok(value) => Outcome::Ok(value),
            Err(err) => Outcome::Error(err),
        }
    }
}

impl From<Outcome> for crate::Result<Value> {
    fn from(outcome: Outcome) -> crate::Result<Value> {
        match outcome {
            Outcome::Ok(value) => Ok(value),
            Outcome::Error(err) => Err(err),
        }
    }
}

/// The events the node sends, as `{"kind": …, "body": …}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body")]
pub enum Event {
    #[serde(rename = "node.ready")]
    NodeReady(Box<NodeReady>),
    #[serde(rename = "exec.output")]
    ExecOutput(ExecOutput),
    #[serde(rename = "exec.exit")]
    ExecExit(ExecExit),
    #[serde(rename = "exec.timedOut")]
    ExecTimedOut(ExecTimedOut),
    #[serde(rename = "watch.event")]
    WatchEvent(WatchEvent),
    #[serde(rename = "net.denied")]
    NetDenied(NetDenied),
    #[serde(rename = "net.bindDenied")]
    NetBindDenied(NetBindDenied),
    #[serde(rename = "node.boot")]
    NodeBoot(BootStatus),
    #[serde(rename = "screen.ended")]
    ScreenEnded(ScreenEnded),
    #[serde(rename = "screen.stats")]
    ScreenStats(Box<ScreenStats>),
    /// A `proxy.*` stream message (proxy.md), which carries its own `kind`.
    #[serde(untagged)]
    Proxy(ProxyMessage),
    /// A `tcp.*` stream message (tunnels.md), which carries its own `kind`.
    #[serde(untagged)]
    Tcp(TcpMessage),
}

impl Event {
    pub const KINDS: [&str; 10] = [
        "node.ready",
        "node.boot",
        "exec.output",
        "exec.exit",
        "exec.timedOut",
        "watch.event",
        "net.denied",
        "net.bindDenied",
        "screen.ended",
        "screen.stats",
    ];

    /// Parses a received message as an event. `None` for a kind that is not an event.
    pub fn parse(kind: &str, body: Value) -> Option<Result<Event, String>> {
        if ProxyMessage::KINDS.contains(&kind) {
            return Some(ProxyMessage::parse(kind, body).map(Event::Proxy));
        }
        if TcpMessage::KINDS.contains(&kind) {
            return Some(TcpMessage::parse(kind, body).map(Event::Tcp));
        }
        if !Event::KINDS.contains(&kind) {
            return None;
        }
        Some(crate::wire::from_value(tagged(kind, body)))
    }

    /// Whether `kind` is an event, which gets no reply. Every other kind is a command, and one
    /// the receiver does not know gets `unknown_kind`.
    pub fn is_event(kind: &str) -> bool {
        Event::KINDS.contains(&kind)
            || ProxyMessage::KINDS.contains(&kind)
            || TcpMessage::KINDS.contains(&kind)
    }
}

/// `{"kind": kind, "body": body}`, the shape the event enums deserialize from.
fn tagged(kind: &str, body: Value) -> Value {
    Value::Map(vec![
        (Value::Text("kind".into()), Value::Text(kind.into())),
        (Value::Text("body".into()), body),
    ])
}

/// The commands the node serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandKind {
    NodeInfo,
    NodeMonitor,
    NodeUpdate,
    NodeUpgrade,
    ExecStart,
    ExecWrite,
    ExecResize,
    ExecKill,
    ExecList,
    ExecLog,
    FsStat,
    FsList,
    FsRead,
    FsWrite,
    FsMkdir,
    FsRemove,
    FsRename,
    WatchStart,
    WatchStop,
    ScreenStart,
    ScreenRelay,
    ScreenViewers,
    ScreenStop,
    ScreenSnapshot,
    ScreenAct,
    TcpOpen,
}

impl CommandKind {
    pub const ALL: [CommandKind; 26] = [
        CommandKind::NodeInfo,
        CommandKind::NodeMonitor,
        CommandKind::NodeUpdate,
        CommandKind::NodeUpgrade,
        CommandKind::ExecStart,
        CommandKind::ExecWrite,
        CommandKind::ExecResize,
        CommandKind::ExecKill,
        CommandKind::ExecList,
        CommandKind::ExecLog,
        CommandKind::FsStat,
        CommandKind::FsList,
        CommandKind::FsRead,
        CommandKind::FsWrite,
        CommandKind::FsMkdir,
        CommandKind::FsRemove,
        CommandKind::FsRename,
        CommandKind::WatchStart,
        CommandKind::WatchStop,
        CommandKind::ScreenStart,
        CommandKind::ScreenRelay,
        CommandKind::ScreenViewers,
        CommandKind::ScreenStop,
        CommandKind::ScreenSnapshot,
        CommandKind::ScreenAct,
        CommandKind::TcpOpen,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CommandKind::NodeInfo => "node.info",
            CommandKind::NodeMonitor => "node.monitor",
            CommandKind::NodeUpdate => "node.update",
            CommandKind::NodeUpgrade => "node.upgrade",
            CommandKind::ExecStart => "exec.start",
            CommandKind::ExecWrite => "exec.write",
            CommandKind::ExecResize => "exec.resize",
            CommandKind::ExecKill => "exec.kill",
            CommandKind::ExecList => "exec.list",
            CommandKind::ExecLog => "exec.log",
            CommandKind::FsStat => "fs.stat",
            CommandKind::FsList => "fs.list",
            CommandKind::FsRead => "fs.read",
            CommandKind::FsWrite => "fs.write",
            CommandKind::FsMkdir => "fs.mkdir",
            CommandKind::FsRemove => "fs.remove",
            CommandKind::FsRename => "fs.rename",
            CommandKind::WatchStart => "watch.start",
            CommandKind::WatchStop => "watch.stop",
            CommandKind::ScreenStart => "screen.start",
            CommandKind::ScreenRelay => "screen.relay",
            CommandKind::ScreenViewers => "screen.viewers",
            CommandKind::ScreenStop => "screen.stop",
            CommandKind::ScreenSnapshot => "screen.snapshot",
            CommandKind::ScreenAct => "screen.act",
            CommandKind::TcpOpen => "tcp.open",
        }
    }

    pub fn from_name(name: &str) -> Option<CommandKind> {
        CommandKind::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// `{}` as params or result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Empty {}

// ---------------------------------------------------------------------------------------------
// Joining (api.md, Joining and credentials)

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequest {
    pub join_token: String,
    pub installation_id: String,
    pub name: String,
    pub info: NodeInfo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinResponse {
    pub node_id: String,
    pub node_token: String,
    /// The full WebSocket URL to connect to from now on.
    pub endpoint: String,
}

/// The body of a failed join, when the control plane sends one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinError {
    pub error: String,
}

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

/// An absolute path from the wire. Not canonicalized and not checked for existence.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AbsPath(String);

impl AbsPath {
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AbsPath {
    type Error = Error;

    fn try_from(path: String) -> Result<Self, Error> {
        if path.contains('\0') {
            return Err(Error::invalid_params(format!("path {path:?} contains NUL")));
        }
        if !Path::new(&path).is_absolute() {
            return Err(Error::invalid_params(format!(
                "path {path:?} is not absolute"
            )));
        }
        Ok(AbsPath(path))
    }
}

impl TryFrom<&str> for AbsPath {
    type Error = Error;

    fn try_from(path: &str) -> Result<Self, Error> {
        AbsPath::try_from(path.to_owned())
    }
}

impl From<AbsPath> for String {
    fn from(path: AbsPath) -> String {
        path.0
    }
}

/// A non-empty argv. `program()` is `argv[0]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct Argv(Vec<String>);

impl Argv {
    pub fn program(&self) -> &str {
        &self.0[0]
    }

    pub fn args(&self) -> &[String] {
        &self.0[1..]
    }

    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

impl TryFrom<Vec<String>> for Argv {
    type Error = Error;

    fn try_from(argv: Vec<String>) -> Result<Self, Error> {
        match argv.first() {
            None => Err(Error::invalid_params("argv is empty")),
            Some(program) if program.is_empty() => Err(Error::invalid_params("argv[0] is empty")),
            Some(_) => Ok(Argv(argv)),
        }
    }
}

impl From<Argv> for Vec<String> {
    fn from(argv: Argv) -> Vec<String> {
        argv.0
    }
}

/// Bytes carried as a CBOR byte string: `data` fields and proxy header values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    pub fn new(bytes: Vec<u8>) -> Bytes {
        Bytes(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        byte_string(d).map(Bytes)
    }
}

// ---------------------------------------------------------------------------------------------
// Access

// One per operation, parsed once at the dispatcher: boxing the policy would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum Access {
    /// A struct variant, because serde's `deny_unknown_fields` skips unit variants, and
    /// `{"mode": "raw", "policy": …}` must not run raw with the policy silently dropped.
    Raw {},
    Sandboxed {
        policy: Policy,
    },
    /// Unconfined, as the account that installs system-wide software (NodeInfo
    /// `identity.system`). A node where it is not enabled refuses it.
    System {},
}

/// The params of a request that carries `access`: the operation's own fields plus `access`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WithAccess<T> {
    #[serde(flatten)]
    pub params: T,
    pub access: Access,
}

// ---------------------------------------------------------------------------------------------
// Node

/// `node.update`: a new token, a new endpoint, or both. Parsing rejects an update with neither.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "NodeUpdateWire")]
pub struct NodeUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeUpdateWire {
    #[serde(default)]
    node_token: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
}

impl TryFrom<NodeUpdateWire> for NodeUpdate {
    type Error = Error;

    fn try_from(wire: NodeUpdateWire) -> Result<NodeUpdate, Error> {
        if wire.node_token.is_none() && wire.endpoint.is_none() {
            return Err(Error::invalid_params(
                "node.update needs nodeToken, endpoint or both",
            ));
        }
        Ok(NodeUpdate {
            node_token: wire.node_token,
            endpoint: wire.endpoint,
        })
    }
}

/// `node.upgrade`: run another supervisor version, through happy-supervisor-boot (boot.md).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "NodeUpgradeWire")]
pub struct NodeUpgrade {
    /// A release version as the release pipeline accepts one (boot.md, What boot runs).
    pub version: String,
}

#[derive(Deserialize)]
struct NodeUpgradeWire {
    version: String,
}

impl TryFrom<NodeUpgradeWire> for NodeUpgrade {
    type Error = Error;

    fn try_from(wire: NodeUpgradeWire) -> Result<NodeUpgrade, Error> {
        let version = wire.version;
        let ok = version.len() <= 64
            && version.starts_with(|c: char| c.is_ascii_alphanumeric())
            && version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
        if !ok {
            return Err(Error::invalid_params(format!("bad version {version:?}")));
        }
        Ok(NodeUpgrade { version })
    }
}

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

// ---------------------------------------------------------------------------------------------
// System monitor (api.md, `node.monitor`)

/// `node.monitor`'s result: one live reading of the machine. An absent field is one this
/// machine cannot report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemMonitorSample {
    /// Milliseconds since the Unix epoch.
    pub sampled_at: u64,
    /// How often the node samples while it is watched.
    pub interval_ms: u64,
    pub host: MonitorHost,
    pub cpu: MonitorCpu,
    pub memory: MonitorMemory,
    pub gpus: Vec<MonitorGpu>,
    pub disks: Vec<MonitorDisk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_io: Option<MonitorDiskIo>,
    pub processes: MonitorProcesses,
    /// Oldest first, at most [`MONITOR_HISTORY_POINTS`], the last one this sample.
    pub history: Vec<MonitorHistoryPoint>,
}

/// The most points a `node.monitor` sample's `history` holds.
pub const MONITOR_HISTORY_POINTS: usize = 60;

/// The most processes a `node.monitor` sample's `processes.items` lists.
pub const MONITOR_PROCESS_ITEMS: usize = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorHost {
    pub hostname: String,
    pub platform: MonitorPlatform,
    pub arch: MonitorArch,
    /// The OS's name and version, such as `Debian GNU/Linux 13` or `macOS 15.1`.
    pub os_name: String,
    pub uptime_seconds: u64,
}

/// The OS, named as Node's `process.platform` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MonitorPlatform {
    #[serde(rename = "linux")]
    Linux,
    #[serde(rename = "darwin")]
    Darwin,
    #[serde(rename = "win32")]
    Win32,
}

/// The machine's architecture, named as Node's `process.arch` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MonitorArch {
    #[serde(rename = "x64")]
    X64,
    #[serde(rename = "arm64")]
    Arm64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorCpu {
    pub model: String,
    pub logical_cores: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_core_usage_percent: Option<Vec<f64>>,
    /// Over 1, 5 and 15 minutes. Windows has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_average: Option<[f64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mhz: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_celsius: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorMemory {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_used_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorGpu {
    pub name: String,
    pub vendor: GpuVendor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_celsius: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_watts: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorDisk {
    pub mount_point: String,
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_system: Option<String>,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

/// What the listed disks read and wrote per second since the previous sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorDiskIo {
    pub read_bytes_per_second: u64,
    pub write_bytes_per_second: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorProcesses {
    /// Every process, including those `items` leaves out.
    pub total: u32,
    /// Every thread of every process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u64>,
    /// The busiest processes, by CPU and then memory.
    pub items: Vec<MonitorProcess>,
}

/// A process by its name alone: its arguments and environment can hold secrets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorProcess {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ProcessState>,
    /// Percent of one core, so a busy multithreaded process goes past 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// Resident memory.
    pub memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
    /// Milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessState {
    Running,
    Sleeping,
    Stopped,
    Zombie,
    Idle,
    Other,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorHistoryPoint {
    pub sampled_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    pub memory_used_bytes: u64,
    /// The busiest GPU's usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_read_bytes_per_second: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_write_bytes_per_second: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// Processes

/// `exec.start` params without `access`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecStartParams {
    pub exec_id: ExecId,
    pub argv: Argv,
    pub cwd: AbsPath,
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Timeout>,
    #[serde(default)]
    pub log: LogSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxySpec>,
    /// A terminal of this size instead of pipes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty: Option<TtySize>,
    #[serde(default, skip_serializing_if = "Limits::is_none")]
    pub limits: Limits,
}

/// `exec.start` `limits` (api.md). An absent field is no limit. A node that cannot enforce one
/// it is given replies `sandbox_unavailable` (NodeInfo `limits`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    /// The memory the whole process tree may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<NonZeroU64>,
    /// The processes the tree may hold at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<NonZeroU32>,
    /// The CPU time each process of the tree may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<NonZeroU64>,
}

impl Limits {
    pub fn is_none(&self) -> bool {
        *self == Limits::default()
    }

    /// The names of the limits set here that `support` does not enforce.
    pub fn unsupported(&self, support: &LimitSupport) -> Vec<&'static str> {
        [
            (
                "memoryBytes",
                self.memory_bytes.is_some(),
                support.memory_bytes,
            ),
            ("processes", self.processes.is_some(), support.processes),
            (
                "cpuSeconds",
                self.cpu_seconds.is_some(),
                support.cpu_seconds,
            ),
        ]
        .into_iter()
        .filter(|(_, set, supported)| *set && !supported)
        .map(|(name, ..)| name)
        .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TtySizeWire")]
pub struct TtySize {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Deserialize)]
struct TtySizeWire {
    rows: u16,
    cols: u16,
}

impl TryFrom<TtySizeWire> for TtySize {
    type Error = String;

    fn try_from(wire: TtySizeWire) -> std::result::Result<TtySize, String> {
        if wire.rows == 0 || wire.cols == 0 {
            return Err(format!(
                "a terminal of {} rows and {} columns: both must be at least 1",
                wire.rows, wire.cols
            ));
        }
        Ok(TtySize {
            rows: wire.rows,
            cols: wire.cols,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecResizeParams {
    pub exec_id: ExecId,
    #[serde(flatten)]
    pub size: TtySize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeout {
    pub ms: u64,
    #[serde(with = "tagged_action")]
    pub action: TimeoutAction,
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

mod tagged_action {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::TimeoutAction;

    #[derive(Serialize, Deserialize)]
    struct Tagged {
        kind: TimeoutAction,
    }

    pub fn serialize<S: Serializer>(action: &TimeoutAction, s: S) -> Result<S::Ok, S::Error> {
        Tagged { kind: *action }.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<TimeoutAction, D::Error> {
        Ok(Tagged::deserialize(d)?.kind)
    }
}

/// Where a process's combined output log lives (api.md, Output logs). `limit_bytes` is checked
/// against the per-kind maximum when parsed; [`LogSpec::limit_bytes`] applies the default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    try_from = "LogSpecWire"
)]
pub enum LogSpec {
    Memory {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit_bytes: Option<u64>,
    },
    File {
        path: AbsPath,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit_bytes: Option<u64>,
    },
}

impl Default for LogSpec {
    fn default() -> LogSpec {
        LogSpec::Memory { limit_bytes: None }
    }
}

impl LogSpec {
    /// The size limit, with the default for its kind applied.
    pub fn limit_bytes(&self) -> u64 {
        match self {
            LogSpec::Memory { limit_bytes } => limit_bytes.unwrap_or(DEFAULT_MEMORY_LOG_BYTES),
            LogSpec::File { limit_bytes, .. } => limit_bytes.unwrap_or(DEFAULT_FILE_LOG_BYTES),
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum LogSpecWire {
    Memory {
        #[serde(default)]
        limit_bytes: Option<u64>,
    },
    File {
        path: AbsPath,
        #[serde(default)]
        limit_bytes: Option<u64>,
    },
}

impl TryFrom<LogSpecWire> for LogSpec {
    type Error = Error;

    fn try_from(wire: LogSpecWire) -> Result<LogSpec, Error> {
        let (spec, max) = match wire {
            LogSpecWire::Memory { limit_bytes } => {
                (LogSpec::Memory { limit_bytes }, MAX_MEMORY_LOG_BYTES)
            }
            LogSpecWire::File { path, limit_bytes } => {
                (LogSpec::File { path, limit_bytes }, MAX_FILE_LOG_BYTES)
            }
        };
        match spec.limit_bytes() {
            0 => Err(Error::invalid_params("log limitBytes must be positive")),
            n if n > max => Err(Error::invalid_params(format!(
                "log limitBytes is {n}, at most {max} are allowed"
            ))),
            _ => Ok(spec),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecStartResult {
    pub exec_id: ExecId,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecWriteParams {
    pub exec_id: ExecId,
    pub data: Bytes,
    #[serde(default)]
    pub eof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KillSignal {
    /// SIGINT, as Ctrl-C at a terminal.
    Interrupt,
    Terminate,
    Kill,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecKillParams {
    pub exec_id: ExecId,
    pub signal: KillSignal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecListResult {
    pub execs: Vec<ExecSummary>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecLogParams {
    pub exec_id: ExecId,
    #[serde(default)]
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecLogResult {
    pub data: Bytes,
    pub offset: u64,
    pub total_bytes: u64,
    pub retained: Vec<ByteRange>,
}

/// `[start, end)` in logical log offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

// ---------------------------------------------------------------------------------------------
// The credential proxy (docs/proxy.md)

/// `exec.start`'s `proxy`: the hosts whose HTTP(S) requests go through the control plane, and the
/// token the node attaches to each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ProxySpecWire")]
pub struct ProxySpec {
    pub token: ProxyToken,
    pub hosts: Vec<HostPattern>,
}

#[derive(Deserialize)]
struct ProxySpecWire {
    token: ProxyToken,
    hosts: Vec<HostPattern>,
}

impl TryFrom<ProxySpecWire> for ProxySpec {
    type Error = Error;

    fn try_from(wire: ProxySpecWire) -> Result<Self, Error> {
        if wire.hosts.len() > MAX_PROXY_HOSTS {
            return Err(Error::invalid_params(format!(
                "proxy hosts has {} entries, at most {MAX_PROXY_HOSTS} are allowed",
                wire.hosts.len()
            )));
        }
        Ok(ProxySpec {
            token: wire.token,
            hosts: wire.hosts,
        })
    }
}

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

/// One `hosts` entry, lowercase and without a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum HostPattern {
    /// Exactly this name.
    Exact(String),
    /// `*.suffix`: every name under `suffix`, not `suffix` itself.
    Suffix(String),
}

impl HostPattern {
    /// Whether `host` (any case, a trailing dot allowed) is covered.
    pub fn matches(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        match self {
            HostPattern::Exact(name) => host == *name,
            HostPattern::Suffix(suffix) => host
                .strip_suffix(suffix.as_str())
                .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
        }
    }
}

impl TryFrom<String> for HostPattern {
    type Error = Error;

    fn try_from(pattern: String) -> Result<Self, Error> {
        let name = pattern
            .strip_suffix('.')
            .unwrap_or(&pattern)
            .to_ascii_lowercase();
        let (wildcard, name) = match name.strip_prefix("*.") {
            Some(suffix) => (true, suffix.to_owned()),
            None => (false, name),
        };
        let bad = |why: &str| Error::invalid_params(format!("proxy host {pattern:?} {why}"));
        if name.parse::<std::net::IpAddr>().is_ok() || name.starts_with('[') {
            return Err(bad("is an IP address, and only DNS names are allowed"));
        }
        let valid = (1..=253).contains(&name.len())
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        if !valid {
            return Err(bad("is not a DNS name or `*.` and a DNS name"));
        }
        Ok(if wildcard {
            HostPattern::Suffix(name)
        } else {
            HostPattern::Exact(name)
        })
    }
}

impl TryFrom<&str> for HostPattern {
    type Error = Error;

    fn try_from(pattern: &str) -> Result<Self, Error> {
        HostPattern::try_from(pattern.to_owned())
    }
}

impl From<HostPattern> for String {
    fn from(pattern: HostPattern) -> String {
        match pattern {
            HostPattern::Exact(name) => name,
            HostPattern::Suffix(suffix) => format!("*.{suffix}"),
        }
    }
}

uuid_type!(
    /// A proxy stream: a UUIDv7 the node chooses for each forwarded request.
    StreamId
);

impl StreamId {
    pub fn generate() -> StreamId {
        StreamId(Uuid::now_v7())
    }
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
    pub const KINDS: [&str; 6] = [
        "proxy.request",
        "proxy.response",
        "proxy.body",
        "proxy.end",
        "proxy.reset",
        "proxy.credit",
    ];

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

// ---------------------------------------------------------------------------------------------
// TCP tunnels (docs/tunnels.md)

/// `tcp.open`'s params.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TcpOpenWire", into = "TcpOpenWire")]
pub struct TcpOpenParams {
    pub stream_id: StreamId,
    pub port: u16,
    pub target: TcpTarget,
}

/// Where a tunnel connects (tunnels.md, Opening).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpTarget {
    /// The node's loopback, or the loopback as a running process sees it.
    Loopback {
        host: LoopbackHost,
        exec_id: Option<ExecId>,
    },
    /// Any other host, from the node's own network, where `egress` allows it.
    Remote {
        host: RemoteHost,
        egress: crate::policy::Egress,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcpOpenWire {
    stream_id: StreamId,
    host: String,
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exec_id: Option<ExecId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress: Option<crate::policy::Egress>,
}

impl TryFrom<TcpOpenWire> for TcpOpenParams {
    type Error = Error;

    fn try_from(wire: TcpOpenWire) -> Result<Self, Error> {
        if wire.port == 0 {
            return Err(Error::invalid_params("port must be 1 to 65535, got 0"));
        }
        let target = match LoopbackHost::parse(&wire.host) {
            Some(host) => TcpTarget::Loopback {
                host,
                exec_id: wire.exec_id,
            },
            None => {
                let host = RemoteHost::try_from(wire.host)?;
                if wire.exec_id.is_some() {
                    return Err(Error::invalid_params(format!(
                        "execId reaches a process's loopback, not {host}"
                    )));
                }
                let Some(egress) = wire.egress else {
                    return Err(Error::invalid_params(format!(
                        "a tunnel to {host}, which is not loopback, needs egress"
                    )));
                };
                egress.validate()?;
                TcpTarget::Remote { host, egress }
            }
        };
        Ok(TcpOpenParams {
            stream_id: wire.stream_id,
            port: wire.port,
            target,
        })
    }
}

impl From<TcpOpenParams> for TcpOpenWire {
    fn from(params: TcpOpenParams) -> TcpOpenWire {
        let (host, exec_id, egress) = match params.target {
            TcpTarget::Loopback { host, exec_id } => (host.into(), exec_id, None),
            TcpTarget::Remote { host, egress } => (host.0, None, Some(egress)),
        };
        TcpOpenWire {
            stream_id: params.stream_id,
            host,
            port: params.port,
            exec_id,
            egress,
        }
    }
}

/// A tunnel's host that is not loopback: a DNS name or an IP literal, lowercase, with no
/// trailing dot or IPv6 brackets, and IP literals canonical (IPv4-mapped as IPv4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteHost(String);

impl RemoteHost {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RemoteHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for RemoteHost {
    type Error = Error;

    fn try_from(host: String) -> Result<Self, Error> {
        let bare = host.strip_suffix('.').unwrap_or(&host);
        let bare = bare
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(bare);
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            return Ok(RemoteHost(ip.to_canonical().to_string()));
        }
        match HostPattern::try_from(bare) {
            Ok(HostPattern::Exact(name)) => Ok(RemoteHost(name)),
            _ => Err(Error::invalid_params(format!(
                "a tunnel reaches a DNS name or an IP address, not {host:?}"
            ))),
        }
    }
}

/// The loopback hosts a tunnel reaches without an egress policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopbackHost {
    /// `127.0.0.1`.
    V4,
    /// `::1`.
    V6,
    /// `localhost`: `::1`, then `127.0.0.1`.
    Localhost,
}

impl LoopbackHost {
    /// The addresses to try, in order.
    pub fn addresses(self) -> &'static [std::net::IpAddr] {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
        match self {
            LoopbackHost::V4 => &[V4],
            LoopbackHost::V6 => &[V6],
            LoopbackHost::Localhost => &[V6, V4],
        }
    }
}

impl LoopbackHost {
    /// `127.0.0.1`, `::1` or `localhost`, exactly as written; `None` for any other host.
    fn parse(host: &str) -> Option<LoopbackHost> {
        match host {
            "127.0.0.1" => Some(LoopbackHost::V4),
            "::1" => Some(LoopbackHost::V6),
            "localhost" => Some(LoopbackHost::Localhost),
            _ => None,
        }
    }
}

impl From<LoopbackHost> for String {
    fn from(host: LoopbackHost) -> String {
        match host {
            LoopbackHost::V4 => "127.0.0.1",
            LoopbackHost::V6 => "::1",
            LoopbackHost::Localhost => "localhost",
        }
        .to_string()
    }
}

/// Bytes of a tunnel, at most [`MAX_TCP_DATA_BYTES`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpData {
    pub stream_id: StreamId,
    pub data: Bytes,
}

/// The sender's half-close.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpEnd {
    pub stream_id: StreamId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpReset {
    pub stream_id: StreamId,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpCredit {
    pub stream_id: StreamId,
    pub bytes: u64,
}

/// One `tcp.*` stream message, in either direction, as `{"kind": …, "body": …}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body")]
pub enum TcpMessage {
    #[serde(rename = "tcp.data")]
    Data(TcpData),
    #[serde(rename = "tcp.end")]
    End(TcpEnd),
    #[serde(rename = "tcp.reset")]
    Reset(TcpReset),
    #[serde(rename = "tcp.credit")]
    Credit(TcpCredit),
}

impl TcpMessage {
    pub const KINDS: [&str; 4] = ["tcp.data", "tcp.end", "tcp.reset", "tcp.credit"];

    pub fn kind(&self) -> &'static str {
        match self {
            TcpMessage::Data(_) => "tcp.data",
            TcpMessage::End(_) => "tcp.end",
            TcpMessage::Reset(_) => "tcp.reset",
            TcpMessage::Credit(_) => "tcp.credit",
        }
    }

    pub fn stream_id(&self) -> StreamId {
        match self {
            TcpMessage::Data(m) => m.stream_id,
            TcpMessage::End(m) => m.stream_id,
            TcpMessage::Reset(m) => m.stream_id,
            TcpMessage::Credit(m) => m.stream_id,
        }
    }

    /// Parses a received message of one of [`TcpMessage::KINDS`].
    pub fn parse(kind: &str, body: Value) -> Result<TcpMessage, String> {
        crate::wire::from_value(tagged(kind, body))
    }
}

// ---------------------------------------------------------------------------------------------
// Files

/// `fs.stat` and `fs.list` params without `access`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsPathParams {
    pub path: AbsPath,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadParams {
    pub path: AbsPath,
    #[serde(default)]
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Resolves `path` beneath this directory, through no symlink (api.md, `fs.read`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beneath: Option<AbsPath>,
    /// Reads only if `path` is still the file an earlier read reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileId>,
}

/// One file as `fs.read` found it: its identity, size and change times. Opaque to the control
/// plane, which only compares it whole.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FileId(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WriteMode {
    Create,
    Overwrite,
    Append,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsWriteParams {
    pub path: AbsPath,
    pub data: Bytes,
    pub mode: WriteMode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsMkdirParams {
    pub path: AbsPath,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsRemoveParams {
    pub path: AbsPath,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsRenameParams {
    pub from: AbsPath,
    pub to: AbsPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsStat {
    pub kind: FileKind,
    pub size: u64,
    pub modified_ms: i64,
    pub readonly: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub kind: FileKind,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListResult {
    pub entries: Vec<DirEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadResult {
    pub data: Bytes,
    pub size: u64,
    /// The file read. A node older than `file` leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileId>,
}

// ---------------------------------------------------------------------------------------------
// Watching

/// `watch.start` params without `access`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchStartParams {
    pub watch_id: WatchId,
    pub path: AbsPath,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchStopParams {
    pub watch_id: WatchId,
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
// Screens (api.md, Screens; screens.md)

id_type!(ScreenId, "streamId");

/// The most screen streams a node runs at once (api.md, Limits).
pub const MAX_SCREENS: usize = 8;
/// The most viewers in one `screen.viewers` set.
pub const MAX_SCREEN_VIEWERS: usize = 256;

/// What a screen stream captures: an X11 display on Linux, one app's windows on macOS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScreenSource {
    /// An X11 display name, such as `:99`.
    Display(String),
    /// A macOS app: its bundle ID, such as `com.google.Chrome`, or the absolute path of its
    /// `.app`, such as `/Applications/MyGame.app`.
    App(String),
}

/// How `screen.start` launches its app (api.md, `screen.start`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenLaunch {
    /// Arguments for the app, as `open --args` passes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Environment variables added to the app's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// A new instance even when the app already runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
}

/// The most arguments, and environment variables, a `launch` carries.
pub const MAX_SCREEN_LAUNCH_ARGS: usize = 256;
/// The most bytes of a `window` title substring.
pub const MAX_SCREEN_WINDOW: usize = 256;

/// A 32-byte key (`mediaKey`, `controlKey`), a CBOR byte string on the wire. Its `Debug` prints
/// nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key32(pub [u8; 32]);

impl std::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

impl Serialize for Key32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Key32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = byte_string(d)?;
        let len = bytes.len();
        bytes
            .try_into()
            .map(Key32)
            .map_err(|_| serde::de::Error::custom(format!("a key is 32 bytes, got {len}")))
    }
}

/// How to reach the MoQ relay (screens.md, Relay). `url` may hold the token, so `Debug` prints
/// neither.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayCredentials {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The MoQ versions to offer, in order of preference, such as `moq-transport-18`.
    pub protocols: Vec<String>,
    /// When the credentials stop working, Unix milliseconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for RelayCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCredentials")
            .field("url", &"<redacted>")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("protocols", &self.protocols)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenStartParams {
    pub stream_id: ScreenId,
    /// `None` lets the node choose: its own `DISPLAY`, else the lowest-numbered X server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<ScreenSource>,
    /// Launch `source.app` first (macOS). Without it the app must already run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch: Option<ScreenLaunch>,
    /// Capture only the app's window whose title contains this, ignoring case (macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// 1 to 60.
    pub max_fps: u32,
    /// Caps `video/0`'s height, 144 to 1440.
    pub max_height: u32,
    pub relay: RelayCredentials,
    /// The host broadcast's path, `streams/<previewId>`.
    pub broadcast: String,
    pub media_key: Key32,
    pub control_key: Key32,
    /// The sender in each host track's key, the preview ID.
    pub sender: String,
}

pub const DEFAULT_SCREEN_FPS: u32 = 60;
pub const DEFAULT_SCREEN_MAX_HEIGHT: u32 = 1440;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScreenStartWire {
    stream_id: ScreenId,
    #[serde(default)]
    source: Option<ScreenSource>,
    #[serde(default)]
    launch: Option<ScreenLaunch>,
    #[serde(default)]
    window: Option<String>,
    #[serde(default)]
    max_fps: Option<u32>,
    #[serde(default)]
    max_height: Option<u32>,
    relay: RelayCredentials,
    broadcast: String,
    media_key: Key32,
    control_key: Key32,
    sender: String,
}

impl<'de> Deserialize<'de> for ScreenStartParams {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = ScreenStartWire::deserialize(d)?;
        let bad = |what: String| serde::de::Error::custom(what);
        let max_fps = wire.max_fps.unwrap_or(DEFAULT_SCREEN_FPS);
        if !(1..=60).contains(&max_fps) {
            return Err(bad(format!("maxFps must be 1 to 60, got {max_fps}")));
        }
        let max_height = wire.max_height.unwrap_or(DEFAULT_SCREEN_MAX_HEIGHT);
        if !(144..=1440).contains(&max_height) {
            return Err(bad(format!(
                "maxHeight must be 144 to 1440, got {max_height}"
            )));
        }
        match &wire.source {
            Some(ScreenSource::Display(name)) if !valid_display(name) => {
                return Err(bad(format!("bad X11 display {name:?}")));
            }
            Some(ScreenSource::App(id)) if !valid_app(id) => {
                return Err(bad(format!(
                    "bad app {id:?}: a bundle ID or the absolute path of an .app"
                )));
            }
            _ => {}
        }
        if let Some(launch) = &wire.launch {
            if !matches!(wire.source, Some(ScreenSource::App(_))) {
                return Err(bad("launch needs source.app".to_string()));
            }
            if launch.args.len() > MAX_SCREEN_LAUNCH_ARGS
                || launch.env.len() > MAX_SCREEN_LAUNCH_ARGS
            {
                return Err(bad(format!(
                    "launch takes at most {MAX_SCREEN_LAUNCH_ARGS} args and env variables"
                )));
            }
            let nul = launch.args.iter().any(|a| a.contains('\0'))
                || launch
                    .env
                    .iter()
                    .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'));
            if nul {
                return Err(bad(
                    "launch args and env may not hold NUL, and env names no '='".to_string(),
                ));
            }
        }
        if let Some(window) = &wire.window {
            if !matches!(wire.source, Some(ScreenSource::App(_))) {
                return Err(bad("window needs source.app".to_string()));
            }
            if window.is_empty() || window.len() > MAX_SCREEN_WINDOW {
                return Err(bad(format!(
                    "window must be 1 to {MAX_SCREEN_WINDOW} bytes"
                )));
            }
        }
        if !valid_broadcast(&wire.broadcast) {
            return Err(bad(format!("bad broadcast path {:?}", wire.broadcast)));
        }
        if !valid_sender(&wire.sender) {
            return Err(bad(format!("bad sender {:?}", wire.sender)));
        }
        if wire.relay.protocols.is_empty() {
            return Err(bad("relay.protocols is empty".to_string()));
        }
        Ok(ScreenStartParams {
            stream_id: wire.stream_id,
            source: wire.source,
            launch: wire.launch,
            window: wire.window,
            max_fps,
            max_height,
            relay: wire.relay,
            broadcast: wire.broadcast,
            media_key: wire.media_key,
            control_key: wire.control_key,
            sender: wire.sender,
        })
    }
}

/// `:N` or `:N.S`, with an optional host before the colon.
fn valid_display(name: &str) -> bool {
    let Some((host, rest)) = name.rsplit_once(':') else {
        return false;
    };
    let mut parts = rest.split('.');
    let number = parts.next().unwrap_or_default();
    let screen = parts.next();
    name.len() <= 64
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && screen.is_none_or(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_none()
}

/// A bundle ID, or the absolute, normalized path of an `.app`.
fn valid_app(app: &str) -> bool {
    if app.starts_with('/') {
        return app.len() <= 1024
            && app.trim_end_matches('/').ends_with(".app")
            && !app.contains('\0')
            && app
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "." | ".."));
    }
    valid_bundle_id(app)
}

fn valid_bundle_id(id: &str) -> bool {
    (1..=255).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Slash-separated parts of `[A-Za-z0-9_.-]`, none empty, at most 256 bytes.
fn valid_broadcast(path: &str) -> bool {
    (1..=256).contains(&path.len())
        && path.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        })
}

fn valid_sender(sender: &str) -> bool {
    (1..=128).contains(&sender.len())
        && sender
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Which input a screen stream applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenInput {
    pub keyboard: bool,
    pub mouse: bool,
    pub gamepad: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenStartResult {
    /// The captured size, before any scaling.
    pub width: u32,
    pub height: u32,
    /// The source captured, as resolved when the params left it to the node.
    pub source: ScreenSource,
    pub audio: bool,
    pub input: ScreenInput,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenRelayParams {
    pub stream_id: ScreenId,
    pub relay: RelayCredentials,
}

/// A viewer ID: 128 random bits as 32 lowercase hex digits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ViewerId(String);

impl ViewerId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The ID's 16 bytes, as a `pong` names its viewer.
    pub fn bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&self.0[2 * i..2 * i + 2], 16).unwrap_or_default();
        }
        out
    }
}

impl TryFrom<String> for ViewerId {
    type Error = Error;

    fn try_from(id: String) -> Result<Self, Error> {
        if id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(ViewerId(id))
        } else {
            Err(Error::invalid_params(format!(
                "viewerId must be 32 lowercase hex digits, got {id:?}"
            )))
        }
    }
}

impl TryFrom<&str> for ViewerId {
    type Error = Error;

    fn try_from(id: &str) -> Result<Self, Error> {
        ViewerId::try_from(id.to_owned())
    }
}

impl From<ViewerId> for String {
    fn from(id: ViewerId) -> String {
        id.0
    }
}

impl std::fmt::Display for ViewerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenViewer {
    pub viewer_id: ViewerId,
    /// Whether the viewer may send input.
    pub control: bool,
    /// Unix milliseconds. Past it the viewer is dropped.
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenViewersParams {
    pub stream_id: ScreenId,
    pub set: Vec<ScreenViewer>,
}

impl<'de> Deserialize<'de> for ScreenViewersParams {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            stream_id: ScreenId,
            set: Vec<ScreenViewer>,
        }
        let wire = Wire::deserialize(d)?;
        if wire.set.len() > MAX_SCREEN_VIEWERS {
            return Err(serde::de::Error::custom(format!(
                "at most {MAX_SCREEN_VIEWERS} viewers, got {}",
                wire.set.len()
            )));
        }
        let mut ids: Vec<&ViewerId> = wire.set.iter().map(|v| &v.viewer_id).collect();
        ids.sort();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(serde::de::Error::custom("a viewerId appears twice"));
        }
        Ok(ScreenViewersParams {
            stream_id: wire.stream_id,
            set: wire.set,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenStopParams {
    pub stream_id: ScreenId,
}

/// Why a screen stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenEndReason {
    Stopped,
    DisplayGone,
    AppQuit,
    RelayFailed,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenEnded {
    pub stream_id: ScreenId,
    pub reason: ScreenEndReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A p50 and p95 in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Percentiles {
    pub p50: f32,
    pub p95: f32,
}

/// One ladder layer in `screen.stats`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LayerStats {
    /// 0, 1 or 2: `video/<layer>`.
    pub layer: u8,
    pub width: u32,
    pub height: u32,
    /// Whether the relay forwards a subscription for it, so it is encoded.
    pub active: bool,
    pub fps: f32,
    pub kbps: u32,
    pub target_kbps: u32,
    /// IDRs made in the interval.
    pub idrs: u32,
    /// Allow-listed viewers that reported this layer in the interval.
    pub viewers: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenStats {
    pub stream_id: ScreenId,
    /// The interval the numbers cover, in milliseconds.
    pub interval_ms: u32,
    pub capture_ms: Percentiles,
    pub convert_ms: Percentiles,
    pub encode_ms: Percentiles,
    /// From capture to the frame handed to the relay session.
    pub publish_ms: Percentiles,
    pub layers: Vec<LayerStats>,
    /// Allow-listed viewers.
    pub viewers: u32,
    /// Viewer broadcasts seen that are not on the allow-list.
    pub ignored_broadcasts: u32,
    /// Input and feedback objects dropped: failed AEAD, replayed, or malformed.
    pub dropped_objects: u32,
    pub audio: bool,
}

/// The snapshot width `screen.snapshot` defaults to: what vision models take without scaling.
pub const DEFAULT_SCREEN_SNAPSHOT_WIDTH: u32 = 1568;
/// The most actions in one `screen.act`.
pub const MAX_SCREEN_ACTIONS: usize = 64;
/// The longest one `wait` of `screen.act`, in milliseconds.
pub const MAX_SCREEN_WAIT_MS: u32 = 5_000;
/// The longest all of one `screen.act`'s waits together, in milliseconds.
pub const MAX_SCREEN_ACT_WAIT_MS: u32 = 30_000;
/// The most characters one `type` of `screen.act` types.
pub const MAX_SCREEN_TYPE_CHARS: usize = 4_096;
/// The longest key name, combo included.
pub const MAX_SCREEN_KEY_NAME: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenImageFormat {
    #[default]
    Jpeg,
    Png,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenSnapshotParams {
    pub stream_id: ScreenId,
    /// The snapshot's most pixels across, 64 to 4096; never upscaled.
    pub max_width: u32,
    pub format: ScreenImageFormat,
}

impl<'de> Deserialize<'de> for ScreenSnapshotParams {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            stream_id: ScreenId,
            #[serde(default)]
            max_width: Option<u32>,
            #[serde(default)]
            format: ScreenImageFormat,
        }
        let wire = Wire::deserialize(d)?;
        let max_width = wire.max_width.unwrap_or(DEFAULT_SCREEN_SNAPSHOT_WIDTH);
        if !(64..=4096).contains(&max_width) {
            return Err(serde::de::Error::custom(format!(
                "maxWidth must be 64 to 4096, got {max_width}"
            )));
        }
        Ok(ScreenSnapshotParams {
            stream_id: wire.stream_id,
            max_width,
            format: wire.format,
        })
    }
}

/// The newest captured frame, scaled to fit `maxWidth`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenSnapshot {
    /// The snapshot's own size, the space of `screen.act` coordinates.
    pub width: u32,
    pub height: u32,
    /// Captured pixels per snapshot pixel, 1 or more.
    pub scale: f32,
    pub format: ScreenImageFormat,
    pub data: Bytes,
}

/// A point in snapshot pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenPoint {
    pub x: i32,
    pub y: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenButton {
    #[default]
    Left,
    Right,
    Middle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenClick {
    pub x: i32,
    pub y: i32,
    /// Left when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<ScreenButton>,
    /// 1 to 3 (a double or triple click); 1 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenDrag {
    pub from: ScreenPoint,
    pub to: ScreenPoint,
}

/// Scrolls at a point, in wheel notches: positive `dy` down, positive `dx` right.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenScroll {
    pub x: i32,
    pub y: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub dx: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub dy: i32,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// A key name or combo, such as `cmd+shift+t`, `Return` or `w`: modifiers, then one key,
/// joined by `+`, case-insensitive (api.md, `screen.act`). It keeps its text and parses into
/// USB HID usages, modifiers first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScreenKeys {
    text: String,
    usages: Vec<u16>,
}

impl ScreenKeys {
    /// The HID usages (page 0x07): the modifiers, then the key.
    pub fn usages(&self) -> &[u16] {
        &self.usages
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// The USB HID usage (page 0x07) of a key name of `screen.act`, lowercase.
pub fn hid_usage(name: &str) -> Option<u16> {
    let bytes = name.as_bytes();
    if let [c] = bytes {
        return match c {
            b'a'..=b'z' => Some(0x04 + u16::from(c - b'a')),
            b'1'..=b'9' => Some(0x1e + u16::from(c - b'1')),
            b'0' => Some(0x27),
            b'-' => Some(0x2d),
            b'=' => Some(0x2e),
            b'[' => Some(0x2f),
            b']' => Some(0x30),
            b'\\' => Some(0x31),
            b';' => Some(0x33),
            b'\'' => Some(0x34),
            b'`' => Some(0x35),
            b',' => Some(0x36),
            b'.' => Some(0x37),
            b'/' => Some(0x38),
            _ => None,
        };
    }
    if let Some(n) = name.strip_prefix('f').and_then(|n| n.parse::<u16>().ok())
        && !name[1..].starts_with('0')
    {
        return match n {
            1..=12 => Some(0x3a + n - 1),
            13..=24 => Some(0x68 + n - 13),
            _ => None,
        };
    }
    Some(match name {
        "enter" | "return" => 0x28,
        "escape" | "esc" => 0x29,
        "backspace" => 0x2a,
        "tab" => 0x2b,
        "space" => 0x2c,
        "minus" => 0x2d,
        "equal" | "equals" => 0x2e,
        "bracketleft" => 0x2f,
        "bracketright" => 0x30,
        "backslash" => 0x31,
        "semicolon" => 0x33,
        "quote" => 0x34,
        "backquote" | "grave" => 0x35,
        "comma" => 0x36,
        "period" => 0x37,
        "slash" => 0x38,
        "capslock" => 0x39,
        "printscreen" => 0x46,
        "scrolllock" => 0x47,
        "pause" => 0x48,
        "insert" | "ins" => 0x49,
        "home" => 0x4a,
        "pageup" | "pgup" => 0x4b,
        "delete" | "del" | "forwarddelete" => 0x4c,
        "end" => 0x4d,
        "pagedown" | "pgdn" => 0x4e,
        "right" | "arrowright" => 0x4f,
        "left" | "arrowleft" => 0x50,
        "down" | "arrowdown" => 0x51,
        "up" | "arrowup" => 0x52,
        "ctrl" | "control" => 0xe0,
        "shift" => 0xe1,
        "alt" | "option" | "opt" => 0xe2,
        "cmd" | "command" | "meta" | "super" | "win" => 0xe3,
        _ => return None,
    })
}

/// Whether a HID usage is a modifier (left or right ctrl, shift, alt, cmd).
pub fn is_modifier(usage: u16) -> bool {
    (0xe0..=0xe7).contains(&usage)
}

impl TryFrom<String> for ScreenKeys {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        if text.is_empty() || text.len() > MAX_SCREEN_KEY_NAME {
            return Err(Error::invalid_params(format!(
                "a key name is 1 to {MAX_SCREEN_KEY_NAME} bytes, got {}",
                text.len()
            )));
        }
        let lower = text.to_ascii_lowercase();
        let parts: Vec<&str> = lower.split('+').collect();
        let mut usages = Vec::with_capacity(parts.len());
        for (i, part) in parts.iter().enumerate() {
            let usage = hid_usage(part.trim()).ok_or_else(|| {
                Error::invalid_params(format!("unknown key {part:?} in {text:?}"))
            })?;
            if i + 1 < parts.len() && !is_modifier(usage) {
                return Err(Error::invalid_params(format!(
                    "in {text:?}, only the last key may be other than ctrl, shift, alt or cmd"
                )));
            }
            if usages.contains(&usage) {
                return Err(Error::invalid_params(format!("{text:?} names a key twice")));
            }
            usages.push(usage);
        }
        Ok(ScreenKeys { text, usages })
    }
}

impl From<ScreenKeys> for String {
    fn from(keys: ScreenKeys) -> String {
        keys.text
    }
}

/// One step of `screen.act`: one key per object, as api.md writes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScreenAction {
    Move(ScreenPoint),
    Click(ScreenClick),
    Drag(ScreenDrag),
    Scroll(ScreenScroll),
    /// Text typed as is.
    Type(String),
    /// A key or combo pressed and released: modifiers down, the key down and up, modifiers up.
    Key(ScreenKeys),
    /// One key held down, until `keyUp` or the end of the call (unless `hold`).
    KeyDown(ScreenKeys),
    KeyUp(ScreenKeys),
    /// Milliseconds, at most [`MAX_SCREEN_WAIT_MS`].
    Wait(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenActParams {
    pub stream_id: ScreenId,
    pub actions: Vec<ScreenAction>,
    /// Keep keys and buttons the actions left down, past the call.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hold: bool,
}

impl<'de> Deserialize<'de> for ScreenActParams {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire {
            stream_id: ScreenId,
            actions: Vec<ScreenAction>,
            #[serde(default)]
            hold: bool,
        }
        let wire = Wire::deserialize(d)?;
        let bad = |what: String| serde::de::Error::custom(what);
        if wire.actions.is_empty() || wire.actions.len() > MAX_SCREEN_ACTIONS {
            return Err(bad(format!(
                "actions holds 1 to {MAX_SCREEN_ACTIONS} actions, got {}",
                wire.actions.len()
            )));
        }
        let mut waited = 0u32;
        for action in &wire.actions {
            match action {
                ScreenAction::Wait(ms) => {
                    if *ms > MAX_SCREEN_WAIT_MS {
                        return Err(bad(format!(
                            "a wait is at most {MAX_SCREEN_WAIT_MS} ms, got {ms}"
                        )));
                    }
                    waited += ms;
                }
                ScreenAction::Type(text) => {
                    let chars = text.chars().count();
                    if chars == 0 || chars > MAX_SCREEN_TYPE_CHARS || text.contains('\0') {
                        return Err(bad(format!(
                            "type takes 1 to {MAX_SCREEN_TYPE_CHARS} characters and no NUL"
                        )));
                    }
                }
                ScreenAction::Click(click) => {
                    if !(1..=3).contains(&click.count.unwrap_or(1)) {
                        return Err(bad("a click's count is 1 to 3".to_string()));
                    }
                }
                ScreenAction::Scroll(scroll) => {
                    if scroll.dx.abs() > 100 || scroll.dy.abs() > 100 {
                        return Err(bad("a scroll is at most 100 notches each way".to_string()));
                    }
                }
                ScreenAction::KeyDown(keys) | ScreenAction::KeyUp(keys) => {
                    if keys.usages().len() != 1 {
                        return Err(bad(format!(
                            "keyDown and keyUp take one key, got {:?}",
                            keys.as_str()
                        )));
                    }
                }
                ScreenAction::Move(_) | ScreenAction::Drag(_) | ScreenAction::Key(_) => {}
            }
        }
        if waited > MAX_SCREEN_ACT_WAIT_MS {
            return Err(bad(format!(
                "the waits of one call are at most {MAX_SCREEN_ACT_WAIT_MS} ms together, got {waited}"
            )));
        }
        Ok(ScreenActParams {
            stream_id: wire.stream_id,
            actions: wire.actions,
            hold: wire.hold,
        })
    }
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
    /// What screen streaming this node can do. Absent on a node older than screens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen: Option<ScreenInfo>,
}

/// NodeInfo's `screen` (node-info.md).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenInfo {
    /// Whether `screen.start` can capture anything here.
    pub capture: bool,
    pub sources: Vec<ScreenSourceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder: Option<ScreenEncoder>,
    pub input: ScreenInput,
    pub audio: bool,
    /// Why something above is missing, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// macOS: what the screen worker has been granted. Absent elsewhere, and while no worker
    /// runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<ScreenPermissions>,
}

/// The macOS privacy permissions a screen stream needs (node-info.md, `screen`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenPermissions {
    /// Screen Recording: capture, and the captured app's audio.
    pub screen_recording: bool,
    /// Accessibility: input.
    pub accessibility: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenSourceKind {
    X11,
    Sck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenEncoder {
    /// happy-h264, the safe-Rust encoder (Linux).
    #[serde(rename = "happy-h264")]
    HappyH264,
    /// What nodes before happy-h264 report.
    Openh264,
    Vaapi,
    Videotoolbox,
}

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

// The examples use Unix paths, which are not absolute on Windows.
#[cfg(all(test, unix))]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{Value as Json, json};

    use super::*;
    use crate::testkit::cbor;
    use crate::wire::{from_cbor, from_value, to_cbor};

    /// Fields that travel as text until every peer reads them (api.md, Key registry): a number
    /// an older peer lacks loses the session, and every `fs.read` reply carries `file`.
    const NOT_YET_NUMBERED: &[&str] = &[
        "beneath",
        "file",
        "boot",
        "bootVersion",
        "running",
        "previous",
        "target",
        "restarts",
        "lastExit",
        // node.monitor
        "sampledAt",
        "intervalMs",
        "platform",
        "osName",
        "uptimeSeconds",
        "usagePercent",
        "perCoreUsagePercent",
        "loadAverage",
        "speedMhz",
        "temperatureCelsius",
        "usedBytes",
        "cachedBytes",
        "swapUsedBytes",
        "memoryTotalBytes",
        "memoryUsedBytes",
        "powerWatts",
        "device",
        "diskIo",
        "readBytesPerSecond",
        "writeBytesPerSecond",
        "total",
        "threads",
        "items",
        "parentPid",
        "user",
        "cpuPercent",
        "startedAt",
        "history",
        "gpuPercent",
        "diskReadBytesPerSecond",
        "diskWriteBytesPerSecond",
        // tcp.open egress
        "rules",
        // NodeInfo `personal`
        "personal",
        // Screens
        "screen",
        "screens",
        "display",
        "source",
        "url",
        "app",
        "maxFps",
        "maxHeight",
        "relay",
        "protocols",
        "expiresAt",
        "broadcast",
        "mediaKey",
        "controlKey",
        "sender",
        "width",
        "height",
        "audio",
        "input",
        "keyboard",
        "mouse",
        "gamepad",
        "set",
        "viewerId",
        "control",
        "intervalMs",
        "captureMs",
        "convertMs",
        "encodeMs",
        "publishMs",
        "p50",
        "p95",
        "layers",
        "layer",
        "active",
        "fps",
        "kbps",
        "targetKbps",
        "idrs",
        "viewers",
        "ignoredBroadcasts",
        "droppedObjects",
        "capture",
        "sources",
        "encoder",
        "permissions",
        "screenRecording",
        "accessibility",
        "launch",
        "args",
        "fresh",
        "window",
        "maxWidth",
        "format",
        "scale",
        "actions",
        "hold",
        "move",
        "click",
        "drag",
        "scroll",
        "type",
        "key",
        "keyDown",
        "keyUp",
        "wait",
        "x",
        "y",
        "dx",
        "dy",
        "button",
        "count",
        "to",
    ];

    /// Parses the CBOR that `literal` stands for as `T`, checks that `T` encodes back to the
    /// same CBOR (nulls and omitted fields being equal), and returns it.
    fn round_trip<T: Serialize + DeserializeOwned>(literal: Json) -> T {
        let bytes = to_cbor(&cbor(literal.clone()));
        let parsed: T = from_cbor(&bytes).unwrap();
        let encoded = to_cbor(&parsed);
        let mut unregistered = crate::wire::text_keys(&encoded);
        unregistered.retain(|key| !NOT_YET_NUMBERED.contains(&key.as_str()));
        assert!(
            unregistered.is_empty(),
            "field names missing from wire::REGISTRY: {unregistered:?}"
        );
        let again: Value = from_cbor(&encoded).unwrap();
        assert_eq!(canon(crate::testkit::json(again)), canon(literal));
        parsed
    }

    /// Drops null map entries, so a field written as `null` equals one that was omitted.
    fn canon(json: serde_json::Value) -> serde_json::Value {
        match json {
            serde_json::Value::Object(map) => serde_json::Value::Object(
                map.into_iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k, canon(v)))
                    .collect(),
            ),
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(canon).collect())
            }
            other => other,
        }
    }

    fn parse<T: DeserializeOwned>(literal: Json) -> T {
        from_value(cbor(literal)).unwrap()
    }

    fn rejects<T: DeserializeOwned + std::fmt::Debug>(literal: Json) -> String {
        from_value::<T>(cbor(literal)).unwrap_err()
    }

    fn u(id: &str) -> String {
        format!("u'{id}'")
    }

    fn policy_json() -> Json {
        json!({
          "filesystem": {
            "read":  { "default": "deny", "allow": ["/usr", "/home/me/repo"], "deny": [] },
            "write": { "default": "deny", "allow": ["/home/me/repo"], "deny": ["/home/me/repo/.git/hooks"] }
          },
          "network": { "mode": "host", "localBind": false, "unixSockets": false }
        })
    }

    fn node_info_json() -> Json {
        json!({
          "installationId": "tz4a98xxat96iws9zmbrgj3a",
          "name": "build-box-3",
          "hostname": "build-box-3.lan",
          "supervisorVersion": "0.1.0",
          "os": {
            "family": "linux",
            "name": "Debian GNU/Linux",
            "version": "13",
            "kernelVersion": "6.12.115+deb13.1-amd64",
            "arch": "x86_64"
          },
          "cpu": { "model": "AMD EPYC 9654 96-Core Processor", "physicalCores": 24, "logicalCores": 48 },
          "memory": { "totalBytes": 134217728000u64, "swapTotalBytes": 0 },
          "disks": [
            { "mountPoint": "/", "fileSystem": "ext4", "totalBytes": 1000000000000u64, "availableBytes": 400000000000u64, "removable": false }
          ],
          "gpus": [
            { "name": "NVIDIA L4", "vendor": "nvidia", "memoryBytes": 24152899584u64, "driverVersion": "580.82.07" }
          ],
          "sandbox": {
            "mechanism": "bubblewrap",
            "version": "0.11.0",
            "available": true,
            "reason": null,
            "baselineRead": ["/usr", "/bin", "/lib", "/lib64", "/etc"],
            "gaps": [
              "a command killed by a signal is reported as exiting with 128 plus the signal number",
              "32-bit x86 and x32 programs cannot run in the sandbox"
            ]
          },
          "identity": { "supervisorUser": "root", "workloadUser": "happy-workload", "root": true },
          "limits": { "memoryBytes": false, "processes": false, "cpuSeconds": true },
          "defaultEnv": { "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/me", "USER": "me", "LANG": "C.UTF-8" },
          "collectedAtMs": 1763496000000u64
        })
    }

    #[test]
    fn api_md_kinds_are_all_modeled() {
        let doc = include_str!("../docs/api.md");
        let mut commands = Vec::new();
        for line in doc.lines() {
            let Some(name) = line.strip_prefix("### `").and_then(|l| l.split('`').next()) else {
                continue;
            };
            if line.ends_with("(event)") {
                assert!(Event::KINDS.contains(&name), "event {name} is not modeled");
            } else {
                commands.push(
                    CommandKind::from_name(name)
                        .unwrap_or_else(|| panic!("{name} is not a CommandKind")),
                );
            }
        }
        // tunnels.md defines the one command api.md does not.
        assert!(include_str!("../docs/tunnels.md").contains("`tcp.open` is a **command**"));
        commands.push(CommandKind::TcpOpen);
        assert_eq!(commands, CommandKind::ALL);
    }

    const ID_A: &str = "0193a3b4-7c2e-7aa1-9f00-3c1d2e4f5a6b";
    const ID_B: &str = "0193a3b5-0000-7000-8000-000000000001";

    fn id(text: &str) -> Uuid {
        Uuid::parse_str(text).unwrap()
    }

    #[test]
    fn link_frames() {
        let hello: Frame = round_trip(
            json!({ "t": "hello", "session": u(ID_A), "cursor": u(ID_B), "nodeId": "n_1", "installationId": "tz4a98xxat96iws9zmbrgj3a", "version": "0.1.0" }),
        );
        assert_eq!(
            hello,
            Frame::Hello(Hello {
                session: Some(SessionId(id(ID_A))),
                cursor: Some(MsgId(id(ID_B))),
                node_id: "n_1".to_string(),
                installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
                version: "0.1.0".to_string(),
            })
        );
        round_trip::<Frame>(
            json!({ "t": "hello", "session": null, "cursor": null, "nodeId": "n_1", "installationId": "x", "version": "0.1.0" }),
        );
        let welcome: Frame = round_trip(
            json!({ "t": "welcome", "session": u(ID_A), "resumed": true, "cursor": u(ID_B), "resumeWindowMs": 300000 }),
        );
        assert_eq!(
            welcome,
            Frame::Welcome(Welcome {
                session: SessionId(id(ID_A)),
                resumed: true,
                cursor: Some(MsgId(id(ID_B))),
                resume_window_ms: 300000,
            })
        );
        let msg: Frame = round_trip(
            json!({ "t": "msg", "kind": "exec.start", "body": { "execId": "build-1" } }),
        );
        assert_eq!(
            msg,
            Frame::Msg(Msg {
                kind: "exec.start".to_string(),
                body: cbor(json!({ "execId": "build-1" })),
            })
        );
        let part: Frame =
            round_trip(json!({ "t": "part", "of": u(ID_A), "last": false, "data": "h'a3'" }));
        assert_eq!(
            part,
            Frame::Part(Part {
                of: MsgId(id(ID_A)),
                last: false,
                data: Bytes(vec![0xa3]),
            })
        );
        let ack: Frame = round_trip(json!({ "t": "ack", "cursor": u(ID_A) }));
        assert_eq!(
            ack,
            Frame::Ack(Ack {
                cursor: MsgId(id(ID_A))
            })
        );
        let bye: Frame = round_trip(
            json!({ "t": "bye", "reason": "revoked", "message": "node removed by admin" }),
        );
        assert_eq!(
            bye,
            Frame::Bye(Bye {
                reason: ByeReason::Revoked,
                message: Some("node removed by admin".to_string()),
            })
        );
        for reason in ["shutdown", "queue_overflow", "protocol_error"] {
            round_trip::<Frame>(json!({ "t": "bye", "reason": reason }));
        }
        assert!(rejects::<Frame>(json!({ "t": "ping" })).contains("unknown variant `ping`"));
        assert!(
            rejects::<Frame>(json!({ "t": "ack", "cursor": "h'0102'" }))
                .contains("a UUID is 16 bytes, got 2")
        );
        assert!(
            rejects::<Frame>(json!({ "t": "ack", "cursor": ID_A }))
                .contains("invalid type: string")
        );
        let unknown_keys: Frame = parse(json!({ "t": "ack", "cursor": u(ID_A), "future": 1 }));
        assert_eq!(
            unknown_keys,
            Frame::Ack(Ack {
                cursor: MsgId(id(ID_A))
            })
        );
    }

    #[test]
    fn replies() {
        let ok: Reply = round_trip(json!({ "to": u(ID_A), "ok": { "size": 1 } }));
        assert_eq!(
            ok,
            Reply {
                to: MsgId(id(ID_A)),
                outcome: Outcome::Ok(cbor(json!({ "size": 1 }))),
            }
        );
        let err: Reply = round_trip(
            json!({ "to": u(ID_B), "error": { "kind": "permission_denied", "message": "…" } }),
        );
        assert_eq!(
            crate::Result::<Value>::from(err.outcome),
            Err(Error::new(crate::ErrorKind::PermissionDenied, "…"))
        );
    }

    #[test]
    fn join_exchange() {
        let request: JoinRequest = round_trip(
            json!({ "joinToken": "jt_1", "installationId": "tz4a98xxat96iws9zmbrgj3a", "name": "build-box-3", "info": node_info_json() }),
        );
        assert_eq!(request.name, "build-box-3");
        let response: JoinResponse = round_trip(
            json!({ "nodeId": "n_1", "nodeToken": "nt_1", "endpoint": "wss://edge-2.control.example.com/nodes/connect" }),
        );
        assert_eq!(
            response.endpoint,
            "wss://edge-2.control.example.com/nodes/connect"
        );
        let error: JoinError = round_trip(json!({ "error": "token spent" }));
        assert_eq!(error.error, "token spent");
    }

    #[test]
    fn node_ready_and_node_info() {
        let info: NodeInfo = round_trip(node_info_json());
        assert_eq!(
            info.sandbox.mechanism,
            Mechanism::Bubblewrap {
                version: Some("0.11.0".to_string())
            }
        );
        assert_eq!(info.sandbox.require_available(), Ok(()));
        assert_eq!(info.os.arch, Arch::X86_64);
        assert_eq!(info.gpus[0].vendor, GpuVendor::Nvidia);
        assert_eq!(
            info.identity,
            IdentityInfo {
                supervisor_user: "root".to_string(),
                workload_user: Some("happy-workload".to_string()),
                root: true,
                temp_dir: None,
                system: None
            }
        );
        // Newer than the key registry, so its keys travel as text.
        let mut json = node_info_json();
        json["identity"]["system"] = json!({ "user": "root" });
        let parsed: NodeInfo = from_cbor(&to_cbor(&cbor(json))).unwrap();
        let encoded = to_cbor(&parsed);
        assert_eq!(crate::wire::text_keys(&encoded), ["system", "user"]);
        assert_eq!(
            from_cbor::<NodeInfo>(&encoded).unwrap().identity.system,
            Some(SystemInfo {
                user: "root".to_string()
            })
        );
        assert_eq!(
            info.limits,
            LimitSupport {
                memory_bytes: false,
                processes: false,
                cpu_seconds: true
            }
        );

        let ready = json!({ "kind": "node.ready", "body": {
            "info": node_info_json(),
            "previousSession": u(ID_A),
            "execs": [ { "execId": "build-1", "state": "running", "logBytes": 1200 } ],
            "watches": [ "w-1" ]
        }});
        let Event::NodeReady(ready) = round_trip(ready) else {
            panic!("not node.ready");
        };
        assert_eq!(ready.previous_session, Some(SessionId(id(ID_A))));
        assert_eq!(
            ready.execs,
            [ExecSummary {
                exec_id: ExecId::try_from("build-1").unwrap(),
                state: ExecState::Running,
                log_bytes: 1200,
            }]
        );
        assert_eq!(ready.watches, [WatchId::try_from("w-1").unwrap()]);
    }

    #[test]
    fn personal_node_info() {
        let mut json = node_info_json();
        json["personal"] = json!({});
        let info: NodeInfo = round_trip(json);
        assert_eq!(info.personal, Some(PersonalInfo {}));
        assert_eq!(round_trip::<NodeInfo>(node_info_json()).personal, None);
    }

    #[test]
    fn events_parse_by_kind() {
        let event = Event::parse(
            "exec.output",
            cbor(
                json!({ "execId": "build-1", "stream": "stdout", "data": "h'6869'", "droppedBytes": 0 }),
            ),
        );
        assert_eq!(
            event.unwrap().unwrap(),
            Event::ExecOutput(ExecOutput {
                exec_id: ExecId::try_from("build-1").unwrap(),
                stream: Stream::Stdout,
                data: Bytes(b"hi".to_vec()),
                dropped_bytes: 0,
            })
        );
        assert!(Event::parse("exec.start", cbor(json!({}))).is_none());
        assert!(Event::parse("exec.exit", cbor(json!({}))).unwrap().is_err());
    }

    #[test]
    fn sandbox_info_shapes() {
        let mac: SandboxInfo = round_trip(
            json!({ "mechanism": "seatbelt", "available": false, "reason": "sandbox-exec is missing", "baselineRead": [], "gaps": [] }),
        );
        assert_eq!(
            mac.require_available(),
            Err(Error::sandbox_unavailable("sandbox-exec is missing"))
        );
        let windows: SandboxInfo = round_trip(
            json!({ "mechanism": "none", "available": false, "reason": "Windows has no sandbox backend", "baselineRead": [], "gaps": [] }),
        );
        assert_eq!(windows.mechanism, Mechanism::None);
        let bwrap: SandboxInfo = round_trip(
            json!({ "mechanism": "bubblewrap", "version": "0.11.0", "available": true, "reason": null, "baselineRead": ["/usr"], "gaps": [] }),
        );
        assert_eq!(
            bwrap.mechanism,
            Mechanism::Bubblewrap {
                version: Some("0.11.0".to_string())
            }
        );
        let restricted: SandboxInfo = round_trip(
            json!({ "mechanism": "windows", "available": false, "reason": "run happy-supervisor install-sandbox as an administrator", "baselineRead": [], "gaps": [] }),
        );
        assert_eq!(restricted.mechanism, Mechanism::Windows);
        assert!(rejects::<SandboxInfo>(json!({ "mechanism": "seatbelt", "version": "1", "available": true, "reason": null, "baselineRead": [] })).contains("version is set for a mechanism other than bubblewrap"));
        assert!(rejects::<SandboxInfo>(json!({ "mechanism": "bubblewrap", "available": true, "reason": "x", "baselineRead": [] })).contains("an available sandbox has a reason"));
        assert!(rejects::<SandboxInfo>(json!({ "mechanism": "bubblewrap", "available": false, "reason": null, "baselineRead": [] })).contains("an unavailable sandbox has no reason"));
        assert!(rejects::<SandboxInfo>(json!({ "mechanism": "none", "available": true, "reason": null, "baselineRead": [] })).contains("mechanism none cannot be available"));
    }

    #[test]
    fn access() {
        assert_eq!(
            round_trip::<Access>(json!({ "mode": "raw" })),
            Access::Raw {}
        );
        let Access::Sandboxed { policy } =
            round_trip(json!({ "mode": "sandboxed", "policy": policy_json() }))
        else {
            panic!("not sandboxed");
        };
        assert_eq!(
            policy.write.allow,
            [std::path::PathBuf::from("/home/me/repo")]
        );
        assert!(
            rejects::<Access>(json!({ "mode": "sandboxed" })).contains("missing field `policy`")
        );
        assert!(
            rejects::<Access>(json!({ "mode": "raw", "policy": policy_json() }))
                .contains("unknown field `policy`")
        );
        assert_eq!(
            round_trip::<Access>(json!({ "mode": "system" })),
            Access::System {}
        );
        assert!(
            rejects::<Access>(json!({ "mode": "system", "policy": policy_json() }))
                .contains("unknown field `policy`")
        );
        assert!(rejects::<Access>(json!({ "mode": "root" })).contains("unknown variant `root`"));
    }

    #[test]
    fn exec_start() {
        let params = json!({
          "execId": "build-1",
          "argv": ["/usr/bin/make", "-j8"],
          "cwd": "/home/me/repo",
          "env": { "PATH": "/usr/bin:/bin", "HOME": "/home/me" },
          "stdin": false,
          "timeout": { "ms": 600000, "action": { "kind": "background" } },
          "log": { "kind": "file", "path": "/home/me/repo/.logs/build-1.log", "limitBytes": 67108864 },
          "proxy": { "token": "pt_8f1c…", "hosts": ["api.github.com"] },
          "access": { "mode": "sandboxed", "policy": policy_json() }
        });
        let start: WithAccess<ExecStartParams> = round_trip(params);
        assert_eq!(
            start.params.proxy,
            Some(ProxySpec {
                token: ProxyToken::try_from("pt_8f1c…").unwrap(),
                hosts: vec![HostPattern::Exact("api.github.com".to_string())],
            })
        );
        assert_eq!(start.params.argv.program(), "/usr/bin/make");
        assert_eq!(start.params.argv.args(), ["-j8"]);
        assert_eq!(
            start.params.timeout,
            Some(Timeout {
                ms: 600000,
                action: TimeoutAction::Background
            })
        );
        assert_eq!(start.params.log.limit_bytes(), 67108864);

        let minimal: ExecStartParams =
            parse(json!({ "execId": "a", "argv": ["sh"], "cwd": "/", "env": {} }));
        assert_eq!(
            (minimal.stdin, minimal.timeout, &minimal.log),
            (false, None, &LogSpec::Memory { limit_bytes: None })
        );
        assert_eq!(minimal.log.limit_bytes(), 1 << 20);
        let kill: Timeout = round_trip(json!({ "ms": 5, "action": { "kind": "kill" } }));
        assert_eq!(kill.action, TimeoutAction::Kill);

        assert!(
            rejects::<ExecStartParams>(json!({ "execId": "a", "argv": [], "cwd": "/", "env": {} }))
                .contains("argv is empty")
        );
        assert!(
            rejects::<ExecStartParams>(
                json!({ "execId": "a", "argv": ["sh"], "cwd": "rel", "env": {} })
            )
            .contains(r#"path "rel" is not absolute"#)
        );
        assert!(
            rejects::<ExecStartParams>(
                json!({ "execId": "", "argv": ["sh"], "cwd": "/", "env": {} })
            )
            .contains("execId must be 1 to 64 characters")
        );
        assert!(
            rejects::<ExecStartParams>(
                json!({ "execId": "a".repeat(65), "argv": ["sh"], "cwd": "/", "env": {} })
            )
            .contains("execId must be 1 to 64 characters")
        );
        assert_eq!(ExecId::try_from("A-z_0.9").unwrap().as_str(), "A-z_0.9");

        let result: ExecStartResult = round_trip(json!({ "execId": "build-1", "pid": 4242 }));
        assert_eq!(result.pid, 4242);
    }

    #[test]
    fn proxy_specs() {
        let spec: ProxySpec = parse(json!({ "token": "pt_1",
            "hosts": ["api.github.com", "*.openai.com", "Registry.NPMJS.org."] }));
        assert_eq!(
            spec.hosts,
            [
                HostPattern::Exact("api.github.com".to_string()),
                HostPattern::Suffix("openai.com".to_string()),
                HostPattern::Exact("registry.npmjs.org".to_string()),
            ]
        );
        assert_eq!(format!("{:?}", spec.token), "ProxyToken(<redacted>)");
        assert_eq!(spec.token.as_str(), "pt_1");

        assert!(
            rejects::<ProxySpec>(json!({ "token": "", "hosts": [] }))
                .contains("a proxy token is 1 to 4096 bytes, got 0")
        );
        assert!(ProxyToken::try_from("x".repeat(4096)).is_ok());
        assert!(ProxyToken::try_from("x".repeat(4097)).is_err());
        let hosts: Vec<String> = (0..257).map(|i| format!("h{i}.example.com")).collect();
        assert!(
            rejects::<ProxySpec>(json!({ "token": "t", "hosts": hosts }))
                .contains("proxy hosts has 257 entries, at most 256 are allowed")
        );
        for bad in ["127.0.0.1", "::1", "[::1]", "*.10.0.0.1"] {
            assert!(
                HostPattern::try_from(bad)
                    .unwrap_err()
                    .message
                    .contains("is an IP address"),
                "{bad}"
            );
        }
        for bad in [
            "",
            "*",
            "*.",
            "a..b",
            "*.*.example.com",
            "ex ample.com",
            "a.com:443",
        ] {
            assert!(
                HostPattern::try_from(bad)
                    .unwrap_err()
                    .message
                    .contains("is not a DNS name"),
                "{bad}"
            );
        }
    }

    #[test]
    fn tunnel_messages() {
        let open: TcpOpenParams =
            round_trip(json!({ "streamId": u(ID_A), "host": "localhost", "port": 3000 }));
        assert_eq!(
            open.target,
            TcpTarget::Loopback {
                host: LoopbackHost::Localhost,
                exec_id: None
            }
        );
        let routed: TcpOpenParams = round_trip(
            json!({ "streamId": u(ID_A), "host": "127.0.0.1", "port": 3000, "execId": "dev-server" }),
        );
        assert_eq!(
            routed.target,
            TcpTarget::Loopback {
                host: LoopbackHost::V4,
                exec_id: Some(ExecId::try_from("dev-server").unwrap())
            }
        );
        assert_eq!(
            parse::<TcpOpenParams>(json!({ "streamId": u(ID_A), "host": "::1", "port": 1 })).target,
            TcpTarget::Loopback {
                host: LoopbackHost::V6,
                exec_id: None
            }
        );
        // A loopback host ignores `egress`.
        assert_eq!(
            parse::<TcpOpenParams>(json!({
                "streamId": u(ID_A), "host": "127.0.0.1", "port": 1,
                "egress": { "rules": { "default": "deny", "allow": [], "deny": [] }, "ports": null }
            }))
            .target,
            TcpTarget::Loopback {
                host: LoopbackHost::V4,
                exec_id: None
            }
        );
        let remote: TcpOpenParams = round_trip(json!({
            "streamId": u(ID_A), "host": "www.google.com", "port": 443,
            "egress": {
                "rules": { "default": "allow", "allow": [], "deny": ["*.internal.example"] },
                "ports": [80, 443]
            }
        }));
        let TcpTarget::Remote { host, egress } = &remote.target else {
            panic!("{remote:?} is not remote");
        };
        assert_eq!(host.as_str(), "www.google.com");
        assert_eq!(egress.ports, Some(vec![80, 443]));
        assert!(!egress.rules.allows_host("db.internal.example"));
        let any_port: TcpOpenParams = round_trip(json!({
            "streamId": u(ID_A), "host": "10.0.0.1", "port": 22,
            "egress": { "rules": { "default": "deny", "allow": ["10.0.0.0/8"], "deny": [] }, "ports": null }
        }));
        assert!(matches!(
            any_port.target,
            TcpTarget::Remote {
                egress: crate::policy::Egress { ports: None, .. },
                ..
            }
        ));
        let normalized = parse::<TcpOpenParams>(json!({
            "streamId": u(ID_A), "host": "[::FFFF:8.8.8.8]", "port": 53,
            "egress": { "rules": { "default": "allow", "allow": [], "deny": [] }, "ports": null }
        }));
        assert!(
            matches!(&normalized.target, TcpTarget::Remote { host, .. } if host.as_str() == "8.8.8.8")
        );
        assert!(
            rejects::<TcpOpenParams>(
                json!({ "streamId": u(ID_A), "host": "10.0.0.1", "port": 22 })
            )
            .contains("a tunnel to 10.0.0.1, which is not loopback, needs egress")
        );
        assert!(
            rejects::<TcpOpenParams>(json!({
                "streamId": u(ID_A), "host": "example.com", "port": 80, "execId": "dev-server",
                "egress": { "rules": { "default": "allow", "allow": [], "deny": [] }, "ports": null }
            }))
            .contains("execId reaches a process's loopback, not example.com")
        );
        assert!(
            rejects::<TcpOpenParams>(json!({
                "streamId": u(ID_A), "host": "*.example.com", "port": 80,
                "egress": { "rules": { "default": "allow", "allow": [], "deny": [] }, "ports": null }
            }))
            .contains(r#"a tunnel reaches a DNS name or an IP address, not "*.example.com""#)
        );
        assert!(
            rejects::<TcpOpenParams>(json!({
                "streamId": u(ID_A), "host": "example.com", "port": 80,
                "egress": { "rules": { "default": "allow", "allow": [], "deny": [] } }
            }))
            .contains("missing field `ports`")
        );
        assert!(
            rejects::<TcpOpenParams>(json!({
                "streamId": u(ID_A), "host": "example.com", "port": 80,
                "egress": { "rules": { "default": "allow", "allow": [], "deny": [] }, "ports": [0] }
            }))
            .contains("policy ports cannot contain 0")
        );
        assert!(
            rejects::<TcpOpenParams>(
                json!({ "streamId": u(ID_A), "host": "127.0.0.1", "port": 0 })
            )
            .contains("port must be 1 to 65535, got 0")
        );
        let data: Event = round_trip(
            json!({ "kind": "tcp.data", "body": { "streamId": u(ID_A), "data": "h'0102'" } }),
        );
        assert!(matches!(data, Event::Tcp(TcpMessage::Data(_))));
        for (kind, body) in [
            ("tcp.end", json!({ "streamId": u(ID_A) })),
            (
                "tcp.reset",
                json!({ "streamId": u(ID_A), "reason": "peer reset" }),
            ),
            ("tcp.credit", json!({ "streamId": u(ID_A), "bytes": 65536 })),
        ] {
            let message: TcpMessage = round_trip(json!({ "kind": kind, "body": body }));
            assert_eq!(message.kind(), kind);
            assert_eq!(message.stream_id().to_string(), ID_A);
        }
    }

    #[test]
    fn host_patterns_match() {
        let exact = HostPattern::try_from("api.github.com").unwrap();
        assert!(exact.matches("api.github.com"));
        assert!(exact.matches("API.GitHub.com."));
        assert!(!exact.matches("x.api.github.com"));
        assert!(!exact.matches("github.com"));
        let suffix = HostPattern::try_from("*.openai.com").unwrap();
        assert!(suffix.matches("api.openai.com"));
        assert!(suffix.matches("a.b.OpenAI.com."));
        assert!(!suffix.matches("openai.com"));
        assert!(!suffix.matches("notopenai.com"));
        assert!(!suffix.matches(".openai.com"));
        assert_eq!(String::from(suffix), "*.openai.com");
    }

    #[test]
    fn proxy_messages() {
        let request = Event::parse(
            "proxy.request",
            cbor(json!({ "streamId": u(ID_A), "execId": "build-1", "token": "pt_8f1c",
              "method": "POST", "scheme": "https", "host": "api.openai.com", "port": 443,
              "path": "/v1/responses",
              "headers": [["content-type", "h'6170706c69636174696f6e2f6a736f6e'"], ["x-a", "h''"]] })),
        )
        .unwrap()
        .unwrap();
        let Event::Proxy(ProxyMessage::Request(request)) = request else {
            panic!("{request:?}");
        };
        assert_eq!(request.stream_id.to_string(), ID_A);
        assert_eq!((request.scheme, request.port), (Scheme::Https, 443));
        assert_eq!(
            request.headers,
            [
                (
                    "content-type".to_string(),
                    Bytes(b"application/json".to_vec())
                ),
                ("x-a".to_string(), Bytes(vec![])),
            ]
        );

        let response: ProxyMessage = round_trip(json!({ "kind": "proxy.response",
            "body": { "streamId": u(ID_A), "status": 200, "headers": [["content-type", "h'6869'"]] } }));
        assert_eq!(response.kind(), "proxy.response");
        let body: ProxyMessage = round_trip(
            json!({ "kind": "proxy.body", "body": { "streamId": u(ID_B), "data": "h'000102'" } }),
        );
        assert_eq!(body.stream_id().to_string(), ID_B);
        round_trip::<ProxyMessage>(json!({ "kind": "proxy.end", "body": { "streamId": u(ID_A) } }));
        round_trip::<ProxyMessage>(
            json!({ "kind": "proxy.reset", "body": { "streamId": u(ID_A), "reason": "upstream timeout" } }),
        );
        let credit: Event = round_trip(
            json!({ "kind": "proxy.credit", "body": { "streamId": u(ID_A), "bytes": 65536 } }),
        );
        assert_eq!(
            credit,
            Event::Proxy(ProxyMessage::Credit(ProxyCredit {
                stream_id: StreamId(Uuid::parse_str(ID_A).unwrap()),
                bytes: 65536,
            }))
        );

        assert!(
            Event::parse(
                "proxy.body",
                cbor(json!({ "streamId": u(ID_A), "data": "text" }))
            )
            .unwrap()
            .unwrap_err()
            .contains("invalid type: string")
        );
        assert!(Event::parse("proxy.stream", cbor(json!({}))).is_none());
        assert_eq!(StreamId::generate().0.get_version_num(), 7);
    }

    #[test]
    fn log_specs() {
        assert_eq!(
            round_trip::<LogSpec>(json!({ "kind": "memory", "limitBytes": 1048576 })).limit_bytes(),
            1048576
        );
        assert_eq!(
            round_trip::<LogSpec>(json!({ "kind": "memory" })),
            LogSpec::Memory { limit_bytes: None }
        );
        assert_eq!(
            round_trip::<LogSpec>(json!({ "kind": "file", "path": "/var/log/x.log" }))
                .limit_bytes(),
            64 << 20
        );
        assert!(
            rejects::<LogSpec>(json!({ "kind": "memory", "limitBytes": (16 << 20) + 1 }))
                .contains("log limitBytes is 16777217, at most 16777216 are allowed")
        );
        assert_eq!(
            round_trip::<LogSpec>(
                json!({ "kind": "file", "path": "/x", "limitBytes": 1u64 << 30 })
            )
            .limit_bytes(),
            1 << 30
        );
        assert!(
            rejects::<LogSpec>(
                json!({ "kind": "file", "path": "/x", "limitBytes": (1u64 << 30) + 1 })
            )
            .contains("at most 1073741824")
        );
        assert!(
            rejects::<LogSpec>(json!({ "kind": "memory", "limitBytes": 0 }))
                .contains("log limitBytes must be positive")
        );
        assert!(rejects::<LogSpec>(json!({ "kind": "file" })).contains("missing field `path`"));
        assert_eq!(
            parse::<LogSpec>(json!({ "kind": "memory", "path": "/x" })),
            LogSpec::Memory { limit_bytes: None }
        );
    }

    #[test]
    fn exec_methods_and_notifications() {
        let write: ExecWriteParams =
            round_trip(json!({ "execId": "e", "data": "h'000102'", "eof": false }));
        assert_eq!(write.data, Bytes(vec![0, 1, 2]));
        let empty: ExecWriteParams =
            round_trip(json!({ "execId": "e", "data": "h''", "eof": true }));
        assert_eq!(empty.data.0, b"");
        assert!(
            rejects::<ExecWriteParams>(json!({ "execId": "e", "data": "AAEC" }))
                .contains("invalid type: string")
        );
        assert!(
            rejects::<ExecWriteParams>(json!({ "execId": "e", "data": [0, 1, 2] }))
                .contains("invalid type: sequence")
        );

        let kill: ExecKillParams = round_trip(json!({ "execId": "e", "signal": "terminate" }));
        assert_eq!(kill.signal, KillSignal::Terminate);
        let interrupt: ExecKillParams = round_trip(json!({ "execId": "e", "signal": "interrupt" }));
        assert_eq!(interrupt.signal, KillSignal::Interrupt);
        let resize: ExecResizeParams =
            round_trip(json!({ "execId": "e", "rows": 50, "cols": 132 }));
        assert_eq!(
            resize.size,
            TtySize {
                rows: 50,
                cols: 132
            }
        );
        let tty: ExecStartParams = round_trip(json!({ "execId": "t", "argv": ["/bin/sh"],
            "cwd": "/", "env": {}, "stdin": false, "log": { "kind": "memory" },
            "tty": { "rows": 24, "cols": 80 } }));
        assert_eq!(tty.tty, Some(TtySize { rows: 24, cols: 80 }));
        assert_eq!(
            rejects::<ExecResizeParams>(json!({ "execId": "e", "rows": 0, "cols": 80 })),
            "a terminal of 0 rows and 80 columns: both must be at least 1"
        );
        let limited: ExecStartParams = round_trip(json!({ "execId": "l", "argv": ["/bin/sh"],
            "cwd": "/", "env": {}, "stdin": false, "log": { "kind": "memory" },
            "limits": { "memoryBytes": 536870912u64, "processes": 64, "cpuSeconds": 600 } }));
        let support = |memory_bytes, processes| LimitSupport {
            memory_bytes,
            processes,
            cpu_seconds: true,
        };
        assert_eq!(
            limited.limits.unsupported(&support(true, true)),
            [] as [&str; 0]
        );
        assert_eq!(
            limited.limits.unsupported(&support(false, false)),
            ["memoryBytes", "processes"]
        );
        let cpu_only: ExecStartParams = parse(json!({ "execId": "l", "argv": ["/bin/sh"],
            "cwd": "/", "env": {}, "limits": { "cpuSeconds": 1 } }));
        assert_eq!(
            cpu_only.limits.unsupported(&support(false, false)),
            [] as [&str; 0]
        );
        assert!(
            rejects::<ExecStartParams>(json!({ "execId": "l", "argv": ["/bin/sh"],
                "cwd": "/", "env": {}, "limits": { "processes": 0 } }))
            .contains("expected a nonzero u32")
        );
        assert!(
            rejects::<ExecStartParams>(json!({ "execId": "l", "argv": ["/bin/sh"],
                "cwd": "/", "env": {}, "limits": { "threads": 4 } }))
            .contains("unknown field `threads`")
        );

        let list: ExecListResult = round_trip(json!({ "execs": [
            { "execId": "a", "state": "running", "logBytes": 1200 },
            { "execId": "b", "state": "exited", "exit": { "kind": "exited", "code": 0 }, "logBytes": 0 },
            { "execId": "c", "state": "exited", "exit": { "kind": "signaled", "signal": 9 }, "logBytes": 1 },
            { "execId": "d", "state": "exited", "exit": { "kind": "timedOut" }, "logBytes": 2 },
            { "execId": "e", "state": "exited", "exit": { "kind": "memoryLimit" }, "logBytes": 3 }
        ]}));
        let exits: Vec<ExecState> = list.execs.into_iter().map(|s| s.state).collect();
        assert_eq!(
            exits,
            [
                ExecState::Running,
                ExecState::Exited {
                    exit: ExitStatus::Exited { code: 0 }
                },
                ExecState::Exited {
                    exit: ExitStatus::Signaled { signal: 9 }
                },
                ExecState::Exited {
                    exit: ExitStatus::TimedOut
                },
                ExecState::Exited {
                    exit: ExitStatus::MemoryLimit
                },
            ]
        );

        let exit: Event = round_trip(
            json!({ "kind": "exec.exit", "body": { "execId": "build-1", "exit": { "kind": "exited", "code": 0 }, "logBytes": 183022 } }),
        );
        assert_eq!(
            exit,
            Event::ExecExit(ExecExit {
                exec_id: ExecId::try_from("build-1").unwrap(),
                exit: ExitStatus::Exited { code: 0 },
                log_bytes: 183022
            })
        );
        let timed_out: Event = round_trip(
            json!({ "kind": "exec.timedOut", "body": { "execId": "build-1", "action": "background", "logBytes": 183022 } }),
        );
        assert_eq!(
            timed_out,
            Event::ExecTimedOut(ExecTimedOut {
                exec_id: ExecId::try_from("build-1").unwrap(),
                action: TimeoutAction::Background,
                log_bytes: 183022
            })
        );

        let denied: Event = round_trip(
            json!({ "kind": "net.denied", "body": { "execId": "e_1", "host": "evil.example", "port": 443, "via": "http", "reason": "egress" } }),
        );
        assert_eq!(
            denied,
            Event::NetDenied(NetDenied {
                exec_id: ExecId::try_from("e_1").unwrap(),
                host: "evil.example".to_string(),
                port: 443,
                via: Via::Http,
                reason: DenyReason::Egress,
                dropped: None,
            })
        );
        let counted: Event = round_trip(
            json!({ "kind": "net.denied", "body": { "execId": "e_1", "host": "10.0.0.1", "port": 22, "via": "socks5", "reason": "address", "dropped": 7 } }),
        );
        assert!(matches!(
            counted,
            Event::NetDenied(NetDenied {
                via: Via::Socks5,
                reason: DenyReason::Address,
                dropped: Some(7),
                ..
            })
        ));

        let bind: Event = round_trip(
            json!({ "kind": "net.bindDenied", "body": { "execId": "e_1", "host": "127.0.0.1", "port": 8765 } }),
        );
        assert_eq!(
            bind,
            Event::NetBindDenied(NetBindDenied {
                exec_id: ExecId::try_from("e_1").unwrap(),
                host: "127.0.0.1".to_string(),
                port: 8765,
                dropped: None,
            })
        );
        let counted: Event = round_trip(
            json!({ "kind": "net.bindDenied", "body": { "execId": "e_1", "host": "::", "port": 0, "dropped": 3 } }),
        );
        assert!(matches!(
            counted,
            Event::NetBindDenied(NetBindDenied {
                dropped: Some(3),
                ..
            })
        ));
        // Not in the registry, so a control plane whose registry predates it still reads the
        // frame, and answers the kind it does not know with unknown_kind (api.md).
        let head = crate::wire::msg_head("net.bindDenied");
        assert!(head.windows(14).any(|w| w == b"net.bindDenied"));

        let log: ExecLogParams =
            round_trip(json!({ "execId": "build-1", "offset": 0, "length": 65536 }));
        assert_eq!(log.length, Some(65536));
        let defaults: ExecLogParams = parse(json!({ "execId": "build-1" }));
        assert_eq!((defaults.offset, defaults.length), (0, None));
        let read: ExecLogResult = round_trip(
            json!({ "data": "h'6869'", "offset": 0, "totalBytes": 183022, "retained": [ { "start": 0, "end": 16384 }, { "start": 120000, "end": 183022 } ] }),
        );
        assert_eq!(
            read.retained,
            [
                ByteRange {
                    start: 0,
                    end: 16384
                },
                ByteRange {
                    start: 120000,
                    end: 183022
                }
            ]
        );
    }

    #[test]
    fn files() {
        let stat: FsStat = round_trip(
            json!({ "kind": "file", "size": 1234, "modifiedMs": 1763496000000u64, "readonly": false }),
        );
        assert_eq!(stat.kind, FileKind::File);
        let list: FsListResult = round_trip(
            json!({ "entries": [ { "name": "src", "kind": "directory", "size": 4096 }, { "name": "l", "kind": "symlink", "size": 3 } ] }),
        );
        assert_eq!(list.entries[1].kind, FileKind::Symlink);
        let access = json!({ "mode": "raw" });
        let read: WithAccess<FsReadParams> =
            round_trip(json!({ "path": "/x", "access": access, "offset": 0, "length": 1048576 }));
        assert_eq!(read.params.length, Some(1048576));
        let read_defaults: FsReadParams = parse(json!({ "path": "/x" }));
        assert_eq!((read_defaults.offset, read_defaults.length), (0, None));
        let result: FsReadResult = round_trip(json!({ "data": "h'6869'", "size": 1234 }));
        assert_eq!((result.data.0, result.file), (b"hi".to_vec(), None));
        let pinned: WithAccess<FsReadParams> = round_trip(json!({
            "path": "/home/me/repo/src/main.rs", "access": access, "offset": 0,
            "beneath": "/home/me/repo", "file": "fd01:3a4b2:4d2:1763496000.0:1763496000.0"
        }));
        assert_eq!(
            (pinned.params.beneath, pinned.params.file),
            (
                Some(AbsPath::try_from("/home/me/repo").unwrap()),
                Some(FileId("fd01:3a4b2:4d2:1763496000.0:1763496000.0".into()))
            )
        );
        let result: FsReadResult = round_trip(json!({
            "data": "h'6869'", "size": 1234, "file": "fd01:3a4b2:4d2:1763496000.0:1763496000.0"
        }));
        assert_eq!(
            result.file,
            Some(FileId("fd01:3a4b2:4d2:1763496000.0:1763496000.0".into()))
        );
        for mode in ["create", "overwrite", "append"] {
            round_trip::<WithAccess<FsWriteParams>>(
                json!({ "path": "/x", "access": access, "data": "h''", "mode": mode }),
            );
        }
        let mkdir: WithAccess<FsMkdirParams> =
            round_trip(json!({ "path": "/x", "access": access, "recursive": false }));
        assert!(!mkdir.params.recursive);
        let remove: WithAccess<FsRemoveParams> =
            round_trip(json!({ "path": "/x", "access": access, "recursive": true }));
        assert!(remove.params.recursive);
        let rename: WithAccess<FsRenameParams> =
            round_trip(json!({ "from": "/x/a.txt", "to": "/x/b.txt", "access": access }));
        assert_eq!(
            (rename.params.from.as_str(), rename.params.to.as_str()),
            ("/x/a.txt", "/x/b.txt")
        );
        let stat_params: WithAccess<FsPathParams> =
            round_trip(json!({ "path": "/x", "access": access }));
        assert_eq!(stat_params.params.path.as_str(), "/x");
    }

    #[test]
    fn watching() {
        let start: WithAccess<WatchStartParams> = round_trip(
            json!({ "watchId": "w-1", "path": "/home/me/repo", "recursive": true, "access": { "mode": "sandboxed", "policy": policy_json() } }),
        );
        assert_eq!(start.params.watch_id.as_str(), "w-1");
        let stop: WatchStopParams = round_trip(json!({ "watchId": "w-1" }));
        assert_eq!(stop.watch_id.as_str(), "w-1");

        let changes: WatchEvent = round_trip(
            json!({ "watchId": "w-1", "changes": [ { "kind": "modified", "path": "/home/me/repo/src/main.rs" } ] }),
        );
        assert_eq!(
            changes.body,
            WatchEventBody::Changes {
                changes: vec![Change {
                    kind: ChangeKind::Modified,
                    path: "/home/me/repo/src/main.rs".to_string()
                }]
            }
        );
        let overflow: WatchEvent = round_trip(json!({ "watchId": "w-1", "overflow": true }));
        assert_eq!(overflow.body, WatchEventBody::Overflow { overflow: True });
        assert!(
            from_value::<WatchEvent>(cbor(json!({ "watchId": "w-1", "overflow": false }))).is_err()
        );
        for kind in ["created", "modified", "removed", "renamed"] {
            round_trip::<Change>(json!({ "kind": kind, "path": "/p" }));
        }
    }

    fn key_hex(byte: u8) -> String {
        format!("h'{}'", format!("{byte:02x}").repeat(32))
    }

    #[test]
    fn screens() {
        let start: ScreenStartParams = round_trip(json!({
            "streamId": "pv1", "source": { "display": ":99" }, "maxFps": 60, "maxHeight": 1440,
            "relay": { "url": "https://relay.example.com/t0k3n", "protocols": ["moq-transport-18"], "expiresAt": 1795918035483u64 },
            "broadcast": "streams/pv1", "mediaKey": key_hex(1), "controlKey": key_hex(2), "sender": "pv1"
        }));
        assert_eq!(start.stream_id.as_str(), "pv1");
        assert_eq!(start.source, Some(ScreenSource::Display(":99".to_string())));
        assert_eq!(start.media_key, Key32([1; 32]));
        assert_eq!(start.relay.expires_at, 1795918035483);
        assert!(!format!("{start:?}").contains("t0k3n"));
        assert!(!format!("{:?}", start.media_key).contains('1'));

        // Defaults, an app source, and a relay token apart from the URL.
        let defaults: ScreenStartParams = from_value(cbor(json!({
            "streamId": "pv1", "source": { "app": "com.epicgames.UnrealEditor" },
            "relay": { "url": "https://r", "token": "tok", "protocols": ["moq-transport-18"], "expiresAt": 1 },
            "broadcast": "streams/pv1", "mediaKey": key_hex(1), "controlKey": key_hex(2), "sender": "pv1"
        })))
        .unwrap();
        assert_eq!((defaults.max_fps, defaults.max_height), (60, 1440));
        assert_eq!(defaults.relay.token.as_deref(), Some("tok"));
        assert_eq!(
            defaults.source,
            Some(ScreenSource::App("com.epicgames.UnrealEditor".to_string()))
        );
        let base = || {
            json!({
                "streamId": "pv1",
                "relay": { "url": "https://r", "protocols": ["moq-transport-18"], "expiresAt": 1 },
                "broadcast": "streams/pv1", "mediaKey": key_hex(1), "controlKey": key_hex(2), "sender": "pv1"
            })
        };
        assert_eq!(
            from_value::<ScreenStartParams>(cbor(base()))
                .unwrap()
                .source,
            None
        );
        for (field, value, message) in [
            ("maxFps", json!(0), "maxFps must be 1 to 60, got 0"),
            ("maxFps", json!(61), "maxFps must be 1 to 60, got 61"),
            (
                "maxHeight",
                json!(2160),
                "maxHeight must be 144 to 1440, got 2160",
            ),
            (
                "source",
                json!({ "display": "99" }),
                "bad X11 display \"99\"",
            ),
            (
                "source",
                json!({ "display": ":9x" }),
                "bad X11 display \":9x\"",
            ),
            ("source", json!({ "app": "a b" }), "bad app \"a b\""),
            (
                "broadcast",
                json!("streams//pv1"),
                "bad broadcast path \"streams//pv1\"",
            ),
            ("sender", json!("p v"), "bad sender \"p v\""),
            ("mediaKey", json!("h'00'"), "a key is 32 bytes, got 1"),
            (
                "relay",
                json!({ "url": "https://r", "protocols": [], "expiresAt": 1 }),
                "relay.protocols is empty",
            ),
        ] {
            let mut body = base();
            body[field] = value;
            assert!(
                rejects::<ScreenStartParams>(body).contains(message),
                "{field}: {message}"
            );
        }
        for display in [":0", ":99", ":1.0", "host:3", "localhost:10.1"] {
            assert!(valid_display(display), "{display}");
        }

        let result: ScreenStartResult = round_trip(json!({
            "width": 1920, "height": 1080, "source": { "display": ":99" }, "audio": true,
            "input": { "keyboard": true, "mouse": true, "gamepad": false }
        }));
        assert_eq!(
            result.input,
            ScreenInput {
                keyboard: true,
                mouse: true,
                gamepad: false
            }
        );

        let relay: ScreenRelayParams = round_trip(json!({
            "streamId": "pv1",
            "relay": { "url": "https://relay.example.com/t0k3n", "protocols": ["moq-transport-18"], "expiresAt": 1795918035483u64 }
        }));
        assert_eq!(relay.relay.protocols, ["moq-transport-18"]);

        let viewers: ScreenViewersParams = round_trip(json!({
            "streamId": "pv1",
            "set": [ { "viewerId": "8f14e45fceea167a5a36dedd4bea2543", "control": true, "expiresAt": 1795918035483u64 } ]
        }));
        assert_eq!(viewers.set[0].viewer_id.bytes()[..3], [0x8f, 0x14, 0xe4]);
        let twice = json!({ "streamId": "pv1", "set": [
            { "viewerId": "8f14e45fceea167a5a36dedd4bea2543", "control": true, "expiresAt": 1 },
            { "viewerId": "8f14e45fceea167a5a36dedd4bea2543", "control": false, "expiresAt": 1 }
        ]});
        assert!(rejects::<ScreenViewersParams>(twice).contains("a viewerId appears twice"));
        assert!(
            rejects::<ScreenViewersParams>(json!({ "streamId": "pv1", "set": [
                { "viewerId": "8F14E45FCEEA167A5A36DEDD4BEA2543", "control": true, "expiresAt": 1 }
            ]}))
            .contains("viewerId must be 32 lowercase hex digits")
        );
        let stop: ScreenStopParams = round_trip(json!({ "streamId": "pv1" }));
        assert_eq!(stop.stream_id.as_str(), "pv1");

        let Event::ScreenEnded(ended) = round_trip(json!({ "kind": "screen.ended", "body": {
            "streamId": "pv1", "reason": "display_gone", "message": "the X server on :99 closed the connection"
        }})) else {
            panic!("not screen.ended");
        };
        assert_eq!(ended.reason, ScreenEndReason::DisplayGone);
        for reason in [
            "stopped",
            "display_gone",
            "app_quit",
            "relay_failed",
            "error",
        ] {
            round_trip::<ScreenEnded>(json!({ "streamId": "pv1", "reason": reason }));
        }

        let Event::ScreenStats(stats) = round_trip(json!({ "kind": "screen.stats", "body": {
            "streamId": "pv1", "intervalMs": 10000,
            "captureMs": { "p50": 1.25, "p95": 2.5 }, "convertMs": { "p50": 0.75, "p95": 1.125 },
            "encodeMs": { "p50": 3.875, "p95": 6.0 }, "publishMs": { "p50": 6.125, "p95": 9.375 },
            "layers": [ { "layer": 0, "width": 1920, "height": 1080, "active": true, "fps": 59.5, "kbps": 15200,
                          "targetKbps": 18000, "idrs": 2, "viewers": 1 } ],
            "viewers": 1, "ignoredBroadcasts": 0, "droppedObjects": 0, "audio": true
        }})) else {
            panic!("not screen.stats");
        };
        assert_eq!(stats.layers[0].target_kbps, 18000);
        assert_eq!(stats.capture_ms.p95, 2.5);
    }

    #[test]
    fn screen_launch_snapshot_and_act() {
        // screen.start with an app launched, by path, and one window.
        let start: ScreenStartParams = round_trip(json!({
            "streamId": "pv1", "source": { "app": "com.google.Chrome" },
            "launch": { "args": ["--user-data-dir=/tmp/agent", "--new-window", "https://example.com"],
                        "env": { "LANG": "en_US.UTF-8" }, "fresh": true },
            "window": "Example Domain", "maxFps": 60, "maxHeight": 1440,
            "relay": { "url": "https://r", "protocols": ["moq-transport-18"], "expiresAt": 1 },
            "broadcast": "streams/pv1", "mediaKey": key_hex(1), "controlKey": key_hex(2), "sender": "pv1"
        }));
        let launch = start.launch.unwrap();
        assert_eq!(launch.args[1], "--new-window");
        assert_eq!(launch.env["LANG"], "en_US.UTF-8");
        assert!(launch.fresh);
        assert_eq!(start.window.as_deref(), Some("Example Domain"));
        let base = |source: Json| {
            json!({
                "streamId": "pv1", "source": source,
                "relay": { "url": "https://r", "protocols": ["moq-transport-18"], "expiresAt": 1 },
                "broadcast": "streams/pv1", "mediaKey": key_hex(1), "controlKey": key_hex(2), "sender": "pv1"
            })
        };
        let mut game = base(json!({ "app": "/Users/me/Games/MyGame.app" }));
        game["launch"] = json!({});
        let game: ScreenStartParams = from_value(cbor(game)).unwrap();
        assert_eq!(game.launch, Some(ScreenLaunch::default()));
        for (source, extra, message) in [
            (
                json!({ "display": ":1" }),
                json!({ "launch": {} }),
                "launch needs source.app",
            ),
            (
                json!({ "display": ":1" }),
                json!({ "window": "x" }),
                "window needs source.app",
            ),
            (
                json!({ "app": "a.b" }),
                json!({ "window": "" }),
                "window must be 1 to 256 bytes",
            ),
            (
                json!({ "app": "/Applications/../x.app" }),
                json!({}),
                "bad app",
            ),
            (json!({ "app": "Applications/X.app" }), json!({}), "bad app"),
            (json!({ "app": "/Applications/X" }), json!({}), "bad app"),
            (
                json!({ "app": "a.b" }),
                json!({ "launch": { "env": { "A=B": "c" } } }),
                "env names no '='",
            ),
        ] {
            let mut body = base(source);
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            assert!(
                rejects::<ScreenStartParams>(body).contains(message),
                "{message}"
            );
        }

        // screen.snapshot and its reply.
        let snap: ScreenSnapshotParams =
            round_trip(json!({ "streamId": "pv1", "maxWidth": 1568, "format": "png" }));
        assert_eq!(snap.format, ScreenImageFormat::Png);
        let defaults: ScreenSnapshotParams =
            from_value(cbor(json!({ "streamId": "pv1" }))).unwrap();
        assert_eq!(
            (defaults.max_width, defaults.format),
            (DEFAULT_SCREEN_SNAPSHOT_WIDTH, ScreenImageFormat::Jpeg)
        );
        assert!(
            rejects::<ScreenSnapshotParams>(json!({ "streamId": "pv1", "maxWidth": 10 }))
                .contains("maxWidth must be 64 to 4096, got 10")
        );
        let shot: ScreenSnapshot = round_trip(json!({
            "width": 1568, "height": 882, "scale": 1.25, "format": "jpeg", "data": "h'ffd8ffe0'"
        }));
        assert_eq!(shot.data.as_slice(), [0xff, 0xd8, 0xff, 0xe0]);

        // screen.act, every action as api.md writes it.
        let act: ScreenActParams = round_trip(json!({ "streamId": "pv1", "actions": [
            { "move": { "x": 10, "y": 20 } },
            { "click": { "x": 640, "y": 52 } },
            { "click": { "x": 5, "y": 6, "button": "right", "count": 2 } },
            { "drag": { "from": { "x": 1, "y": 2 }, "to": { "x": 300, "y": 400 } } },
            { "scroll": { "x": 640, "y": 400, "dy": 3 } },
            { "type": "https://example.com" },
            { "key": "Return" },
            { "key": "cmd+shift+t" },
            { "keyDown": "w" },
            { "wait": 2000 },
            { "keyUp": "w" }
        ], "hold": true }));
        assert!(act.hold);
        assert_eq!(act.actions.len(), 11);
        let ScreenAction::Key(combo) = &act.actions[7] else {
            panic!("not a key");
        };
        assert_eq!(combo.usages(), [0xe3, 0xe1, 0x17]);
        let ScreenAction::Key(enter) = &act.actions[6] else {
            panic!("not a key");
        };
        assert_eq!(enter.usages(), [0x28]);
        assert_eq!(
            act.actions[4],
            ScreenAction::Scroll(ScreenScroll {
                x: 640,
                y: 400,
                dx: 0,
                dy: 3
            })
        );
        let one = |action: Json| json!({ "streamId": "pv1", "actions": [action] });
        for (body, message) in [
            (
                json!({ "streamId": "pv1", "actions": [] }),
                "actions holds 1 to 64 actions, got 0",
            ),
            (
                one(json!({ "wait": 5001 })),
                "a wait is at most 5000 ms, got 5001",
            ),
            (one(json!({ "key": "cmd+hyper" })), "unknown key \"hyper\""),
            (
                one(json!({ "key": "t+cmd" })),
                "only the last key may be other than",
            ),
            (
                one(json!({ "keyDown": "cmd+w" })),
                "keyDown and keyUp take one key",
            ),
            (
                one(json!({ "click": { "x": 1, "y": 1, "count": 4 } })),
                "a click's count is 1 to 3",
            ),
            (
                one(json!({ "type": "" })),
                "type takes 1 to 4096 characters",
            ),
            (
                one(json!({ "scroll": { "x": 1, "y": 1, "dy": 101 } })),
                "at most 100 notches",
            ),
        ] {
            assert!(
                rejects::<ScreenActParams>(body).contains(message),
                "{message}"
            );
        }
        let waits: Vec<Json> = (0..7).map(|_| json!({ "wait": 5000 })).collect();
        assert!(
            rejects::<ScreenActParams>(json!({ "streamId": "pv1", "actions": waits }))
                .contains("at most 30000 ms together, got 35000")
        );
        for (name, usage) in [
            ("a", 0x04),
            ("Z", 0x1d),
            ("1", 0x1e),
            ("0", 0x27),
            ("F1", 0x3a),
            ("f12", 0x45),
            ("f13", 0x68),
            ("f24", 0x73),
            ("esc", 0x29),
            ("Tab", 0x2b),
            ("space", 0x2c),
            ("left", 0x50),
            ("PageDown", 0x4e),
            ("/", 0x38),
            ("option", 0xe2),
            ("ctrl", 0xe0),
        ] {
            let keys = ScreenKeys::try_from(name.to_string()).unwrap();
            assert_eq!(keys.usages(), [usage], "{name}");
        }
        for name in ["f0", "f25", "f01", "", "cmd+", "ctrl+ctrl"] {
            assert!(ScreenKeys::try_from(name.to_string()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn screen_node_info() {
        let mut json = node_info_json();
        json["screen"] = json!({
            "capture": true, "sources": ["x11"], "encoder": "happy-h264",
            "input": { "keyboard": true, "mouse": true, "gamepad": false }, "audio": true,
            "reason": "gamepads need a writable /dev/uinput"
        });
        let info: NodeInfo = round_trip(json);
        let screen = info.screen.unwrap();
        assert_eq!(screen.sources, [ScreenSourceKind::X11]);
        assert_eq!(screen.encoder, Some(ScreenEncoder::HappyH264));
        let mut json = node_info_json();
        json["screen"] = json!({
            "capture": false, "sources": [], "input": { "keyboard": false, "mouse": false, "gamepad": false },
            "audio": false, "reason": "screen streaming is not supported on Windows yet"
        });
        assert_eq!(round_trip::<NodeInfo>(json).screen.unwrap().encoder, None);
        for encoder in ["happy-h264", "openh264", "vaapi", "videotoolbox"] {
            round_trip::<ScreenEncoder>(json!(encoder));
        }
        round_trip::<ScreenSourceKind>(json!("sck"));
        let mut json = node_info_json();
        json["screen"] = json!({
            "capture": false, "sources": ["sck"], "encoder": "videotoolbox",
            "input": { "keyboard": false, "mouse": false, "gamepad": false }, "audio": false,
            "reason": "Screen Recording is not granted; input needs Accessibility",
            "permissions": { "screenRecording": false, "accessibility": false }
        });
        assert_eq!(
            round_trip::<NodeInfo>(json).screen.unwrap().permissions,
            Some(ScreenPermissions::default())
        );
    }

    #[test]
    fn node_methods() {
        let both: NodeUpdate = round_trip(
            json!({ "nodeToken": "nt_2", "endpoint": "wss://edge-5.control.example.com/nodes/connect" }),
        );
        assert_eq!(both.node_token.as_deref(), Some("nt_2"));
        let token: NodeUpdate = round_trip(json!({ "nodeToken": "nt_3" }));
        assert_eq!(
            (token.node_token.as_deref(), token.endpoint),
            (Some("nt_3"), None)
        );
        assert!(
            rejects::<NodeUpdate>(json!({}))
                .contains("node.update needs nodeToken, endpoint or both")
        );
        assert_eq!(round_trip::<Empty>(json!({})), Empty {});

        let upgrade: NodeUpgrade = round_trip(json!({ "version": "0.2.9" }));
        assert_eq!(upgrade.version, "0.2.9");
        for bad in ["", "..", "../x", "a/b", "-1"] {
            assert!(
                rejects::<NodeUpgrade>(json!({ "version": bad }))
                    .contains(&format!("bad version {bad:?}")),
                "{bad}"
            );
        }
    }

    #[test]
    fn node_monitor() {
        assert_eq!(round_trip::<Empty>(json!({})), Empty {});
        let sample: SystemMonitorSample = round_trip(json!({
          "sampledAt": 1795918035483u64, "intervalMs": 2000,
          "host": { "hostname": "build-box-3", "platform": "linux", "arch": "x64", "osName": "Debian GNU/Linux 13", "uptimeSeconds": 97630 },
          "cpu": {
            "model": "AMD EPYC 9654 96-Core Processor", "logicalCores": 4, "usagePercent": 31.4,
            "perCoreUsagePercent": [12.5, 80.2, 20.0, 13.1], "loadAverage": [1.25, 0.98, 0.7],
            "speedMhz": 3700, "temperatureCelsius": 48.5
          },
          "memory": {
            "totalBytes": 134217728000u64, "usedBytes": 41943040000u64, "availableBytes": 92274688000u64,
            "cachedBytes": 52428800000u64, "swapTotalBytes": 0, "swapUsedBytes": 0
          },
          "gpus": [
            { "name": "NVIDIA L4", "vendor": "nvidia", "usagePercent": 37.0, "memoryTotalBytes": 24152899584u64, "memoryUsedBytes": 1352663040u64, "temperatureCelsius": 41.0, "powerWatts": 27.85 }
          ],
          "disks": [
            { "mountPoint": "/", "device": "/dev/nvme0n1p2", "fileSystem": "ext4", "totalBytes": 1000000000000u64, "usedBytes": 600000000000u64, "availableBytes": 400000000000u64 }
          ],
          "diskIo": { "readBytesPerSecond": 1048576, "writeBytesPerSecond": 524288 },
          "processes": {
            "total": 412, "threads": 1287,
            "items": [
              { "pid": 4242, "parentPid": 1, "name": "cargo", "user": "me", "state": "running", "cpuPercent": 180.5, "memoryBytes": 734003200, "threads": 17, "startedAt": 1795917000000u64 },
              { "pid": 77, "name": "kworker/0:1", "state": "idle", "cpuPercent": 0.0, "memoryBytes": 0, "startedAt": 1795820000000u64 }
            ]
          },
          "history": [
            { "sampledAt": 1795918033481u64, "cpuPercent": 29.8, "memoryUsedBytes": 41900000000u64, "gpuPercent": 35.0, "diskReadBytesPerSecond": 0, "diskWriteBytesPerSecond": 4096 },
            { "sampledAt": 1795918035483u64, "cpuPercent": 31.4, "memoryUsedBytes": 41943040000u64, "gpuPercent": 37.0, "diskReadBytesPerSecond": 1048576, "diskWriteBytesPerSecond": 524288 }
          ]
        }));
        assert_eq!(
            sample.host,
            MonitorHost {
                hostname: "build-box-3".into(),
                platform: MonitorPlatform::Linux,
                arch: MonitorArch::X64,
                os_name: "Debian GNU/Linux 13".into(),
                uptime_seconds: 97630,
            }
        );
        assert_eq!(sample.cpu.load_average, Some([1.25, 0.98, 0.7]));
        assert_eq!(sample.gpus[0].vendor, GpuVendor::Nvidia);
        assert_eq!(
            sample.processes.items[1],
            MonitorProcess {
                pid: 77,
                parent_pid: None,
                name: "kworker/0:1".into(),
                user: None,
                state: Some(ProcessState::Idle),
                cpu_percent: Some(0.0),
                memory_bytes: 0,
                threads: None,
                started_at: Some(1795820000000),
            }
        );
        assert_eq!(sample.history[1].gpu_percent, Some(37.0));

        // What a Windows node cannot report is absent.
        let windows: SystemMonitorSample = round_trip(json!({
          "sampledAt": 1795918035483u64, "intervalMs": 2000,
          "host": { "hostname": "win-1", "platform": "win32", "arch": "arm64", "osName": "Windows 11 Pro 10.0.26100", "uptimeSeconds": 60 },
          "cpu": { "model": "Snapdragon X Elite", "logicalCores": 12, "usagePercent": 5.0, "perCoreUsagePercent": [5.0] },
          "memory": { "totalBytes": 34359738368u64, "usedBytes": 1, "availableBytes": 2 },
          "gpus": [],
          "disks": [ { "mountPoint": "C:\\", "device": "", "totalBytes": 3, "usedBytes": 1, "availableBytes": 2 } ],
          "processes": { "total": 1, "items": [ { "pid": 4, "name": "System", "memoryBytes": 0 } ] },
          "history": [ { "sampledAt": 1795918035483u64, "memoryUsedBytes": 1 } ]
        }));
        assert_eq!(
            (
                windows.cpu.load_average,
                windows.disk_io,
                windows.processes.threads
            ),
            (None, None, None)
        );
        assert_eq!(windows.host.platform, MonitorPlatform::Win32);
        for state in ["running", "sleeping", "stopped", "zombie", "other"] {
            let process: MonitorProcess =
                round_trip(json!({ "pid": 1, "name": "init", "state": state, "memoryBytes": 0 }));
            assert!(process.state.is_some());
        }
        assert!(
            rejects::<MonitorProcess>(
                json!({ "pid": 1, "name": "init", "state": "dead", "memoryBytes": 0 })
            )
            .contains("unknown variant `dead`")
        );
        assert!(
            rejects::<MonitorHost>(json!({ "hostname": "h", "platform": "macos", "arch": "x64", "osName": "", "uptimeSeconds": 0 }))
                .contains("unknown variant `macos`")
        );
    }

    #[test]
    fn boot_status() {
        let failed: BootStatus = round_trip(json!({
            "bootVersion": "0.1.0", "running": "0.2.9", "previous": "0.2.8", "target": "0.3.0",
            "state": "failed", "error": "0.3.0 did not connect within 120 s", "restarts": 1,
            "lastExit": "exited with code 1"
        }));
        assert_eq!(
            failed,
            BootStatus {
                boot_version: "0.1.0".into(),
                running: Some("0.2.9".into()),
                previous: Some("0.2.8".into()),
                target: Some("0.3.0".into()),
                state: BootState::Failed,
                error: Some("0.3.0 did not connect within 120 s".into()),
                restarts: 1,
                last_exit: Some("exited with code 1".into()),
            }
        );
        for state in ["idle", "downloading", "verifying", "starting"] {
            let status: BootStatus = round_trip(json!({
                "bootVersion": "0.1.0", "running": "0.2.9", "previous": null, "target": null,
                "state": state, "restarts": 0
            }));
            assert_eq!(status.error, None);
        }
        let event = Event::parse(
            "node.boot",
            cbor(json!({
                "bootVersion": "0.1.0", "running": "0.2.9", "previous": null, "target": null,
                "state": "idle", "restarts": 0
            })),
        );
        assert!(matches!(event, Some(Ok(Event::NodeBoot(_)))), "{event:?}");
    }
}
