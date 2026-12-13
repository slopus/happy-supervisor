//! Link frames, shared message types and TCP stream events.
use crate::error::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

#[cfg(feature = "node-events")]
mod node;
#[cfg(feature = "node-events")]
pub use node::*;

pub use crate::wire::Value;

/// The largest WebSocket message, after decompression (api.md, Limits).
pub const MAX_FRAME_BYTES: usize = 1 << 20;
/// The most of a message's CBOR body one `part` carries, and the largest body sent as one `msg`.
pub const MAX_PART_BYTES: usize = 64 << 10;
/// The largest reassembled message.
pub const MAX_MESSAGE_BYTES: usize = 32 << 20;
/// The incomplete messages a receiver holds per session.
pub const MAX_PARTIAL_BYTES: usize = 64 << 20;

pub const MAX_TCP_DATA_BYTES: usize = 64 << 10;
/// Open proxy streams and tunnels together (proxy.md, tunnels.md).
pub const MAX_STREAMS: usize = 1024;
/// Each direction of a proxy stream or tunnel (proxy.md, Flow control).
pub const STREAM_WINDOW_BYTES: u64 = 1 << 20;
pub const TCP_CONNECT_TIMEOUT_MS: u64 = 10_000;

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
    #[cfg(not(feature = "node-events"))]
    #[serde(rename = "node.ready")]
    NodeReady(Value),
    #[cfg(feature = "node-events")]
    #[serde(rename = "node.ready")]
    NodeReady(Box<NodeReady>),
    #[cfg(feature = "node-events")]
    #[serde(rename = "exec.output")]
    ExecOutput(ExecOutput),
    #[cfg(feature = "node-events")]
    #[serde(rename = "exec.exit")]
    ExecExit(ExecExit),
    #[cfg(feature = "node-events")]
    #[serde(rename = "exec.timedOut")]
    ExecTimedOut(ExecTimedOut),
    #[cfg(feature = "node-events")]
    #[serde(rename = "watch.event")]
    WatchEvent(WatchEvent),
    #[cfg(feature = "node-events")]
    #[serde(rename = "net.denied")]
    NetDenied(NetDenied),
    #[cfg(feature = "node-events")]
    #[serde(rename = "net.bindDenied")]
    NetBindDenied(NetBindDenied),
    #[cfg(feature = "node-events")]
    #[serde(rename = "node.boot")]
    NodeBoot(BootStatus),
    #[cfg(feature = "node-events")]
    /// A `proxy.*` stream message (proxy.md), which carries its own `kind`.
    #[serde(untagged)]
    Proxy(ProxyMessage),
    /// A `tcp.*` stream message (tunnels.md), which carries its own `kind`.
    #[serde(untagged)]
    Tcp(TcpMessage),
}

impl Event {
    pub const KINDS: [&str; 8] = [
        "node.ready",
        "node.boot",
        "exec.output",
        "exec.exit",
        "exec.timedOut",
        "watch.event",
        "net.denied",
        "net.bindDenied",
    ];

    /// Parses a received message as an event. `None` for a kind that is not an event.
    pub fn parse(kind: &str, body: Value) -> Option<Result<Event, String>> {
        #[cfg(feature = "node-events")]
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
            || PROXY_KINDS.contains(&kind)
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
    pub fn parse(host: &str) -> Option<LoopbackHost> {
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

const PROXY_KINDS: [&str; 6] = [
    "proxy.request",
    "proxy.response",
    "proxy.body",
    "proxy.end",
    "proxy.reset",
    "proxy.credit",
];
