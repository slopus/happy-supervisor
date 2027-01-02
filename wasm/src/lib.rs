//! `link::Session` and its `Outbox` in the control-plane role, for JavaScript. Every link rule
//! stays in the Rust library; this only converts values and hands frames over.
//!
//! Message bodies are plain objects: maps with text keys, `Uint8Array` for byte strings (UUIDs
//! are 16 of them), and numbers, which are exact up to 2^53.

use std::sync::Arc;

use happy_supervisor::link::{Clock, Incoming, LostReason, Outbox, Role, Session};
use happy_supervisor::protocol::{ByeReason, MsgId, ProxyMessage, StreamId, TcpMessage};
use happy_supervisor::wire::{Value, from_value, to_value};
use happy_supervisor::{Error, ErrorKind};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

/// Deep enough for every message the protocol has.
const MAX_DEPTH: usize = 64;

struct JsClock;

impl Clock for JsClock {
    fn now_ms(&self) -> u64 {
        js_sys::Date::now() as u64
    }
}

/// One node's session, which outlives its connections.
#[wasm_bindgen]
pub struct Link {
    session: Session,
    outbox: Outbox,
}

#[wasm_bindgen]
impl Link {
    #[wasm_bindgen(constructor)]
    pub fn new(resume_window_ms: f64) -> Link {
        let role = Role::ControlPlane {
            resume_window_ms: resume_window_ms as u64,
        };
        let (session, outbox) = Session::new(role, Arc::new(JsClock));
        Link { session, outbox }
    }

    /// A new WebSocket is open, in place of any before it.
    pub fn connected(&mut self) {
        self.session.connected();
    }

    pub fn disconnected(&mut self) {
        self.session.disconnected();
    }

    /// One binary WebSocket message.
    pub fn receive(&mut self, payload: &[u8]) {
        self.session.receive(payload);
    }

    /// The peer sent something the protocol has no place for, such as a text frame.
    pub fn reject(&mut self, why: &str) {
        self.session.reject(why);
    }

    /// Call at [`Link::deadline`].
    pub fn tick(&mut self) {
        self.session.tick();
    }

    /// When `tick` is next due, in milliseconds since the epoch.
    pub fn deadline(&self) -> Option<f64> {
        self.session.deadline().map(|at| at as f64)
    }

    /// The next frame to write, `{ data, compress }`. Without a connection, drain and drop them.
    #[wasm_bindgen(js_name = pollTransmit)]
    pub fn poll_transmit(&mut self) -> Result<JsValue, JsValue> {
        let Some(frame) = self.session.poll_transmit_frame() else {
            return Ok(JsValue::UNDEFINED);
        };
        object(&[
            ("data", Uint8Array::from(frame.frame.as_slice()).into()),
            ("compress", frame.compress.into()),
        ])
    }

    /// The next thing that happened:
    /// `{ type: "opened", session, resumed, hello? }`, `{ type: "message", id, kind, body }`,
    /// `{ type: "reply", to, ok }` or `{ type: "reply", to, error: { kind, message } }`, or
    /// `{ type: "lost", session, reason }`.
    #[wasm_bindgen(js_name = pollIncoming)]
    pub fn poll_incoming(&mut self) -> Result<JsValue, JsValue> {
        let Some(incoming) = self.session.poll_incoming() else {
            return Ok(JsValue::UNDEFINED);
        };
        match incoming {
            Incoming::Opened {
                session,
                resumed,
                hello,
            } => object(&[
                ("type", "opened".into()),
                ("session", text(session)),
                ("resumed", resumed.into()),
                (
                    "hello",
                    hello.map_or(Ok(JsValue::UNDEFINED), |hello| to_js(&to_value(&hello)))?,
                ),
            ]),
            Incoming::Message { id, kind, body } => object(&[
                ("type", "message".into()),
                ("id", text(id)),
                ("kind", kind.into()),
                ("body", to_js(&body)?),
            ]),
            Incoming::Reply { to, result } => {
                let (key, value) = match result {
                    Ok(body) => ("ok", to_js(&body)?),
                    Err(err) => ("error", to_js(&to_value(&err))?),
                };
                object(&[("type", "reply".into()), ("to", text(to)), (key, value)])
            }
            Incoming::Lost { session, reason } => object(&[
                ("type", "lost".into()),
                ("session", text(session)),
                ("reason", lost(reason).into()),
            ]),
        }
    }

    /// Close the socket once `pollTransmit` has nothing left.
    #[wasm_bindgen(js_name = isClosing)]
    pub fn is_closing(&self) -> bool {
        self.session.is_closing()
    }

    /// Whether a session is open. A command sent without one is never answered.
    #[wasm_bindgen(js_name = isOpen)]
    pub fn is_open(&self) -> bool {
        self.session.session().is_some()
    }

    /// Queues a command and returns its ID, the `to` of its reply.
    pub fn command(&self, kind: &str, body: &JsValue) -> Result<String, JsValue> {
        Ok(self.outbox.command(kind, &from_js(body, 0)?).to_string())
    }

    /// Answers a message this side does not know (docs/api.md, Errors).
    #[wasm_bindgen(js_name = replyUnknownKind)]
    pub fn reply_unknown_kind(&self, to: &str, kind: &str) -> Result<(), JsValue> {
        let to: MsgId = from_value(Value::Bytes(
            uuid::Uuid::parse_str(to)
                .map_err(js_error)?
                .as_bytes()
                .to_vec(),
        ))
        .map_err(js_error)?;
        let unknown = Error::new(
            ErrorKind::UnknownKind,
            format!("unknown message kind `{kind}`"),
        );
        self.outbox.reply(to, Err(unknown));
        Ok(())
    }

    /// Queues a `proxy.*` stream message.
    #[wasm_bindgen(js_name = sendProxy)]
    pub fn send_proxy(&self, kind: &str, body: &JsValue) -> Result<(), JsValue> {
        let message = ProxyMessage::parse(kind, from_js(body, 0)?).map_err(js_error)?;
        self.outbox.proxy(message);
        Ok(())
    }

    /// Queues a `tcp.*` stream message.
    #[wasm_bindgen(js_name = sendTcp)]
    pub fn send_tcp(&self, kind: &str, body: &JsValue) -> Result<(), JsValue> {
        let message = TcpMessage::parse(kind, from_js(body, 0)?).map_err(js_error)?;
        self.outbox.tcp(message);
        Ok(())
    }

    /// Ends the session on purpose: `shutdown` or `revoked`.
    pub fn bye(&mut self, reason: &str, message: Option<String>) -> Result<(), JsValue> {
        let reason: ByeReason = from_value(Value::Text(reason.to_string())).map_err(js_error)?;
        self.session.bye(reason, message);
        Ok(())
    }
}

/// A new stream ID, 16 bytes, for `tcp.open`.
#[wasm_bindgen(js_name = newStreamId)]
pub fn new_stream_id() -> Result<JsValue, JsValue> {
    to_js(&to_value(&StreamId::generate()))
}

fn lost(reason: LostReason) -> String {
    match reason {
        LostReason::NotResumed => "the node started a new session".to_string(),
        LostReason::WindowElapsed => "the node did not reconnect in time".to_string(),
        LostReason::PeerBye(bye) => match bye.message {
            Some(message) => format!("the node ended the session: {message}"),
            None => "the node ended the session".to_string(),
        },
        LostReason::SentBye(_) => "the session was ended here".to_string(),
        LostReason::QueueOverflow => "too much was waiting to be sent".to_string(),
        LostReason::ProtocolError(why) => format!("the node broke the protocol: {why}"),
        LostReason::Forgotten => "the session was forgotten".to_string(),
    }
}

fn text(value: impl std::fmt::Display) -> JsValue {
    value.to_string().into()
}

fn js_error(err: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new(&err.to_string()).into()
}

fn object(entries: &[(&str, JsValue)]) -> Result<JsValue, JsValue> {
    let object = Object::new();
    for (key, value) in entries {
        if !value.is_undefined() {
            define(&object, key, value)?;
        }
    }
    Ok(object.into())
}

/// Defines an own property, so that a peer's `__proto__` key is only a key.
fn define(object: &Object, key: &str, value: &JsValue) -> Result<(), JsValue> {
    let property = Object::new();
    Reflect::set(&property, &"value".into(), value)?;
    for flag in ["enumerable", "configurable", "writable"] {
        Reflect::set(&property, &flag.into(), &JsValue::TRUE)?;
    }
    Object::define_property(object, &key.into(), &property);
    Ok(())
}

fn to_js(value: &Value) -> Result<JsValue, JsValue> {
    Ok(match value {
        Value::Null => JsValue::NULL,
        Value::Bool(b) => (*b).into(),
        Value::Integer(i) => (i128::from(*i) as f64).into(),
        Value::Float(f) => (*f).into(),
        Value::Text(s) => s.into(),
        Value::Bytes(b) => Uint8Array::from(b.as_slice()).into(),
        Value::Array(items) => {
            let array = Array::new();
            for item in items {
                array.push(&to_js(item)?);
            }
            array.into()
        }
        Value::Map(entries) => {
            let object = Object::new();
            for (key, value) in entries {
                let key = key
                    .as_text()
                    .ok_or_else(|| js_error("a map key is not text"))?;
                define(&object, key, &to_js(value)?)?;
            }
            object.into()
        }
        _ => return Err(js_error("an unsupported CBOR value")),
    })
}

fn from_js(value: &JsValue, depth: usize) -> Result<Value, JsValue> {
    if depth > MAX_DEPTH {
        return Err(js_error("a message is nested too deeply"));
    }
    if value.is_null() {
        return Ok(Value::Null);
    }
    if let Some(b) = value.as_bool() {
        return Ok(Value::Bool(b));
    }
    if let Some(number) = value.as_f64() {
        let whole = number.fract() == 0.0 && number.abs() <= js_sys::Number::MAX_SAFE_INTEGER;
        return Ok(if whole {
            Value::Integer((number as i64).into())
        } else {
            Value::Float(number)
        });
    }
    if let Some(text) = value.as_string() {
        return Ok(Value::Text(text));
    }
    if let Some(bytes) = value.dyn_ref::<Uint8Array>() {
        return Ok(Value::Bytes(bytes.to_vec()));
    }
    if let Some(array) = value.dyn_ref::<Array>() {
        let items = array.iter().map(|item| from_js(&item, depth + 1));
        return Ok(Value::Array(items.collect::<Result<_, _>>()?));
    }
    if !value.is_object() || value.is_function() {
        return Err(js_error("a message holds only JSON values and bytes"));
    }
    let mut entries = Vec::new();
    for entry in Object::entries(value.unchecked_ref()).iter() {
        let entry: Array = entry.unchecked_into();
        // As JSON.stringify does: an undefined field is absent.
        if !entry.get(1).is_undefined() {
            let key = entry.get(0).as_string().unwrap_or_default();
            entries.push((Value::Text(key), from_js(&entry.get(1), depth + 1)?));
        }
    }
    Ok(Value::Map(entries))
}
