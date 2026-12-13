//! Decode exactly one HTTP message. Only the checked JSON is used upstream.
use base64::Engine;
use serde_json::Value;
use tokio::io::{AsyncReadExt, DuplexStream};

const MAX_HEADER: usize = 8192;
const MAX_BODY: usize = 8 << 20;

pub async fn read(pipe: &mut DuplexStream) -> Option<Value> {
    let mut raw = Vec::new();
    pipe.take((MAX_HEADER + MAX_BODY + 1) as u64)
        .read_to_end(&mut raw)
        .await
        .ok()?;
    let mut headers = [httparse::EMPTY_HEADER; 8];
    let mut request = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(offset) = request.parse(&raw).ok()? else {
        return None;
    };
    let body = &raw[offset..];
    if offset > MAX_HEADER
        || body.len() > MAX_BODY
        || request.method != Some("POST")
        || request.path != Some("/v1/responses")
        || request.version != Some(1)
    {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    for header in request.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return None;
        }
        let v = std::str::from_utf8(header.value).ok()?;
        match name.as_str() {
            "host" if v == "inference.local" => {}
            "content-type" if v == "application/json" => {}
            "content-length" if v == body.len().to_string() => {}
            "accept" if v == "text/event-stream" => {}
            "connection" if v.eq_ignore_ascii_case("close") => {}
            _ => return None,
        }
    }
    if !["host", "content-length", "content-type"]
        .iter()
        .all(|k| seen.contains(*k))
    {
        return None;
    }
    let mut value: Value = serde_json::from_slice(body).ok()?;
    if let Some(items) = value.get_mut("input").and_then(Value::as_array_mut) {
        items.iter_mut().for_each(reply);
    }
    valid(&value).then_some(value)
}

const TEXT: &[&str] = &["type", "text", "annotations"];

/// A provider's reply text carries metadata such as `logprobs`. It is dropped from a message's
/// `output_text` parts, in a reply and in its replay, and never forwarded. Any other extra key
/// is left for [`item`] to refuse.
pub(super) fn reply(item: &mut Value) {
    if !matches!(item["type"].as_str(), None | Some("message")) {
        return;
    }
    let parts = item.get_mut("content").and_then(Value::as_array_mut);
    for part in parts.into_iter().flatten() {
        if part["type"] == "output_text"
            && let Some(part) = part.as_object_mut()
        {
            part.retain(|key, _| TEXT.contains(&key.as_str()));
        }
    }
}

fn fields(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str())))
}

fn content(v: &Value) -> bool {
    v.is_string()
        || v.as_array().is_some_and(|parts| {
            parts.iter().all(|p| match p["type"].as_str() {
                Some("input_text" | "output_text") => {
                    fields(p, TEXT)
                        && p["text"].is_string()
                        && (p["annotations"].is_null()
                            || p["annotations"].as_array().is_some_and(Vec::is_empty))
                }
                Some("input_image") => {
                    fields(p, &["type", "image_url", "detail"])
                        && p["image_url"]
                            .as_str()
                            .and_then(|url| url.split_once(','))
                            .is_some_and(|(prefix, data)| {
                                matches!(
                                    prefix,
                                    "data:image/png;base64"
                                        | "data:image/jpeg;base64"
                                        | "data:image/webp;base64"
                                        | "data:image/gif;base64"
                                ) && !data.is_empty()
                                    && base64::engine::general_purpose::STANDARD
                                        .decode(data)
                                        .is_ok()
                            })
                }
                _ => false,
            })
        })
}

// Functions are inert declarations and replay data. No hosted tool, file reference,
// remote image, conversation lookup or application-supplied endpoint is accepted.
pub(super) fn item(v: &Value) -> bool {
    match v["type"].as_str() {
        None | Some("message") => {
            fields(v, &["type", "id", "status", "phase", "role", "content"])
                && matches!(
                    v["role"].as_str(),
                    Some("user" | "assistant" | "developer" | "system")
                )
                && content(&v["content"])
        }
        Some("function_call") => {
            fields(v, &["type", "id", "status", "call_id", "name", "arguments"])
                && v["arguments"].is_string()
                && v["name"].is_string()
        }
        Some("function_call_output") => {
            fields(v, &["type", "id", "status", "call_id", "output"]) && content(&v["output"])
        }
        Some("reasoning") => {
            fields(v, &["type", "id", "status", "summary", "encrypted_content"])
                && v["summary"].as_array().is_some_and(|a| {
                    a.iter().all(|s| {
                        fields(s, &["type", "text"])
                            && s["type"] == "summary_text"
                            && s["text"].is_string()
                    })
                })
        }
        Some("compaction") => {
            fields(v, &["type", "id", "status", "encrypted_content"])
                && v["encrypted_content"].is_string()
        }
        _ => false,
    }
}

fn local_refs(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().all(|(key, v)| match key.as_str() {
            "$ref" => v.as_str().is_some_and(|s| s.starts_with('#')),
            "$dynamicRef" | "$id" | "$schema" | "$recursiveRef" => false,
            _ => local_refs(v),
        }),
        Value::Array(a) => a.iter().all(local_refs),
        _ => true,
    }
}

pub fn model(name: &str) -> bool {
    (1..=160).contains(&name.len())
        && !name.contains("..")
        && !name.starts_with('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
        && !name.contains("://")
}

pub fn valid(v: &Value) -> bool {
    fields(
        v,
        &[
            "model",
            "instructions",
            "input",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "reasoning",
            "include",
            "store",
            "stream",
            "prompt_cache_key",
            "service_tier",
        ],
    ) && v["stream"] == true
        && v["store"] == false
        && v["model"].as_str().is_some_and(model)
        && ["instructions", "prompt_cache_key", "service_tier"]
            .iter()
            .all(|k| v.get(k).is_none_or(Value::is_string))
        && (v["input"].is_string() || v["input"].as_array().is_some_and(|a| a.iter().all(item)))
        && v.get("tools").is_none_or(|tools| {
            tools.as_array().is_some_and(|a| {
                a.iter().all(|t| {
                    fields(t, &["type", "name", "description", "parameters", "strict"])
                        && t["type"] == "function"
                        && t["name"].is_string()
                        && t["parameters"].is_object()
                        && local_refs(&t["parameters"])
                })
            })
        })
        && v.get("tool_choice")
            .is_none_or(|c| c == "auto" || c == "none")
        && v.get("parallel_tool_calls").is_none_or(Value::is_boolean)
        && v.get("reasoning").is_none_or(|r| {
            fields(r, &["effort", "summary"])
                && r["effort"].is_string()
                && r.get("summary").is_none_or(|s| s == "auto")
        })
        && v.get("include").is_none_or(|i| {
            i.as_array()
                .is_some_and(|a| a.iter().all(|s| s == "reasoning.encrypted_content"))
        })
}
