//! Rebuild the subset of Responses SSE consumed by the cluster. No upstream headers or
//! error bodies cross the link. The next chunk is read only after the last write completes.
use super::Tokens;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, DuplexStream};

const MAX_RESPONSE: usize = 32 << 20;
const MAX_EVENT: usize = 8 << 20;
const FAILED: &[u8] = b"data: {\"type\":\"error\",\"message\":\"inference failed\"}\n\n";

pub async fn stream(
    pipe: &mut DuplexStream,
    mut response: reqwest::Response,
    login: Option<&Tokens>,
) {
    if pipe
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .is_err()
    {
        return;
    }
    let mut total = 0;
    let mut emitted = 0;
    let mut line = Vec::new();
    'body: while let Ok(Some(chunk)) = response.chunk().await {
        total += chunk.len();
        if total > MAX_RESPONSE {
            break;
        }
        for piece in chunk.split_inclusive(|&b| b == b'\n') {
            if line.len() + piece.len() > MAX_EVENT {
                break 'body;
            }
            line.extend_from_slice(piece);
            if !line.ends_with(b"\n") {
                continue;
            }
            let Some(data) = line.strip_prefix(b"data:") else {
                line.clear();
                continue;
            };
            let Ok(event) = serde_json::from_slice::<Value>(data) else {
                break 'body;
            };
            line.clear();
            let safe = match filter(event) {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(()) => break 'body,
            };
            let encoded = safe.to_string();
            emitted += encoded.len() + 8;
            if emitted + FAILED.len() > MAX_RESPONSE
                || encoded.len() + 8 > MAX_EVENT
                || login.is_some_and(|l| {
                    encoded.contains(&l.account_id) || encoded.contains(&l.access_token)
                })
            {
                break 'body;
            }
            if pipe
                .write_all(format!("data: {encoded}\n\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if safe["type"] == "response.completed" {
                return;
            }
        }
    }
    let _ = pipe.write_all(FAILED).await;
}

fn filter(mut event: Value) -> Result<Option<Value>, ()> {
    let kind = event["type"].as_str().ok_or(())?.to_owned();
    let out = match kind.as_str() {
        "response.output_text.delta" | "response.reasoning_summary_text.delta" => {
            json!({"type":kind,"delta":event["delta"].as_str().ok_or(())?})
        }
        "response.output_item.done" => {
            let mut item = event["item"].take();
            let keys: &[&str] = match item["type"].as_str() {
                Some("function_call") => &["type", "id", "call_id", "name", "arguments", "status"],
                Some("message") => &["type", "id", "role", "content", "phase", "status"],
                Some("reasoning") => &["type", "id", "summary", "encrypted_content", "status"],
                Some("compaction") => &["type", "id", "encrypted_content"],
                _ => return Err(()),
            };
            item.as_object_mut()
                .ok_or(())?
                .retain(|key, _| keys.contains(&key.as_str()));
            super::request::reply(&mut item);
            if !super::request::item(&item) {
                return Err(());
            }
            json!({"type":kind,"item":item})
        }
        "response.completed" => {
            let usage = &event["response"]["usage"];
            let mut safe = json!({});
            for key in ["input_tokens", "output_tokens", "total_tokens"] {
                if let Some(count) = usage[key].as_u64() {
                    safe[key] = count.into();
                }
            }
            for (group, key) in [
                ("input_tokens_details", "cached_tokens"),
                ("output_tokens_details", "reasoning_tokens"),
            ] {
                if let Some(count) = usage[group][key].as_u64() {
                    safe[group][key] = count.into();
                }
            }
            json!({"type":kind,"response":{"usage":safe}})
        }
        "error" | "response.failed" | "response.incomplete" => return Err(()),
        _ => return Ok(None),
    };
    Ok(Some(out))
}
