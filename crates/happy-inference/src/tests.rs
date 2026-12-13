use super::*;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

fn body() -> serde_json::Value {
    json!({"model":"gpt-5","instructions":"reply","input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}],"stream":true,"store":false})
}

fn post(body: serde_json::Value) -> String {
    let json = body.to_string();
    format!(
        "POST /v1/responses HTTP/1.1\r\nhost: inference.local\r\ncontent-type: application/json\r\ncontent-length: {}\r\naccept: text/event-stream\r\nconnection: close\r\n\r\n{json}",
        json.len()
    )
}

async fn exchange(target: Target, request: String) -> String {
    let (mut peer, pipe) = tokio::io::duplex(65536);
    let request_handler = Request {
        target,
        _permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    };
    let task = tokio::spawn(request_handler.serve(pipe));
    peer.write_all(request.as_bytes()).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut answer = String::new();
    peer.read_to_string(&mut answer).await.unwrap();
    task.await.unwrap();
    answer
}

async fn mock(reply: &'static str) -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(conn);
        let mut received = String::new();
        while !received.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut received).await.unwrap() > 0);
        }
        let length = received
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let mut data = vec![0; length];
        reader.read_exact(&mut data).await.unwrap();
        received.push_str(std::str::from_utf8(&data).unwrap());
        reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
        received
    });
    (addr, task)
}

fn login() -> tempfile::NamedTempFile {
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(f.path(),br#"{"auth_mode":"chatgpt","tokens":{"access_token":"mock-login-token","account_id":"mock-account","refresh_token":"mock-refresh-token"}}"#).unwrap();
    f
}

const SUCCESS: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nSet-Cookie: secret=example\r\nConnection: close\r\n\r\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello\",\"debug\":\"mock-login-token\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":5},\"id\":\"mock-account\"}}\n\n";

#[tokio::test]
async fn subscription_uses_local_login_only_on_fixed_provider_request() {
    let f = login();
    let (addr, task) = mock(SUCCESS).await;
    let result = exchange(Target::MockCodex(addr, f.path().to_owned()), post(body())).await;
    let sent = task.await.unwrap();
    assert!(sent.starts_with("POST /backend-api/codex/responses HTTP/1.1"));
    assert!(sent.contains("authorization: Bearer mock-login-token"));
    assert!(sent.contains("chatgpt-account-id: mock-account"));
    assert!(!sent.contains("mock-refresh-token"));
    assert!(result.contains("Hello") && result.contains("\"input_tokens\":5"));
    assert!(!result.contains("mock-") && !result.contains("Cookie"));
}

#[tokio::test]
async fn self_hosted_can_override_model_and_receives_no_credentials() {
    let (addr, task) = mock(SUCCESS).await;
    let result = exchange(
        Target::Local(addr, Some("local-model".into())),
        post(body()),
    )
    .await;
    let sent = task.await.unwrap();
    assert!(sent.starts_with("POST /v1/responses HTTP/1.1"));
    assert!(
        sent.contains("local-model")
            && !sent.contains("authorization")
            && !sent.contains("account-id")
    );
    assert!(result.contains("response.completed"));
}

#[tokio::test]
async fn errors_redirects_and_reflected_credentials_do_not_cross_the_link() {
    for reply in [
        "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\nmock-login-token",
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/other\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"type\":\"error\",\"message\":\"mock-refresh-token\"}\n\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"mock-login-token\"}\n\n",
    ] {
        let (addr, task) = mock(reply).await;
        let f = login();
        let result = exchange(Target::MockCodex(addr, f.path().to_owned()), post(body())).await;
        task.await.unwrap();
        assert!(!result.contains("mock-") && !result.contains("127.0.0.1"));
        assert!(
            result.contains("401 Unauthorized")
                || result.contains("502 Bad Gateway")
                || result.contains("inference failed")
        );
    }
}

#[tokio::test]
async fn reject_unsafe_headers_and_extra_requests_before_any_login() {
    let message = post(body());
    for request in [
        message.replace("host:", "authorization: Bearer injected\r\nhost:"),
        message.repeat(2),
        message.replace("POST", "CONNECT"),
        message.replace("inference.local", "other"),
        message.replace("/v1/responses", "http://external"),
        message.replace("host:", "transfer-encoding: chunked\r\nhost:"),
    ] {
        let result = exchange(
            Target::MockCodex(
                "127.0.0.1:1".parse().unwrap(),
                PathBuf::from("missing-mock"),
            ),
            request,
        )
        .await;
        assert!(result.starts_with("HTTP/1.1 400"));
    }
}

#[test]
fn only_inert_functions_and_inline_inputs() {
    let mut good = body();
    good["tools"] = json!([{"type":"function","name":"remote_function","parameters":{"type":"object"},"strict":false}]);
    assert!(request::valid(&good));
    for (k, v) in [
        ("tools", json!([{"type":"mcp"}])),
        ("tools", json!([{"type":"web_search"}])),
        ("tools", json!([{"type":"shell"}])),
        ("input", json!([{"type":"item_reference","id":"prior"}])),
        (
            "input",
            json!([{"role":"user","content":[{"type":"input_image","image_url":"https://example.org"}]}]),
        ),
        ("previous_response_id", json!("prior")),
        ("base_url", json!("http://example.org")),
        ("store", json!(true)),
    ] {
        let mut invalid = good.clone();
        invalid[k] = v;
        assert!(!request::valid(&invalid));
    }
}

/// The documented Responses stream: `event:` lines, envelope fields, and a completed message
/// whose text part carries `annotations` and `logprobs`, repeated in `response.completed`.
const DOCUMENTED: &str = concat!(
    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
    "event: response.output_text.delta\n",
    "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"Hello\",\"logprobs\":[],\"sequence_number\":4}\n\n",
    "event: response.output_item.done\n",
    "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Hello\",\"annotations\":[],\"logprobs\":[]}]},\"sequence_number\":7}\n\n",
    "event: response.completed\n",
    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"object\":\"response\",\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Hello\",\"annotations\":[],\"logprobs\":[]}]}],\"usage\":{\"input_tokens\":5,\"input_tokens_details\":{\"cached_tokens\":0},\"output_tokens\":2,\"output_tokens_details\":{\"reasoning_tokens\":0},\"total_tokens\":7}},\"sequence_number\":8}\n\n",
);

#[tokio::test]
async fn a_reply_in_the_documented_shape_completes_without_its_logprobs() {
    let (addr, task) = mock(DOCUMENTED).await;
    let result = exchange(Target::Local(addr, None), post(body())).await;
    task.await.unwrap();
    assert_eq!(
        result,
        concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            "data: {\"delta\":\"Hello\",\"type\":\"response.output_text.delta\"}\n\n",
            "data: {\"item\":{\"content\":[{\"annotations\":[],\"text\":\"Hello\",\"type\":\"output_text\"}],\"id\":\"msg_1\",\"role\":\"assistant\",\"status\":\"completed\",\"type\":\"message\"},\"type\":\"response.output_item.done\"}\n\n",
            "data: {\"response\":{\"usage\":{\"input_tokens\":5,\"input_tokens_details\":{\"cached_tokens\":0},\"output_tokens\":2,\"output_tokens_details\":{\"reasoning_tokens\":0},\"total_tokens\":7}},\"type\":\"response.completed\"}\n\n",
        )
    );
}

#[tokio::test]
async fn a_reply_still_fails_on_an_unknown_part_or_a_filled_annotation() {
    for part in [
        r#"{"type":"refusal","refusal":"no"}"#,
        r#"{"type":"output_text","text":"Hello","annotations":[{"type":"url_citation","url":"https://example.org"}],"logprobs":[]}"#,
    ] {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {{\"type\":\"response.output_item.done\",\"item\":{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{part}]}}}}\n\n"
        )
        .leak();
        let (addr, task) = mock(reply).await;
        let result = exchange(Target::Local(addr, None), post(body())).await;
        task.await.unwrap();
        assert_eq!(
            result,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"type\":\"error\",\"message\":\"inference failed\"}\n\n"
        );
    }
}

#[tokio::test]
async fn a_replayed_reply_loses_its_logprobs_and_is_sent() {
    let mut replay = body();
    replay["input"] = json!([
        {"role":"user","content":[{"type":"input_text","text":"hello"}]},
        {"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Hello","annotations":[],"logprobs":[]}]},
        {"role":"user","content":[{"type":"input_text","text":"again"}]},
    ]);
    let (addr, task) = mock(SUCCESS).await;
    let result = exchange(Target::Local(addr, None), post(replay)).await;
    let sent = task.await.unwrap();
    assert!(result.starts_with("HTTP/1.1 200 OK"));
    assert!(sent.contains(
        r#"{"content":[{"annotations":[],"text":"Hello","type":"output_text"}],"id":"msg_1","role":"assistant","status":"completed","type":"message"}"#
    ));
    assert!(!sent.contains("logprobs"));
}

#[tokio::test]
async fn extra_keys_anywhere_else_in_a_request_are_still_refused() {
    for input in [
        json!([{"role":"user","content":[{"type":"input_text","text":"hello","logprobs":[]}]}]),
        json!([{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AAAA","logprobs":[]}]}]),
        json!([{"role":"assistant","content":[{"type":"output_text","text":"Hello","annotations":[{"type":"url_citation","url":"https://example.org"}],"logprobs":[]}]}]),
        json!([{"role":"assistant","logprobs":[],"content":[{"type":"output_text","text":"Hello"}]}]),
        json!([{"type":"function_call_output","call_id":"c","output":[{"type":"output_text","text":"Hello","logprobs":[]}]}]),
        json!([{"type":"reasoning","summary":[{"type":"summary_text","text":"Hello","logprobs":[]}]}]),
    ] {
        let mut invalid = body();
        invalid["input"] = input;
        let result = exchange(
            Target::Local("127.0.0.1:1".parse().unwrap(), None),
            post(invalid),
        )
        .await;
        assert!(result.starts_with("HTTP/1.1 400"));
    }
}
