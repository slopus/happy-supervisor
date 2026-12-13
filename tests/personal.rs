//! Personal mode (docs/personal.md): the real binary as an app runs it, driven over its control
//! channel, connecting with tokens the app hands over and storing none.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use happy_supervisor::protocol::{Event, ExitStatus};
use happy_supervisor::testing::ControlPlane;
use happy_supervisor::testkit::{cbor, json};
use happy_supervisor::{Error, ErrorKind};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");
const WAIT: Duration = Duration::from_secs(30);

/// A personal supervisor and its control channel.
struct App {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Lines<BufReader<ChildStdout>>,
    /// Events read while waiting for something else, oldest first.
    events: Vec<Json>,
    next_id: u64,
    /// Every token handed to the supervisor, to look for on disk.
    tokens: Vec<String>,
}

impl App {
    fn start(state: &Path, home: &Path) -> App {
        App::start_with(state, home, &[])
    }

    /// [`App::start`] with more arguments, such as `--multi-link`.
    fn start_with(state: &Path, home: &Path, args: &[&str]) -> App {
        Self::configured(state, home, args, &[])
    }

    fn configured(state: &Path, home: &Path, args: &[&str], env: &[(&str, &str)]) -> App {
        let mut child = Command::new(BIN)
            .args(["personal", "--state-dir"])
            .arg(state)
            .args(args)
            .env_clear()
            .envs(env.iter().copied())
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", home)
            .env("RUST_LOG", "info")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        App {
            child,
            stdin,
            stdout,
            events: Vec::new(),
            next_id: 1,
            tokens: Vec::new(),
        }
    }

    async fn line(&mut self) -> Json {
        let line = tokio::time::timeout(WAIT, self.stdout.next_line())
            .await
            .expect("a line in time")
            .unwrap()
            .expect("the supervisor's stdout is open");
        serde_json::from_str(&line).unwrap()
    }

    async fn write(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    /// Sends a request and returns its reply, `ok` or `error`, keeping the events that came
    /// meanwhile.
    async fn request(&mut self, mut request: Json) -> Result<Json, Json> {
        if let Some(token) = request["token"].as_str() {
            self.tokens.push(token.to_owned());
        }
        let id = self.next_id;
        self.next_id += 1;
        request["id"] = json!(id);
        self.write(&request.to_string()).await;
        loop {
            let mut line = self.line().await;
            if line.get("event").is_some() {
                self.events.push(line);
                continue;
            }
            assert_eq!(line["id"], json!(id), "{line}");
            return match line.get_mut("ok") {
                Some(ok) => Ok(ok.take()),
                None => Err(line["error"].take()),
            };
        }
    }

    /// The first event, kept or new, that `wanted` accepts. The others stay kept.
    async fn event(&mut self, wanted: impl Fn(&Json) -> bool) -> Json {
        if let Some(at) = self.events.iter().position(&wanted) {
            return self.events.remove(at);
        }
        loop {
            let line = self.line().await;
            assert!(line.get("event").is_some(), "an unasked reply: {line}");
            if wanted(&line) {
                return line;
            }
            self.events.push(line);
        }
    }

    /// Waits for `link` to reach `state`.
    async fn state(&mut self, link: &str, state: &str) -> Json {
        self.event(|e| {
            e["event"] == "link" && e["link"]["link"] == link && e["link"]["state"] == state
        })
        .await["link"]
            .clone()
    }

    /// Waits for `tokenNeeded` for `link` and answers it with `token`.
    async fn answer(&mut self, link: &str, token: String) {
        self.event(|e| *e == json!({ "event": "tokenNeeded", "link": link }))
            .await;
        let given = json!({ "op": "link.token", "link": link, "token": token });
        assert_eq!(self.request(given).await, Ok(json!({})));
    }

    /// Closes stdin, as an app that exits does, and waits for the exit code.
    async fn close(mut self) -> Option<i32> {
        drop(self.stdin.take());
        let status = tokio::time::timeout(WAIT, self.child.wait())
            .await
            .expect("the supervisor exits when stdin ends")
            .unwrap();
        status.code()
    }
}

/// `link.add` for `cp`, with a fresh connect token.
fn add(cp: &ControlPlane, link: &str, node_id: &str) -> Json {
    json!({
        "op": "link.add", "link": link, "endpoint": cp.endpoint(), "nodeId": node_id,
        "token": cp.issue_connect_token(), "name": format!("laptop for {link}")
    })
}

fn private(state: &Path) -> PathBuf {
    state.join("private")
}

/// Every directory under `private/links`.
fn link_dirs(state: &Path) -> Vec<String> {
    let mut dirs: Vec<String> = std::fs::read_dir(private(state).join("links"))
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

/// Every file under `dir`, with its contents.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push((path.clone(), std::fs::read(&path).unwrap_or_default()));
        }
    }
    found
}

/// Fails if anything under `state` holds a token, a node credential or a private key.
fn nothing_secret_in(state: &Path, tokens: &[String]) {
    let files = files(state);
    assert!(!files.is_empty());
    for (path, contents) in files {
        let text = String::from_utf8_lossy(&contents);
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(
            !["credentials.json", "proxy-ca.key"].contains(&name.as_ref()),
            "{} is on disk",
            path.display()
        );
        assert!(
            !text.contains("PRIVATE KEY"),
            "{} holds a key",
            path.display()
        );
        for token in tokens {
            assert!(
                !text.contains(token.as_str()),
                "{} holds a token",
                path.display()
            );
        }
    }
}

/// A command and its reply, in time.
async fn call(cp: &ControlPlane, kind: &str, body: Json) -> Result<Json, Error> {
    tokio::time::timeout(WAIT, cp.command(kind, cbor(body)))
        .await
        .expect("a reply in time")
        .map(json)
}

async fn exec_ids(cp: &ControlPlane) -> Vec<String> {
    let listed = call(cp, "exec.list", json!({})).await.unwrap();
    listed["execs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["execId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn one_process_serves_two_control_planes_apart() {
    let dir = tempfile::tempdir().unwrap();
    let (state, home) = (dir.path().join("state"), dir.path().join("home"));
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::write(
        home.join(".codex/auth.json"),
        r#"{"OPENAI_API_KEY":"sk-codex"}"#,
    )
    .unwrap();
    let (a, b) = (
        ControlPlane::start().await.unwrap(),
        ControlPlane::start().await.unwrap(),
    );
    let mut app = App::start_with(&state, &home, &["--multi-link"]);

    let ready = app.line().await;
    let installation_id = std::fs::read_to_string(private(&state).join("installation-id")).unwrap();
    assert_eq!(
        ready,
        json!({ "event": "ready", "version": happy_supervisor::VERSION, "installationId": installation_id, "links": [] })
    );

    // Each link is a node of its own, with the process's one installation ID, and joins nothing.
    let added = app
        .request(add(&a, "https://a.example", "n_a"))
        .await
        .unwrap();
    assert_eq!(
        added,
        json!({ "link": { "link": "https://a.example", "name": "laptop for https://a.example",
            "nodeId": "n_a", "endpoint": a.endpoint(), "state": "connecting" } })
    );
    app.request(add(&b, "b", "n_b")).await.unwrap();
    assert!(a.joins().is_empty() && b.joins().is_empty());
    app.state("https://a.example", "connected").await;
    app.state("b", "connected").await;
    let first = tokio::time::timeout(WAIT, a.next_event()).await.unwrap();
    let Event::NodeReady(ready) = first.unwrap() else {
        panic!("node.ready first");
    };
    assert_eq!(ready.info.installation_id, installation_id);
    assert_eq!(ready.info.name, "laptop for https://a.example");
    assert_eq!(
        serde_json::to_value(ready.info.personal).unwrap(),
        json!({})
    );

    // A link's processes are its own.
    let pid_file = dir.path().join("pid");
    let script = format!("echo $$ > {}; exec sleep 60", pid_file.display());
    let sleep = json!({ "execId": "long", "argv": ["/bin/sh", "-c", script], "cwd": "/",
        "env": { "PATH": "/usr/bin:/bin" }, "access": { "mode": "raw" } });
    call(&a, "exec.start", sleep).await.unwrap();
    assert_eq!(exec_ids(&a).await, ["long"]);
    assert_eq!(exec_ids(&b).await, Vec::<String>::new());
    let err = call(
        &b,
        "exec.kill",
        json!({ "execId": "long", "signal": "kill" }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::NotFound);
    let err = call(
        &b,
        "exec.start",
        json!({ "execId": "sys", "argv": ["/bin/true"], "cwd": "/",
            "env": {}, "access": { "mode": "system" } }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err,
        Error::new(
            ErrorKind::PermissionDenied,
            "system access is not available on a personal node"
        )
    );
    // Nothing is stored that `node.update` could change.
    let err = call(&a, "node.update", json!({ "nodeToken": "nt_x" }))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Error::new(
            ErrorKind::PermissionDenied,
            "a personal node stores no credential: its endpoint and connect tokens come from the \
             app"
        )
    );

    // No link's sandboxed work reads the state directory, whatever its policy says.
    let b_settings = link_dirs(&state)
        .into_iter()
        .map(|dir| private(&state).join("links").join(dir).join("link.json"))
        .find(|file| std::fs::read_to_string(file).unwrap().contains("\"b\""))
        .unwrap();
    let everything = json!({ "mode": "sandboxed", "policy": {
        "filesystem": {
            "read": { "default": "allow", "allow": [], "deny": [] },
            "write": { "default": "deny", "allow": [], "deny": [] }
        },
        "network": { "mode": "host", "localBind": false, "unixSockets": false } } });
    let read = call(
        &a,
        "fs.read",
        json!({ "path": b_settings, "access": everything }),
    )
    .await;
    let sandboxed =
        call(&a, "node.info", json!({})).await.unwrap()["sandbox"]["available"] == json!(true);
    match sandboxed {
        true => assert_eq!(
            read.unwrap_err(),
            Error::new(
                ErrorKind::PermissionDenied,
                format!("{}: not readable by the policy", b_settings.display())
            )
        ),
        false => assert_eq!(read.unwrap_err().kind, ErrorKind::SandboxUnavailable),
    }

    // What the control plane needs of the user's machine it reads and runs itself, raw, as the
    // user: a file under home, and a program's output (api.md, `fs.read` and `exec.start`).
    let auth = call(
        &a,
        "fs.read",
        json!({ "path": home.join(".codex/auth.json"), "access": { "mode": "raw" } }),
    )
    .await
    .unwrap();
    assert_eq!(
        auth["data"],
        json!("h'7b224f50454e41495f4150495f4b4559223a22736b2d636f646578227d'")
    );
    let shell = json!({ "execId": "env", "argv": ["/bin/sh", "-c", "printf '\\0HAPPY_ENV\\0'; env -0"],
        "cwd": "/", "env": { "PATH": "/usr/bin:/bin", "OPENAI_API_KEY": "sk-shell" },
        "access": { "mode": "raw" } });
    call(&a, "exec.start", shell).await.unwrap();
    let exited = loop {
        match tokio::time::timeout(WAIT, a.next_event())
            .await
            .unwrap()
            .unwrap()
        {
            Event::ExecExit(exit) if exit.exec_id.as_str() == "env" => break exit,
            _ => continue,
        }
    };
    assert_eq!(exited.exit, ExitStatus::Exited { code: 0 });
    let log = call(&a, "exec.log", json!({ "execId": "env" }))
        .await
        .unwrap();
    let hex = log["data"].as_str().unwrap();
    let marker_and_key = "0048415050595f454e56004f50454e41495f4150495f4b45593d736b2d7368656c6c00";
    assert!(hex.contains(marker_and_key), "{hex}");

    // A reconnect asks the app for a fresh token, and resumes the session.
    let session = a.session().unwrap();
    a.drop_connection();
    app.answer("https://a.example", a.issue_connect_token())
        .await;
    app.state("https://a.example", "connected").await;
    assert_eq!(a.session(), Some(session));
    assert_eq!(exec_ids(&a).await, ["long", "env"]);

    // A refused token is asked for again at once; a second refusal in a row revokes only that
    // link.
    b.drop_connection();
    app.answer("b", "ct_spent".to_owned()).await;
    app.answer("b", b.issue_connect_token()).await;
    app.state("b", "connected").await;
    b.drop_connection();
    app.answer("b", "ct_spent".to_owned()).await;
    app.answer("b", "ct_spent_too".to_owned()).await;
    app.state("b", "revoked").await;
    assert_eq!(exec_ids(&a).await, ["long", "env"]);

    // A link ID in use, a bad endpoint, and the old join fields change nothing.
    let in_use = app.request(add(&a, "b", "n_c")).await.unwrap_err();
    assert_eq!(
        in_use,
        json!({ "kind": "already_exists", "message": "the link \"b\" exists; remove it first" })
    );
    let mut plain = add(&a, "c", "n_c");
    plain["endpoint"] = json!("ws://example.com/nodes/connect");
    assert_eq!(
        app.request(plain).await.unwrap_err()["kind"],
        json!("invalid_params")
    );
    let old =
        json!({ "op": "link.add", "link": "c", "joinUrl": a.join_url(), "joinToken": "jt_1" });
    assert_eq!(
        app.request(old).await.unwrap_err()["kind"],
        json!("invalid_params")
    );
    let stray = json!({ "op": "link.token", "link": "nope", "token": "ct_1" });
    assert_eq!(
        app.request(stray).await.unwrap_err()["kind"],
        json!("not_found")
    );
    assert_eq!(link_dirs(&state).len(), 2);

    // Removing a link ends its session and its processes, and deletes its settings.
    assert_eq!(
        app.request(json!({ "op": "link.remove", "link": "https://a.example" }))
            .await
            .unwrap(),
        json!({})
    );
    app.event(|e| *e == json!({ "event": "linkRemoved", "link": "https://a.example" }))
        .await;
    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Killed by then; reaped a moment later.
    let gone = || nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_err();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !gone() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone(), "the link's command still runs");
    assert_eq!(link_dirs(&state).len(), 1);
    let listed = app.request(json!({ "op": "link.list" })).await.unwrap();
    assert_eq!(listed["links"].as_array().unwrap().len(), 1);
    assert_eq!(listed["links"][0]["state"], json!("revoked"));

    // The links outlive the process, and ask for a token again; no token or key is on disk.
    let mut tokens = std::mem::take(&mut app.tokens);
    assert_eq!(app.close().await, Some(0));
    let mut app = App::start_with(&state, &home, &["--multi-link"]);
    let ready = app.line().await;
    assert_eq!(ready["links"][0]["link"], json!("b"));
    assert_eq!(ready["links"][0]["state"], json!("connecting"));
    app.answer("b", b.issue_connect_token()).await;
    app.state("b", "connected").await;
    tokens.append(&mut app.tokens);
    nothing_secret_in(&state, &tokens);
    assert_eq!(app.close().await, Some(0));
    nothing_secret_in(&state, &tokens);
}

#[tokio::test]
async fn by_default_a_process_holds_one_link() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (a, b) = (
        ControlPlane::start().await.unwrap(),
        ControlPlane::start().await.unwrap(),
    );
    let mut app = App::start(&state, dir.path());
    app.line().await;
    app.request(add(&a, "a", "n_a")).await.unwrap();
    app.state("a", "connected").await;
    let refused = app.request(add(&b, "b", "n_b")).await.unwrap_err();
    assert_eq!(
        refused,
        json!({ "kind": "link_limit", "message": "this supervisor holds one link; run one per \
            control plane, or start it with --multi-link" })
    );
    assert_eq!(link_dirs(&state).len(), 1);
    // The same ID is still `already_exists`, and a removed link frees the place.
    let again = app.request(add(&a, "a", "n_a")).await.unwrap_err();
    assert_eq!(again["kind"], json!("already_exists"));
    app.request(json!({ "op": "link.remove", "link": "a" }))
        .await
        .unwrap();
    app.request(add(&b, "b", "n_b")).await.unwrap();
    app.state("b", "connected").await;
    let tokens = app.tokens.clone();
    assert_eq!(app.close().await, Some(0));
    nothing_secret_in(&state, &tokens);
}

#[tokio::test]
async fn a_second_personal_supervisor_is_refused_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let mut first = App::start(&state, dir.path());
    first.line().await;
    let second = Command::new(BIN)
        .args(["personal", "--state-dir"])
        .arg(&state)
        .stdin(Stdio::piped())
        .output()
        .await
        .unwrap();
    assert_eq!(second.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("another happy-supervisor is using"),
        "{second:?}"
    );
    assert_eq!(first.close().await, Some(0));
}

#[tokio::test]
async fn personal_inference_streams_and_reset_closes_the_provider() {
    use happy_supervisor::protocol::{
        Bytes, InferenceProvider, StreamId, TcpData, TcpEnd, TcpMessage, TcpReset,
    };
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(WAIT, async {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap().to_string();
        let mut app=App::configured(&dir.path().join("state"),&home,&[],&[("HAPPY_INFERENCE_OPENAI_ADDR", &addr)]);
        let cp=ControlPlane::start().await.unwrap();
        app.line().await;
        app.request(add(&cp,"inference","n_test")).await.unwrap();
        app.state("inference","connected").await;
        let Event::NodeReady(ready)=cp.next_event().await.unwrap() else {panic!("missing ready")};
        assert_eq!(ready.info.private_inference,[InferenceProvider::Codex,InferenceProvider::Openai]);
        let stream_id=StreamId::generate();
        let mut open=json!({"streamId":format!("u'{stream_id}'"),"route":"inference","provider":"openai","consent":false});
        assert_eq!(call(&cp,"tcp.open",open.clone()).await.unwrap_err().kind, ErrorKind::InvalidParams);
        open["consent"]=json!(true);
        assert_eq!(call(&cp,"tcp.open",open).await.unwrap(),json!({}));
        let body=r#"{"model":"mock","input":"hello","stream":true,"store":false}"#;
        let http = format!("POST /v1/responses HTTP/1.1\r\nhost: inference.local\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",body.len());
        cp.send_tcp(TcpMessage::Data(TcpData{stream_id,data:Bytes(http.into_bytes())}));
        cp.send_tcp(TcpMessage::End(TcpEnd{stream_id}));
        let (mut provider,_) = listener.accept().await.unwrap();
        let mut received=Vec::new();
        while !received.ends_with(b"}") {assert!(provider.read_buf(&mut received).await.unwrap()>0);}
        assert!(!String::from_utf8(received).unwrap().contains("authorization"));
        provider.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"streamed\"}\n\n").await.unwrap();
        let mut output=Vec::new();
        while !String::from_utf8_lossy(&output).contains("streamed") {
            if let Event::Tcp(event)=cp.next_event().await.unwrap() {
                match event {
                    TcpMessage::Data(data)=>output.extend(data.data.0),
                    TcpMessage::Credit(_)=>{},
                    other=>panic!("unexpected {other:?}"),
                }
            }
        }
        cp.send_tcp(TcpMessage::Reset(TcpReset{stream_id,reason:"cancelled".into()}));
        assert_eq!(provider.read(&mut [0]).await.unwrap(),0);
        assert!(exec_ids(&cp).await.is_empty());
        app.close().await;
    }).await.unwrap();
}
