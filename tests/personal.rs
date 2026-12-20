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
        let mut child = Command::new(BIN)
            .args(["personal", "--state-dir"])
            .arg(state)
            .args(args)
            .env_clear()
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

    async fn prompt(&mut self, cp: &ControlPlane, link: &str, private: bool) -> Json {
        let pending = access(cp, true, private).await;
        assert_eq!(pending["state"], "pending");
        let event = self
            .event(|e| e["event"] == "accessNeeded" && e["link"] == link)
            .await;
        assert_eq!(
            event,
            json!({"event":"accessNeeded","link":link,"requestId":pending["requestId"],
            "privateTask":private,"expiresAt":pending["expiresAt"]})
        );
        event["requestId"].clone()
    }

    async fn decide(
        &mut self,
        link: &str,
        request_id: &Json,
        decision: Json,
    ) -> Result<Json, Json> {
        self.request(
            json!({"op":"link.access","link":link,"requestId":request_id,"decision":decision}),
        )
        .await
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

async fn access(cp: &ControlPlane, request: bool, private: bool) -> Json {
    // testkit::json omits nulls, but unlimited approval needs an explicit expiresAt: null.
    let body = cbor(json!({"request":request,"privateTask":private}));
    let result = tokio::time::timeout(WAIT, cp.command("personal.access", body))
        .await
        .unwrap()
        .unwrap();
    happy_supervisor::wire::from_value(result).unwrap()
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
        json!({ "event": "ready", "accessProtocol": 1, "version": happy_supervisor::VERSION, "installationId": installation_id, "links": [] })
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
        json!({"tasks": true})
    );

    // A decision is valid for exactly one pending link, even inside a shared process.
    let ask_a = app.prompt(&a, "https://a.example", true).await;
    let ask_b = app.prompt(&b, "b", false).await;
    let allow = json!({"kind":"allow","scope":"private","expiresAt":null});
    assert!(app.decide("b", &ask_a, allow.clone()).await.is_err());
    app.decide("https://a.example", &ask_a, allow.clone())
        .await
        .unwrap();
    assert_eq!(access(&b, false, false).await["state"], "pending");
    assert_eq!(
        access(&a, false, true).await,
        json!({"state":"approved","scope":"private","expiresAt":null})
    );
    app.decide("b", &ask_b, allow).await.unwrap();

    // A link's processes are its own.
    let pid_file = dir.path().join("pid");
    let script = format!("echo $$ > {}; exec sleep 60", pid_file.display());
    let sleep = json!({ "privateTask": true, "execId": "long", "argv": ["/bin/sh", "-c", script], "cwd": "/",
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
        json!({ "privateTask": true, "execId": "sys", "argv": ["/bin/true"], "cwd": "/",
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
        json!({ "privateTask": true, "path": b_settings, "access": everything }),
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
        json!({ "privateTask": true, "path": home.join(".codex/auth.json"), "access": { "mode": "raw" } }),
    )
    .await
    .unwrap();
    assert_eq!(
        auth["data"],
        json!("h'7b224f50454e41495f4150495f4b4559223a22736b2d636f646578227d'")
    );
    let shell = json!({ "privateTask": true, "execId": "env", "argv": ["/bin/sh", "-c", "printf '\\0HAPPY_ENV\\0'; env -0"],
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
    let log = call(
        &a,
        "exec.log",
        json!({ "privateTask": true, "execId": "env" }),
    )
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
    // Approvals are kept with the link, and survive the restart.
    assert_eq!(
        access(&b, false, false).await,
        json!({"state":"approved","scope":"private","expiresAt":null})
    );
    assert!(
        app.decide(
            "b",
            &ask_b,
            json!({"kind":"allow","scope":"anywhere","expiresAt":null})
        )
        .await
        .is_err()
    );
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

async fn connected(root: &Path) -> (App, ControlPlane) {
    let cp = ControlPlane::start().await.unwrap();
    let mut app = App::start(&root.join("state"), root);
    let ready = app.line().await;
    assert_eq!(ready["event"], "ready");
    assert_eq!(ready["accessProtocol"], 1);
    app.request(add(&cp, "a", "n_a")).await.unwrap();
    app.state("a", "connected").await;
    (app, cp)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
#[ignore = "ten minutes on the real binary; the gate also has a simulated-clock test"]
async fn unanswered_request_times_out_on_the_binary() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    let before = now_ms();
    let id = app.prompt(&cp, "a", true).await;
    let pending = access(&cp, false, true).await;
    let end = pending["expiresAt"].as_u64().unwrap();
    assert!((before + 600_000..=now_ms() + 600_000).contains(&end));
    tokio::time::sleep(Duration::from_millis(end.saturating_sub(now_ms()) + 50)).await;
    let allow = json!({"kind":"allow","scope":"private","expiresAt":null});
    assert!(app.decide("a", &id, allow.clone()).await.is_err());
    assert_eq!(access(&cp, false, true).await, json!({"state":"timedOut"}));
    let retry = app.prompt(&cp, "a", true).await;
    assert_ne!(retry, id);
    app.decide("a", &retry, allow).await.unwrap();
    assert_eq!(access(&cp, false, true).await["state"], "approved");
    assert_eq!(app.close().await, Some(0));
}

fn start(id: &str) -> Json {
    json!({"execId":id,"argv":["/bin/sleep","60"],"cwd":"/","env":{},"access":{"mode":"raw"},"privateTask":true})
}

async fn denied(cp: &ControlPlane, kind: &str, params: Json) {
    assert_eq!(
        call(cp, kind, params).await.unwrap_err().kind,
        ErrorKind::PermissionDenied,
        "{kind}"
    );
}

#[tokio::test]
async fn approval_requires_one_matching_well_formed_host_decision() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    assert_eq!(access(&cp, false, false).await, json!({"state":"required"}));
    assert_eq!(exec_ids(&cp).await, Vec::<String>::new());
    for body in [
        json!({}),
        json!({"request":true}),
        json!({"request":true,"privateTask":1}),
        json!([true, true]),
        json!({"request":true,"privateTask":true,"decision":{"kind":"allow"}}),
    ] {
        assert_eq!(
            call(&cp, "personal.access", body).await.unwrap_err().kind,
            ErrorKind::InvalidParams
        );
    }
    // Check every command while locked. Missing params would be invalid_params if dispatched.
    for kind in [
        "exec.start",
        "exec.write",
        "exec.resize",
        "exec.log",
        "fs.stat",
        "fs.list",
        "fs.read",
        "fs.write",
        "fs.mkdir",
        "fs.remove",
        "fs.rename",
        "watch.start",
        "tcp.open",
        "node.update",
        "node.upgrade",
    ] {
        denied(&cp, kind, json!({"privateTask":true})).await;
    }
    let mut legacy = start("legacy");
    legacy.as_object_mut().unwrap().remove("privateTask");
    denied(&cp, "exec.start", legacy.clone()).await;
    denied(&cp, "exec.start", start("locked")).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = json!({"streamId":"u'0193a3b4-0000-7000-8000-000000000001'","host":"127.0.0.1","port":listener.local_addr().unwrap().port(),"privateTask":true});
    denied(&cp, "tcp.open", port.clone()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(access(&cp, false, true).await, json!({"state":"required"}));
    let (one, two) = tokio::join!(access(&cp, true, true), access(&cp, true, true));
    assert_eq!(one, two);
    let id = app.prompt(&cp, "a", true).await;
    assert_eq!(one["requestId"], id);
    let allow = json!({"kind":"allow","scope":"private","expiresAt":null});
    assert_eq!(
        call(
            &cp,
            "link.access",
            json!({"link":"a","requestId":id,"decision":allow})
        )
        .await
        .unwrap_err()
        .kind,
        ErrorKind::UnknownKind
    );
    for bad in [
        json!({"kind":"allow","scope":"anywhere"}),
        json!({"kind":"allow","expiresAt":null}),
        json!({"kind":"allow","scope":"all","expiresAt":null}),
        json!({"kind":"allow","scope":"anywhere","expiresAt":0}),
        json!({"kind":"allow","scope":"anywhere","expiresAt":-1}),
        json!({"kind":"allow","scope":"anywhere","expiresAt":"never"}),
        json!({"kind":"allow","scope":"anywhere","expiresAt":null,"unexpected":true}),
        json!({"kind":"later","scope":"private"}),
        json!({"kind":"deny","expiresAt":null}),
    ] {
        assert_eq!(
            app.decide("a", &id, bad).await.unwrap_err()["kind"],
            "invalid_params"
        );
    }
    // Use raw lines here. JSON maps would erase duplicate keys before transmission.
    let valid = format!(
        r#"{{"id":77,"op":"link.access","link":"a","requestId":{id},"decision":{{"kind":"allow","scope":"private","expiresAt":null}}}}"#
    );
    for (key, value) in [
        ("id", "12"),
        ("op", r#""link.remove""#),
        ("link", r#""b""#),
        ("requestId", r#""other""#),
        ("decision", r#"{"kind":"deny"}"#),
        ("kind", r#""deny""#),
        ("scope", r#""anywhere""#),
        ("expiresAt", "1"),
    ] {
        let line = valid.replace(
            &format!(r#""{key}":"#),
            &format!(r#""{key}":{value},"{key}":"#),
        );
        app.write(&line).await;
        let reply = app.line().await;
        assert_eq!(reply["error"]["kind"], "invalid_params", "{key}: {reply}");
    }
    assert_eq!(access(&cp, false, true).await, one);
    denied(&cp, "exec.start", start("pending")).await;
    app.decide("a", &id, json!({"kind":"later"})).await.unwrap();
    assert_eq!(access(&cp, false, true).await, json!({"state":"declined"}));
    let next = app.prompt(&cp, "a", false).await;
    assert_ne!(id, next);
    assert!(app.decide("a", &id, allow.clone()).await.is_err());
    app.decide("a", &next, allow.clone()).await.unwrap();
    assert!(
        app.decide("a", &next, json!({"kind":"deny"}))
            .await
            .is_err()
    );
    assert_eq!(
        access(&cp, true, false).await,
        json!({"state":"approved","scope":"private","expiresAt":null})
    );
    denied(&cp, "exec.start", legacy).await;
    for invalid in [
        json!(false),
        json!("true"),
        json!(1),
        Json::Null,
        json!({"privateTask":true}),
    ] {
        let mut work = start("invalid");
        work["privateTask"] = invalid;
        denied(&cp, "exec.start", work).await;
    }
    let mut shared_port = port;
    shared_port["privateTask"] = json!(false);
    denied(&cp, "tcp.open", shared_port).await;
    let mut duplicate = cbor(start("duplicate"));
    duplicate
        .as_map_mut()
        .unwrap()
        .push((cbor(json!("privateTask")), cbor(json!(true))));
    assert_eq!(
        cp.command("exec.start", duplicate).await.unwrap_err().kind,
        ErrorKind::PermissionDenied
    );
    assert!(exec_ids(&cp).await.is_empty());
    call(&cp, "exec.start", start("private")).await.unwrap();
    assert_eq!(exec_ids(&cp).await, ["private"]);
    assert_eq!(app.close().await, Some(0));
}

async fn task_access(cp: &ControlPlane, private: bool, task: &str) -> Json {
    let body = cbor(json!({"request":true,"privateTask":private,
        "task":{"id":task,"name":format!("Task {task}")}}));
    let result = tokio::time::timeout(WAIT, cp.command("personal.access", body))
        .await
        .unwrap()
        .unwrap();
    happy_supervisor::wire::from_value(result).unwrap()
}

#[tokio::test]
async fn a_task_approval_covers_that_task_and_others_ask_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    let pending = task_access(&cp, false, "a").await;
    let event = app
        .event(|e| e["event"] == "accessNeeded" && e["link"] == "a")
        .await;
    assert_eq!(
        event,
        json!({"event":"accessNeeded","link":"a","requestId":pending["requestId"],
        "privateTask":false,"task":{"id":"a","name":"Task a"},"expiresAt":pending["expiresAt"]})
    );
    app.decide(
        "a",
        &event["requestId"],
        json!({"kind":"allow","scope":"task","expiresAt":null}),
    )
    .await
    .unwrap();
    assert_eq!(
        task_access(&cp, false, "a").await,
        json!({"state":"approved","scope":"task","expiresAt":null})
    );
    let mut work = start("task-a");
    work["privateTask"] = json!(false);
    work["taskId"] = json!("a");
    call(&cp, "exec.start", work.clone()).await.unwrap();
    work["execId"] = json!("task-b");
    work["taskId"] = json!("b");
    denied(&cp, "exec.start", work.clone()).await;
    work["taskId"] = json!(1);
    denied(&cp, "exec.start", work).await;
    assert_eq!(task_access(&cp, false, "b").await["state"], "pending");
    // Forgetting approvals refuses the task again.
    app.request(json!({"op":"link.revoke","link":"a"}))
        .await
        .unwrap();
    let mut again = start("again");
    again["privateTask"] = json!(false);
    again["taskId"] = json!("a");
    denied(&cp, "exec.start", again).await;
    assert_eq!(app.close().await, Some(0));
}

#[tokio::test]
async fn permanent_denial_suppresses_future_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    let id = app.prompt(&cp, "a", false).await;
    app.decide("a", &id, json!({"kind":"deny"})).await.unwrap();
    assert_eq!(access(&cp, true, true).await, json!({"state":"denied"}));
    assert_eq!(access(&cp, false, false).await, json!({"state":"denied"}));
    assert!(
        app.decide(
            "a",
            &id,
            json!({"kind":"allow","scope":"anywhere","expiresAt":null})
        )
        .await
        .is_err()
    );
    denied(&cp, "exec.start", start("denied")).await;
    assert!(!app.events.iter().any(|e| e["event"] == "accessNeeded"));
    assert_eq!(app.close().await, Some(0));
}

#[tokio::test]
async fn expiry_stops_live_commands_ports_and_watches_then_allows_a_new_grant() {
    use tokio::io::AsyncReadExt as _;
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    let id = app.prompt(&cp, "a", false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let end = now_ms() + 2_000;
    app.decide(
        "a",
        &id,
        json!({"kind":"allow","scope":"anywhere","expiresAt":end}),
    )
    .await
    .unwrap();
    assert_eq!(
        access(&cp, false, false).await,
        json!({"state":"approved","scope":"anywhere","expiresAt":end})
    );
    let mut work = start("running");
    work["privateTask"] = json!(false);
    let pid = call(&cp, "exec.start", work).await.unwrap()["pid"]
        .as_i64()
        .unwrap() as i32;
    let watch = json!({"watchId":"changes","path":dir.path(),"access":{"mode":"raw"},"recursive":false,"privateTask":false});
    call(&cp, "watch.start", watch.clone()).await.unwrap();
    let port = json!({"streamId":"u'0193a3b4-0000-7000-8000-000000000002'","host":"127.0.0.1","port":listener.local_addr().unwrap().port(),"privateTask":false});
    call(&cp, "tcp.open", port.clone()).await.unwrap();
    let (mut peer, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    // Observe shutdown locally before the next control-plane command. Cleanup cannot wait for a poll.
    let closed = tokio::time::timeout(Duration::from_secs(6), peer.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        closed.kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    ));
    assert!(now_ms() >= end);
    let gone = || nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_err();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !gone() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("process killed and reaped");
    assert_eq!(access(&cp, false, false).await, json!({"state":"expired"}));
    assert_eq!(
        call(&cp, "watch.stop", json!({"watchId":"changes"}))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::NotFound
    );
    denied(&cp, "tcp.open", port.clone()).await;
    denied(&cp, "exec.start", start("expired")).await;
    let retry = app.prompt(&cp, "a", false).await;
    assert_ne!(id, retry);
    app.decide(
        "a",
        &retry,
        json!({"kind":"allow","scope":"anywhere","expiresAt":null}),
    )
    .await
    .unwrap();
    call(&cp, "exec.start", start("retry")).await.unwrap();
    call(&cp, "watch.start", watch).await.unwrap();
    call(&cp, "tcp.open", port).await.unwrap();
    let _peer = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.close().await, Some(0));
}

#[tokio::test]
async fn a_blocked_raw_file_operation_is_cancelled_at_expiry() {
    use nix::sys::stat::Mode;
    let dir = tempfile::tempdir().unwrap();
    let (mut app, cp) = connected(dir.path()).await;
    let fifo = dir.path().join("unread");
    nix::unistd::mkfifo(&fifo, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
    let id = app.prompt(&cp, "a", true).await;
    let end = now_ms() + 900;
    app.decide(
        "a",
        &id,
        json!({"kind":"allow","scope":"private","expiresAt":end}),
    )
    .await
    .unwrap();
    // With no writer, open will never complete on its own. The helper must be dropped, not
    // left blocking on a pooled thread after an early permission_denied reply.
    denied(
        &cp,
        "fs.read",
        json!({"path":fifo,"access":{"mode":"raw"},"privateTask":true}),
    )
    .await;
    assert!(now_ms() >= end);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), app.close())
            .await
            .expect("no blocked file task at exit"),
        Some(0)
    );
}

#[tokio::test]
async fn replacing_a_link_invalidates_its_prompt_and_disconnection_does_not_delay_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, original) = connected(dir.path()).await;
    let old = app.prompt(&original, "a", true).await;
    app.request(json!({"op":"link.remove","link":"a"}))
        .await
        .unwrap();
    let cp = ControlPlane::start().await.unwrap();
    app.request(add(&cp, "a", "n_new")).await.unwrap();
    app.state("a", "connected").await;
    let current = app.prompt(&cp, "a", true).await;
    assert!(
        app.decide(
            "a",
            &old,
            json!({"kind":"allow","scope":"anywhere","expiresAt":null})
        )
        .await
        .is_err()
    );
    denied(&cp, "exec.start", start("stale")).await;
    let end = now_ms() + 1_200;
    app.decide(
        "a",
        &current,
        json!({"kind":"allow","scope":"private","expiresAt":end}),
    )
    .await
    .unwrap();
    let result = call(&cp, "exec.start", start("offline")).await.unwrap();
    let pid = nix::unistd::Pid::from_raw(result["pid"].as_i64().unwrap() as i32);
    cp.drop_connection();
    tokio::time::timeout(Duration::from_secs(5), async {
        while nix::sys::signal::kill(pid, None).is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the offline link's managed command was killed");
    assert!(now_ms() >= end);
    app.answer("a", cp.issue_connect_token()).await;
    app.state("a", "connected").await;
    assert_eq!(access(&cp, false, true).await, json!({"state":"expired"}));
    assert_eq!(app.close().await, Some(0));
}
