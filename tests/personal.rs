//! Personal mode (docs/personal.md): the real binary as an app runs it, driven over its control
//! channel, linked to two control planes at once.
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

    /// The first event, kept or new, that `wanted` accepts. Earlier ones are dropped.
    async fn event(&mut self, wanted: impl Fn(&Json) -> bool) -> Json {
        if let Some(at) = self.events.iter().position(&wanted) {
            self.events.drain(..at);
            return self.events.remove(0);
        }
        self.events.clear();
        loop {
            let line = self.line().await;
            assert!(line.get("event").is_some(), "an unasked reply: {line}");
            if wanted(&line) {
                return line;
            }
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

fn add(cp: &ControlPlane, link: &str) -> Json {
    json!({
        "op": "link.add", "link": link, "joinUrl": cp.join_url(), "joinToken": cp.issue_join_token(),
        "name": format!("laptop for {link}")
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

    // Each link joins as a node of its own, with the process's one installation ID.
    let added = app.request(add(&a, "https://a.example")).await.unwrap();
    let a_id = a.joins()[0].node_id.clone();
    assert_eq!(
        added,
        json!({ "link": { "link": "https://a.example", "name": "laptop for https://a.example",
            "nodeId": a_id, "endpoint": a.endpoint(), "state": "connecting" } })
    );
    app.request(add(&b, "b")).await.unwrap();
    let b_id = b.joins()[0].node_id.clone();
    assert_ne!(a_id, b_id);
    for cp in [&a, &b] {
        let join = &cp.joins()[0];
        assert_eq!(join.installation_id, installation_id);
        assert_eq!(serde_json::to_value(join.info.personal).unwrap(), json!({}));
    }
    app.state("https://a.example", "connected").await;
    let first = tokio::time::timeout(WAIT, a.next_event()).await.unwrap();
    let Event::NodeReady(ready) = first.unwrap() else {
        panic!("node.ready first");
    };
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

    // No link's sandboxed work reads any link's credentials, whatever its policy says.
    let b_credentials = link_dirs(&state)
        .into_iter()
        .map(|dir| private(&state).join("links").join(dir))
        .find(|dir| {
            std::fs::read_to_string(dir.join("link.json"))
                .unwrap()
                .contains("\"b\"")
        })
        .unwrap()
        .join("credentials.json");
    let everything = json!({ "mode": "sandboxed", "policy": {
        "filesystem": {
            "read": { "default": "allow", "allow": [], "deny": [] },
            "write": { "default": "deny", "allow": [], "deny": [] }
        },
        "network": { "mode": "host", "localBind": false, "unixSockets": false } } });
    let read = call(
        &a,
        "fs.read",
        json!({ "path": b_credentials, "access": everything }),
    )
    .await;
    let sandboxed =
        call(&a, "node.info", json!({})).await.unwrap()["sandbox"]["available"] == json!(true);
    match sandboxed {
        true => assert_eq!(
            read.unwrap_err(),
            Error::new(
                ErrorKind::PermissionDenied,
                format!("{}: not readable by the policy", b_credentials.display())
            )
        ),
        false => assert_eq!(read.unwrap_err().kind, ErrorKind::SandboxUnavailable),
    }

    // What the control plane discovers it reads and runs itself, raw, as the user: a file under
    // home, and a program's output (api.md, `fs.read` and `exec.start`).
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
    let info = call(&b, "node.info", json!({})).await.unwrap();
    assert_eq!(info["personal"], json!({}));

    // Revoking one link stops only that one.
    app.state("b", "connected").await;
    b.revoke(&b_id);
    let revoked = app.state("b", "revoked").await;
    assert_eq!(revoked["nodeId"], json!(b_id));
    assert_eq!(exec_ids(&a).await, ["long", "env"]);

    // A link ID in use, and a refused token, change nothing.
    let in_use = app.request(add(&a, "b")).await.unwrap_err();
    assert_eq!(
        in_use,
        json!({ "kind": "already_exists", "message": "the link \"b\" exists; remove it first" })
    );
    let mut refused = add(&a, "c");
    refused["joinToken"] = json!("jt_spent");
    let refused = app.request(refused).await.unwrap_err();
    assert_eq!(refused["kind"], json!("permission_denied"));
    assert_eq!(link_dirs(&state).len(), 2);
    let garbage = app.request(json!({ "op": "link.nope" })).await.unwrap_err();
    assert_eq!(garbage["kind"], json!("invalid_params"));

    // Removing a link ends its session and its processes, and deletes its credentials.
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
    let gone = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None);
    assert_eq!(
        gone,
        Err(nix::errno::Errno::ESRCH),
        "the link's command still runs"
    );
    assert_eq!(link_dirs(&state).len(), 1);
    let listed = app.request(json!({ "op": "link.list" })).await.unwrap();
    assert_eq!(listed["links"].as_array().unwrap().len(), 1);
    assert_eq!(listed["links"][0]["state"], json!("revoked"));

    // The links outlive the process; stdin ending ends it.
    assert_eq!(app.close().await, Some(0));
    let mut app = App::start_with(&state, &home, &["--multi-link"]);
    let ready = app.line().await;
    assert_eq!(ready["links"][0]["link"], json!("b"));
    app.state("b", "revoked").await;
    assert_eq!(app.close().await, Some(0));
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
    app.request(add(&a, "a")).await.unwrap();
    app.state("a", "connected").await;
    let refused = app.request(add(&b, "b")).await.unwrap_err();
    assert_eq!(
        refused,
        json!({ "kind": "link_limit", "message": "this supervisor holds one link; run one per \
            control plane, or start it with --multi-link" })
    );
    assert!(b.joins().is_empty(), "the join token was not spent");
    assert_eq!(link_dirs(&state).len(), 1);
    // The same ID is still `already_exists`, and a removed link frees the place.
    let again = app.request(add(&a, "a")).await.unwrap_err();
    assert_eq!(again["kind"], json!("already_exists"));
    app.request(json!({ "op": "link.remove", "link": "a" }))
        .await
        .unwrap();
    app.request(add(&b, "b")).await.unwrap();
    app.state("b", "connected").await;
    assert_eq!(app.close().await, Some(0));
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
