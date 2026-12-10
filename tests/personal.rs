//! Personal mode (docs/personal.md): the real binary as an app runs it, driven over its control
//! channel, linked to two control planes at once.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use happy_supervisor::protocol::Event;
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
        let mut child = Command::new(BIN)
            .args(["personal", "--state-dir"])
            .arg(state)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", home)
            .env("OPENAI_API_KEY", " sk-test-openai ")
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

fn add(cp: &ControlPlane, link: &str, discovery: bool) -> Json {
    json!({
        "op": "link.add", "link": link, "joinUrl": cp.join_url(), "joinToken": cp.issue_join_token(),
        "name": format!("laptop for {link}"), "credentialDiscovery": discovery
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
    let mut app = App::start(&state, &home);

    let ready = app.line().await;
    let installation_id = std::fs::read_to_string(private(&state).join("installation-id")).unwrap();
    assert_eq!(
        ready,
        json!({ "event": "ready", "version": happy_supervisor::VERSION, "installationId": installation_id, "links": [] })
    );

    // Each link joins as a node of its own, with the process's one installation ID.
    let added = app
        .request(add(&a, "https://a.example", true))
        .await
        .unwrap();
    let a_id = a.joins()[0].node_id.clone();
    assert_eq!(
        added,
        json!({ "link": { "link": "https://a.example", "name": "laptop for https://a.example",
            "nodeId": a_id, "endpoint": a.endpoint(), "credentialDiscovery": true, "state": "connecting" } })
    );
    app.request(add(&b, "b", false)).await.unwrap();
    let b_id = b.joins()[0].node_id.clone();
    assert_ne!(a_id, b_id);
    for (cp, discovery) in [(&a, true), (&b, false)] {
        let join = &cp.joins()[0];
        assert_eq!(join.installation_id, installation_id);
        assert_eq!(
            serde_json::to_value(join.info.personal).unwrap(),
            json!({ "credentialDiscovery": discovery })
        );
    }
    app.state("https://a.example", "connected").await;
    let first = tokio::time::timeout(WAIT, a.next_event()).await.unwrap();
    let Event::NodeReady(ready) = first.unwrap() else {
        panic!("node.ready first");
    };
    assert_eq!(
        serde_json::to_value(ready.info.personal).unwrap(),
        json!({ "credentialDiscovery": true })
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

    // Discovery answers only where the app allowed it.
    let found = call(&a, "credentials.discover", json!({ "loginShell": false }))
        .await
        .unwrap();
    assert_eq!(
        found,
        json!({ "credentials": [
            { "vendor": "openai", "kind": "api_key", "label": "OPENAI_API_KEY",
              "source": { "type": "env", "name": "OPENAI_API_KEY" }, "secret": "sk-test-openai" },
            { "vendor": "openai", "kind": "api_key", "label": "Codex API key",
              "source": { "type": "file", "path": home.join(".codex/auth.json") }, "secret": "sk-codex" }
        ] })
    );
    let refused = call(&b, "credentials.discover", json!({})).await;
    assert_eq!(
        refused.unwrap_err(),
        Error::new(
            ErrorKind::PermissionDenied,
            "credential discovery is turned off for this link in the app"
        )
    );
    let updated = app
        .request(json!({ "op": "link.update", "link": "b", "credentialDiscovery": true }))
        .await
        .unwrap();
    assert_eq!(updated["link"]["credentialDiscovery"], json!(true));
    call(&b, "credentials.discover", json!({ "loginShell": false }))
        .await
        .unwrap();
    let info = call(&b, "node.info", json!({})).await.unwrap();
    assert_eq!(info["personal"], json!({ "credentialDiscovery": true }));

    // Revoking one link stops only that one.
    app.state("b", "connected").await;
    b.revoke(&b_id);
    let revoked = app.state("b", "revoked").await;
    assert_eq!(revoked["nodeId"], json!(b_id));
    assert_eq!(exec_ids(&a).await, ["long"]);

    // A link ID in use, and a refused token, change nothing.
    let in_use = app.request(add(&a, "b", true)).await.unwrap_err();
    assert_eq!(
        in_use,
        json!({ "kind": "already_exists", "message": "the link \"b\" exists; remove it first" })
    );
    let mut refused = add(&a, "c", true);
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
    let mut app = App::start(&state, &home);
    let ready = app.line().await;
    assert_eq!(ready["links"][0]["link"], json!("b"));
    assert_eq!(ready["links"][0]["credentialDiscovery"], json!(true));
    app.state("b", "revoked").await;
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
