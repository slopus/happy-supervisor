//! Temporary: runs the commands the control plane sends a Windows node, on real Windows, through
//! the same dispatch its link uses. Never merged.
#![cfg(windows)]

use std::time::{Duration, Instant};

use happy_supervisor::dispatch::{Node, dispatch};
use happy_supervisor::helper;
use happy_supervisor::link::{ManualClock, NodeIdentity, Role, Session};
use happy_supervisor::state::StateDir;
use happy_supervisor::testkit::cbor;
use serde_json::{Value, json};

struct Cloud {
    node: Node,
    _session: Session,
    home: String,
    work: String,
    env: Value,
    next: u32,
    bad: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("h'{digits}'")
}

fn bytes(value: &happy_supervisor::wire::Value, key: &str) -> Vec<u8> {
    let happy_supervisor::wire::Value::Map(entries) = value else {
        panic!("not a map: {value:?}")
    };
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_bytes().cloned())
        .unwrap_or_default()
}

impl Cloud {
    async fn ask(
        &self,
        kind: &str,
        params: Value,
    ) -> happy_supervisor::Result<happy_supervisor::wire::Value> {
        dispatch(&self.node, kind, cbor(params)).await.unwrap()
    }

    fn check(&mut self, name: &str, ok: bool, said: String) {
        let shown: String = said.replace("\r\n", "\\n").replace('\n', "\\n");
        let shown: String = shown.chars().take(500).collect();
        println!(
            "CLOUD {} | {name} | {shown}",
            if ok { "ok  " } else { "FAIL" }
        );
        if !ok {
            self.bad.push(name.to_owned());
        }
    }

    async fn run(&mut self, name: &str, argv: &Value, env: Value) -> (i64, String, Duration) {
        self.next += 1;
        let id = format!("c_{}", self.next);
        let started = Instant::now();
        let begun = self
            .ask(
                "exec.start",
                json!({
                    "execId": id, "argv": argv, "cwd": self.work, "env": env, "stdin": true,
                    "timeout": {"ms": 60_000, "action": {"kind": "background"}},
                    "log": {"kind": "memory", "limitBytes": 16 << 20},
                    "proxy": {"token": "t", "hosts": ["git-relay.happy.invalid"]},
                    "access": {"mode": "raw"},
                }),
            )
            .await;
        if let Err(error) = begun {
            return (
                -1,
                format!("not started: {} {}", name, error.message),
                started.elapsed(),
            );
        }
        let code = loop {
            let listed = self.ask("exec.list", json!({})).await.unwrap();
            let listed = happy_supervisor::testkit::json(listed);
            let exec = listed["execs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["execId"] == json!(id))
                .unwrap()
                .clone();
            if exec["state"] == "exited" {
                break exec["exit"]["code"].as_i64().unwrap_or(-2);
            }
            if started.elapsed() > Duration::from_secs(90) {
                let _ = self
                    .ask("exec.kill", json!({"execId": id, "signal": "kill"}))
                    .await;
                break -3;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let took = started.elapsed();
        let log = self
            .ask(
                "exec.log",
                json!({"execId": id, "offset": 0, "length": 262_144}),
            )
            .await
            .unwrap();
        (
            code,
            String::from_utf8_lossy(&bytes(&log, "data")).into_owned(),
            took,
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_control_planes_commands_run_on_windows() {
    helper::set_exe(env!("CARGO_BIN_EXE_happy-supervisor").into());
    let state = tempfile::tempdir().unwrap();
    let identity = NodeIdentity {
        node_id: "n_1".to_string(),
        installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
    };
    let (session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
    let node = Node::open(
        StateDir::open(Some(state.path().join("s"))).unwrap(),
        outbox,
    )
    .unwrap();
    let info = serde_json::to_value(node.info().await.unwrap()).unwrap();
    let mut env = info["defaultEnv"].clone();
    println!("CLOUD env | {env}");
    println!(
        "CLOUD identity | {} | {}",
        info["identity"], info["sandbox"]
    );
    // What the control plane adds.
    for (name, value) in [
        ("NO_PROXY", "localhost,127.0.0.1,::1"),
        ("no_proxy", "localhost,127.0.0.1,::1"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("PYTHONIOENCODING", "utf-8"),
        ("GIT_CONFIG_COUNT", "2"),
        (
            "GIT_CONFIG_KEY_0",
            "url.http://git-relay.happy.invalid/happy/.insteadOf",
        ),
        ("GIT_CONFIG_VALUE_0", "happy:"),
        ("GIT_CONFIG_KEY_1", "credential.helper"),
        ("GIT_CONFIG_VALUE_1", ""),
    ] {
        env[name] = json!(value);
    }
    let home = env["USERPROFILE"].as_str().unwrap().replace('\\', "/");
    let work = format!("{home}/.happy-cluster/work/ws é's");
    let mut cloud = Cloud {
        node,
        _session: session,
        home: home.clone(),
        work: work.clone(),
        env: env.clone(),
        next: 0,
        bad: Vec::new(),
    };

    // Files first, as a placement makes the workspace.
    let raw = json!({"mode": "raw"});
    let with = |mut params: Value| {
        params["access"] = raw.clone();
        params
    };
    let made = cloud
        .ask(
            "fs.mkdir",
            with(json!({"path": format!("{work}/sub"), "recursive": true})),
        )
        .await;
    cloud.check("fs.mkdir", made.is_ok(), format!("{made:?}"));
    let file = format!("{work}/sub/é file.txt");
    let wrote = cloud
        .ask(
            "fs.write",
            with(
                json!({"path": file, "data": hex("one\ntwo é\n".as_bytes()), "mode": "overwrite"}),
            ),
        )
        .await;
    cloud.check("fs.write", wrote.is_ok(), format!("{wrote:?}"));
    let read = cloud
        .ask(
            "fs.read",
            with(json!({"path": file, "offset": 0, "length": 100, "beneath": work})),
        )
        .await;
    let ok = read
        .as_ref()
        .is_ok_and(|r| bytes(r, "data") == "one\ntwo é\n".as_bytes());
    cloud.check("fs.read beneath", ok, format!("{read:?}"));
    // The same file by the identity its first read gave.
    if let Ok(first) = &read {
        let pinned = happy_supervisor::testkit::json(first.clone())["file"].clone();
        let again = cloud
            .ask(
                "fs.read",
                with(json!({"path": file, "offset": 4, "beneath": work, "file": pinned})),
            )
            .await;
        cloud.check(
            "fs.read pinned",
            again.is_ok() && !pinned.is_null(),
            format!("{again:?}"),
        );
    }
    for (kind, path) in [
        ("fs.list", format!("{work}/sub")),
        ("fs.stat", file.clone()),
    ] {
        let said = cloud.ask(kind, with(json!({"path": path}))).await;
        cloud.check(kind, said.is_ok(), format!("{said:?}"));
    }
    let outside = cloud
        .ask(
            "fs.read",
            with(json!({"path": format!("{home}/NTUSER.DAT"), "offset": 0, "beneath": work})),
        )
        .await;
    cloud.check(
        "fs.read outside is refused",
        outside.is_err(),
        format!("{outside:?}"),
    );
    let moved = format!("{work}/sub/b.txt");
    let renamed = cloud
        .ask("fs.rename", with(json!({"from": file, "to": moved})))
        .await;
    cloud.check("fs.rename", renamed.is_ok(), format!("{renamed:?}"));
    let missing = cloud
        .ask(
            "fs.read",
            with(json!({"path": file, "offset": 0, "beneath": work})),
        )
        .await;
    let kind = missing.as_ref().err().map(|e| format!("{:?}", e.kind));
    cloud.check(
        "fs.read missing is not_found",
        kind.as_deref() == Some("NotFound"),
        format!("{missing:?}"),
    );
    // A folder below a file, and a link out of the workspace.
    let link = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(format!("{work}/out").replace('/', "\\"))
        .arg(r"C:\Windows")
        .output()
        .unwrap();
    assert!(link.status.success(), "{link:?}");
    let through = cloud
        .ask(
            "fs.read",
            with(json!({"path": format!("{work}/out/win.ini"), "offset": 0, "beneath": work})),
        )
        .await;
    cloud.check(
        "fs.read through a junction is refused",
        through.is_err(),
        format!("{through:?}"),
    );
    let listed = cloud.ask("fs.list", with(json!({"path": work}))).await;
    cloud.check(
        "fs.list shows the junction",
        listed.is_ok(),
        format!("{listed:?}"),
    );
    std::fs::remove_dir(format!("{work}/out")).unwrap();

    let cases: Value = serde_json::from_str(
        &include_str!("windows_cases.json").replace("C:/Users/ann", &cloud.home),
    )
    .unwrap();
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (code, said, took) = cloud.run(name, &case["argv"], cloud.env.clone()).await;
        let holds = case["holds"].as_str().unwrap();
        let ok = json!(code) == case["exit"] && said.contains(holds);
        let tail: String = if said.len() > 700 {
            said.chars()
                .rev()
                .take(200)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect()
        } else {
            said
        };
        cloud.check(
            name,
            ok,
            format!(
                "exit {code} (want {}) in {} ms: {tail}",
                case["exit"],
                took.as_millis()
            ),
        );
    }

    // Which module path makes PowerShell slow to find its own commands.
    let system = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules";
    let program = r"C:\Program Files\WindowsPowerShell\Modules";
    let documents =
        env["USERPROFILE"].as_str().unwrap().to_owned() + r"\Documents\WindowsPowerShell\Modules";
    let hello = cases[0]["argv"].clone();
    let mut imports = hello.clone();
    imports[5] = json!(format!(
        "Import-Module \"$PSHOME\\Modules\\Microsoft.PowerShell.Utility\", \"$PSHOME\\Modules\\Microsoft.PowerShell.Management\"\n{}",
        hello[5].as_str().unwrap()
    ));
    let mut unknown = hello.clone();
    unknown[5] = json!(
        hello[5]
            .as_str()
            .unwrap()
            .replace("Write-Output 'hello'", "nosuchcommand")
    );
    for (name, path, argv) in [
        (
            "a normal PC's order",
            format!("{documents};{program};{system}"),
            &hello,
        ),
        (
            "a normal PC's order, imported",
            format!("{documents};{program};{system}"),
            &imports,
        ),
        ("system first", format!("{system};{program}"), &hello),
        ("system only", system.to_owned(), &hello),
        ("system only, unknown command", system.to_owned(), &unknown),
        (
            "system first, unknown command",
            format!("{system};{program}"),
            &unknown,
        ),
    ] {
        let mut tried = cloud.env.clone();
        tried["PSModulePath"] = json!(path);
        for _ in 0..2 {
            let (code, _, took) = cloud.run(name, argv, tried.clone()).await;
            println!(
                "CLOUD time | {name} | exit {code} in {} ms",
                took.as_millis()
            );
        }
    }

    // An older supervisor's report, as the control plane completes it.
    let mut old = cloud.env.clone();
    for name in [
        "PATHEXT",
        "PSModulePath",
        "ComSpec",
        "SystemDrive",
        "windir",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        old.as_object_mut().unwrap().remove(name);
    }
    let profile = old["USERPROFILE"].as_str().unwrap().to_owned();
    for (name, value) in [
        ("windir", r"C:\Windows".to_owned()),
        ("SystemDrive", "C:".into()),
        ("ComSpec", r"C:\Windows\System32\cmd.exe".into()),
        ("ProgramData", r"C:\ProgramData".into()),
        ("ProgramFiles", r"C:\Program Files".into()),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC".into()),
        ("PSModulePath", r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules".into()),
        ("APPDATA", format!(r"{profile}\AppData\Roaming")),
        ("LOCALAPPDATA", format!(r"{profile}\AppData\Local")),
    ] {
        old[name] = json!(value);
    }
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if !["hello", "git", "npm", "python", "node starts git", "https"].contains(&name) {
            continue;
        }
        let (code, said, took) = cloud.run(name, &case["argv"], old.clone()).await;
        let ok = json!(code) == case["exit"] && said.contains(case["holds"].as_str().unwrap());
        cloud.check(
            &format!("older supervisor: {name}"),
            ok,
            format!("exit {code} in {} ms: {said}", took.as_millis()),
        );
    }

    // Typing into a running command, stopping one, and what neither can do.
    let argv = |script: &str| {
        let mut argv = cases[0]["argv"].clone();
        let text = argv[5]
            .as_str()
            .unwrap()
            .replace("Write-Output 'hello'", script);
        argv[5] = json!(text);
        argv
    };
    let start = |id: &str, argv: Value, env: &Value| {
        json!({
            "execId": id, "argv": argv, "cwd": work, "env": env, "stdin": true,
            "timeout": {"ms": 1000, "action": {"kind": "background"}},
            "log": {"kind": "memory"}, "access": {"mode": "raw"},
        })
    };
    let node_reads = argv(
        "node -e \"process.stdin.on('data', d => { console.log('got ' + d); process.exit(0) })\"",
    );
    let began = cloud
        .ask("exec.start", start("stdin", node_reads, &env))
        .await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let typed = cloud
        .ask(
            "exec.write",
            json!({"execId": "stdin", "data": hex("hi é\n".as_bytes()), "eof": false}),
        )
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let log = cloud
        .ask("exec.log", json!({"execId": "stdin"}))
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&bytes(&log, "data")).into_owned();
    cloud.check(
        "typing into a command",
        said.contains("got hi é"),
        format!("{:?} {typed:?} {said}", began.is_ok()),
    );

    let sleeps = argv("node -e \"setInterval(() => {}, 1000)\"");
    let _ = cloud.ask("exec.start", start("stop", sleeps, &env)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let interrupted = cloud
        .ask(
            "exec.kill",
            json!({"execId": "stop", "signal": "interrupt"}),
        )
        .await;
    cloud.check(
        "interrupt says it cannot",
        interrupted.is_err(),
        format!("{interrupted:?}"),
    );
    let stopped = cloud
        .ask(
            "exec.kill",
            json!({"execId": "stop", "signal": "terminate"}),
        )
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let listed = cloud.ask("exec.list", json!({})).await.unwrap();
    let listed = happy_supervisor::testkit::json(listed);
    let exec = listed["execs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["execId"] == "stop")
        .unwrap()
        .clone();
    cloud.check(
        "stopping a command",
        stopped.is_ok() && exec["state"] == "exited",
        exec.to_string(),
    );

    let removed = cloud
        .ask("fs.remove", with(json!({"path": work, "recursive": true})))
        .await;
    cloud.check("fs.remove", removed.is_ok(), format!("{removed:?}"));
    assert!(cloud.bad.is_empty(), "failed: {:?}", cloud.bad);
}
