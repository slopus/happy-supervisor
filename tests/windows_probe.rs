//! Temporary: prints how commands behave on real Windows. Asserts nothing; never merged.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use happy_supervisor::exec::ExecManager;
use happy_supervisor::helper;
use happy_supervisor::link::{ManualClock, NodeIdentity, Role, Session};
use happy_supervisor::policy::{Confinement, Default, Network, Policy, ResolvedPolicy, RuleSet};
use happy_supervisor::protocol::{
    Bytes, ExecId, ExecLogParams, ExecStartParams, ExecState, ExecWriteParams,
};

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");

const CONSOLE: &str = r#"Add-Type -Name W -Namespace P -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h);'; $h = [P.W]::GetConsoleWindow(); "console=$h visible=$([P.W]::IsWindowVisible($h))""#;

fn powershell(script: &str) -> Vec<String> {
    let root = std::env::var("SystemRoot").unwrap();
    [
        format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe").as_str(),
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]
    .map(str::to_string)
    .to_vec()
}

struct Probe {
    exec: ExecManager,
    _session: Session,
    env: BTreeMap<String, String>,
    next: u32,
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Probe {
    fn new() -> Probe {
        Probe::new_in(&std::env::temp_dir())
    }

    fn new_in(base: &Path) -> Probe {
        helper::set_exe(PathBuf::from(BIN));
        let dir = tempfile::tempdir_in(base).unwrap();
        let root = happy_supervisor::policy::canonicalize(dir.path()).unwrap();
        for sub in ["ws", "tmp", "state", "outside", "home"] {
            std::fs::create_dir(root.join(sub)).unwrap();
        }
        let info = Command::new(BIN)
            .args(["info", "--state-dir"])
            .arg(root.join("state"))
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        let info: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
        let mut env: BTreeMap<String, String> =
            serde_json::from_value(info["defaultEnv"].clone()).unwrap();
        for name in ["TEMP", "TMP"] {
            env.insert(name.into(), root.join("tmp").to_str().unwrap().into());
        }
        let identity = NodeIdentity {
            node_id: "n_1".to_string(),
            installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
        };
        let (session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
        Probe {
            exec: ExecManager::new(outbox),
            _session: session,
            env,
            next: 0,
            _dir: dir,
            root,
        }
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    /// Reads anywhere the account may; writes the workspace and temp, never `.git/config`.
    fn sandboxed(&self) -> Confinement {
        let mine = vec![self.ws(), self.root.join("tmp"), self.root.join("home")];
        let policy = Policy {
            write_temp: false,
            services: Vec::new(),
            read: RuleSet {
                default: Default::Allow,
                allow: mine.clone(),
                deny: Vec::new(),
            },
            write: RuleSet {
                default: Default::Deny,
                allow: mine,
                deny: vec![self.ws().join(".git").join("config")],
            },
            network: Network::Host {
                local_bind: true,
                unix_sockets: false,
            },
        };
        Confinement::Sandboxed(ResolvedPolicy::resolve(&policy, &self.root.join("state")).unwrap())
    }

    async fn run(
        &mut self,
        mode: &str,
        label: &str,
        argv: Vec<String>,
        stdin: Option<&str>,
    ) -> Duration {
        self.next += 1;
        let text = format!("p{}", self.next);
        let id = || ExecId::try_from(text.as_str()).unwrap();
        let params: ExecStartParams = serde_json::from_value(serde_json::json!({
            "execId": text,
            "argv": argv,
            "cwd": self.ws().to_str().unwrap(),
            "env": self.env,
            "stdin": stdin.is_some(),
        }))
        .unwrap();
        let confinement = match mode {
            "raw" => Confinement::Raw,
            _ => self.sandboxed(),
        };
        let started = Instant::now();
        let start = self.exec.start(params, confinement, None, None);
        match tokio::time::timeout(Duration::from_secs(120), start).await {
            Err(_) => {
                println!("PROBE {mode} | {label} | not started within 120 s");
                return started.elapsed();
            }
            Ok(Err(err)) => {
                println!("PROBE {mode} | {label} | not started: {err}");
                return started.elapsed();
            }
            Ok(Ok(_)) => {}
        }
        let launch = started.elapsed();
        if let Some(data) = stdin {
            let sent = self
                .exec
                .write(ExecWriteParams {
                    exec_id: id(),
                    data: Bytes::new(data.as_bytes().to_vec()),
                    eof: true,
                })
                .await;
            if let Err(err) = sent {
                println!("PROBE {mode} | {label} | stdin: {err}");
            }
        }
        let mut exit = "still running after 60 s".to_string();
        while started.elapsed() < Duration::from_secs(60) {
            let state = self
                .exec
                .list()
                .into_iter()
                .find(|summary| summary.exec_id == id())
                .map(|summary| summary.state);
            if let Some(ExecState::Exited { exit: status }) = state {
                exit = format!("{status:?}");
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let took = started.elapsed();
        let log = self
            .exec
            .log(ExecLogParams {
                exec_id: id(),
                offset: 0,
                length: None,
            })
            .await
            .map(|log| log.data.into_vec())
            .unwrap_or_default();
        let mut shown = String::from_utf8_lossy(&log).replace("\r\n", "\n");
        if shown.chars().count() > 500 {
            shown = shown.chars().take(500).collect::<String>() + "...";
        }
        println!("PROBE {mode} | {label} | {exit} in {took:.0?} (start {launch:.0?}) | {shown:?}");
        took
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn git(dir: &Path, args: &[&str]) {
    let done = Command::new("git").current_dir(dir).args(args).output();
    if !done.as_ref().is_ok_and(|out| out.status.success()) {
        println!("PROBE setup | git {args:?} failed: {done:?}");
    }
}

fn fill(ws: &Path) {
    git(ws, &["init", "-q"]);
    std::fs::write(ws.join("mine.txt"), "mine\n").unwrap();
    std::fs::write(
        ws.join("child.js"),
        "const c=require('child_process');\
         for (const [f,a] of [['git',['--version']],['cmd',['/d','/c','echo from cmd']]]) {\
         const r=c.spawnSync(f,a,{encoding:'utf8'});\
         console.log(f, r.status, r.error&&r.error.code, JSON.stringify(r.stdout), JSON.stringify(r.stderr)); }",
    )
    .unwrap();
    std::fs::write(
        ws.join("fetch.js"),
        "fetch('https://example.com').then(r=>console.log('node fetch',r.status),e=>console.log('node fetch failed',e.cause||e))",
    )
    .unwrap();
    std::fs::write(
        ws.join("child.py"),
        "import subprocess\nprint(subprocess.run(['git','--version'],capture_output=True,text=True))\n",
    )
    .unwrap();
}

/// The environment NodeInfo reports, as it is.
#[test]
fn environment() {
    let mut p = Probe::new();
    fill(&p.ws());
    println!("PROBE names | {:?}", p.env.keys().collect::<Vec<_>>());
    runtime().block_on(async {
        for (label, script) in [
            (
                "reported environment",
                "Get-Content mine.txt; git --version; node --version; whoami",
            ),
            ("reported environment, node", "node child.js"),
        ] {
            p.run("raw", label, powershell(script), None).await;
        }
    });
}

/// Node starting programs in the sandbox, without and with the account's own SID among the
/// restricting ones.
#[test]
fn node_children() {
    let shared = PathBuf::from(std::env::var("ProgramData").unwrap()).join("happy-probe");
    std::fs::create_dir_all(&shared).unwrap();
    let switch = shared.join("account-sid");
    for on in [false, true] {
        if on {
            std::fs::write(&switch, "").unwrap();
        }
        let mut p = Probe::new_in(&shared);
        let ws = p.ws();
        fill(&ws);
        let home = p.root.join("home");
        for name in ["USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"] {
            p.env.insert(name.into(), home.to_str().unwrap().into());
        }
        std::fs::write(
            ws.join("package.json"),
            r#"{"name":"a","version":"1.0.0","scripts":{"hi":"echo from npm run"}}"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("inherit.js"),
            "const r=require('child_process').spawnSync('git',['--version'],{stdio:'inherit'});console.log(r.status,r.error&&r.error.code)",
        )
        .unwrap();
        runtime().block_on(async {
            for script in ["node child.js", "node inherit.js", "npm.cmd run hi"] {
                p.run(
                    "sandboxed",
                    &format!("account SID {on}: {script}"),
                    powershell(script),
                    None,
                )
                .await;
            }
        });
    }
    std::fs::remove_file(&switch).unwrap();
}
