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
        helper::set_exe(PathBuf::from(BIN));
        let dir = tempfile::tempdir().unwrap();
        let root = happy_supervisor::policy::canonicalize(dir.path()).unwrap();
        for sub in ["ws", "tmp", "state", "outside"] {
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
        let mine = vec![self.ws(), self.root.join("tmp")];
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

    async fn run(&mut self, mode: &str, label: &str, argv: Vec<String>, stdin: Option<&str>) {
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
                return;
            }
            Ok(Err(err)) => {
                println!("PROBE {mode} | {label} | not started: {err}");
                return;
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

#[test]
fn commands() {
    let mut p = Probe::new();
    let ws = p.ws();
    git(&ws, &["init", "-q"]);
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
    let outside = p.root.join("outside").join("x.txt");
    let rows: Vec<(&str, String)> = vec![
        (
            "who, language mode, folder",
            "whoami; $ExecutionContext.SessionState.LanguageMode; (Get-Location).Path; $PSVersionTable.PSVersion.ToString()".into(),
        ),
        ("console window", CONSOLE.into()),
        ("unicode, default", "'caf\u{e9} \u{2713} \u{65e5}\u{672c}'".into()),
        (
            "unicode, UTF-8 output set",
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); 'caf\u{e9} \u{2713} \u{65e5}\u{672c}'".into(),
        ),
        ("exit code", "exit 3".into()),
        ("write in the workspace", "'x' | Set-Content new.txt; Get-Content new.txt, mine.txt".into()),
        ("write git config", "'x' | Add-Content .git/config; 'written'".into()),
        (
            "write outside",
            format!("'x' | Set-Content '{}'; Test-Path '{}'", outside.display(), outside.display()),
        ),
        (
            "read the person's folder",
            "(Get-ChildItem $env:USERPROFILE -ErrorAction Stop | Measure-Object).Count".into(),
        ),
        ("git in a repository the person made", "git status --short 2>&1 | Out-String".into()),
        ("node starts git and cmd", "node child.js 2>&1 | Out-String".into()),
        ("python starts git", "python child.py 2>&1 | Out-String".into()),
        ("node over https", "node fetch.js 2>&1 | Out-String".into()),
        (
            "PowerShell over https",
            "$ProgressPreference='SilentlyContinue'; try { (Invoke-WebRequest -UseBasicParsing https://example.com).StatusCode } catch { $_.Exception.Message }".into(),
        ),
        (
            "git over https",
            "git ls-remote https://github.com/octocat/Hello-World refs/heads/master 2>&1 | Out-String".into(),
        ),
        ("npm", "npm.cmd view left-pad version 2>&1 | Out-String".into()),
    ];
    let reported = p.env.clone();
    let full = with(&reported, MISSING);
    runtime().block_on(async {
        // Which missing variable makes ordinary commands slow, and which hides programs.
        for name in MISSING {
            p.env = with(&reported, &[name]);
            let label = format!("reported environment plus {name}");
            p.run(
                "raw",
                &label,
                powershell(
                    "Get-Content mine.txt; (Get-Command git -ErrorAction SilentlyContinue).Source",
                ),
                None,
            )
            .await;
        }
        p.env = full.clone();
        for mode in ["raw", "sandboxed"] {
            for (label, script) in &rows {
                p.run(mode, label, powershell(script), None).await;
            }
            p.run(
                mode,
                "stdin",
                powershell("[Console]::In.ReadToEnd().Trim() + '!'"),
                Some("typed\r\n"),
            )
            .await;
        }
        for (folders, total) in [(20, 2_000), (180, 20_000)] {
            for folder in 0..folders {
                let dir = ws.join(format!("big{total}")).join(format!("d{folder}"));
                std::fs::create_dir_all(&dir).unwrap();
                for file in 0..100 {
                    std::fs::write(dir.join(format!("f{file}")), "x").unwrap();
                }
            }
            for turn in ["first", "second"] {
                let label = format!("about {total} files in the workspace, {turn} command");
                p.run("sandboxed", &label, powershell("'ok'"), None).await;
            }
        }
    });
}

/// Variables a signed-in person's programs have and NodeInfo `defaultEnv` leaves out.
const MISSING: &[&str] = &[
    "PATHEXT",
    "PSModulePath",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "ProgramFiles",
    "ComSpec",
    "SystemDrive",
    "windir",
];

fn with(env: &BTreeMap<String, String>, names: &[&str]) -> BTreeMap<String, String> {
    let mut env = env.clone();
    for name in names {
        if let Ok(value) = std::env::var(name) {
            env.insert(name.to_string(), value);
        }
    }
    env
}

/// Run by `windowless`, in a process started the way an app would start the supervisor.
#[test]
#[ignore]
fn inner_console() {
    let mut p = Probe::new();
    p.env = with(&p.env, MISSING);
    runtime().block_on(async {
        for mode in ["raw", "sandboxed"] {
            p.run(mode, "console window", powershell(CONSOLE), None)
                .await;
        }
    });
}

#[test]
fn windowless() {
    for (name, flags) in [
        ("CREATE_NO_WINDOW", 0x0800_0000u32),
        ("DETACHED_PROCESS", 0x0000_0008),
    ] {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["inner_console", "--exact", "--ignored", "--nocapture"])
            .creation_flags(flags)
            .output()
            .unwrap();
        for line in String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("PROBE"))
        {
            println!("{line} (parent {name})");
        }
        if !out.status.success() {
            println!(
                "PROBE inner {name} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
