//! The Windows backend, through the built binary as the helper. On a Windows without the process
//! container only the probe's answer is tested; `HAPPY_TEST_CONTAINER=1` makes that a failure.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::io::{AsRawHandle as _, IntoRawHandle as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use happy_supervisor::ErrorKind;
use happy_supervisor::fs::{self, FsRequest, FsResponse};
use happy_supervisor::helper::{self, Job, JobOp};
use happy_supervisor::policy::{
    Confinement, Default, HostRules, Network, Policy, ResolvedPolicy, RuleSet,
};
use happy_supervisor::protocol::{
    AbsPath, Argv, Bytes, FsReadParams, FsReadResult, FsRenameParams, FsWriteParams, Mechanism,
    SandboxStatus, WriteMode,
};
use happy_supervisor::sandbox;
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Exit 0, with this stdout (CRLF as LF).
    Ok(String),
    /// Refused: `Access is denied` (ERROR_ACCESS_DENIED), WSAEACCES, `dir` finding nothing in a
    /// directory it may not list (every one listed here has entries), or a permission-denied
    /// status from the helper. `move` exits 0 even when refused.
    Denied,
    /// Another non-zero exit.
    Exit(i32),
}

use Outcome::Denied;

fn ok(stdout: &str) -> Outcome {
    Outcome::Ok(stdout.to_string())
}

#[derive(Clone, Copy)]
enum Net {
    Host,
    Isolated,
}

/// One row's policy: read and write allow/deny lists under a deny default.
#[derive(Clone)]
struct Grants {
    read: Vec<PathBuf>,
    read_deny: Vec<PathBuf>,
    write: Vec<PathBuf>,
    write_deny: Vec<PathBuf>,
    read_default: Default,
    write_default: Default,
    net: Net,
    local_bind: bool,
}

fn grants(read: &[&Path], write: &[&Path]) -> Grants {
    let owned = |paths: &[&Path]| paths.iter().map(|p| p.to_path_buf()).collect::<Vec<_>>();
    let mut readable = owned(read);
    readable.extend(owned(write));
    Grants {
        read: readable,
        read_deny: Vec::new(),
        write: owned(write),
        write_deny: Vec::new(),
        read_default: Default::Deny,
        write_default: Default::Deny,
        net: Net::Host,
        local_bind: false,
    }
}

impl Grants {
    fn read_deny(mut self, path: &Path) -> Grants {
        self.read_deny.push(path.to_path_buf());
        self
    }

    fn write_deny(mut self, path: &Path) -> Grants {
        self.write_deny.push(path.to_path_buf());
        self
    }

    fn write_anywhere(mut self) -> Grants {
        self.write_default = Default::Allow;
        self
    }

    fn isolated(mut self) -> Grants {
        self.net = Net::Isolated;
        self
    }

    fn local_bind(mut self) -> Grants {
        self.local_bind = true;
        self
    }

    fn read_anywhere(mut self) -> Grants {
        self.read_default = Default::Allow;
        self
    }

    fn policy(&self) -> Policy {
        let rules = |default, allow: &[PathBuf], deny: &[PathBuf]| RuleSet {
            default,
            allow: allow.to_vec(),
            deny: deny.to_vec(),
        };
        Policy {
            write_temp: false,
            services: Vec::new(),
            read: rules(self.read_default, &self.read, &self.read_deny),
            write: rules(self.write_default, &self.write, &self.write_deny),
            network: match self.net {
                Net::Host => Network::Host {
                    local_bind: self.local_bind,
                    unix_sockets: false,
                },
                Net::Isolated => Network::Isolated {
                    egress: HostRules {
                        default: Default::Allow,
                        allow: Vec::new(),
                        deny: Vec::new(),
                    },
                    ports: None,
                    local_bind: self.local_bind,
                    unix_sockets: false,
                },
            },
        }
    }
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap()
}

fn cmd(script: String) -> Vec<String> {
    vec![
        format!(r"{}\System32\cmd.exe", system_root()),
        "/d".to_string(),
        "/c".to_string(),
        script,
    ]
}

fn curl(args: &[&str]) -> Vec<String> {
    let mut argv = vec![
        format!(r"{}\System32\curl.exe", system_root()),
        "-sS".to_string(),
        "--max-time".to_string(),
        "15".to_string(),
    ];
    argv.extend(args.iter().map(|arg| arg.to_string()));
    argv
}

fn powershell(script: &str) -> Vec<String> {
    vec![
        format!(
            r"{}\System32\WindowsPowerShell\v1.0\powershell.exe",
            system_root()
        ),
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-Command".to_string(),
        format!("$ErrorActionPreference = 'Stop'; {script}"),
    ]
}

const TCP_LISTEN: &str =
    "$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); 'bound'";

/// Whether this Windows has the process container, which every test here but the probe's needs.
fn container() -> bool {
    use_built_helper();
    match sandbox::probe().status {
        SandboxStatus::Available => true,
        SandboxStatus::Unavailable { reason } => {
            assert!(
                std::env::var_os("HAPPY_TEST_CONTAINER").is_none(),
                "{reason}"
            );
            eprintln!("skipped: {reason}");
            false
        }
    }
}

fn use_built_helper() {
    helper::set_exe(PathBuf::from(env!("CARGO_BIN_EXE_happy-supervisor")));
}

/// A helper started on a job, until it exits.
struct Started {
    child: std::process::Child,
    status: std::io::PipeReader,
}

/// Starts `argv` through `sandbox::prepare` and the helper, the way `exec.start` does: the
/// status pipe's write end is duplicated into the helper and named in the stdin preamble.
fn start(grants: &Grants, state: &Path, cwd: &Path, argv: &[String]) -> Started {
    use_built_helper();
    let root = system_root();
    // What NodeInfo's defaultEnv has, with the module folders Windows sets for everyone: the ones
    // PowerShell 7 gives its children stop Windows PowerShell from loading its own.
    let programs = std::env::var("ProgramFiles").unwrap();
    let mut env = BTreeMap::from(
        [
            ("SystemRoot", root.clone()),
            ("windir", root.clone()),
            ("SystemDrive", root[..2].to_string()),
            ("PATH", format!(r"{root}\System32;{root}")),
            (
                "PSModulePath",
                format!(
                    r"{programs}\WindowsPowerShell\Modules;{root}\system32\WindowsPowerShell\v1.0\Modules"
                ),
            ),
        ]
        .map(|(name, value)| (name.to_string(), value)),
    );
    for name in [
        "PATHEXT",
        "ComSpec",
        "ProgramData",
        "ProgramFiles",
        "USERPROFILE",
        "APPDATA",
    ] {
        if let Ok(value) = std::env::var(name) {
            env.insert(name.to_string(), value);
        }
    }
    let job = Job {
        policy: ResolvedPolicy::resolve(&grants.policy(), state).unwrap(),
        op: JobOp::Exec {
            argv: Argv::try_from(argv.to_vec()).unwrap(),
            cwd: abs(cwd),
            env,
        },
    };
    let exe = helper::exe().unwrap();
    let plan = sandbox::Plan {
        policy: &job.policy,
        net: None,
        exe: &exe,
    };
    let mut command = sandbox::prepare(&plan, &job).unwrap().command;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (status_reader, status_writer) = std::io::pipe().unwrap();
    let mut theirs: HANDLE = std::ptr::null_mut();
    // SAFETY: both process handles are open; the call closes our pipe handle.
    let duplicated = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            status_writer.into_raw_handle() as HANDLE,
            child.as_raw_handle() as HANDLE,
            &mut theirs,
            0,
            0,
            DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS,
        )
    };
    assert_ne!(duplicated, 0, "{}", std::io::Error::last_os_error());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(helper::STATUS_MAGIC).unwrap();
    stdin.write_all(&(theirs as u64).to_le_bytes()).unwrap();
    stdin.write_all(&helper::encode_job(&job)).unwrap();
    drop(stdin);
    Started {
        child,
        status: status_reader,
    }
}

fn run(grants: &Grants, state: &Path, argv: &[String]) -> (Outcome, String) {
    run_in(Path::new(&system_root()), grants, state, argv)
}

fn run_in(cwd: &Path, grants: &Grants, state: &Path, argv: &[String]) -> (Outcome, String) {
    let mut started = start(grants, state, cwd, argv);
    let mut status = Vec::new();
    started.status.read_to_end(&mut status).unwrap();
    let output = started.child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let denied = [
        "Access is denied",
        "' is denied.",
        "being used by another process",
        "in a way forbidden by its",
        "File Not Found",
    ]
    .iter()
    .any(|text| stderr.contains(text) || stdout.contains(text));
    let outcome = match helper::parse_exec_status(&status) {
        Err(err) if err.kind == ErrorKind::PermissionDenied => return (Denied, err.to_string()),
        Err(err) => return (Outcome::Exit(-1), err.to_string()),
        Ok(()) if denied => Denied,
        Ok(()) if output.status.success() => Outcome::Ok(stdout.clone()),
        Ok(()) => Outcome::Exit(output.status.code().unwrap_or(-1)),
    };
    (outcome, format!("stdout: {stdout}\nstderr: {stderr}"))
}

struct Tree {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Tree {
    fn new() -> Tree {
        let dir = tempfile::tempdir().unwrap();
        let root = happy_supervisor::policy::canonicalize(dir.path()).unwrap();
        for sub in [
            "data/private",
            "out/locked",
            "outside/inner",
            "repo/.git/hooks",
            "state",
        ] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        std::fs::write(root.join("data/file.txt"), "data\n").unwrap();
        std::fs::write(root.join("data/private/key.txt"), "key\n").unwrap();
        std::fs::write(root.join("outside/secret.txt"), "secret\n").unwrap();
        std::fs::write(root.join("outside/inner/open.txt"), "open\n").unwrap();
        std::fs::write(root.join("out/locked/keep.txt"), "keep\n").unwrap();
        std::fs::write(root.join("repo/.git/config"), "config\n").unwrap();
        std::fs::write(root.join("state/credentials.json"), "{}\n").unwrap();
        Tree { _dir: dir, root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        rel.split('/')
            .fold(self.root.clone(), |path, part| path.join(part))
    }

    fn show(&self, rel: &str) -> String {
        self.path(rel).to_str().unwrap().to_string()
    }
}

/// An HTTP server answering every request with `ok`.
fn serve(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
            );
        }
    });
}

#[test]
fn the_probe_says_whether_this_windows_can_enforce_a_policy() {
    use_built_helper();
    let info = sandbox::probe();
    assert_eq!(info.mechanism, Mechanism::Windows);
    match info.status {
        SandboxStatus::Available => assert_eq!(info.gaps.len(), 9),
        SandboxStatus::Unavailable { reason } => {
            assert!(
                std::env::var_os("HAPPY_TEST_CONTAINER").is_none(),
                "{reason}"
            );
            // CI's Windows without the container is a Windows Server.
            assert_eq!(reason, "The sandbox needs Windows 11.");
            assert_eq!(info.gaps, [""; 0]);
        }
    }
}

#[test]
fn policy_combinations_and_their_outcomes() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let t = |rel: &str| tree.path(rel);
    let p = |rel: &str| tree.show(rel);
    let state = t("state");

    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://127.0.0.1:{}/", server.local_addr().unwrap().port());
    serve(server);

    let repo = || {
        grants(&[], &[&t("repo")])
            .write_deny(&t("repo/.git/config"))
            .write_deny(&t("repo/.git/hooks"))
    };
    let none = || grants(&[], &[]);
    let rows: Vec<(&str, Grants, Vec<String>, Outcome)> = vec![
        (
            "read: a granted directory",
            grants(&[&t("data")], &[]),
            cmd(format!("type {}", p("data/file.txt"))),
            ok("data\n"),
        ),
        (
            "read: nothing granted",
            none(),
            cmd(format!("type {}", p("data/file.txt"))),
            Denied,
        ),
        (
            "read: the directory is not listable without a grant",
            none(),
            cmd(format!("dir /b {}", p("data"))),
            Denied,
        ),
        (
            "read: a deny inside a granted directory",
            grants(&[&t("data")], &[]).read_deny(&t("data/private")),
            cmd(format!("type {}", p("data/private/key.txt"))),
            Denied,
        ),
        (
            "read: a deeper allow inside a deny",
            grants(&[&t("outside/inner")], &[]).read_deny(&t("outside")),
            cmd(format!("type {}", p("outside/inner/open.txt"))),
            ok("open\n"),
        ),
        (
            "read: the deny around that deeper allow",
            grants(&[&t("outside/inner")], &[]).read_deny(&t("outside")),
            cmd(format!("type {}", p("outside/secret.txt"))),
            Denied,
        ),
        (
            "write: a granted directory",
            grants(&[], &[&t("out")]),
            cmd(format!("echo new>{0}\\a&& type {0}\\a", p("out"))),
            ok("new\n"),
        ),
        (
            "write: a read grant does not write",
            grants(&[&t("out")], &[]),
            cmd(format!("echo new>{}\\b", p("out"))),
            Denied,
        ),
        (
            "write: a deny inside a granted directory",
            grants(&[], &[&t("out")]).write_deny(&t("out/locked")),
            cmd(format!("echo new>{}\\c", p("out/locked"))),
            Denied,
        ),
        (
            "write: the denied directory stays readable",
            grants(&[], &[&t("out")]).write_deny(&t("out/locked")),
            cmd(format!("type {}", p("out/locked/keep.txt"))),
            ok("keep\n"),
        ),
        (
            "missing: a denied directory below a write grant cannot be made",
            grants(&[], &[&t("out")]).write_deny(&t("out/later/deep")),
            cmd(format!("mkdir {}", p("out/later/deep"))),
            Outcome::Exit(1),
        ),
        (
            "missing: a denied file below a write grant cannot be written",
            grants(&[], &[&t("out")]).write_deny(&t("out/never.txt")),
            cmd(format!("echo x>{}", p("out/never.txt"))),
            Denied,
        ),
        (
            "write: no rename out of a read grant",
            grants(&[&t("data")], &[&t("out")]),
            cmd(format!("move {} {}", p("data/file.txt"), p("out"))),
            Denied,
        ),
        (
            "state: unreadable inside a write grant",
            grants(&[], &[&tree.root]),
            cmd(format!("type {}", p("state/credentials.json"))),
            Denied,
        ),
        (
            "state: only its own name shows",
            grants(&[], &[&tree.root]),
            cmd(format!("dir /b {}", p("state"))),
            ok("state\n"),
        ),
        (
            "state: unwritable",
            grants(&[], &[&tree.root]),
            cmd(format!("echo x>{}\\new", p("state"))),
            Denied,
        ),
        (
            "state: cannot be renamed away",
            grants(&[], &[&tree.root]),
            cmd(format!("move {} {}", p("state"), p("stolen"))),
            Denied,
        ),
        (
            "state: its siblings stay granted",
            grants(&[], &[&tree.root]),
            cmd(format!("type {}", p("data/file.txt"))),
            ok("data\n"),
        ),
        (
            "children: a grandchild is still confined",
            grants(&[&t("data")], &[]),
            cmd(format!("cmd /d /c type {}", p("outside/secret.txt"))),
            Denied,
        ),
        (
            "children: a grandchild keeps the grants",
            grants(&[&t("data")], &[]),
            cmd(format!("cmd /d /c type {}", p("data/file.txt"))),
            ok("data\n"),
        ),
        (
            "a protected file: written",
            repo(),
            cmd(format!("echo x>{}", p("repo/.git/config"))),
            Denied,
        ),
        (
            "a protected file: its directory moved away",
            repo(),
            cmd(format!("cd /d {} && move .git git2", p("repo"))),
            Denied,
        ),
        (
            "a protected file: a hard link to it",
            repo(),
            cmd(format!(
                "cd /d {} && mklink /H link .git\\config",
                p("repo")
            )),
            Denied,
        ),
        (
            "a protected file: through a junction",
            repo(),
            cmd(format!(
                "cd /d {} && mklink /J j .git\\hooks >NUL && echo x>j\\pre-commit",
                p("repo")
            )),
            Denied,
        ),
        (
            "a protected file: replaced",
            repo(),
            cmd(format!(
                "cd /d {} && echo x>n && move /y n .git\\config",
                p("repo")
            )),
            Denied,
        ),
        (
            "a protected file: its neighbour is writable",
            repo(),
            cmd(format!(
                "cd /d {} && echo x>.git\\HEAD&& type .git\\HEAD",
                p("repo")
            )),
            ok("x\n"),
        ),
        (
            "a denied file: by its verbatim name",
            grants(&[&tree.root], &[]).read_deny(&t("outside")),
            cmd(format!(r"type \\?\{}", p("outside/secret.txt"))),
            Denied,
        ),
        (
            "a denied file: in capitals",
            grants(&[&tree.root], &[]).read_deny(&t("outside")),
            cmd(format!("type {}", p("outside/secret.txt").to_uppercase())),
            Denied,
        ),
        (
            "a denied file: under read.default allow",
            none().read_anywhere().read_deny(&t("outside")),
            cmd(format!("type {}", p("outside/secret.txt"))),
            Denied,
        ),
        (
            "read.default allow reads the person's files",
            none().read_anywhere(),
            cmd(format!("type {}", p("data/file.txt"))),
            ok("data\n"),
        ),
        (
            "read.default allow writes nothing",
            none().read_anywhere(),
            cmd(format!("echo x>{}\\new", p("out"))),
            Denied,
        ),
        (
            "write.default allow writes the person's files",
            none().write_anywhere(),
            cmd(format!("echo x>{0}\\any&& type {0}\\any", p("out"))),
            ok("x\n"),
        ),
        (
            "write.default allow keeps a deny",
            none().write_anywhere().write_deny(&t("out/locked")),
            cmd(format!("echo x>{}\\any", p("out/locked"))),
            Denied,
        ),
        (
            "write.default allow keeps the state directory",
            none().write_anywhere(),
            cmd(format!("type {}", p("state/credentials.json"))),
            Denied,
        ),
        (
            "write.default allow keeps the state directory where it is",
            none().write_anywhere(),
            cmd(format!("move {} {}", tree.root.display(), p("../moved"))),
            Denied,
        ),
        ("host: loopback", none(), curl(&[&url]), ok("ok\n")),
        (
            "host: the internet",
            none(),
            curl(&["-o", "NUL", "-w", "%{http_code}", "https://example.com"]),
            ok("200"),
        ),
        (
            "isolated: the internet, directly",
            none().isolated(),
            curl(&["-o", "NUL", "https://1.1.1.1"]),
            Outcome::Exit(7),
        ),
        (
            "isolated: any loopback port (a gap)",
            none().isolated(),
            curl(&[&url]),
            ok("ok\n"),
        ),
        (
            "isolated: names still resolve (a gap)",
            none().isolated(),
            powershell("[Net.Dns]::GetHostAddresses('example.com').Count -gt 0"),
            ok("True\n"),
        ),
        (
            "ping does not work",
            none(),
            cmd("ping -n 1 127.0.0.1".to_string()),
            Outcome::Exit(1),
        ),
        (
            "listen: without localBind (a gap)",
            none().isolated(),
            powershell(TCP_LISTEN),
            ok("bound\n"),
        ),
        (
            "listen: with localBind",
            none().local_bind(),
            powershell(TCP_LISTEN),
            ok("bound\n"),
        ),
        (
            "windows: no process outside through WMI",
            none(),
            powershell(
                "(Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd /c exit'}).ReturnValue",
            ),
            Outcome::Exit(1),
        ),
        (
            "windows: no scheduled task",
            none(),
            cmd("schtasks /create /tn happy-test /tr cmd /sc once /st 00:00".to_string()),
            Outcome::Exit(1),
        ),
        (
            "windows: no registry write",
            none(),
            cmd(r"reg add HKCU\Software\happy-test /f".to_string()),
            Denied,
        ),
    ];

    let mut failures = Vec::new();
    for (label, grants, argv, expected) in rows {
        let started = Instant::now();
        let (outcome, output) = run(&grants, &state, &argv);
        eprintln!("{label}: {outcome:?} in {:?}", started.elapsed());
        if matches!(outcome, Outcome::Exit(_)) {
            eprintln!("{output}");
        }
        if outcome != expected {
            failures.push(format!(
                "{label}: expected {expected:?}, got {outcome:?}\n{output}"
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert_eq!(
        std::fs::read_to_string(t("data/file.txt")).unwrap(),
        "data\n"
    );
    assert!(!t("out/later").exists(), "nothing is made in its place");
    assert!(!t("out/never.txt").exists(), "nothing is made in its place");
    assert_eq!(
        std::fs::read_to_string(t("state/credentials.json")).unwrap(),
        "{}\n"
    );
    assert_eq!(
        std::fs::read_dir(t("out/locked")).unwrap().count(),
        1,
        "only keep.txt"
    );
}

/// The time a command takes does not grow with the tree, and no file's permissions change.
#[test]
fn a_grant_reaches_the_bottom_of_a_large_tree() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let big = tree.path("big");
    for dir in 0..20 {
        let dir = big.join(format!("d{dir}"));
        std::fs::create_dir_all(&dir).unwrap();
        for file in 0..100 {
            std::fs::write(dir.join(format!("f{file}")), "x").unwrap();
        }
    }
    let deep = big.join(r"d7\a\b\c");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("leaf.txt"), "leaf\n").unwrap();
    let before = icacls(&deep);
    let started = Instant::now();
    let (outcome, output) = run(
        &grants(&[], &[&big]),
        &tree.path("state"),
        &cmd(format!(
            r"type {0}\leaf.txt&& echo more>{0}\new.txt",
            deep.display()
        )),
    );
    eprintln!("2001 files: {:?}", started.elapsed());
    assert_eq!(outcome, ok("leaf\n"), "{output}");
    assert_eq!(
        std::fs::read_to_string(deep.join("new.txt")).unwrap(),
        "more\r\n"
    );
    assert_eq!(icacls(&deep), before);
}

#[test]
fn twenty_commands_at_once() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let state = tree.path("state");
    let started: Vec<Started> = (0..20)
        .map(|i| {
            let out = tree.path(&format!("out/c{i}"));
            std::fs::create_dir(&out).unwrap();
            start(
                &grants(&[], &[&out]),
                &state,
                Path::new(&system_root()),
                &cmd(format!(
                    r"echo c{i}>{}\n&& %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell -NoProfile -Command Start-Sleep 1",
                    out.display()
                )),
            )
        })
        .collect();
    for (i, mut started) in started.into_iter().enumerate() {
        let mut status = Vec::new();
        started.status.read_to_end(&mut status).unwrap();
        let output = started.child.wait_with_output().unwrap();
        assert_eq!(
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ),
            (Some(0), "".into()),
            "exec {i}"
        );
        assert_eq!(
            std::fs::read_to_string(tree.path(&format!("out/c{i}/n"))).unwrap(),
            format!("c{i}\r\n")
        );
    }
}

fn icacls(path: &Path) -> String {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Agents' workspaces as Happy Cloud lays them out and states them: below a denied folder, with
/// reads allowed by default, also when the person's whole folder is allowed around the denied
/// one. PowerShell works in its own, and neither reads the other's.
#[test]
fn workspaces_below_a_denied_folder() {
    if !container() {
        return;
    }
    for everything in [false, true] {
        let tree = Tree::new();
        let state = tree.path("state");
        let of = |name: &str| {
            let work = tree.path(&format!("cloud/work/{name}"));
            std::fs::create_dir_all(&work).unwrap();
            std::fs::write(work.join("mine.txt"), "mine\n").unwrap();
            let mut policy = grants(&[], &[&work])
                .isolated()
                .local_bind()
                .read_anywhere();
            if everything {
                policy.read.push(tree.root.clone());
                policy.write.push(tree.root.clone());
            }
            for hidden in [tree.path("cloud"), tree.path("cloud/work")] {
                policy = policy.read_deny(&hidden).write_deny(&hidden);
            }
            (work, policy)
        };
        let agents = [of("a"), of("b")];
        for (i, (work, policy)) in agents.iter().enumerate() {
            let mine = powershell(
                "(Get-Location).Path; 'x' > made.txt; Get-Content made.txt; $ExecutionContext.SessionState.LanguageMode",
            );
            let (outcome, output) = run_in(work, policy, &state, &mine);
            let expected = format!("{}\nx\nFullLanguage\n", work.display());
            assert_eq!(outcome, ok(&expected), "{everything} {i}: {output}");
            let other = agents[1 - i].0.join("mine.txt");
            for script in [
                format!("type {}", other.display()),
                format!("echo x>{}", other.display()),
            ] {
                let (outcome, output) = run_in(work, policy, &state, &cmd(script));
                assert_eq!(outcome, Denied, "{everything} {i}: {output}");
            }
        }
    }
}

/// PowerShell looks at every folder on the way to its own, none of which the policy names.
#[test]
fn powershell_works_in_a_folder_of_the_profile() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let (out, state) = (tree.path("out"), tree.path("state"));
    let policy = grants(&[], &[&out]);
    let script = powershell("'x' > made.txt; Get-Content made.txt");
    let (outcome, output) = run_in(&out, &policy, &state, &script);
    assert_eq!(outcome, ok("x\n"), "{output}");
    let list = cmd(format!("dir /b {}", tree.root.display()));
    let (outcome, output) = run(&policy, &state, &list);
    assert_eq!(outcome, Denied, "{output}");
}

/// Windows opens the program itself outside the container and starts in a directory the command
/// cannot read, so the helper checks both.
#[test]
fn what_a_command_starts_as_and_in_follows_the_policy() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let state = tree.path("state");
    let program = tree.path("outside/whoami.exe");
    std::fs::copy(format!(r"{}\System32\whoami.exe", system_root()), &program).unwrap();
    let argv = [program.to_str().unwrap().to_string()];
    for denied in [
        grants(&[], &[]),
        grants(&[], &[])
            .read_anywhere()
            .read_deny(&tree.path("outside")),
    ] {
        let (outcome, output) = run(&denied, &state, &argv);
        assert_eq!(outcome, Denied, "{output}");
    }
    let (outcome, output) = run(&grants(&[&tree.path("outside")], &[]), &state, &argv);
    assert!(matches!(outcome, Outcome::Ok(_)), "{outcome:?} {output}");

    let relative = cmd("type secret.txt".to_string());
    let (outcome, output) = run_in(&tree.path("outside"), &grants(&[], &[]), &state, &relative);
    assert_eq!(outcome, Denied, "{output}");
    assert!(output.contains("is not readable by the policy"), "{output}");
    let (outcome, output) = run_in(&tree.path("gone"), &grants(&[], &[]), &state, &relative);
    assert_eq!(outcome, Outcome::Exit(-1), "{output}");
    assert!(output.contains("is not an existing directory"), "{output}");
}

#[test]
fn a_batch_file_gets_its_arguments_as_they_are() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let out = tree.path("out");
    let batch = out.join("say it.cmd");
    std::fs::write(&batch, "@echo off\r\necho [%~1] [%~2] [%~3]\r\n").unwrap();
    let argv = [batch.to_str().unwrap(), "one", "two three", "%PATH%"].map(str::to_string);
    let (outcome, output) = run(&grants(&[], &[&out]), &tree.path("state"), &argv);
    assert_eq!(outcome, ok("[one] [two three] [%PATH%]\n"), "{output}");
}

/// Node looks at every folder above its script, and npm starts through a batch file.
#[test]
fn node_works_below_a_denied_folder() {
    let Some(node) = on_path("node.exe").filter(|_| container()) else {
        return;
    };
    let tree = Tree::new();
    let work = tree.path("outside/inner");
    std::fs::write(
        work.join("a.js"),
        "console.log(require('fs').realpathSync('.') === process.cwd())",
    )
    .unwrap();
    let policy = grants(&[], &[&work])
        .read_anywhere()
        .read_deny(&tree.path("outside"));
    let argv = [node.to_str().unwrap().to_string(), "a.js".to_string()];
    let (outcome, output) = run_in(&work, &policy, &tree.path("state"), &argv);
    assert_eq!(outcome, ok("true\n"), "{output}");
}

/// Git for Windows, whose config and hooks are protected in the way Happy Cloud protects them.
/// `HAPPY_TEST_BASH=1` also runs its bash, which Git releases before 2.98 cannot start here.
#[test]
fn git_works_in_a_repository_with_protected_files() {
    let Some(git) = on_path("git.exe").filter(|_| container()) else {
        return;
    };
    let tree = Tree::new();
    let (repo, state) = (tree.path("out/work"), tree.path("state"));
    let git_out = |args: &[&str]| {
        let output = std::process::Command::new(&git)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    git_out(&["init", "-q", repo.to_str().unwrap()]);
    let policy = grants(&[], &[&tree.path("out")])
        .read_anywhere()
        .write_deny(&repo.join(r".git\config"))
        .write_deny(&repo.join(r".git\hooks"));
    let as_someone = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
    let git = |args: &[&str]| -> Vec<String> {
        std::iter::once(git.to_str().unwrap())
            .chain(as_someone)
            .chain(args.iter().copied())
            .map(str::to_string)
            .collect()
    };
    std::fs::write(repo.join("a"), "a").unwrap();
    for (argv, expected) in [
        (git(&["add", "a"]), ok("")),
        (git(&["commit", "-qm", "one"]), ok("")),
        (git(&["log", "--format=%s"]), ok("one\n")),
        (git(&["checkout", "-qb", "other"]), ok("")),
        (git(&["status", "--short"]), ok("")),
        // Git's "could not write config file".
        (git(&["config", "core.pager", "x"]), Outcome::Exit(4)),
    ] {
        let (outcome, output) = run_in(&repo, &policy, &state, &argv);
        eprintln!("{argv:?}: {outcome:?} {output}");
        assert_eq!(outcome, expected, "{argv:?} {output}");
    }
    let clone = git(&[
        "clone",
        "-q",
        "--depth",
        "1",
        "https://github.com/octocat/Hello-World",
        "hello",
    ]);
    let (outcome, output) = run_in(&tree.path("out"), &policy, &state, &clone);
    assert_eq!(outcome, ok(""), "{output}");
    assert!(tree.path("out/hello/README").exists());
    if std::env::var_os("HAPPY_TEST_BASH").is_some() {
        let bash = [
            r"C:\Program Files\Git\bin\bash.exe",
            "-c",
            "echo hi | tr a-z A-Z",
        ];
        let argv = bash.map(str::to_string);
        let (outcome, output) = run_in(&repo, &policy, &state, &argv);
        assert_eq!(outcome, ok("HI\n"), "{output}");
    }
}

fn on_path(program: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
}

/// What a command leaves running ends with it, and so does everything when the helper is killed.
#[test]
fn nothing_is_left_running() {
    if !container() {
        return;
    }
    let tree = Tree::new();
    let (out, state) = (tree.path("out"), tree.path("state"));
    // Writes a line about every second, for a minute.
    std::fs::write(
        out.join("beat.cmd"),
        "@for /l %%i in (1,1,60) do @(echo x>>beat.txt & %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell -NoProfile -Command Start-Sleep 1)\r\n",
    )
    .unwrap();
    let size = || std::fs::metadata(out.join("beat.txt")).map_or(0, |meta| meta.len());
    let beats = || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while size() == 0 {
            assert!(Instant::now() < deadline, "it never started");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let stopped = || {
        std::thread::sleep(Duration::from_millis(500));
        let before = size();
        std::thread::sleep(Duration::from_secs(5));
        assert_eq!(size(), before);
    };
    let policy = grants(&[], &[&out]);

    let leaves = cmd(
        r"start /b cmd /d /c beat.cmd & %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell -NoProfile -Command Start-Sleep 4".to_string(),
    );
    let (outcome, output) = run_in(&out, &policy, &state, &leaves);
    assert!(matches!(outcome, Outcome::Ok(_)), "{outcome:?} {output}");
    beats();
    stopped();

    std::fs::remove_file(out.join("beat.txt")).unwrap();
    let mut killed = start(&policy, &state, &out, &cmd("beat.cmd".to_string()));
    beats();
    killed.child.kill().unwrap();
    killed.child.wait().unwrap();
    stopped();
}

fn confinement(tree: &Tree, read: &[&str], write: &[&str]) -> Confinement {
    let paths = |rels: &[&str]| rels.iter().map(|rel| tree.path(rel)).collect::<Vec<_>>();
    let mut grants = grants(&[], &[]);
    grants.read = paths(read);
    grants.read.extend(paths(write));
    grants.write = paths(write);
    Confinement::Sandboxed(ResolvedPolicy::resolve(&grants.policy(), &tree.path("state")).unwrap())
}

fn abs(path: &Path) -> AbsPath {
    AbsPath::try_from(path.to_str().unwrap()).unwrap()
}

#[test]
fn file_operations_run_in_the_container() {
    if !container() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let tree = Tree::new();
        let read = |rel: &str| {
            FsRequest::Read(FsReadParams {
                path: abs(&tree.path(rel)),
                offset: 0,
                length: None,
                beneath: None,
                file: None,
            })
        };
        let write = |rel: &str| {
            FsRequest::Write(FsWriteParams {
                path: abs(&tree.path(rel)),
                data: Bytes::new(b"written".to_vec()),
                mode: WriteMode::Overwrite,
            })
        };

        match fs::handle(read("data/file.txt"), confinement(&tree, &["data"], &[])).await {
            Ok(FsResponse::Read(FsReadResult { data, .. })) => {
                assert_eq!(data.into_vec(), b"data\n")
            }
            other => panic!("read answered {other:?}"),
        }
        let denied = |result: Result<FsResponse, happy_supervisor::Error>| {
            result.map(|_| ()).map_err(|err| err.kind)
        };
        assert_eq!(
            denied(
                fs::handle(
                    read("outside/secret.txt"),
                    confinement(&tree, &["data"], &[])
                )
                .await
            ),
            Err(ErrorKind::PermissionDenied)
        );
        assert_eq!(
            denied(fs::handle(write("out/new.txt"), confinement(&tree, &["out"], &[])).await),
            Err(ErrorKind::PermissionDenied)
        );
        assert_eq!(
            denied(fs::handle(write("out/new.txt"), confinement(&tree, &[], &["out"])).await),
            Ok(())
        );
        let rename = |from: &str, to: &str| {
            FsRequest::Rename(FsRenameParams {
                from: abs(&tree.path(from)),
                to: abs(&tree.path(to)),
            })
        };
        assert_eq!(
            denied(
                fs::handle(
                    rename("out/new.txt", "out/locked/moved.txt"),
                    confinement(&tree, &[], &["out"])
                )
                .await
            ),
            Ok(())
        );
        assert_eq!(
            denied(
                fs::handle(
                    rename("out/locked", "out/renamed"),
                    confinement(&tree, &[], &["out"])
                )
                .await
            ),
            Ok(())
        );
        assert_eq!(
            denied(
                fs::handle(
                    rename("data/file.txt", "out/stolen.txt"),
                    confinement(&tree, &["data"], &["out"])
                )
                .await
            ),
            Err(ErrorKind::PermissionDenied)
        );
        assert_eq!(
            std::fs::read_to_string(tree.path("out/renamed/moved.txt")).unwrap(),
            "written"
        );
        assert!(tree.path("data/file.txt").exists());
    });
}

/// `exec.start` itself: the status pipe through the preamble, stdin through the
/// helper, the exit code back.
#[test]
fn exec_start_runs_through_the_helper() {
    use happy_supervisor::exec::ExecManager;
    use happy_supervisor::link::{ManualClock, NodeIdentity, Role, Session};
    use happy_supervisor::protocol::{
        ExecId, ExecLogParams, ExecStartParams, ExecState, ExecWriteParams, ExitStatus,
    };

    if !container() {
        return;
    }
    helper::set_exe(PathBuf::from(env!("CARGO_BIN_EXE_happy-supervisor")));
    let tree = Tree::new();
    let identity = NodeIdentity {
        node_id: "n_1".to_string(),
        installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
    };
    let (_session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
    let exec = ExecManager::new(outbox);
    let root = system_root();
    let params = |exec_id: &str, argv: Vec<String>| -> ExecStartParams {
        serde_json::from_value(serde_json::json!({
            "execId": exec_id,
            "argv": argv,
            "cwd": root,
            "env": { "SystemRoot": root, "PATH": format!(r"{root}\System32") },
            "stdin": true,
        }))
        .unwrap()
    };
    let confinement = || confinement(&tree, &[], &["out"]);
    let id = |text: &str| ExecId::try_from(text).unwrap();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let exited = |exec_id: &str| {
            let exec_id = id(exec_id);
            let exec = &exec;
            async move {
                for _ in 0..1000 {
                    let state = exec
                        .list()
                        .into_iter()
                        .find(|summary| summary.exec_id == exec_id)
                        .map(|summary| summary.state);
                    if let Some(ExecState::Exited { exit }) = state {
                        return exit;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                panic!("{exec_id:?} did not exit");
            }
        };

        let mut argv = cmd(format!(
            r"echo inside& set /p line=& echo got !line!>{}\line.txt",
            tree.show("out")
        ));
        argv.insert(2, "/v:on".to_string());
        exec.start(params("w1", argv), confinement(), None, None)
            .await
            .unwrap();
        exec.write(ExecWriteParams {
            exec_id: id("w1"),
            data: Bytes::new(b"from stdin\r\n".to_vec()),
            eof: true,
        })
        .await
        .unwrap();
        assert_eq!(exited("w1").await, ExitStatus::Exited { code: 0 });
        let log = exec
            .log(ExecLogParams {
                exec_id: id("w1"),
                offset: 0,
                length: None,
            })
            .await
            .unwrap();
        assert_eq!(log.data.into_vec(), b"inside\r\n");

        let argv = cmd(format!(r"echo x>{}", tree.show("data/new.txt")));
        exec.start(params("w2", argv), confinement(), None, None)
            .await
            .unwrap();
        assert_eq!(exited("w2").await, ExitStatus::Exited { code: 1 });
        assert!(!tree.path("data/new.txt").exists());

        let argv = vec![r"C:\nonexistent\prog.exe".to_string()];
        let err = exec
            .start(params("w3", argv), confinement(), None, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound, "{err}");
    });
    assert_eq!(
        std::fs::read_to_string(tree.path("out/line.txt")).unwrap(),
        "got from stdin\r\n"
    );
}
