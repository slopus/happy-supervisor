//! The real binary joining and running over `tailcat://` (docs/api.md, Tailcat).
//!
//! Most tests put a stand-in in Tailcat's place: a script that prints where a SOCKS5 proxy in
//! this process listens, and ends with its stdin as Tailcat's own command does. The ignored test
//! uses the embedded Tailcat and needs the internet.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use happy_supervisor::protocol::Event;
use happy_supervisor::tailcat::PROGRAM_ENV;
use happy_supervisor::testing::ControlPlane;
use happy_supervisor::testkit::{cbor, json};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");
const WAIT: Duration = Duration::from_secs(60);
const ADDRESS: &str = "tcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_";

/// A SOCKS5 proxy that sends `ADDRESS:<port>` to that port on loopback, and refuses the rest.
struct Carrier {
    dir: tempfile::TempDir,
    /// What each connection asked for.
    asked: Arc<Mutex<Vec<(String, u16)>>>,
}

impl Carrier {
    async fn start() -> Carrier {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(relay(client, log.clone()));
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("tailcat");
        let pids = dir.path().join("pids");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$$ $*\" >> '{}'\nenv > '{}'\necho socks5h://127.0.0.1:{proxy}\nexec cat >/dev/null\n",
                pids.display(),
                dir.path().join("env").display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        Carrier { dir, asked }
    }

    fn program(&self) -> PathBuf {
        self.dir.path().join("tailcat")
    }

    /// The process ID and arguments of each start, oldest first.
    fn starts(&self) -> Vec<(i32, String)> {
        std::fs::read_to_string(self.dir.path().join("pids"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let (pid, args) = line.split_once(' ').unwrap();
                (pid.parse().unwrap(), args.to_string())
            })
            .collect()
    }
}

async fn relay(mut client: TcpStream, asked: Arc<Mutex<Vec<(String, u16)>>>) {
    let mut greeting = [0; 3];
    client.read_exact(&mut greeting).await.unwrap();
    client.write_all(&[5, 0]).await.unwrap();
    let mut head = [0; 5];
    client.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..4], [5, 1, 0, 3]);
    let mut host = vec![0; usize::from(head[4])];
    client.read_exact(&mut host).await.unwrap();
    let port = client.read_u16().await.unwrap();
    let host = String::from_utf8(host).unwrap();
    asked.lock().unwrap().push((host.clone(), port));
    let target = match host.as_str() {
        ADDRESS => TcpStream::connect(("127.0.0.1", port)).await.ok(),
        _ => None,
    };
    let Some(mut target) = target else {
        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return;
    };
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
}

/// `url` on loopback as the same port of `address` over Tailcat.
fn over_tailcat(url: &str, address: &str) -> String {
    let at = url.find("127.0.0.1").unwrap();
    format!("tailcat://{address}{}", &url[at + "127.0.0.1".len()..])
}

async fn join(
    url: &str,
    token: &str,
    state: &Path,
    program: Option<&Path>,
) -> std::process::Output {
    let mut command = Command::new(BIN);
    command
        .args(["join", "--url", url, "--state-dir"])
        .arg(state)
        .env("HAPPY_JOIN_TOKEN", token)
        .stdin(Stdio::null());
    if let Some(program) = program {
        command.env(PROGRAM_ENV, program);
    }
    command.output().await.unwrap()
}

/// Moves the stored endpoint to `address`, as a control plane that answers with one does.
fn move_endpoint(state: &Path, address: &str) {
    let path = state.join("private/credentials.json");
    let mut stored: Json = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let endpoint = over_tailcat(stored["endpoint"].as_str().unwrap(), address);
    stored["endpoint"] = json!(endpoint);
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
}

fn run(state: &Path, log: &Path, program: Option<&Path>) -> Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    let mut command = Command::new(BIN);
    command
        .args(["run", "--state-dir"])
        .arg(state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .kill_on_drop(true);
    if let Some(program) = program {
        command.env(PROGRAM_ENV, program);
    }
    command.spawn().unwrap()
}

async fn ready(cp: &ControlPlane, log: &Path) {
    let wait = async { while !matches!(cp.next_event().await.unwrap(), Event::NodeReady(_)) {} };
    tokio::time::timeout(WAIT, wait).await.unwrap_or_else(|_| {
        panic!(
            "the node did not connect; its log:\n{}",
            std::fs::read_to_string(log).unwrap_or_default()
        )
    });
}

async fn node_info(cp: &ControlPlane) -> Json {
    let reply = tokio::time::timeout(WAIT, cp.command("node.info", cbor(json!({}))))
        .await
        .expect("node.info is answered");
    json(reply.unwrap())
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..600 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what} did not happen");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_joins_runs_recovers_and_is_revoked_over_tailcat() {
    let carrier = Carrier::start().await;
    let program = carrier.program();
    let cp = ControlPlane::start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (state, log) = (dir.path().join("state"), dir.path().join("run.log"));

    let url = over_tailcat(&cp.join_url(), ADDRESS);
    let token = cp.issue_join_token();
    let joined = join(&url, &token, &state, Some(&program)).await;
    assert!(joined.status.success(), "{joined:?}");
    // The join token never reaches Tailcat.
    let env = std::fs::read_to_string(carrier.dir.path().join("env")).unwrap();
    assert!(!env.contains(&token) && !env.contains("HAPPY_"), "{env}");

    // A token works once, over Tailcat too.
    let again = join(&url, &token, &dir.path().join("other"), Some(&program)).await;
    assert!(!again.status.success());
    let said = String::from_utf8_lossy(&again.stderr);
    assert!(said.contains("invalid, expired or spent"), "{said}");

    move_endpoint(&state, ADDRESS);
    let mut node = run(&state, &log, Some(&program));
    ready(&cp, &log).await;
    assert!(node_info(&cp).await["hostname"].is_string());

    // Each connection has a Tailcat of its own, gone with it: first a dropped connection, then
    // a Tailcat that dies.
    let first = carrier.starts().last().unwrap().0;
    cp.drop_connection();
    until("a new Tailcat", || {
        carrier.starts().last().unwrap().0 != first
    })
    .await;
    node_info(&cp).await;
    until("the first Tailcat's end", || !alive(first)).await;

    // The address is in the proxy requests, and never in an argument, a log or the environment.
    assert!(
        carrier
            .asked
            .lock()
            .unwrap()
            .iter()
            .all(|(host, _)| host == ADDRESS)
    );
    assert!(
        carrier
            .starts()
            .iter()
            .all(|(_, args)| !args.contains(ADDRESS))
    );
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(!logged.contains(ADDRESS), "{logged}");
    assert!(logged.contains("tailcat://[address]:"), "{logged}");

    cp.revoke(&cp.joins()[0].node_id);
    let exit = tokio::time::timeout(WAIT, node.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit.code(), Some(3));
    for (pid, _) in carrier.starts() {
        until("every Tailcat's end", || !alive(pid)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_node_leaves_no_tailcat_behind() {
    let carrier = Carrier::start().await;
    let program = carrier.program();
    let cp = ControlPlane::start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (state, log) = (dir.path().join("state"), dir.path().join("run.log"));
    let joined = join(&cp.join_url(), &cp.issue_join_token(), &state, None).await;
    assert!(joined.status.success(), "{joined:?}");
    move_endpoint(&state, ADDRESS);
    let mut node = run(&state, &log, Some(&program));
    ready(&cp, &log).await;
    let tailcat = carrier.starts()[0].0;
    assert!(alive(tailcat));
    node.kill().await.unwrap();
    until("Tailcat's end", || !alive(tailcat)).await;
}

/// The embedded Tailcat at both ends, over the internet. Both are on this computer, so it does
/// not prove NAT traversal.
#[ignore = "needs the internet"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_joins_and_runs_over_the_embedded_tailcat() {
    let cp = ControlPlane::start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (state, log) = (dir.path().join("state"), dir.path().join("run.log"));

    // Joining over an address nobody serves unpacks the embedded copy, and fails.
    let nobody = format!("tailcat://{ADDRESS}:1/join");
    assert!(!join(&nobody, "x", &state, None).await.status.success());
    let tailcat = std::fs::read_dir(state.join("private"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("tailcat-")
        })
        .expect("the embedded Tailcat is unpacked");

    let port = cp.join_url();
    let port = port.split(':').nth(2).unwrap().split('/').next().unwrap();
    let address_file = dir.path().join("address");
    let _server = Command::new(&tailcat)
        .args(["--key=new", "serve", port])
        .env("TAILCAT_ADDR_FILE", &address_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    until("the address", || {
        std::fs::read_to_string(&address_file).is_ok_and(|text| text.trim().starts_with("tc"))
    })
    .await;
    let address = std::fs::read_to_string(&address_file).unwrap();
    let address = address.trim();

    let url = over_tailcat(&cp.join_url(), address);
    let joined = join(&url, &cp.issue_join_token(), &state, None).await;
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr).replace(address, "[address]")
    );
    move_endpoint(&state, address);
    let mut node = run(&state, &log, None);
    ready(&cp, &log).await;
    node_info(&cp).await;
    cp.drop_connection();
    node_info(&cp).await;
    cp.revoke(&cp.joins()[0].node_id);
    let exit = tokio::time::timeout(WAIT, node.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit.code(), Some(3));
}
