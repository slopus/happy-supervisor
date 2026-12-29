//! What a supervisor's commands leave on the person's Windows. No window: a supervisor without a
//! console, as one an app or a service starts, gives each command a console no one sees, on the
//! desktop it is on itself. And no process: what a command left running still answers a stop and
//! its timeout. Alone in its file: it gives up this process's own console.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::time::Duration;

use happy_supervisor::exec::ExecManager;
use happy_supervisor::helper::set_exe;
use happy_supervisor::link::{ManualClock, NodeIdentity, Role, Session};
use happy_supervisor::policy::{Confinement, Default, ResolvedPolicy, allow_list};
use happy_supervisor::protocol::{
    ExecId, ExecLogParams, ExecStartParams, ExecState, ExitStatus, KillSignal, SandboxStatus,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FreeConsole() -> i32;
}

/// Prints whether the command's console has a window people see, and the desktop it is on.
const REPORT: &str = r#"Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class Screen {
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint thread);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr handle, int index, StringBuilder text, int bytes, out int needed);
    public static string Say() {
        var name = new StringBuilder(256); int needed;
        GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), 2, name, 512, out needed);
        return "visible=" + IsWindowVisible(GetConsoleWindow()) + " desktop=" + name;
    }
}
'@
[Screen]::Say()"#;

/// A supervisor's commands, on a process without a console.
struct Commands {
    exec: ExecManager,
    _session: Session,
}

impl Commands {
    fn new() -> Commands {
        // SAFETY: no arguments; the test harness writes to pipes or files, not to the console.
        unsafe { FreeConsole() };
        let identity = NodeIdentity {
            node_id: "n_1".to_string(),
            installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
        };
        let (session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
        Commands {
            exec: ExecManager::new(outbox),
            _session: session,
        }
    }

    async fn start(&self, id: &str, argv: &[&str], timeout: serde_json::Value) {
        self.start_as(id, argv, timeout, Confinement::Raw).await;
    }

    async fn start_as(
        &self,
        id: &str,
        argv: &[&str],
        timeout: serde_json::Value,
        confinement: Confinement,
    ) {
        let env: BTreeMap<String, String> = std::env::vars().collect();
        let params: ExecStartParams = serde_json::from_value(serde_json::json!({
            "execId": id, "argv": argv, "cwd": std::env::temp_dir(), "env": env,
            "timeout": timeout,
        }))
        .unwrap();
        self.exec
            .start(params, confinement, None, None)
            .await
            .unwrap();
    }

    fn state(&self, id: &str) -> ExecState {
        self.exec
            .list()
            .into_iter()
            .find(|s| s.exec_id.as_str() == id)
            .unwrap()
            .state
    }

    /// How `id` ended, or `None` when it is still running after `within`.
    async fn exit(&self, id: &str, within: Duration) -> Option<ExitStatus> {
        let deadline = std::time::Instant::now() + within;
        while std::time::Instant::now() < deadline {
            if let ExecState::Exited { exit } = self.state(id) {
                return Some(exit);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    async fn printed(&self, id: &str) -> String {
        let log = self
            .exec
            .log(ExecLogParams {
                exec_id: ExecId::try_from(id).unwrap(),
                offset: 0,
                length: None,
            })
            .await
            .unwrap();
        String::from_utf8_lossy(&log.data.into_vec()).into_owned()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_opens_no_window() {
    let commands = Commands::new();
    let argv = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        REPORT,
    ];
    let mut accesses = vec![("raw", Confinement::Raw)];
    set_exe(env!("CARGO_BIN_EXE_happy-supervisor").into());
    match happy_supervisor::sandbox::probe().status {
        SandboxStatus::Available => accesses.push(("sandboxed", reads_everything())),
        SandboxStatus::Unavailable { reason } | SandboxStatus::Unsupported { reason } => {
            assert!(
                std::env::var_os("HAPPY_TEST_CONTAINER").is_none(),
                "{reason}"
            );
        }
    }
    for (id, confinement) in accesses {
        commands
            .start_as(id, &argv, serde_json::Value::Null, confinement)
            .await;
        let exit = commands.exit(id, Duration::from_secs(60)).await;
        let said = commands.printed(id).await;
        assert_eq!(exit, Some(ExitStatus::Exited { code: 0 }), "{id}: {said}");
        assert_eq!(said.trim(), "visible=False desktop=Default", "{id}");
    }
}

fn reads_everything() -> Confinement {
    let mut policy = allow_list([] as [&str; 0], [] as [&str; 0], true, true);
    policy.read.default = Default::Allow;
    let state = std::env::temp_dir().join("happy-test-state");
    Confinement::Sandboxed(ResolvedPolicy::resolve(&policy, &state).unwrap())
}

/// The path of a command that starts a process that prints for ever, and exits soon after.
fn leaves_a_writer(dir: &std::path::Path) -> String {
    std::fs::write(
        dir.join("writer.cmd"),
        "@echo off\r\n:again\r\necho still here\r\ngoto again\r\n",
    )
    .unwrap();
    let leaves = dir.join("leaves.cmd");
    std::fs::write(
        &leaves,
        "@echo off\r\nstart \"\" /b cmd.exe /d /c \"%~dp0writer.cmd\"\r\nping -n 3 127.0.0.1 >nul\r\nexit 0\r\n",
    )
    .unwrap();
    leaves.to_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_command_left_writing_still_answers_a_stop_and_the_timeout() {
    let commands = Commands::new();
    let dir = tempfile::tempdir().unwrap();
    let leaves = leaves_a_writer(dir.path());
    let argv = ["cmd.exe", "/d", "/c", leaves.as_str()];
    let quick = Duration::from_secs(10);
    commands
        .start("stopped", &argv, serde_json::Value::Null)
        .await;
    // The command itself is gone after two seconds.
    let exit = commands.exit("stopped", Duration::from_secs(6)).await;
    assert_eq!(exit, None);
    commands
        .exec
        .kill(&ExecId::try_from("stopped").unwrap(), KillSignal::Terminate)
        .unwrap();
    assert!(commands.exit("stopped", quick).await.is_some());

    let kill = serde_json::json!({ "ms": 6000, "action": { "kind": "kill" } });
    commands.start("timed", &argv, kill).await;
    assert_eq!(
        commands.exit("timed", Duration::from_secs(20)).await,
        Some(ExitStatus::TimedOut)
    );
}
