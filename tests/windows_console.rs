//! Commands show nothing on the person's screen: a supervisor without a console, as one an app
//! or a service starts, gives each command a console no one sees, on the desktop it is on
//! itself. Alone in its file: it gives up this process's own console.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::time::Duration;

use happy_supervisor::exec::ExecManager;
use happy_supervisor::link::{ManualClock, NodeIdentity, Role, Session};
use happy_supervisor::policy::Confinement;
use happy_supervisor::protocol::{ExecId, ExecLogParams, ExecStartParams, ExecState, ExitStatus};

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

#[tokio::test(flavor = "multi_thread")]
async fn a_command_opens_no_window() {
    // SAFETY: no arguments; the test harness writes to pipes or files, not to the console.
    unsafe { FreeConsole() };
    let identity = NodeIdentity {
        node_id: "n_1".to_string(),
        installation_id: "tz4a98xxat96iws9zmbrgj3a".to_string(),
    };
    let (_session, outbox) = Session::new(Role::Node(identity), ManualClock::new(0));
    let exec = ExecManager::new(outbox);
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let params: ExecStartParams = serde_json::from_value(serde_json::json!({
        "execId": "w1",
        "argv": ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", REPORT],
        "cwd": std::env::temp_dir(),
        "env": env,
    }))
    .unwrap();
    exec.start(params, Confinement::Raw, None, None)
        .await
        .unwrap();
    let id = || ExecId::try_from("w1").unwrap();
    let mut exit = None;
    for _ in 0..3000 {
        let state = exec.list().into_iter().find(|s| s.exec_id == id());
        if let Some(ExecState::Exited { exit: at }) = state.map(|s| s.state) {
            exit = Some(at);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let log = exec
        .log(ExecLogParams {
            exec_id: id(),
            offset: 0,
            length: None,
        })
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&log.data.into_vec()).into_owned();
    assert_eq!(exit, Some(ExitStatus::Exited { code: 0 }), "{said}");
    assert_eq!(said.trim(), "visible=False desktop=Default");
}
