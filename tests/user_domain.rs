//! On macOS, `__sandbox user-domain` moves a command out of launchd's System domain into its
//! user's own (policy.md, Workload user).
#![cfg(target_os = "macos")]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");

fn launchctl(through_helper: bool, what: &str) -> String {
    let mut command = if through_helper {
        let mut command = Command::new(BIN);
        command.args(["__sandbox", "user-domain", "/bin/launchctl", "launchctl"]);
        command
    } else {
        Command::new("/bin/launchctl")
    };
    let output = command.arg(what).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// The command runs in the domain of its own uid, whatever domain it started in: on a Mac node,
/// where tests run as the workload user under the daemon, that is a move from `System` (manager
/// uid 0).
#[test]
fn a_command_runs_in_its_users_launchd_domain() {
    let uid = nix::unistd::getuid().as_raw();
    if uid == 0 {
        return;
    }
    assert_eq!(launchctl(true, "manageruid"), uid.to_string());
    let domain = launchctl(true, "managername");
    assert!(matches!(domain.as_str(), "Background" | "Aqua"), "{domain}");
    println!("started in {}", launchctl(false, "managername"));
}

#[test]
fn the_program_gets_its_arguments_environment_and_cwd() {
    let output = Command::new(BIN)
        .args([
            "__sandbox",
            "user-domain",
            "/bin/sh",
            "sh",
            "-c",
            r#"printf '%s|%s|%s' "$0" "$X" "$PWD""#,
        ])
        .env("X", "y")
        .current_dir("/usr")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "sh|y|/usr");
}
