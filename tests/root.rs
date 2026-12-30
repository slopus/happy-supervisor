//! What a Linux supervisor running as root reports of who its work runs as, with and without
//! `--workload-user` (SECURITY.md; node-info.md).
#![cfg(target_os = "linux")]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_happy-supervisor");

/// Runs the supervisor as uid 0 of a user namespace bubblewrap makes, which is root as far as
/// the process can tell, with `state` writable.
fn as_root(state: &std::path::Path, args: &[&str]) -> Output {
    Command::new("bwrap")
        .args(["--unshare-user", "--uid", "0", "--gid", "0"])
        .args(["--ro-bind", "/", "/"])
        .arg("--bind")
        .args([state, state])
        .args(["--dev", "/dev", "--proc", "/proc", "--"])
        .arg(BIN)
        .args(args)
        .arg("--state-dir")
        .arg(state)
        .output()
        .unwrap()
}

#[test]
fn a_root_supervisor_without_a_workload_user_says_its_work_is_roots() {
    let state = tempfile::tempdir().unwrap();
    let output = as_root(state.path(), &["info"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        info["identity"],
        serde_json::json!({ "supervisorUser": "root", "workloadUser": null, "root": true })
    );
}

#[test]
fn a_root_supervisor_with_a_workload_user_says_so() {
    let state = tempfile::tempdir().unwrap();
    let output = as_root(state.path(), &["info", "--workload-user", "nobody"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        info["identity"],
        serde_json::json!({ "supervisorUser": "root", "workloadUser": "nobody", "root": true })
    );
}
