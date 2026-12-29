//! Starting one process in Windows' process container.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use mxc_sdk::v1::configs::{
    ProcessContainerConfig, ProcessContainerFilesystem, ProcessContainerUi,
    ProcessContainerUiIsolation,
};
use mxc_sdk::v1::{
    self, ContainerRequest, Containment, FilesystemPolicy, MxcProcess, NetworkAction,
    NetworkEgressPolicy, NetworkIngressPolicy, NetworkPeerPolicy, NetworkPolicy, NetworkRulePolicy,
    SpawnExtendedOptions, SpawnStdio, UiPolicy, WaitResult,
};

use super::command_line;
use super::paths::Paths;
use crate::error::{Error, Result};
use crate::fs::{FsRequest, FsResponse};
use crate::helper::{HELPER_ARG, UNCONFINED_FS_ARG};
use crate::policy::{Network, ResolvedPolicy, resolve_path};
use crate::protocol::{AbsPath, Argv};

/// Whether this Windows has the container, with everything [`Paths`] and [`network`] ask of it;
/// else what it says about that.
pub(super) fn supported() -> std::result::Result<(), String> {
    let probe = v1::probe(None).map_err(|err| err.message)?;
    if let Some(err) = probe.error {
        return Err(err.to_string());
    }
    let facts = probe.probes;
    for (has, what) in [
        (facts.base_container_supports_deny_paths, "denied paths"),
        (
            facts.base_container_supports_enumerate_paths,
            "listed paths",
        ),
        (
            facts.base_container_supports_ingress_host_loopback_allow,
            "localhost",
        ),
    ] {
        if !has {
            return Err(format!("its process container does not support {what}"));
        }
    }
    Ok(())
}

/// A command in its container. Dropping it ends the command and everything it started.
pub(super) struct Command {
    process: MxcProcess,
    _held: Vec<File>,
}

impl Command {
    /// Waits for the command, ends what it left running, and returns its exit code.
    pub(super) fn wait(mut self) -> i32 {
        match self.process.wait() {
            Ok(WaitResult::Exited(code)) => code,
            Ok(WaitResult::TimedOut) => unreachable!("the request has no timeout"),
            Err(err) => {
                eprintln!("happy-supervisor __sandbox: cannot wait for the command: {err}");
                1
            }
        }
    }
}

/// Starts an exec's command with this process's own stdin, stdout and stderr.
pub(super) fn start(
    policy: &ResolvedPolicy,
    paths: Paths,
    argv: &Argv,
    cwd: &AbsPath,
    env: BTreeMap<String, String>,
) -> Result<Command> {
    let program = Path::new(argv.program());
    let cannot = |err: Error| {
        let message = format!("cannot run {}: {}", program.display(), err.message);
        Error::new(err.kind, message)
    };
    std::fs::symlink_metadata(program).map_err(|err| cannot(err.into()))?;
    // Windows opens the program itself outside the container, so one the policy denies would start.
    if !readable(policy, program) {
        return Err(cannot(Error::new(
            crate::error::ErrorKind::PermissionDenied,
            "not readable by the policy",
        )));
    }
    // Windows starts a command in System32 when its directory is not there.
    if !cwd.as_path().is_dir() {
        return Err(Error::not_found(format!(
            "cwd {} is not an existing directory",
            cwd.as_str()
        )));
    }
    // It would open nothing by itself, but api.md refuses it.
    if !readable(policy, cwd.as_path()) {
        return Err(Error::new(
            crate::error::ErrorKind::PermissionDenied,
            format!("cwd {} is not readable by the policy", cwd.as_str()),
        ));
    }
    let held = paths.hold()?;
    let line = command_line::of(argv.program(), argv.args())?;
    let mut request = request(paths, line, env, network(policy.network()));
    request.working_directory = Some(cwd.as_str().to_string());
    let mut options = SpawnExtendedOptions::default();
    options.stdio = SpawnStdio::Inherit;
    let process =
        v1::spawn_with_extended_options(request, options).map_err(|err| {
            match os_error(&err.message) {
                Some(code) => cannot(std::io::Error::from_raw_os_error(code).into()),
                None => Error::sandbox_unavailable(err.to_string()),
            }
        })?;
    Ok(Command {
        process,
        _held: held,
    })
}

/// Performs one file operation: `<exe> __sandbox fs` in a container without a network. Windows
/// ends it after `timeout_ms`.
pub(super) fn perform(
    paths: Paths,
    exe: &Path,
    request: &FsRequest,
    timeout_ms: Option<u32>,
) -> Result<FsResponse> {
    let failed = |why: String| Error::sandbox_unavailable(format!("the sandbox failed: {why}"));
    let _held = paths.hold()?;
    let args = [HELPER_ARG, UNCONFINED_FS_ARG].map(str::to_string);
    let line = command_line::of(&exe.to_string_lossy(), &args)?;
    let mut container = self::request(paths, line, BTreeMap::new(), NetworkPolicy::default());
    container.timeout_ms = timeout_ms;
    let mut process =
        v1::spawn(container, Default::default()).map_err(|err| failed(err.to_string()))?;
    let mut stdin = process.take_stdin().expect("stdin is piped");
    // One that dies early closes its stdin; its output then says why.
    let _ = stdin.write_all(&crate::helper::encode_fs_job(request));
    drop(stdin);
    let output = process
        .wait_with_output()
        .map_err(|err| failed(err.to_string()))?;
    if matches!(output.outcome, WaitResult::TimedOut) {
        return Err(failed("it did not finish in time".to_string()));
    }
    if output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(failed(format!("{:?} {}", output.outcome, stderr.trim())));
    }
    crate::helper::parse_fs_reply(&output.stdout)
}

fn request(
    paths: Paths,
    command: String,
    mut env: BTreeMap<String, String>,
    network: NetworkPolicy,
) -> ContainerRequest {
    // Windows starts no container without these two, and gives LOCALAPPDATA its own value.
    for name in ["SystemRoot", "LOCALAPPDATA"] {
        if !env.keys().any(|key| key.eq_ignore_ascii_case(name)) {
            env.insert(name.to_string(), std::env::var(name).unwrap_or_default());
        }
    }
    let mut container = ProcessContainerConfig::default();
    // PowerShell runs in ConstrainedLanguage mode when it cannot read its policy's keys.
    container.capabilities = vec!["registryRead".to_string()];
    let mut ui = ProcessContainerUi::default();
    ui.isolation = ProcessContainerUiIsolation::Desktop;
    container.ui = Some(ui);
    if !paths.listed.is_empty() {
        let mut filesystem = ProcessContainerFilesystem::default();
        filesystem.enumerate_paths = paths.listed;
        container.filesystem = Some(filesystem);
    }
    ContainerRequest {
        environment: Some(env.into_iter().collect()),
        filesystem: Some(FilesystemPolicy {
            readwrite_paths: paths.writable,
            readonly_paths: paths.readable,
            denied_paths: paths.denied,
            clear_policy_on_exit: None,
        }),
        network: Some(network),
        // Programs that load user32, PowerShell among them, do not start without a UI.
        ui: Some(UiPolicy {
            disable: false,
            ..Default::default()
        }),
        containment: Containment::ProcessContainer(container),
        ..ContainerRequest::new(command)
    }
}

/// An isolated command reaches loopback only, where its proxies are. Windows opens loopback as a
/// whole and both ways or not at all: a rule for the proxies' ports alone leaves the others open.
fn network(network: &Network) -> NetworkPolicy {
    let action = |allow| match allow {
        true => NetworkAction::Allow,
        false => NetworkAction::Deny,
    };
    let host = matches!(network, Network::Host { .. });
    NetworkPolicy {
        egress: Some(NetworkEgressPolicy {
            default: Some(action(host)),
            allow: (!host).then(|| {
                vec![NetworkRulePolicy {
                    to: Some(vec![
                        NetworkPeerPolicy::new("127.0.0.0/8"),
                        NetworkPeerPolicy::new("::1/128"),
                    ]),
                    ..Default::default()
                }]
            }),
            ..Default::default()
        }),
        ingress: Some(NetworkIngressPolicy {
            default: Some(action(host && network.local_bind())),
            host_loopback: Some(NetworkAction::Allow),
        }),
        ..Default::default()
    }
}

/// Whether the command can read `path`, by the policy or because Windows lets every app.
pub(super) fn readable(policy: &ResolvedPolicy, path: &Path) -> bool {
    let path = resolve_path(path);
    if policy.can_read(&path) {
        return true;
    }
    // Every app may read these unless an entry says otherwise (policy.md, Windows).
    let decided = policy
        .layers()
        .iter()
        .any(|layer| path.starts_with(&layer.path));
    !decided
        && [
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
        ]
        .iter()
        .filter_map(std::env::var_os)
        .any(|dir| path.starts_with(resolve_path(Path::new(&dir))))
}

/// The Windows error in the SDK's "CreateProcessW failed with error code 2 (0x00000002)", which
/// it gives in words only.
fn os_error(message: &str) -> Option<i32> {
    let (_, rest) = message.split_once("CreateProcessW failed with error code ")?;
    rest.split(' ').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operation_over_its_time_fails() {
        if supported().is_err() {
            return;
        }
        // Stands in for a helper that hangs: PowerShell takes far longer than this to start.
        let root = std::env::var("SystemRoot").unwrap();
        let slow = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let request = FsRequest::Read(crate::protocol::FsReadParams {
            path: AbsPath::try_from(root.as_str()).unwrap(),
            offset: 0,
            length: None,
            beneath: None,
            file: None,
        });
        let err = perform(Paths::default(), Path::new(&slow), &request, Some(1)).unwrap_err();
        assert_eq!(err.kind, crate::error::ErrorKind::SandboxUnavailable);
        assert_eq!(err.message, "the sandbox failed: it did not finish in time");
    }

    #[test]
    fn the_windows_error_is_read_from_the_sdks_words() {
        let message = "CreateProcessW failed with error code 2 (0x00000002). (CreateProcessW(PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT) failed: WIN32_ERROR(2))";
        assert_eq!(super::os_error(message), Some(2));
        assert_eq!(super::os_error("PSEC is not enabled"), None);
    }
}
