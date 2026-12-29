//! The Windows sandbox (policy.md): Windows 11's process container, through Microsoft's
//! `mxc-sdk`. Windows confines the command by its own identity and the paths and network this
//! module names; nothing is set up beforehand, no file's permissions change, and it needs no
//! administrator.
//!
//! The helper, `<exe> __sandbox`, runs as the supervisor's own user, in the exec's Job Object. It
//! reads the [`Job`], starts the command in a container ([`container`]) with its own stdin, stdout
//! and stderr, waits for it and exits with its code. A file operation runs `<exe> __sandbox fs`
//! in the container instead.

mod command_line;
mod container;
mod paths;
mod version;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::windows::io::{AsHandle as _, FromRawHandle as _};
use std::process::Command;

use windows_sys::Win32::Foundation::HANDLE;

use crate::error::{ErrorKind, Result};
use crate::fs::FsRequest;
use crate::helper::{EXIT_BAD_JOB, EXIT_EXEC_FAILED, HELPER_ARG, Job, JobOp, STATUS_MAGIC};
use crate::protocol::{AbsPath, FsReadParams, Mechanism, SandboxInfo, SandboxStatus};
use crate::wire::to_cbor;

use self::paths::Paths;
use super::{Plan, Prepared};

// A build that would send usage data to Microsoft does not compile. `.cargo/config.toml` turns it
// off; cargo reads that file only when it runs inside this repository.
const _: () = assert!(
    !mxc_sdk::mxc_telemetry::IS_UTC_ROUTED && !mxc_sdk::mxc_telemetry::REQUIRED_COLLECTION_ELIGIBLE,
    "mxc-sdk would send usage data to Microsoft: build with MXC_TELEMETRY_COMPONENT_PATH set and empty, as .cargo/config.toml does"
);

const GAPS: &[&str] = &[
    "localhost is open both ways: a command can connect to every server on this computer's loopback, and through another running command's proxies reach the hosts that command's policy allows; programs outside can connect to a server it starts",
    "localBind false is not enforced: a command can listen on TCP and UDP ports",
    "unixSockets false is not enforced: AF_UNIX sockets can be created and connected in directories the policy lets the sandbox use",
    "in isolated mode names still resolve: Windows looks them up for the command, so a lookup can carry data out",
    "under read.default deny a command can still read what Windows lets every app read, such as the Windows and Program Files directories, unless read.deny names it",
    "in a denied directory that holds an allowed one, a command can see the names, sizes and dates of everything below it, but not open any of it",
    "read.default and write.default allow cover this computer's fixed drives only, and nothing can be created directly in a drive's root",
    "while a command runs, no one can rename or delete a writable directory that holds a path the policy protects",
    "with Developer Mode on, a command can replace its own writable directory with a symlink, and a later command whose policy allows that directory then reaches what the link leads to",
    "TEMP, TMP and LOCALAPPDATA are Windows' own folder for the command, whatever its environment says",
];

/// How long the probe's container may take, normally 0.1 s. The node connects only after it, and
/// boot gives a new version 120 s to connect.
const CHECK_TIMEOUT_MS: u32 = 30_000;

/// How often the probe tries to start one: Windows has refused a container and started the next.
const CHECK_TRIES: usize = 3;

pub fn probe() -> SandboxInfo {
    let status = match container::supported() {
        Err(detail) => version::without_container(&detail),
        Ok(()) => match check() {
            Ok(()) => SandboxStatus::Available,
            Err(reason) => SandboxStatus::Unavailable { reason },
        },
    };
    let gaps = match status {
        SandboxStatus::Available => GAPS.iter().map(|gap| gap.to_string()).collect(),
        _ => Vec::new(),
    };
    SandboxInfo {
        mechanism: Mechanism::Windows,
        status,
        baseline_read: super::baseline_read(),
        gaps,
        services: Vec::new(),
    }
}

/// Whether a Windows that says it has the container enforces a policy: one real file operation in
/// one must be refused the one file it is denied, which every app may read otherwise. Only the
/// helper's own code can report that refusal, so it also shows that the helper runs there and
/// answers. A container that does not start is tried again; one that reads the file is not.
fn check() -> std::result::Result<(), String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let denied = format!(r"{root}\System32\cmd.exe");
    let request = FsRequest::Read(FsReadParams {
        path: AbsPath::try_from(denied.as_str()).map_err(|err| err.to_string())?,
        offset: 0,
        length: Some(1),
        beneath: None,
        file: None,
    });
    let paths = Paths {
        denied: vec![denied],
        ..Default::default()
    };
    let exe = crate::helper::exe().map_err(|err| err.to_string())?;
    let mut tries = 1;
    loop {
        match container::perform(paths.clone(), &exe, &request, Some(CHECK_TIMEOUT_MS)) {
            Err(err) if err.kind == ErrorKind::PermissionDenied => return Ok(()),
            Err(_) if tries < CHECK_TRIES => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(err) => {
                return Err(format!(
                    "The sandbox did not start on this computer: {err}."
                ));
            }
            Ok(_) => {
                return Err(
                    "The sandbox is off: Windows let a command in it read a file it was denied."
                        .to_string(),
                );
            }
        }
    }
}

pub fn prepare(plan: &Plan, _job: &Job) -> Result<Prepared> {
    let mut command = Command::new(plan.exe);
    command.arg(HELPER_ARG);
    Ok(Prepared::command(command))
}

/// The `__sandbox` entry point on Windows.
pub fn helper_main() -> ! {
    let (job, status) = match read_input() {
        Ok(input) => input,
        Err(err) => {
            eprintln!("happy-supervisor __sandbox: {err}");
            std::process::exit(EXIT_BAD_JOB)
        }
    };
    let Job { policy, op } = job;
    let paths = Paths::of(&policy);
    match op {
        JobOp::Exec { argv, cwd, env } => {
            match paths.and_then(|paths| container::start(&policy, paths, &argv, &cwd, env)) {
                Ok(command) => {
                    // Closing it says the command has started.
                    drop(status);
                    std::process::exit(command.wait())
                }
                Err(err) => {
                    match status {
                        Some(mut pipe) => drop(pipe.write_all(&to_cbor(&err))),
                        None => eprintln!("happy-supervisor __sandbox: {err}"),
                    }
                    std::process::exit(EXIT_EXEC_FAILED)
                }
            }
        }
        JobOp::Fs(request) => crate::helper::reply_fs(paths.and_then(|paths| {
            let exe = std::env::current_exe()?;
            container::perform(paths, &exe, &request, None)
        })),
    }
}

/// The job, and the exec status pipe's write end, which the parent put in this process and named
/// in a preamble (`process::status_preamble`). The rest of stdin is the command's, so nothing
/// past the job is read.
fn read_input() -> Result<(Job, Option<File>)> {
    let mut stdin = File::from(std::io::stdin().as_handle().try_clone_to_owned()?);
    let mut head = [0u8; 4];
    stdin.read_exact(&mut head)?;
    let status = if &head == STATUS_MAGIC {
        let mut handle = [0u8; 8];
        stdin.read_exact(&mut handle)?;
        // SAFETY: the parent duplicated this handle into us and nothing else owns it.
        let status = unsafe { File::from_raw_handle(u64::from_le_bytes(handle) as HANDLE) };
        stdin.read_exact(&mut head)?;
        Some(status)
    } else {
        None
    };
    let job = crate::helper::read_job(&mut (&head[..]).chain(&mut stdin))?;
    Ok((job, status))
}
