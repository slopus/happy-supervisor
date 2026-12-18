//! The sandbox helper, `happy-supervisor __sandbox` (docs/architecture.md, The sandbox helper).
//!
//! The parent writes one [`Job`] to the helper's stdin with [`encode_job`]. The helper reads
//! exactly that frame, confines itself (Linux) or is already confined (macOS, by
//! `sandbox-exec`), and then either execs the command or performs one file operation.
//!
//! For an exec job the parent passes the write end of a close-on-exec pipe as fd
//! [`STATUS_FD`] (see [`install_status_fd`]). If the helper cannot confine itself or exec the
//! command, it writes the [`Error`] as CBOR there and exits 127. A successful exec closes the
//! pipe with nothing written. [`parse_exec_status`] reads the result.
//!
//! For a file job the helper writes one frame, `{"ok": FsResponse}` or `{"err": Error}`, to stdout
//! and exits 0. [`parse_fs_reply`] reads it. Jobs and replies are framed the same way: a 4-byte
//! big-endian length, then CBOR.

use std::collections::BTreeMap;
use std::io::Read;
#[cfg(unix)]
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::wire::{from_cbor, to_cbor};

use crate::error::{Error, ErrorKind, Result};
use crate::fs::{FsRequest, FsResponse};
use crate::policy::ResolvedPolicy;
use crate::protocol::{AbsPath, Argv, Limits};

/// Bigger than any valid job: a 16 MiB `fs.write` plus a full policy.
pub const MAX_JOB_BYTES: usize = 32 << 20;

/// The argument that makes the supervisor binary the helper.
pub const HELPER_ARG: &str = "__sandbox";

/// After [`HELPER_ARG`]: perform one file request as this process's user, unconfined. Raw
/// `fs.*` runs this way as the workload user (identity.rs). Its stdin holds the [`FsRequest`],
/// framed like a job, and it replies like a file job.
pub const UNCONFINED_FS_ARG: &str = "fs";

/// After [`HELPER_ARG`], on macOS: `<program> <arg0> [args…]`. Moves into this process's user's
/// launchd domain and execs `program` as `arg0` with the same environment, descriptors and
/// working directory (`identity::command`). If the move fails, says why on stderr and runs it
/// anyway.
pub const USER_DOMAIN_ARG: &str = "user-domain";

/// After [`HELPER_ARG`], on macOS, started as root: `<user> <uid> <gid> <program> <arg0>
/// [args…]`. Runs `program` as that user in its GUI session (policy.md, System access): through
/// `launchctl asuser <uid>`, which joins the session as root, then [`GUI_DROP_ARG`], which
/// becomes the user in the working directory and execs it. When `launchctl asuser` cannot
/// reach the session, it says why on stderr and runs it as [`USER_DOMAIN_ARG`] would.
pub const GUI_SESSION_ARG: &str = "gui-session";

/// After [`HELPER_ARG`], on macOS, as root inside the GUI session: `<user> <uid> <gid> <cwd>
/// <program> <arg0> [args…]` ([`GUI_SESSION_ARG`]).
pub const GUI_DROP_ARG: &str = "gui-drop";

/// After [`HELPER_ARG`], on macOS: `<user> <program> <arg0> [args…]`. As [`USER_DOMAIN_ARG`],
/// for a person's account that is not logged in on the Mac's screen, with a note on stderr
/// that apps cannot open.
pub const NOT_ON_SCREEN_ARG: &str = "not-on-screen";

/// After [`HELPER_ARG`]: create or truncate one file log as this process's user. Its stdin
/// holds the log's path, framed like a job. Its stdout is a Unix datagram socket, on which it
/// sends one frame of `Result<(), Error>`, with the descriptors of the log's directory and of
/// the log when it is `Ok` ([`send_fds`]). Logs of a workload user's commands open this way
/// (identity.rs).
pub const OPEN_LOG_ARG: &str = "open-log";

/// The helper's fd for the exec status pipe.
pub const STATUS_FD: i32 = 3;

/// Windows: what precedes the job on the helper's stdin when the parent passes a status pipe,
/// followed by the pipe's handle in the helper as a little-endian u64. A frame's first byte is
/// at most 0x02, so it cannot be mistaken for a frame.
pub const STATUS_MAGIC: &[u8; 4] = b"HSS1";

/// The exit code of a helper that could not read its job.
pub const EXIT_BAD_JOB: i32 = 125;
/// The exit code of a helper that could not confine itself or exec the command.
pub const EXIT_EXEC_FAILED: i32 = 127;

/// One sandboxed operation. The policy is resolved by the parent, so the parent and the
/// helper act on the same canonical grants and the same `hidden` state directory (which lives
/// in [`ResolvedPolicy::hidden`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub policy: ResolvedPolicy,
    pub op: JobOp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobOp {
    /// `env` is the whole environment. `cwd` is entered after confinement, so the OS checks it.
    /// `limits` are for the Windows broker, which puts them on the runner's Job Object; on Unix
    /// the parent already set them as rlimits.
    Exec {
        argv: Argv,
        cwd: AbsPath,
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Limits::is_none")]
        limits: Limits,
    },
    Fs(FsRequest),
}

/// The frame the parent writes to the helper's stdin.
pub fn encode_job(job: &Job) -> Vec<u8> {
    encode_frame(job)
}

/// A length-prefixed CBOR frame, as every helper reads and writes.
pub(crate) fn encode_frame<T: Serialize>(value: &T) -> Vec<u8> {
    let cbor = to_cbor(value);
    let mut frame = Vec::with_capacity(4 + cbor.len());
    frame.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    frame.extend_from_slice(&cbor);
    frame
}

/// Reads exactly one frame from `reader`. Pass an unbuffered reader, or bytes past the frame are
/// consumed too.
pub fn read_job(reader: &mut impl Read) -> Result<Job> {
    read_frame(reader)
}

/// The frame the parent writes to an unconfined file helper's stdin ([`UNCONFINED_FS_ARG`]).
pub fn encode_fs_job(request: &FsRequest) -> Vec<u8> {
    encode_frame(request)
}

/// Reads one [`encode_frame`] frame.
pub(crate) fn read_frame<T: serde::de::DeserializeOwned>(reader: &mut impl Read) -> Result<T> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_JOB_BYTES {
        return Err(Error::too_large(format!(
            "job is {len} bytes, at most {MAX_JOB_BYTES} are allowed"
        )));
    }
    let mut cbor = vec![0u8; len];
    reader.read_exact(&mut cbor)?;
    from_cbor(&cbor).map_err(|err| Error::invalid_params(format!("bad job: {err}")))
}

/// Reads one [`encode_frame`] frame from a helper's output, or `None` at its end.
#[cfg(unix)]
pub(crate) async fn read_frame_async<T: serde::de::DeserializeOwned>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Option<T>> {
    use tokio::io::AsyncReadExt as _;
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_JOB_BYTES {
        return Err(Error::too_large(format!(
            "a helper frame is {len} bytes, at most {MAX_JOB_BYTES} are allowed"
        )));
    }
    let mut cbor = vec![0u8; len];
    reader.read_exact(&mut cbor).await?;
    from_cbor(&cbor)
        .map(Some)
        .map_err(|err| Error::invalid_params(format!("bad helper frame: {err}")))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FsReply {
    Ok(FsResponse),
    Err(Error),
}

/// Parses the helper's stdout after a file job.
pub fn parse_fs_reply(stdout: &[u8]) -> Result<FsResponse> {
    if stdout.is_empty() {
        return Err(Error::new(
            ErrorKind::Io,
            "sandbox helper exited without a reply",
        ));
    }
    let reply = stdout
        .split_first_chunk::<4>()
        .filter(|(len, rest)| u32::from_be_bytes(**len) as usize == rest.len())
        .ok_or_else(|| "the frame length does not match".to_string())
        .and_then(|(_, cbor)| from_cbor::<FsReply>(cbor));
    match reply {
        Ok(FsReply::Ok(response)) => Ok(response),
        Ok(FsReply::Err(err)) => Err(err),
        Err(err) => Err(Error::new(
            ErrorKind::Io,
            format!("sandbox helper sent a bad reply: {err}"),
        )),
    }
}

/// Parses what the helper wrote to the status pipe before it closed. Empty means the command
/// was exec'd.
pub fn parse_exec_status(status: &[u8]) -> Result<()> {
    if status.is_empty() {
        return Ok(());
    }
    match from_cbor::<Error>(status) {
        Ok(err) => Err(err),
        Err(err) => Err(Error::new(
            ErrorKind::Io,
            format!("sandbox helper sent a bad status: {err}"),
        )),
    }
}

/// Makes `fd`, the write end of the status pipe, the child's [`STATUS_FD`] without
/// close-on-exec, so it survives into the helper.
///
/// # Safety
///
/// Call it only inside a `pre_exec` closure, in the forked child. It replaces whatever the
/// child had open as fd 3. It is async-signal-safe.
#[cfg(unix)]
pub unsafe fn install_status_fd(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    if fd == STATUS_FD {
        // SAFETY: fcntl on an fd number has no memory effects.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        // SAFETY: as above.
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    // SAFETY: dup2 on fd numbers has no memory effects; the caller accepts losing fd 3.
    } else if unsafe { libc::dup2(fd, STATUS_FD) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

static EXE: OnceLock<PathBuf> = OnceLock::new();

/// Uses `path` as the helper binary instead of the current executable. Integration tests call
/// it with `env!("CARGO_BIN_EXE_happy-supervisor")`, because their own executable is the test
/// harness. Only the first call has an effect.
pub fn set_exe(path: PathBuf) {
    let _ = EXE.set(path);
}

/// The binary to run as `<exe> __sandbox`.
pub fn exe() -> Result<PathBuf> {
    match EXE.get() {
        Some(path) => Ok(path.clone()),
        None => Ok(std::env::current_exe()?),
    }
}

/// The entry point of `happy-supervisor __sandbox`. `main.rs` calls it before starting any
/// runtime or thread.
pub fn main() -> ! {
    #[cfg(windows)]
    crate::sandbox::windows::helper_main();
    #[cfg(unix)]
    unix_main()
}

#[cfg(unix)]
fn unix_main() -> ! {
    match std::env::args_os().nth(2) {
        Some(arg) if arg == UNCONFINED_FS_ARG => unconfined_fs(),
        Some(arg) if arg == crate::watch::HELPER_WATCH_ARG => crate::watch::helper_main(),
        Some(arg) if arg == OPEN_LOG_ARG => open_log(),
        #[cfg(target_os = "macos")]
        Some(arg) if arg == USER_DOMAIN_ARG => user_domain(3, None),
        #[cfg(target_os = "macos")]
        Some(arg) if arg == NOT_ON_SCREEN_ARG => {
            let user = std::env::args().nth(3).unwrap_or_default();
            user_domain(
                4,
                Some(format!(
                    "happy-supervisor: {user} is not logged in on this Mac's screen, so this                      command runs outside a GUI session: apps (open -a …) cannot open"
                )),
            )
        }
        #[cfg(target_os = "macos")]
        Some(arg) if arg == GUI_SESSION_ARG => gui_session(),
        #[cfg(target_os = "macos")]
        Some(arg) if arg == GUI_DROP_ARG => gui_drop(),
        _ => {}
    }
    let Job { policy, op } = match read_stdin_job() {
        Ok(job) => job,
        Err(err) => {
            eprintln!("happy-supervisor __sandbox: {err}");
            std::process::exit(EXIT_BAD_JOB)
        }
    };
    match op {
        JobOp::Exec { argv, cwd, env, .. } => run_exec(&policy, &argv, &cwd, &env),
        JobOp::Fs(request) => run_fs(&policy, &request),
    }
}

/// Execs `<program> <arg0> [args…]`, the arguments from `skip` on.
#[cfg(target_os = "macos")]
fn exec_rest(skip: usize) -> ! {
    use std::os::unix::process::CommandExt as _;

    let mut args = std::env::args_os().skip(skip);
    let (Some(program), Some(arg0)) = (args.next(), args.next()) else {
        eprintln!("happy-supervisor __sandbox: no program");
        std::process::exit(EXIT_BAD_JOB)
    };
    let err = std::process::Command::new(&program)
        .arg0(arg0)
        .args(args)
        .exec();
    eprintln!(
        "happy-supervisor: cannot run {}: {err}",
        program.to_string_lossy()
    );
    std::process::exit(EXIT_EXEC_FAILED)
}

/// [`GUI_SESSION_ARG`].
#[cfg(target_os = "macos")]
fn gui_session() -> ! {
    use std::os::unix::process::CommandExt as _;

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(3).collect();
    let (Some(user), Some(uid), Some(gid)) = (
        args.first().and_then(|a| a.to_str()),
        args.get(1).and_then(|a| a.to_str()?.parse::<u32>().ok()),
        args.get(2).and_then(|a| a.to_str()?.parse::<u32>().ok()),
    ) else {
        eprintln!("happy-supervisor __sandbox {GUI_SESSION_ARG}: bad arguments");
        std::process::exit(EXIT_BAD_JOB)
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| "/".into());
    let reachable = std::process::Command::new("/bin/launchctl")
        .args(["asuser", &uid.to_string(), "/usr/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if reachable {
        let exe = exe().unwrap_or_else(|_| "/proc/self/exe".into());
        let err = std::process::Command::new("/bin/launchctl")
            .args(["asuser", &uid.to_string()])
            .arg(exe)
            .args([
                HELPER_ARG,
                GUI_DROP_ARG,
                user,
                &uid.to_string(),
                &gid.to_string(),
            ])
            .arg(&cwd)
            .args(&args[3..])
            .exec();
        eprintln!("happy-supervisor: launchctl asuser: {err}");
    }
    eprintln!(
        "happy-supervisor: {user}'s GUI session is out of reach, so this command runs outside          it: apps (open -a …) cannot open"
    );
    if let Err(err) = crate::identity::become_user(user, uid, gid, &cwd) {
        eprintln!("happy-supervisor: {err}");
        std::process::exit(EXIT_EXEC_FAILED)
    }
    if let Err(err) = crate::identity::enter_user_domain() {
        eprintln!("happy-supervisor: {err}");
    }
    exec_rest(6)
}

/// [`GUI_DROP_ARG`].
#[cfg(target_os = "macos")]
fn gui_drop() -> ! {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(3).collect();
    let (Some(user), Some(uid), Some(gid), Some(cwd)) = (
        args.first().and_then(|a| a.to_str()),
        args.get(1).and_then(|a| a.to_str()?.parse::<u32>().ok()),
        args.get(2).and_then(|a| a.to_str()?.parse::<u32>().ok()),
        args.get(3),
    ) else {
        eprintln!("happy-supervisor __sandbox {GUI_DROP_ARG}: bad arguments");
        std::process::exit(EXIT_BAD_JOB)
    };
    if let Err(err) = crate::identity::become_user(user, uid, gid, std::path::Path::new(cwd)) {
        eprintln!("happy-supervisor: {err}");
        std::process::exit(EXIT_EXEC_FAILED)
    }
    exec_rest(7)
}

/// [`USER_DOMAIN_ARG`] and [`NOT_ON_SCREEN_ARG`]: the program is the argument at `skip`.
#[cfg(target_os = "macos")]
fn user_domain(skip: usize, note: Option<String>) -> ! {
    use std::os::unix::process::CommandExt as _;

    if let Some(note) = &note {
        eprintln!("{note}");
    }
    let mut args = std::env::args_os().skip(skip);
    let (Some(program), Some(arg0)) = (args.next(), args.next()) else {
        eprintln!("happy-supervisor __sandbox {USER_DOMAIN_ARG}: no program");
        std::process::exit(EXIT_BAD_JOB)
    };
    if let Err(err) = crate::identity::enter_user_domain() {
        eprintln!(
            "happy-supervisor: {err}; running {} in launchd's System domain, where keychains \
             the user added are not searched for certificates",
            program.to_string_lossy()
        );
    }
    let err = std::process::Command::new(&program)
        .arg0(arg0)
        .args(args)
        .exec();
    eprintln!(
        "happy-supervisor: cannot run {}: {err}",
        program.to_string_lossy()
    );
    std::process::exit(EXIT_EXEC_FAILED)
}

#[cfg(unix)]
fn read_stdin_job() -> Result<Job> {
    use std::os::fd::AsFd as _;
    // A duplicate of fd 0 as a File: unbuffered, unlike `Stdin`, so the bytes after the frame
    // stay in the pipe for the command.
    let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
    read_job(&mut std::fs::File::from(fd))
}

/// [`UNCONFINED_FS_ARG`]: the parent made this process the workload user.
#[cfg(unix)]
fn unconfined_fs() -> ! {
    let request: FsRequest = match read_frame(&mut std::io::stdin().lock()) {
        Ok(request) => request,
        Err(err) => {
            eprintln!("happy-supervisor __sandbox fs: {err}");
            std::process::exit(EXIT_BAD_JOB)
        }
    };
    reply_fs(crate::fs::perform(&request))
}

#[cfg(unix)]
/// Confines this process. On macOS `sandbox-exec` already did.
fn confine(policy: &ResolvedPolicy) -> Result<()> {
    #[cfg(target_os = "linux")]
    return crate::sandbox::enter(policy);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = policy;
        Ok(())
    }
}

#[cfg(unix)]
fn run_exec(
    policy: &ResolvedPolicy,
    argv: &Argv,
    cwd: &AbsPath,
    env: &BTreeMap<String, String>,
) -> ! {
    let status = take_status_pipe();
    let err = match confine(policy) {
        Err(err) => err,
        Ok(()) => exec(argv, cwd, env),
    };
    match status {
        Some(mut pipe) => {
            let _ = pipe.write_all(&to_cbor(&err));
        }
        None => eprintln!("happy-supervisor __sandbox: {err}"),
    }
    std::process::exit(EXIT_EXEC_FAILED)
}

#[cfg(unix)]
fn exec(argv: &Argv, cwd: &AbsPath, env: &BTreeMap<String, String>) -> Error {
    use std::os::unix::process::CommandExt as _;
    // After confining: on Linux the helper's other half, which keeps SIGINT ignored, has forked.
    // SAFETY: restoring the default action has no memory effects.
    unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
    // With `tty` the parent made the terminal this process's stdout and stderr, and kept stdin
    // for the job; the command gets the terminal as stdin too.
    // SAFETY: isatty and dup2 act on descriptor numbers only.
    unsafe {
        if libc::isatty(1) == 1 && libc::dup2(1, 0) < 0 {
            return Error::from(std::io::Error::last_os_error());
        }
    }
    let err = std::process::Command::new(argv.program())
        .args(argv.args())
        .current_dir(cwd.as_path())
        .env_clear()
        .envs(env)
        .exec();
    Error::from(err)
}

/// Takes fd 3 if the parent installed it, marked close-on-exec so a successful exec closes it.
#[cfg(unix)]
fn take_status_pipe() -> Option<std::fs::File> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    // SAFETY: fcntl on an fd number has no memory effects; on a closed fd it fails with EBADF.
    let flags = unsafe { libc::fcntl(STATUS_FD, libc::F_GETFD) };
    // SAFETY: as above.
    if flags < 0 || unsafe { libc::fcntl(STATUS_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return None;
    }
    // SAFETY: fd 3 is open, and nothing else in this fresh process owns it.
    Some(std::fs::File::from(unsafe {
        OwnedFd::from_raw_fd(STATUS_FD)
    }))
}

/// The frame a file job's helper writes to stdout, which [`parse_fs_reply`] reads.
pub fn encode_fs_reply(result: Result<FsResponse>) -> Vec<u8> {
    encode_frame(&match result {
        Ok(response) => FsReply::Ok(response),
        Err(err) => FsReply::Err(err),
    })
}

/// [`OPEN_LOG_ARG`]: the parent made this process the workload user.
#[cfg(unix)]
fn open_log() -> ! {
    use std::os::fd::{AsFd as _, OwnedFd};

    let opened = read_frame::<AbsPath>(&mut std::io::stdin().lock())
        .and_then(|path| crate::exec::log::Place::create(path.as_path()));
    let (reply, fds): (Result<()>, Vec<OwnedFd>) = match opened {
        Ok((place, file)) => (Ok(()), vec![place.into_parts().0, file.into()]),
        Err(err) => (Err(err), Vec::new()),
    };
    let stdout = std::io::stdout();
    let sent = send_fds(stdout.as_fd(), &encode_frame(&reply), &fds);
    std::process::exit(if sent.is_ok() { 0 } else { 1 })
}

/// Sends `data` as one message on the Unix socket `socket`, with `fds` attached.
#[cfg(unix)]
pub(crate) fn send_fds(
    socket: std::os::fd::BorrowedFd<'_>,
    data: &[u8],
    fds: &[std::os::fd::OwnedFd],
) -> std::io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    use std::os::fd::{AsRawFd as _, RawFd};

    let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
    let rights = [ControlMessage::ScmRights(&raw)];
    let cmsgs = if raw.is_empty() { &[][..] } else { &rights[..] };
    sendmsg::<()>(
        socket.as_raw_fd(),
        &[std::io::IoSlice::new(data)],
        cmsgs,
        MsgFlags::empty(),
        None,
    )?;
    Ok(())
}

/// Receives one message of at most `max` bytes, and at most `max_fds` descriptors, from the
/// Unix datagram socket `socket`.
#[cfg(unix)]
pub(crate) fn recv_fds(
    socket: std::os::fd::BorrowedFd<'_>,
    max: usize,
    max_fds: usize,
) -> std::io::Result<(Vec<u8>, Vec<std::os::fd::OwnedFd>)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};

    let mut data = vec![0u8; max];
    let mut space = vec![0u8; nix::sys::socket::cmsg_space::<RawFd>() * max_fds.max(1)];
    let mut iov = [std::io::IoSliceMut::new(&mut data)];
    let message = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::empty(),
    )?;
    let mut fds = Vec::new();
    for cmsg in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(received) = cmsg {
            for fd in received {
                // SAFETY: the kernel just gave this process the descriptor, and nothing else
                // owns it.
                fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    for fd in &fds {
        // SAFETY: fcntl on an open descriptor has no memory effects.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    let len = message.bytes;
    data.truncate(len);
    Ok((data, fds))
}

#[cfg(unix)]
fn run_fs(policy: &ResolvedPolicy, request: &FsRequest) -> ! {
    reply_fs(confine(policy).and_then(|()| crate::fs::perform(request)))
}

#[cfg(unix)]
fn reply_fs(result: Result<FsResponse>) -> ! {
    let frame = encode_fs_reply(result);
    let mut stdout = std::io::stdout().lock();
    let written = stdout.write_all(&frame).and_then(|()| stdout.flush());
    std::process::exit(if written.is_ok() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Bytes, FileKind, FsPathParams, FsReadResult, FsStat};

    fn job() -> Job {
        let policy = crate::policy::allow_list([] as [&str; 0], [] as [&str; 0], false, true);
        Job {
            policy: ResolvedPolicy::resolve(&policy, std::path::Path::new("/nonexistent-state"))
                .unwrap(),
            op: JobOp::Exec {
                argv: Argv::try_from(vec!["/bin/echo".to_string(), "hi".to_string()]).unwrap(),
                cwd: AbsPath::try_from(if cfg!(windows) { r"C:\" } else { "/" }).unwrap(),
                env: BTreeMap::from([("PATH".to_string(), "/bin".to_string())]),
                limits: Limits::default(),
            },
        }
    }

    #[test]
    fn frame_is_length_then_cbor_and_reading_stops_at_its_end() {
        let job = job();
        let frame = encode_job(&job);
        let cbor = to_cbor(&job);
        assert_eq!(frame[..4], (cbor.len() as u32).to_be_bytes());
        assert_eq!(frame[4..], cbor[..]);

        let mut stream = std::io::Cursor::new([frame, b"stdin of the command".to_vec()].concat());
        assert_eq!(read_job(&mut stream).unwrap(), job);
        let mut rest = String::new();
        stream.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "stdin of the command");
    }

    #[test]
    fn bad_frames_are_rejected() {
        let huge = ((MAX_JOB_BYTES + 1) as u32).to_be_bytes();
        let err = read_job(&mut &huge[..]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::TooLarge);

        let truncated = [0, 0, 0, 10, 0xa0];
        assert_eq!(
            read_job(&mut &truncated[..]).unwrap_err().kind,
            ErrorKind::Io
        );

        let garbage = [&1u32.to_be_bytes()[..], &[0xa0]].concat();
        assert_eq!(
            read_job(&mut &garbage[..]).unwrap_err().kind,
            ErrorKind::InvalidParams
        );
    }

    #[test]
    fn fs_job_shape() {
        let path = if cfg!(windows) { r"C:\x" } else { "/x" };
        let request = FsRequest::Stat(FsPathParams {
            path: AbsPath::try_from(path).unwrap(),
        });
        assert_eq!(
            crate::testkit::json(crate::wire::to_value(&JobOp::Fs(request))),
            serde_json::json!({ "fs": { "stat": { "path": path } } })
        );
    }

    fn framed(literal: serde_json::Value) -> Vec<u8> {
        let cbor = to_cbor(&crate::testkit::cbor(literal));
        [&(cbor.len() as u32).to_be_bytes()[..], &cbor].concat()
    }

    #[test]
    fn fs_replies() {
        let stat = serde_json::json!({ "ok": { "stat": { "kind": "file", "size": 3, "modifiedMs": 5, "readonly": true } } });
        assert_eq!(
            parse_fs_reply(&framed(stat)).unwrap(),
            FsResponse::Stat(FsStat {
                kind: FileKind::File,
                size: 3,
                modified_ms: 5,
                readonly: true,
            })
        );
        let read = serde_json::json!({ "ok": { "read": { "data": "h'6869'", "size": 2 } } });
        assert_eq!(
            parse_fs_reply(&framed(read)).unwrap(),
            FsResponse::Read(FsReadResult {
                data: Bytes(b"hi".to_vec()),
                size: 2,
                file: None,
            })
        );
        assert_eq!(
            parse_fs_reply(&framed(serde_json::json!({ "ok": "done" }))).unwrap(),
            FsResponse::Done
        );
        let denied = serde_json::json!({ "err": { "kind": "permission_denied", "message": "no" } });
        assert_eq!(
            parse_fs_reply(&framed(denied)).unwrap_err(),
            Error::new(ErrorKind::PermissionDenied, "no")
        );
        assert_eq!(
            parse_fs_reply(b"").unwrap_err(),
            Error::new(ErrorKind::Io, "sandbox helper exited without a reply")
        );
        assert_eq!(
            parse_fs_reply(&[0, 0, 0, 9, 0xa0]).unwrap_err(),
            Error::new(
                ErrorKind::Io,
                "sandbox helper sent a bad reply: the frame length does not match"
            )
        );
    }

    #[test]
    fn exec_status() {
        assert_eq!(parse_exec_status(b""), Ok(()));
        let not_found = Error::new(ErrorKind::NotFound, "No such file or directory");
        assert_eq!(parse_exec_status(&to_cbor(&not_found)), Err(not_found));
        assert_eq!(parse_exec_status(b"\xff").unwrap_err().kind, ErrorKind::Io);
    }
}
