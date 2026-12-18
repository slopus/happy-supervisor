use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use happy_supervisor::client::{self, RunExit};
use happy_supervisor::identity::{self, Identity};
use happy_supervisor::state::{StateDir, SystemAccess};
use happy_supervisor::{Error, ErrorKind, enroll, helper, node_info, personal, sandbox, serve};

/// The argument that makes this binary an isolated command's SSH `ProxyCommand` (proxy.md).
const CONNECT_ARG: &str = "__connect";

#[derive(Parser)]
#[command(
    version,
    about = "Runs commands and file operations for a trusted control plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Exchange a join token for node credentials.
    Join {
        /// The full join endpoint the control plane handed out with the token.
        #[arg(long)]
        url: String,
        /// A file holding the single-use join token, or `-` for one line of stdin. Without it, the
        /// token comes from `HAPPY_JOIN_TOKEN`. It is never an argument, which `ps` would show.
        #[arg(long)]
        token_file: Option<String>,
        /// The node name. Defaults to the hostname.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// As for `run`.
        #[arg(long)]
        workload_user: Option<String>,
    },
    /// Connect to the control plane and serve it until revoked or interrupted.
    Run {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Run every command, file operation and watch as this user (Unix, supervisor running
        /// as root). Overrides `private/workload-user` in the state directory. Required on Linux
        /// when the supervisor runs as root.
        #[arg(long)]
        workload_user: Option<String>,
    },
    /// Listen for a control plane instead of dialing one (docs/serve.md). Prints
    /// `listening <addr>` once connections are accepted.
    Serve {
        /// `IP:PORT` (port 0 picks one) or `unix:PATH`.
        #[arg(long)]
        listen: String,
        /// A file holding the token clients must present, or `-` for one line of stdin.
        #[arg(long)]
        token_file: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// As for `run`.
        #[arg(long)]
        workload_user: Option<String>,
    },
    /// Run inside an app, as its user, linked to one control plane (docs/personal.md). The app
    /// drives it with JSON lines on stdin and stdout; it exits when stdin ends.
    Personal {
        /// The supervisor's own folder in the app's data folder, one per process.
        #[arg(long)]
        state_dir: PathBuf,
        /// Hold any number of links in this process. Without it, one: an app runs one
        /// supervisor per control plane, each with its own state folder.
        #[arg(long)]
        multi_link: bool,
    },
    /// Create the Windows sandbox's accounts and firewall filters. Run once, as an
    /// administrator, as the account that runs the supervisor.
    #[cfg(windows)]
    InstallSandbox(sandbox::windows::InstallArgs),
    /// Enable, disable or show system access, `{"mode": "system"}`: commands and file operations
    /// as the account that installs system-wide software (docs/policy.md, System access).
    /// Enabling and disabling need root.
    System {
        #[command(subcommand)]
        action: SystemAction,
    },
    /// The macOS screen worker (docs/screens.md, The host): run by launchd from
    /// `Happy Supervisor.app` in the system account's GUI session, it dials the service at
    /// `--socket` and runs its screen streams. Without `--socket` it only asks for the
    /// permissions, with their window.
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    ScreenAgent {
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print the worker protocol this binary speaks, and exit.
        #[arg(long)]
        protocol: bool,
    },
    /// Install `Happy Supervisor.app`, the bundle the macOS screen worker runs from, around a
    /// copy of this binary (docs/install.md).
    #[cfg(target_os = "macos")]
    ScreenBundle {
        /// Where to put it.
        #[arg(long, default_value = happy_supervisor::screen::worker::BUNDLE)]
        dest: PathBuf,
    },
    /// Print this node's NodeInfo as JSON.
    Info {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// As for `run`.
        #[arg(long)]
        workload_user: Option<String>,
    },
}

#[derive(Subcommand)]
enum SystemAction {
    /// Run system access as `--user`, else on Linux as root, and on macOS as Homebrew's owner
    /// (root without Homebrew). As root, system commands may do anything, reading this node's
    /// credentials too. Enabling it as root on Linux removes `happy-system`, the account 0.2.12
    /// and earlier ran it as.
    Enable {
        #[arg(long)]
        user: Option<String>,
        /// A directory to put first in system commands' `PATH`; repeatable.
        #[arg(long)]
        path: Vec<String>,
        #[command(flatten)]
        state: ServiceState,
    },
    /// Refuse system access from the next request on.
    Disable(ServiceState),
    /// Print the account system access runs as, or that it is disabled.
    Status(ServiceState),
}

#[derive(clap::Args)]
struct ServiceState {
    /// The service's state directory, which the installers pass to `run`.
    #[arg(long)]
    state_dir: PathBuf,
}

fn main() -> ExitCode {
    // The helper must start before any runtime or thread exists (docs/architecture.md).
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == helper::HELPER_ARG)
    {
        helper::main();
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == CONNECT_ARG)
    {
        return happy_supervisor::connect::main(std::env::args().skip(2));
    }
    // The bundle opened by a person (Finder, `open`): ask for the permissions.
    #[cfg(target_os = "macos")]
    if std::env::args_os().len() == 1
        && std::env::current_exe()
            .is_ok_and(|exe| exe.to_string_lossy().contains(".app/Contents/MacOS/"))
    {
        return screen_agent(None);
    }
    let cli = Cli::parse();
    #[cfg(target_os = "macos")]
    if let Command::ScreenAgent { socket, protocol } = &cli.command {
        if *protocol {
            println!("{}", happy_supervisor::screen::worker::PROTOCOL);
            return ExitCode::SUCCESS;
        }
        return screen_agent(socket.clone());
    }
    // Before the runtime starts any thread: forking is safe only while there is one.
    #[cfg(unix)]
    if matches!(
        cli.command,
        Command::Run { .. } | Command::Serve { .. } | Command::Personal { .. }
    ) {
        happy_supervisor::init::reap_as_pid1();
    }
    #[cfg(windows)]
    if let Command::InstallSandbox(args) = cli.command {
        return sandbox::windows::install_main(args);
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("happy-supervisor: cannot start the runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli.command)) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("happy-supervisor: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The screen worker: the event loop of AppKit (for the permissions window) on the main thread,
/// the worker's calls on a runtime beside it. Exits when the worker is done.
#[cfg(target_os = "macos")]
fn screen_agent(socket: Option<PathBuf>) -> ExitCode {
    use happy_supervisor::screen::{permissions, worker};
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let Some(mtm) = objc2::MainThreadMarker::new() else {
        eprintln!("happy-supervisor: the screen worker must start on the main thread");
        return ExitCode::FAILURE;
    };
    if let Some(socket) = socket {
        let spawned = std::thread::Builder::new()
            .name("screen-worker".to_owned())
            .spawn(move || {
                let code = match tokio::runtime::Runtime::new() {
                    Ok(runtime) => match runtime.block_on(worker::serve(socket)) {
                        Ok(()) => 0,
                        Err(err) => {
                            eprintln!("happy-supervisor: {err}");
                            1
                        }
                    },
                    Err(err) => {
                        eprintln!("happy-supervisor: cannot start the runtime: {err}");
                        1
                    }
                };
                std::process::exit(code);
            });
        if let Err(err) = spawned {
            eprintln!("happy-supervisor: cannot start the worker: {err}");
            return ExitCode::FAILURE;
        }
    }
    permissions::run_main_thread(mtm, true)
}

/// Opens the state directory and checks, before anything else runs, that the supervisor may
/// run its work as the user it would (identity.rs). Then, before it starts any process, takes
/// over a cgroup delegated to it for the limits (process/cgroups.rs).
fn open_state(
    dir: Option<PathBuf>,
    workload_user: Option<String>,
) -> happy_supervisor::Result<StateDir> {
    let state = StateDir::open(dir)?.with_workload_user(workload_user);
    Identity::resolve(state.workload_user()?.as_deref())?;
    happy_supervisor::init_limits();
    Ok(state)
}

/// What `system enable` and `system status` say of enabled system access.
fn enabled(access: &SystemAccess) -> String {
    match access.user.as_str() {
        "root" => "system access enabled: it runs as root, so system commands may do anything, \
                   reading this node's credentials too"
            .to_owned(),
        user => format!("system access enabled: it runs as {user}"),
    }
}

/// The join token, from `--token-file` or else `HAPPY_JOIN_TOKEN`.
fn join_token(file: Option<&str>) -> happy_supervisor::Result<String> {
    if let Some(file) = file {
        return serve::read_token(file);
    }
    match std::env::var("HAPPY_JOIN_TOKEN") {
        Ok(token) if !token.is_empty() => Ok(token),
        _ => Err(Error::invalid_params(
            "join needs the join token in HAPPY_JOIN_TOKEN, or --token-file (- for stdin)",
        )),
    }
}

async fn run(command: Command) -> happy_supervisor::Result<ExitCode> {
    match command {
        Command::Join {
            url,
            token_file,
            name,
            state_dir,
            workload_user,
        } => {
            let token = join_token(token_file.as_deref())?;
            let state = open_state(state_dir, workload_user)?;
            let credentials = enroll::join(&url, &token, name, &state).await?;
            println!(
                "joined as {}, endpoint {}",
                credentials.node_id, credentials.endpoint
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Run {
            state_dir,
            workload_user,
        } => match client::run({
            // Before the state opens: with boot, its cgroup handoff needs to know (boot.md).
            happy_supervisor::boot::attach();
            let state = open_state(state_dir, workload_user)?;
            // An automatic update moves system access from `happy-system` to root.
            match identity::upgrade_system(&state) {
                Ok(Some(_)) => tracing::info!("system access moved from happy-system to root"),
                Ok(None) => {}
                Err(err) => tracing::warn!("system access was not moved to root: {err}"),
            }
            state
        })
        .await?
        {
            RunExit::Revoked => {
                eprintln!("happy-supervisor: the control plane revoked this node's credential");
                Ok(ExitCode::from(3))
            }
            RunExit::Interrupted => Ok(ExitCode::SUCCESS),
        },
        Command::Serve {
            listen,
            token_file,
            state_dir,
            workload_user,
        } => {
            let listen = listen.parse()?;
            let token = serve::read_token(&token_file)?;
            let state = open_state(state_dir, workload_user)?;
            let listening = |addr: String| {
                use std::io::Write as _;
                println!("listening {addr}");
                let _ = std::io::stdout().flush();
            };
            serve::serve_until(state, listen, token, listening, client::shutdown_signal()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Personal {
            state_dir,
            multi_link,
        } => {
            let state = open_state(Some(state_dir), None)?;
            let links = match multi_link {
                true => personal::Links::Many,
                false => personal::Links::One,
            };
            personal::run(state, links, client::shutdown_signal()).await?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(windows)]
        Command::InstallSandbox(_) => unreachable!("handled before the runtime starts"),
        #[cfg(target_os = "macos")]
        Command::ScreenAgent { .. } => unreachable!("handled before the runtime starts"),
        #[cfg(target_os = "macos")]
        Command::ScreenBundle { dest } => {
            let exe =
                std::env::current_exe().map_err(|e| Error::new(ErrorKind::Io, e.to_string()))?;
            happy_supervisor::screen::bundle::install(&exe, &dest)?;
            println!("installed {}", dest.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::System { action } => {
            let (SystemAction::Enable { state, .. }
            | SystemAction::Disable(state)
            | SystemAction::Status(state)) = &action;
            let state = StateDir::existing(state.state_dir.clone())?;
            match action {
                SystemAction::Enable { user, path, .. } => {
                    let access = identity::enable_system(&state, user, path)?;
                    println!("{}", enabled(&access));
                }
                SystemAction::Disable(_) => {
                    identity::disable_system(&state)?;
                    println!("system access disabled");
                }
                SystemAction::Status(_) => match state.system()? {
                    Some(access) => println!("{}", enabled(&access)),
                    None => println!("system access disabled"),
                },
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Info {
            state_dir,
            workload_user,
        } => {
            let state = open_state(state_dir, workload_user)?;
            let info = tokio::task::spawn_blocking(move || {
                let installation_id = state.installation_id()?;
                let name = state.credentials()?.map(|c| c.name);
                let sandbox = sandbox::probe();
                let identity = Identity::open(&state)?;
                Ok::<_, Error>(node_info::collect(
                    &installation_id,
                    name.as_deref(),
                    &sandbox,
                    &identity,
                ))
            })
            .await
            .map_err(|err| Error::new(ErrorKind::Io, err.to_string()))??;
            println!(
                "{}",
                serde_json::to_string_pretty(&info).expect("NodeInfo serializes")
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}
