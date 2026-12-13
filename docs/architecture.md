# happy-supervisor architecture

The `happy-supervisor` package has a library (`src/lib.rs`) and a binary (`src/main.rs`).
The library is what the binary runs (feature `node`, the default), and what a Rust control plane
depends on for its side of the link (feature `control-plane` alone: `protocol`, `wire`, `link`,
`ws`, `server`; api.md, Control-plane library). The in-process test control plane is `testing`,
behind the `testing` feature.

Targets: `x86_64`/`aarch64` × `linux` (gnu), `apple-darwin`, `pc-windows-msvc`.

On an installed node the service runs `happy-supervisor-boot` (`boot/`, a package of its own;
boot.md), which starts this binary from a build verified against the release key, restarts it,
and replaces it with another version when the control plane asks.

## Data flow

```
control plane ──wss── client ── link::Session ──► dispatch ──► exec      ──► sandbox::prepare ─► helper (child)
                                   ▲  (queue, acks,        ├─► files     ──► raw: fs::perform in-process
                                   │   dedup, resume)      │               └► sandboxed: helper (child) runs fs::perform
                                   │                       ├─► watch     ──► notify + ResolvedPolicy filter
                                   │                       └─► node_info
                                   └──── Outbox (send handle) ◄── exec / watch / replies
```

## Core types and where they live

| Type | Module | Owner |
|---|---|---|
| Link frame bodies (`hello`, `welcome`, `msg`, `part`, `ack`, `bye`), every message kind's body type (commands, replies, events), `Access`, `Policy` wire shape, `NodeInfo`, the proxy types (`ProxySpec`, `ProxyToken`, `HostPattern`, `StreamId`, `ProxyMessage` and its bodies) | `protocol` | scaffold, frozen |
| Frame layout (`frame`/`split`: 16-byte ID prefix, then the body, 1 MiB bound), the key registry, `to_cbor`/`from_cbor` (compact) and `to_value`/`from_value`, the dynamic body `Value` | `wire` | scaffold |
| `ws::dial` (the client upgrade over `wss://`, `ws://` or `unix:`: bearer token, subprotocol, permessage-deflate offer, platform roots), `ws::upgrade` (the server side: subprotocol and permessage-deflate checked and answered), `ws::Socket` (one frame written at a time while reading, over yawc), `ws::options` | `ws` | scaffold |
| `Error { kind: ErrorKind, message }`, `ErrorKind` ↔ `kind` string table | `error` | scaffold |
| `Policy` (`RuleSet` read and write, `Network::{Host, Isolated}`; validated when built or parsed), `ResolvedPolicy` (entries resolved, state dir denied, `can_read`/`can_write`, `layers()` by depth, `allow_read_file` for the CA bundle), `host_allowed`, `resolve_path`, `Confinement::{Raw, Sandboxed(ResolvedPolicy)}` | `policy` | scaffold |
| `Job { policy: ResolvedPolicy, op: JobOp }`, `JobOp::{Exec, Fs}`, the length-prefixed job framing on the helper's stdin, the exec status pipe, `helper::main` | `helper` | scaffold |
| `sandbox::prepare(&Plan, &Job) -> Result<Prepared>` (`Plan { policy, net, exe }`; `Prepared { command, placeholders, netns, binds }`), `sandbox::probe() -> SandboxInfo`, `sandbox::baseline_read()`, `Placeholders`, `NetnsControl`, `BindReports` | `sandbox/{mod,placeholders,linux,macos,windows}` | `mod` scaffold; backends Linux / macOS / Windows tracks |
| `StateDir` (paths, `private_dir`/`public_dir`, `hidden_dir`, installation ID, credentials load/store, `lock` for one running node; in personal mode one per link under `private/links/<dir>`: `links`, `stage_link`, `commit_link`, `LinkSettings`, `remove_link`) | `state` | transport track |
| `link::Session`: the sans-IO session state machine (lanes with deficit round robin, parts and their reassembly, droppable/retained budgets and drop accounting, UUIDv7 frame IDs assigned as frames are written, kept frames and resend on resume, cursor acks, dedup by frame ID, lost-session detection). `link::lane_of` derives a message's lane. Used unchanged by the node and `testing::ControlPlane`; `Role` is the only difference | `link` | scaffold |
| `Outbox`: the cloneable handle exec, watch and the driver use to send events, commands and replies into the session | `link` | scaffold |
| `enroll::join`, `client::run` (WebSocket, reconnect loop, driving the `Session`), `client::serve_until` (the same driver over accepted sockets, each taking over from the last), `testing::ControlPlane` | `enroll`, `client`, `testing` | transport track |
| `personal::run`/`serve` (personal.md: the control channel on stdin and stdout, `Links::One` by default or `Links::Many` with `--multi-link`, one `client::run_link` per link, each with its own `Node`, `LinkState` and `LinkInfo`, and the connect tokens of `link.token`), `client::run_link` (`run` for one link without stored credentials: `AppAuth` is its endpoint, node ID and a channel of connect tokens, each used for one dial, with `tokenNeeded` sent through `ask`; reports its state) | `personal`, `client` | scaffold |
| `serve::serve_until` (`serve --listen`: the TCP or Unix listener, token check, upgrade; serve.md), `ControlPlaneLink` (a control-plane `Session` over the node's latest accepted or dialed socket: pings, dead connections, commands, events; api.md, Control-plane library), `Controller` (that link over a WebSocket it dials, redialing) | `serve`, `server`, `controller` | scaffold |
| `ExecManager` (processes, timeouts, output logs, `exec.log`, terminals) | `exec`, `process/{unix,windows,pty}` | exec track |
| `fs::perform(&FsRequest) -> Result<FsResponse>`, `fs::handle(FsRequest, Confinement)` | `fs` | files track |
| `WatchManager` | `watch` | files track |
| `Streams`: the node's one stream table for proxy streams and tunnels. A stream is a `Kind` (`Http` with its command, or `Tcp`), an `Outbound` side (window, uncredited bytes, ended) and an `Inbound` side (awaiting a proxy response head, open, ended); one lock, one 1024-stream limit, one 32 MiB budget of uncredited bytes. `Upstream` (implemented by `Outbox`) is where its `proxy.*` and `tcp.*` messages go | `crates/happy-streams` via `streams` | proxy track |
| `NodeCa` (the CA and `public/ca-bundle.pem`; `ephemeral` keeps a personal link's in memory), `ProxyManager` (what every command proxy shares: streams, CA, resolver, the `net.denied` sink; `on_event`, `session_lost`), `egress::start` → `CommandProxy` (one command's HTTP and SOCKS5 proxies in `http`, `socks5`, its decisions and environment; proxy.md), `address` (the internal-address filter) | `proxy/*` | proxy track |
| `TunnelManager` (`open` for `tcp.open`, `on_event`, `session_lost`): one task per tunnel moving bytes between its socket (loopback, or a host its `egress` allows, decided by `proxy::egress::decide` like an isolated command's proxy) and its stream | `tunnel` | proxy track |
| `connect::main` (`happy-supervisor __connect <host> <port>`, the SSH `ProxyCommand` of an isolated command: one connection through the SOCKS5 proxy in `ALL_PROXY`, over stdio) | `connect` | Linux track |
| `Identity` (the supervisor's user, whether it is root, the `Workload` user every raw and sandboxed command and file operation runs as, and `System`, the account of system access read from `private/system`; `Workload::apply` makes a child that user), NodeInfo `identity` | `identity` | scaffold |
| `boot` (the channel to happy-supervisor-boot when it started `run`, boot.md: `attach` reads its status from stdin, `status` for NodeInfo `boot`, `statuses` for `node.boot`, `upgrade` and `connected` write to stdout, `closed` when stdin ends, and on Linux `pid` for the cgroup handoff) | `boot` | scaffold |
| `system_account` (Linux: `remove` takes away `happy-system`, the account 0.2.12 and earlier ran system access as, with its processes, home, npm prefix, profile script and `cron.deny` and `at.deny` lines, when system access moves to root: `identity::enable_system`, and `identity::upgrade_system` as the service starts) | `system_account` | scaffold |
| `node_info::collect(installation_id, name, &SandboxInfo, &Identity) -> NodeInfo` | `node_info/*` | node-info track |
| `node_info::Monitor` (`node.monitor`: `sample() -> SystemMonitorSample`, from a sampler thread the first request starts and 60 s without one stops) | `node_info/monitor` | node-info track |
| `Node`, `dispatch(&Node, kind, body) -> Option<Result<Value>>`: a reply for every command kind, `None` for a `proxy.*` or `tcp.*` stream message | `dispatch` | scaffold wires kinds to the functions above |

`dispatch` is the command boundary. It parses bodies into the `protocol` types, which validate
IDs, argv, absolute paths, policies and log limits as they parse. It turns `access` into a
`Confinement` once: `raw` stays raw, and `sandboxed` replies `sandbox_unavailable` unless the
probed `SandboxInfo` is available, then resolves the policy with `private/` as the hidden path.
For an `exec.start` with `proxy` or an isolated policy it starts the command proxy (proxy.md),
grants a sandboxed command read access to the CA bundle, and hands the `CommandProxy` to
`ExecManager::start`, which builds the sandbox's `NetPlan` from it and holds it until the command
exits. Code behind it trusts those types and does not validate them again.

## The sandbox helper

Every sandboxed operation, command or file, runs in a fresh child: the supervisor's own binary
invoked as `happy-supervisor __sandbox`. The child reads one job from stdin as a 4-byte
big-endian length followed by that many bytes of CBOR, the same encoding as the link. It reads the job with unbuffered reads, so
nothing past the job is consumed. Then:

* Linux: the parent spawned it as `bwrap <namespaces> <mounts> -- <exe> __sandbox`, and the helper
  calls `sandbox::enter(&job.policy)` on itself: in an isolated exec, or one whose binds seccomp
  refuses, it forks a parent that bridges the proxy sockets, serves `tcp.open`, and answers the
  command's binds, then the child installs seccomp. The binds go to a seccomp user notification
  whose listener the child hands to the parent; the parent refuses each one and reports its
  address to the node over a socket pair, which `exec` turns into `net.bindDenied`
  (sandbox/linux/binds.rs). The parent is not dumpable from before the fork, so the command,
  as the same user, can neither read its memory nor take its descriptors. It is a fresh
  single-threaded process, so it may allocate freely.
* macOS: the parent spawned it as `/usr/bin/sandbox-exec -p <profile> <exe> __sandbox`, so it is
  already confined.
* Windows: the helper is a broker, as the supervisor's account in the exec's Job Object. It
  leases an account from the pool for the policy's network mode and `localBind`, adds the ACEs
  the policy needs for that account's group, and starts `<exe> __sandbox runner` as that
  account (CreateProcessWithLogonW). The runner restricts its own token and starts the command,
  or performs the file operation impersonating it. When the runner exits the broker revokes the
  ACEs. The status pipe's handle arrives in a preamble on stdin (`HSS1`) instead of as fd 3.
  `install-sandbox` creates the accounts, groups and firewall filters once.
* Then `JobOp::Exec` execs the command (`execve`, so the PID stays the same and the rest of stdin
  belongs to the command). The parent passes the write end of a pipe as the helper's fd 3. If
  confinement or the exec fails, the helper writes the `Error` as CBOR there and exits 127. A
  successful exec closes it (close-on-exec) with nothing written, so the parent learns whether
  the command started before it replies to `exec.start`. `JobOp::Fs` runs `fs::perform` and
  writes one frame, `{"ok": FsResponse}` or `{"err": Error}` as length-prefixed CBOR, to stdout,
  then exits 0.
* A job that cannot be read exits 125.

The parent resolves the policy and sends the `ResolvedPolicy` in the job, so the parent's view
(the macOS profile, watch filtering) and the helper's rules come from the same resolved
entries.

Raw operations never use the helper, unless the node has a workload user. Raw file commands
run `fs::perform` in-process on a blocking thread. Raw commands are spawned directly.

With a workload user (`identity`, policy.md), `Workload::apply` adds a `pre_exec` step to every
child the node spawns for its work: `setgroups`, `setgid`, `setuid`, then `chdir` to the
command's `cwd` (or `/` for a helper), so the OS checks the working directory as that user. On
macOS a command, raw or sandboxed, then starts as `<exe> __sandbox user-domain <program> <arg0>
<args>` (`identity::command`), which moves into that user's launchd domain and execs it. The
lookup is an XPC call, so it runs there, after exec, and never between fork and exec. A
raw file command then runs as `<exe> __sandbox fs`: the helper reads one `FsRequest`, framed
like a job, performs it unconfined as that user, and replies like a file job.

The job travels on stdin, never in argv or the environment, so other users cannot see
the command's environment in `ps`.

## Watching

Watches are not confined by an OS sandbox. A watch lives as long as the control plane wants,
and an OS sandbox would cost a long-lived sandboxed process per watch. Watching shows
only names and kinds of changes, never contents, so filtering them is enough: a sandboxed watch
keeps the `ResolvedPolicy` its `access` resolved to, the same canonical grants a helper would
get, and reports a change only when `can_read` allows its path. notify watches the canonical
root and does not follow symlinks, so every path the OS reports is canonical and `can_read`
applies to it directly. The state directory is never readable, so it is never reported.

Each watch has an OS half and a reporting half. The OS half is a notify watcher whose handler
runs an `Observer`: it turns each event into `Seen` items (changed paths, the entries of a new
directory, an overflow, the root going away), which needs the filesystem as the watching user
sees it. The items go through a bounded channel to one task that owns the watch's `WatchState`:
the scope (canonical root, the path as given, the filter) and the batch being collected until
its deadline. The task sends through `Outbox`, which turns a full droppable queue into
`overflow`. A full channel also becomes `overflow`.

With a workload user, the OS half runs in `<exe> __sandbox watch`, started as that user like a
raw file helper, for as long as the watch lives. It reads the path from stdin, replies with the
canonical root or an error, then writes one frame of `Seen` per OS event to stdout, and exits
when its stdin closes. The supervisor checks the policy against that root and applies the
filter to what it reports, so the helper needs no policy.

## Stream runtime

`run --network-route` supplies a bounded `tunnel::NetworkRoutes` to the joined node. The same
list provides `NodeInfo.network_routes` and authorizes `TcpTarget::Team` at open time. Only
`TunnelManager` selects a network destination. A personal node clears this list and a listening
node starts with an empty list.

`crates/happy-streams` depends on `happy-transport` and Tokio. Its default build is TCP only.
Supervisor enables `proxy` so the two kinds of streams share a single table and credit budget.
The caller registers the ID synchronously, then supplies an async authorization and dial operation.
`connect` tries only the supplied socket addresses. The target label is for diagnostics.
DNS, egress rules, namespace selection and standalone tunnel allowlists belong to the caller.

Dropping a pending open frees the reservation. Reset and session loss signal the pending dial or
socket pump even during a blocked read or write. A local generation distinguishes a new use of
the same wire ID from a previous task still unwinding. Each pump keeps the stream registered
through both half-closes and the last buffered write. Only the TCP receiver's outstanding bytes
can be returned as credit, preserving the one-window limit even on excess credit.

## The link

`crates/happy-transport` owns the frame and event types, CBOR registry, errors, link,
WebSocket transport and control-plane driver. Supervisor re-exports them under their existing
module paths and enables `node-events` for typed events and their queue accounting. Command
schemas, policy and dispatch stay in Supervisor. Each endpoint owns its own WebSocket dialer.

A standalone tunnel uses the default transport without node events. `Role::Tunnel` adds
`role: "tunnel"` and the application's version to each hello. `Session::ready_tunnel` takes
its own serializable info and empty process and watch lists. The link queues and resends that
actual payload, so size accounting, fragmentation and resume need no rewriting by the client.

`link::Session` holds no sockets and no tasks. It is a state machine fed with events
(`connected`, `frame received`, `disconnected`, `tick(now)`) that returns frames to write and
messages to deliver. `client.rs` owns the WebSocket and the reconnect loop and drives it. This
keeps every protocol rule in one place, testable with literal frames and a fake clock, and lets
the test control plane reuse it rather than reimplementing the protocol.

Each message waits in its lane (api.md, Lanes): one queue per process, watch or stream, one per
other command or reply, and the control lane. `poll_transmit` picks the next frame when it is
called: control frames (`hello`, `welcome`, `ack`, `bye`), then kept frames to resend after a
resume, then the control lane, then the other lanes in deficit round robin with a 64 KiB quantum.
The frame gets its ID then, and a message over 64 KiB goes as consecutive parts. Written data
frames are kept, byte for byte, until an `ack` covers them. Budgets are released part by part as
they are confirmed.

`ws` is the WebSocket, on yawc. Compression is yawc's permessage-deflate with context takeover
at DEFLATE level 2 (zlib-rs, pure Rust), below the link: a `Session` produces and consumes
uncompressed frames. `ws::Socket::next` polls reading and writing together, alternating which
goes first, and reports either a message or that the socket can take the next frame. A driver
writes one frame, then waits for that, and keeps reading meanwhile. A driver that stopped
reading while it wrote would deadlock against a peer doing the same once both socket buffers
fill.

The driver loop is: on connect call `connected`; on each binary message call `receive` (a text
message is `reject`); whenever the socket can take a frame and `poll_transmit` has one, write it;
drain `poll_incoming` to the handlers; sleep until `deadline` and call `tick`; wake on `changed`
(an `Outbox` call); close the socket when `is_closing` and nothing is left to transmit; call
`disconnected` when the socket is gone. On the node, after `Incoming::Opened`, if
`needs_ready()` collect `Node::ready_state` and call `ready`. Every `Incoming::Message` goes to
`dispatch`, and its result, when there is one, to `Outbox::reply`. On `Incoming::Lost` call
`Node::session_lost`. The clock is injected (`link::Clock`), so tests use `link::ManualClock`.

In `client::run` every handler is a task of its own, so a large reply's encoding never holds up
another. The messages of one process, watch or stream wait for the previous one's handler to
finish, so they are handled in delivery order (an `exec.write` reaches stdin in order, a stream's
pieces reach the proxy in order). Other messages start at once. The session outlives
connections; handlers and running commands outlive both. `run_until(state, stop)` is `run` with a
test-controlled stop. With the `testing` feature, `HAPPY_SUPERVISOR_SINGLE_LANE` puts every
message in one lane, to measure what lanes are worth.

## Process lifetime

Every command, raw or sandboxed, is its own process group (Unix, `setsid` in the outer
`Command`'s `pre_exec`, applied before the helper runs) or Job Object with
`KILL_ON_JOB_CLOSE` (Windows). Kill and timeout signal the whole group. When the supervisor exits
normally it kills every running group.

Each command is spawned on the thread that then waits for it and lives until it exits, never on
a pooled thread: bubblewrap's `--die-with-parent` (`PR_SET_PDEATHSIG`) follows the thread that
forked it, so a sandboxed command would be killed when the pool retired that thread.

The supervisor waits for every child it starts. Processes whose parent exits are reparented to
PID 1, which the host's init is, but a container's entry point may be the supervisor itself.
bubblewrap's own init, PID 1 of the sandbox, outlives the bubblewrap the supervisor waits for by a
moment, so every sandboxed command leaves one such orphan. When `run` or `serve` starts as PID 1,
`init::reap_as_pid1` forks before the runtime starts: the parent stays PID 1, reaps every orphan,
passes `SIGTERM`, `SIGINT`, `SIGHUP`, `SIGQUIT`, `SIGUSR1` and `SIGUSR2` on, and exits with the
supervisor's code. The supervisor cannot reap them itself, because a child of one of its threads
that exited is reparented to its main thread too, beside the orphans. With a delegated cgroup,
the supervisor moves that init into its `supervisor` leaf with itself.

`exec.start` `limits` are applied where the tree is made: `setrlimit(RLIMIT_CPU)` in the same
`pre_exec` on Unix (`process::limit`), and the Job Object's limits on Windows
(`process::job_limits`). On Linux, `memoryBytes` and `processes` are a cgroup v2 per command
(`process::cgroups`): at startup the supervisor checks that its own cgroup is delegated to it
alone, moves itself into a `supervisor` leaf and enables `memory` and `pids` for children. A
command's cgroup gets `memory.max` (no swap, `memory.oom.group`) and `pids.max`. A raw command
joins it in `pre_exec`, before it becomes the workload user. A sandboxed one joins through an
inherited `cgroup.procs` descriptor (`--cgroup`), from the helper just before its exec. After the
exit, `memory.events` tells a kill for `memoryBytes` (`memoryLimit`) from any other, and the
cgroup is removed, or retried later while something the command left behind is still in it. A sandboxed Windows command runs in the runner's job, not the broker's,
so its limits travel in the helper job (`JobOp::Exec`) and the broker sets them on the runner's
job, with one more process for the runner. `process::limit_support` is what
NodeInfo reports, and `exec` refuses any limit it lacks before starting anything.

## State directory

Default: Linux `$XDG_STATE_HOME/happy-supervisor` (else `~/.local/state/happy-supervisor`;
`/var/lib/happy-supervisor` when running as root). macOS
`~/Library/Application Support/happy-supervisor`. Windows `%LOCALAPPDATA%\happy-supervisor`.
`--state-dir` overrides it. Created `0700`, or `0755` with a workload user, who reads
`public/`. Two parts:

* `private/` (`0700`): `installation-id`, `credentials.json` (`0600`), `workload-user` if an
  installer wrote one, and the proxy CA's key
  `proxy-ca.key` (`0600`) and certificate `proxy-ca.crt`. It is the `hidden` path of every job: no sandboxed operation can read
  or write it, whatever its policy grants.
* `public/`: `ca-bundle.pem`, rewritten at each start (proxy.md). Sandboxed commands with a
  `proxy` get read access to that one file.

In personal mode (personal.md) the state directory is the app's: by default one per process and
so one per control plane, since a process holds one link unless started with `--multi-link`.
Each link has its own
`private/links/<dir>/` (`link.json` with its endpoint, node ID and name; `net/`) and
`public/links/<dir>/ca-bundle.pem`. Nothing there is secret: a personal link stores no
credentials (its connect tokens come from the app for each dial) and its proxy CA lives in
memory. The installation ID stays at `private/installation-id`, and the hidden path of every job
is all of `private/`. Each link is a `Node` of its own, with its own `Session`, `ExecManager`,
`WatchManager`, `ProxyManager` and `TunnelManager`, so one control plane never sees another's
processes, watches, streams or tunnels.

## Testing

`happy_supervisor::testing::ControlPlane` (feature `testing`) is an in-process axum server
implementing api.md's join endpoint and the connect endpoint (yawc's axum upgrade), speaking the
link protocol through
the same `link::Session` the node uses, for one node at a time. It issues single-use join tokens,
records joins, and exposes `command(kind, body) -> Result<Value>`, `send_proxy`, and a stream of
events (`proxy.*` included). `Options` sets its `resumeWindowMs`, and can make it decline compression, which the node
refuses. For network tests it can drop the connection, stall acks, forget a session (so
the next `welcome` is `resumed: false`), revoke the node (`bye` with `revoked`, then `401`), and
change `resumeWindowMs`. It counts the frames each way, their bytes as frames, and the bytes its
WebSocket connections carried over TCP, so tests can report compression against raw frame sizes.
It records the extensions offered and accepted, and the replies that answered no waiting command,
which would mean a command ran twice.
`happy_supervisor::testkit` (same feature) writes CBOR values as JSON literals, `h'…'` for bytes.

`tests/e2e.rs` runs the real binary: `happy-supervisor join` against the control plane, then
`happy-supervisor run` as a child process, and drives it over the link. Other integration tests
use the library in-process. They run on Linux and macOS natively.

An in-process test runs as the test harness, not as `happy-supervisor`, so before any sandboxed
operation it calls `helper::set_exe(env!("CARGO_BIN_EXE_happy-supervisor").into())` to point the
helper at the real binary.

## Personal inference streams

The `happy-inference` crate is a node dependency only. Its personal adapters consume one
bounded request over a Tokio duplex stream. `happy-streams` drives both directions and the
handler in a single task, so reset or session loss drops all three together. No standalone
tunnel or shared transport crate depends on the adapters. See personal.md and tunnels.md.
