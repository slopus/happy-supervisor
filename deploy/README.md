# Releases

A release is five supervisor binaries and five happy-supervisor-boot binaries (docs/boot.md),
`SHA256SUMS` over exactly the binaries it has, its minisign signature, and the installers,
served at `https://get.happy.engineering`:

```
https://get.happy.engineering/install.sh             the installer for Linux and macOS
https://get.happy.engineering/install.ps1            the installer for Windows
https://get.happy.engineering/releases/latest        the latest version, one line
https://get.happy.engineering/releases/<version>/    happy-supervisor-{linux-x86_64,linux-aarch64,
                                                     macos-aarch64,macos-x86_64,windows-x86_64.exe},
                                                     happy-supervisor-boot-{the same five},
                                                     SHA256SUMS, SHA256SUMS.minisig
```

Versions are immutable: `publish.sh` never writes over an existing `releases/<version>/`, so every
release needs a new version. The installers check `SHA256SUMS` against the release key (minisign
key ID `349DDAD36F92423A`, public `RWQ6QpJv09qdNGB9/hp7j8OjguWGLTtuvAO/d34LiFGJPzFtF2bkY1Lr`,
embedded in both) and the binary against `SHA256SUMS` before they write anything. The secret
half lives only in Secret Manager secret `happy-supervisor-signing-key`.

| File | What it is |
|---|---|
| `VERSION` | The next release's version, one line. A change to it on `main` starts a release. |
| `install.sh`, `install.ps1` | The installers (below). |
| `test_install.py` | `install.sh` in a scratch filesystem: `python3 -m unittest discover -s deploy -p 'test_*.py'`. CI runs it with shellcheck. |
| `publish.sh` | Signs a staged release and publishes it (the publish trigger runs a byte copy). |
| `../.github/workflows/release.yml` | Tests, builds and stages a release, then makes it a GitHub Release. |

## The installers

The control plane hands out the install command with three variables:

| Variable | |
|---|---|
| `HAPPY_JOIN_URL` | The full join endpoint, as `join --url` takes it. |
| `HAPPY_JOIN_TOKEN` | The single-use join token. |
| `HAPPY_NODE_NAME` | Optional: the node's name (`join --name`). Defaults to the hostname. |

```
curl -fsSL https://get.happy.engineering/install.sh | sudo HAPPY_JOIN_URL=… HAPPY_JOIN_TOKEN=… sh
$env:HAPPY_JOIN_URL='…'; $env:HAPPY_JOIN_TOKEN='…'; irm https://get.happy.engineering/install.ps1 | iex
```

* **Linux and macOS with sudo** (a system install): the service runs as root with
  `--workload-user happy-workload`, and the installer creates that user. On Linux it installs
  bubblewrap when it is missing, and the AppArmor profile where AppArmor restricts user
  namespaces (Ubuntu 23.10 and later), or refuses and says why. The service is a systemd unit or
  a LaunchDaemon. NodeInfo reports `root: true, workloadUser: "happy-workload"`.
* **Linux and macOS without sudo** (a user install): a systemd user unit (with lingering) or a
  LaunchAgent, running as the user who installed it, with no workload user. On Linux it refuses
  when bubblewrap is missing, which it cannot install. NodeInfo reports `root: false,
  workloadUser: null`.
* **Windows**, in an elevated PowerShell signed in as the user it runs as: a scheduled task that
  runs boot, and boot the supervisor, as that user at logon, not elevated and without a console
  window. The sandbox needs no setup (docs/policy.md, Windows). The administrator is for writing
  `%ProgramFiles%`.

On every platform the service is happy-supervisor-boot (docs/boot.md). It runs the supervisor and
changes its version when the control plane asks (api.md, `node.upgrade`). The installers download
both binaries of the release for the computer, `happy-supervisor-boot-<os>-<arch>` and
`happy-supervisor-<os>-<arch>`, and check both against the signed `SHA256SUMS`. They install boot,
then hand it the downloaded files with `happy-supervisor-boot install --version <v> --from <dir>`:
boot checks them again against the keys compiled into it and stores the supervisor in its boot
directory as the current version. Nothing is downloaded at the first start.

| | Boot | Boot directory | `happy-supervisor` |
|---|---|---|---|
| System install | `/usr/local/bin/happy-supervisor-boot` | `/usr/local/lib/happy-supervisor` | `/usr/local/bin/happy-supervisor` |
| User install | `~/.local/bin/happy-supervisor-boot` | `~/.local/lib/happy-supervisor` | `~/.local/bin/happy-supervisor` |
| Windows | `%ProgramFiles%\Happy\happy-supervisor-boot.exe` | `%ProgramData%\happy-supervisor\boot` | `%ProgramFiles%\Happy\happy-supervisor.cmd` |

`happy-supervisor` is a script that runs `happy-supervisor-boot exec`, so the commands below run
the version the service runs, and boot verifies it first. On Windows only SYSTEM, Administrators
and the installing user may change the boot directory; everyone else may read it. A release
without boot cannot be installed this way.

A sudo install of `install.sh` also enables system access (docs/policy.md, System access): the
control plane may run chosen commands, each reviewed, as root on Linux, which may do anything
(`apt-get install` and `remove`, adding repositories, vendor install scripts, `/usr/local`) and
read the node's credentials too, and as Homebrew's owner on macOS (root without Homebrew), for
`brew install` and `npm install -g`, since `brew` refuses root. NodeInfo then reports `identity.system`. When `system enable` refuses, it says why and
the install goes on without it; `--system` makes that refusal fail the install, and
`--no-system` (`sh -s -- --no-system`) leaves system access off. A sudo upgrade enables it too,
unless `--no-system`, and on Linux moves a computer that 0.2.12 set up with `happy-system` to root,
removing that account. An install without sudo, and Windows, cannot have it.
`sudo happy-supervisor system enable|disable --state-dir <dir>` changes it later, with the
service's state directory: `/var/lib/happy-supervisor` on Linux,
`"/Library/Application Support/happy-supervisor"` on macOS.

Run again without `HAPPY_JOIN_TOKEN` to upgrade a joined computer in place. That also moves a
computer installed before boot onto it: the service (on Windows the scheduled task) is rewritten
to run boot, and the old binary is replaced by the script. `install.sh --uninstall` (or
`$env:HAPPY_UNINSTALL='1'`) removes it, with boot and its directory. `HAPPY_SUPERVISOR_VERSION`
pins a release and `HAPPY_INSTALL_BASE` serves releases from elsewhere.

On Linux and macOS, run `install.sh` with a fresh join URL and token in the same install scope
to switch links without uninstalling. The installer asks for confirmation on the terminal, even
when piped into `sh`. See [the re-link contract](../docs/install.md#re-linking-on-linux-and-macos)
for headless callers.

## Releasing

Push a change to `VERSION` to `main`. `.github/workflows/release.yml` then:

1. refuses a version that is already served or released (versions are immutable);
2. runs the whole suite, `ci.yml`, on Linux x86_64 and aarch64, macOS aarch64 and x86_64, and
   Windows;
3. builds each platform's supervisor and boot on its own OS and architecture, with
   `HAPPY_SUPERVISOR_VERSION` set so nodes report it (Linux: static musl through
   `cargo-zigbuild`), and starts them there (`info`, `--version`);
4. writes `SHA256SUMS` over exactly the ten and a build provenance attestation for them;
5. stages the release, the installers, `VERSION` and the attestation (`attestation.sigstore.json`)
   at `gs://happy-supervisor-staging-<project number>/<commit>/<run id>-<attempt>/`,
   `SHA256SUMS` last;
6. once the publish trigger serves the signed `SHA256SUMS`, checks it is this run's list under the
   release key and creates GitHub Release `v<version>` with the same files.

The publish trigger signs and publishes it with no approval. A project owner later moves `latest`
with the promote trigger: publishing a version never changes what a new install gets.

### Google Cloud

Held in happy-terraform:

* Workload Identity pool `github`, provider `happy-supervisor`: GitHub's OIDC tokens for this
  repository (`repository_id` and `repository_owner_id`), push events to `refs/heads/main`, from
  `.github/workflows/release.yml` on `main` only.
* Service account `happy-supervisor-github`, impersonable only through that provider, allowed to
  create objects in the staging bucket and nothing else (no read, no replace).
* Trigger `happy-supervisor-publish`, no approval, run by `happy-supervisor-publish`, the
  only identity that may read secret `happy-supervisor-signing-key`. A Pub/Sub notification of the
  staging bucket starts it when a `<commit>/<run id>-<attempt>/SHA256SUMS` arrives. Its steps are
  inline and run none of the repository's code: copy that prefix; check that the ten binaries
  (five supervisors, five boots) match `SHA256SUMS` and that the attestation names each of
  them, this repository's `release.yml` on `refs/heads/main` and that commit; then run the byte copy of `publish.sh`
  without `--latest`, with `RELEASE_BUCKET=<the bucket behind get.happy.engineering>`,
  `MINISIGN_PUBLIC_KEY=RWQ6QpJv09qdNGB9/hp7j8OjguWGLTtuvAO/d34LiFGJPzFtF2bkY1Lr` and
  `MINISIGN_SECRET_KEY_B64` from the secret.
* Trigger `happy-supervisor-promote`, started by publishing the version to its topic (project
  owners only), no approval: checks the served release against the release key, then copies its
  installers from `releases/<version>/` to the root and points `releases/latest` at it.

## Hosting

* The releases bucket, publicly readable, served at `https://get.happy.engineering` (and
  `https://get.happy-clusters.com`); only `happy-supervisor-publish` writes it.
* The staging bucket `happy-supervisor-staging-<project number>`, private, objects deleted after
  30 days.
* The signing key in Secret Manager as `happy-supervisor-signing-key`.

## Release notes

One version names one build. Bump `VERSION` in the commit that releases, and give it a bullet
here in that commit; `test_install.py` fails without one. Changes after a release go under an
**Unreleased** bullet until the next bump. Never reuse a version: `publish.sh` refuses one that
exists. Commits between releases do not bump `VERSION`, since a bump on `main` is what starts a
release; a binary built from them reports `VERSION` only if built as a release, which only the
triggers and `release.yml` do.

* **0.2.0-linux.1.** The first release from this repository. On Windows the sandbox's install
  record is now version 2 (accounts pooled per network profile): run `install.ps1` again, or
  `happy-supervisor install-sandbox` as an administrator, on every Windows node; it deletes the
  version 1 accounts first. A Linux supervisor running as root refuses to start without
  `--workload-user`.
* **0.2.0-linux.2.** Linux enforces `limits.memoryBytes` and `limits.processes` when the
  service's cgroup is delegated to the supervisor, and the installer's unit now says
  `Delegate=yes`. On an existing Linux node, run `install.sh` again, or add `Delegate=yes` to the
  unit's `[Service]` and restart it. A command killed for `memoryBytes` exits with
  `{ "kind": "memoryLimit" }`. `join` no longer takes `--token`: it reads `HAPPY_JOIN_TOKEN` or
  `--token-file` (`-` for stdin), so the token never shows in `ps`.
* **0.2.0-linux.3.** The first published release: the code of 0.2.0-linux.2 (never published),
  now built, tested and released by `release.yml` for all five platforms, so it is the first
  with macOS and Windows binaries and `install.ps1`. It is also a GitHub Release.
* **0.2.0-linux.4.** The first published release, the code of 0.2.0-linux.2 for all five
  platforms (0.2.0-linux.3 never built: release.yml checked the version by grepping the binary).
* **0.2.0-linux.5.** The same code; 0.2.0-linux.4 never built either (its commit lacked the
  check fix it described).
* **0.2.1.** The code of 0.2.0-linux.5, for all five platforms (Linux x86_64 and aarch64, macOS
  aarch64 and x86_64, Windows x86_64), under a version without a platform suffix. Versions from
  here on name one build for every platform.
* **0.2.2.** On the Linux release builds (static musl), isolated commands work again: the proxy
  sockets are opened with `O_PATH`, which musl dropped, so every isolated exec failed with
  "cannot open …/http.sock: No such device or address".
* **0.2.3.** The code of 0.2.2; the release pipeline now publishes without an approval.
* **0.2.4.** A refused bind in a sandboxed command is reported as the event `net.bindDenied`
  (a control plane that does not know it replies `unknown_kind`, which the node ignores). As
  PID 1 (in a container), `run` and `serve` keep an init in front of them that reaps orphans. The
  proxy's 403 says the sandbox blocked the host and that the command needs more access.
* **0.2.6.** A policy may set `filesystem.writeTemp` to let a command write the work user's own
  temp directory, which NodeInfo reports as `identity.tempDir` (macOS: `DARWIN_USER_TEMP_DIR`).
  On macOS, file operations run under isolated policies.
* **0.2.7.** System access: `{ "mode": "system" }` runs a command, file operation or watch
  as the account that installs software (root on Linux, Homebrew's owner on macOS), once an
  administrator runs `sudo happy-supervisor system enable` or installs with `install.sh
  --system`. NodeInfo reports it as `identity.system`.
  On Linux, system access runs as `happy-system`, which `system enable` creates with the npm
  prefix `/opt/happy-system/npm` and which cannot read the node's credentials; root only with
  `--user root`. `system disable` kills its processes, and `install.sh --uninstall` removes it.
  Its `apt-get install <names>` and bare `apt-get update` ask the supervisor, which runs them as
  root, with package names only, for that command's processes while it runs.
* **0.2.8.** `fs.read` takes `beneath`, a directory the path must resolve under through no
  symlink, reading only a regular file, and reports `file`, which a later range passes back to
  fail if the path now opens another or a changed file. Both travel as text, so older control
  planes and nodes ignore them.
* **0.2.9.** Under happy-supervisor-boot (docs/boot.md) the supervisor speaks boot's
  channel on stdin and stdout: `node.upgrade` asks boot for another version, boot's status is
  NodeInfo `boot` and the event `node.boot`, and the end of stdin stops it. On Linux it moves
  boot into a `boot` leaf of the delegated cgroup. Without boot, `node.upgrade` is
  `permission_denied` and nothing else changes.
  Each release also ships `happy-supervisor-boot-<os>-<arch>`, signed in the same `SHA256SUMS`.
* **0.2.10.** The installers download both binaries of the release, happy-supervisor-boot and
  happy-supervisor, check both against the signed `SHA256SUMS`, and install boot as the service
  with the supervisor already in its boot directory as the current version, so the first start
  downloads nothing (`happy-supervisor-boot install --from`). This includes Windows: the
  scheduled task runs boot, and `happy-supervisor.cmd` replaces `happy-supervisor.exe` in
  `%ProgramFiles%\Happy`. Running an installer again moves a computer installed before boot onto
  it, without joining again.
* **0.2.11.** `install.sh` refreshes the package index (`apt-get update`) before it installs
  bubblewrap, so a stale index no longer fails the install with a 404 for a `.deb` the mirror
  has replaced. A repository that fails to refresh does not stop it; pacman syncs and retries
  when its database is stale. When the package manager fails, its own output is shown with the
  reason.
* **0.2.12.** A sudo install enables system access by default, as `--system` did: `apt-get
  install`, `npm install -g` and on macOS `brew install` work through the control plane without
  sudo. A refusal from `system enable` says why and how to enable it later, and the install goes
  on; `--system` makes it fail the install, and `--no-system` leaves system access off. Running
  `install.sh` again with sudo enables it on a computer joined without it. An install without sudo
  says it has none. Windows has none.
* **0.2.13.** On Linux, system access runs as root: any command works, including `apt-get
  remove`, adding repositories, vendor install scripts and writing `/usr/local`, and it can read
  the node's credentials. The `happy-system` account and the supervisor's apt shim are gone. As
  it starts, the service moves a node that 0.2.12 set up with `happy-system` to root and removes
  that account, its npm prefix (and what it installed there), its profile script and its cron and
  at deny lines, so the automatic update moves it; a sudo `install.sh` does the same. macOS keeps
  Homebrew's owner where Homebrew is, since `brew` refuses root. Windows has none.
* **0.2.14.** `node.monitor` answers a live system monitor sample: CPU overall and per core,
  load, frequency and temperature, memory, GPUs, the disks with their I/O rates, the 300 busiest
  processes by name only, and the last 60 samples. The first request starts sampling every 2 s;
  it stops 60 s after the last one. Earlier versions answer it as unsupported. On Linux the
  sandbox allows stream and seqpacket socket pairs without `unixSockets`, so cargo, rustc's
  linker, Node's `spawnSync` and `fork`, and `asyncio.run` work; datagram pairs and
  `socket(AF_UNIX)` stay refused.
* **0.2.15.** On Linux and macOS, `install.sh` can re-link an existing installation after
  confirmation, without uninstalling or losing the existing link if the new join fails. Each
  command is spawned on a thread of its own that waits for it, so on Linux a sandboxed command is
  no longer killed some 10 s after it started, when the thread that spawned it was retired.
  `tcp.open` reaches hosts beyond loopback under an `egress` policy (`rules` and `ports`, as an
  isolated command's network), decided as the isolated command proxy decides; loopback tunnels
  are unchanged. Earlier versions refuse a remote target as invalid params.
* **0.2.16.** With a workload user the state directory is `0755`, not `0711` (`private/` stays
  `0700`), so bubblewrap 0.12 (Debian 13) can hide `private/` and sandboxed commands run there
  again instead of failing with "Can't mkdir parents"; a node widens it at its next start. When
  running processes' memory logs fill the 256 MiB budget, a new process's log is kept in an
  unnamed temp file with the same head and tail instead of `exec.start` replying `too_large`.
* **0.2.17.** Personal mode: `happy-supervisor personal --state-dir <folder>` runs inside an app
  as the signed-in user, linked to one control plane (`--multi-link` for several) and driven by
  JSON lines on stdin and stdout. It does not join and stores no token: the app hands it a connect
  token for each connection, and its proxy CA key lives in memory. It refuses system access and
  `node.update`, and reports NodeInfo `personal` (docs/personal.md). `run` and `serve` are
  unchanged. NodeInfo `defaultEnv` includes `SHELL` on Unix without a workload user. Release
  binaries are built for size, with LTO and no symbols: about half as large (Linux x86_64 13.6 MB
  to 6.6 MB).
* **0.2.19.** macOS: with a workload user, commands run in that user's launchd domain
  (`user/<uid>`) instead of the System domain, so `codesign` finds certificates in keychains the
  user added and agents can sign iOS apps (policy.md, Workload user). 0.2.18 was never
  published: its Windows build failed.
* **0.2.21.** A command's HTTP proxy on a TCP port with a credential route answers a client that
  omits the proxy password, such as Chrome, for direct public addresses: it applies the command's
  network policy, checks that every address it could dial is public unicast (excluding the node
  itself and special-use, documentation and transition ranges), and connects only to those
  checked addresses. Every other passwordless route still gets `407`, including credential hosts
  and any address list with a private address in it; a proxy on a Unix socket, which only the
  sandbox reaches, still needs no password. Earlier versions answered `407` to every passwordless
  connection, so such a browser had no network once the command had an endpoint secret.
  `CONNECT` and absolute-form `http://` requests are parsed and authorized against the one route
  they use, with no second resolution after the check. The proxy matches the destination host,
  not the page that asked: a credential host listed on another command has no effect on a browser
  command (docs/proxy.md). 0.2.20 was never published: a test of this change failed on Windows and
  macOS x86_64, where curl gives no status for a bracketed IPv6 target.
* **0.2.22.** File contents and tunnelled bytes cross the link uncompressed: the reply to
  `fs.read`, and `fs.write`, `proxy.body` and `tcp.data`, in both directions and in each of their
  `part` frames, with RSV1 clear as RFC 7692 lets a sender choose per message. Compressing bytes
  that rarely shrink only cost the sender's CPU, holding a connection to about 85 MB/s on a fast
  core against about 800 MB/s without it, so large reads, writes, proxied bodies and tunnelled
  streams move faster and leave more CPU to everything else sharing the link. Every other message
  stays compressed in the same DEFLATE stream, so commands and process output keep their shared
  context. A control plane needs no change: a receiver inflates only what has RSV1 set (api.md,
  Compression).
* **0.2.23.** On Windows, sandboxed commands run in Windows 11's process container instead of
  local accounts with NTFS permissions and firewall filters: nothing to install, no administrator,
  and `write.default: "deny"` no longer breaks TLS in PowerShell and .NET. It needs Windows 11 24H2
  or later with the October 2026 update; older Windows and Windows Server, where 0.2.22 could
  sandbox, now report the sandbox as unavailable, decided by the version alone and decided again
  at each start. `localhost` is open both ways to a sandboxed
  command (docs/policy.md, Windows, lists every gap). `install-sandbox` is gone, and the accounts,
  groups and filters it created stay as they are, unused. Windows needs no Visual C++
  Redistributable, opens no console window for a command whatever started the supervisor, and a
  stop or a timeout now reaches what a command left running. `defaultEnv` carries what Windows
  programs expect (`PATHEXT`, `PSModulePath`, `ComSpec`, `SystemDrive`, `windir`, `ProgramData`,
  `ProgramFiles`, `ProgramFiles(x86)`, `APPDATA`, `LOCALAPPDATA`), and a `read.default: "deny"`
  policy allows `C:\Program Files\WindowsPowerShell`, without which PowerShell 5.1 reports its own
  commands as missing. On macOS a policy may grant `services: ["simulators"]`, opening
  CoreSimulator for `xcrun simctl` alone, not `xcodebuild test`; it is an escape from the sandbox,
  to be granted only where the command could as well run raw, and NodeInfo `sandbox.services`
  lists what a node accepts (docs/policy.md, Services). On a personal link a connect token now
  authorizes no work: the host app approves it over its own control channel, for the link or for
  one task, and the supervisor keeps live approvals across a restart and kills that link's
  commands, watches and streams when one expires, is denied or is revoked (docs/personal.md,
  Approval; api.md, `personal.access`). Earlier nodes answer that command `unknown_kind`.
