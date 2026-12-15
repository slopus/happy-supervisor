# The sandbox image

**A draft** (2026-12-15). Happy Sandboxes run happy-supervisor baked into the machine's image,
which joins the cluster by itself at its first start (Steve, 2026-12-15: "we are baking
supervisor to the image and once booted it would join server"). Nothing is installed at runtime.
This folder is one way to build that image; the team may build it elsewhere, and the contract
below is what the cluster's sandbox backends (happy-cluster `crates/hc-plugins-sandboxes`:
Namespace, Daytona, E2B) rely on, whoever builds it. Every provider boots this same image; only
how it is registered and started differs (see "Per provider").

| File | What it is |
|---|---|
| `Dockerfile` | Debian 13 with bubblewrap, git and build tools, the `happy-workload` user, and a release's happy-supervisor-boot and happy-supervisor laid out as a sudo `install.sh` lays out a system install. |
| `fetch-release.sh` | Downloads a release while the image builds and checks it as `install.sh` does: `SHA256SUMS` against the release key with minisign, both binaries against `SHA256SUMS`. Boot checks the supervisor again with its compiled keys when it stores it. |
| `happy-sandbox-start` | The boot: joins on the first start, reconnects on every later one. |
| `../test_sandbox_image.py` | Both scripts in a scratch filesystem, with fake downloads, supervisor and boot. |

```
docker build --build-arg HAPPY_SUPERVISOR_VERSION=<version> deploy/sandbox-image
devbox image build deploy/sandbox-image --name happy/sandbox     # on Namespace
```

Without `HAPPY_SUPERVISOR_VERSION` the image takes the version `releases/latest` names; pin one,
so a rebuild is the same image. `HAPPY_INSTALL_BASE` serves releases from elsewhere.

## The boot contract

**What runs at boot.** `/usr/local/bin/happy-sandbox-start`, as root, with no arguments, on every
start of the machine. It is long-running: it runs happy-supervisor-boot, which runs the
supervisor, and exits only when the supervisor does. On Namespace the cluster's Devbox has one
supervised service, `happy-supervisor`, whose command is exactly that path (start on boot,
restart on failure); the image sets no `ENTRYPOINT`, so nothing else starts a second one.
Elsewhere, name it as the container's command.

**What it reads**, from its environment, on the first start only:

| Variable | |
|---|---|
| `HAPPY_JOIN_URL` | The full join endpoint (`join --url`), `https://`. |
| `HAPPY_JOIN_TOKEN` | The single-use join token. `happy-supervisor join` reads it from the environment; it is never an argument. |
| `HAPPY_NODE_NAME` | Optional: the node's name (`join --name`). Defaults to the hostname. |
| `HAPPY_INSTALL_BASE` | Optional, every start: where boot downloads a version the control plane asks for (`node.upgrade`). Defaults to `https://get.happy.engineering`. |

These are the installers' names (deploy/README.md). The join variables are unset before boot
starts, so the supervisor and every command it runs never see them.

**The first start.** No `/var/lib/happy-supervisor/private/credentials.json` yet: it runs
`happy-supervisor join --url "$HAPPY_JOIN_URL" --state-dir /var/lib/happy-supervisor
--workload-user happy-workload`, which spends the token and stores the node token, endpoint and
node ID there (docs/api.md, Joining), and makes the machine's installation ID. Then
`happy-supervisor system enable`, as a sudo `install.sh` does: system access runs as root
(docs/policy.md). A missing variable or a failed join exits non-zero, and a restart tries again.

**Every later start** (a resume): the credentials are there, so it never reads the token, which
the first join spent and which may still sit in the machine's environment. Boot runs `run`, which
reconnects with the stored node token. The state directory must survive a stop: the image keeps
nothing there at build time, and the machine's disk persists (Namespace's default persistency,
`whole`).

**Revoked.** The supervisor exits 3 when the control plane revoked the node; the script exits 0
instead, so a restart-on-failure policy leaves it stopped (docs/install.md, Containers).

**On Namespace** it also sets the task marker `$NAMESPACE_DEVBOX_TASKS_DIR/happy-sandbox` at every
start, so Namespace's idle stop never fires and the cluster's idle clock decides; markers survive
a stop. A revoked node removes it.

## Per provider

| Provider | Register the image as | What starts `happy-sandbox-start` |
|---|---|---|
| Namespace | a Devbox image (`devbox image build … --name happy/sandbox`) | the Devbox's one supervised service, `happy-supervisor`, that the cluster creates; no `ENTRYPOINT` |
| Daytona | a snapshot built from this Dockerfile, **with entrypoint `/usr/local/bin/happy-sandbox-start`** (or `tini -- /usr/local/bin/happy-sandbox-start`), and the tier's CPU, memory and disk (Daytona takes a sandbox's resources from its snapshot) | Daytona runs the snapshot's entrypoint on every start, including after a restore from archive. For a Linux VM sandbox class, build a `linux-vm` snapshot. |
| E2B | a template built from this Dockerfile **with no start command**: E2B runs a template's start command at build time and snapshots the running result, so the supervisor would start once without a join token | the cluster, through envd as root after create: `setsid nohup /usr/local/bin/happy-sandbox-start`, guarded so it runs once; the join token goes to that one process only. A pause keeps memory, so a resumed sandbox resumes the running supervisor, which reconnects. |

Where the script is the container's command it is PID 1 and reaps nothing: wrap it with `tini`.

## Not verified

- The image has not been built here (no Docker daemon on the build host). `fetch-release.sh` and
  `happy-supervisor-boot install --from` were run against the real 0.2.17 release.
- On Namespace: that a custom image's Devbox runs the `services` of its `Create` request as root
  with the Devbox's `environment`; that `NAMESPACE_DEVBOX_TASKS_DIR` is set for them; that
  bubblewrap can create user namespaces there (the cluster asks for `privileged`, as
  `builtin:default` is); and that the Devbox's own init reaps orphans, since the supervisor is not
  PID 1 there.
- Without systemd there is no delegated cgroup, so `limits.memoryBytes` and `limits.processes` are
  not enforced (docs/install.md, Linux).
- macOS: Namespace's macOS Devboxes take no custom image, so there is no macOS sandbox image.
- Daytona and E2B: everything in the per-provider table; the backends' own lists are in
  happy-cluster `crates/hc-plugins-sandboxes/README.md`.
