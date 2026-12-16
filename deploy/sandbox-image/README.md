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
| `Dockerfile` | Debian 13 with bubblewrap, git and build tools, the `happy-workload` user, and a release's happy-supervisor-boot and happy-supervisor laid out as a sudo `install.sh` lays out a system install. **Generated**: one stage, no build context (the scripts are in it as base64), so a builder takes its text alone. |
| `generate.py` | Writes `Dockerfile` from the two scripts, which stay the sources; `--check` fails when it is out of date. Run it after changing either script. |
| `fetch-release.sh` | Downloads a release while the image builds and checks it as `install.sh` does: `SHA256SUMS` against the release key with minisign, both binaries against `SHA256SUMS`. Boot checks the supervisor again with its compiled keys when it stores it. |
| `happy-sandbox-start` | The boot: joins on the first start, reconnects on every later one. |
| `../test_sandbox_image.py` | Both scripts in a scratch filesystem, with fake downloads, supervisor and boot; and the Dockerfile: up to date, context-free, one stage, its steps writing the scripts byte for byte. |

```
docker build --build-arg HAPPY_SUPERVISOR_VERSION=<version> - <deploy/sandbox-image/Dockerfile
devbox image build deploy/sandbox-image --name happy/sandbox     # on Namespace, with the CLI
```

Without `HAPPY_SUPERVISOR_VERSION` the image takes the version `releases/latest` names; pin one,
so a rebuild is the same image. A builder that takes no build arguments (Happy's plugins) builds
the `ARG` defaults: pin the version by writing it after `ARG HAPPY_SUPERVISOR_VERSION=` in the text
you hand it. `HAPPY_INSTALL_BASE` serves releases from elsewhere.

The Dockerfile is generated: change `fetch-release.sh` or `happy-sandbox-start`, or the template in
`generate.py`, then run `python3 deploy/sandbox-image/generate.py`. The tests fail while it is out
of date.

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

## Prepare the image with Happy's plugins

An agent with the team plugins Namespace, Daytona and E2B prepares the image on each provider by
handing the Dockerfile's text to the plugin's build tool. That is why the Dockerfile is shaped as
it is:

- **No build context.** None of the three plugins can upload one (a tool call carries text, not a
  folder), so their builds take the Dockerfile alone and `COPY`/`ADD` of local files fail. The
  scripts are embedded as base64 and written with `printf … | base64 -d` in `RUN` steps.
- **One stage, no heredocs.** E2B's plugin converts a Dockerfile into template steps as E2B's SDK
  does (`Template.fromDockerfile`) and refuses a second `FROM` and `RUN <<EOF`. One stage
  downloads, checks and installs the release; Daytona and Namespace build it the same way.
- **No `ENTRYPOINT` or `CMD`.** Each provider starts `happy-sandbox-start` its own way (below),
  and E2B would turn either into a start command.
- **Pinned by editing the text.** No plugin passes build arguments: write the version after
  `ARG HAPPY_SUPERVISOR_VERSION=` before building.
- **About 12 KB**, under the plugins' 64 KiB limit on a Dockerfile.

What each provider's image needs, beyond the Dockerfile (see "Per provider" for why):

| Provider | What the prepared image must have | Then the tier's `image` is |
|---|---|---|
| Namespace | A **Devbox image**: something a Devbox can be created from by registered name (`imageName`) or by ref. `devbox image build` uploads a context to Namespace's remote BuildKit builder and registers the result (`WireImage`), which a plugin cannot do; the plugin's path is to build the Dockerfile's text on Namespace and register the image it produces, or to register a prebuilt public image by ref. Register it with whole-system persistency, the CLI's default (`--persistency whole`; `wholeSystemPersistency` in `WireImage`'s metadata), so `/var/lib/happy-supervisor` survives a stop. No services or start command on the image: the cluster's Devbox brings the `happy-supervisor` service. Optimize it for the site Devboxes run at. | the registered name (such as `happy/sandbox`) |
| Daytona | A **snapshot** with **entrypoint `/usr/local/bin/happy-sandbox-start`** and the tier's **CPU, memory and disk**, which Daytona takes from the snapshot, not the sandbox. A snapshot from a prebuilt image needs a tag other than `latest`. | the snapshot's name |
| E2B | A **template** with **no start command** (and so no ready command) and the tier's **CPU and memory**, which E2B takes from the template. | the template's name (or `name:tag`) |

A prebuilt public image (built with `docker build` from this Dockerfile and pushed) is the fallback
on every provider: registered on Namespace by ref, a Daytona snapshot from `image`, an E2B
template from an image, under the same rules.

### The tool calls

These use the team plugins Namespace, Daytona and E2B (happy-cluster `crates/hc-plugins-<name>`;
each one's `docs/README.md` has the same recipe under "Prepare the Happy Sandboxes image").
Pin a version first: write it after `ARG HAPPY_SUPERVISOR_VERSION=` in the Dockerfile's text,
since no builder takes build arguments. Then put the result into the Happy Sandboxes tier's
`image` in SuperAdmin.

**Namespace** (tier `image`: the registered name, such as `happy/sandbox`)

1. `image_create_blueprint` with `{"blueprintName": "happy-sandbox", "spec": {"dockerfile":
   {"content": "<the Dockerfile>"}}}`, then `image_build` with `{"blueprintName":
   "happy-sandbox", "site": "iad"}`, then `image_fetch_blueprint` until the site is `ready`; take
   its `imageRef`. With a prebuilt image, skip this and use its ref, pinned by digest.
2. `devbox_wire_image` with `{"imageRef": "<ref>", "name": "happy/sandbox", "metadata":
   {"wholeSystemPersistency": true}}`. No user or startup scripts.
3. `devbox_optimize_image` with the registered image's `repository`, `digest` and each `site`.
4. Check with `devbox_describe_image` (`{"name": "happy/sandbox"}`).

**Daytona** (tier `image`: the snapshot's name)

1. `create_snapshot` with `{"name": "happy-sandbox-<version>", "buildInfo":
   {"dockerfileContent": "<the Dockerfile>"}, "entrypoint":
   ["/usr/local/bin/happy-sandbox-start"], "cpu": <vcpus>, "memory": <GB>, "disk": <GB>}`, the
   tier's sizes. Or `"imageName": "<registry>/<image>:<tag>"` instead of `buildInfo`, with a tag
   other than `latest`.
2. `get_snapshot` until `active`; on `build_failed`, `get_snapshot_build_logs`.

One snapshot per tier size, since Daytona takes a sandbox's resources from its snapshot.

**E2B** (tier `image`: the template's `name:tag`)

1. `request_template_build` with `body: {"name": "happy-sandbox:<version>", "cpuCount": <vcpus>,
   "memoryMB": <MiB>}`.
2. `start_template_build` with its `templateID` and `buildID` and `dockerfile` set to the
   Dockerfile's text, with no `startCmd` or `readyCmd`. Or `body: {"fromImage":
   "<registry>/<image>:<tag>"}` instead of `dockerfile`.
3. `get_template_build_status` until `ready`.

One template per tier size, since E2B takes a sandbox's CPU and memory from its template.

These calls are checked against each plugin's tests on a fake provider, with this Dockerfile;
none has run against a real provider.

## Not verified

- The image has not been built here (no Docker daemon on the build host), nor by any provider's
  builder. `fetch-release.sh` and `happy-supervisor-boot install --from` were run against the real
  0.2.17 release; the tests run the Dockerfile's script steps with `sh`.
- That a Namespace image built from a Dockerfile's text by the plugin (Namespace's `ImageService`,
  which it marks as under development) registers as a Devbox image.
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
