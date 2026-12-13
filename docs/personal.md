# Personal mode (`personal`)

Personal mode is the supervisor embedded in an app, such as Happy Desktop. The app starts it as a
child process, as the signed-in user, for as long as the app runs. It needs no root, no service
manager, no workload user and no installer. By default one process holds one **link**, to one
control plane, so the app runs one supervisor per server the person signed in to, each in a state
folder of its own, with its own installation ID and lock:

```
happy-supervisor personal --state-dir <app data>/supervisor/<server>
happy-supervisor personal --state-dir <app data>/supervisor --multi-link
```

* `--state-dir` is required: the app gives the supervisor a folder of its own under the app's
  data folder. The process locks it (`lock`), so one personal supervisor runs per folder.
* `--multi-link` lets one process hold any number of links, one per control plane, sharing the
  process's installation ID. Without it a second `link.add` is refused with `link_limit` while a
  link exists or is being added; the link's own ID is still `already_exists`. A folder that
  already holds several links (from a `--multi-link` run) keeps serving them all.
* The supervisor's stdin and stdout are the **control channel** (below), so the app must start it
  with both as pipes. stderr is its log, for the app to keep or drop.
* **It dies with the app.** When stdin reaches end of file, the supervisor ends every link (each
  sends `bye` with `shutdown`), kills every command it started, and exits `0`. The OS closes the
  pipe when the app exits, crashes or is killed, so no PID check is needed. SIGTERM and Ctrl-C
  do the same.
* **No token is stored, and none is an argument or a variable.** A personal link does not join
  (api.md, Joining and credentials) and holds no node token. Before each connection it asks the
  app for a short-lived **connect token** over the control channel, uses it for that one
  WebSocket upgrade, and drops it (Connect tokens, below). The proxy CA's key lives in memory
  only, a new one per process. What stays on disk is the installation ID and each link's
  settings, none of them secret (State directory). stdin is used rather than the environment,
  which other processes of the user can read (`/proc/<pid>/environ`).
* Work runs as the supervisor's own user. Sandboxed access works where the platform's sandbox
  works for an ordinary user: bubblewrap on Linux (unprivileged user namespaces), Seatbelt on
  macOS, and on Windows once `install-sandbox` has run. NodeInfo `sandbox` reports what this
  process can enforce, as it does for `run`. `system` access is refused (NodeInfo
  `identity.system` is `null`). `node.update` and `node.upgrade` reply `permission_denied`: the
  app supplies the endpoint and tokens, and updates the binary by stopping it and starting the
  new one on the same state directory.
* A missing sandbox never stops a link. On Linux without bubblewrap, or with user namespaces
  disabled, the link connects and runs raw work, NodeInfo `sandbox` says `available: false` with
  the `reason` in one sentence (`bwrap is not on PATH`), and sandboxed work replies
  `sandbox_unavailable`. The app can show that reason.
* NodeInfo `personal` (node-info.md) tells each control plane it is a personal node. Its raw
  work runs as the signed-in user, so a control plane reads the user's files with `fs.read` and
  runs the user's programs with `exec.start` like on any node (api.md). The node adds no
  command of its own for this mode.

## Links

A link is one control plane: one endpoint, one node ID, one session, one queue. Each link is a
separate node to its control plane. Every link of a process shares the process's
`installationId`, which `hello` and NodeInfo carry; the app reads it from the `ready` event, to
give the control plane when it registers the computer.

Links are isolated from each other as if they were separate supervisors. A link's control plane
sees and controls only its own processes (`exec.list`, `exec.kill`, `exec.log`), watches,
proxy streams and tunnels. A sandboxed operation of any link reads nothing of the state
directory: `private/` of the whole state directory is every job's hidden path.

The app names each link with its own **link ID**, any string of 1 to 256 bytes, such as the
server's origin (`https://cloud.happy.engineering`). One link per ID. The supervisor keeps links
across restarts: on start it connects every stored link again, asking the app for a token.

### Connect tokens

The control plane issues the app a connect token for a node (how is the control plane's API). The
supervisor treats it as opaque: it sends it as `Authorization: Bearer <token>` on one WebSocket
upgrade to the link's endpoint, exactly where `run` sends its node token (api.md, Connection),
and never stores, logs or reuses it.

1. `link.add` carries the token for the first connection.
2. Before every later connection (a reconnect, or a start of the process), the supervisor sends
   `tokenNeeded` and waits for `link.token`. A token the app sent before it was asked is used
   if it is the newest one not used yet. The link is `connecting` meanwhile.
3. With no token within 60 s, the link stays `connecting` with `lastError` "waiting for a connect
   token from the app", waits its backoff (1 s to 30 s, api.md, Connection), and asks again.
4. A `401` or `403` on the upgrade asks for another token at once. A second refusal in a row
   makes the link `revoked`. A connection that opens resets that count.

The session resumes across connections whatever token each used (api.md, Sessions), so a fresh
token loses nothing.

### States

| `state` | Meaning |
|---|---|
| `connecting` | Waiting for a token, dialing, or waiting to redial with backoff (api.md, Connection). `lastError`, when present, is why the last attempt failed. |
| `connected` | The session is open: the control plane answered `welcome`. |
| `revoked` | The control plane refused two connect tokens in a row (`401`, `403`), or sent `bye` with `revoked`. The link stays stopped until the app removes it. After a restart it asks for a token again. |
| `error` | The link cannot run: its settings could not be read or its endpoint is not usable. `message` says why. Remove it, or add it again. |

## The control channel

One JSON object per line, UTF-8, `\n` after each, on the supervisor's stdin (requests) and
stdout (replies and events). Nothing else is written to stdout.

### Requests and replies

A request carries an `id` (a string or a number, which the reply echoes) and an `op`:

```json
{ "id": 1, "op": "link.add", "link": "https://cloud.happy.engineering", "endpoint": "wss://cloud.happy.engineering/v0/supervisors/connect", "nodeId": "n_…", "token": "eyJ…", "name": "Steve's MacBook" }
```

The reply is `ok` with the result, or `error` with a `kind` and `message`. The kinds are
api.md's, and `link_limit`, which only this channel has:

```json
{ "id": 1, "ok": { "link": { "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/v0/supervisors/connect", "state": "connecting" } } }
{ "id": 1, "error": { "kind": "invalid_params", "message": "bad URL \"wss//x\": relative URL without a base" } }
```

Requests run concurrently, and replies may come in any order. A line that is not a request is
answered with `invalid_params` and the `id` it had, or `null`. Any field a request does not
define is `invalid_params`.

#### `link.add`

`link`, `endpoint`, `nodeId` and `token` required, `name` optional (NodeInfo `name`; defaults to
the hostname). `endpoint` is the WebSocket URL to connect to, `wss://` (`ws://` only to a
loopback host). `nodeId` is the node ID the control plane gave this computer, 1 to 256 bytes
without control characters, which `hello` carries. `token` is the first connect token. Stores
the link's settings, starts connecting, and replies with the link (below). Nothing is joined. A
link ID in use is `already_exists`: remove the link first. Without `--multi-link`, a second link
is `link_limit`:

```json
{ "id": 2, "error": { "kind": "link_limit", "message": "this supervisor holds one link; run one per control plane, or start it with --multi-link" } }
```

#### `link.token`

`{ "link": "https://cloud.happy.engineering", "token": "eyJ…" }`. A connect token for the link's
next connection (Connect tokens). Replies `{}`. `not_found` for an unknown link.

#### `link.remove`

`{ "link": "https://cloud.happy.engineering" }`. Ends the link's session (`bye` with `shutdown` on
a live connection), kills its commands, stops its watches and tunnels, and deletes its settings.
The commands die after the session ends, so their `exec.exit` never reaches the control plane.
Replies `{}`. `not_found` for an unknown link. It does not tell the control plane to forget the
node: the app does that through the control plane's own API.

#### `link.list`

`{}`. Replies `{ "links": [ …link… ] }`, ordered by link ID.

### The link object

```json
{ "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/v0/supervisors/connect", "state": "connecting", "lastError": "waiting for a connect token from the app" }
{ "link": "https://cloud.happy.engineering", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/v0/supervisors/connect", "state": "connected" }
{ "link": "https://cloud.happy.engineering", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/v0/supervisors/connect", "state": "error", "message": "…" }
```

`name` is there when `link.add` gave one. It never carries a token.

### Events

An event has `event` instead of `id`:

```json
{ "event": "ready", "version": "0.2.17", "installationId": "tz4a98xxat96iws9zmbrgj3a", "links": [ …link… ] }
{ "event": "link", "link": { …link… } }
{ "event": "tokenNeeded", "link": "https://cloud.happy.engineering" }
{ "event": "linkRemoved", "link": "https://cloud.happy.engineering" }
```

* `ready` comes first, once, after the stored links are loaded and before any reply. Requests
  sent earlier wait for it. Each stored link starts `connecting`, and asks for a token.
* `link` comes when a link is added, and each time its state or `lastError` changes.
* `tokenNeeded` asks for a connect token with `link.token` (Connect tokens).
* `linkRemoved` comes when `link.remove` removed it.

## State directory

```
<state-dir>/
  lock
  private/                      0700, every job's hidden path
    installation-id
    links/<dir>/                one per link, <dir> a cuid2 the supervisor picks
      link.json                 { "link": "…", "endpoint": "wss://…", "nodeId": "n_…", "name": "…" }
      net/                      isolated networking's proxy sockets (Linux)
  public/
    links/<dir>/ca-bundle.pem   the platform's roots and this process's CA certificate
```

Nothing in it is secret. A link's directory is created whole, then renamed into place, so a
crash leaves no half link.

## Private inference

The cluster must obtain explicit permission from the member for this computer and provider
before requesting inference and check the grant on every open. Supervisor trusts the cluster's
`consent: true` assertion on this authenticated personal link. It parses a complete request
before accessing a login. The feature uses the existing stream table and opens no listener.
It cannot invoke a local tool, shell, MCP server or sign-in flow. Function declarations and
replay items are model input only. Images must be inline. Hosted tools, remote image URLs,
file references, arbitrary request headers, endpoint selection and redirects are refused.

* `codex` uses the local Codex ChatGPT file login at `$CODEX_HOME/auth.json` or
  `~/.codex/auth.json`. It reads `tokens.access_token` and `tokens.account_id` only for the
  fixed HTTPS subscription endpoint `https://chatgpt.com/backend-api/codex/responses`.
  An unavailable login or rejected credential fails the request. Supervisor never refreshes
  the login, reads a keyring, falls back to an API key or sends credentials to the cluster.
* To enable `openai`, start the personal supervisor with `HAPPY_INFERENCE_OPENAI_ADDR` set
  to a literal loopback socket address such as `127.0.0.1:8080`. It must serve streaming
  Responses at `POST /v1/responses` over local HTTP without authentication. Optionally set
  `HAPPY_INFERENCE_OPENAI_MODEL` to the local model name. Use a trusted inference-only server.
  The adapter does not forward credentials or use environment proxies.

The inference restrictions apply to the virtual target only. Ordinary supervisor commands
continue to have the access described in policy.md.
