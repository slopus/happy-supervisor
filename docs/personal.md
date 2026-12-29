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
  link exists or is being added or removed; the link's own ID is still `already_exists`. A folder that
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
  macOS, and the process container on Windows 11, with nothing to install. NodeInfo `sandbox` reports what this
  process can enforce, as it does for `run`. `system` access is refused (NodeInfo
  `identity.system` is `null`), and so is a policy that names `services` (policy.md; NodeInfo
  `sandbox.services` is omitted). `node.update` and `node.upgrade` reply `permission_denied`: the
  app supplies the endpoint and tokens, and updates the binary by stopping it and starting the
  new one on the same state directory.
* A missing sandbox never stops a link. On Linux without bubblewrap, or with user namespaces
  disabled, the link connects and runs raw work, NodeInfo `sandbox` says `available: false` with
  the `reason` in one sentence (`bwrap is not on PATH`), and sandboxed work replies
  `sandbox_unavailable`. The app can show that reason.
* NodeInfo `personal` (node-info.md) tells each control plane it is a personal node. Its raw
  work runs as the signed-in user, so a control plane reads the user's files with `fs.read` and
  runs the user's programs with `exec.start` once the user has allowed it (api.md, `personal.access`).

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

### Approval

A new link starts locked. Registration and reconnects never prompt.
A connect token opens the link and leaves the approval state unchanged. On first use the control
plane requests access with `personal.access` (api.md). The supervisor writes `accessNeeded` to the
app and accepts one matching `link.access` on stdin. Only the trusted host app should own that pipe.
The control plane can ask for access but cannot grant it over the network.

An approval covers the link (`private` or `anywhere`) or, when the request named a task, that one
task (`task`). Another task then asks again. The supervisor keeps live approvals in the link's
`access.json`, so they survive a restart, and forgets them on `link.revoke` or `link.remove`. The
app owns denials and any other saved decision, bound to the server, connection and signed-in
member. On a fresh `accessNeeded` it may answer with a saved choice and the original deadline if
still applicable. Pending requests time out after ten minutes; one request is open at a time,
whichever task made it. A permanent denial suppresses prompts until the link ends.

Deadlines are absolute UTC epoch milliseconds. Each protected operation checks its grant, including
when dequeued. A task's approval ends by itself: its next operation is refused, and what it
started keeps running. When the link's approval expires, is denied or revoked, the supervisor kills managed process groups or jobs, stops watches and
cancels file helpers and resets streams on this link. It rechecks wall time during a finite grant, including after waking
from sleep. A new grant never authorizes previously queued work. This cannot undo completed writes
or changes made independently by programs launched with the user's permissions.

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
link ID in use is `already_exists`. Wait for removal to finish before reusing the ID. Without `--multi-link`, a second link
is `link_limit`:

```json
{ "id": 2, "error": { "kind": "link_limit", "message": "this supervisor holds one link; run one per control plane, or start it with --multi-link" } }
```

#### `link.token`

`{ "link": "https://cloud.happy.engineering", "token": "eyJ…" }`. A connect token for the link's
next connection (Connect tokens). Replies `{}`. `not_found` for an unknown link.

#### `link.access`

Answer a pending `accessNeeded` for this link before its deadline. The following lines show
alternative decisions for the same request.

```json
{ "id": 3, "op": "link.access", "link": "a", "requestId": "r1", "decision": { "kind": "allow", "scope": "private", "expiresAt": 1763524800000 } }
{ "id": 4, "op": "link.access", "link": "a", "requestId": "r1", "decision": { "kind": "allow", "scope": "anywhere", "expiresAt": null } }
{ "id": 5, "op": "link.access", "link": "a", "requestId": "r1", "decision": { "kind": "later" } }
{ "id": 6, "op": "link.access", "link": "a", "requestId": "r1", "decision": { "kind": "deny" } }
```

`private` permits private tasks only, `anywhere` both private and shared tasks, `task` only the
task the request named (refused for a request without one). `expiresAt` must
be a future integer millisecond timestamp representable exactly as a JavaScript safe integer,
or explicit `null` for unlimited. `later` permits another request, `deny` refuses permanently.
Success replies `{}`. An unknown link gives `not_found`. Mismatched, expired or replayed request
IDs, malformed or duplicate fields and unknown scopes give `invalid_params` without granting access.

#### `link.revoke`

`{ "link": "https://cloud.happy.engineering" }`. Forgets the link's approvals, the kept ones
included, and stops the work running under them. The next use asks again. Replies `{}`.
`not_found` for an unknown link.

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
{ "event": "ready", "accessProtocol": 1, "version": "0.2.17", "installationId": "tz4a98xxat96iws9zmbrgj3a", "links": [ …link… ] }
{ "event": "link", "link": { …link… } }
{ "event": "tokenNeeded", "link": "https://cloud.happy.engineering" }
{ "event": "accessNeeded", "link": "a", "requestId": "r1", "privateTask": false, "expiresAt": 1763496600000 }
{ "event": "accessNeeded", "link": "a", "requestId": "r2", "privateTask": false, "task": { "id": "t1", "name": "Fix the login" }, "expiresAt": 1763496600000 }
{ "event": "linkRemoved", "link": "https://cloud.happy.engineering" }
```

* `ready` comes first, once, after the stored links are loaded and before any reply. Requests
  sent earlier wait for it. Check `accessProtocol` is `1` before supplying any connect token.
  Each stored link starts `connecting`, and asks for a token.
* `link` comes when a link is added, and each time its state or `lastError` changes.
* `tokenNeeded` asks for a connect token with `link.token` (Connect tokens).
* `accessNeeded` gives the first requesting task’s context, its `task` (ID and name) when the
  control plane named one, and the deadline to answer with `link.access`.
* `linkRemoved` comes when `link.remove` removed it.

## State directory

```
<state-dir>/
  lock
  private/                      0700, every job's hidden path
    installation-id
    links/<dir>/                one per link, <dir> a cuid2 the supervisor picks
      link.json                 { "link": "…", "endpoint": "wss://…", "nodeId": "n_…", "name": "…" }
      access.json               live approvals: { "link": { "scope": …, "expiresAt": … }, "tasks": { "<task ID>": <expiresAt> } }
      net/                      isolated networking's proxy sockets (Linux)
  public/
    links/<dir>/ca-bundle.pem   the platform's roots and this process's CA certificate
```

Nothing in it is secret. A link's directory is created whole, then renamed into place, so a
crash leaves no half link.
