# Personal mode (`personal`)

Personal mode is the supervisor embedded in an app, such as Happy Desktop. The app starts it as a
child process, as the signed-in user, for as long as the app runs. It needs no root, no service
manager, no workload user and no installer. By default one process holds one **link**, to one
control plane, so the app runs one supervisor per server the person signed in to, each in a state
folder of its own, with its own installation ID, credentials and lock:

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
* Nothing secret is ever an argument: join tokens arrive on the control channel.
* Work runs as the supervisor's own user. Sandboxed access works where the platform's sandbox
  works for an ordinary user: bubblewrap on Linux (unprivileged user namespaces), Seatbelt on
  macOS, and on Windows once `install-sandbox` has run. NodeInfo `sandbox` reports what this
  process can enforce, as it does for `run`. `system` access is refused (NodeInfo
  `identity.system` is `null`), and `node.upgrade` replies `permission_denied`: the app updates
  the binary, by stopping it and starting the new one on the same state directory.
* A missing sandbox never stops a link. On Linux without bubblewrap, or with user namespaces
  disabled, the link joins and runs raw work, NodeInfo `sandbox` says `available: false` with the
  `reason` in one sentence (`bwrap is not on PATH`), and sandboxed work replies
  `sandbox_unavailable`. The app can show that reason.
* NodeInfo `personal` (node-info.md) tells each control plane it is a personal node. Its raw
  work runs as the signed-in user, so a control plane reads the user's files with `fs.read` and
  runs the user's programs with `exec.start` like on any node (api.md). The node adds no
  command of its own for this mode.

## Links

A link is one control plane: one join, one credential, one session, one queue. Each link is a
separate node to its control plane, with its own `nodeId` and `nodeToken`. Every link of a
process shares the process's `installationId`.

Links are isolated from each other as if they were separate supervisors. A link's control plane
sees and controls only its own processes (`exec.list`, `exec.kill`, `exec.log`), watches,
proxy streams and tunnels. A sandboxed operation of any link can read no link's credentials:
`private/` of the whole state directory is every job's hidden path.

The app names each link with its own **link ID**, any string of 1 to 256 bytes, such as the
server's origin (`https://cloud.happy.engineering`). One link per ID. The supervisor keeps links across restarts: on start it connects every
stored link again.

### States

| `state` | Meaning |
|---|---|
| `connecting` | Dialing, or waiting to redial with backoff (api.md, Connection). `lastError`, when present, is why the last attempt failed. |
| `connected` | The session is open: the control plane answered `welcome`. |
| `revoked` | The control plane refused the credential (`401`, `403`) or sent `bye` with `revoked`. The link stays stopped until the app removes it, and is `revoked` again after a restart. Add it again with a fresh join token. |
| `error` | The link cannot run: a stored credential that can never work, or its state could not be opened. `message` says why. Remove it, or add it again. |

## The control channel

One JSON object per line, UTF-8, `\n` after each, on the supervisor's stdin (requests) and
stdout (replies and events). Nothing else is written to stdout.

### Requests and replies

A request carries an `id` (a string or a number, which the reply echoes) and an `op`:

```json
{ "id": 1, "op": "link.add", "link": "https://cloud.happy.engineering", "joinUrl": "https://cloud.happy.engineering/api/nodes/join", "joinToken": "jt_…", "name": "Steve's MacBook" }
```

The reply is `ok` with the result, or `error` with a `kind` and `message`. The kinds are
api.md's, and `link_limit`, which only this channel has:

```json
{ "id": 1, "ok": { "link": { "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/nodes/connect", "state": "connecting" } } }
{ "id": 1, "error": { "kind": "permission_denied", "message": "the join token is invalid, expired or spent (401 Unauthorized)" } }
```

Requests run concurrently, and replies may come in any order. A line that is not a request is
answered with `invalid_params` and the `id` it had, or `null`.

#### `link.add`

`link`, `joinUrl` and `joinToken` required, `name` optional (defaults to the
hostname). Joins `joinUrl` with `joinToken` exactly as `happy-supervisor join` does (api.md,
Joining and credentials), stores the credentials under the link, starts connecting, and replies
with the link (below) once the credentials are stored. A failed join stores nothing: `invalid_params`
for a bad URL, `permission_denied` for a refused token, `io` for anything else. A link ID in use
is `already_exists`: remove the link first. Without `--multi-link`, a second link is
`link_limit`, before anything is joined, so its join token is not spent:

```json
{ "id": 2, "error": { "kind": "link_limit", "message": "this supervisor holds one link; run one per control plane, or start it with --multi-link" } }
```

Any other field is `invalid_params`.

#### `link.remove`

`{ "link": "https://cloud.happy.engineering" }`. Ends the link's session (`bye` with `shutdown` on a live connection),
kills its commands, stops its watches and tunnels, and deletes its credentials and the rest of
its state. The commands die after the session ends, so their `exec.exit` never reaches the
control plane. Replies `{}`. `not_found` for an unknown link. It does not tell the control plane to
forget the node: the app does that through the control plane's own API.

#### `link.list`

`{}`. Replies `{ "links": [ …link… ] }`, ordered by link ID.

### The link object

```json
{ "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/nodes/connect", "state": "connecting", "lastError": "connecting to wss://cloud.happy.engineering/nodes/connect failed: …" }
{ "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/nodes/connect", "state": "connected" }
{ "link": "https://cloud.happy.engineering", "name": "Steve's MacBook", "nodeId": "n_…", "endpoint": "wss://cloud.happy.engineering/nodes/connect", "state": "error", "message": "…" }
```

It never carries the node token.

### Events

An event has `event` instead of `id`:

```json
{ "event": "ready", "version": "0.2.17", "installationId": "tz4a98xxat96iws9zmbrgj3a", "links": [ …link… ] }
{ "event": "link", "link": { …link… } }
{ "event": "linkRemoved", "link": "https://cloud.happy.engineering" }
```

* `ready` comes first, once, after the stored links are loaded and before any reply. Requests
  sent earlier wait for it. Each stored link starts `connecting`.
* `link` comes when a link is added, and each time its state or `lastError` changes. A
  `node.update` that moves the endpoint shows in the next `link` event or `link.list`.
* `linkRemoved` comes when `link.remove` removed it.

## State directory

```
<state-dir>/
  lock
  private/                      0700, every job's hidden path
    installation-id
    links/<dir>/                one per link, <dir> a cuid2 the supervisor picks
      link.json                 { "link": "https://cloud.happy.engineering" }
      credentials.json          0600, as api.md, Joining and credentials
      proxy-ca.key, proxy-ca.crt
      net/                      isolated networking's proxy sockets (Linux)
  public/
    links/<dir>/ca-bundle.pem
```

A link's directory is created whole, then renamed into place, so a crash leaves no half link.
