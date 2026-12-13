# happy-supervisor TCP tunnels

The control plane can open raw TCP connections to ports listening on the node's **loopback
interface** and carry them over the link. A command can start a dev server on
`127.0.0.1:3000`, and the control plane can reach it with no inbound port, firewall rule or
SSH. It can also reach **other hosts** from the node's own network, such as a public website for
a browser that shows what the node sees, under the egress rules an isolated command gets
(policy.md, Network). Many connections share the one WebSocket. Each is a **stream** with its
own flow control, so one slow connection never stalls the others or the rest of the protocol.

Tunnels use the same stream rules as the credential proxy (proxy.md): UUIDv7 stream IDs, 1 MiB
windows per direction, `credit`, `reset`, and ordered, confirmed, never-dropped messages
(api.md, Link protocol). One stream table in the node holds both kinds, and the per-node stream
limit counts both.

## Team network routes

A joined team supervisor can offer exact destinations over its existing link. Enable them
locally at startup, repeating `--network-route` for each pair. Restart without the flags to
disable them. The default is disabled. `personal` and `serve` never offer them.

```sh
happy-supervisor run --network-route db.internal:5432 --network-route '[::1]:8080'
```

There are at most 64 distinct entries. Each takes a DNS name or IP literal and an explicit
port from 1 to 65535. IPv6 addresses in the flag use brackets. DNS names are lowercase on
the wire, with a trailing dot removed. IP literals are canonical, without brackets, with
IPv4-mapped addresses converted to IPv4. No wildcard, subnet or implicit loopback rule applies.

Use only a pair advertised in `node.ready.info.networkRoutes` or `node.info` on the current
connected team session. An absent list offers no routes. Older nodes can ignore new fields,
so never probe for support by opening a stream. The explicit selector distinguishes this
request from an ordinary loopback or egress connection.

```json
{ "streamId": "0193…", "host": "db.internal", "port": 5432, "route": "team" }
```

`route` and `networkRoutes` use text keys. A team route with `execId` or `egress`, or an
unknown selector, yields `invalid_params`. The node checks the normalized host and port before
DNS lookup. An unlisted destination yields `permission_denied` even for loopback. `localhost`
uses the two loopback addresses. The node resolves other names once per open and checks every
address before connecting. It refuses the entire answer for link-local, multicast, unspecified,
broadcast and cloud metadata endpoints (including Azure WireServer, Alibaba metadata and AWS
IPv6 metadata). These restrictions also cover mapped IPv4, NAT64 and 6to4 addresses. Only the
checked addresses are dialed. No listener, registration or route credential is required.

The rules below for opening without `route` remain independent of team routes. Both use the
same stream table, timeout, credit, cancellation and half-close protocol.

## Opening

`tcp.open` is a **command** from the control plane:

```json
{ "streamId": "0193…", "host": "127.0.0.1", "port": 3000, "execId": "dev-server" }
```

```json
{
  "streamId": "0193…",
  "host": "www.google.com",
  "port": 443,
  "egress": {
    "rules": { "default": "allow", "allow": [], "deny": ["*.internal.example"] },
    "ports": [80, 443]
  }
}
```

* `streamId` is a UUIDv7 the control plane chooses. It names the stream from then on. An ID in use
  replies `already_exists`.
* `host` is `127.0.0.1`, `::1` or `localhost`, exactly as written, for a **loopback** tunnel.
  `localhost` tries `::1`, then `127.0.0.1`. Any other DNS name or IP address (IPv6 with or
  without brackets) is a **remote** tunnel, below. Anything else, such as `*.example.com`, is
  `invalid_params`.
* `port` is 1 to 65535.
* `egress` is required for a remote tunnel (`invalid_params` without it, so a node is never a
  general network exit by omission) and ignored for a loopback one. `rules` has the shape and
  meaning of an isolated policy's `network.egress`, and `ports` of its `network.ports`: a list,
  or `null` for any port, and never 0 (policy.md, Network). `rules` is newer than the key
  registry, so it travels as text (api.md, Key registry).
* `execId` is optional, and only for a loopback tunnel (`invalid_params` with a remote host).
  Without it the node connects to its own loopback. With it the node connects to
  `127.0.0.1:<port>` **as that process sees it**. The process must be running (`not_found`
  otherwise), and a sandboxed one's policy must have `localBind: true` (`permission_denied`
  otherwise). A raw process qualifies.
  * Linux, isolated network (policy.md): the process has its own network namespace. The sandbox
    helper (pid 1 of the sandbox) holds a control socket to the node. The node asks it to
    connect, and the helper passes the connected socket back with `SCM_RIGHTS`. The node never
    enters the namespace.
  * Everywhere else the process shares the node's loopback, so this is the same as no `execId`.

A remote tunnel connects from the node's own network, never from a sandbox's, and only where
`egress` allows. The node decides as the proxy of an isolated command does (proxy.md): the host
against `rules`, then the port against `ports`, then each address the host resolves to, where
the most specific prefix in `rules` decides, and with none an internal address is dropped
(policy.md, Network: loopback, private, link-local, the node's own addresses and the like, also
when carried in IPv6 by NAT64 or 6to4). It connects only to the addresses it checked, the first
that accepts, within the one 10 s connect timeout below. A refusal replies `permission_denied`,
with `host:port` and the reason in `message`: `host not allowed`, `port not allowed`, or
`resolves only to internal addresses`. A host that does not resolve replies `not_found`. Neither
sends `net.denied`, which is for processes.

The node connects, and replies `{}` once the TCP connection is established, with a 10 s connect
timeout. A refused connection replies `connection_refused`, and a timeout replies `timed_out`.
These are two new error kinds (api.md, Errors). Either way, no stream exists afterwards.

Data may follow only after the reply `{}`. The control plane can also send `tcp.data` immediately
after `tcp.open`, without waiting. The node buffers it within the stream's window, and discards it
if the connect fails.
A `tcp.reset` for the stream while the node is still connecting makes `tcp.open` reply `io`, and
the connection, if it was made, is closed with an RST. A reset or lost session cancels the
pending open. Work from that open cannot affect a later use of the same stream ID.

## Bytes

Both directions, all events (no reply):

* `tcp.data { streamId, data }`. Up to 64 KiB of bytes, in order.
* `tcp.end { streamId }`. The sender has nothing more to send, a TCP half-close (`FIN`). The node
  shuts down the write side of the local socket when it receives one, and sends one when the
  local socket reads EOF. A stream closes when both sides have ended and all data is delivered.
* `tcp.reset { streamId, reason }`. Abandon the stream in both directions. The node closes the
  local socket with an RST (linger 0) when it receives one, and sends one when the local socket
  fails.
* `tcp.credit { streamId, bytes }`. The receiver has written `bytes` more to its side (the local
  socket, or the control plane's client), so the sender's window grows by that much. The node ignores credit beyond
  the bytes outstanding on that stream.

A sender may have at most 1 MiB of uncredited `tcp.data` per direction. The node stops reading
the local socket when its window is empty, so TCP backpressure reaches the local server.

## Limits and failure

* At most 1024 open streams per node, proxy streams included. Past that `tcp.open` replies
  `too_large`.
* At most 32 MiB of bytes sent by the node and not yet credited, summed over every stream of
  the node, proxy streams included (proxy.md, Limits and failure). Past that every tunnel stops
  reading its socket until credit arrives.
* A control plane that breaks the stream rules gets the stream reset: a `tcp.data` over 64 KiB,
  past the window, or after its `tcp.end`. The node sends `tcp.reset` and closes the local
  socket with an RST. Messages for a stream the node no longer has are ignored.
* When the session is lost (api.md, Lost sessions), every tunnel is reset and its local socket
  closed with an RST, and the node sends nothing for it. Unlike processes, connections do not survive a lost session. A **resumed** session
  keeps them, since no message was lost.
* A tunnel lives independently of processes. When the process that owns the listening port
  exits, the local server closes the connection, and the node sends `tcp.end` or `tcp.reset` as
  the socket reports.
* Raw access only. Tunnels are part of the control plane's trusted surface, like raw commands.
  A loopback tunnel carries no policy. A remote one carries only `egress`, which the control
  plane chooses, as it chooses an isolated command's.

## What this is not

* Not reverse forwarding. The node does not listen for local clients to reach the control plane.
  The credential proxy covers HTTP in that direction.
* Not UDP.

## Private inference target

Personal links can advertise `privateInference` in NodeInfo as an array of supported adapter
names (`codex`, `openai`). This advertises capability only. No sign-in is checked. Absent or
empty means unavailable. Only after explicit consent for this member, computer and provider
may the cluster send `tcp.open` with `{"streamId":"0193…","route":"inference",
"provider":"codex","consent":true}`. No other fields are accepted. This is a virtual stream
for one inference request. It has no `host`, `port`, `execId` or `egress` and cannot open a
network route. The selector, provider, consent and capability use text keys.

One HTTP/1.1 `POST /v1/responses` travels over the stream. Send `Host: inference.local`,
`Content-Type: application/json` and a single `Content-Length`. `Accept: text/event-stream`
and `Connection: close` are optional. End the request with `tcp.end`. Extra requests, credentials,
other headers and transfer encodings are rejected. The request must fit in 8 MiB plus 8 KiB
of headers and finish within 30 seconds. It must specify `stream: true` and `store: false`.

The response uses HTTP/1.1 with a close-delimited `text/event-stream` body. The adapter rebuilds
text and reasoning summary deltas, completed output items and completion usage. A provider
writes its replies' text parts as `{"type":"output_text","text":…,"annotations":[],"logprobs":[]}`.
The adapter keeps `type`, `text` and `annotations` of such a part and drops every other key,
both in a completed message and in a message replayed in a later request's `input`, so a reply
kept from any Responses provider can be replayed. A filled `annotations` or another part type
still fails the response, and those or an extra key anywhere else still refuse a request.
Errors carry only generic status information. Send `tcp.reset` to cancel. Session loss also cancels the
provider connection. Four requests may run per personal link, each with a ten-minute deadline,
a 32 MiB response limit and 8 MiB per event. See personal.md for local settings.
