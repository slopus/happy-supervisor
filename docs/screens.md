# happy-stream-v1: screen streaming over MoQ

A node streams a desktop app (an Unreal game, an editor) to people on other computers, and they
watch and play it the way PS Remote Play, Moonlight or Parsec feel: under 50 ms glass to glass in
the same region, 60 fps, no stutter. The media goes through the shared MoQ relay that Happy Calls
uses (Cloudflare's draft-18 endpoint, `moq-transport-18`), and **one stream serves every viewer**:
the node publishes once, and the relay fans it out.

This document is the contract between the three parties. api.md, Screens, has the link commands
that start and steer a stream; this document is everything that travels through the relay.

## Roles and names

* **Host**: happy-supervisor on the computer. It captures, encodes, seals and publishes, and it
  applies input.
* **Viewer**: a client (the Desktop renderer). It subscribes, decodes, renders, and sends input
  and feedback.
* **Cluster**: the control plane. It decides who views and who controls, makes the keys, hands
  out relay credentials and tells the host which viewers it accepts (`screen.viewers`). It never
  touches media.

The host publishes the broadcast `streams/<previewId>`. Each viewer publishes
`streams/<previewId>/v/<viewerId>`, where `viewerId` is 128 random bits as 32 lowercase hex
digits, issued by the cluster per viewer session.

## Keys

Every key is 32 bytes. The cluster's HTTP API carries them in standard base64; the link carries
them as byte strings (api.md, Screens).

* `mediaKey`: one per preview, made by the cluster. The host and every viewer hold it.
* `controlKey`: one per preview. Only the cluster and the host hold it. A viewer allowed to
  control gets only its own
  `inputKey = HKDF-SHA256(ikm = controlKey, salt = empty, info = "happy-stream-v1/input/<viewerId>")`,
  32 bytes. One viewer therefore cannot forge another's input, and a viewer without control
  cannot forge any.

## Objects

Every object on every track, in both directions, is one **hang legacy container frame**: the
object's timestamp in microseconds as a QUIC varint, then the payload. On every track except
`catalog.json` the payload is **sealed** with happy-calls-frame-v1, exactly as Happy Calls seal
audio:

```
trackKey = HKDF-SHA256(ikm = <key>, salt = empty, info = "happy-calls-frame-v1/<sender>/<track>")   32 bytes
nonce    = 00 00 00 00 ‖ counter (u64 big-endian)
AAD      = timestamp (u64 big-endian, microseconds, the container's)
payload  = 0x01 ‖ counter (u64 big-endian) ‖ AES-256-GCM ciphertext ‖ tag (16 bytes)
```

| Broadcast | Track | `<key>` | `<sender>` |
|---|---|---|---|
| host | `video/0`, `video/1`, `video/2`, `audio`, `cursor`, `cursor.shapes`, `stats`, `pong` | `mediaKey` | the preview ID |
| viewer | `input` | the viewer's `inputKey` | the viewer ID |
| viewer | `feedback`, `ping` | `mediaKey` | the viewer ID |

`<track>` is the track's name as in the table. The vectors of happy-cluster
`crates/hc-calls/vectors/frame-v1.json` check an implementation.

* **Counters.** A sender's counters only go up per track, never repeating for one key, even
  across a reconnect or a restart of the sender with the same key. Each sender therefore starts
  a track's counter at the current Unix time in microseconds and adds one per object: as long as
  it sends fewer than a million objects a second on average, a restart never reuses a nonce.
* **Timestamps.** Host objects carry the capture time on the host's monotonic clock, in
  microseconds. Viewer objects carry the viewer's own clock in microseconds
  (`performance.now()`). The timestamp is the AAD, so a relay cannot move an object in time.
* **Receivers** drop any object that fails to open. On `input`, the host also drops, per viewer,
  any object whose counter is at or below the last one it accepted (replay).
* Catalogs stay plaintext and say `"encryption": "happy-calls-frame-v1"` on each rendition.

All other binary fields in this document are **little-endian**.

## Host broadcast: `streams/<previewId>`

| Track | Content | Groups |
|---|---|---|
| `catalog.json` | the hang catalog (below), plaintext | a new group with the whole catalog every 1 s, and at once when it changes or a new subscriber asks |
| `video/0`, `video/1`, `video/2` | H.264 simulcast ladder, one object per frame | a new group at every IDR |
| `audio` | Opus, 48 kHz stereo, 10 ms frames | a new group every 50 ms (5 frames) |
| `cursor` | cursor state, on change, up to 240 Hz | one group per update |
| `cursor.shapes` | cursor images | one group per restatement: every current shape, one per object |
| `stats` | host telemetry JSON, 1 Hz | one group each |
| `pong` | clock-sync answers | one group each |

Cloudflare's relay has no FETCH, so a subscriber starts at the next group. Every track is
therefore built so its next group stands alone: video groups start at an IDR, a catalog group
holds the whole catalog, a cursor group the whole state, a shapes group every current shape.

### Catalog

```json
{
  "video": { "renditions": {
    "video/0": { "codec": "avc3.42c028", "codedWidth": 1920, "codedHeight": 1080, "bitrate": 20000000,
                 "framerate": 60, "container": { "kind": "legacy" }, "encryption": "happy-calls-frame-v1" },
    "video/1": { "codec": "avc3.42c01f", "codedWidth": 1280, "codedHeight": 720, "bitrate": 6000000,
                 "framerate": 60, "container": { "kind": "legacy" }, "encryption": "happy-calls-frame-v1" },
    "video/2": { "codec": "avc3.42c01e", "codedWidth": 854, "codedHeight": 480, "bitrate": 1500000,
                 "framerate": 30, "container": { "kind": "legacy" }, "encryption": "happy-calls-frame-v1" } } },
  "audio": { "renditions": {
    "audio": { "codec": "opus", "sampleRate": 48000, "numberOfChannels": 2, "bitrate": 128000,
               "container": { "kind": "legacy" }, "encryption": "happy-calls-frame-v1" } } },
  "happyStream": 1
}
```

The exact field spelling of each rendition is hang's (`hang::catalog`, 0.22.3); the host builds
it with hang and adds `encryption` and `happyStream`. A rendition's `codec` is the real
`avc3.PPCCLL` of its SPS. It is `avc3`, not `avc1`, because the parameter sets travel in band and
the catalog has no `description`: that is what hang's `avc3` means, and WebCodecs decodes it as
Annex B. Without an audio source, `audio` has no renditions (hang writes
`"audio": { "renditions": null }`).

### Video

* **The ladder.** `video/0` is the source at its own size, capped at `maxHeight` (default 1440)
  and 2560×1440, at `maxFps` (default 60). `video/1` is 1280×720 at up to 60 fps. `video/2` is
  854×480 at up to 30 fps. A layer smaller than or equal in height to the one above it is left
  out of the catalog (a 1280×720 source has `video/0` and `video/2`). Sizes keep the source's
  aspect ratio and are even.
* **On demand.** A layer is captured and encoded **only while someone subscribes to it**: the
  host watches each track's demand (moq-net `track::Demand`), which the relay's upstream
  subscription drives. With nobody watching, nothing is captured.
* **Codec.** H.264 in Annex B, **SPS and PPS before every IDR**, no `description`. A viewer joins
  at any IDR, and a size change reconfigures in band. happy-h264 (Linux, safe Rust,
  `crates/happy-h264`) makes Constrained Baseline; VideoToolbox (macOS) makes High.
* **Encoder tuning.** No B-frames, no lookahead, one frame in flight. Rate control is CBR with a
  VBV of about one frame time, so no frame bursts far above the average. Default bitrates:
  `video/0` 20 Mbit/s at 2560×1440×60 fps, scaled by pixels × fps (at least 2 Mbit/s);
  `video/1` 6 Mbit/s; `video/2` 1.5 Mbit/s. Viewer feedback lowers a layer's target (Feedback).
  A new target takes effect at the next frame. On Linux every frame also has a hard cap of
  one frame-time at the target bitrate, except an IDR made for someone to enter the layer (its
  start, a join, a recovery), which may take about four, so the first picture is not starved;
  the periodic safety IDR keeps the one-frame cap. happy-h264 encodes in up to 8 slices (one
  per core), codes macroblocks outside the damage as skipped, and refines static areas.
* **IDR on demand.** A safety IDR comes every 10 s. Otherwise an IDR is made when a layer starts,
  when a viewer asks (`feedback` `idr`), or when the relay asks for a fresh group for a new
  subscriber: at most one per layer every 250 ms. Every request inside that window is served by
  the same IDR. A new viewer starts within one round trip and one frame.
* **Damage-driven.** The host captures and encodes only when the screen changed (XDamage on
  Linux; ScreenCaptureKit sends only changed frames on macOS). When nothing changes, it encodes
  the last frame again once a second, a tiny P-frame, so viewers know the stream is alive. Frames
  are paced to each layer's rate.
* **Never queue.** Capture, conversion and encoding run on threads with a one-frame mailbox:
  always the newest frame, never a backlog. When the transport has not taken a layer's earlier
  frames, the new frame is published anyway. Each group is its own QUIC stream, so a stale group
  falls behind on its own and blocks nothing; viewers skip to the newest group.
* **No cursor in the video** (below).

### Cursor

The video carries no cursor (X11 XShm and ScreenCaptureKit with `showsCursor = false` both leave
it out). The viewer draws the cursor itself: at the person's own mouse position while they
control, and at the host's position otherwise. Pointer movement then has no video latency at all.

`cursor` objects are 10 bytes:

```
x u16 ‖ y u16 ‖ visible u8 ‖ shapeId u32 ‖ captured u8
```

`x` and `y` are the hotspot's position as 0 to 65535 of the frame's width and height. `visible`
is 0 when the app hid the pointer or it left the captured area. `captured` is 1 when the app
grabbed the pointer (a game in mouse-look): the viewer then offers pointer lock and sends
relative motion. The host sends the state when it changes, at most 240 times a second, and
again every second.

`cursor.shapes` objects are one shape each:

```
shapeId u32 ‖ hotX u16 ‖ hotY u16 ‖ w u16 ‖ h u16 ‖ RGBA (w × h × 4 bytes, straight alpha, rows top to bottom)
```

A shape's ID names its image for the stream's lifetime: the same image always has the same ID.
`w` and `h` are at most 256. A group holds every shape in use recently, up to 32, and a new group
comes when a new shape appears and every 2 s. A viewer keeps the shapes it has seen and draws
the default arrow for an ID it does not know yet.

### Audio

Opus at 48 kHz stereo, 10 ms frames, 128 kbit/s, FEC off (QUIC is reliable within a group).
Linux takes the monitor of the default sink of the PulseAudio or PipeWire (pipewire-pulse)
server the supervisor's session reaches; macOS takes the captured app's audio from
ScreenCaptureKit. Without a source there is no `audio` track and the catalog has no audio.

On Linux the host speaks the PulseAudio native protocol itself, in safe Rust, without libpulse:
protocol version 15 over the server's Unix socket (`PULSE_SERVER`, then
`$XDG_RUNTIME_DIR/pulse/native`, `/run/user/<uid>/pulse/native`, `/var/run/pulse/native`),
without shared memory. It authenticates with the cookie when it finds one and always sends its
credentials, which a server on the same account accepts. It records `@DEFAULT_MONITOR@` as
float32le stereo at 48 kHz, asking for 10 ms per delivery. Samples wait in a ring of at most
100 ms (older ones are dropped) and leave as 10 ms frames. A frame's timestamp is its first
sample's capture time: 10 ms after the previous one while the sound server keeps time, jumping
to the clock after a gap of more than 20 ms, and slewing back by 5 ms a frame when the audio
runs ahead. The host reads the source even while nobody listens, so it never backs up, and
encodes only while `audio` has a subscriber. A sound server that goes away ends the audio, not
the stream. The
viewer plays it through an AudioWorklet ring buffer holding 20 to 60 ms, adapting to jitter.
Video never waits for audio: a game prefers lip sync off by 20 ms to input latency.

### Stats

One JSON object a second, for the viewer's overlay:

```json
{ "captureMs": { "p50": 1.2, "p95": 2.5 }, "convertMs": { "p50": 0.8, "p95": 1.1 },
  "encodeMs": { "p50": 3.9, "p95": 6.0 }, "publishMs": { "p50": 6.1, "p95": 9.4 },
  "layers": [ { "layer": 0, "width": 1920, "height": 1080, "active": true, "fps": 59.6, "kbps": 15200,
                "targetKbps": 18000, "idrs": 2, "viewers": 1 } ],
  "viewers": 1 }
```

The fields mean what they mean in `screen.stats` (api.md), over the last second.

### Pong

```
viewerId (16 bytes) ‖ viewerT0 u64 ‖ hostRecv u64 ‖ hostSend u64
```

The answer to one `ping`: `viewerT0` echoes the ping's value, and `hostRecv` and `hostSend`
are the host's clock (the one video timestamps use) when the ping arrived and when the pong
left, in microseconds. Every viewer receives every pong and keeps its own.

## Viewer broadcast: `streams/<previewId>/v/<viewerId>`

| Track | Content | Groups |
|---|---|---|
| `input` | input batches, sealed with the viewer's `inputKey`; only viewers allowed to control publish it | one group per batch |
| `feedback` | JSON, keyframe requests and receiver reports | one group per message |
| `ping` | `viewerT0 u64`, the viewer's clock in µs | one group per ping: every 500 ms for the first 5 s, then every 5 s |

Each viewer message is one group holding one frame, so a lost or slow message never blocks the
next. The host follows viewer broadcasts announced under `streams/<previewId>/v/` and follows
**only viewer IDs on its allow-list** (`screen.viewers`). Every other broadcast on the shared relay
is ignored and counted (`ignoredBroadcasts`).

### Input batches

```
seq u64 ‖ viewerTime u64 (µs) ‖ count u8 ‖ events…
```

`seq` counts the viewer's batches from 0, for logs and loss accounting; replay protection is
the sealing counter. A batch is sent at most every 4 ms (250 Hz), or at once for a button or a
key, and holds at most 255 events. Events:

| Byte | Event | Fields |
|---|---|---|
| `0x01` | MoveAbs | `x u16, y u16`: 0 to 65535 of the frame, landing on the nearest pixel |
| `0x02` | MoveRel | `dx i16, dy i16`: device pixels, under pointer lock |
| `0x03` | Buttons | `mask u8`: the whole state; left 1, right 2, middle 4, back 8, forward 16 |
| `0x04` | Wheel | `dx i16, dy i16`: 120 is one notch, finer is allowed; positive `dy` scrolls down, positive `dx` right |
| `0x05` | Key | `usage u16, down u8`: a USB HID keyboard usage (page 0x07); the viewer maps `KeyboardEvent.code` |
| `0x06` | Text | `len u8, utf8…`: composed text (IME), typed as is |
| `0x07` | Gamepad | `index u8, buttons u32, lx i16, ly i16, rx i16, ry i16, lt u8, rt u8`: the whole state, standard mapping |
| `0x08` | Held | `count u8, usages u16…`: the whole set of keys held |

A batch with an unknown event byte, or one that ends early, is dropped whole.

**Nothing stays stuck.** Buttons and gamepads carry their whole state, so a lost batch heals
with the next. The viewer sends `Held` in a batch at least once a second while it controls. The
host releases every key a viewer holds that is not in its `Held`, and everything a viewer holds
(keys, buttons, gamepads) after 3 s without a batch from it, or when the viewer leaves the
allow-list or loses `control`.

**Several controllers.** Input from several viewers is applied in arrival order. A key or button
is down while any controlling viewer holds it, and goes up when the last one releases it. A
gamepad index is one virtual pad that every viewer drives; the latest state wins.

Gamepad buttons follow the W3C standard mapping (bit 0 = A/cross … bit 16 = home). Sticks are
-32768 to 32767 with positive `ly` and `ry` downwards, as the Gamepad API reports; triggers are
0 to 255.

### Feedback

```json
{ "t": "idr", "layer": 0, "reason": "join" }
{ "t": "report", "layer": 0, "fps": 59.8, "decodeMs": 2.1, "jitterMs": 3.0, "late": 0, "skippedGroups": 0,
  "rttMs": 24, "kbps": 17800, "g2gMs": 38 }
```

`idr` asks for an IDR on `layer`, `reason` being `join`, `loss` or `switch`. `report` comes once a
second per viewer, for the layer it is on.

The host adjusts each layer from the reports of its viewers (AIMD, in 1 s steps): when any
viewer that has stayed on the layer for 5 s or more reports skipped groups, or jitter above
twice its own 10 s minimum and above 20 ms, the layer's target drops to 80%, at most once every
2 s and never below 30% of its default. After 5 clean seconds it rises 5% a second, up to the
default. Reports older than 3 s no longer count. Viewers on a poor link move down the ladder
instead of dragging the others down.

## Viewer behaviour

The other half of low latency happens in the viewer:

* **Layer choice.** Start on the layer that fits the panel. Move down when groups are skipped or
  the decode queue grows; move up after 10 clean seconds with headroom. Switching is seamless:
  subscribe to the new layer, ask for an IDR there (`switch`), switch at its first group, then
  unsubscribe from the old one.
* **Skip to live.** When a group newer than the one being decoded arrives, abandon the old one
  (cancel its stream) and decode from the new IDR. Never build a backlog.
* **Decode** with WebCodecs `VideoDecoder`, `optimizeForLatency: true`,
  `hardwareAcceleration: "prefer-hardware"`. At most 2 frames queued in the decoder; beyond that,
  drop until the next IDR, asking for one (`loss`).
* **Present** each decoded frame on the next animation frame, keeping only the newest. No jitter
  buffer for video.
* **Clock.** Ping and pong give the offset and round trip; keep the sample with the lowest round
  trip of the last 10. `offset = ((hostRecv − viewerT0) + (hostSend − viewerT1)) / 2`, where
  `viewerT1` is when the pong arrived. Glass to glass is `present time − (capture timestamp −
  offset)`. A toggleable overlay shows fps, layer, kbit/s, decode ms, round trip and glass to
  glass, and the host's `stats`.
* **Input.** Capture the keyboard while the viewer has focus and the person controls. Offer
  pointer lock when the host reports `captured`, or on request. Poll gamepads every animation
  frame and send their state when it changes.

## Relay

The host dials the relay with the credentials of `screen.start`, offering exactly the versions in
`relay.protocols`, with `relay.token` as the setup's authorization when there is one (the shared
Cloudflare relay takes its token in the URL instead). `screen.relay` hands it fresh credentials
about 2 minutes before they expire. It dials a second session, publishes the same broadcast and
follows the same viewers there, then closes the old one; every active layer starts with an IDR
on the new session. A lost session is redialed with backoff (0.5 s doubling to 8 s); when no
session has been up for 30 s, the stream ends with `relay_failed`.

## The host

* **Linux, X11.** One connection to the display with the MIT-SHM, DAMAGE, XFIXES and XTEST
  extensions. Capture is `ShmGetImage` of the root window into a shared memory segment, only
  after a DAMAGE notify. The segment is an unlinked file in `/dev/shm` handed to the server with
  `ShmAttachFd` and read back with `pread`, so the host maps no memory and needs no `unsafe`. A
  build flag switches to a plain `GetImage`, which also serves where shared memory is
  unavailable. The cursor comes
  from XFIXES (`GetCursorImage` and cursor notify), with an active pointer grab or a hidden
  cursor reported as `captured`. BGRA is converted to I420 and scaled once per layer (box filter
  down, bilinear otherwise). happy-h264 encodes. Audio is encoded by `happy-opus`, a CELT-only Opus encoder in safe Rust
  (`crates/happy-opus`): one fullband stereo packet per 10 ms, 128 kbit/s constrained VBR.
  Input goes through XTEST: HID usage → keysym → the display's keycode, a spare keycode
  remapped for keysyms with none, buttons 4 to 7 for the wheel. Gamepads are uinput devices when
  `/dev/uinput` is writable; otherwise NodeInfo says gamepads are unavailable. A display that
  goes away ends the stream with `display_gone`.
* **macOS.** ScreenCaptureKit: an `SCStream` of one app's windows on their display (by bundle
  ID; never the whole desktop), or of its one window whose title holds `screen.start`'s
  `window`, `queueDepth` 3, `minimumFrameInterval` 1/`maxFps`, `showsCursor = false`, NV12
  straight into VideoToolbox (`RealTime`, no frame reordering, low-latency rate control, IDR
  forced per frame when asked). The cursor's position is read from the system and reported
  like X11's; its shape is a drawn arrow at the display's scale (the system's cursor images need
  AppKit), and it is never reported hidden or captured: macOS has no public way to see another
  app's pointer lock (`CGAssociateMouseAndMouseCursorPosition`) or hidden cursor, so a viewer
  offers pointer lock on request, and relative motion (`MoveRel`) goes out as mouse events
  with their delta fields set, which games in mouse-look read. Held keys (`Key` down without
  up, `Held`) stay down as long as the viewer holds them. Every new frame counts as whole
  damage. Input goes through `CGEventPost`, which needs Accessibility; NodeInfo reports whether
  it is granted. Before an agent acts, the app is brought to the front so keys reach it. The app
  quitting ends the stream with `app_quit`.

  **Where it runs.** ScreenCaptureKit, launching apps and posting events work only inside a
  logged-in user's GUI session, for a process with the privacy permissions. The supervisor is a
  LaunchDaemon in launchd's System domain, so every stream runs in the **screen worker**: the
  same binary as `happy-supervisor screen-agent`, started from `Happy Supervisor.app` as a
  transient launchd job (label `engineering.happy.supervisor.screen`) that the daemon loads
  into the GUI session of the system account (policy.md, System access), `launchctl bootstrap
  gui/<uid>`, while that account is logged in on the screen. A daemon that is not root runs it
  as its own user. launchd is the worker's parent, so macOS holds the worker responsible for
  itself and asks for the permissions on behalf of the bundle, never for the daemon or a shell
  above it, and an app it launches runs as the person at the Mac would run it. The daemon checks
  every 5 s who is on the screen and starts the worker when the account logs in; `screen.*`
  waits up to 15 s for it.

  The daemon listens on `<state>/screen/worker.sock`, in a directory only it may write. The
  worker dials it and the daemon accepts the connection only from the account's uid
  (`getpeereid`), from the bundle's executable (`LOCAL_PEERPID`, `proc_pidpath`), and with the
  random token the daemon put in the job's environment (the job's plist is the daemon's alone).
  Every `screen.*` command is forwarded as is; `screen.ended`, `screen.stats` and the worker's
  NodeInfo `screen` (with `permissions`) come back, and `screen/status.json` holds the last one
  for the installer. When the worker goes away, its streams end with `error`. It exits after 5
  minutes without a daemon.

  This was chosen over a LaunchAgent in `/Library/LaunchAgents`: a job the daemon loads into
  `gui/<uid>` on demand is the same launchd job a LaunchAgent would be, but only for the system
  account and only while system access is on, with no file in every user's login, and a daemon
  of another version replaces it at once. Spawning the worker as the daemon's own child (through
  `launchctl asuser`, as system commands run) would keep the daemon responsible for it in the
  eyes of macOS unless it disclaimed that with a private `posix_spawn` attribute, and would
  need root at every step; a launchd job needs neither.

  **Launching.** `screen.start` with `launch` opens the app in the worker through LaunchServices
  (`NSWorkspace openApplicationAtURL:configuration:`, as `open -a` does) with its arguments and
  environment, activated, a new instance when `fresh`, then waits up to 10 s for that instance's
  first window. Chrome: `{ "app": "com.google.Chrome", "launch": { "args":
  ["--user-data-dir=<a folder of the agent's>", "--new-window", "https://…"] } }`. An Unreal
  game: its packaged `.app` path, or `UnrealEditor.app` with the `.uproject` as an argument.
  Without `launch`, the app must already run, for example started by a system command
  (`open -a "Google Chrome" --args …`, which runs in the same GUI session).

  **Permissions.** The worker needs Screen Recording (capture, and the app's audio on macOS 13
  and later) and Accessibility (posting events). It asks for both when it starts
  (`CGRequestScreenCaptureAccess`, `CGRequestPostEventAccess`), and while either is missing
  shows a small window listing each with its state, updated every second, an "Open Settings"
  button for each (`x-apple.systempreferences:` links), a "Restart" button (macOS may apply a
  Screen Recording grant only to a new process; launchd starts the worker again) and "Later".
  It hides itself once both are granted. Opening the bundle (Finder, `open`) shows the same
  window. A person must click Allow once per Mac: nothing grants these silently except an MDM
  profile, and a PPPC profile can pre-grant Accessibility but not Screen Recording (which it may
  only let a standard user allow). Automation and the microphone are not needed.

  The grants belong to the bundle's code signature. Signed with a Developer ID, its designated
  requirement is the Team ID and the bundle ID, so they survive updates. Signed ad hoc (what the
  installer does without an identity, `HAPPY_CODESIGN_IDENTITY` naming one), the requirement is
  the binary's hash, and every new binary in the bundle needs the person to allow it again. The
  daemon therefore replaces the bundle's binary only when the worker protocol changes
  (`screen-agent --protocol`), not on every update.
* **Windows** answers `screen.start` with `not_supported`.

## Agents

An agent sees and drives a stream without the relay: `screen.snapshot` and `screen.act` (api.md)
come from the control plane over the link. A snapshot is the newest captured frame before
encoding (captured at once when no layer is watched), scaled down to `maxWidth`, as JPEG or PNG.
An act turns each action into the input events a viewer would send (`MoveAbs` at the snapshot
point scaled to the captured frame, `Buttons`, `Wheel`, `Key`, `Text`) and applies them through
the same sink, as one more controller with its own held keys and buttons, merged with the
viewers' (a key is down while any controller holds it). They are released at the end of the
call unless `hold`, and when the stream stops. Silence never releases them: an agent between
calls is not a viewer that went away.

## Residual risks

The shared relay token can be extracted from any client. Its holder can see that streams exist,
their sizes and their timing, but no content: everything except catalogs is sealed. What they
publish under a viewer path is dropped, because the host follows only allow-listed viewer IDs and
opens their input with keys only the cluster and the host can derive.
