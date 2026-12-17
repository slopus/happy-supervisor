# yawc 0.5.0, patched

This is [yawc](https://github.com/infinitefield/yawc) 0.5.0 as published on crates.io
(MPL-2.0, see `LICENSE`), with one change:

* `Frame::without_compression()` marks a message to be sent uncompressed, RSV1 clear, on a
  connection that negotiated permessage-deflate. RFC 7692 lets a sender choose per message; with
  context takeover both sides' DEFLATE history just skips the message. The receiving side needs
  no change. Files: `src/frame.rs` (the `skip_compression` field and the method),
  `src/native/streaming.rs` (`start_send` honours it).

happy-supervisor sends file contents and tunnelled bytes this way: they rarely compress, and
compressing them capped a computer's link at about 85 MB/s on a fast core (docs/api.md,
Compression). Drop this copy once upstream yawc offers the same.
