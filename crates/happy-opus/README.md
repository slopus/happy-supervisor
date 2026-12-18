# happy-opus

Opus ([RFC 6716](https://www.rfc-editor.org/rfc/rfc6716)) in safe, pure Rust, for the audio of
happy-stream: a CELT-only encoder whose packets any conforming Opus decoder plays (Chromium's
WebCodecs `AudioDecoder` among them), and, behind the `decoder` feature, a CELT-only decoder.

The crate is `#![forbid(unsafe_code)]`, has no dependencies, and links no C. Its CELT layer is a
port of the float build of libopus 1.3.1, and it is bit-exact with it (see Verification).

## Scope

| | |
|---|---|
| Mode | CELT only. **SILK and hybrid are out of scope**: the encoder never produces them, and the decoder rejects them with `Error::Unsupported`. |
| Sample rate | 48 kHz only, no resampling. |
| Channels | Mono and stereo (interleaved). Below about 24 kbit/s per channel the encoder codes stereo input as mid only, as libopus does. |
| Frames | 2.5, 5, 10 (default) and 20 ms, one frame per packet (TOC code 0, §3.1). |
| Rate control | CBR and constrained VBR. The bitrate is clamped to 0.5–300 kbit/s per channel and at most 1275 bytes per packet; when fewer than 3 bytes fit a frame, the encoder sends a packet the decoder conceals, as libopus does. |
| Bandwidth | Chosen from the bitrate as libopus does for music: fullband above about 12 kbit/s at 20 ms mono. |
| CELT tools | Range coder, pre-emphasis, MDCT, transient detection and short blocks, TF analysis and resolution, spreading decision, coarse/fine/final energy quantization, bit allocation with dynalloc and trim, PVQ with stereo intensity and dual stereo, anti-collapse, and the pitch pre-filter (complexity 5 and up). |
| Decoder | Every frame packing (codes 0 to 3), packet loss concealment, `decode_i16` soft clipping as `opus_decode` does. |

Not implemented, compared with libopus: SILK and hybrid modes, the tonality/music analysis
(libopus runs it at complexity 7 and up; it affects the bitrate boost of tonal frames and the
voice/music bandwidth estimate), DTX, in-band FEC, multistream/surround, sample rates other
than 48 kHz, and the `opus_encoder_ctl` knobs beyond bitrate and complexity.

## API

```rust
use happy_opus::{Config, Decoder, Encoder, FrameMs};

let mut enc = Encoder::new(Config {
    sample_rate: 48_000,
    channels: 2,
    frame_ms: FrameMs::Ms10,
    bitrate: 128_000,
    vbr: true, // constrained VBR; false for CBR
    complexity: 10,
})?;
let pcm = vec![0.0f32; enc.frame_size() * 2]; // exactly one frame, interleaved
let mut packet = Vec::new();
enc.encode_float(&pcm, &mut packet)?; // or encode_i16
enc.lookahead(); // 120 samples: the decoder's pre-skip (Ogg) or initial padding (WebCodecs)

let mut dec = Decoder::new(2)?; // feature "decoder"
let mut out = Vec::new();
dec.decode_float(Some(&packet), &mut out)?; // None conceals a lost packet
```

`Config::default()` is the happy-stream setting above. `set_bitrate`, `set_complexity`,
`reset` and `final_range` (the range coder state libopus reports, for comparisons) complete it.

## Verification

```sh
cargo test -p happy-opus --all-features
```

* `tests/roundtrip.rs`: our encoder into our decoder. SNR and segmental SNR floors on sweeps,
  music-like harmonics, drums, clicks, noise and silence; every frame size × channel count ×
  CBR/VBR × 32 to 256 kbit/s; VBR average rate; i16 input; reset; packet loss.
* `tests/reference.rs` (needs `ffmpeg` with libopus): our packets in an Ogg file, decoded by
  ffmpeg's libopus decoder and its native Opus decoder, compared with our decoder (SNR, a
  Rust port of `opus_compare`, spectral deviation), and the quality of our encoder compared
  with libopus' own on the same signals.
* `tests/libopus.rs`: bit-exactness against libopus' `opus_demo`, run as a program and never
  linked. Build it with `tests/oracle/build-opus-demo.sh <libopus 1.3.1 source> <dir>` and set
  `HAPPY_OPUS_DEMO=<dir>/opus_demo` (complexity 0 to 6) and
  `HAPPY_OPUS_DEMO_NO_ANALYSIS=<dir>/opus_demo-no-analysis` (complexity 7 to 10, with the
  tonality analysis switched off, as here). Each test is skipped when its variable is unset.
  It checks every packet byte and final range of our encoder over mono/stereo, all four frame
  sizes, CBR/CVBR at 12 to 320 kbit/s and five signals, and every decoded sample of our
  decoder, including concealment of lost packets.
* `tests/fuzz.rs`: random, corrupted and truncated packets into the decoder, and NaN, infinite
  and random-setting input into the encoder; no panics and finite output.
  `HAPPY_OPUS_FUZZ_ITERS` sets the cases per test (default 20 000).
* `examples/bench.rs`: `cargo run --release -p happy-opus --features decoder --example bench`.

Results on core (AMD Threadripper 7960X), for 48 kHz stereo, 10 ms, 128 kbit/s CVBR:

| | |
|---|---|
| Encoder vs libopus 1.3.1 | Bit-exact: 504 000 packets at complexity 0–6, 288 000 at 7–10 (no analysis) |
| Decoder vs libopus 1.3.1 | Sample-exact, including concealment (20.7 M samples); final ranges match |
| ffmpeg libopus / native decoders | Accept every packet; 85–88 dB SNR against our decoder, `opus_compare` 98–100 % |
| Round trip SNR / segmental SNR | sweep 15.2 / 26.4 dB, music 28.6 / 29.7, drums 15.4 / 19.6, clicks 20.7 / 22.1, noise 1.8 / 1.8 (libopus' encoder: the same within 0.5 dB) |
| Encode, per 10 ms stereo frame | 80 µs at complexity 10, 56 µs at 5, 23 µs at 0 (libopus: about 50 µs at 10) |
| Decode, per 10 ms stereo frame | 16 µs |

The RFC 6716 test vectors are not in the tests: they cover SILK and hybrid as well, and the
decoder is checked sample by sample against libopus instead.

## Tables

`src/tables.rs` is generated from the libopus sources:
`tools/gentables.py <libopus source> src/tables.rs`.

## License

MIT, and the BSD-3-Clause license of libopus for the ported code: see [NOTICE](NOTICE).
