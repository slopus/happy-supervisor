//! Encode (and decode) speed for happy-stream's audio: 48 kHz stereo, 10 ms frames,
//! 128 kbit/s. Run it optimized:
//!
//! ```text
//! cargo run --release -p happy-opus --features decoder --example bench
//! ```

use std::time::Instant;

use happy_opus::{Config, Decoder, Encoder, FrameMs};

fn main() {
    // Ten seconds of a harmonic signal with noise and clicks, so that every tool runs.
    let n = 48_000 * 10;
    let mut seed = 1u32;
    let pcm: Vec<f32> = (0..n)
        .flat_map(|i| {
            let t = i as f32 / 48_000.0;
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise = (seed >> 9) as f32 / (1 << 23) as f32 - 1.0;
            let tone: f32 = (1..6)
                .map(|h| (2.0 * std::f32::consts::PI * 220.0 * h as f32 * t).sin() / h as f32)
                .sum();
            let click = if i % 12_000 < 32 { 0.5 } else { 0.0 };
            let l = 0.3 * tone + 0.05 * noise + click;
            [l, 0.8 * l - 0.03 * noise]
        })
        .collect();
    for complexity in [10, 5, 0] {
        for vbr in [true, false] {
            let config = Config {
                frame_ms: FrameMs::Ms10,
                bitrate: 128_000,
                vbr,
                complexity,
                ..Config::default()
            };
            let mut enc = Encoder::new(config).unwrap();
            let frame = enc.frame_size() * 2;
            let mut packets = Vec::new();
            let start = Instant::now();
            for chunk in pcm.chunks_exact(frame) {
                let mut p = Vec::new();
                enc.encode_float(chunk, &mut p).unwrap();
                packets.push(p);
            }
            let encode = start.elapsed() / packets.len() as u32;
            let mut dec = Decoder::new(2).unwrap();
            let mut out = Vec::with_capacity(pcm.len());
            let start = Instant::now();
            for p in &packets {
                dec.decode_float(Some(p), &mut out).unwrap();
            }
            let decode = start.elapsed() / packets.len() as u32;
            println!(
                "complexity {complexity:2} {}: encode {:6.1} µs, decode {:6.1} µs per 10 ms stereo frame",
                if vbr { "cvbr" } else { "cbr " },
                encode.as_secs_f64() * 1e6,
                decode.as_secs_f64() * 1e6
            );
        }
    }
}
