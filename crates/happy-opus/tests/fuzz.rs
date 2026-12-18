//! Robustness: the decoder takes random and corrupted packets, and the encoder takes hostile
//! input and settings, without a panic, and with finite output. `HAPPY_OPUS_FUZZ_ITERS`
//! scales the number of cases (default 20000 per test).

mod common;

use common::*;
use happy_opus::{Config, Decoder, Encoder, FrameMs};

fn iters() -> usize {
    std::env::var("HAPPY_OPUS_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

/// Decodes `packet` into a mono and a stereo decoder; both must either decode or refuse it,
/// and what they decode must be finite (garbage can decode loud: CELT band gains reach
/// 2^32, in libopus too).
fn decode_both(decoders: &mut [Decoder; 2], packet: Option<&[u8]>) {
    for (i, dec) in decoders.iter_mut().enumerate() {
        let mut out = Vec::new();
        if let Ok(n) = dec.decode_float(packet, &mut out) {
            assert_eq!(out.len(), n * (i + 1));
            assert!(n <= 5760, "{n} samples");
            assert!(out.iter().all(|v| v.is_finite()), "{packet:?}");
        }
        let mut out16 = Vec::new();
        let _ = dec.decode_i16(packet, &mut out16);
    }
}

fn decoders() -> [Decoder; 2] {
    [Decoder::new(1).unwrap(), Decoder::new(2).unwrap()]
}

#[test]
fn decoder_survives_random_packets() {
    let mut rng = Rng(0x5EED_0001);
    let mut decs = decoders();
    for i in 0..iters() {
        let len = (rng.next_u64() % 1600) as usize;
        let mut p: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        // Mostly CELT TOCs, so that the payload reaches the CELT decoder.
        if !p.is_empty() && !rng.next_u64().is_multiple_of(4) {
            p[0] |= 0x80;
        }
        let lost = rng.next_u64().is_multiple_of(16);
        decode_both(&mut decs, if lost { None } else { Some(&p) });
        if i % 1000 == 999 {
            decs = decoders();
        }
    }
}

#[test]
fn decoder_survives_corrupted_packets() {
    let mut rng = Rng(0x5EED_0002);
    let mut originals = Vec::new();
    for (channels, frame_ms, bitrate) in [
        (2, FrameMs::Ms10, 128_000),
        (1, FrameMs::Ms2_5, 24_000),
        (2, FrameMs::Ms20, 320_000),
        (2, FrameMs::Ms5, 12_000),
    ] {
        let config = Config {
            channels,
            frame_ms,
            bitrate,
            ..Config::default()
        };
        let pcm = drums(0.5);
        let pcm = if channels == 1 {
            channel(&pcm, 2, 0)
        } else {
            pcm
        };
        originals.extend(encode(config, &pcm).0);
    }
    let mut decs = decoders();
    for _ in 0..iters() {
        let mut p = originals[(rng.next_u64() % originals.len() as u64) as usize].clone();
        match rng.next_u64() % 4 {
            // Flip a few bits.
            0 => {
                for _ in 0..1 + rng.next_u64() % 8 {
                    let at = (rng.next_u64() % p.len() as u64) as usize;
                    p[at] ^= 1 << (rng.next_u64() % 8);
                }
            }
            // Truncate.
            1 => p.truncate((rng.next_u64() % p.len() as u64) as usize),
            // Append garbage.
            2 => p.extend((0..rng.next_u64() % 64).map(|_| rng.next_u64() as u8)),
            // Another frame packing for the same payload (codes 1 to 3).
            _ => p[0] = (p[0] & !3) | (1 + rng.next_u64() % 3) as u8,
        }
        decode_both(&mut decs, Some(&p));
    }
}

#[test]
fn encoder_survives_hostile_input_and_settings() {
    let mut rng = Rng(0x5EED_0003);
    let specials = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        1e30,
        -1e30,
        3.0,
        f32::MIN_POSITIVE,
        -0.0,
    ];
    let frames = (iters() / 10).max(200);
    for channels in [1, 2] {
        for frame_ms in [FrameMs::Ms2_5, FrameMs::Ms5, FrameMs::Ms10, FrameMs::Ms20] {
            let mut enc = Encoder::new(Config {
                channels,
                frame_ms,
                ..Config::default()
            })
            .unwrap();
            let mut dec = Decoder::new(channels).unwrap();
            let n = enc.frame_size() * channels;
            for _ in 0..frames {
                if rng.next_u64().is_multiple_of(8) {
                    enc.set_bitrate((rng.next_u64() % 700_000) as u32);
                }
                if rng.next_u64().is_multiple_of(8) {
                    enc.set_complexity((rng.next_u64() % 12) as u8);
                }
                let pcm: Vec<f32> = (0..n)
                    .map(|_| match rng.next_u64() % 64 {
                        0 => specials[(rng.next_u64() % specials.len() as u64) as usize],
                        1..=8 => 0.0,
                        _ => rng.uniform() * 2.0,
                    })
                    .collect();
                let mut packet = Vec::new();
                let len = enc.encode_float(&pcm, &mut packet).unwrap();
                assert!((1..=1276).contains(&len));
                let mut out = Vec::new();
                dec.decode_float(Some(&packet), &mut out).unwrap();
                if packet.len() > 2 {
                    assert_eq!(dec.final_range(), enc.final_range());
                }
                assert!(out.iter().all(|v| v.is_finite()));
            }
        }
    }
}
