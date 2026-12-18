//! Bit-exactness against libopus itself, through its `opus_demo` program (never linked):
//!
//! * the encoder's packets and final range states must equal libopus' byte for byte, at every
//!   frame size, channel count, rate mode and complexity;
//! * the decoder's 16-bit output must equal libopus' sample for sample, with lost packets
//!   concealed.
//!
//! `HAPPY_OPUS_DEMO` names an `opus_demo` built from libopus 1.3.1 (float), for complexities
//! 0 to 6 and the decoder. At complexity 7 and up, libopus also runs its tonality analysis,
//! which this crate does not have: `HAPPY_OPUS_DEMO_NO_ANALYSIS` names an `opus_demo` built
//! without it, for complexities 7 to 10. `tests/oracle/build-opus-demo.sh` builds both. Each
//! test is skipped when its variable is unset.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use happy_opus::{Config, Decoder, Encoder, FrameMs};

fn demo(var: &str) -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os(var)?);
    assert!(path.is_file(), "{var} is not a file: {}", path.display());
    Some(path)
}

/// A file of its own for each call, as the tests run in parallel.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("happy-opus-libopus");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!("{}-{name}", NEXT.fetch_add(1, Ordering::Relaxed)))
}

fn run(demo: &Path, args: &[&str]) {
    let out = Command::new(demo).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "opus_demo {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The packets and final ranges of an `opus_demo -e` bitstream.
fn read_bitstream(data: &[u8]) -> Vec<(Vec<u8>, u32)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= data.len() {
        let len = u32::from_be_bytes(data[i..i + 4].try_into().unwrap()) as usize;
        let range = u32::from_be_bytes(data[i + 4..i + 8].try_into().unwrap());
        out.push((data[i + 8..i + 8 + len].to_vec(), range));
        i += 8 + len;
    }
    out
}

fn write_bitstream(packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (p, r) in packets {
        out.extend((p.len() as u32).to_be_bytes());
        out.extend(r.to_be_bytes());
        out.extend(p);
    }
    out
}

fn i16_bytes(x: &[i16]) -> Vec<u8> {
    x.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Encodes `pcm` (interleaved, `config.channels`) with libopus in its CELT-only mode.
fn libopus_encode(demo: &Path, config: Config, pcm: &[i16]) -> Vec<(Vec<u8>, u32)> {
    let raw = scratch("in.pcm");
    let bit = scratch("libopus.bit");
    std::fs::write(&raw, i16_bytes(pcm)).unwrap();
    let ms = match config.frame_ms {
        FrameMs::Ms2_5 => "2.5",
        FrameMs::Ms5 => "5",
        FrameMs::Ms10 => "10",
        FrameMs::Ms20 => "20",
    };
    run(
        demo,
        &[
            "-e",
            "restricted-lowdelay",
            "48000",
            &config.channels.to_string(),
            &config.bitrate.to_string(),
            if config.vbr { "-cvbr" } else { "-cbr" },
            "-framesize",
            ms,
            "-complexity",
            &config.complexity.to_string(),
            raw.to_str().unwrap(),
            bit.to_str().unwrap(),
        ],
    );
    read_bitstream(&std::fs::read(&bit).unwrap())
}

fn our_encode(config: Config, pcm: &[i16]) -> Vec<(Vec<u8>, u32)> {
    let mut enc = Encoder::new(config).unwrap();
    pcm.chunks_exact(enc.frame_size() * config.channels)
        .map(|frame| {
            let mut p = Vec::new();
            enc.encode_i16(frame, &mut p).unwrap();
            (p, enc.final_range())
        })
        .collect()
}

fn signals(secs: f32, channels: usize) -> Vec<(&'static str, Vec<i16>)> {
    all_signals(secs)
        .into_iter()
        .map(|s| {
            let pcm = if channels == 1 {
                channel(&s.pcm, 2, 0)
            } else {
                s.pcm
            };
            (s.name, to_i16(&pcm))
        })
        .collect()
}

fn encoder_matches(demo: &Path, complexities: &[u8]) {
    let mut checked = 0;
    for channels in [1, 2] {
        for frame_ms in [FrameMs::Ms2_5, FrameMs::Ms5, FrameMs::Ms10, FrameMs::Ms20] {
            // From fullband stereo down to narrowband mid-only, through narrowed stereo.
            for (vbr, bitrate) in [
                (false, 128_000),
                (true, 128_000),
                (true, 320_000),
                (true, 64_000),
                (false, 32_000),
                (true, 24_000),
                (false, 16_000),
                (true, 12_000),
            ] {
                for &complexity in complexities {
                    for (name, pcm) in signals(1.0, channels) {
                        let config = Config {
                            channels,
                            frame_ms,
                            vbr,
                            bitrate,
                            complexity,
                            ..Config::default()
                        };
                        let theirs = libopus_encode(demo, config, &pcm);
                        let ours = our_encode(config, &pcm);
                        // opus_demo flushes one more frame than the input holds.
                        assert!(theirs.len() >= ours.len());
                        for (i, (a, b)) in ours.iter().zip(&theirs).enumerate() {
                            assert!(
                                a == b,
                                "{name} {config:?}: packet {i} differs ({} vs {} bytes)",
                                a.0.len(),
                                b.0.len()
                            );
                        }
                        checked += ours.len();
                    }
                }
            }
        }
    }
    println!("{checked} packets identical to libopus' at complexities {complexities:?}");
}

#[test]
fn encoder_is_bit_exact_with_libopus() {
    let Some(demo) = demo("HAPPY_OPUS_DEMO") else {
        eprintln!("HAPPY_OPUS_DEMO not set: skipped");
        return;
    };
    encoder_matches(&demo, &[0, 1, 2, 3, 4, 5, 6]);
}

#[test]
fn encoder_is_bit_exact_with_libopus_without_analysis() {
    let Some(demo) = demo("HAPPY_OPUS_DEMO_NO_ANALYSIS") else {
        eprintln!("HAPPY_OPUS_DEMO_NO_ANALYSIS not set: skipped");
        return;
    };
    encoder_matches(&demo, &[7, 8, 9, 10]);
}

#[test]
fn decoder_is_sample_exact_with_libopus() {
    let Some(demo) = demo("HAPPY_OPUS_DEMO") else {
        eprintln!("HAPPY_OPUS_DEMO not set: skipped");
        return;
    };
    let mut checked = 0;
    for channels in [1, 2] {
        for frame_ms in [FrameMs::Ms2_5, FrameMs::Ms5, FrameMs::Ms10, FrameMs::Ms20] {
            for (vbr, bitrate) in [
                (false, 128_000),
                (true, 16_000),
                (false, 24_000),
                (true, 256_000),
            ] {
                for (name, pcm) in signals(1.5, channels) {
                    let config = Config {
                        channels,
                        frame_ms,
                        vbr,
                        bitrate,
                        complexity: 10,
                        ..Config::default()
                    };
                    let mut packets = our_encode(config, &pcm);
                    // Lose every seventh packet, and a burst of six that reaches the
                    // noise-based concealment.
                    for (i, p) in packets.iter_mut().enumerate() {
                        if i % 7 == 3 || (40..46).contains(&i) {
                            *p = (Vec::new(), 0);
                        }
                    }
                    let bit = scratch("ours.bit");
                    let out = scratch("libopus.pcm");
                    std::fs::write(&bit, write_bitstream(&packets)).unwrap();
                    run(
                        &demo,
                        &[
                            "-d",
                            "48000",
                            &channels.to_string(),
                            bit.to_str().unwrap(),
                            out.to_str().unwrap(),
                        ],
                    );
                    let theirs: Vec<i16> = std::fs::read(&out)
                        .unwrap()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| i16::from_le_bytes([b[0], b[1]]))
                        .collect();
                    let mut dec = Decoder::new(channels).unwrap();
                    let mut ours = Vec::new();
                    for (p, range) in &packets {
                        let lost = p.is_empty();
                        dec.decode_i16(if lost { None } else { Some(p) }, &mut ours)
                            .unwrap();
                        assert_eq!(dec.final_range(), *range, "{name} {config:?}: final range");
                    }
                    assert_eq!(ours.len(), theirs.len(), "{name} {config:?}");
                    if let Some(i) = ours.iter().zip(&theirs).position(|(a, b)| a != b) {
                        panic!(
                            "{name} {config:?}: sample {i} (packet {}) is {} instead of {}",
                            i / channels / frame_ms.samples(),
                            ours[i],
                            theirs[i]
                        );
                    }
                    checked += ours.len();
                }
            }
        }
    }
    println!("{checked} samples identical to libopus'");
}
