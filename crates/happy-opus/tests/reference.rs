//! Conformance against an external reference: libopus and FFmpeg's own Opus decoder, run as
//! `ffmpeg` processes (never linked). Our packets go into an Ogg Opus file; each reference
//! decoder must decode every packet without an error, and its output must match ours. The
//! same signals are also coded by libopus' own encoder (CELT-only, `-application lowdelay`) to
//! compare quality. Skipped when `ffmpeg` is not installed.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;
use happy_opus::{Config, Decoder, FrameMs};

fn have_ffmpeg() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("happy-opus-reference");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn f32_bytes(x: &[f32]) -> Vec<u8> {
    x.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn f32_from(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

/// Runs ffmpeg with `args`, failing on any error it reports (`-xerror`, `-v error`), and
/// returns its stdout.
fn ffmpeg(args: &[&str]) -> Vec<u8> {
    let out = Command::new("ffmpeg")
        .args(["-hide_banner", "-nostdin", "-v", "error", "-xerror"])
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.trim().is_empty(),
        "ffmpeg {args:?}: {stderr}"
    );
    out.stdout
}

/// Decodes an Ogg Opus file with ffmpeg's `decoder` ("libopus" or "opus") to float.
fn reference_decode(ogg: &Path, decoder: &str, channels: usize) -> Vec<f32> {
    let ch = channels.to_string();
    // libopus decodes to 16 bits with soft clipping unless asked for floats.
    f32_from(&ffmpeg(&[
        "-c:a",
        decoder,
        "-request_sample_fmt",
        "flt",
        "-i",
        ogg.to_str().unwrap(),
        "-f",
        "f32le",
        "-ac",
        &ch,
        "-",
    ]))
}

/// Encodes `pcm` with libopus (CELT-only) and decodes it with libopus: the quality reference.
fn libopus_round_trip(name: &str, config: Config, pcm: &[f32]) -> Vec<f32> {
    let raw = scratch(&format!("{name}.f32"));
    std::fs::write(&raw, f32_bytes(pcm)).unwrap();
    let ogg = scratch(&format!("{name}.libopus.ogg"));
    let ch = config.channels.to_string();
    let ms = (config.frame_ms.samples() as f32 / 48.0).to_string();
    let rate = config.bitrate.to_string();
    ffmpeg(&[
        "-y",
        "-f",
        "f32le",
        "-ar",
        "48000",
        "-ac",
        &ch,
        "-i",
        raw.to_str().unwrap(),
        "-c:a",
        "libopus",
        "-application",
        "lowdelay",
        "-frame_duration",
        &ms,
        "-b:a",
        &rate,
        "-vbr",
        if config.vbr { "constrained" } else { "off" },
        ogg.to_str().unwrap(),
    ]);
    reference_decode(&ogg, "libopus", config.channels)
}

/// Our packets in an Ogg file, our own decoder's output with the pre-skip removed.
fn ours(name: &str, config: Config, pcm: &[f32]) -> (PathBuf, Vec<f32>, usize) {
    let (packets, ranges) = encode(config, pcm);
    let n = config.frame_ms.samples();
    let ogg = scratch(&format!("{name}.ogg"));
    std::fs::write(
        &ogg,
        ogg_opus(&packets, config.channels, 120, &vec![n; packets.len()]),
    )
    .unwrap();
    let mut dec = Decoder::new(config.channels).unwrap();
    let mut out = Vec::new();
    for (p, r) in packets.iter().zip(ranges) {
        dec.decode_float(Some(p), &mut out).unwrap();
        assert_eq!(dec.final_range(), r);
    }
    out.drain(..120 * config.channels);
    (ogg, out, packets.len())
}

fn worst_snr(reference: &[f32], out: &[f32], channels: usize) -> f64 {
    (0..channels)
        .map(|c| {
            snr(
                &channel(reference, channels, c),
                &channel(out, channels, c),
                0,
            )
        })
        .fold(f64::INFINITY, f64::min)
}

/// The largest 1/3-octave band level difference in dB, over bands at most 40 dB below the
/// loudest, between two mono signals.
fn spectral_deviation(a: &[f32], b: &[f32]) -> f64 {
    let (sa, sb) = (third_octave_spectrum(a), third_octave_spectrum(b));
    let top = sa.iter().map(|x| x.1).fold(f64::NEG_INFINITY, f64::max);
    sa.iter()
        .zip(&sb)
        .filter(|(x, _)| x.0 < 19_000.0 && x.1 > top - 40.0)
        .map(|(x, y)| (x.1 - y.1).abs())
        .fold(0.0, f64::max)
}

#[test]
fn reference_decoders_accept_and_match_our_stream() {
    if !have_ffmpeg() {
        eprintln!("ffmpeg not installed: skipped");
        return;
    }
    println!(
        "signal   mode | libopus dec vs ours: SNR    opus_compare | ffmpeg dec vs ours: SNR | SNR vs input: ours  libopus enc | spectrum dev: ours libopus"
    );
    for sig in all_signals(3.0) {
        for vbr in [false, true] {
            let config = Config {
                vbr,
                ..stream_config()
            };
            let name = format!("{}-{}", sig.name, if vbr { "cvbr" } else { "cbr" });
            let (ogg, own, packets) = ours(&name, config, &sig.pcm);
            let lib = reference_decode(&ogg, "libopus", 2);
            let native = reference_decode(&ogg, "opus", 2);
            // The Ogg end trimming keeps every sample we decoded but the pre-skip.
            assert_eq!(
                lib.len(),
                packets * 960 - 240,
                "{name}: libopus decoded every packet"
            );
            assert_eq!(
                native.len(),
                lib.len(),
                "{name}: ffmpeg decoded every packet"
            );
            let own = &own[..lib.len()];
            let (q, _) = opus_compare(&to_i16(&lib), &to_i16(own), 2);
            let lib_vs_ours = if sig.name == "silence" {
                f64::INFINITY
            } else {
                worst_snr(&lib, own, 2)
            };
            let native_vs_ours = if sig.name == "silence" {
                f64::INFINITY
            } else {
                worst_snr(&native, own, 2)
            };
            if sig.name == "silence" {
                assert!(
                    peak(&lib) < 1e-4 && peak(&native) < 1e-4,
                    "{name}: silence decodes silent"
                );
            }
            // The same decoder, float rounding apart (opus_compare passes at 0 or more).
            assert!(q >= 90.0, "{name}: opus_compare quality {q:.2}");
            assert!(
                lib_vs_ours > 60.0,
                "{name}: libopus vs ours {lib_vs_ours:.2} dB"
            );
            assert!(
                native_vs_ours > 40.0,
                "{name}: ffmpeg vs ours {native_vs_ours:.2} dB"
            );

            let reference = libopus_round_trip(&name, config, &sig.pcm);
            let n = lib.len().min(reference.len()).min(sig.pcm.len());
            let ours_snr = worst_snr(&sig.pcm[..n], &lib[..n], 2);
            let lib_snr = worst_snr(&sig.pcm[..n], &reference[..n], 2);
            let mono = |x: &[f32]| channel(&x[..n], 2, 0);
            let (dev_ours, dev_lib) = if sig.name == "silence" {
                (0.0, 0.0)
            } else {
                (
                    spectral_deviation(&mono(&sig.pcm), &mono(&lib)),
                    spectral_deviation(&mono(&sig.pcm), &mono(&reference)),
                )
            };
            println!(
                "{:8} {:4} | {lib_vs_ours:8.2} dB {q:8.2} %     | {native_vs_ours:8.2} dB            | {ours_snr:8.2} {lib_snr:8.2} dB     | {dev_ours:5.2} {dev_lib:5.2} dB",
                sig.name,
                if vbr { "cvbr" } else { "cbr" }
            );
            if sig.name != "silence" {
                // Our encoder is within a few dB of libopus' on every signal.
                assert!(
                    ours_snr > lib_snr - 3.0,
                    "{name}: ours {ours_snr:.2} dB, libopus {lib_snr:.2} dB"
                );
                assert!(
                    dev_ours < 3.0,
                    "{name}: spectral deviation {dev_ours:.2} dB"
                );
            }
        }
    }
}

#[test]
fn reference_decoders_accept_every_configuration() {
    if !have_ffmpeg() {
        eprintln!("ffmpeg not installed: skipped");
        return;
    }
    let pcm = drums(1.0);
    for frame_ms in [FrameMs::Ms2_5, FrameMs::Ms5, FrameMs::Ms10, FrameMs::Ms20] {
        for channels in [1, 2] {
            for (vbr, bitrate) in [
                (false, 24_000),
                (false, 128_000),
                (true, 64_000),
                (true, 320_000),
            ] {
                let config = Config {
                    channels,
                    frame_ms,
                    vbr,
                    bitrate,
                    ..Config::default()
                };
                let input = if channels == 1 {
                    channel(&pcm, 2, 0)
                } else {
                    pcm.clone()
                };
                let name = format!("cfg-{}-{channels}-{vbr}-{bitrate}", frame_ms.samples());
                let (ogg, own, packets) = ours(&name, config, &input);
                let lib = reference_decode(&ogg, "libopus", channels);
                let n = frame_ms.samples();
                assert_eq!(lib.len(), (packets * n - 120) * channels, "{name}");
                let own = &own[..lib.len()];
                let (q, _) = opus_compare(
                    &to_i16(&if channels == 1 {
                        lib.iter().flat_map(|&v| [v, v]).collect()
                    } else {
                        lib.clone()
                    }),
                    &to_i16(own),
                    channels,
                );
                let s = worst_snr(&lib, own, channels);
                println!("{name}: libopus vs ours {s:.2} dB, opus_compare {q:.2} %");
                assert!(q >= 90.0 && s > 60.0, "{name}: {s:.2} dB, {q:.2} %");
            }
        }
    }
}
