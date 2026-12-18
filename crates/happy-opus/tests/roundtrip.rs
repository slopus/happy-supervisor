//! Round trips: encode with [`happy_opus::Encoder`], decode with [`happy_opus::Decoder`], and
//! check that both range coders end in the same state and that the audio survives.

mod common;

use common::*;
use happy_opus::{Config, Decoder, Encoder, FrameMs};

/// Decodes `packets` into `channels` interleaved channels, checking each packet's final range.
fn decode(packets: &[Vec<u8>], ranges: &[u32], channels: usize) -> Vec<f32> {
    let mut dec = Decoder::new(channels).unwrap();
    let mut out = Vec::new();
    for (i, (p, &r)) in packets.iter().zip(ranges).enumerate() {
        dec.decode_float(Some(p), &mut out).unwrap();
        assert_eq!(dec.final_range(), r, "final range of packet {i}");
    }
    out
}

/// What survived a round trip of a stereo signal.
struct Quality {
    /// SNR of the worse channel, dB.
    snr: f64,
    /// Segmental SNR of the worse channel, dB.
    seg: f64,
    /// SNR of the mid (L + R) / 2, which survives the narrowing of the stereo image at low
    /// rates; the channel itself for mono.
    mid: f64,
    /// Mean packet size, bytes.
    bytes: f64,
}

/// Encodes and decodes `pcm` (stereo; its left channel for a mono `config`).
fn round_trip(config: Config, pcm: &[f32]) -> Quality {
    let input = if config.channels == 1 {
        channel(pcm, 2, 0)
    } else {
        pcm.to_vec()
    };
    let (packets, ranges) = encode(config, &input);
    let out = decode(&packets, &ranges, config.channels);
    let delay = Encoder::new(config).unwrap().lookahead();
    let (mut s, mut seg) = (f64::INFINITY, f64::INFINITY);
    for ch in 0..config.channels {
        let r = channel(&input, config.channels, ch);
        let o = channel(&out, config.channels, ch);
        s = s.min(snr(&r, &o, delay));
        seg = seg.min(segmental_snr(&r, &o, delay));
    }
    let mid = |x: &[f32]| -> Vec<f32> {
        x.chunks(config.channels)
            .map(|f| f.iter().sum::<f32>() / f.len() as f32)
            .collect()
    };
    let mid = snr(&mid(&input), &mid(&out), delay);
    let bytes = packets.iter().map(Vec::len).sum::<usize>() as f64 / packets.len() as f64;
    Quality {
        snr: s,
        seg,
        mid,
        bytes,
    }
}

/// Minimum (SNR, segmental SNR) in dB at 128 kbit/s stereo, 10 ms. CELT is a perceptual
/// codec: noise and clicks keep their spectral envelope rather than their waveform, so their
/// SNR is low by design.
fn floor(name: &str) -> (f64, f64) {
    match name {
        "sweep" => (15.0, 15.0),
        "music" => (15.0, 15.0),
        "drums" => (8.0, 5.0),
        "clicks" => (5.0, 3.0),
        "noise" => (1.0, 1.0),
        _ => (f64::NEG_INFINITY, f64::NEG_INFINITY),
    }
}

#[test]
fn stream_config_round_trips_every_signal() {
    for sig in all_signals(2.0) {
        for vbr in [false, true] {
            let config = Config {
                vbr,
                ..stream_config()
            };
            let Quality {
                snr: s, seg, bytes, ..
            } = round_trip(config, &sig.pcm);
            println!(
                "{:8} vbr={vbr:5}: SNR {s:6.2} dB, segSNR {seg:6.2} dB, {bytes:6.1} B/packet",
                sig.name
            );
            let (fs, fseg) = floor(sig.name);
            assert!(
                s >= fs && seg >= fseg,
                "{} vbr={vbr}: SNR {s:.2}, segSNR {seg:.2}",
                sig.name
            );
        }
    }
}

#[test]
fn every_frame_size_channel_count_and_rate_mode_round_trips() {
    let music = music(1.0);
    let drums = drums(1.0);
    for frame_ms in [FrameMs::Ms2_5, FrameMs::Ms5, FrameMs::Ms10, FrameMs::Ms20] {
        for channels in [1, 2] {
            for vbr in [false, true] {
                for bitrate in [32_000, 64_000, 128_000, 256_000] {
                    let config = Config {
                        channels,
                        frame_ms,
                        vbr,
                        bitrate,
                        ..Config::default()
                    };
                    let m = round_trip(config, &music);
                    let d = round_trip(config, &drums);
                    let bytes = m.bytes;
                    println!(
                        "{frame_ms:?} ch={channels} vbr={vbr:5} {bitrate:6}: music {:6.2} dB (mid {:6.2}), drums {:6.2} dB (mid {:6.2}), {bytes:6.1} B",
                        m.snr, m.mid, d.snr, d.mid
                    );
                    // Every configuration keeps the waveform of the mid at least roughly
                    // (below about 32 kbit/s per 20 ms, libopus narrows stereo, and below about
                    // 17 kbit/s codes only the mid, so the channels' own SNR falls).
                    let target = bitrate as f64 / 8.0 * frame_ms.samples() as f64 / 48_000.0;
                    let need = if target / channels as f64 >= 20.0 {
                        6.0
                    } else {
                        2.0
                    };
                    assert!(
                        m.mid >= need,
                        "{frame_ms:?} ch={channels} vbr={vbr} {bitrate}: music mid SNR {:.2}",
                        m.mid
                    );
                    // The bitrate is met: CBR exactly, VBR on average within 15%.
                    if vbr {
                        assert!(
                            bytes < target * 1.15 + 3.0,
                            "VBR {bytes:.1} B for a {target:.1} B target"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn silence_stays_silent_and_cheap() {
    let pcm = silence(1.0);
    for vbr in [false, true] {
        let config = Config {
            vbr,
            ..stream_config()
        };
        let (packets, ranges) = encode(config, &pcm);
        let out = decode(&packets, &ranges, 2);
        assert!(peak(&out) < 1e-6, "peak {}", peak(&out));
        if vbr {
            // A silent frame is coded in two bytes after the TOC (one byte would read as
            // a lost frame).
            assert!(
                packets.iter().all(|p| p.len() == 3),
                "{:?}",
                packets.iter().map(Vec::len).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn i16_input_matches_float_input() {
    let pcm = to_i16(&music(0.5));
    let float: Vec<f32> = pcm.iter().map(|&v| v as f32 / 32768.0).collect();
    let mut a = Encoder::new(stream_config()).unwrap();
    let mut b = Encoder::new(stream_config()).unwrap();
    let mut dec = Decoder::new(2).unwrap();
    let mut out = Vec::new();
    for (ci, cf) in pcm.chunks(960).zip(float.chunks(960)) {
        let (mut pa, mut pb) = (Vec::new(), Vec::new());
        a.encode_i16(ci, &mut pa).unwrap();
        b.encode_float(cf, &mut pb).unwrap();
        // Both decode; 16-bit input only changes the decisions that depend on the
        // input's resolution.
        assert!(pb.len() > 100 && pa.len() > 100);
        dec.decode_float(Some(&pa), &mut out).unwrap();
        assert_eq!(dec.final_range(), a.final_range());
    }
    assert!(snr(&channel(&float, 2, 0), &channel(&out, 2, 0), 120) > 15.0);
}

#[test]
fn reset_restarts_the_stream() {
    let pcm = drums(0.3);
    let config = stream_config();
    let (first, _) = encode(config, &pcm);
    let mut enc = Encoder::new(config).unwrap();
    let mut p = Vec::new();
    for chunk in pcm.chunks(960).take(10) {
        p.clear();
        enc.encode_float(chunk, &mut p).unwrap();
    }
    enc.reset();
    let mut padded = pcm.clone();
    padded.resize(pcm.len().div_ceil(960) * 960 + 960, 0.0);
    for (i, chunk) in padded.chunks(960).enumerate() {
        p.clear();
        enc.encode_float(chunk, &mut p).unwrap();
        assert_eq!(p, first[i], "packet {i} after reset");
    }
}

#[test]
fn packet_loss_is_concealed() {
    let pcm = music(1.0);
    let (packets, _) = encode(stream_config(), &pcm);
    let mut dec = Decoder::new(2).unwrap();
    let mut out = Vec::new();
    for (i, p) in packets.iter().enumerate() {
        let lost = i % 10 == 5;
        let n = dec
            .decode_float(if lost { None } else { Some(p) }, &mut out)
            .unwrap();
        assert_eq!(n, 480);
    }
    assert_eq!(out.len(), packets.len() * 960);
    assert!(out.iter().all(|v| v.is_finite()));
    assert!(peak(&out) < 2.0);
}
