//! Opus (RFC 6716) in safe, pure Rust: a CELT-only encoder whose packets any conforming Opus
//! decoder plays, and, with the `decoder` feature, a CELT-only decoder.
//!
//! The CELT layer is a port of the float build of libopus 1.3.1 (see `NOTICE`). SILK and
//! hybrid modes are not implemented: the encoder never produces them, and the decoder rejects
//! them with [`Error::Unsupported`].
//!
//! ```
//! use happy_opus::{Config, Encoder};
//!
//! let mut enc = Encoder::new(Config::default()).unwrap();
//! let pcm = vec![0.0f32; enc.frame_size() * 2]; // 10 ms of interleaved stereo
//! let mut packet = Vec::new();
//! let len = enc.encode_float(&pcm, &mut packet).unwrap();
//! assert_eq!(len, packet.len());
//! ```

#![forbid(unsafe_code)]
// The DSP follows libopus loop for loop, indexing several arrays by band and channel, so that
// it can be checked against it line by line and stays bit-exact.
#![allow(clippy::needless_range_loop)]

mod bands;
mod celt_encoder;
mod cwrs;
#[cfg(feature = "decoder")]
mod decoder;
mod energy;
mod mdct;
mod pitch;
mod range;
mod rate;
#[rustfmt::skip]
mod tables;
mod vq;

#[cfg(feature = "decoder")]
pub use decoder::{Decoder, Packet, parse_packet};

use celt_encoder::{CeltEncoder, Rate};

/// The only sample rate: CELT codes 48 kHz natively, and this crate does not resample.
pub const SAMPLE_RATE: u32 = 48_000;

/// The duration of one Opus frame. 10 ms is the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FrameMs {
    /// 2.5 ms, 120 samples per channel.
    Ms2_5,
    /// 5 ms, 240 samples per channel.
    Ms5,
    /// 10 ms, 480 samples per channel.
    #[default]
    Ms10,
    /// 20 ms, 960 samples per channel.
    Ms20,
}

impl FrameMs {
    /// Samples per channel at 48 kHz.
    pub fn samples(self) -> usize {
        match self {
            FrameMs::Ms2_5 => 120,
            FrameMs::Ms5 => 240,
            FrameMs::Ms10 => 480,
            FrameMs::Ms20 => 960,
        }
    }
}

/// Encoder settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Must be 48 000.
    pub sample_rate: u32,
    /// 1 (mono) or 2 (stereo, interleaved).
    pub channels: usize,
    /// The frame duration.
    pub frame_ms: FrameMs,
    /// Bits per second, including the one-byte packet header. Clamped to what the frame
    /// size can carry: at least 3 bytes and at most 1276 bytes per packet.
    pub bitrate: u32,
    /// `false` for CBR (every packet the same size), `true` for constrained VBR, which keeps
    /// the average at `bitrate` and lets a frame use up to twice its share.
    pub vbr: bool,
    /// 0 to 10: how much analysis the encoder does (pitch pre-filter from 5, two-pass energy
    /// and spreading analysis, stereo angle optimization at 8 and above).
    pub complexity: u8,
}

impl Default for Config {
    /// 48 kHz stereo, 10 ms, 128 kbit/s, constrained VBR, complexity 10.
    fn default() -> Self {
        Config {
            sample_rate: SAMPLE_RATE,
            channels: 2,
            frame_ms: FrameMs::Ms10,
            bitrate: 128_000,
            vbr: true,
            complexity: 10,
        }
    }
}

/// What can go wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The configuration is not one this encoder supports.
    InvalidConfig(&'static str),
    /// The input is not exactly one frame: `expected` interleaved samples, `got` given.
    FrameSize { expected: usize, got: usize },
    /// A packet is malformed.
    InvalidPacket(&'static str),
    /// A packet uses SILK or hybrid mode, which this crate does not decode.
    Unsupported(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidConfig(why) => write!(f, "invalid Opus configuration: {why}"),
            Error::FrameSize { expected, got } => {
                write!(f, "expected {expected} interleaved samples, got {got}")
            }
            Error::InvalidPacket(why) => write!(f, "invalid Opus packet: {why}"),
            Error::Unsupported(why) => write!(f, "unsupported Opus packet: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Audio bandwidths of CELT-only packets (RFC 6716 §2): the coded band ends at 4, 8, 12 or
/// 20 kHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Bandwidth {
    Narrow,
    Wide,
    SuperWide,
    Full,
}

impl Bandwidth {
    /// One past the last coded CELT band.
    fn end_band(self) -> usize {
        match self {
            Bandwidth::Narrow => 13,
            Bandwidth::Wide => 17,
            Bandwidth::SuperWide => 19,
            Bandwidth::Full => 21,
        }
    }
}

/// A CELT-only Opus encoder (48 kHz). It chooses the coded bandwidth and, for stereo input,
/// whether to code stereo or mid-only from the bitrate as libopus does, so that above about
/// 24 kbit/s per channel (at 10 ms) it codes fullband stereo.
pub struct Encoder {
    config: Config,
    celt: CeltEncoder,
    hp_mem: [f32; 2],
    buf: Vec<f32>,
    /// No frame has been coded yet: the bandwidth decision has no hysteresis.
    first: bool,
    bandwidth: Bandwidth,
    stream_channels: usize,
    /// The stereo width (Q14) the last frame was narrowed to.
    stereo_width_q14: i32,
}

impl Encoder {
    /// An encoder for `config`.
    pub fn new(config: Config) -> Result<Self, Error> {
        if config.sample_rate != SAMPLE_RATE {
            return Err(Error::InvalidConfig("sample_rate must be 48000"));
        }
        if config.channels != 1 && config.channels != 2 {
            return Err(Error::InvalidConfig("channels must be 1 or 2"));
        }
        if config.complexity > 10 {
            return Err(Error::InvalidConfig("complexity must be 0 to 10"));
        }
        Ok(Encoder {
            config,
            celt: CeltEncoder::new(config.channels, config.complexity as i32, 24),
            hp_mem: [0.0; 2],
            buf: Vec::with_capacity(960 * 2),
            first: true,
            bandwidth: Bandwidth::Full,
            stream_channels: config.channels,
            stereo_width_q14: 1 << 14,
        })
    }

    /// The configuration, with any later [`set_bitrate`](Self::set_bitrate).
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Samples per channel in one frame.
    pub fn frame_size(&self) -> usize {
        self.config.frame_ms.samples()
    }

    /// The encoder's delay in samples per channel: a decoder's output lags the input by this
    /// much (the Ogg pre-skip).
    pub fn lookahead(&self) -> usize {
        rate::OVERLAP
    }

    /// Changes the target bitrate from the next frame on.
    pub fn set_bitrate(&mut self, bitrate: u32) {
        self.config.bitrate = bitrate;
    }

    /// Changes the complexity (0 to 10, clamped) from the next frame on.
    pub fn set_complexity(&mut self, complexity: u8) {
        self.config.complexity = complexity.min(10);
        self.celt.set_complexity(self.config.complexity as i32);
    }

    /// Forgets all history, as if the encoder were new.
    pub fn reset(&mut self) {
        self.celt.reset();
        self.hp_mem = [0.0; 2];
        self.first = true;
        self.bandwidth = Bandwidth::Full;
        self.stream_channels = self.config.channels;
        self.stereo_width_q14 = 1 << 14;
    }

    /// The final state of the range coder after the last packet. A decoder that decoded the
    /// packet correctly ends in the same state (RFC 6716 §4.1.6, `OPUS_GET_FINAL_RANGE`).
    pub fn final_range(&self) -> u32 {
        self.celt.final_range()
    }

    /// Encodes one frame of interleaved float samples (full scale ±1.0) and appends the Opus
    /// packet to `out`. Returns the packet's length.
    pub fn encode_float(&mut self, pcm: &[f32], out: &mut Vec<u8>) -> Result<usize, Error> {
        self.celt.set_lsb_depth(24);
        self.encode(pcm, out)
    }

    /// Encodes one frame of interleaved 16-bit samples and appends the Opus packet to `out`.
    /// Returns the packet's length.
    pub fn encode_i16(&mut self, pcm: &[i16], out: &mut Vec<u8>) -> Result<usize, Error> {
        let pcm: Vec<f32> = pcm.iter().map(|&s| s as f32 * (1.0 / 32768.0)).collect();
        self.celt.set_lsb_depth(16);
        self.encode(&pcm, out)
    }

    fn encode(&mut self, pcm: &[f32], out: &mut Vec<u8>) -> Result<usize, Error> {
        let n = self.frame_size();
        let c = self.config.channels;
        if pcm.len() != n * c {
            return Err(Error::FrameSize {
                expected: n * c,
                got: pcm.len(),
            });
        }
        // A 3 Hz DC blocker, as libopus applies before CELT.
        self.buf.clear();
        self.buf.extend_from_slice(pcm);
        let coef = 6.3f32 * 3.0 / SAMPLE_RATE as f32;
        let coef2 = 1.0 - coef;
        for ch in 0..c {
            let mut m = self.hp_mem[ch];
            for i in 0..n {
                let x = self.buf[i * c + ch];
                self.buf[i * c + ch] = x - m;
                m = coef * x + 1e-30 + coef2 * m;
            }
            self.hp_mem[ch] = m;
        }
        // Silence anything that is not a finite, sane signal, as libopus does.
        let energy: f32 = self.buf.iter().map(|v| v * v).sum();
        #[allow(clippy::neg_cmp_op_on_partial_ord)]
        if !(energy < 1e9) {
            self.buf.fill(0.0);
            self.hp_mem = [0.0; 2];
        }
        let frame_rate = (SAMPLE_RATE as usize / n) as i32;
        // OPUS_SET_BITRATE's limits; CBR rounds the rate to whole bytes.
        let mut bitrate = (self.config.bitrate as i32).clamp(500, 300_000 * c as i32);
        let mut max_bytes = 1276;
        if !self.config.vbr {
            let frame_rate12 = 12 * frame_rate;
            max_bytes = ((12 * bitrate / 8 + frame_rate12 / 2) / frame_rate12).min(1276);
            bitrate = max_bytes * frame_rate12 * 8 / 12;
            max_bytes = max_bytes.max(1);
        }
        let complexity = self.config.complexity as i32;
        // Too few bytes to code anything: a packet with no frame data, which decoders conceal.
        if max_bytes < 3 || bitrate < 3 * frame_rate * 8 {
            let toc = self.toc(self.bandwidth, self.stream_channels);
            if !self.config.vbr && max_bytes == 2 {
                // Code 3 with one empty frame, to keep the constant size.
                out.extend_from_slice(&[toc | 3, 1]);
            } else {
                out.push(toc);
            }
            return Ok(if !self.config.vbr {
                max_bytes as usize
            } else {
                1
            });
        }
        // The libopus decisions for a CELT-only stream with no tonality analysis (its voice
        // estimate is then 48/128).
        const VOICE_EST: i32 = 48;
        if c == 2 {
            let equiv = equiv_rate(bitrate, 2, frame_rate, self.config.vbr, false, complexity);
            let mut threshold = 17_000 + ((VOICE_EST * VOICE_EST * (19_000 - 17_000)) >> 14);
            threshold += if self.stream_channels == 2 {
                -1000
            } else {
                1000
            };
            self.stream_channels = if equiv > threshold { 2 } else { 1 };
        }
        let stream_channels = self.stream_channels;
        let equiv = equiv_rate(
            bitrate,
            stream_channels as i32,
            frame_rate,
            self.config.vbr,
            true,
            complexity,
        );
        // Music thresholds, interpolated towards voice; mono and stereo share them.
        let interpolate =
            |music: i32, voice: i32| music + ((VOICE_EST * VOICE_EST * (voice - music)) >> 14);
        let thresholds = [
            (
                Bandwidth::Full,
                interpolate(12_000, 14_000),
                interpolate(2000, 2000),
            ),
            (
                Bandwidth::SuperWide,
                interpolate(11_000, 13_500),
                interpolate(1000, 1000),
            ),
            // Wideband against mediumband, which CELT codes as wideband.
            (
                Bandwidth::Wide,
                interpolate(9000, 9000),
                interpolate(700, 700),
            ),
        ];
        let mut bandwidth = Bandwidth::Narrow;
        for (bw, mut threshold, hysteresis) in thresholds {
            if !self.first {
                threshold += if self.bandwidth >= bw {
                    -hysteresis
                } else {
                    hysteresis
                };
            }
            if equiv >= threshold {
                bandwidth = bw;
                break;
            }
        }
        // Mediumband (the last step down) is coded as wideband too.
        if bandwidth == Bandwidth::Narrow {
            let mut threshold = interpolate(9000, 9000);
            if !self.first {
                threshold += if self.bandwidth >= Bandwidth::Wide {
                    -700
                } else {
                    700
                };
            }
            if equiv >= threshold {
                bandwidth = Bandwidth::Wide;
            }
        }
        self.bandwidth = bandwidth;
        // Narrow the stereo image below 32 kbit/s.
        if c == 2 {
            let width_q14 = if equiv > 32_000 {
                16_384
            } else if equiv < 16_000 {
                0
            } else {
                16_384 - 2048 * (32_000 - equiv) / (equiv - 14_000)
            };
            if self.stereo_width_q14 < 1 << 14 || width_q14 < 1 << 14 {
                stereo_fade(
                    &mut self.buf,
                    self.stereo_width_q14 as f32 * (1.0 / 16384.0),
                    width_q14 as f32 * (1.0 / 16384.0),
                );
                self.stereo_width_q14 = width_q14;
            }
        }
        let (celt_bytes, rate) = if self.config.vbr {
            // CELT's own limit.
            (1275, Rate::ConstrainedVbr(bitrate.min(260_000 * c as i32)))
        } else {
            (max_bytes as usize - 1, Rate::Cbr)
        };
        let payload = self.celt.encode(
            &self.buf,
            n,
            celt_bytes,
            rate,
            bandwidth.end_band(),
            stream_channels,
        );
        self.first = false;
        out.push(self.toc(bandwidth, stream_channels));
        out.extend_from_slice(&payload);
        Ok(payload.len() + 1)
    }

    /// The TOC byte (§3.1) of a one-frame (code 0) CELT-only packet: configs 16 to 31.
    fn toc(&self, bandwidth: Bandwidth, stream_channels: usize) -> u8 {
        let period = match self.config.frame_ms {
            FrameMs::Ms2_5 => 0,
            FrameMs::Ms5 => 1,
            FrameMs::Ms10 => 2,
            FrameMs::Ms20 => 3,
        };
        let bw = match bandwidth {
            Bandwidth::Narrow => 0,
            Bandwidth::Wide => 1,
            Bandwidth::SuperWide => 2,
            Bandwidth::Full => 3,
        };
        0x80 | (bw << 5) | (period << 3) | (((stream_channels == 2) as u8) << 2)
    }
}

/// libopus `compute_equiv_rate`: the rate of 20 ms, complexity 10 VBR frames that codes as
/// well as `bitrate` does here, which its mode decisions use.
fn equiv_rate(
    bitrate: i32,
    channels: i32,
    frame_rate: i32,
    vbr: bool,
    celt: bool,
    complexity: i32,
) -> i32 {
    let mut equiv = bitrate;
    if frame_rate > 50 {
        equiv -= (40 * channels + 20) * (frame_rate - 50);
    }
    if !vbr {
        equiv -= equiv / 12;
    }
    equiv = equiv * (90 + complexity) / 100;
    // Without the pitch pre-filter (complexity below 5), CELT is about 10% worse.
    if celt && complexity < 5 {
        equiv = equiv * 9 / 10;
    }
    equiv
}

/// libopus `stereo_fade`: moves the stereo width (the side's gain) from `g1` to `g2` over
/// the overlap, then keeps `g2`.
fn stereo_fade(pcm: &mut [f32], g1: f32, g2: f32) {
    let (g1, g2) = (1.0 - g1, 1.0 - g2);
    for (i, s) in pcm.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let g = if i < rate::OVERLAP {
            let w = tables::WINDOW[i] * tables::WINDOW[i];
            w * g2 + (1.0 - w) * g1
        } else {
            g2
        };
        let diff = g * (0.5 * (s[0] - s[1]));
        s[0] -= diff;
        s[1] += diff;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbr_packets_have_the_exact_size() {
        for (frame, bytes) in [
            (FrameMs::Ms2_5, 40),
            (FrameMs::Ms5, 80),
            (FrameMs::Ms10, 160),
            (FrameMs::Ms20, 320),
        ] {
            let mut enc = Encoder::new(Config {
                frame_ms: frame,
                vbr: false,
                ..Config::default()
            })
            .unwrap();
            let n = enc.frame_size();
            let pcm: Vec<f32> = (0..n * 2)
                .map(|i| ((i / 2) as f32 * 0.05).sin() * 0.5)
                .collect();
            let mut out = Vec::new();
            assert_eq!(enc.encode_float(&pcm, &mut out).unwrap(), bytes);
            assert_eq!(out.len(), bytes);
            assert_eq!(
                out[0] >> 3,
                28 + match frame {
                    FrameMs::Ms2_5 => 0,
                    FrameMs::Ms5 => 1,
                    FrameMs::Ms10 => 2,
                    FrameMs::Ms20 => 3,
                }
            );
            assert_eq!(out[0] & 0x07, 0x04);
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            Encoder::new(Config {
                sample_rate: 44_100,
                ..Config::default()
            })
            .err(),
            Some(Error::InvalidConfig("sample_rate must be 48000"))
        );
        let mut enc = Encoder::new(Config::default()).unwrap();
        assert_eq!(
            enc.encode_float(&[0.0; 10], &mut Vec::new()),
            Err(Error::FrameSize {
                expected: 960,
                got: 10
            })
        );
    }
}
