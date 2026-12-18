//! Test helpers: test signals, quality metrics, an Ogg Opus muxer (RFC 7845) for external
//! decoders, and a port of libopus' `opus_compare`.

#![allow(dead_code)]

use happy_opus::{Config, Encoder, FrameMs};

pub const RATE: f32 = 48_000.0;

/// A deterministic xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Uniform in [-1, 1).
    pub fn uniform(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    }
}

/// A named stereo test signal, interleaved.
pub struct Signal {
    pub name: &'static str,
    pub pcm: Vec<f32>,
}

/// Seconds of stereo audio.
fn stereo(secs: f32, f: impl Fn(usize, f32) -> (f32, f32)) -> Vec<f32> {
    let n = (secs * RATE) as usize;
    let mut out = Vec::with_capacity(2 * n);
    for i in 0..n {
        let (l, r) = f(i, i as f32 / RATE);
        out.push(l);
        out.push(r);
    }
    out
}

/// A logarithmic sine sweep from 20 Hz to 20 kHz, slightly different per channel.
pub fn sweep(secs: f32) -> Vec<f32> {
    let k = (20_000f32 / 20.0).ln();
    stereo(secs, |_, t| {
        let phase =
            |f0: f32| 2.0 * std::f32::consts::PI * f0 * secs / k * ((t / secs * k).exp() - 1.0);
        (0.5 * phase(20.0).sin(), 0.5 * phase(21.0).sin())
    })
}

/// White noise at -10 dBFS, independent per channel.
pub fn noise(secs: f32) -> Vec<f32> {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = stereo(secs, |_, _| (0.0, 0.0));
    for v in out.iter_mut() {
        *v = 0.55 * rng.uniform();
    }
    out
}

/// Clicks: a sharp click (a 0.3 ms pulse and a damped 3 kHz ring) every 100 ms on silence,
/// the worst case for pre-echo.
pub fn clicks(secs: f32) -> Vec<f32> {
    stereo(secs, |i, _| {
        let p = (i % 4800) as f32;
        let pulse = if p < 16.0 {
            (std::f32::consts::PI * p / 16.0).sin()
        } else {
            0.0
        };
        let ring = (2.0 * std::f32::consts::PI * 3000.0 * p / RATE).sin() * (-p / 96.0).exp();
        let v = 0.6 * pulse + 0.3 * ring;
        (v, -0.7 * v)
    })
}

/// A synthetic drum loop: kick (pitch-swept sine), snare (noise burst) and hats, over a bass.
pub fn drums(secs: f32) -> Vec<f32> {
    let mut rng = Rng(12345);
    let noise: Vec<f32> = (0..(secs * RATE) as usize).map(|_| rng.uniform()).collect();
    stereo(secs, |i, t| {
        let beat = 0.25f32;
        let tb = t % beat;
        let bar = ((t / beat) as usize) % 4;
        let kick = if bar.is_multiple_of(2) {
            (2.0 * std::f32::consts::PI * (50.0 + 100.0 * (-tb * 30.0).exp()) * tb).sin()
                * (-tb * 12.0).exp()
        } else {
            0.0
        };
        let snare = if bar % 2 == 1 {
            noise[i] * (-tb * 25.0).exp() * 0.5
        } else {
            0.0
        };
        let th = t % (beat / 2.0);
        let hat = noise[(i * 7) % noise.len()] * (-th * 120.0).exp() * 0.15;
        let bass = (2.0 * std::f32::consts::PI * 55.0 * t).sin() * 0.2;
        let l = 0.6 * kick + snare + hat + bass;
        let r = 0.6 * kick + 0.8 * snare + 0.5 * hat + bass;
        (l * 0.6, r * 0.6)
    })
}

/// Harmonic tones changing every 250 ms, like a melody, with chorus-like stereo.
pub fn music(secs: f32) -> Vec<f32> {
    let notes = [
        220.0f32, 277.18, 329.63, 440.0, 392.0, 329.63, 293.66, 246.94,
    ];
    stereo(secs, |_, t| {
        let f = notes[((t / 0.25) as usize) % notes.len()];
        let env = 1.0 - ((t % 0.25) / 0.25) * 0.5;
        let mut l = 0.0;
        let mut r = 0.0;
        for h in 1..8 {
            let a = 0.25 / h as f32;
            l += a * (2.0 * std::f32::consts::PI * f * h as f32 * t).sin();
            r += a * (2.0 * std::f32::consts::PI * f * 1.003 * h as f32 * t + 0.3).sin();
        }
        (l * env * 0.6, r * env * 0.6)
    })
}

pub fn silence(secs: f32) -> Vec<f32> {
    stereo(secs, |_, _| (0.0, 0.0))
}

pub fn all_signals(secs: f32) -> Vec<Signal> {
    vec![
        Signal {
            name: "sweep",
            pcm: sweep(secs),
        },
        Signal {
            name: "noise",
            pcm: noise(secs),
        },
        Signal {
            name: "clicks",
            pcm: clicks(secs),
        },
        Signal {
            name: "drums",
            pcm: drums(secs),
        },
        Signal {
            name: "music",
            pcm: music(secs),
        },
        Signal {
            name: "silence",
            pcm: silence(secs),
        },
    ]
}

/// Takes channel `ch` of interleaved audio as mono.
pub fn channel(pcm: &[f32], channels: usize, ch: usize) -> Vec<f32> {
    pcm.iter().skip(ch).step_by(channels).copied().collect()
}

/// Encodes `pcm` (interleaved, `config.channels`), padding the last frame with zeros.
/// Returns the packets and the encoder's final range after each.
pub fn encode(config: Config, pcm: &[f32]) -> (Vec<Vec<u8>>, Vec<u32>) {
    let mut enc = Encoder::new(config).unwrap();
    let frame = enc.frame_size() * config.channels;
    let mut packets = Vec::new();
    let mut ranges = Vec::new();
    // Flush the lookahead with one more frame of silence.
    let mut padded = pcm.to_vec();
    padded.resize(pcm.len().div_ceil(frame) * frame + frame, 0.0);
    for chunk in padded.chunks(frame) {
        let mut out = Vec::new();
        enc.encode_float(chunk, &mut out).unwrap();
        packets.push(out);
        ranges.push(enc.final_range());
    }
    (packets, ranges)
}

/// The 10 ms stereo configuration of happy-stream.
pub fn stream_config() -> Config {
    Config {
        frame_ms: FrameMs::Ms10,
        ..Config::default()
    }
}

/// SNR in dB of `out` against `reference`, after removing `delay` samples from `out`.
pub fn snr(reference: &[f32], out: &[f32], delay: usize) -> f64 {
    let n = reference.len().min(out.len().saturating_sub(delay));
    let (mut s, mut e) = (0f64, 0f64);
    for i in 0..n {
        let r = reference[i] as f64;
        let d = out[i + delay] as f64 - r;
        s += r * r;
        e += d * d;
    }
    10.0 * (s / e.max(1e-30)).log10()
}

/// Segmental SNR in dB over 20 ms segments, each clamped to [-10, 60] dB, skipping
/// near-silent segments (below -60 dBFS).
pub fn segmental_snr(reference: &[f32], out: &[f32], delay: usize) -> f64 {
    let seg = 960;
    let n = reference.len().min(out.len().saturating_sub(delay));
    let mut total = 0f64;
    let mut count = 0;
    for start in (0..n.saturating_sub(seg)).step_by(seg) {
        let (mut s, mut e) = (0f64, 0f64);
        for i in start..start + seg {
            let r = reference[i] as f64;
            let d = out[i + delay] as f64 - r;
            s += r * r;
            e += d * d;
        }
        if s / seg as f64 > 1e-6 {
            total += (10.0 * (s / e.max(1e-30)).log10()).clamp(-10.0, 60.0);
            count += 1;
        }
    }
    if count == 0 {
        f64::INFINITY
    } else {
        total / count as f64
    }
}

/// The largest absolute sample.
pub fn peak(x: &[f32]) -> f32 {
    x.iter().fold(0f32, |a, &v| a.max(v.abs()))
}

/// Band energies in dB of `x` (mono) over 1/3-octave bands from 50 Hz to 20 kHz, from an
/// averaged 2048-point periodogram (Hann window).
pub fn third_octave_spectrum(x: &[f32]) -> Vec<(f32, f64)> {
    let n = 2048;
    let mut acc = vec![0f64; n / 2];
    let mut frames = 0;
    let win: Vec<f64> = (0..n)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f64::consts::PI * i as f64 / n as f64).cos())
        .collect();
    let mut start = 0;
    while start + n <= x.len() {
        let seg: Vec<f64> = (0..n).map(|i| x[start + i] as f64 * win[i]).collect();
        let spec = dft_power(&seg);
        for (a, s) in acc.iter_mut().zip(spec) {
            *a += s;
        }
        frames += 1;
        start += n;
    }
    let mut out = Vec::new();
    let mut fc = 50f32;
    while fc < 20_000.0 {
        let lo = fc / 2f32.powf(1.0 / 6.0);
        let hi = fc * 2f32.powf(1.0 / 6.0);
        let (bl, bh) = (
            (lo / RATE * n as f32) as usize,
            ((hi / RATE * n as f32) as usize).max(1),
        );
        let e: f64 = acc[bl..bh.min(n / 2)].iter().sum::<f64>() / frames.max(1) as f64;
        out.push((fc, 10.0 * (e + 1e-20).log10()));
        fc *= 2f32.powf(1.0 / 3.0);
    }
    out
}

/// Power spectrum of a real sequence of power-of-two length (radix-2 FFT).
fn dft_power(x: &[f64]) -> Vec<f64> {
    let n = x.len();
    let mut re = x.to_vec();
    let mut im = vec![0f64; n];
    let mut j = 0;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * std::f64::consts::PI / len as f64;
        for s in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (wr, wi) = ((ang * k as f64).cos(), (ang * k as f64).sin());
                let (ar, ai) = (re[s + k + len / 2], im[s + k + len / 2]);
                let (tr, ti) = (ar * wr - ai * wi, ar * wi + ai * wr);
                re[s + k + len / 2] = re[s + k] - tr;
                im[s + k + len / 2] = im[s + k] - ti;
                re[s + k] += tr;
                im[s + k] += ti;
            }
        }
        len <<= 1;
    }
    (0..n / 2).map(|k| re[k] * re[k] + im[k] * im[k]).collect()
}

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule: i64,
    serial: u32,
    seq: u32,
    packet: &[u8],
) {
    let mut lacing = Vec::new();
    let mut left = packet.len();
    loop {
        if left >= 255 {
            lacing.push(255u8);
            left -= 255;
        } else {
            lacing.push(left as u8);
            break;
        }
    }
    let start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0);
    out.push(header_type);
    out.extend_from_slice(&granule.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.push(lacing.len() as u8);
    out.extend_from_slice(&lacing);
    out.extend_from_slice(packet);
    let crc = ogg_crc(&out[start..]);
    out[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
}

/// An Ogg Opus file (RFC 7845) holding `packets`, one per page.
pub fn ogg_opus(
    packets: &[Vec<u8>],
    channels: usize,
    pre_skip: usize,
    samples_per_packet: &[usize],
) -> Vec<u8> {
    let serial = 0x4861_7070;
    let mut out = Vec::new();
    let mut head = b"OpusHead".to_vec();
    head.push(1);
    head.push(channels as u8);
    head.extend_from_slice(&(pre_skip as u16).to_le_bytes());
    head.extend_from_slice(&48_000u32.to_le_bytes());
    head.extend_from_slice(&0i16.to_le_bytes());
    head.push(0);
    ogg_page(&mut out, 2, 0, serial, 0, &head);
    let mut tags = b"OpusTags".to_vec();
    let vendor = b"happy-opus";
    tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    tags.extend_from_slice(vendor);
    tags.extend_from_slice(&0u32.to_le_bytes());
    ogg_page(&mut out, 0, 0, serial, 1, &tags);
    let mut granule = 0i64;
    for (i, p) in packets.iter().enumerate() {
        granule += samples_per_packet[i] as i64;
        let last = i + 1 == packets.len();
        ogg_page(
            &mut out,
            if last { 4 } else { 0 },
            granule,
            serial,
            2 + i as u32,
            p,
        );
    }
    out
}

const CMP_NBANDS: usize = 21;
const CMP_NFREQS: usize = 240;
const CMP_BANDS: [usize; CMP_NBANDS + 1] = [
    0, 2, 4, 6, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 68, 80, 96, 120, 156, 200,
];
const CMP_WIN: usize = 480;
const CMP_STEP: usize = 120;

/// `band_energy` of opus_compare.c: per-bin power spectra into `ps`, per-band means into `out`.
fn cmp_band_energy(
    out: Option<&mut [f32]>,
    ps: &mut [f32],
    input: &[f32],
    nch: usize,
    nframes: usize,
) {
    // opus_compare.c truncates pi to 3.14159265.
    let pi = std::f32::consts::PI;
    let ps_sz = CMP_WIN / 2;
    let window: Vec<f32> = (0..CMP_WIN)
        .map(|j| 0.5 - 0.5 * ((2.0 * pi / (CMP_WIN - 1) as f32) * j as f32).cos())
        .collect();
    let c: Vec<f32> = (0..CMP_WIN)
        .map(|j| ((2.0 * pi / CMP_WIN as f32) * j as f32).cos())
        .collect();
    let s: Vec<f32> = (0..CMP_WIN)
        .map(|j| ((2.0 * pi / CMP_WIN as f32) * j as f32).sin())
        .collect();
    let mut x = vec![0f32; nch * CMP_WIN];
    let mut out = out;
    for xi in 0..nframes {
        for ci in 0..nch {
            for xk in 0..CMP_WIN {
                x[ci * CMP_WIN + xk] = window[xk] * input[(xi * CMP_STEP + xk) * nch + ci];
            }
        }
        let mut xj = 0;
        for bi in 0..CMP_NBANDS {
            let mut p = [0f32; 2];
            while xj < CMP_BANDS[bi + 1] {
                for ci in 0..nch {
                    let (mut re, mut im) = (0f32, 0f32);
                    let mut ti = 0;
                    for xk in 0..CMP_WIN {
                        re += c[ti] * x[ci * CMP_WIN + xk];
                        im -= s[ti] * x[ci * CMP_WIN + xk];
                        ti += xj;
                        if ti >= CMP_WIN {
                            ti -= CMP_WIN;
                        }
                    }
                    let v = re * re + im * im + 100_000.0;
                    ps[(xi * ps_sz + xj) * nch + ci] = v;
                    p[ci] += v;
                }
                xj += 1;
            }
            if let Some(o) = out.as_deref_mut() {
                let w = (CMP_BANDS[bi + 1] - CMP_BANDS[bi]) as f32;
                o[(xi * CMP_NBANDS + bi) * nch] = p[0] / w;
                if nch == 2 {
                    o[(xi * CMP_NBANDS + bi) * nch + 1] = p[1] / w;
                }
            }
        }
    }
}

/// libopus `opus_compare` (48 kHz), ported: compares the decoded `y` (`nch` channels) with
/// the reference `x` (always stereo, down-mixed when `nch` is 1), both 16-bit. Returns the
/// quality in percent, which passes at 0 or more, and the internal weighted error.
pub fn opus_compare(x: &[i16], y: &[i16], nch: usize) -> (f64, f64) {
    let mut xs: Vec<f32> = x.iter().map(|&v| v as f32).collect();
    let mut xlength = xs.len() / 2;
    if nch == 1 {
        for i in 0..xlength {
            xs[i] = 0.5 * (xs[2 * i] + xs[2 * i + 1]);
        }
    }
    let ys: Vec<f32> = y.iter().map(|&v| v as f32).collect();
    let ylength = ys.len() / nch;
    assert_eq!(xlength, ylength, "sample counts do not match");
    xlength = xlength.min(ylength);
    assert!(xlength >= CMP_WIN, "insufficient sample data");
    let nframes = (xlength - CMP_WIN + CMP_STEP) / CMP_STEP;
    let mut xb = vec![0f32; nframes * CMP_NBANDS * nch];
    let mut xx = vec![0f32; nframes * CMP_NFREQS * nch];
    let mut yy = vec![0f32; nframes * CMP_NFREQS * nch];
    cmp_band_energy(Some(&mut xb), &mut xx, &xs, nch, nframes);
    cmp_band_energy(None, &mut yy, &ys, nch, nframes);
    let idx = |xi: usize, bi: usize, ci: usize| (xi * CMP_NBANDS + bi) * nch + ci;
    for xi in 0..nframes {
        for bi in 1..CMP_NBANDS {
            for ci in 0..nch {
                xb[idx(xi, bi, ci)] += 0.1 * xb[idx(xi, bi - 1, ci)];
            }
        }
        for bi in (0..CMP_NBANDS - 1).rev() {
            for ci in 0..nch {
                xb[idx(xi, bi, ci)] += 0.03 * xb[idx(xi, bi + 1, ci)];
            }
        }
        if xi > 0 {
            for bi in 0..CMP_NBANDS {
                for ci in 0..nch {
                    xb[idx(xi, bi, ci)] += 0.5 * xb[idx(xi - 1, bi, ci)];
                }
            }
        }
        if nch == 2 {
            for bi in 0..CMP_NBANDS {
                let l = xb[idx(xi, bi, 0)];
                let r = xb[idx(xi, bi, 1)];
                xb[idx(xi, bi, 0)] += 0.01 * r;
                xb[idx(xi, bi, 1)] += 0.01 * l;
            }
        }
        for bi in 0..CMP_NBANDS {
            for xj in CMP_BANDS[bi]..CMP_BANDS[bi + 1] {
                for ci in 0..nch {
                    let m = 0.1 * xb[idx(xi, bi, ci)];
                    xx[(xi * CMP_NFREQS + xj) * nch + ci] += m;
                    yy[(xi * CMP_NFREQS + xj) * nch + ci] += m;
                }
            }
        }
    }
    for bi in 0..CMP_NBANDS {
        for xj in CMP_BANDS[bi]..CMP_BANDS[bi + 1] {
            for ci in 0..nch {
                let mut xtmp = xx[xj * nch + ci];
                let mut ytmp = yy[xj * nch + ci];
                for xi in 1..nframes {
                    let i = (xi * CMP_NFREQS + xj) * nch + ci;
                    let (x2, y2) = (xx[i], yy[i]);
                    xx[i] += xtmp;
                    yy[i] += ytmp;
                    xtmp = x2;
                    ytmp = y2;
                }
            }
        }
    }
    let max_compare = CMP_BANDS[CMP_NBANDS];
    let mut err = 0f64;
    for xi in 0..nframes {
        let mut ef = 0f64;
        for bi in 0..CMP_NBANDS {
            let mut eb = 0f64;
            let mut xj = CMP_BANDS[bi];
            while xj < CMP_BANDS[bi + 1] && xj < max_compare {
                for ci in 0..nch {
                    let i = (xi * CMP_NFREQS + xj) * nch + ci;
                    let re = yy[i] / xx[i];
                    let mut im = re - (re as f64).ln() as f32 - 1.0;
                    if (79..=81).contains(&xj) {
                        im *= 0.1;
                    }
                    if xj == 80 {
                        im *= 0.1;
                    }
                    eb += im as f64;
                }
                xj += 1;
            }
            eb /= ((CMP_BANDS[bi + 1] - CMP_BANDS[bi]) * nch) as f64;
            ef += eb * eb;
        }
        ef /= CMP_NBANDS as f64;
        ef *= ef;
        err += ef * ef;
    }
    let err = (err / nframes as f64).powf(1.0 / 16.0);
    let q = 100.0 * (1.0 - 0.5 * (1.0 + err).ln() / 1.13f64.ln());
    (q, err)
}

/// Converts float samples to 16-bit as libopus `opus_decode` does.
pub fn to_i16(x: &[f32]) -> Vec<i16> {
    x.iter()
        .map(|&v| (v * 32768.0).round_ties_even().clamp(-32768.0, 32767.0) as i16)
        .collect()
}
