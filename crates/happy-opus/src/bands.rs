//! Band shapes: normalization, the recursive band splitting and PVQ coding, stereo, folding
//! and anti-collapse (RFC 6716 §4.3.4 to §4.3.6), as in libopus `bands.c` (float build). The
//! coding functions are generic over [`BandCoder`], so the encoder and the decoder share them.

use crate::energy::{Bands, E_MEANS};
#[cfg(feature = "decoder")]
use crate::range::RangeDecoder;
use crate::range::{BITRES, Coder, RangeEncoder, ilog};
use crate::rate::{
    NB_EBANDS, QTHETA_OFFSET, QTHETA_OFFSET_TWOPHASE, SHORT_MDCT_SIZE, bits2pulses, eband,
    get_pulses, pulses2bits,
};
use crate::tables::{CACHE_BITS, CACHE_INDEX, LOG_N};
use crate::vq::{self, SPREAD_AGGRESSIVE, SPREAD_LIGHT, SPREAD_NONE, SPREAD_NORMAL};

/// The widest band: 22 bins of a 20 ms frame.
const MAX_BAND: usize = 176;

/// The coder operations the band code needs beyond [`Coder`].
pub trait BandCoder: Coder + Clone {
    /// Codes the stereo split angle with the step pdf (RFC 6716 §4.3.4.3).
    fn theta_step(&mut self, itheta: i32, qn: i32) -> i32;
    /// Codes the split angle with the triangular pdf.
    fn theta_triangular(&mut self, itheta: i32, qn: i32) -> i32;
    /// Quantizes (encoder) or decodes (decoder) a band with `k` pulses.
    #[allow(clippy::too_many_arguments)]
    fn pvq(
        &mut self,
        x: &mut [f32],
        n: usize,
        k: i32,
        spread: i32,
        b: usize,
        gain: f32,
        resynth: bool,
    ) -> u32;
}

fn step_range(x: i32, x0: i32, p0: i32) -> (u32, u32) {
    if x <= x0 {
        ((p0 * x) as u32, (p0 * (x + 1)) as u32)
    } else {
        (
            (x - 1 - x0 + (x0 + 1) * p0) as u32,
            (x - x0 + (x0 + 1) * p0) as u32,
        )
    }
}

impl BandCoder for RangeEncoder {
    fn theta_step(&mut self, itheta: i32, qn: i32) -> i32 {
        let p0 = 3;
        let x0 = qn / 2;
        let ft = p0 * (x0 + 1) + x0;
        let (fl, fh) = step_range(itheta, x0, p0);
        self.encode(fl, fh, ft as u32);
        itheta
    }
    fn theta_triangular(&mut self, itheta: i32, qn: i32) -> i32 {
        let ft = ((qn >> 1) + 1) * ((qn >> 1) + 1);
        let fs = if itheta <= qn >> 1 {
            itheta + 1
        } else {
            qn + 1 - itheta
        };
        let fl = if itheta <= qn >> 1 {
            (itheta * (itheta + 1)) >> 1
        } else {
            ft - (((qn + 1 - itheta) * (qn + 2 - itheta)) >> 1)
        };
        self.encode(fl as u32, (fl + fs) as u32, ft as u32);
        itheta
    }
    fn pvq(
        &mut self,
        x: &mut [f32],
        n: usize,
        k: i32,
        spread: i32,
        b: usize,
        gain: f32,
        resynth: bool,
    ) -> u32 {
        vq::alg_quant(x, n, k, spread, b, self, gain, resynth)
    }
}

/// `floor(sqrt(v))`, exactly.
#[cfg(feature = "decoder")]
fn isqrt32(mut val: u32) -> u32 {
    let mut g = 0u32;
    let mut bshift = (ilog(val) - 1) >> 1;
    let mut b = 1u32 << bshift;
    loop {
        let t = ((g << 1) + b) << bshift;
        if t <= val {
            g += b;
            val -= t;
        }
        b >>= 1;
        bshift -= 1;
        if bshift < 0 {
            break;
        }
    }
    g
}

#[cfg(feature = "decoder")]
impl BandCoder for RangeDecoder<'_> {
    fn theta_step(&mut self, _itheta: i32, qn: i32) -> i32 {
        let p0 = 3;
        let x0 = qn / 2;
        let ft = p0 * (x0 + 1) + x0;
        let fs = self.decode(ft as u32) as i32;
        let x = if fs < (x0 + 1) * p0 {
            fs / p0
        } else {
            x0 + 1 + (fs - (x0 + 1) * p0)
        };
        let (fl, fh) = step_range(x, x0, p0);
        self.update(fl, fh, ft as u32);
        x
    }
    fn theta_triangular(&mut self, _itheta: i32, qn: i32) -> i32 {
        let ft = ((qn >> 1) + 1) * ((qn >> 1) + 1);
        let fm = self.decode(ft as u32) as i32;
        let (itheta, fs, fl);
        if fm < (((qn >> 1) * ((qn >> 1) + 1)) >> 1) {
            itheta = (isqrt32(8 * fm as u32 + 1) as i32 - 1) >> 1;
            fs = itheta + 1;
            fl = (itheta * (itheta + 1)) >> 1;
        } else {
            itheta = (2 * (qn + 1) - isqrt32(8 * (ft - fm - 1) as u32 + 1) as i32) >> 1;
            fs = qn + 1 - itheta;
            fl = ft - (((qn + 1 - itheta) * (qn + 2 - itheta)) >> 1);
        }
        self.update(fl as u32, (fl + fs) as u32, ft as u32);
        itheta
    }
    fn pvq(
        &mut self,
        x: &mut [f32],
        n: usize,
        k: i32,
        spread: i32,
        b: usize,
        gain: f32,
        _resynth: bool,
    ) -> u32 {
        vq::alg_unquant(x, n, k, spread, b, self, gain)
    }
}

/// Picks the band of `val` among `thresholds`, staying at `prev` within the hysteresis.
pub fn hysteresis_decision(val: f32, thresholds: &[f32], hysteresis: &[f32], prev: usize) -> usize {
    let n = thresholds.len();
    let mut i = 0;
    while i < n {
        if val < thresholds[i] {
            break;
        }
        i += 1;
    }
    if i > prev && val < thresholds[prev] + hysteresis[prev] {
        i = prev;
    }
    if i < prev && val > thresholds[prev - 1] - hysteresis[prev - 1] {
        i = prev;
    }
    i
}

/// The linear congruential generator of the folding noise.
#[inline]
pub fn lcg_rand(seed: u32) -> u32 {
    seed.wrapping_mul(1664525).wrapping_add(1013904223)
}

#[inline]
fn frac_mul16(a: i32, b: i32) -> i32 {
    (16384 + (a as i16 as i32) * (b as i16 as i32)) >> 15
}

/// A cosine approximation that is bit-exact everywhere (it drives the bit allocation).
fn bitexact_cos(x: i32) -> i32 {
    let tmp = (4096 + x * x) >> 13;
    let x2 = tmp;
    let x2 = (32767 - x2) + frac_mul16(x2, -7651 + frac_mul16(x2, 8277 + frac_mul16(-626, x2)));
    1 + x2
}

fn bitexact_log2tan(isin: i32, icos: i32) -> i32 {
    let lc = ilog(icos as u32);
    let ls = ilog(isin as u32);
    let icos = icos << (15 - lc);
    let isin = isin << (15 - ls);
    (ls - lc) * (1 << 11) + frac_mul16(isin, frac_mul16(isin, -2597) + 7932)
        - frac_mul16(icos, frac_mul16(icos, -2597) + 7932)
}

/// The amplitude of each band of `x` (`[channel][960 >> (3 - lm)]`).
pub fn compute_band_energies(x: &[f32], band_e: &mut Bands, end: usize, c: usize, lm: usize) {
    let n = SHORT_MDCT_SIZE << lm;
    for ch in 0..c {
        for i in 0..end {
            let lo = ch * n + ((eband(i) as usize) << lm);
            let hi = ch * n + ((eband(i + 1) as usize) << lm);
            let sum = 1e-27 + vq::inner_prod(&x[lo..hi], &x[lo..hi]);
            band_e[i + ch * NB_EBANDS] = sum.sqrt();
        }
    }
}

/// Divides each band by its amplitude.
pub fn normalise_bands(
    freq: &[f32],
    x: &mut [f32],
    band_e: &Bands,
    end: usize,
    c: usize,
    m: usize,
) {
    let n = m * SHORT_MDCT_SIZE;
    for ch in 0..c {
        for i in 0..end {
            let g = 1.0 / (1e-27 + band_e[i + ch * NB_EBANDS]);
            for j in m * eband(i) as usize..m * eband(i + 1) as usize {
                x[j + ch * n] = freq[j + ch * n] * g;
            }
        }
    }
}

/// Scales the unit-norm bands of one channel back to their energies.
#[cfg_attr(not(feature = "decoder"), allow(dead_code))]
pub fn denormalise_bands(
    x: &[f32],
    freq: &mut [f32],
    band_log_e: &[f32],
    mut start: usize,
    mut end: usize,
    m: usize,
    silence: bool,
) {
    let n = m * SHORT_MDCT_SIZE;
    let mut bound = m * eband(end) as usize;
    if silence {
        bound = 0;
        start = 0;
        end = 0;
    }
    freq[..m * eband(start) as usize].fill(0.0);
    for i in start..end {
        let lo = m * eband(i) as usize;
        let hi = m * eband(i + 1) as usize;
        let lg = band_log_e[i] + E_MEANS[i];
        let g = ((std::f64::consts::LN_2 * lg.min(32.0) as f64).exp()) as f32;
        for j in lo..hi {
            freq[j] = x[j] * g;
        }
    }
    freq[bound..n].fill(0.0);
}

/// Fills blocks of transient frames that received no pulses with noise, so their energy does
/// not collapse.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "decoder"), allow(dead_code))]
pub fn anti_collapse(
    x_: &mut [f32],
    collapse_masks: &[u8],
    lm: usize,
    c: usize,
    size: usize,
    start: usize,
    end: usize,
    log_e: &Bands,
    prev1_log_e: &Bands,
    prev2_log_e: &Bands,
    pulses: &[i32; NB_EBANDS],
    mut seed: u32,
) {
    for i in start..end {
        let n0 = (eband(i + 1) - eband(i)) as usize;
        let depth = ((1 + pulses[i]) as u32 / n0 as u32) >> lm;
        let thresh = 0.5 * ((std::f64::consts::LN_2 * (-0.125 * depth as f32) as f64).exp() as f32);
        let sqrt_1 = 1.0 / ((n0 << lm) as f32).sqrt();
        for ch in 0..c {
            let mut prev1 = prev1_log_e[ch * NB_EBANDS + i];
            let mut prev2 = prev2_log_e[ch * NB_EBANDS + i];
            if c == 1 {
                prev1 = prev1.max(prev1_log_e[NB_EBANDS + i]);
                prev2 = prev2.max(prev2_log_e[NB_EBANDS + i]);
            }
            let ediff = (log_e[ch * NB_EBANDS + i] - prev1.min(prev2)).max(0.0);
            let mut r = 2.0 * ((std::f64::consts::LN_2 * (-ediff) as f64).exp() as f32);
            if lm == 3 {
                r *= std::f32::consts::SQRT_2;
            }
            r = thresh.min(r);
            r *= sqrt_1;
            let base = ch * size + ((eband(i) as usize) << lm);
            let x = &mut x_[base..base + (n0 << lm)];
            let mut renormalize = false;
            for k in 0..1usize << lm {
                if collapse_masks[i * c + ch] & (1 << k) == 0 {
                    for j in 0..n0 {
                        seed = lcg_rand(seed);
                        x[(j << lm) + k] = if seed & 0x8000 != 0 { r } else { -r };
                    }
                    renormalize = true;
                }
            }
            if renormalize {
                vq::renormalise_vector(x, 1.0);
            }
        }
    }
}

fn compute_channel_weights(ex: f32, ey: f32) -> [f32; 2] {
    let min_e = ex.min(ey);
    [ex + min_e / 3.0, ey + min_e / 3.0]
}

fn intensity_stereo(x: &mut [f32], y: &[f32], band_e: &Bands, i: usize, n: usize) {
    let left = band_e[i];
    let right = band_e[i + NB_EBANDS];
    let norm = 1e-15 + (1e-15 + left * left + right * right).sqrt();
    let a1 = left / norm;
    let a2 = right / norm;
    for j in 0..n {
        x[j] = a1 * x[j] + a2 * y[j];
    }
}

fn stereo_split(x: &mut [f32], y: &mut [f32], n: usize) {
    for j in 0..n {
        let l = std::f32::consts::FRAC_1_SQRT_2 * x[j];
        let r = std::f32::consts::FRAC_1_SQRT_2 * y[j];
        x[j] = l + r;
        y[j] = r - l;
    }
}

fn stereo_merge(x: &mut [f32], y: &mut [f32], mid: f32, n: usize) {
    let xp = vq::inner_prod(&y[..n], &x[..n]) * mid;
    let side = vq::inner_prod(&y[..n], &y[..n]);
    let mid2 = mid;
    let el = mid2 * mid2 + side - 2.0 * xp;
    let er = mid2 * mid2 + side + 2.0 * xp;
    if er < 6e-4 || el < 6e-4 {
        y[..n].copy_from_slice(&x[..n]);
        return;
    }
    let lgain = 1.0 / el.sqrt();
    let rgain = 1.0 / er.sqrt();
    for j in 0..n {
        let l = mid * x[j];
        let r = y[j];
        x[j] = lgain * (l - r);
        y[j] = rgain * (l + r);
    }
}

/// The spreading decision state that carries between frames.
pub struct SpreadState {
    pub average: i32,
    pub hf_average: i32,
    pub tapset_decision: i32,
}

/// Decides how much to spread the pulses, from how peaky the normalized bands are.
#[allow(clippy::too_many_arguments)]
pub fn spreading_decision(
    x: &[f32],
    st: &mut SpreadState,
    last_decision: i32,
    update_hf: bool,
    end: usize,
    c: usize,
    m: usize,
    spread_weight: &[i32; NB_EBANDS],
) -> i32 {
    let n0 = m * SHORT_MDCT_SIZE;
    if m as i32 * (eband(end) - eband(end - 1)) <= 8 {
        return SPREAD_NONE;
    }
    let mut sum = 0i32;
    let mut nb_bands = 0i32;
    let mut hf_sum = 0i32;
    for ch in 0..c {
        for i in 0..end {
            let lo = m * eband(i) as usize + ch * n0;
            let n = m * (eband(i + 1) - eband(i)) as usize;
            if n <= 8 {
                continue;
            }
            let mut tcount = [0i32; 3];
            for &v in &x[lo..lo + n] {
                let x2n = v * v * n as f32;
                if x2n < 0.25 {
                    tcount[0] += 1;
                }
                if x2n < 0.0625 {
                    tcount[1] += 1;
                }
                if x2n < 0.015625 {
                    tcount[2] += 1;
                }
            }
            if i > NB_EBANDS - 4 {
                hf_sum += 32 * (tcount[1] + tcount[0]) / n as i32;
            }
            let tmp = (2 * tcount[2] >= n as i32) as i32
                + (2 * tcount[1] >= n as i32) as i32
                + (2 * tcount[0] >= n as i32) as i32;
            sum += tmp * spread_weight[i];
            nb_bands += spread_weight[i];
        }
    }
    if update_hf {
        if hf_sum != 0 {
            hf_sum /= c as i32 * (4 - NB_EBANDS as i32 + end as i32);
        }
        st.hf_average = (st.hf_average + hf_sum) >> 1;
        hf_sum = st.hf_average;
        if st.tapset_decision == 2 {
            hf_sum += 4;
        } else if st.tapset_decision == 0 {
            hf_sum -= 4;
        }
        st.tapset_decision = if hf_sum > 22 {
            2
        } else if hf_sum > 18 {
            1
        } else {
            0
        };
    }
    let mut sum = (sum << 8) / nb_bands.max(1);
    sum = (sum + st.average) >> 1;
    st.average = sum;
    sum = (3 * sum + (((3 - last_decision) << 7) + 64) + 2) >> 2;
    if sum < 80 {
        SPREAD_AGGRESSIVE
    } else if sum < 256 {
        SPREAD_NORMAL
    } else if sum < 384 {
        SPREAD_LIGHT
    } else {
        SPREAD_NONE
    }
}

const ORDERY_TABLE: [usize; 30] = [
    1, 0, 3, 0, 2, 1, 7, 0, 4, 3, 6, 1, 5, 2, 15, 0, 8, 7, 12, 3, 11, 4, 14, 1, 9, 6, 13, 2, 10, 5,
];

fn deinterleave_hadamard(x: &mut [f32], n0: usize, stride: usize, hadamard: bool) {
    let n = n0 * stride;
    let mut tmp = [0f32; MAX_BAND];
    if hadamard {
        let ordery = &ORDERY_TABLE[stride - 2..];
        for i in 0..stride {
            for j in 0..n0 {
                tmp[ordery[i] * n0 + j] = x[j * stride + i];
            }
        }
    } else {
        for i in 0..stride {
            for j in 0..n0 {
                tmp[i * n0 + j] = x[j * stride + i];
            }
        }
    }
    x[..n].copy_from_slice(&tmp[..n]);
}

fn interleave_hadamard(x: &mut [f32], n0: usize, stride: usize, hadamard: bool) {
    let n = n0 * stride;
    let mut tmp = [0f32; MAX_BAND];
    if hadamard {
        let ordery = &ORDERY_TABLE[stride - 2..];
        for i in 0..stride {
            for j in 0..n0 {
                tmp[j * stride + i] = x[ordery[i] * n0 + j];
            }
        }
    } else {
        for i in 0..stride {
            for j in 0..n0 {
                tmp[j * stride + i] = x[i * n0 + j];
            }
        }
    }
    x[..n].copy_from_slice(&tmp[..n]);
}

/// One level of the Haar transform across `stride` interleaved blocks.
pub fn haar1(x: &mut [f32], n0: usize, stride: usize) {
    let n0 = n0 >> 1;
    for i in 0..stride {
        for j in 0..n0 {
            let tmp1 = std::f32::consts::FRAC_1_SQRT_2 * x[stride * 2 * j + i];
            let tmp2 = std::f32::consts::FRAC_1_SQRT_2 * x[stride * (2 * j + 1) + i];
            x[stride * 2 * j + i] = tmp1 + tmp2;
            x[stride * (2 * j + 1) + i] = tmp1 - tmp2;
        }
    }
}

fn compute_qn(n: i32, b: i32, offset: i32, pulse_cap: i32, stereo: bool) -> i32 {
    const EXP2_TABLE8: [i32; 8] = [16384, 17866, 19483, 21247, 23170, 25267, 27554, 30048];
    let mut n2 = 2 * n - 1;
    if stereo && n == 2 {
        n2 -= 1;
    }
    let mut qb = (b + n2 * offset) / n2;
    qb = qb.min(b - pulse_cap - (4 << BITRES));
    qb = qb.min(8 << BITRES);
    if qb < (1 << BITRES >> 1) {
        1
    } else {
        let qn = EXP2_TABLE8[(qb & 0x7) as usize] >> (14 - (qb >> BITRES));
        (qn + 1) >> 1 << 1
    }
}

#[derive(Clone, Copy)]
struct BandCtx<'a> {
    resynth: bool,
    i: usize,
    intensity: i32,
    spread: i32,
    tf_change: i32,
    remaining_bits: i32,
    band_e: &'a Bands,
    seed: u32,
    theta_round: i32,
    disable_inv: bool,
    avoid_split_noise: bool,
}

struct Split {
    inv: bool,
    imid: i32,
    iside: i32,
    delta: i32,
    itheta: i32,
    qalloc: i32,
}

#[allow(clippy::too_many_arguments)]
fn compute_theta<E: BandCoder>(
    ctx: &mut BandCtx<'_>,
    ec: &mut E,
    x: &mut [f32],
    y: &mut [f32],
    n: usize,
    b: &mut i32,
    bb: usize,
    b0: usize,
    lm: i32,
    stereo: bool,
    fill: &mut i32,
) -> Split {
    let i = ctx.i;
    let mut itheta = 0;
    let mut inv = false;
    let pulse_cap = LOG_N[i] as i32 + lm * (1 << BITRES);
    let offset = (pulse_cap >> 1)
        - if stereo && n == 2 {
            QTHETA_OFFSET_TWOPHASE
        } else {
            QTHETA_OFFSET
        };
    let mut qn = compute_qn(n as i32, *b, offset, pulse_cap, stereo);
    if stereo && i as i32 >= ctx.intensity {
        qn = 1;
    }
    if E::ENCODE {
        itheta = vq::stereo_itheta(x, y, stereo, n);
    }
    let tell = ec.tell_frac() as i32;
    if qn != 1 {
        if E::ENCODE {
            if !stereo || ctx.theta_round == 0 {
                itheta = (itheta * qn + 8192) >> 14;
                if !stereo && ctx.avoid_split_noise && itheta > 0 && itheta < qn {
                    let unquantized = itheta * 16384 / qn;
                    let imid = bitexact_cos(unquantized);
                    let iside = bitexact_cos(16384 - unquantized);
                    let delta = frac_mul16((n as i32 - 1) << 7, bitexact_log2tan(iside, imid));
                    if delta > *b {
                        itheta = qn;
                    } else if delta < -*b {
                        itheta = 0;
                    }
                }
            } else {
                let bias = if itheta > 8192 {
                    32767 / qn
                } else {
                    -32767 / qn
                };
                let down = (qn - 1).min(0.max((itheta * qn + bias) >> 14));
                itheta = if ctx.theta_round < 0 { down } else { down + 1 };
            }
        }
        if stereo && n > 2 {
            itheta = ec.theta_step(itheta, qn);
        } else if b0 > 1 || stereo {
            itheta = ec.code_uint(itheta as u32, (qn + 1) as u32) as i32;
        } else {
            itheta = ec.theta_triangular(itheta, qn);
        }
        itheta = itheta * 16384 / qn;
        if E::ENCODE && stereo {
            if itheta == 0 {
                intensity_stereo(x, y, ctx.band_e, i, n);
            } else {
                stereo_split(x, y, n);
            }
        }
    } else if stereo {
        if E::ENCODE {
            inv = itheta > 8192 && !ctx.disable_inv;
            if inv {
                for v in y.iter_mut().take(n) {
                    *v = -*v;
                }
            }
            intensity_stereo(x, y, ctx.band_e, i, n);
        }
        if *b > 2 << BITRES && ctx.remaining_bits > 2 << BITRES {
            inv = ec.code_bit_logp(inv, 2);
        } else {
            inv = false;
        }
        if ctx.disable_inv {
            inv = false;
        }
        itheta = 0;
    }
    let qalloc = ec.tell_frac() as i32 - tell;
    *b -= qalloc;
    let (imid, iside, delta);
    if itheta == 0 {
        imid = 32767;
        iside = 0;
        *fill &= (1 << bb) - 1;
        delta = -16384;
    } else if itheta == 16384 {
        imid = 0;
        iside = 32767;
        *fill &= ((1 << bb) - 1) << bb;
        delta = 16384;
    } else {
        imid = bitexact_cos(itheta);
        iside = bitexact_cos(16384 - itheta);
        delta = frac_mul16((n as i32 - 1) << 7, bitexact_log2tan(iside, imid));
    }
    Split {
        inv,
        imid,
        iside,
        delta,
        itheta,
        qalloc,
    }
}

fn quant_band_n1<E: BandCoder>(
    ctx: &mut BandCtx<'_>,
    ec: &mut E,
    x: &mut [f32],
    mut y: Option<&mut [f32]>,
    lowband_out: Option<&mut [f32]>,
) -> u32 {
    let channels = 1 + y.is_some() as usize;
    for ch in 0..channels {
        let v: &mut [f32] = if ch == 0 {
            &mut *x
        } else {
            y.as_deref_mut().expect("stereo")
        };
        let mut sign = 0;
        if ctx.remaining_bits >= 1 << BITRES {
            sign = ec.code_bits((v[0] < 0.0) as u32, 1);
            ctx.remaining_bits -= 1 << BITRES;
        }
        if ctx.resynth {
            v[0] = if sign != 0 { -1.0 } else { 1.0 };
        }
    }
    if let Some(out) = lowband_out {
        out[0] = x[0];
    }
    1
}

#[allow(clippy::too_many_arguments)]
fn quant_partition<E: BandCoder>(
    ctx: &mut BandCtx<'_>,
    ec: &mut E,
    x: &mut [f32],
    mut n: usize,
    mut b: i32,
    mut bb: usize,
    lowband: Option<&[f32]>,
    mut lm: i32,
    gain: f32,
    mut fill: i32,
) -> u32 {
    let b0 = bb;
    let i = ctx.i;
    let cache = &CACHE_BITS[CACHE_INDEX[((lm + 1) as usize) * NB_EBANDS + i] as usize..];
    let mut cm: u32 = 0;
    if lm != -1 && b > cache[cache[0] as usize] as i32 + 12 && n > 2 {
        n >>= 1;
        let (xs, ys) = x.split_at_mut(n);
        lm -= 1;
        if bb == 1 {
            fill = (fill & 1) | (fill << 1);
        }
        bb = (bb + 1) >> 1;
        let s = compute_theta(ctx, ec, xs, ys, n, &mut b, bb, b0, lm, false, &mut fill);
        let mid = (1.0 / 32768.0) * s.imid as f32;
        let side = (1.0 / 32768.0) * s.iside as f32;
        let itheta = s.itheta;
        let mut delta = s.delta;
        if b0 > 1 && (itheta & 0x3fff) != 0 {
            if itheta > 8192 {
                delta -= delta >> (4 - lm);
            } else {
                delta = 0.min(delta + ((n as i32) << BITRES >> (5 - lm)));
            }
        }
        let mut mbits = 0.max(b.min((b - delta) / 2));
        let mut sbits = b - mbits;
        ctx.remaining_bits -= s.qalloc;
        let next_lowband2 = lowband.map(|l| &l[n..]);
        let mut rebalance = ctx.remaining_bits;
        if mbits >= sbits {
            cm = quant_partition(ctx, ec, xs, n, mbits, bb, lowband, lm, gain * mid, fill);
            rebalance = mbits - (rebalance - ctx.remaining_bits);
            if rebalance > 3 << BITRES && itheta != 0 {
                sbits += rebalance - (3 << BITRES);
            }
            cm |= quant_partition(
                ctx,
                ec,
                ys,
                n,
                sbits,
                bb,
                next_lowband2,
                lm,
                gain * side,
                fill >> bb,
            ) << (b0 >> 1);
        } else {
            cm = quant_partition(
                ctx,
                ec,
                ys,
                n,
                sbits,
                bb,
                next_lowband2,
                lm,
                gain * side,
                fill >> bb,
            ) << (b0 >> 1);
            rebalance = sbits - (rebalance - ctx.remaining_bits);
            if rebalance > 3 << BITRES && itheta != 16384 {
                mbits += rebalance - (3 << BITRES);
            }
            cm |= quant_partition(ctx, ec, xs, n, mbits, bb, lowband, lm, gain * mid, fill);
        }
    } else {
        let mut q = bits2pulses(i, lm, b);
        let mut curr_bits = pulses2bits(i, lm, q);
        ctx.remaining_bits -= curr_bits;
        while ctx.remaining_bits < 0 && q > 0 {
            ctx.remaining_bits += curr_bits;
            q -= 1;
            curr_bits = pulses2bits(i, lm, q);
            ctx.remaining_bits -= curr_bits;
        }
        if q != 0 {
            let k = get_pulses(q);
            cm = ec.pvq(x, n, k, ctx.spread, bb, gain, ctx.resynth);
        } else if ctx.resynth {
            let cm_mask = ((1u64 << bb) - 1) as u32;
            fill &= cm_mask as i32;
            if fill == 0 {
                x[..n].fill(0.0);
            } else {
                match lowband {
                    None => {
                        for v in x.iter_mut().take(n) {
                            ctx.seed = lcg_rand(ctx.seed);
                            *v = (ctx.seed as i32 >> 20) as f32;
                        }
                        cm = cm_mask;
                    }
                    Some(lowband) => {
                        for j in 0..n {
                            ctx.seed = lcg_rand(ctx.seed);
                            let tmp = if ctx.seed & 0x8000 != 0 {
                                1.0 / 256.0
                            } else {
                                -1.0 / 256.0
                            };
                            x[j] = lowband[j] + tmp;
                        }
                        cm = fill as u32;
                    }
                }
                vq::renormalise_vector(&mut x[..n], gain);
            }
        }
    }
    cm
}

#[allow(clippy::too_many_arguments)]
fn quant_band<E: BandCoder>(
    ctx: &mut BandCtx<'_>,
    ec: &mut E,
    x: &mut [f32],
    n: usize,
    b: i32,
    mut bb: usize,
    lowband: Option<&[f32]>,
    lm: i32,
    lowband_out: Option<&mut [f32]>,
    gain: f32,
    mut fill: i32,
) -> u32 {
    let n0 = n;
    let mut n_b = n / bb;
    let long_blocks = bb == 1;
    let mut tf_change = ctx.tf_change;
    if n == 1 {
        return quant_band_n1(ctx, ec, x, None, lowband_out);
    }
    let recombine = tf_change.max(0) as usize;
    let mut scratch = [0f32; MAX_BAND];
    let mut lowband: Option<&mut [f32]> = match lowband {
        Some(l) => {
            scratch[..n].copy_from_slice(&l[..n]);
            Some(&mut scratch[..n])
        }
        None => None,
    };
    for k in 0..recombine {
        const BIT_INTERLEAVE_TABLE: [i32; 16] = [0, 1, 1, 1, 2, 3, 3, 3, 2, 3, 3, 3, 2, 3, 3, 3];
        if E::ENCODE {
            haar1(x, n >> k, 1 << k);
        }
        if let Some(l) = lowband.as_deref_mut() {
            haar1(l, n >> k, 1 << k);
        }
        fill = BIT_INTERLEAVE_TABLE[(fill & 0xF) as usize]
            | BIT_INTERLEAVE_TABLE[(fill >> 4) as usize] << 2;
    }
    bb >>= recombine;
    n_b <<= recombine;
    let mut time_divide = 0;
    while n_b & 1 == 0 && tf_change < 0 {
        if E::ENCODE {
            haar1(x, n_b, bb);
        }
        if let Some(l) = lowband.as_deref_mut() {
            haar1(l, n_b, bb);
        }
        fill |= fill << bb;
        bb <<= 1;
        n_b >>= 1;
        time_divide += 1;
        tf_change += 1;
    }
    let b0 = bb;
    let n_b0 = n_b;
    if b0 > 1 {
        if E::ENCODE {
            deinterleave_hadamard(x, n_b >> recombine, b0 << recombine, long_blocks);
        }
        if let Some(l) = lowband.as_deref_mut() {
            deinterleave_hadamard(l, n_b >> recombine, b0 << recombine, long_blocks);
        }
    }
    let mut cm = quant_partition(ctx, ec, x, n, b, bb, lowband.as_deref(), lm, gain, fill);
    if ctx.resynth {
        if b0 > 1 {
            interleave_hadamard(x, n_b >> recombine, b0 << recombine, long_blocks);
        }
        n_b = n_b0;
        bb = b0;
        for _ in 0..time_divide {
            bb >>= 1;
            n_b <<= 1;
            cm |= cm >> bb;
            haar1(x, n_b, bb);
        }
        for k in 0..recombine {
            const BIT_DEINTERLEAVE_TABLE: [u32; 16] = [
                0x00, 0x03, 0x0C, 0x0F, 0x30, 0x33, 0x3C, 0x3F, 0xC0, 0xC3, 0xCC, 0xCF, 0xF0, 0xF3,
                0xFC, 0xFF,
            ];
            cm = BIT_DEINTERLEAVE_TABLE[cm as usize];
            haar1(x, n0 >> k, 1 << k);
        }
        bb <<= recombine;
        if let Some(out) = lowband_out {
            let nn = (n0 as f32).sqrt();
            for j in 0..n0 {
                out[j] = nn * x[j];
            }
        }
        cm &= ((1u64 << bb) - 1) as u32;
    }
    cm
}

#[allow(clippy::too_many_arguments)]
fn quant_band_stereo<E: BandCoder>(
    ctx: &mut BandCtx<'_>,
    ec: &mut E,
    x: &mut [f32],
    y: &mut [f32],
    n: usize,
    mut b: i32,
    bb: usize,
    lowband: Option<&[f32]>,
    lm: i32,
    lowband_out: Option<&mut [f32]>,
    mut fill: i32,
) -> u32 {
    if n == 1 {
        return quant_band_n1(ctx, ec, x, Some(y), lowband_out);
    }
    let orig_fill = fill;
    let s = compute_theta(ctx, ec, x, y, n, &mut b, bb, bb, lm, true, &mut fill);
    let inv = s.inv;
    let itheta = s.itheta;
    let mid = (1.0 / 32768.0) * s.imid as f32;
    let side = (1.0 / 32768.0) * s.iside as f32;
    let mut cm;
    if n == 2 {
        let mut mbits = b;
        let mut sbits = 0;
        if itheta != 0 && itheta != 16384 {
            sbits = 1 << BITRES;
        }
        mbits -= sbits;
        let c = itheta > 8192;
        ctx.remaining_bits -= s.qalloc + sbits;
        let (x2, y2): (&mut [f32], &mut [f32]) = if c {
            (&mut *y, &mut *x)
        } else {
            (&mut *x, &mut *y)
        };
        let mut sign = 0;
        if sbits != 0 {
            let v = (x2[0] * y2[1] - x2[1] * y2[0] < 0.0) as u32;
            sign = ec.code_bits(v, 1) as i32;
        }
        let sign = (1 - 2 * sign) as f32;
        cm = quant_band(
            ctx,
            ec,
            x2,
            n,
            mbits,
            bb,
            lowband,
            lm,
            lowband_out,
            1.0,
            orig_fill,
        );
        y2[0] = -sign * x2[1];
        y2[1] = sign * x2[0];
        if ctx.resynth {
            x[0] *= mid;
            x[1] *= mid;
            y[0] *= side;
            y[1] *= side;
            let tmp = x[0];
            x[0] = tmp - y[0];
            y[0] += tmp;
            let tmp = x[1];
            x[1] = tmp - y[1];
            y[1] += tmp;
        }
    } else {
        let mut mbits = 0.max(b.min((b - s.delta) / 2));
        let mut sbits = b - mbits;
        ctx.remaining_bits -= s.qalloc;
        let mut rebalance = ctx.remaining_bits;
        if mbits >= sbits {
            cm = quant_band(
                ctx,
                ec,
                x,
                n,
                mbits,
                bb,
                lowband,
                lm,
                lowband_out,
                1.0,
                fill,
            );
            rebalance = mbits - (rebalance - ctx.remaining_bits);
            if rebalance > 3 << BITRES && itheta != 0 {
                sbits += rebalance - (3 << BITRES);
            }
            cm |= quant_band(ctx, ec, y, n, sbits, bb, None, lm, None, side, fill >> bb);
        } else {
            cm = quant_band(ctx, ec, y, n, sbits, bb, None, lm, None, side, fill >> bb);
            rebalance = sbits - (rebalance - ctx.remaining_bits);
            if rebalance > 3 << BITRES && itheta != 16384 {
                mbits += rebalance - (3 << BITRES);
            }
            cm |= quant_band(
                ctx,
                ec,
                x,
                n,
                mbits,
                bb,
                lowband,
                lm,
                lowband_out,
                1.0,
                fill,
            );
        }
    }
    if ctx.resynth {
        if n != 2 {
            stereo_merge(x, y, mid, n);
        }
        if inv {
            for v in y.iter_mut().take(n) {
                *v = -*v;
            }
        }
    }
    cm
}

/// The per-frame inputs of [`quant_all_bands`].
pub struct QuantParams<'a> {
    pub start: usize,
    pub end: usize,
    pub band_e: &'a Bands,
    pub pulses: &'a [i32; NB_EBANDS],
    pub short_blocks: bool,
    pub spread: i32,
    pub dual_stereo: bool,
    pub intensity: i32,
    pub tf_res: &'a [i32; NB_EBANDS],
    pub total_bits: i32,
    pub balance: i32,
    pub lm: usize,
    pub coded_bands: i32,
    pub complexity: i32,
    pub disable_inv: bool,
}

/// Codes the shapes of all bands of `x` (`c` channels of `M * 120` coefficients each).
pub fn quant_all_bands<E: BandCoder>(
    p: &QuantParams<'_>,
    x: &mut [f32],
    c: usize,
    collapse_masks: &mut [u8],
    ec: &mut E,
    seed: &mut u32,
) {
    let m = 1usize << p.lm;
    let size = m * SHORT_MDCT_SIZE;
    let bb = if p.short_blocks { m } else { 1 };
    let start = p.start;
    let end = p.end;
    let lm = p.lm as i32;
    let norm_offset = m * eband(start) as usize;
    let norm_len = m * eband(NB_EBANDS - 1) as usize - norm_offset;
    let mut norm_buf = vec![0f32; c * norm_len];
    let (norm, norm2) = norm_buf.split_at_mut(norm_len);
    let mut dual_stereo = p.dual_stereo;
    let theta_rdo = E::ENCODE && c == 2 && !dual_stereo && p.complexity >= 8;
    let resynth = !E::ENCODE || theta_rdo;
    let (xs, ys) = x.split_at_mut(size);
    let mut ys: Option<&mut [f32]> = if c == 2 { Some(ys) } else { None };
    let mut ctx = BandCtx {
        resynth,
        i: 0,
        intensity: p.intensity,
        spread: p.spread,
        tf_change: 0,
        remaining_bits: 0,
        band_e: p.band_e,
        seed: *seed,
        theta_round: 0,
        disable_inv: p.disable_inv,
        avoid_split_noise: bb > 1,
    };
    let mut balance = p.balance;
    let mut lowband_offset = 0usize;
    let mut update_lowband = true;
    let mut low = [0f32; MAX_BAND];
    let mut low2 = [0f32; MAX_BAND];
    for i in start..end {
        ctx.i = i;
        let last = i == end - 1;
        let lo = m * eband(i) as usize;
        let n = m * eband(i + 1) as usize - lo;
        let tell = ec.tell_frac() as i32;
        if i != start {
            balance -= tell;
        }
        let remaining_bits = p.total_bits - tell - 1;
        ctx.remaining_bits = remaining_bits;
        let b = if (i as i32) < p.coded_bands {
            let curr_balance = balance / 3.min(p.coded_bands - i as i32);
            0.max(16383.min((remaining_bits + 1).min(p.pulses[i] + curr_balance)))
        } else {
            0
        };
        if resynth
            && (m * eband(i) as usize >= m * eband(start) as usize + n || i == start + 1)
            && (update_lowband || lowband_offset == 0)
        {
            lowband_offset = i;
        }
        let tf_change = p.tf_res[i];
        ctx.tf_change = tf_change;
        let mut effective_lowband: Option<usize> = None;
        let (mut x_cm, mut y_cm): (u32, u32);
        if lowband_offset != 0 && (p.spread != SPREAD_AGGRESSIVE || bb > 1 || tf_change < 0) {
            let eff =
                (m as i32 * eband(lowband_offset) - norm_offset as i32 - n as i32).max(0) as usize;
            effective_lowband = Some(eff);
            let mut fold_start = lowband_offset;
            loop {
                fold_start -= 1;
                if m * (eband(fold_start) as usize) <= eff + norm_offset {
                    break;
                }
            }
            let mut fold_end = lowband_offset - 1;
            loop {
                fold_end += 1;
                if !(fold_end < i && m * (eband(fold_end) as usize) < eff + norm_offset + n) {
                    break;
                }
            }
            x_cm = 0;
            y_cm = 0;
            let mut fold_i = fold_start;
            loop {
                x_cm |= collapse_masks[fold_i * c] as u32;
                y_cm |= collapse_masks[fold_i * c + c - 1] as u32;
                fold_i += 1;
                if fold_i >= fold_end {
                    break;
                }
            }
        } else {
            x_cm = ((1u64 << bb) - 1) as u32;
            y_cm = x_cm;
        }
        if dual_stereo && i as i32 == p.intensity {
            dual_stereo = false;
            if resynth {
                for j in 0..m * eband(i) as usize - norm_offset {
                    norm[j] = 0.5 * (norm[j] + norm2[j]);
                }
            }
        }
        let out_at = m * eband(i) as usize - norm_offset;
        if let Some(e) = effective_lowband {
            low[..n].copy_from_slice(&norm[e..e + n]);
        }
        let lowband: Option<&[f32]> = effective_lowband.map(|_| &low[..n]);
        let x = &mut xs[lo..lo + n];
        if dual_stereo {
            if let Some(e) = effective_lowband {
                low2[..n].copy_from_slice(&norm2[e..e + n]);
            }
            let lowband2: Option<&[f32]> = effective_lowband.map(|_| &low2[..n]);
            let y = &mut ys.as_deref_mut().expect("stereo")[lo..lo + n];
            x_cm = quant_band(
                &mut ctx,
                ec,
                x,
                n,
                b / 2,
                bb,
                lowband,
                lm,
                if last {
                    None
                } else {
                    Some(&mut norm[out_at..])
                },
                1.0,
                x_cm as i32,
            );
            y_cm = quant_band(
                &mut ctx,
                ec,
                y,
                n,
                b / 2,
                bb,
                lowband2,
                lm,
                if last {
                    None
                } else {
                    Some(&mut norm2[out_at..])
                },
                1.0,
                y_cm as i32,
            );
        } else {
            if let Some(ys) = ys.as_deref_mut() {
                let y = &mut ys[lo..lo + n];
                if theta_rdo && (i as i32) < p.intensity {
                    let w = compute_channel_weights(p.band_e[i], p.band_e[i + NB_EBANDS]);
                    let cm = (x_cm | y_cm) as i32;
                    let ec_save = ec.clone();
                    let ctx_save = ctx;
                    let x_save: Vec<f32> = x.to_vec();
                    let y_save: Vec<f32> = y.to_vec();
                    ctx.theta_round = -1;
                    x_cm = quant_band_stereo(
                        &mut ctx,
                        ec,
                        x,
                        y,
                        n,
                        b,
                        bb,
                        lowband,
                        lm,
                        if last {
                            None
                        } else {
                            Some(&mut norm[out_at..])
                        },
                        cm,
                    );
                    let dist0 =
                        w[0] * vq::inner_prod(&x_save, x) + w[1] * vq::inner_prod(&y_save, y);
                    let cm2 = x_cm;
                    let ec_save2 = std::mem::replace(ec, ec_save);
                    let ctx_save2 = ctx;
                    let x_save2: Vec<f32> = x.to_vec();
                    let y_save2: Vec<f32> = y.to_vec();
                    let norm_save2: Vec<f32> = if last {
                        Vec::new()
                    } else {
                        norm[out_at..out_at + n].to_vec()
                    };
                    ctx = ctx_save;
                    x.copy_from_slice(&x_save);
                    y.copy_from_slice(&y_save);
                    ctx.theta_round = 1;
                    x_cm = quant_band_stereo(
                        &mut ctx,
                        ec,
                        x,
                        y,
                        n,
                        b,
                        bb,
                        lowband,
                        lm,
                        if last {
                            None
                        } else {
                            Some(&mut norm[out_at..])
                        },
                        cm,
                    );
                    let dist1 =
                        w[0] * vq::inner_prod(&x_save, x) + w[1] * vq::inner_prod(&y_save, y);
                    if dist0 >= dist1 {
                        x_cm = cm2;
                        *ec = ec_save2;
                        ctx = ctx_save2;
                        x.copy_from_slice(&x_save2);
                        y.copy_from_slice(&y_save2);
                        if !last {
                            norm[out_at..out_at + n].copy_from_slice(&norm_save2);
                        }
                    }
                } else {
                    ctx.theta_round = 0;
                    x_cm = quant_band_stereo(
                        &mut ctx,
                        ec,
                        x,
                        y,
                        n,
                        b,
                        bb,
                        lowband,
                        lm,
                        if last {
                            None
                        } else {
                            Some(&mut norm[out_at..])
                        },
                        (x_cm | y_cm) as i32,
                    );
                }
            } else {
                x_cm = quant_band(
                    &mut ctx,
                    ec,
                    x,
                    n,
                    b,
                    bb,
                    lowband,
                    lm,
                    if last {
                        None
                    } else {
                        Some(&mut norm[out_at..])
                    },
                    1.0,
                    (x_cm | y_cm) as i32,
                );
            }
            y_cm = x_cm;
        }
        collapse_masks[i * c] = x_cm as u8;
        collapse_masks[i * c + c - 1] = y_cm as u8;
        balance += p.pulses[i] + tell;
        update_lowband = b > (n as i32) << BITRES;
        ctx.avoid_split_noise = false;
    }
    *seed = ctx.seed;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitexact_trig_matches_the_reference_values() {
        // Values of libopus' integer formulas, computed independently.
        assert_eq!(bitexact_cos(8192), 23171);
        assert_eq!(bitexact_cos(1000), 32618);
        assert_eq!(bitexact_cos(15000), 4336);
        assert_eq!(bitexact_log2tan(4336, bitexact_cos(1384)), -5936);
        assert_eq!(bitexact_log2tan(32618, bitexact_cos(15384)), 6915);
    }
}
