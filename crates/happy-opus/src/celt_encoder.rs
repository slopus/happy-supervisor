//! The CELT encoder (the encoder side of RFC 6716 §4.3), as in libopus `celt_encoder.c`
//! (float build, 48 kHz, no SILK/hybrid, no surround masking, no tonality analysis).

use crate::bands::{
    self, QuantParams, SpreadState, compute_band_energies, haar1, hysteresis_decision,
    normalise_bands, spreading_decision,
};
use crate::energy::{
    Bands, CoarseState, E_MEANS, amp2log2, quant_coarse_energy, quant_energy_finalise,
    quant_fine_energy,
};
use crate::mdct;
use crate::pitch::{self, COMBFILTER_MAXPERIOD, COMBFILTER_MINPERIOD};
use crate::range::{BITRES, RangeEncoder, ilog};
use crate::rate::{
    MAX_LM, NB_EBANDS, OVERLAP, PREEMPH, SHORT_MDCT_SIZE, compute_allocation, eband, init_caps,
};
use crate::tables::{LOG_N, WINDOW};
use crate::vq::{SPREAD_NONE, SPREAD_NORMAL};

pub const TRIM_ICDF: [u8; 11] = [126, 124, 119, 109, 87, 41, 19, 9, 4, 2, 0];
pub const SPREAD_ICDF: [u8; 4] = [25, 23, 2, 0];
pub const TAPSET_ICDF: [u8; 3] = [2, 1, 0];

/// TF resolution changes per LM, `[4 * transient + 2 * tf_select + flag]`.
pub const TF_SELECT_TABLE: [[i8; 8]; 4] = [
    [0, -1, 0, -1, 0, -1, 0, -1],
    [0, -1, 0, -2, 1, 0, 1, -1],
    [0, -2, 0, -3, 2, 0, 1, -1],
    [0, -2, 0, -3, 3, 0, 1, -1],
];

const EPSILON: f32 = 1e-15;
/// The stereo analysis' 1/sqrt(2), rounded as libopus rounds it (not `FRAC_1_SQRT_2`).
#[allow(clippy::approx_constant)]
const ROUGH_FRAC_1_SQRT_2: f32 = 0.707_107;

/// How the CELT layer spends bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rate {
    /// Every frame is exactly this many bytes (the Opus layer's CBR).
    Cbr,
    /// Constrained VBR around `bitrate` bits per second.
    ConstrainedVbr(i32),
}

/// The CELT encoder state.
pub struct CeltEncoder {
    channels: usize,
    complexity: i32,
    lsb_depth: i32,
    disable_inv: bool,
    // Everything below is cleared on reset.
    rng: u32,
    spread_decision: i32,
    coarse: CoarseState,
    spread: SpreadState,
    last_coded_bands: i32,
    prefilter_period: usize,
    prefilter_gain: f32,
    prefilter_tapset: usize,
    consec_transient: i32,
    preemph_mem: [f32; 2],
    vbr_reservoir: i32,
    vbr_drift: i32,
    vbr_offset: i32,
    vbr_count: i32,
    overlap_max: f32,
    stereo_saving: f32,
    intensity: usize,
    spec_avg: f32,
    in_mem: Vec<f32>,
    prefilter_mem: Vec<f32>,
    old_band_e: Bands,
    old_log_e: Bands,
    old_log_e2: Bands,
    energy_error: Bands,
}

impl CeltEncoder {
    pub fn new(channels: usize, complexity: i32, lsb_depth: i32) -> Self {
        let mut st = CeltEncoder {
            channels,
            complexity,
            lsb_depth,
            disable_inv: false,
            rng: 0,
            spread_decision: SPREAD_NORMAL,
            coarse: CoarseState { delayed_intra: 1.0 },
            spread: SpreadState {
                average: 256,
                hf_average: 0,
                tapset_decision: 0,
            },
            last_coded_bands: 0,
            prefilter_period: 0,
            prefilter_gain: 0.0,
            prefilter_tapset: 0,
            consec_transient: 0,
            preemph_mem: [0.0; 2],
            vbr_reservoir: 0,
            vbr_drift: 0,
            vbr_offset: 0,
            vbr_count: 0,
            overlap_max: 0.0,
            stereo_saving: 0.0,
            intensity: 0,
            spec_avg: 0.0,
            in_mem: vec![0.0; channels * OVERLAP],
            prefilter_mem: vec![0.0; channels * COMBFILTER_MAXPERIOD],
            old_band_e: [0.0; 2 * NB_EBANDS],
            old_log_e: [0.0; 2 * NB_EBANDS],
            old_log_e2: [0.0; 2 * NB_EBANDS],
            energy_error: [0.0; 2 * NB_EBANDS],
        };
        st.reset();
        st
    }

    /// Clears all history, as `OPUS_RESET_STATE`.
    pub fn reset(&mut self) {
        let (channels, complexity, lsb_depth, disable_inv) = (
            self.channels,
            self.complexity,
            self.lsb_depth,
            self.disable_inv,
        );
        *self = CeltEncoder {
            channels,
            complexity,
            lsb_depth,
            disable_inv,
            rng: 0,
            spread_decision: SPREAD_NORMAL,
            coarse: CoarseState { delayed_intra: 1.0 },
            spread: SpreadState {
                average: 256,
                hf_average: 0,
                tapset_decision: 0,
            },
            last_coded_bands: 0,
            prefilter_period: 0,
            prefilter_gain: 0.0,
            prefilter_tapset: 0,
            consec_transient: 0,
            preemph_mem: [0.0; 2],
            vbr_reservoir: 0,
            vbr_drift: 0,
            vbr_offset: 0,
            vbr_count: 0,
            overlap_max: 0.0,
            stereo_saving: 0.0,
            intensity: 0,
            spec_avg: 0.0,
            in_mem: vec![0.0; channels * OVERLAP],
            prefilter_mem: vec![0.0; channels * COMBFILTER_MAXPERIOD],
            old_band_e: [0.0; 2 * NB_EBANDS],
            old_log_e: [-28.0; 2 * NB_EBANDS],
            old_log_e2: [-28.0; 2 * NB_EBANDS],
            energy_error: [0.0; 2 * NB_EBANDS],
        };
    }

    pub fn set_complexity(&mut self, complexity: i32) {
        self.complexity = complexity;
    }

    pub fn set_lsb_depth(&mut self, depth: i32) {
        self.lsb_depth = depth;
    }

    /// The final range of the last frame, which a decoder of it reproduces.
    pub fn final_range(&self) -> u32 {
        self.rng
    }
}

#[allow(clippy::too_many_arguments)]
fn transient_analysis(
    input: &[f32],
    len: usize,
    c: usize,
    tf_estimate: &mut f32,
    tf_chan: &mut usize,
) -> bool {
    const INV_TABLE: [u8; 128] = [
        255, 255, 156, 110, 86, 70, 59, 51, 45, 40, 37, 33, 31, 28, 26, 25, 23, 22, 21, 20, 19, 18,
        17, 16, 16, 15, 15, 14, 13, 13, 12, 12, 12, 12, 11, 11, 11, 10, 10, 10, 9, 9, 9, 9, 9, 9,
        8, 8, 8, 8, 8, 7, 7, 7, 7, 7, 7, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 5, 5, 5,
        5, 5, 5, 5, 5, 5, 5, 5, 5, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        4, 4, 4, 4, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 2,
    ];
    let mut tmp = vec![0f32; len];
    let forward_decay = 0.0625f32;
    let len2 = len / 2;
    let mut mask_metric = 0i32;
    for ch in 0..c {
        let mut mem0 = 0f32;
        let mut mem1 = 0f32;
        for i in 0..len {
            let x = input[i + ch * len];
            let y = mem0 + x;
            mem0 = mem1 + y - 2.0 * x;
            mem1 = x - 0.5 * y;
            tmp[i] = y;
        }
        tmp[..12].fill(0.0);
        let mut mean = 0f32;
        mem0 = 0.0;
        for i in 0..len2 {
            let x2 = tmp[2 * i] * tmp[2 * i] + tmp[2 * i + 1] * tmp[2 * i + 1];
            mean += x2;
            tmp[i] = mem0 + forward_decay * (x2 - mem0);
            mem0 = tmp[i];
        }
        mem0 = 0.0;
        let mut max_e = 0f32;
        for i in (0..len2).rev() {
            tmp[i] = mem0 + 0.125 * (tmp[i] - mem0);
            mem0 = tmp[i];
            max_e = max_e.max(mem0);
        }
        let mean = ((mean * max_e) as f64 * 0.5 * len2 as f64).sqrt() as f32;
        let norm = len2 as f32 / (EPSILON + mean);
        let mut unmask = 0i32;
        let mut i = 12;
        while i < len2 - 5 {
            let id = (64.0 * norm * (tmp[i] + EPSILON)).floor().clamp(0.0, 127.0) as usize;
            unmask += INV_TABLE[id] as i32;
            i += 4;
        }
        unmask = 64 * unmask * 4 / (6 * (len2 as i32 - 17));
        if unmask > mask_metric {
            *tf_chan = ch;
            mask_metric = unmask;
        }
    }
    let is_transient = mask_metric > 200;
    let tf_max = ((27 * mask_metric) as f32).sqrt().max(0.0) - 42.0;
    let tf_max = tf_max.max(0.0);
    *tf_estimate = (0.0069 * tf_max.min(163.0) - 0.139).max(0.0).sqrt();
    is_transient
}

fn patch_transient_decision(
    new_e: &Bands,
    old_e: &Bands,
    start: usize,
    end: usize,
    c: usize,
) -> bool {
    let mut spread_old = [0f32; 26];
    if c == 1 {
        spread_old[start] = old_e[start];
        for i in start + 1..end {
            spread_old[i] = (spread_old[i - 1] - 1.0).max(old_e[i]);
        }
    } else {
        spread_old[start] = old_e[start].max(old_e[start + NB_EBANDS]);
        for i in start + 1..end {
            spread_old[i] = (spread_old[i - 1] - 1.0).max(old_e[i].max(old_e[i + NB_EBANDS]));
        }
    }
    for i in (start..end - 1).rev() {
        spread_old[i] = spread_old[i].max(spread_old[i + 1] - 1.0);
    }
    let mut mean_diff = 0f32;
    for ch in 0..c {
        for i in start.max(2)..end - 1 {
            let x1 = new_e[i + ch * NB_EBANDS].max(0.0);
            let x2 = spread_old[i].max(0.0);
            mean_diff += (x1 - x2).max(0.0);
        }
    }
    mean_diff /= (c * (end - 1 - start.max(2))) as f32;
    mean_diff > 1.0
}

/// MDCTs of each of the `cc` input channels' `n + overlap` samples into `out` (`[channel][n]`,
/// short blocks interleaved), down-mixed to one when coding `c = 1` of `cc = 2` channels.
fn compute_mdcts(
    short_blocks: usize,
    input: &[f32],
    out: &mut [f32],
    c: usize,
    cc: usize,
    lm: usize,
) {
    let (b, n, shift) = if short_blocks != 0 {
        (short_blocks, SHORT_MDCT_SIZE, MAX_LM)
    } else {
        (1, SHORT_MDCT_SIZE << lm, MAX_LM - lm)
    };
    for ch in 0..cc {
        for blk in 0..b {
            let at = ch * (b * n + OVERLAP) + blk * n;
            mdct::forward(
                &input[at..at + n + OVERLAP],
                &mut out[blk + ch * n * b..],
                &WINDOW,
                OVERLAP,
                shift,
                b,
            );
        }
    }
    if cc == 2 && c == 1 {
        for i in 0..b * n {
            out[i] = 0.5 * out[i] + 0.5 * out[b * n + i];
        }
    }
}

fn l1_metric(tmp: &[f32], lm: i32, bias: f32) -> f32 {
    let mut l1 = 0f32;
    for v in tmp {
        l1 += v.abs();
    }
    l1 + lm as f32 * bias * l1
}

#[allow(clippy::too_many_arguments)]
fn tf_analysis(
    len: usize,
    is_transient: bool,
    tf_res: &mut [i32; NB_EBANDS],
    lambda: i32,
    x: &[f32],
    n0: usize,
    lm: usize,
    tf_estimate: f32,
    tf_chan: usize,
    importance: &[i32; NB_EBANDS],
) -> i32 {
    let lmi = lm as i32;
    let it = is_transient as usize;
    let bias = 0.04 * (-0.25f32).max(0.5 - tf_estimate);
    let mut metric = [0i32; NB_EBANDS];
    let mut tmp = [0f32; 176];
    let mut tmp1 = [0f32; 176];
    for i in 0..len {
        let n = ((eband(i + 1) - eband(i)) as usize) << lm;
        let narrow = eband(i + 1) - eband(i) == 1;
        let at = tf_chan * n0 + ((eband(i) as usize) << lm);
        tmp[..n].copy_from_slice(&x[at..at + n]);
        let mut l1 = l1_metric(&tmp[..n], if is_transient { lmi } else { 0 }, bias);
        let mut best_l1 = l1;
        let mut best_level = 0i32;
        if is_transient && !narrow {
            tmp1[..n].copy_from_slice(&tmp[..n]);
            haar1(&mut tmp1, n >> lm, 1 << lm);
            l1 = l1_metric(&tmp1[..n], lmi + 1, bias);
            if l1 < best_l1 {
                best_l1 = l1;
                best_level = -1;
            }
        }
        let kmax = lm + !(is_transient || narrow) as usize;
        for k in 0..kmax {
            let b = if is_transient {
                lmi - k as i32 - 1
            } else {
                k as i32 + 1
            };
            haar1(&mut tmp, n >> k, 1 << k);
            l1 = l1_metric(&tmp[..n], b, bias);
            if l1 < best_l1 {
                best_l1 = l1;
                best_level = k as i32 + 1;
            }
        }
        metric[i] = if is_transient {
            2 * best_level
        } else {
            -2 * best_level
        };
        if narrow && (metric[i] == 0 || metric[i] == -2 * lmi) {
            metric[i] -= 1;
        }
    }
    let tsel = |sel: usize, f: usize| 2 * TF_SELECT_TABLE[lm][4 * it + 2 * sel + f] as i32;
    let mut selcost = [0i32; 2];
    for (sel, cost) in selcost.iter_mut().enumerate() {
        let mut cost0 = importance[0] * (metric[0] - tsel(sel, 0)).abs();
        let mut cost1 = importance[0] * (metric[0] - tsel(sel, 1)).abs()
            + if is_transient { 0 } else { lambda };
        for i in 1..len {
            let curr0 = cost0.min(cost1 + lambda);
            let curr1 = (cost0 + lambda).min(cost1);
            cost0 = curr0 + importance[i] * (metric[i] - tsel(sel, 0)).abs();
            cost1 = curr1 + importance[i] * (metric[i] - tsel(sel, 1)).abs();
        }
        *cost = cost0.min(cost1);
    }
    let tf_select = if selcost[1] < selcost[0] && is_transient {
        1
    } else {
        0
    };
    let mut path0 = [0i32; NB_EBANDS];
    let mut path1 = [0i32; NB_EBANDS];
    let mut cost0 = importance[0] * (metric[0] - tsel(tf_select, 0)).abs();
    let mut cost1 = importance[0] * (metric[0] - tsel(tf_select, 1)).abs()
        + if is_transient { 0 } else { lambda };
    for i in 1..len {
        let from0 = cost0;
        let from1 = cost1 + lambda;
        let curr0 = if from0 < from1 {
            path0[i] = 0;
            from0
        } else {
            path0[i] = 1;
            from1
        };
        let from0 = cost0 + lambda;
        let from1 = cost1;
        let curr1 = if from0 < from1 {
            path1[i] = 0;
            from0
        } else {
            path1[i] = 1;
            from1
        };
        cost0 = curr0 + importance[i] * (metric[i] - tsel(tf_select, 0)).abs();
        cost1 = curr1 + importance[i] * (metric[i] - tsel(tf_select, 1)).abs();
    }
    tf_res[len - 1] = if cost0 < cost1 { 0 } else { 1 };
    for i in (0..len - 1).rev() {
        tf_res[i] = if tf_res[i + 1] == 1 {
            path1[i + 1]
        } else {
            path0[i + 1]
        };
    }
    tf_select as i32
}

fn tf_encode(
    start: usize,
    end: usize,
    is_transient: bool,
    tf_res: &mut [i32; NB_EBANDS],
    lm: usize,
    mut tf_select: i32,
    enc: &mut RangeEncoder,
) {
    let it = is_transient as usize;
    let mut budget = enc.storage() * 8;
    let mut tell = enc.tell() as u32;
    let mut logp = if is_transient { 2 } else { 4 };
    let tf_select_rsv = lm > 0 && tell + logp < budget;
    budget -= tf_select_rsv as u32;
    let mut curr = 0;
    let mut tf_changed = 0;
    for r in tf_res.iter_mut().take(end).skip(start) {
        if tell + logp <= budget {
            enc.bit_logp((*r ^ curr) != 0, logp);
            tell = enc.tell() as u32;
            curr = *r;
            tf_changed |= curr;
        } else {
            *r = curr;
        }
        logp = if is_transient { 4 } else { 5 };
    }
    if tf_select_rsv
        && TF_SELECT_TABLE[lm][4 * it + tf_changed as usize]
            != TF_SELECT_TABLE[lm][4 * it + 2 + tf_changed as usize]
    {
        enc.bit_logp(tf_select != 0, 1);
    } else {
        tf_select = 0;
    }
    for r in tf_res.iter_mut().take(end).skip(start) {
        *r = TF_SELECT_TABLE[lm][4 * it + 2 * tf_select as usize + *r as usize] as i32;
    }
}

fn log2f(x: f32) -> f32 {
    ((x as f64).ln() * std::f64::consts::LOG2_E) as f32
}

fn exp2f(x: f32) -> f32 {
    ((std::f64::consts::LN_2 * x as f64).exp()) as f32
}

#[allow(clippy::too_many_arguments)]
fn alloc_trim_analysis(
    x: &[f32],
    band_log_e: &Bands,
    end: usize,
    lm: usize,
    c: usize,
    n0: usize,
    stereo_saving: &mut f32,
    tf_estimate: f32,
    intensity: usize,
    equiv_rate: i32,
) -> i32 {
    let mut trim = 5.0f32;
    if equiv_rate < 64000 {
        trim = 4.0;
    } else if equiv_rate < 80000 {
        let frac = (equiv_rate - 64000) >> 10;
        trim = 4.0 + (1.0 / 16.0) * frac as f32;
    }
    if c == 2 {
        let mut sum = 0f32;
        let band = |i: usize| {
            let lo = (eband(i) as usize) << lm;
            let hi = (eband(i + 1) as usize) << lm;
            crate::vq::inner_prod(&x[lo..hi], &x[n0 + lo..n0 + hi])
        };
        for i in 0..8 {
            sum += band(i);
        }
        sum *= 1.0 / 8.0;
        sum = sum.abs().min(1.0);
        let mut min_xc = sum;
        for i in 8..intensity {
            min_xc = min_xc.min(band(i).abs());
        }
        min_xc = min_xc.abs().min(1.0);
        let log_xc = log2f(1.001 - sum * sum);
        let log_xc2 = (0.5 * log_xc).max(log2f(1.001 - min_xc * min_xc));
        trim += (-4.0f32).max(0.75 * log_xc);
        *stereo_saving = (*stereo_saving + 0.25).min(-0.5 * log_xc2);
    }
    let mut diff = 0f32;
    for ch in 0..c {
        for i in 0..end - 1 {
            diff += band_log_e[i + ch * NB_EBANDS] * (2 + 2 * i as i32 - end as i32) as f32;
        }
    }
    diff /= (c * (end - 1)) as f32;
    trim -= (-2.0f32).max(2.0f32.min((diff + 1.0) / 6.0));
    trim -= 2.0 * tf_estimate;
    let trim_index = (0.5 + trim).floor() as i32;
    trim_index.clamp(0, 10)
}

fn stereo_analysis(x: &[f32], lm: usize, n0: usize) -> bool {
    let mut sum_lr = EPSILON;
    let mut sum_ms = EPSILON;
    for i in 0..13 {
        for j in (eband(i) as usize) << lm..(eband(i + 1) as usize) << lm {
            let l = x[j];
            let r = x[n0 + j];
            let m = l + r;
            let s = l - r;
            sum_lr += l.abs() + r.abs();
            sum_ms += m.abs() + s.abs();
        }
    }
    sum_ms *= ROUGH_FRAC_1_SQRT_2;
    let mut thetas = 13;
    if lm <= 1 {
        thetas -= 8;
    }
    let w = (eband(13) << (lm + 1)) as f32;
    (w + thetas as f32) * sum_ms > w * sum_lr
}

fn median_of_5(x: &[f32]) -> f32 {
    let t2 = x[2];
    let (mut t0, mut t1) = if x[0] > x[1] {
        (x[1], x[0])
    } else {
        (x[0], x[1])
    };
    let (mut t3, mut t4) = if x[3] > x[4] {
        (x[4], x[3])
    } else {
        (x[3], x[4])
    };
    if t0 > t3 {
        std::mem::swap(&mut t0, &mut t3);
        std::mem::swap(&mut t1, &mut t4);
    }
    if t2 > t1 {
        if t1 < t3 { t2.min(t3) } else { t4.min(t1) }
    } else if t2 < t3 {
        t1.min(t3)
    } else {
        t2.min(t4)
    }
}

fn median_of_3(x: &[f32]) -> f32 {
    let (t0, t1) = if x[0] > x[1] {
        (x[1], x[0])
    } else {
        (x[0], x[1])
    };
    let t2 = x[2];
    if t1 < t2 {
        t1
    } else if t0 < t2 {
        t2
    } else {
        t0
    }
}

struct Dynalloc {
    max_depth: f32,
    tot_boost: i32,
}

#[allow(clippy::too_many_arguments)]
fn dynalloc_analysis(
    band_log_e: &Bands,
    band_log_e2: &Bands,
    start: usize,
    end: usize,
    c: usize,
    offsets: &mut [i32; NB_EBANDS],
    lsb_depth: i32,
    is_transient: bool,
    vbr: bool,
    constrained_vbr: bool,
    lm: usize,
    effective_bytes: i32,
    importance: &mut [i32; NB_EBANDS],
    spread_weight: &mut [i32; NB_EBANDS],
) -> Dynalloc {
    let mut tot_boost = 0i32;
    let mut follower = [0f32; 2 * NB_EBANDS];
    let mut noise_floor = [0f32; NB_EBANDS];
    offsets.fill(0);
    let mut max_depth = -31.9f32;
    for i in 0..end {
        noise_floor[i] = 0.0625 * LOG_N[i] as f32 + 0.5 + (9 - lsb_depth) as f32 - E_MEANS[i]
            + 0.0062 * ((i + 5) * (i + 5)) as f32;
    }
    for ch in 0..c {
        for i in 0..end {
            max_depth = max_depth.max(band_log_e[ch * NB_EBANDS + i] - noise_floor[i]);
        }
    }
    {
        let mut mask = [0f32; NB_EBANDS];
        for i in 0..end {
            mask[i] = band_log_e[i] - noise_floor[i];
        }
        if c == 2 {
            for i in 0..end {
                mask[i] = mask[i].max(band_log_e[NB_EBANDS + i] - noise_floor[i]);
            }
        }
        let sig = mask;
        for i in 1..end {
            mask[i] = mask[i].max(mask[i - 1] - 2.0);
        }
        for i in (0..end - 1).rev() {
            mask[i] = mask[i].max(mask[i + 1] - 3.0);
        }
        for i in 0..end {
            let smr = sig[i] - (0f32.max(max_depth - 12.0)).max(mask[i]);
            let shift = (-((0.5 + smr).floor() as i32)).clamp(0, 5);
            spread_weight[i] = 32 >> shift;
        }
    }
    if effective_bytes > 50 && lm >= 1 {
        let mut last = 0usize;
        for ch in 0..c {
            let e2 = &band_log_e2[ch * NB_EBANDS..];
            let f = &mut follower[ch * NB_EBANDS..ch * NB_EBANDS + NB_EBANDS];
            f[0] = e2[0];
            for i in 1..end {
                if e2[i] > e2[i - 1] + 0.5 {
                    last = i;
                }
                f[i] = (f[i - 1] + 1.5).min(e2[i]);
            }
            for i in (0..last).rev() {
                f[i] = f[i].min((f[i + 1] + 2.0).min(e2[i]));
            }
            let offset = 1.0f32;
            for i in 2..end - 2 {
                f[i] = f[i].max(median_of_5(&e2[i - 2..]) - offset);
            }
            let tmp = median_of_3(&e2[0..]) - offset;
            f[0] = f[0].max(tmp);
            f[1] = f[1].max(tmp);
            let tmp = median_of_3(&e2[end - 3..]) - offset;
            f[end - 2] = f[end - 2].max(tmp);
            f[end - 1] = f[end - 1].max(tmp);
            for i in 0..end {
                f[i] = f[i].max(noise_floor[i]);
            }
        }
        if c == 2 {
            for i in start..end {
                follower[NB_EBANDS + i] = follower[NB_EBANDS + i].max(follower[i] - 4.0);
                follower[i] = follower[i].max(follower[NB_EBANDS + i] - 4.0);
                follower[i] = 0.5
                    * ((band_log_e[i] - follower[i]).max(0.0)
                        + (band_log_e[NB_EBANDS + i] - follower[NB_EBANDS + i]).max(0.0));
            }
        } else {
            for i in start..end {
                follower[i] = (band_log_e[i] - follower[i]).max(0.0);
            }
        }
        for i in start..end {
            importance[i] = (0.5 + 13.0 * exp2f(follower[i].min(4.0))).floor() as i32;
        }
        if (!vbr || constrained_vbr) && !is_transient {
            for f in follower.iter_mut().take(end).skip(start) {
                *f *= 0.5;
            }
        }
        for i in start..end {
            if i < 8 {
                follower[i] *= 2.0;
            }
            if i >= 12 {
                follower[i] *= 0.5;
            }
        }
        for i in start..end {
            follower[i] = follower[i].min(4.0);
            let width = (c as i32 * (eband(i + 1) - eband(i))) << lm;
            let (boost, boost_bits);
            if width < 6 {
                boost = follower[i] as i32;
                boost_bits = (boost * width) << BITRES;
            } else if width > 48 {
                boost = (follower[i] * 8.0) as i32;
                boost_bits = ((boost * width) << BITRES) / 8;
            } else {
                boost = (follower[i] * width as f32 / 6.0) as i32;
                boost_bits = (boost * 6) << BITRES;
            }
            if (!vbr || (constrained_vbr && !is_transient))
                && (tot_boost + boost_bits) >> BITRES >> 3 > 2 * effective_bytes / 3
            {
                let cap = (2 * effective_bytes / 3) << BITRES << 3;
                offsets[i] = cap - tot_boost;
                tot_boost = cap;
                break;
            } else {
                offsets[i] = boost;
                tot_boost += boost_bits;
            }
        }
    } else {
        for v in importance.iter_mut().take(end).skip(start) {
            *v = 13;
        }
    }
    Dynalloc {
        max_depth,
        tot_boost,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_vbr(
    base_target: i32,
    lm: usize,
    bitrate: i32,
    last_coded_bands: i32,
    c: usize,
    intensity: usize,
    constrained_vbr: bool,
    stereo_saving: f32,
    tot_boost: i32,
    tf_estimate: f32,
    max_depth: f32,
    temporal_vbr: f32,
) -> i32 {
    let coded_bands = if last_coded_bands != 0 {
        last_coded_bands as usize
    } else {
        NB_EBANDS
    };
    let mut coded_bins = eband(coded_bands) << lm;
    if c == 2 {
        coded_bins += eband(intensity.min(coded_bands)) << lm;
    }
    let mut target = base_target;
    if c == 2 {
        let coded_stereo_bands = intensity.min(coded_bands);
        let coded_stereo_dof = (eband(coded_stereo_bands) << lm) - coded_stereo_bands as i32;
        let max_frac = 0.8 * coded_stereo_dof as f32 / coded_bins as f32;
        let stereo_saving = stereo_saving.min(1.0);
        target -= (max_frac * target as f32)
            .min((stereo_saving - 0.1) * (coded_stereo_dof << BITRES) as f32)
            as i32;
    }
    target += tot_boost - (19 << lm);
    let tf_calibration = 0.044f32;
    target += ((tf_estimate - tf_calibration) * target as f32) as i32;
    {
        let bins = eband(NB_EBANDS - 2) << lm;
        let mut floor_depth = (((c as i32 * bins) << BITRES) as f32 * max_depth) as i32;
        floor_depth = floor_depth.max(target >> 2);
        target = target.min(floor_depth);
    }
    if constrained_vbr {
        target = base_target + (0.67 * (target - base_target) as f32) as i32;
    }
    if tf_estimate < 0.2 {
        let amount = 0.000_003_1 * (96000 - bitrate).clamp(0, 32000) as f32;
        let tvbr_factor = temporal_vbr * amount;
        target += (tvbr_factor * target as f32) as i32;
    }
    target.min(2 * base_target)
}

impl CeltEncoder {
    /// The pitch pre-filter: finds the pitch of the frame and removes its harmonic part from
    /// `input` (`[channel][overlap + n]`, the first `overlap` samples being filled here).
    /// Returns whether it is on, the pitch period, the gain and the quantized gain.
    fn run_prefilter(
        &mut self,
        input: &mut [f32],
        n: usize,
        prefilter_tapset: usize,
        enabled: bool,
        nb_available_bytes: i32,
    ) -> (bool, usize, f32, i32) {
        let cc = self.channels;
        let mut pre: Vec<Vec<f32>> = (0..cc)
            .map(|c| {
                let mut v = vec![0f32; n + COMBFILTER_MAXPERIOD];
                v[..COMBFILTER_MAXPERIOD].copy_from_slice(
                    &self.prefilter_mem[c * COMBFILTER_MAXPERIOD..(c + 1) * COMBFILTER_MAXPERIOD],
                );
                v[COMBFILTER_MAXPERIOD..].copy_from_slice(
                    &input[c * (n + OVERLAP) + OVERLAP..c * (n + OVERLAP) + OVERLAP + n],
                );
                v
            })
            .collect();
        let mut pitch_index;
        let mut gain1;
        if enabled {
            let mut pitch_buf = vec![0f32; (COMBFILTER_MAXPERIOD + n) >> 1];
            let refs: Vec<&[f32]> = pre.iter().map(|v| v.as_slice()).collect();
            pitch::pitch_downsample(&refs, &mut pitch_buf, COMBFILTER_MAXPERIOD + n);
            pitch_index = pitch::pitch_search(
                &pitch_buf[COMBFILTER_MAXPERIOD >> 1..],
                &pitch_buf,
                n,
                COMBFILTER_MAXPERIOD - 3 * COMBFILTER_MINPERIOD,
            );
            pitch_index = COMBFILTER_MAXPERIOD - pitch_index;
            gain1 = pitch::remove_doubling(
                &pitch_buf,
                COMBFILTER_MAXPERIOD,
                COMBFILTER_MINPERIOD,
                n,
                &mut pitch_index,
                self.prefilter_period,
                self.prefilter_gain,
            );
            if pitch_index > COMBFILTER_MAXPERIOD - 2 {
                pitch_index = COMBFILTER_MAXPERIOD - 2;
            }
            gain1 *= 0.7;
        } else {
            gain1 = 0.0;
            pitch_index = COMBFILTER_MINPERIOD;
        }
        let mut pf_threshold = 0.2f32;
        if (pitch_index as i32 - self.prefilter_period as i32).abs() * 10 > pitch_index as i32 {
            pf_threshold += 0.2;
        }
        if nb_available_bytes < 25 {
            pf_threshold += 0.1;
        }
        if nb_available_bytes < 35 {
            pf_threshold += 0.1;
        }
        if self.prefilter_gain > 0.4 {
            pf_threshold -= 0.1;
        }
        if self.prefilter_gain > 0.55 {
            pf_threshold -= 0.1;
        }
        pf_threshold = pf_threshold.max(0.2);
        let (pf_on, qg);
        if gain1 < pf_threshold {
            gain1 = 0.0;
            pf_on = false;
            qg = 0;
        } else {
            if (gain1 - self.prefilter_gain).abs() < 0.1 {
                gain1 = self.prefilter_gain;
            }
            let q = ((0.5 + gain1 * 32.0 / 3.0).floor() as i32 - 1).clamp(0, 7);
            qg = q;
            gain1 = 0.09375 * (q + 1) as f32;
            pf_on = true;
        }
        for (c, pre_c) in pre.iter_mut().enumerate() {
            self.prefilter_period = self.prefilter_period.max(COMBFILTER_MINPERIOD);
            let base = c * (n + OVERLAP);
            input[base..base + OVERLAP]
                .copy_from_slice(&self.in_mem[c * OVERLAP..(c + 1) * OVERLAP]);
            pitch::comb_filter(
                input,
                base + OVERLAP,
                Some(pre_c),
                COMBFILTER_MAXPERIOD,
                self.prefilter_period,
                pitch_index,
                n,
                -self.prefilter_gain,
                -gain1,
                self.prefilter_tapset,
                prefilter_tapset,
                &WINDOW,
                OVERLAP,
            );
            self.in_mem[c * OVERLAP..(c + 1) * OVERLAP]
                .copy_from_slice(&input[base + n..base + n + OVERLAP]);
            let mem =
                &mut self.prefilter_mem[c * COMBFILTER_MAXPERIOD..(c + 1) * COMBFILTER_MAXPERIOD];
            mem.copy_within(n.., 0);
            mem[COMBFILTER_MAXPERIOD - n..]
                .copy_from_slice(&pre_c[COMBFILTER_MAXPERIOD..COMBFILTER_MAXPERIOD + n]);
        }
        (pf_on, pitch_index, gain1, qg)
    }

    /// Encodes one frame of `n = 120 << lm` samples per channel (interleaved, full scale ±1)
    /// into at most `nb_compressed_bytes` bytes, coding bands below `end` of `c` channels
    /// (`c = 1` of a stereo input codes its mid). Returns the bytes.
    pub fn encode(
        &mut self,
        pcm: &[f32],
        n: usize,
        nb_compressed_bytes: usize,
        rate: Rate,
        end: usize,
        c: usize,
    ) -> Vec<u8> {
        let cc = self.channels;
        debug_assert!(c <= cc && (13..=NB_EBANDS).contains(&end));
        let start = 0usize;
        let eff_end = end;
        let lm = (0..=MAX_LM)
            .find(|&l| SHORT_MDCT_SIZE << l == n)
            .expect("valid frame size");
        let m = 1usize << lm;
        let mut nb_compressed_bytes = nb_compressed_bytes.min(1275) as i32;
        let tell0 = 1;
        let nb_filled_bytes = 0;
        let mut nb_available_bytes = nb_compressed_bytes - nb_filled_bytes;
        let (vbr_rate, mut effective_bytes, bitrate) = match rate {
            Rate::ConstrainedVbr(bitrate) => {
                let den = 48000 >> BITRES;
                let vbr_rate = (bitrate * n as i32 + (den >> 1)) / den;
                (vbr_rate, vbr_rate >> (3 + BITRES), Some(bitrate))
            }
            Rate::Cbr => (0, nb_compressed_bytes - nb_filled_bytes, None),
        };
        let mut equiv_rate = ((nb_compressed_bytes * 8 * 50) << (3 - lm))
            - (40 * c as i32 + 20) * ((400 >> lm) - 50);
        if let Some(b) = bitrate {
            equiv_rate = equiv_rate.min(b - (40 * c as i32 + 20) * ((400 >> lm) - 50));
        }
        let mut enc = RangeEncoder::new(nb_compressed_bytes as usize);
        if vbr_rate > 0 {
            let vbr_bound = vbr_rate;
            let max_allowed = (if tell0 == 1 { 2 } else { 0 })
                .max((vbr_rate + vbr_bound - self.vbr_reservoir) >> (BITRES + 3))
                .min(nb_available_bytes);
            if max_allowed < nb_available_bytes {
                nb_compressed_bytes = nb_filled_bytes + max_allowed;
                nb_available_bytes = max_allowed;
                enc.shrink(nb_compressed_bytes as u32);
            }
        }
        let mut total_bits = nb_compressed_bytes * 8;
        let mut input = vec![0f32; cc * (n + OVERLAP)];
        let maxabs = |s: &[f32]| s.iter().fold(0f32, |a, &v| a.max(v.abs()));
        let mut sample_max = self.overlap_max.max(maxabs(&pcm[..c * (n - OVERLAP)]));
        self.overlap_max = maxabs(&pcm[c * (n - OVERLAP)..c * n]);
        sample_max = sample_max.max(self.overlap_max);
        let silence = sample_max <= 1.0 / (1u32 << self.lsb_depth) as f32;
        enc.bit_logp(silence, 15);
        let mut tell = tell0;
        if silence {
            if vbr_rate > 0 {
                nb_compressed_bytes = nb_compressed_bytes.min(nb_filled_bytes + 2);
                effective_bytes = nb_compressed_bytes;
                total_bits = nb_compressed_bytes * 8;
                nb_available_bytes = 2;
                enc.shrink(nb_compressed_bytes as u32);
            }
            tell = nb_compressed_bytes * 8;
            enc.add_tell(tell - enc.tell());
        }
        for ch in 0..cc {
            let need_clip = sample_max > 65536.0;
            let out = &mut input[ch * (n + OVERLAP) + OVERLAP..(ch + 1) * (n + OVERLAP)];
            let mut mem = self.preemph_mem[ch];
            for i in 0..n {
                let mut x = pcm[cc * i + ch] * 32768.0;
                if need_clip {
                    x = x.clamp(-65536.0, 65536.0);
                }
                out[i] = x - mem;
                mem = PREEMPH * x;
            }
            self.preemph_mem[ch] = mem;
        }

        // Pitch pre-filter.
        let enabled = nb_available_bytes > 12 * c as i32 && !silence && self.complexity >= 5;
        let prefilter_tapset = self.spread.tapset_decision as usize;
        let (pf_on, pitch_index, gain1, qg) =
            self.run_prefilter(&mut input, n, prefilter_tapset, enabled, nb_available_bytes);
        if !pf_on {
            if tell + 16 <= total_bits {
                enc.bit_logp(false, 1);
            }
        } else {
            enc.bit_logp(true, 1);
            let pi = pitch_index as u32 + 1;
            let octave = ilog(pi) - 5;
            enc.uint(octave as u32, 6);
            enc.bits(pi - (16 << octave), 4 + octave as u32);
            enc.bits(qg as u32, 3);
            enc.icdf(prefilter_tapset, &TAPSET_ICDF, 2);
        }

        let mut is_transient = false;
        let mut short_blocks = 0usize;
        let mut tf_estimate = 0f32;
        let mut tf_chan = 0usize;
        if self.complexity >= 1 {
            is_transient =
                transient_analysis(&input, n + OVERLAP, cc, &mut tf_estimate, &mut tf_chan);
        }
        let mut transient_got_disabled = false;
        if lm > 0 && enc.tell() + 3 <= total_bits {
            if is_transient {
                short_blocks = m;
            }
        } else {
            is_transient = false;
            transient_got_disabled = true;
        }
        let mut freq = vec![0f32; cc * n];
        let mut band_e: Bands = [0.0; 2 * NB_EBANDS];
        let mut band_log_e: Bands = [0.0; 2 * NB_EBANDS];
        let mut band_log_e2: Bands = [0.0; 2 * NB_EBANDS];
        let second_mdct = short_blocks != 0 && self.complexity >= 8;
        if second_mdct {
            compute_mdcts(0, &input, &mut freq, c, cc, lm);
            compute_band_energies(&freq, &mut band_e, eff_end, c, lm);
            amp2log2(eff_end, end, &band_e, &mut band_log_e2, c);
            for v in band_log_e2.iter_mut().take(c * NB_EBANDS) {
                *v += 0.5 * lm as f32;
            }
        }
        compute_mdcts(short_blocks, &input, &mut freq, c, cc, lm);
        if cc == 2 && c == 1 {
            tf_chan = 0;
        }
        compute_band_energies(&freq, &mut band_e, eff_end, c, lm);
        amp2log2(eff_end, end, &band_e, &mut band_log_e, c);

        // Temporal VBR.
        let temporal_vbr;
        {
            let mut follow = -10.0f32;
            let mut frame_avg = 0f32;
            let offset = if short_blocks != 0 {
                0.5 * lm as f32
            } else {
                0.0
            };
            for i in start..end {
                follow = (follow - 1.0).max(band_log_e[i] - offset);
                if c == 2 {
                    follow = follow.max(band_log_e[i + NB_EBANDS] - offset);
                }
                frame_avg += follow;
            }
            frame_avg /= (end - start) as f32;
            temporal_vbr = (frame_avg - self.spec_avg).clamp(-1.5, 3.0);
            self.spec_avg += 0.02 * temporal_vbr;
        }
        if !second_mdct {
            band_log_e2 = band_log_e;
        }
        if lm > 0
            && enc.tell() + 3 <= total_bits
            && !is_transient
            && self.complexity >= 5
            && patch_transient_decision(&band_log_e, &self.old_band_e, start, end, c)
        {
            is_transient = true;
            short_blocks = m;
            compute_mdcts(short_blocks, &input, &mut freq, c, cc, lm);
            compute_band_energies(&freq, &mut band_e, eff_end, c, lm);
            amp2log2(eff_end, end, &band_e, &mut band_log_e, c);
            for v in band_log_e2.iter_mut().take(c * NB_EBANDS) {
                *v += 0.5 * lm as f32;
            }
            tf_estimate = 0.2;
        }
        if lm > 0 && enc.tell() + 3 <= total_bits {
            enc.bit_logp(is_transient, 3);
        }
        let mut x = vec![0f32; c * n];
        normalise_bands(&freq, &mut x, &band_e, eff_end, c, m);

        let enable_tf_analysis = effective_bytes >= 15 * c as i32 && self.complexity >= 2;
        let mut offsets = [0i32; NB_EBANDS];
        let mut importance = [0i32; NB_EBANDS];
        let mut spread_weight = [0i32; NB_EBANDS];
        let dyn_ = dynalloc_analysis(
            &band_log_e,
            &band_log_e2,
            start,
            end,
            c,
            &mut offsets,
            self.lsb_depth,
            is_transient,
            vbr_rate > 0,
            true,
            lm,
            effective_bytes,
            &mut importance,
            &mut spread_weight,
        );
        let mut tf_res = [0i32; NB_EBANDS];

        let tf_select = if enable_tf_analysis {
            let lambda = 80.max(20480 / effective_bytes + 2);
            tf_analysis(
                eff_end,
                is_transient,
                &mut tf_res,
                lambda,
                &x,
                n,
                lm,
                tf_estimate,
                tf_chan,
                &importance,
            )
        } else {
            tf_res.iter_mut().for_each(|v| *v = is_transient as i32);
            0
        };
        let mut error: Bands = [0.0; 2 * NB_EBANDS];
        for ch in 0..c {
            for i in start..end {
                let k = i + ch * NB_EBANDS;
                if (band_log_e[k] - self.old_band_e[k]).abs() < 2.0 {
                    band_log_e[k] -= self.energy_error[k] * 0.25;
                }
            }
        }
        quant_coarse_energy(
            start,
            end,
            eff_end,
            &band_log_e,
            &mut self.old_band_e,
            total_bits as u32,
            &mut error,
            &mut enc,
            c,
            lm,
            nb_available_bytes,
            false,
            &mut self.coarse,
            self.complexity >= 4,
            0,
        );
        tf_encode(
            start,
            end,
            is_transient,
            &mut tf_res,
            lm,
            tf_select,
            &mut enc,
        );

        if enc.tell() + 4 <= total_bits {
            if short_blocks != 0 || self.complexity < 3 || nb_available_bytes < 10 * c as i32 {
                self.spread_decision = if self.complexity == 0 {
                    SPREAD_NONE
                } else {
                    SPREAD_NORMAL
                };
            } else {
                self.spread_decision = spreading_decision(
                    &x,
                    &mut self.spread,
                    self.spread_decision,
                    pf_on && short_blocks == 0,
                    eff_end,
                    c,
                    m,
                    &spread_weight,
                );
            }
            enc.icdf(self.spread_decision as usize, &SPREAD_ICDF, 5);
        }
        let mut cap = [0i32; NB_EBANDS];
        init_caps(&mut cap, lm as i32, c as i32);
        let mut dynalloc_logp = 6;
        total_bits <<= BITRES;
        let mut total_boost = 0;
        let mut tell = enc.tell_frac() as i32;
        for i in start..end {
            let width = (c as i32 * (eband(i + 1) - eband(i))) << lm;
            let quanta = (width << BITRES).min((6 << BITRES).max(width));
            let mut dynalloc_loop_logp = dynalloc_logp;
            let mut boost = 0;
            let mut j = 0;
            while tell + (dynalloc_loop_logp << BITRES) < total_bits - total_boost && boost < cap[i]
            {
                let flag = j < offsets[i];
                enc.bit_logp(flag, dynalloc_loop_logp as u32);
                tell = enc.tell_frac() as i32;
                if !flag {
                    break;
                }
                boost += quanta;
                total_boost += quanta;
                dynalloc_loop_logp = 1;
                j += 1;
            }
            if j != 0 {
                dynalloc_logp = 2.max(dynalloc_logp - 1);
            }
            offsets[i] = boost;
        }
        let mut dual_stereo = false;
        if c == 2 {
            const INTENSITY_THRESHOLDS: [f32; 21] = [
                1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 16.0, 24.0, 36.0, 44.0, 50.0, 56.0, 62.0,
                67.0, 72.0, 79.0, 88.0, 106.0, 134.0,
            ];
            const INTENSITY_HYSTERESIS: [f32; 21] = [
                1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 3.0, 3.0,
                4.0, 5.0, 6.0, 8.0, 8.0,
            ];
            if lm != 0 {
                dual_stereo = stereo_analysis(&x, lm, n);
            }
            self.intensity = hysteresis_decision(
                (equiv_rate / 1000) as f32,
                &INTENSITY_THRESHOLDS,
                &INTENSITY_HYSTERESIS,
                self.intensity,
            );
            self.intensity = self.intensity.clamp(start, end);
        }
        let mut alloc_trim = 5;
        if tell + (6 << BITRES) <= total_bits - total_boost {
            alloc_trim = alloc_trim_analysis(
                &x,
                &band_log_e,
                end,
                lm,
                c,
                n,
                &mut self.stereo_saving,
                tf_estimate,
                self.intensity,
                equiv_rate,
            );
            enc.icdf(alloc_trim as usize, &TRIM_ICDF, 7);
            tell = enc.tell_frac() as i32;
        }

        if vbr_rate > 0 {
            let lm_diff = (MAX_LM - lm) as i32;
            nb_compressed_bytes = nb_compressed_bytes.min(1275 >> (3 - lm));
            let mut base_target = vbr_rate - ((40 * c as i32 + 20) << BITRES);
            base_target += self.vbr_offset >> lm_diff;
            let mut target = compute_vbr(
                base_target,
                lm,
                equiv_rate,
                self.last_coded_bands,
                c,
                self.intensity,
                true,
                self.stereo_saving,
                dyn_.tot_boost,
                tf_estimate,
                dyn_.max_depth,
                temporal_vbr,
            );
            target += tell;
            let min_allowed = ((tell + total_boost + (1 << (BITRES + 3)) - 1) >> (BITRES + 3)) + 2;
            nb_available_bytes = (target + (1 << (BITRES + 2))) >> (BITRES + 3);
            nb_available_bytes = nb_available_bytes.max(min_allowed).min(nb_compressed_bytes);
            let mut delta = target - vbr_rate;
            target = nb_available_bytes << (BITRES + 3);
            if silence {
                nb_available_bytes = 2;
                target = (2 * 8) << BITRES;
                delta = 0;
            }
            let alpha = if self.vbr_count < 970 {
                self.vbr_count += 1;
                1.0 / (self.vbr_count + 20) as f32
            } else {
                0.001
            };
            self.vbr_reservoir += target - vbr_rate;
            self.vbr_drift += (alpha
                * ((delta * (1 << lm_diff)) - self.vbr_offset - self.vbr_drift) as f32)
                as i32;
            self.vbr_offset = -self.vbr_drift;
            if self.vbr_reservoir < 0 {
                let adjust = (-self.vbr_reservoir) / (8 << BITRES);
                nb_available_bytes += if silence { 0 } else { adjust };
                self.vbr_reservoir = 0;
            }
            nb_compressed_bytes = nb_compressed_bytes.min(nb_available_bytes);
            enc.shrink(nb_compressed_bytes as u32);
        }

        let mut bits = ((nb_compressed_bytes * 8) << BITRES) - enc.tell_frac() as i32 - 1;
        let anti_collapse_rsv = if is_transient && lm >= 2 && bits >= (lm as i32 + 2) << BITRES {
            1 << BITRES
        } else {
            0
        };
        bits -= anti_collapse_rsv;
        let signal_bandwidth = end as i32 - 1;
        let alloc = compute_allocation(
            start,
            end,
            &offsets,
            &cap,
            alloc_trim,
            self.intensity as i32,
            dual_stereo,
            bits,
            c as i32,
            lm as i32,
            &mut enc,
            self.last_coded_bands,
            signal_bandwidth,
        );
        self.intensity = alloc.intensity as usize;
        let coded_bands = alloc.coded_bands;
        if self.last_coded_bands != 0 {
            self.last_coded_bands =
                (self.last_coded_bands + 1).min((self.last_coded_bands - 1).max(coded_bands));
        } else {
            self.last_coded_bands = coded_bands;
        }
        quant_fine_energy(
            start,
            end,
            &mut self.old_band_e,
            &mut error,
            &alloc.ebits,
            &mut enc,
            c,
        );

        let mut collapse_masks = [0u8; 2 * NB_EBANDS];
        let params = QuantParams {
            start,
            end,
            band_e: &band_e,
            pulses: &alloc.pulses,
            short_blocks: short_blocks != 0,
            spread: self.spread_decision,
            dual_stereo: alloc.dual_stereo,
            intensity: self.intensity as i32,
            tf_res: &tf_res,
            total_bits: nb_compressed_bytes * (8 << BITRES) - anti_collapse_rsv,
            balance: alloc.balance,
            lm,
            coded_bands,
            complexity: self.complexity,
            disable_inv: self.disable_inv,
        };
        bands::quant_all_bands(
            &params,
            &mut x,
            c,
            &mut collapse_masks,
            &mut enc,
            &mut self.rng,
        );
        if anti_collapse_rsv > 0 {
            let on = self.consec_transient < 2;
            enc.bits(on as u32, 1);
        }
        quant_energy_finalise(
            start,
            end,
            &mut self.old_band_e,
            &mut error,
            &alloc.ebits,
            &alloc.fine_priority,
            nb_compressed_bytes * 8 - enc.tell(),
            &mut enc,
            c,
        );
        self.energy_error = [0.0; 2 * NB_EBANDS];
        for ch in 0..c {
            for i in start..end {
                let k = i + ch * NB_EBANDS;
                self.energy_error[k] = error[k].clamp(-0.5, 0.5);
            }
        }
        if silence {
            self.old_band_e[..c * NB_EBANDS].fill(-28.0);
        }
        self.prefilter_period = pitch_index;
        self.prefilter_gain = gain1;
        self.prefilter_tapset = prefilter_tapset;
        if cc == 2 && c == 1 {
            self.old_band_e.copy_within(..NB_EBANDS, NB_EBANDS);
        }
        if !is_transient {
            self.old_log_e2 = self.old_log_e;
            self.old_log_e = self.old_band_e;
        } else {
            for i in 0..cc * NB_EBANDS {
                self.old_log_e[i] = self.old_log_e[i].min(self.old_band_e[i]);
            }
        }
        // Bands past the coded bandwidth start from nothing if it widens.
        for ch in 0..cc {
            for i in end..NB_EBANDS {
                let k = ch * NB_EBANDS + i;
                self.old_band_e[k] = 0.0;
                self.old_log_e[k] = -28.0;
                self.old_log_e2[k] = -28.0;
            }
        }
        if is_transient || transient_got_disabled {
            self.consec_transient += 1;
        } else {
            self.consec_transient = 0;
        }
        self.rng = enc.rng();
        enc.done();
        debug_assert!(!enc.error());
        enc.buffer().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medians_pick_the_middle_value() {
        assert_eq!(median_of_5(&[5.0, 1.0, 4.0, 2.0, 3.0]), 3.0);
        assert_eq!(median_of_5(&[1.0, 2.0, 3.0, 4.0, 5.0]), 3.0);
        assert_eq!(median_of_3(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(log2f(8.0), 3.0);
        assert!((exp2f(3.0) - 8.0).abs() < 1e-5);
    }
}
