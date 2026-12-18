//! Band energy quantization (RFC 6716 §4.3.2), as in libopus `quant_bands.c` (float build).
//! Energies are in log2 units (1.0 = 6 dB) relative to [`E_MEANS`].

#[cfg(feature = "decoder")]
use crate::range::RangeDecoder;
use crate::range::RangeEncoder;
use crate::rate::{MAX_FINE_BITS, NB_EBANDS};

/// The mean energy of each band, in log2 units.
pub const E_MEANS: [f32; 25] = [
    6.437_5, 6.25, 5.75, 5.312_5, 5.062_5, 4.812_5, 4.5, 4.375, 4.875, 4.687_5, 4.562_5, 4.437_5,
    4.875, 4.625, 4.312_5, 4.5, 4.375, 4.625, 4.75, 4.437_5, 3.75, 3.75, 3.75, 3.75, 3.75,
];

const PRED_COEF: [f32; 4] = [
    29440.0 / 32768.0,
    26112.0 / 32768.0,
    21248.0 / 32768.0,
    16384.0 / 32768.0,
];
const BETA_COEF: [f32; 4] = [
    30147.0 / 32768.0,
    22282.0 / 32768.0,
    12124.0 / 32768.0,
    6554.0 / 32768.0,
];
const BETA_INTRA: f32 = 4915.0 / 32768.0;

/// The Laplace parameters per frame size, inter/intra and band: probability of zero and decay.
#[rustfmt::skip]
const E_PROB_MODEL: [[[u8; 42]; 2]; 4] = [
    [
        [72, 127, 65, 129, 66, 128, 65, 128, 64, 128, 62, 128, 64, 128, 64, 128, 92, 78, 92, 79, 92, 78, 90, 79, 116, 41, 115, 40, 114, 40, 132, 26, 132, 26, 145, 17, 161, 12, 176, 10, 177, 11],
        [24, 179, 48, 138, 54, 135, 54, 132, 53, 134, 56, 133, 55, 132, 55, 132, 61, 114, 70, 96, 74, 88, 75, 88, 87, 74, 89, 66, 91, 67, 100, 59, 108, 50, 120, 40, 122, 37, 97, 43, 78, 50],
    ],
    [
        [83, 78, 84, 81, 88, 75, 86, 74, 87, 71, 90, 73, 93, 74, 93, 74, 109, 40, 114, 36, 117, 34, 117, 34, 143, 17, 145, 18, 146, 19, 162, 12, 165, 10, 178, 7, 189, 6, 190, 8, 177, 9],
        [23, 178, 54, 115, 63, 102, 66, 98, 69, 99, 74, 89, 71, 91, 73, 91, 78, 89, 86, 80, 92, 66, 93, 64, 102, 59, 103, 60, 104, 60, 117, 52, 123, 44, 138, 35, 133, 31, 97, 38, 77, 45],
    ],
    [
        [61, 90, 93, 60, 105, 42, 107, 41, 110, 45, 116, 38, 113, 38, 112, 38, 124, 26, 132, 27, 136, 19, 140, 20, 155, 14, 159, 16, 158, 18, 170, 13, 177, 10, 187, 8, 192, 6, 175, 9, 159, 10],
        [21, 178, 59, 110, 71, 86, 75, 85, 84, 83, 91, 66, 88, 73, 87, 72, 92, 75, 98, 72, 105, 58, 107, 54, 115, 52, 114, 55, 112, 56, 129, 51, 132, 40, 150, 33, 140, 29, 98, 35, 77, 42],
    ],
    [
        [42, 121, 96, 66, 108, 43, 111, 40, 117, 44, 123, 32, 120, 36, 119, 33, 127, 33, 134, 34, 139, 21, 147, 23, 152, 20, 158, 25, 154, 26, 166, 21, 173, 16, 184, 13, 184, 10, 150, 13, 139, 15],
        [22, 178, 63, 114, 74, 82, 84, 83, 92, 82, 103, 62, 96, 72, 96, 67, 101, 73, 107, 72, 113, 55, 118, 52, 125, 52, 118, 52, 117, 55, 135, 49, 137, 39, 157, 32, 145, 29, 97, 33, 77, 40],
    ],
];

const SMALL_ENERGY_ICDF: [u8; 3] = [2, 1, 0];

/// Per-channel band energies, `[channel * NB_EBANDS + band]`.
pub type Bands = [f32; 2 * NB_EBANDS];

fn loss_distortion(e: &Bands, old: &Bands, start: usize, end: usize, c: usize) -> f32 {
    let mut dist = 0f32;
    for ch in 0..c {
        for i in start..end {
            let d = e[i + ch * NB_EBANDS] - old[i + ch * NB_EBANDS];
            dist += d * d;
        }
    }
    dist.min(200.0)
}

#[allow(clippy::too_many_arguments)]
fn quant_coarse_impl(
    start: usize,
    end: usize,
    e: &Bands,
    old: &mut Bands,
    budget: i32,
    tell: i32,
    prob: &[u8; 42],
    error: &mut Bands,
    enc: &mut RangeEncoder,
    c: usize,
    lm: usize,
    intra: bool,
    max_decay: f32,
) -> i32 {
    let mut badness = 0;
    let mut prev = [0f32; 2];
    if tell + 3 <= budget {
        enc.bit_logp(intra, 3);
    }
    let (coef, beta) = if intra {
        (0.0, BETA_INTRA)
    } else {
        (PRED_COEF[lm], BETA_COEF[lm])
    };
    for i in start..end {
        for ch in 0..c {
            let k = i + ch * NB_EBANDS;
            let x = e[k];
            let old_e = old[k].max(-9.0);
            let f = x - coef * old_e - prev[ch];
            let mut qi = (0.5 + f).floor() as i32;
            let decay_bound = old[k].max(-28.0) - max_decay;
            if qi < 0 && x < decay_bound {
                qi += (decay_bound - x) as i32;
                if qi > 0 {
                    qi = 0;
                }
            }
            let qi0 = qi;
            let tell = enc.tell();
            let bits_left = budget - tell - 3 * c as i32 * (end - i) as i32;
            if i != start && bits_left < 30 {
                if bits_left < 24 {
                    qi = qi.min(1);
                }
                if bits_left < 16 {
                    qi = qi.max(-1);
                }
            }
            if budget - tell >= 15 {
                let pi = 2 * i.min(20);
                qi = enc.laplace(qi, (prob[pi] as u32) << 7, (prob[pi + 1] as i32) << 6);
            } else if budget - tell >= 2 {
                qi = qi.clamp(-1, 1);
                enc.icdf(
                    ((2 * qi) ^ -((qi < 0) as i32)) as usize,
                    &SMALL_ENERGY_ICDF,
                    2,
                );
            } else if budget - tell >= 1 {
                qi = qi.min(0);
                enc.bit_logp(qi != 0, 1);
            } else {
                qi = -1;
            }
            error[k] = f - qi as f32;
            badness += (qi0 - qi).abs();
            let q = qi as f32;
            let tmp = coef * old_e + prev[ch] + q;
            old[k] = tmp;
            prev[ch] = prev[ch] + q - beta * q;
        }
    }
    badness
}

/// The coarse energy encoder's choices that carry from frame to frame.
pub struct CoarseState {
    /// Expected distortion if the next frame were lost, which drives intra decisions.
    pub delayed_intra: f32,
}

/// Encodes the coarse (6 dB) energies, choosing intra or inter prediction (two-pass when
/// `two_pass`).
#[allow(clippy::too_many_arguments)]
pub fn quant_coarse_energy(
    start: usize,
    end: usize,
    eff_end: usize,
    e: &Bands,
    old: &mut Bands,
    budget: u32,
    error: &mut Bands,
    enc: &mut RangeEncoder,
    c: usize,
    lm: usize,
    nb_available_bytes: i32,
    force_intra: bool,
    state: &mut CoarseState,
    mut two_pass: bool,
    loss_rate: i32,
) {
    let budget_i = budget as i32;
    let mut intra = force_intra
        || (!two_pass
            && state.delayed_intra > (2 * c * (end - start)) as f32
            && nb_available_bytes > ((end - start) * c) as i32);
    let intra_bias =
        ((budget as f32 * state.delayed_intra * loss_rate as f32) / (c * 512) as f32) as i32;
    let new_distortion = loss_distortion(e, old, start, eff_end, c);
    let tell = enc.tell();
    if tell + 3 > budget_i {
        two_pass = false;
        intra = false;
    }
    let mut max_decay = 16.0f32;
    if end - start > 10 {
        max_decay = max_decay.min(0.125 * nb_available_bytes as f32);
    }
    let enc_start = enc.clone();
    let mut old_intra = *old;
    let mut error_intra = [0f32; 2 * NB_EBANDS];
    let mut badness1 = 0;
    if two_pass || intra {
        badness1 = quant_coarse_impl(
            start,
            end,
            e,
            &mut old_intra,
            budget_i,
            tell,
            &E_PROB_MODEL[lm][1],
            &mut error_intra,
            enc,
            c,
            lm,
            true,
            max_decay,
        );
    }
    if !intra {
        let tell_intra = enc.tell_frac() as i32;
        let enc_intra = std::mem::replace(enc, enc_start);
        let badness2 = quant_coarse_impl(
            start,
            end,
            e,
            old,
            budget_i,
            tell,
            &E_PROB_MODEL[lm][0],
            error,
            enc,
            c,
            lm,
            false,
            max_decay,
        );
        if two_pass
            && (badness1 < badness2
                || (badness1 == badness2 && enc.tell_frac() as i32 + intra_bias > tell_intra))
        {
            *enc = enc_intra;
            *old = old_intra;
            *error = error_intra;
            intra = true;
        }
    } else {
        *old = old_intra;
        *error = error_intra;
    }
    if intra {
        state.delayed_intra = new_distortion;
    } else {
        state.delayed_intra = PRED_COEF[lm] * PRED_COEF[lm] * state.delayed_intra + new_distortion;
    }
}

/// Encodes the fine energy bits of each band.
pub fn quant_fine_energy(
    start: usize,
    end: usize,
    old: &mut Bands,
    error: &mut Bands,
    fine_quant: &[i32; NB_EBANDS],
    enc: &mut RangeEncoder,
    c: usize,
) {
    for i in start..end {
        if fine_quant[i] <= 0 {
            continue;
        }
        let frac = 1i32 << fine_quant[i];
        for ch in 0..c {
            let k = i + ch * NB_EBANDS;
            let q2 = (((error[k] + 0.5) * frac as f32).floor() as i32).clamp(0, frac - 1);
            enc.bits(q2 as u32, fine_quant[i] as u32);
            let offset =
                (q2 as f32 + 0.5) * (1 << (14 - fine_quant[i])) as f32 * (1.0 / 16384.0) - 0.5;
            old[k] += offset;
            error[k] -= offset;
        }
    }
}

/// Spends the bits left at the end of the frame on one more fine energy bit per band.
#[allow(clippy::too_many_arguments)]
pub fn quant_energy_finalise(
    start: usize,
    end: usize,
    old: &mut Bands,
    error: &mut Bands,
    fine_quant: &[i32; NB_EBANDS],
    fine_priority: &[i32; NB_EBANDS],
    mut bits_left: i32,
    enc: &mut RangeEncoder,
    c: usize,
) {
    for prio in 0..2 {
        let mut i = start;
        while i < end && bits_left >= c as i32 {
            if fine_quant[i] >= MAX_FINE_BITS || fine_priority[i] != prio {
                i += 1;
                continue;
            }
            for ch in 0..c {
                let k = i + ch * NB_EBANDS;
                let q2 = if error[k] < 0.0 { 0 } else { 1 };
                enc.bits(q2, 1);
                let offset =
                    (q2 as f32 - 0.5) * (1 << (14 - fine_quant[i] - 1)) as f32 * (1.0 / 16384.0);
                old[k] += offset;
                error[k] -= offset;
                bits_left -= 1;
            }
            i += 1;
        }
    }
}

/// Decodes the coarse energies.
#[cfg(feature = "decoder")]
pub fn unquant_coarse_energy(
    start: usize,
    end: usize,
    old: &mut Bands,
    intra: bool,
    dec: &mut RangeDecoder<'_>,
    c: usize,
    lm: usize,
) {
    let prob = &E_PROB_MODEL[lm][intra as usize];
    let mut prev = [0f32; 2];
    let (coef, beta) = if intra {
        (0.0, BETA_INTRA)
    } else {
        (PRED_COEF[lm], BETA_COEF[lm])
    };
    let budget = dec.storage() as i32 * 8;
    for i in start..end {
        for ch in 0..c {
            let tell = dec.tell();
            let qi = if budget - tell >= 15 {
                let pi = 2 * i.min(20);
                dec.laplace((prob[pi] as u32) << 7, (prob[pi + 1] as i32) << 6)
            } else if budget - tell >= 2 {
                let qi = dec.icdf(&SMALL_ENERGY_ICDF, 2) as i32;
                (qi >> 1) ^ -(qi & 1)
            } else if budget - tell >= 1 {
                -(dec.bit_logp(1) as i32)
            } else {
                -1
            };
            let q = qi as f32;
            let k = i + ch * NB_EBANDS;
            old[k] = old[k].max(-9.0);
            let tmp = coef * old[k] + prev[ch] + q;
            old[k] = tmp;
            prev[ch] = prev[ch] + q - beta * q;
        }
    }
}

/// Decodes the fine energy bits.
#[cfg(feature = "decoder")]
pub fn unquant_fine_energy(
    start: usize,
    end: usize,
    old: &mut Bands,
    fine_quant: &[i32; NB_EBANDS],
    dec: &mut RangeDecoder<'_>,
    c: usize,
) {
    for i in start..end {
        if fine_quant[i] <= 0 {
            continue;
        }
        for ch in 0..c {
            let q2 = dec.bits(fine_quant[i] as u32);
            let offset =
                (q2 as f32 + 0.5) * (1 << (14 - fine_quant[i])) as f32 * (1.0 / 16384.0) - 0.5;
            old[i + ch * NB_EBANDS] += offset;
        }
    }
}

/// Decodes the final fine energy bits.
#[cfg(feature = "decoder")]
#[allow(clippy::too_many_arguments)]
pub fn unquant_energy_finalise(
    start: usize,
    end: usize,
    old: &mut Bands,
    fine_quant: &[i32; NB_EBANDS],
    fine_priority: &[i32; NB_EBANDS],
    mut bits_left: i32,
    dec: &mut RangeDecoder<'_>,
    c: usize,
) {
    for prio in 0..2 {
        let mut i = start;
        while i < end && bits_left >= c as i32 {
            if fine_quant[i] >= MAX_FINE_BITS || fine_priority[i] != prio {
                i += 1;
                continue;
            }
            for ch in 0..c {
                let q2 = dec.bits(1);
                let offset =
                    (q2 as f32 - 0.5) * (1 << (14 - fine_quant[i] - 1)) as f32 * (1.0 / 16384.0);
                old[i + ch * NB_EBANDS] += offset;
                bits_left -= 1;
            }
            i += 1;
        }
    }
}

/// Converts band amplitudes to log2 energies relative to the means.
pub fn amp2log2(eff_end: usize, end: usize, band_e: &Bands, band_log_e: &mut Bands, c: usize) {
    for ch in 0..c {
        for i in 0..eff_end {
            band_log_e[i + ch * NB_EBANDS] = ((band_e[i + ch * NB_EBANDS] as f64).ln()
                * std::f64::consts::LOG2_E) as f32
                - E_MEANS[i];
        }
        for i in eff_end..end {
            band_log_e[ch * NB_EBANDS + i] = -14.0;
        }
    }
}
