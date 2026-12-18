//! Pyramid vector quantization of normalized bands (RFC 6716 §4.3.4), as in libopus `vq.c`
//! (float build).

use crate::cwrs;
#[cfg(feature = "decoder")]
use crate::range::RangeDecoder;
use crate::range::RangeEncoder;
use std::f32::consts::PI;

pub const SPREAD_NONE: i32 = 0;
pub const SPREAD_LIGHT: i32 = 1;
pub const SPREAD_NORMAL: i32 = 2;
pub const SPREAD_AGGRESSIVE: i32 = 3;

const EPSILON: f32 = 1e-15;
/// 2/pi, rounded as libopus rounds it in `stereo_itheta` (not `FRAC_2_PI`).
#[allow(clippy::approx_constant)]
const ROUGH_FRAC_2_PI: f32 = 0.636_62;

/// `cos(pi/2 * x)`, as `celt_cos_norm` computes it.
#[inline]
pub fn cos_norm(x: f32) -> f32 {
    ((0.5 * PI * x) as f64).cos() as f32
}

/// The inner product of two vectors.
#[inline]
pub fn inner_prod(x: &[f32], y: &[f32]) -> f32 {
    let mut s = 0f32;
    for (a, b) in x.iter().zip(y) {
        s += a * b;
    }
    s
}

fn exp_rotation1(x: &mut [f32], len: usize, stride: usize, c: f32, s: f32) {
    let ms = -s;
    if len > stride {
        for i in 0..len - stride {
            let x1 = x[i];
            let x2 = x[i + stride];
            x[i + stride] = c * x2 + s * x1;
            x[i] = c * x1 + ms * x2;
        }
    }
    if len > 2 * stride {
        for i in (0..=len - 2 * stride - 1).rev() {
            let x1 = x[i];
            let x2 = x[i + stride];
            x[i + stride] = c * x2 + s * x1;
            x[i] = c * x1 + ms * x2;
        }
    }
}

/// Spreads (`dir > 0`) or unspreads (`dir < 0`) the energy of a band of `len` samples made of
/// `stride` interleaved blocks, so a few pulses do not sound tonal.
pub fn exp_rotation(x: &mut [f32], len: usize, dir: i32, stride: usize, k: i32, spread: i32) {
    const SPREAD_FACTOR: [i32; 3] = [15, 10, 5];
    if 2 * k >= len as i32 || spread == SPREAD_NONE {
        return;
    }
    let factor = SPREAD_FACTOR[(spread - 1) as usize];
    let gain = len as f32 / (len as i32 + factor * k) as f32;
    let theta = 0.5 * (gain * gain);
    let c = cos_norm(theta);
    let s = cos_norm(1.0 - theta);
    let mut stride2 = 0;
    if len >= 8 * stride {
        stride2 = 1;
        while (stride2 * stride2 + stride2) * stride + (stride >> 2) < len {
            stride2 += 1;
        }
    }
    let len = len / stride;
    for i in 0..stride {
        let xb = &mut x[i * len..(i + 1) * len];
        if dir < 0 {
            if stride2 != 0 {
                exp_rotation1(xb, len, stride2, s, c);
            }
            exp_rotation1(xb, len, 1, c, s);
        } else {
            exp_rotation1(xb, len, 1, c, -s);
            if stride2 != 0 {
                exp_rotation1(xb, len, stride2, s, -c);
            }
        }
    }
}

fn normalise_residual(iy: &[i32], x: &mut [f32], n: usize, ryy: f32, gain: f32) {
    let g = (1.0 / ryy.sqrt()) * gain;
    for i in 0..n {
        x[i] = g * iy[i] as f32;
    }
}

fn extract_collapse_mask(iy: &[i32], n: usize, b: usize) -> u32 {
    if b <= 1 {
        return 1;
    }
    let n0 = n / b;
    let mut mask = 0;
    for i in 0..b {
        let mut tmp = 0;
        for j in 0..n0 {
            tmp |= iy[i * n0 + j];
        }
        mask |= ((tmp != 0) as u32) << i;
    }
    mask
}

/// Finds the vector of `k` pulses closest in angle to `x` (made non-negative in place).
/// Returns the squared norm of the pulses.
fn pvq_search(x: &mut [f32], iy: &mut [i32], k: i32, n: usize) -> f32 {
    let mut y = [0f32; 176];
    let mut signx = [false; 176];
    for j in 0..n {
        signx[j] = x[j] < 0.0;
        x[j] = x[j].abs();
        iy[j] = 0;
        y[j] = 0.0;
    }
    let mut xy = 0f32;
    let mut yy = 0f32;
    let mut pulses_left = k;
    if k > (n >> 1) as i32 {
        let mut sum = 0f32;
        for v in x.iter().take(n) {
            sum += v;
        }
        if !(sum > EPSILON && sum < 64.0) {
            x[0] = 1.0;
            for v in x.iter_mut().take(n).skip(1) {
                *v = 0.0;
            }
            sum = 1.0;
        }
        let rcp = (k as f32 + 0.8) * (1.0 / sum);
        for j in 0..n {
            iy[j] = (rcp * x[j]).floor() as i32;
            y[j] = iy[j] as f32;
            yy += y[j] * y[j];
            xy += x[j] * y[j];
            y[j] *= 2.0;
            pulses_left -= iy[j];
        }
    }
    if pulses_left > n as i32 + 3 {
        let tmp = pulses_left as f32;
        yy += tmp * tmp;
        yy += tmp * y[0];
        iy[0] += pulses_left;
        pulses_left = 0;
    }
    for _ in 0..pulses_left {
        let mut best_id = 0;
        yy += 1.0;
        let rxy = xy + x[0];
        let ryy = yy + y[0];
        let mut best_num = rxy * rxy;
        let mut best_den = ryy;
        for j in 1..n {
            let rxy = xy + x[j];
            let ryy = yy + y[j];
            let rxy = rxy * rxy;
            if best_den * rxy > ryy * best_num {
                best_den = ryy;
                best_num = rxy;
                best_id = j;
            }
        }
        xy += x[best_id];
        yy += y[best_id];
        y[best_id] += 2.0;
        iy[best_id] += 1;
    }
    for j in 0..n {
        let s = signx[j] as i32;
        iy[j] = (iy[j] ^ -s) + s;
    }
    yy
}

/// Quantizes the band `x` with `k` pulses and encodes it. With `resynth`, `x` becomes the
/// decoded band scaled to `gain`. Returns the collapse mask of the `b` blocks.
#[allow(clippy::too_many_arguments)]
pub fn alg_quant(
    x: &mut [f32],
    n: usize,
    k: i32,
    spread: i32,
    b: usize,
    enc: &mut RangeEncoder,
    gain: f32,
    resynth: bool,
) -> u32 {
    let mut iy = [0i32; 176];
    exp_rotation(x, n, 1, b, k, spread);
    let yy = pvq_search(x, &mut iy, k, n);
    cwrs::encode_pulses(&iy[..n], n, k as usize, enc);
    if resynth {
        normalise_residual(&iy, x, n, yy, gain);
        exp_rotation(x, n, -1, b, k, spread);
    }
    extract_collapse_mask(&iy, n, b)
}

/// Decodes a band of `k` pulses into `x`, scaled to `gain`.
#[cfg(feature = "decoder")]
pub fn alg_unquant(
    x: &mut [f32],
    n: usize,
    k: i32,
    spread: i32,
    b: usize,
    dec: &mut RangeDecoder<'_>,
    gain: f32,
) -> u32 {
    let mut iy = [0i32; 176];
    let ryy = cwrs::decode_pulses(&mut iy[..n], n, k as usize, dec);
    normalise_residual(&iy, x, n, ryy, gain);
    exp_rotation(x, n, -1, b, k, spread);
    extract_collapse_mask(&iy, n, b)
}

/// Scales `x` to norm `gain`.
pub fn renormalise_vector(x: &mut [f32], gain: f32) {
    let e = EPSILON + inner_prod(x, x);
    let g = (1.0 / e.sqrt()) * gain;
    for v in x.iter_mut() {
        *v *= g;
    }
}

/// `fast_atan2f` of libopus `mathops.h`.
pub fn fast_atan2f(y: f32, x: f32) -> f32 {
    const CA: f32 = 0.431_579_74;
    const CB: f32 = 0.678_484;
    const CC: f32 = 0.085_955_42;
    const CE: f32 = PI / 2.0;
    let x2 = x * x;
    let y2 = y * y;
    if x2 + y2 < 1e-18 {
        return 0.0;
    }
    if x2 < y2 {
        let den = (y2 + CB * x2) * (y2 + CC * x2);
        -x * y * (y2 + CA * x2) / den + if y < 0.0 { -CE } else { CE }
    } else {
        let den = (x2 + CB * y2) * (x2 + CC * y2);
        x * y * (x2 + CA * y2) / den + if y < 0.0 { -CE } else { CE }
            - if x * y < 0.0 { -CE } else { CE }
    }
}

/// The angle (0..16384 for 0..pi/2) between the energies of `x` and `y`, or of their mid and
/// side when `stereo`.
pub fn stereo_itheta(x: &[f32], y: &[f32], stereo: bool, n: usize) -> i32 {
    let mut emid = EPSILON;
    let mut eside = EPSILON;
    if stereo {
        for i in 0..n {
            let m = x[i] + y[i];
            let s = x[i] - y[i];
            emid += m * m;
            eside += s * s;
        }
    } else {
        emid += inner_prod(&x[..n], &x[..n]);
        eside += inner_prod(&y[..n], &y[..n]);
    }
    let mid = emid.sqrt();
    let side = eside.sqrt();
    (0.5 + 16384.0 * ROUGH_FRAC_2_PI * fast_atan2f(side, mid)).floor() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spreading_is_undone_exactly_enough() {
        let orig: Vec<f32> = (0..48)
            .map(|i| ((i * 37 % 11) as f32 - 5.0) / 7.0)
            .collect();
        for spread in 1..=3 {
            for stride in [1usize, 2, 4] {
                let mut x = orig.clone();
                exp_rotation(&mut x, 48, 1, stride, 3, spread);
                exp_rotation(&mut x, 48, -1, stride, 3, spread);
                for (a, b) in x.iter().zip(&orig) {
                    assert!((a - b).abs() < 1e-5);
                }
            }
        }
    }

    #[test]
    fn pvq_search_places_exactly_k_pulses() {
        let mut x: Vec<f32> = (0..16).map(|i| ((i * 5 % 7) as f32 - 3.0) / 4.0).collect();
        let mut iy = [0; 176];
        for k in [1, 3, 8, 20, 40] {
            pvq_search(&mut x.clone(), &mut iy, k, 16);
            assert_eq!(iy[..16].iter().map(|v| v.abs()).sum::<i32>(), k);
        }
        // Silence still gets its pulses.
        x.iter_mut().for_each(|v| *v = 0.0);
        pvq_search(&mut x, &mut iy, 10, 16);
        assert_eq!(iy[..16].iter().map(|v| v.abs()).sum::<i32>(), 10);
    }
}
