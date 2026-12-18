//! Pitch analysis for the pre-filter, and the comb filter shared by the pre-filter (encoder) and
//! the post-filter (decoder), as in libopus `pitch.c`, `celt_lpc.c` and `celt.c` (float build).

use crate::vq::inner_prod;

/// The longest comb-filter period.
pub const COMBFILTER_MAXPERIOD: usize = 1024;
/// The shortest comb-filter period.
pub const COMBFILTER_MINPERIOD: usize = 15;

/// Autocorrelation of `x` for lags `0..=lag`.
/// `_celt_autocorr`: lags `0..=lag` of `x`, its first and last `window.len()` samples
/// windowed, summed in libopus' order (the first `n - lag` products, then the rest).
pub fn autocorr(x: &[f32], ac: &mut [f32], lag: usize, window: &[f32]) {
    let n = x.len();
    let overlap = window.len();
    let mut xx = x.to_vec();
    for i in 0..overlap {
        xx[i] = x[i] * window[i];
        xx[n - i - 1] = x[n - i - 1] * window[i];
    }
    let fast_n = n - lag;
    for (k, a) in ac.iter_mut().enumerate().take(lag + 1) {
        let mut d = 0f32;
        for i in k + fast_n..n {
            d += xx[i] * xx[i - k];
        }
        *a = inner_prod(&xx[..fast_n], &xx[k..k + fast_n]) + d;
    }
}

/// Levinson-Durbin: LPC coefficients from autocorrelation.
pub fn lpc(out: &mut [f32], ac: &[f32], p: usize) {
    let mut error = ac[0];
    out[..p].fill(0.0);
    if ac[0] != 0.0 {
        for i in 0..p {
            let mut rr = 0f32;
            for j in 0..i {
                rr += out[j] * ac[i - j];
            }
            rr += ac[i + 1];
            let r = -rr / error;
            out[i] = r;
            for j in 0..(i + 1) >> 1 {
                let tmp1 = out[j];
                let tmp2 = out[i - 1 - j];
                out[j] = tmp1 + r * tmp2;
                out[i - 1 - j] = tmp2 + r * tmp1;
            }
            error -= r * r * error;
            if error < 0.001 * ac[0] {
                break;
            }
        }
    }
}

fn fir5(x: &mut [f32], num: &[f32; 5]) {
    let mut mem = [0f32; 5];
    for v in x.iter_mut() {
        let sum = *v
            + num[0] * mem[0]
            + num[1] * mem[1]
            + num[2] * mem[2]
            + num[3] * mem[3]
            + num[4] * mem[4];
        mem[4] = mem[3];
        mem[3] = mem[2];
        mem[2] = mem[1];
        mem[1] = mem[0];
        mem[0] = *v;
        *v = sum;
    }
}

/// Low-passes and decimates the channels of `x` by two into `x_lp` (`len / 2` samples), then
/// whitens it with a 4th-order LPC.
pub fn pitch_downsample(x: &[&[f32]], x_lp: &mut [f32], len: usize) {
    let half = len >> 1;
    for (c, xc) in x.iter().enumerate() {
        for i in 1..half {
            let v = 0.5 * (0.5 * (xc[2 * i - 1] + xc[2 * i + 1]) + xc[2 * i]);
            if c == 0 {
                x_lp[i] = v;
            } else {
                x_lp[i] += v;
            }
        }
        let v = 0.5 * (0.5 * xc[1] + xc[0]);
        if c == 0 {
            x_lp[0] = v;
        } else {
            x_lp[0] += v;
        }
    }
    let mut ac = [0f32; 5];
    autocorr(&x_lp[..half], &mut ac, 4, &[]);
    ac[0] *= 1.0001;
    for (i, a) in ac.iter_mut().enumerate().skip(1) {
        *a -= *a * (0.008 * i as f32) * (0.008 * i as f32);
    }
    let mut l = [0f32; 4];
    lpc(&mut l, &ac, 4);
    let mut tmp = 1.0f32;
    for v in l.iter_mut() {
        tmp *= 0.9;
        *v *= tmp;
    }
    let c1 = 0.8f32;
    let lpc2 = [
        l[0] + 0.8,
        l[1] + c1 * l[0],
        l[2] + c1 * l[1],
        l[3] + c1 * l[2],
        c1 * l[3],
    ];
    fir5(&mut x_lp[..half], &lpc2);
}

fn pitch_xcorr(x: &[f32], y: &[f32], xcorr: &mut [f32], len: usize, max_pitch: usize) {
    for (i, xc) in xcorr.iter_mut().enumerate().take(max_pitch) {
        *xc = inner_prod(&x[..len], &y[i..i + len]);
    }
}

fn find_best_pitch(xcorr: &[f32], y: &[f32], len: usize, max_pitch: usize) -> [usize; 2] {
    let mut syy = 1f32;
    let mut best_num = [-1f32; 2];
    let mut best_den = [0f32; 2];
    let mut best_pitch = [0usize, 1];
    for v in &y[..len] {
        syy += v * v;
    }
    for i in 0..max_pitch {
        if xcorr[i] > 0.0 {
            let xcorr16 = xcorr[i] * 1e-12;
            let num = xcorr16 * xcorr16;
            if num * best_den[1] > best_num[1] * syy {
                if num * best_den[0] > best_num[0] * syy {
                    best_num[1] = best_num[0];
                    best_den[1] = best_den[0];
                    best_pitch[1] = best_pitch[0];
                    best_num[0] = num;
                    best_den[0] = syy;
                    best_pitch[0] = i;
                } else {
                    best_num[1] = num;
                    best_den[1] = syy;
                    best_pitch[1] = i;
                }
            }
        }
        syy += y[i + len] * y[i + len] - y[i] * y[i];
        syy = syy.max(1.0);
    }
    best_pitch
}

/// Searches the pitch of `x_lp` (`len / 2` samples) in `y`, up to `max_pitch` samples back.
/// Returns the lag in samples of the undecimated signal.
pub fn pitch_search(x_lp: &[f32], y: &[f32], len: usize, max_pitch: usize) -> usize {
    let lag = len + max_pitch;
    let x_lp4: Vec<f32> = (0..len >> 2).map(|j| x_lp[2 * j]).collect();
    let y_lp4: Vec<f32> = (0..lag >> 2).map(|j| y[2 * j]).collect();
    let mut xcorr = vec![0f32; max_pitch >> 1];
    pitch_xcorr(&x_lp4, &y_lp4, &mut xcorr, len >> 2, max_pitch >> 2);
    let best = find_best_pitch(&xcorr, &y_lp4, len >> 2, max_pitch >> 2);
    for (i, xc) in xcorr.iter_mut().enumerate().take(max_pitch >> 1) {
        *xc = 0.0;
        if (i as i32 - 2 * best[0] as i32).abs() > 2 && (i as i32 - 2 * best[1] as i32).abs() > 2 {
            continue;
        }
        let sum = inner_prod(&x_lp[..len >> 1], &y[i..i + (len >> 1)]);
        *xc = sum.max(-1.0);
    }
    let best = find_best_pitch(&xcorr, y, len >> 1, max_pitch >> 1);
    let offset: i32 = if best[0] > 0 && best[0] < (max_pitch >> 1) - 1 {
        let a = xcorr[best[0] - 1];
        let b = xcorr[best[0]];
        let c = xcorr[best[0] + 1];
        if (c - a) > 0.7 * (b - a) {
            1
        } else if (a - c) > 0.7 * (b - c) {
            -1
        } else {
            0
        }
    } else {
        0
    };
    (2 * best[0] as i32 - offset) as usize
}

fn compute_pitch_gain(xy: f32, xx: f32, yy: f32) -> f32 {
    xy / (1.0 + xx * yy).sqrt()
}

const SECOND_CHECK: [usize; 16] = [0, 0, 3, 2, 3, 2, 5, 2, 3, 2, 3, 2, 5, 2, 3, 2];

/// Checks whether a pitch period `t0` is a multiple of the real period, and returns the
/// pitch gain. `x` holds `maxperiod` samples of history followed by `n` samples (all
/// decimated by two, so the arguments are in undecimated samples).
pub fn remove_doubling(
    x: &[f32],
    maxperiod: usize,
    minperiod: usize,
    n: usize,
    t0_: &mut usize,
    prev_period: usize,
    prev_gain: f32,
) -> f32 {
    let minperiod0 = minperiod;
    let maxperiod = maxperiod / 2;
    let minperiod = minperiod / 2;
    *t0_ /= 2;
    let prev_period = prev_period / 2;
    let n = n / 2;
    let xb = maxperiod;
    if *t0_ >= maxperiod {
        *t0_ = maxperiod - 1;
    }
    let t0 = *t0_;
    let mut t = t0;
    let xs = &x[xb..xb + n];
    let xx = inner_prod(xs, xs);
    let mut xy = inner_prod(xs, &x[xb - t0..xb - t0 + n]);
    let mut yy_lookup = vec![0f32; maxperiod + 1];
    yy_lookup[0] = xx;
    let mut yy = xx;
    for i in 1..=maxperiod {
        yy = yy + x[xb - i] * x[xb - i] - x[xb + n - i] * x[xb + n - i];
        yy_lookup[i] = yy.max(0.0);
    }
    yy = yy_lookup[t0];
    let mut best_xy = xy;
    let mut best_yy = yy;
    let g0 = compute_pitch_gain(xy, xx, yy);
    let mut g = g0;
    for k in 2..=15usize {
        let t1 = (2 * t0 + k) / (2 * k);
        if t1 < minperiod {
            break;
        }
        let t1b = if k == 2 {
            if t1 + t0 > maxperiod { t0 } else { t0 + t1 }
        } else {
            (2 * SECOND_CHECK[k] * t0 + k) / (2 * k)
        };
        xy = inner_prod(xs, &x[xb - t1..xb - t1 + n]);
        let xy2 = inner_prod(xs, &x[xb - t1b..xb - t1b + n]);
        xy = 0.5 * (xy + xy2);
        yy = 0.5 * (yy_lookup[t1] + yy_lookup[t1b]);
        let g1 = compute_pitch_gain(xy, xx, yy);
        let d = (t1 as i32 - prev_period as i32).abs();
        let cont = if d <= 1 {
            prev_gain
        } else if d <= 2 && 5 * k * k < t0 {
            0.5 * prev_gain
        } else {
            0.0
        };
        let mut thresh = (0.3f32).max(0.7 * g0 - cont);
        if t1 < 3 * minperiod {
            thresh = (0.4f32).max(0.85 * g0 - cont);
        } else if t1 < 2 * minperiod {
            thresh = (0.5f32).max(0.9 * g0 - cont);
        }
        if g1 > thresh {
            best_xy = xy;
            best_yy = yy;
            t = t1;
            g = g1;
        }
    }
    best_xy = best_xy.max(0.0);
    let mut pg = if best_yy <= best_xy {
        1.0
    } else {
        best_xy / (best_yy + 1.0)
    };
    let mut xcorr = [0f32; 3];
    for (k, xc) in xcorr.iter_mut().enumerate() {
        let lagk = t + k - 1;
        *xc = inner_prod(xs, &x[xb - lagk..xb - lagk + n]);
    }
    let offset: i32 = if (xcorr[2] - xcorr[0]) > 0.7 * (xcorr[1] - xcorr[0]) {
        1
    } else if (xcorr[0] - xcorr[2]) > 0.7 * (xcorr[1] - xcorr[2]) {
        -1
    } else {
        0
    };
    if pg > g {
        pg = g;
    }
    let t0n = (2 * t as i32 + offset).max(minperiod0 as i32);
    *t0_ = t0n as usize;
    pg
}

const COMB_GAINS: [[f32; 3]; 3] = [
    [0.306_640_63, 0.217_041_02, 0.129_638_67],
    [0.463_867_2, 0.268_066_4, 0.0],
    [0.799_804_7, 0.100_097_656, 0.0],
];

/// The comb filter `y[i] = x[i] + g * (taps around x[i - T])`, cross-fading from the old
/// filter (`t0`, `g0`, `tapset0`) to the new one over the `overlap` first samples with the
/// squared window.
///
/// `x` is `None` for the in-place (IIR, decoder post-filter) form, where the input is `out`
/// itself. Otherwise `x[x_at + i]` is input sample `i` and history before it comes from `x`.
#[allow(clippy::too_many_arguments)]
pub fn comb_filter(
    out: &mut [f32],
    out_at: usize,
    x: Option<&[f32]>,
    x_at: usize,
    t0: usize,
    t1: usize,
    n: usize,
    g0: f32,
    g1: f32,
    tapset0: usize,
    tapset1: usize,
    window: &[f32],
    mut overlap: usize,
) {
    macro_rules! xr {
        ($i:expr) => {{
            let idx = (x_at as isize + $i) as usize;
            match x {
                Some(s) => s[idx],
                None => out[idx],
            }
        }};
    }
    if g0 == 0.0 && g1 == 0.0 {
        if let Some(s) = x {
            out[out_at..out_at + n].copy_from_slice(&s[x_at..x_at + n]);
        }
        return;
    }
    let t0 = t0.max(COMBFILTER_MINPERIOD) as isize;
    let t1 = t1.max(COMBFILTER_MINPERIOD) as isize;
    let g00 = g0 * COMB_GAINS[tapset0][0];
    let g01 = g0 * COMB_GAINS[tapset0][1];
    let g02 = g0 * COMB_GAINS[tapset0][2];
    let g10 = g1 * COMB_GAINS[tapset1][0];
    let g11 = g1 * COMB_GAINS[tapset1][1];
    let g12 = g1 * COMB_GAINS[tapset1][2];
    let mut x1 = xr!(-t1 + 1);
    let mut x2 = xr!(-t1);
    let mut x3 = xr!(-t1 - 1);
    let mut x4 = xr!(-t1 - 2);
    if g0 == g1 && t0 == t1 && tapset0 == tapset1 {
        overlap = 0;
    }
    let mut i = 0usize;
    while i < overlap {
        let ii = i as isize;
        let x0 = xr!(ii - t1 + 2);
        let f = window[i] * window[i];
        let v = xr!(ii)
            + ((1.0 - f) * g00) * xr!(ii - t0)
            + ((1.0 - f) * g01) * (xr!(ii - t0 + 1) + xr!(ii - t0 - 1))
            + ((1.0 - f) * g02) * (xr!(ii - t0 + 2) + xr!(ii - t0 - 2))
            + (f * g10) * x2
            + (f * g11) * (x1 + x3)
            + (f * g12) * (x0 + x4);
        out[out_at + i] = v;
        x4 = x3;
        x3 = x2;
        x2 = x1;
        x1 = x0;
        i += 1;
    }
    if g1 == 0.0 {
        if let Some(s) = x {
            out[out_at + overlap..out_at + n].copy_from_slice(&s[x_at + overlap..x_at + n]);
        }
        return;
    }
    while i < n {
        let ii = i as isize;
        let x0 = xr!(ii - t1 + 2);
        let v = xr!(ii) + g10 * x2 + g11 * (x1 + x3) + g12 * (x0 + x4);
        out[out_at + i] = v;
        x4 = x3;
        x3 = x2;
        x2 = x1;
        x1 = x0;
        i += 1;
    }
}
