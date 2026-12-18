//! The FFT (a mixed-radix KISS FFT) and the MDCT with CELT's low-overlap window, as in libopus
//! `kiss_fft.c` and `mdct.c` (float build).

use crate::tables::{
    FFT_BITREV60, FFT_BITREV120, FFT_BITREV240, FFT_BITREV480, FFT_TWIDDLES, MDCT_TWIDDLES,
};

#[derive(Clone, Copy, Default, Debug)]
struct Cpx {
    r: f32,
    i: f32,
}

impl Cpx {
    #[inline]
    fn mul(self, t: [f32; 2]) -> Cpx {
        Cpx {
            r: self.r * t[0] - self.i * t[1],
            i: self.r * t[1] + self.i * t[0],
        }
    }
    #[inline]
    fn add(self, o: Cpx) -> Cpx {
        Cpx {
            r: self.r + o.r,
            i: self.i + o.i,
        }
    }
    #[inline]
    fn sub(self, o: Cpx) -> Cpx {
        Cpx {
            r: self.r - o.r,
            i: self.i - o.i,
        }
    }
}

/// One FFT size of the mode: 480, 240, 120 or 60 points.
struct FftState {
    #[cfg_attr(not(test), allow(dead_code))]
    nfft: usize,
    /// `1 / nfft`, rounded as libopus' tables round it.
    scale: f32,
    shift: usize,
    factors: &'static [usize],
    bitrev: &'static [i16],
}

const FFTS: [FftState; 4] = [
    FftState {
        nfft: 480,
        scale: 0.002_083_333,
        shift: 0,
        factors: &[5, 96, 3, 32, 4, 8, 2, 4, 4, 1],
        bitrev: &FFT_BITREV480,
    },
    FftState {
        nfft: 240,
        scale: 0.004_166_667,
        shift: 1,
        factors: &[5, 48, 3, 16, 4, 4, 4, 1],
        bitrev: &FFT_BITREV240,
    },
    FftState {
        nfft: 120,
        scale: 0.008_333_333,
        shift: 2,
        factors: &[5, 24, 3, 8, 2, 4, 4, 1],
        bitrev: &FFT_BITREV120,
    },
    FftState {
        nfft: 60,
        scale: 0.016_666_667,
        shift: 3,
        factors: &[5, 12, 3, 4, 4, 1],
        bitrev: &FFT_BITREV60,
    },
];

fn bfly2(f: &mut [Cpx], n: usize) {
    let tw = std::f32::consts::FRAC_1_SQRT_2;
    for blk in f.as_chunks_mut::<8>().0.iter_mut().take(n) {
        let t = blk[4];
        blk[4] = blk[0].sub(t);
        blk[0] = blk[0].add(t);
        let t = Cpx {
            r: (blk[5].r + blk[5].i) * tw,
            i: (blk[5].i - blk[5].r) * tw,
        };
        blk[5] = blk[1].sub(t);
        blk[1] = blk[1].add(t);
        let t = Cpx {
            r: blk[6].i,
            i: -blk[6].r,
        };
        blk[6] = blk[2].sub(t);
        blk[2] = blk[2].add(t);
        let t = Cpx {
            r: (blk[7].i - blk[7].r) * tw,
            i: -(blk[7].i + blk[7].r) * tw,
        };
        blk[7] = blk[3].sub(t);
        blk[3] = blk[3].add(t);
    }
}

fn bfly4(f: &mut [Cpx], fstride: usize, m: usize, n: usize, mm: usize) {
    if m == 1 {
        for b in f.as_chunks_mut::<4>().0.iter_mut().take(n) {
            let s0 = b[0].sub(b[2]);
            b[0] = b[0].add(b[2]);
            let s1 = b[1].add(b[3]);
            b[2] = b[0].sub(s1);
            b[0] = b[0].add(s1);
            let s1 = b[1].sub(b[3]);
            b[1] = Cpx {
                r: s0.r + s1.i,
                i: s0.i - s1.r,
            };
            b[3] = Cpx {
                r: s0.r - s1.i,
                i: s0.i + s1.r,
            };
        }
    } else {
        let (m2, m3) = (2 * m, 3 * m);
        for i in 0..n {
            let base = i * mm;
            for j in 0..m {
                let k = base + j;
                let s0 = f[k + m].mul(FFT_TWIDDLES[j * fstride]);
                let s1 = f[k + m2].mul(FFT_TWIDDLES[j * fstride * 2]);
                let s2 = f[k + m3].mul(FFT_TWIDDLES[j * fstride * 3]);
                let s5 = f[k].sub(s1);
                f[k] = f[k].add(s1);
                let s3 = s0.add(s2);
                let s4 = s0.sub(s2);
                f[k + m2] = f[k].sub(s3);
                f[k] = f[k].add(s3);
                f[k + m] = Cpx {
                    r: s5.r + s4.i,
                    i: s5.i - s4.r,
                };
                f[k + m3] = Cpx {
                    r: s5.r - s4.i,
                    i: s5.i + s4.r,
                };
            }
        }
    }
}

fn bfly3(f: &mut [Cpx], fstride: usize, m: usize, n: usize, mm: usize) {
    let m2 = 2 * m;
    let epi3 = FFT_TWIDDLES[fstride * m];
    for i in 0..n {
        let base = i * mm;
        for j in 0..m {
            let k = base + j;
            let s1 = f[k + m].mul(FFT_TWIDDLES[j * fstride]);
            let s2 = f[k + m2].mul(FFT_TWIDDLES[j * fstride * 2]);
            let s3 = s1.add(s2);
            let mut s0 = s1.sub(s2);
            let fm = Cpx {
                r: f[k].r - s3.r * 0.5,
                i: f[k].i - s3.i * 0.5,
            };
            s0.r *= epi3[1];
            s0.i *= epi3[1];
            f[k] = f[k].add(s3);
            f[k + m2] = Cpx {
                r: fm.r + s0.i,
                i: fm.i - s0.r,
            };
            f[k + m] = Cpx {
                r: fm.r - s0.i,
                i: fm.i + s0.r,
            };
        }
    }
}

fn bfly5(f: &mut [Cpx], fstride: usize, m: usize, n: usize, mm: usize) {
    let ya = FFT_TWIDDLES[fstride * m];
    let yb = FFT_TWIDDLES[fstride * 2 * m];
    for i in 0..n {
        let base = i * mm;
        for u in 0..m {
            let (k0, k1, k2, k3, k4) = (
                base + u,
                base + u + m,
                base + u + 2 * m,
                base + u + 3 * m,
                base + u + 4 * m,
            );
            let s0 = f[k0];
            let s1 = f[k1].mul(FFT_TWIDDLES[u * fstride]);
            let s2 = f[k2].mul(FFT_TWIDDLES[2 * u * fstride]);
            let s3 = f[k3].mul(FFT_TWIDDLES[3 * u * fstride]);
            let s4 = f[k4].mul(FFT_TWIDDLES[4 * u * fstride]);
            let s7 = s1.add(s4);
            let s10 = s1.sub(s4);
            let s8 = s2.add(s3);
            let s9 = s2.sub(s3);
            f[k0] = Cpx {
                r: f[k0].r + (s7.r + s8.r),
                i: f[k0].i + (s7.i + s8.i),
            };
            let s5 = Cpx {
                r: s0.r + (s7.r * ya[0] + s8.r * yb[0]),
                i: s0.i + (s7.i * ya[0] + s8.i * yb[0]),
            };
            let s6 = Cpx {
                r: s10.i * ya[1] + s9.i * yb[1],
                i: -(s10.r * ya[1] + s9.r * yb[1]),
            };
            f[k1] = s5.sub(s6);
            f[k4] = s5.add(s6);
            let s11 = Cpx {
                r: s0.r + (s7.r * yb[0] + s8.r * ya[0]),
                i: s0.i + (s7.i * yb[0] + s8.i * ya[0]),
            };
            let s12 = Cpx {
                r: s9.i * ya[1] - s10.i * yb[1],
                i: s10.r * yb[1] - s9.r * ya[1],
            };
            f[k2] = s11.add(s12);
            f[k3] = s11.sub(s12);
        }
    }
}

fn fft_impl(st: &FftState, f: &mut [Cpx]) {
    let mut fstride = [1usize; 8];
    let mut l = 0;
    loop {
        let p = st.factors[2 * l];
        let m = st.factors[2 * l + 1];
        fstride[l + 1] = fstride[l] * p;
        l += 1;
        if m == 1 {
            break;
        }
    }
    let mut m = st.factors[2 * l - 1];
    for i in (0..l).rev() {
        let m2 = if i != 0 { st.factors[2 * i - 1] } else { 1 };
        match st.factors[2 * i] {
            2 => bfly2(f, fstride[i]),
            4 => bfly4(f, fstride[i] << st.shift, m, fstride[i], m2),
            3 => bfly3(f, fstride[i] << st.shift, m, fstride[i], m2),
            _ => bfly5(f, fstride[i] << st.shift, m, fstride[i], m2),
        }
        m = m2;
    }
}

/// A forward FFT of `st.nfft` points, scaled by `1/nfft` (used by the tests and the PLC).
#[cfg(test)]
fn fft(st: &FftState, fin: &[Cpx], fout: &mut [Cpx]) {
    for (i, x) in fin.iter().enumerate().take(st.nfft) {
        fout[st.bitrev[i] as usize] = Cpx {
            r: st.scale * x.r,
            i: st.scale * x.i,
        };
    }
    fft_impl(st, fout);
}

/// The longest MDCT: 1920 inputs (20 ms plus overlap) to 960 coefficients.
const MDCT_N: usize = 1920;

fn trig(shift: usize) -> (&'static [f32], usize) {
    let mut n = MDCT_N;
    let mut at = 0;
    for _ in 0..shift {
        n >>= 1;
        at += n;
    }
    (&MDCT_TWIDDLES[at..], n)
}

/// Forward MDCT of `in` (N/2 + overlap samples, N = 1920 >> shift) to N/2 coefficients written
/// to `out` with stride `stride`.
pub fn forward(
    input: &[f32],
    out: &mut [f32],
    window: &[f32],
    overlap: usize,
    shift: usize,
    stride: usize,
) {
    let st = &FFTS[shift];
    let (t, n) = trig(shift);
    let n2 = n >> 1;
    let n4 = n >> 2;
    let mut f = [0f32; MDCT_N / 2];
    let mut f2 = [Cpx::default(); MDCT_N / 4];
    let scale = st.scale;
    {
        let mut xp1 = overlap >> 1;
        let mut xp2 = n2 - 1 + (overlap >> 1);
        let mut wp1 = overlap >> 1;
        let mut wp2 = (overlap >> 1) as isize - 1;
        let mut yp = 0;
        let mut i = 0;
        let lim = (overlap + 3) >> 2;
        while i < lim {
            let w2 = window[wp2 as usize];
            f[yp] = w2 * input[xp1 + n2] + window[wp1] * input[xp2];
            f[yp + 1] = window[wp1] * input[xp1] - w2 * input[xp2 - n2];
            yp += 2;
            xp1 += 2;
            xp2 -= 2;
            wp1 += 2;
            wp2 -= 2;
            i += 1;
        }
        let mut wp1 = 0;
        let mut wp2 = overlap - 1;
        while i < n4 - lim {
            f[yp] = input[xp2];
            f[yp + 1] = input[xp1];
            yp += 2;
            xp1 += 2;
            xp2 -= 2;
            i += 1;
        }
        while i < n4 {
            f[yp] = -window[wp1] * input[xp1 - n2] + window[wp2] * input[xp2];
            f[yp + 1] = window[wp2] * input[xp1] + window[wp1] * input[xp2 + n2];
            yp += 2;
            xp1 += 2;
            xp2 = xp2.wrapping_sub(2);
            wp1 += 2;
            wp2 = wp2.wrapping_sub(2);
            i += 1;
        }
    }
    for i in 0..n4 {
        let t0 = t[i];
        let t1 = t[n4 + i];
        let re = f[2 * i];
        let im = f[2 * i + 1];
        let yr = re * t0 - im * t1;
        let yi = im * t0 + re * t1;
        f2[st.bitrev[i] as usize] = Cpx {
            r: scale * yr,
            i: scale * yi,
        };
    }
    fft_impl(st, &mut f2[..n4]);
    let mut yp1 = 0;
    let mut yp2 = stride * (n2 - 1);
    for (i, fp) in f2.iter().enumerate().take(n4) {
        out[yp1] = fp.i * t[n4 + i] - fp.r * t[i];
        out[yp2] = fp.r * t[n4 + i] + fp.i * t[i];
        yp1 += 2 * stride;
        yp2 = yp2.wrapping_sub(2 * stride);
    }
}

/// Inverse MDCT of N/2 coefficients (stride `stride`) into `out`, which holds N/2 + overlap
/// samples. The first `overlap` samples are windowed for overlap-add (TDAC).
#[cfg_attr(not(feature = "decoder"), allow(dead_code))]
pub fn backward(
    input: &[f32],
    out: &mut [f32],
    window: &[f32],
    overlap: usize,
    shift: usize,
    stride: usize,
) {
    let st = &FFTS[shift];
    let (t, n) = trig(shift);
    let n2 = n >> 1;
    let n4 = n >> 2;
    let mut buf = [Cpx::default(); MDCT_N / 4];
    {
        let mut xp1 = 0;
        let mut xp2 = stride * (n2 - 1);
        for i in 0..n4 {
            let rev = st.bitrev[i] as usize;
            let yr = input[xp2] * t[i] + input[xp1] * t[n4 + i];
            let yi = input[xp1] * t[i] - input[xp2] * t[n4 + i];
            buf[rev] = Cpx { r: yi, i: yr };
            xp1 += 2 * stride;
            xp2 = xp2.wrapping_sub(2 * stride);
        }
    }
    fft_impl(st, &mut buf[..n4]);
    let yp = &mut out[overlap >> 1..];
    for (i, c) in buf.iter().enumerate().take(n4) {
        yp[2 * i] = c.r;
        yp[2 * i + 1] = c.i;
    }
    {
        let mut yp0 = 0usize;
        let mut yp1 = n2 - 2;
        for i in 0..(n4 + 1) >> 1 {
            let re = yp[yp0 + 1];
            let im = yp[yp0];
            let t0 = t[i];
            let t1 = t[n4 + i];
            let yr = re * t0 + im * t1;
            let yi = re * t1 - im * t0;
            let re = yp[yp1 + 1];
            let im = yp[yp1];
            yp[yp0] = yr;
            yp[yp1 + 1] = yi;
            let t0 = t[n4 - i - 1];
            let t1 = t[n2 - i - 1];
            let yr = re * t0 + im * t1;
            let yi = re * t1 - im * t0;
            yp[yp1] = yr;
            yp[yp0 + 1] = yi;
            yp0 += 2;
            yp1 = yp1.wrapping_sub(2);
        }
    }
    for i in 0..overlap / 2 {
        let x1 = out[overlap - 1 - i];
        let x2 = out[i];
        let w1 = window[i];
        let w2 = window[overlap - 1 - i];
        out[i] = w2 * x2 - w1 * x1;
        out[overlap - 1 - i] = w1 * x2 + w2 * x1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::WINDOW;

    #[test]
    fn fft_matches_a_direct_dft() {
        for st in &FFTS {
            let n = st.nfft;
            let x: Vec<Cpx> = (0..n)
                .map(|i| Cpx {
                    r: ((i * 7 % 13) as f32 - 6.0) / 7.0,
                    i: ((i * 5 % 11) as f32 - 5.0) / 9.0,
                })
                .collect();
            let mut y = vec![Cpx::default(); n];
            fft(st, &x, &mut y);
            for (k, yk) in y.iter().enumerate().step_by(7) {
                let (mut r, mut im) = (0f64, 0f64);
                for (j, xj) in x.iter().enumerate() {
                    let a = -2.0 * std::f64::consts::PI * (j * k) as f64 / n as f64;
                    r += xj.r as f64 * a.cos() - xj.i as f64 * a.sin();
                    im += xj.r as f64 * a.sin() + xj.i as f64 * a.cos();
                }
                assert!((yk.r as f64 - r / n as f64).abs() < 1e-5, "n={n} k={k}");
                assert!((yk.i as f64 - im / n as f64).abs() < 1e-5, "n={n} k={k}");
            }
        }
    }

    #[test]
    fn mdct_overlap_add_reconstructs_the_input() {
        // Blocks overlap-added the way the decoder does it: each inverse MDCT writes in place
        // over the tail of the previous one, whose first overlap/2 samples it folds back.
        for shift in 0..4 {
            let n = MDCT_N >> shift;
            let n2 = n / 2;
            let ov = 120;
            let blocks = 5;
            let total = n2 * blocks + ov;
            let x: Vec<f32> = (0..total)
                .map(|i| ((i as f32) * 0.05).sin() + 0.3 * ((i * 13 % 17) as f32 / 17.0))
                .collect();
            let mut y = vec![0f32; total + n2];
            for b in 0..blocks {
                let mut c = vec![0f32; n2];
                forward(&x[b * n2..b * n2 + n2 + ov], &mut c, &WINDOW, ov, shift, 1);
                backward(&c, &mut y[b * n2..], &WINDOW, ov, shift, 1);
            }
            // Fully reconstructed once the next block has folded its overlap in.
            for i in ov..(blocks - 1) * n2 {
                assert!(
                    (y[i] - x[i]).abs() < 2e-3,
                    "shift {shift} at {i}: {} vs {}",
                    y[i],
                    x[i]
                );
            }
        }
    }
}
