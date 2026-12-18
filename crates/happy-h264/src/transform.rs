//! The 4x4 integer transform, the DC Hadamards, quantisation and their inverses (8.5), and the
//! SATD cost the mode decisions use. Blocks are raster order: `b[y * 4 + x]`.

use crate::tables::{NORM_ADJUST, POS_CLASS, QUANT_MF};

/// The forward core transform `Cf · X · Cfᵀ` of a residual block.
#[inline]
pub fn fdct4(d: &mut [i32; 16]) {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let r = &d[i * 4..i * 4 + 4];
        let s03 = r[0] + r[3];
        let d03 = r[0] - r[3];
        let s12 = r[1] + r[2];
        let d12 = r[1] - r[2];
        t[i * 4] = s03 + s12;
        t[i * 4 + 1] = 2 * d03 + d12;
        t[i * 4 + 2] = s03 - s12;
        t[i * 4 + 3] = d03 - 2 * d12;
    }
    for i in 0..4 {
        let s03 = t[i] + t[12 + i];
        let d03 = t[i] - t[12 + i];
        let s12 = t[4 + i] + t[8 + i];
        let d12 = t[4 + i] - t[8 + i];
        d[i] = s03 + s12;
        d[4 + i] = 2 * d03 + d12;
        d[8 + i] = s03 - s12;
        d[12 + i] = d03 - 2 * d12;
    }
}

/// The decoder's inverse transform (8.5.12.2) of scaled coefficients, with the final
/// `(x + 32) >> 6`: rows first, then columns.
#[inline]
pub fn idct4(d: &mut [i32; 16]) {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let r = &d[i * 4..i * 4 + 4];
        let e0 = r[0] + r[2];
        let e1 = r[0] - r[2];
        let e2 = (r[1] >> 1) - r[3];
        let e3 = r[1] + (r[3] >> 1);
        t[i * 4] = e0 + e3;
        t[i * 4 + 1] = e1 + e2;
        t[i * 4 + 2] = e1 - e2;
        t[i * 4 + 3] = e0 - e3;
    }
    for i in 0..4 {
        let e0 = t[i] + t[8 + i];
        let e1 = t[i] - t[8 + i];
        let e2 = (t[4 + i] >> 1) - t[12 + i];
        let e3 = t[4 + i] + (t[12 + i] >> 1);
        d[i] = (e0 + e3 + 32) >> 6;
        d[4 + i] = (e1 + e2 + 32) >> 6;
        d[8 + i] = (e1 - e2 + 32) >> 6;
        d[12 + i] = (e0 - e3 + 32) >> 6;
    }
}

/// The 4x4 Hadamard `H · X · H` of the Intra16x16 DC coefficients and its inverse (8.5.10),
/// without scaling.
#[inline]
pub fn hadamard4(d: &mut [i32; 16]) {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let r = &d[i * 4..i * 4 + 4];
        let s01 = r[0] + r[1];
        let d01 = r[0] - r[1];
        let s23 = r[2] + r[3];
        let d23 = r[2] - r[3];
        t[i * 4] = s01 + s23;
        t[i * 4 + 1] = s01 - s23;
        t[i * 4 + 2] = d01 - d23;
        t[i * 4 + 3] = d01 + d23;
    }
    for i in 0..4 {
        let s01 = t[i] + t[4 + i];
        let d01 = t[i] - t[4 + i];
        let s23 = t[8 + i] + t[12 + i];
        let d23 = t[8 + i] - t[12 + i];
        d[i] = s01 + s23;
        d[4 + i] = s01 - s23;
        d[8 + i] = d01 - d23;
        d[12 + i] = d01 + d23;
    }
}

/// The 2x2 chroma DC transform, its own inverse up to scaling (8.5.11.1).
#[inline]
pub fn hadamard2(c: &mut [i32; 4]) {
    let (a, b, cc, d) = (c[0], c[1], c[2], c[3]);
    c[0] = a + b + cc + d;
    c[1] = a - b + cc - d;
    c[2] = a + b - cc - d;
    c[3] = a - b - cc + d;
}

/// The quantiser for one QP: multipliers, shift and dead-zone rounding.
#[derive(Clone, Copy)]
pub struct Quant {
    pub qp: u8,
    mf: [i32; 16],
    /// The decoder's `LevelScale4x4 >> 4` shifted by `qP / 6`, per raster position.
    dq: [i32; 16],
    shift: u32,
    round: i32,
}

impl Quant {
    /// `intra` picks the larger rounding offset (1/3 rather than 1/6), as the reference encoder
    /// does.
    pub fn new(qp: u8, intra: bool) -> Self {
        let q6 = usize::from(qp % 6);
        let shift = 15 + u32::from(qp / 6);
        let mut mf = [0; 16];
        let mut dq = [0; 16];
        for i in 0..16 {
            mf[i] = QUANT_MF[q6][POS_CLASS[i]];
            dq[i] = NORM_ADJUST[q6][POS_CLASS[i]] << (qp / 6);
        }
        let round = if intra {
            (1 << shift) / 3
        } else {
            (1 << shift) / 6
        };
        Self {
            qp,
            mf,
            dq,
            shift,
            round,
        }
    }

    /// This quantiser with every level forced to zero.
    pub fn starved(mut self) -> Self {
        self.mf = [0; 16];
        self
    }

    /// Quantises `coef` in place (from position `start`), returning whether any level is
    /// non-zero. Levels are clamped to what Baseline CAVLC codes.
    #[inline]
    pub fn quant4(&self, coef: &mut [i32; 16], start: usize) -> bool {
        let mut nz = 0;
        for i in start..16 {
            let c = coef[i];
            let l = ((c.abs() * self.mf[i] + self.round) >> self.shift).min(MAX_LEVEL);
            let l = if c < 0 { -l } else { l };
            coef[i] = l;
            nz |= l;
        }
        nz != 0
    }

    /// Scales levels for the inverse transform (8.5.12.1), from position `start`.
    #[inline]
    pub fn dequant4(&self, coef: &mut [i32; 16], start: usize) {
        for i in start..16 {
            coef[i] *= self.dq[i];
        }
    }

    /// Quantises Hadamard-transformed DC coefficients (Intra16x16 luma or chroma).
    #[inline]
    pub fn quant_dc(&self, coef: &mut [i32], div: u32) -> bool {
        let mf = self.mf[0];
        let shift = self.shift + div;
        let round = self.round << div;
        let mut nz = 0;
        for c in coef.iter_mut() {
            let l = ((c.abs() * mf + round) >> shift).min(MAX_LEVEL);
            *c = if *c < 0 { -l } else { l };
            nz |= l;
        }
        nz != 0
    }

    /// The decoder's scaling of the Intra16x16 DC after the inverse Hadamard (8.5.10).
    #[inline]
    pub fn dequant_luma_dc(&self, f: &mut [i32; 16]) {
        let scale = 16 * NORM_ADJUST[usize::from(self.qp % 6)][0];
        let q6 = i32::from(self.qp / 6);
        for v in f.iter_mut() {
            *v = if q6 >= 6 {
                (*v * scale) << (q6 - 6)
            } else {
                (*v * scale + (1 << (5 - q6))) >> (6 - q6)
            };
        }
    }

    /// The decoder's scaling of the chroma DC after the inverse 2x2 transform (8.5.11.2).
    #[inline]
    pub fn dequant_chroma_dc(&self, f: &mut [i32; 4]) {
        let scale = 16 * NORM_ADJUST[usize::from(self.qp % 6)][0];
        for v in f.iter_mut() {
            *v = ((*v * scale) << (self.qp / 6)) >> 5;
        }
    }
}

/// The largest level Baseline CAVLC codes in every context (level_prefix at most 15).
pub const MAX_LEVEL: i32 = 2047;

/// Sum of absolute transformed differences of a 4x4 block, halved as x264 does.
#[inline]
pub fn satd4(diff: &[i32; 16]) -> u32 {
    let mut t = [0i32; 16];
    for i in 0..4 {
        let r = &diff[i * 4..i * 4 + 4];
        let s01 = r[0] + r[1];
        let d01 = r[0] - r[1];
        let s23 = r[2] + r[3];
        let d23 = r[2] - r[3];
        t[i * 4] = s01 + s23;
        t[i * 4 + 1] = s01 - s23;
        t[i * 4 + 2] = d01 - d23;
        t[i * 4 + 3] = d01 + d23;
    }
    let mut sum = 0u32;
    for i in 0..4 {
        let s01 = t[i] + t[4 + i];
        let d01 = t[i] - t[4 + i];
        let s23 = t[8 + i] + t[12 + i];
        let d23 = t[8 + i] - t[12 + i];
        sum += (s01 + s23).unsigned_abs()
            + (s01 - s23).unsigned_abs()
            + (d01 - d23).unsigned_abs()
            + (d01 + d23).unsigned_abs();
    }
    sum / 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::tests::Rng;

    #[test]
    fn transform_round_trips_at_low_qp() {
        let mut rng = Rng(12345);
        let q = Quant::new(0, true);
        for _ in 0..1000 {
            let mut d = [0i32; 16];
            for v in d.iter_mut() {
                *v = rng.below(511) as i32 - 255;
            }
            let src = d;
            fdct4(&mut d);
            q.quant4(&mut d, 0);
            q.dequant4(&mut d, 0);
            idct4(&mut d);
            for i in 0..16 {
                assert!((d[i] - src[i]).abs() <= 1, "{src:?} -> {d:?}");
            }
        }
    }

    #[test]
    fn hadamard_is_self_inverse_up_to_scale() {
        let mut d: [i32; 16] = core::array::from_fn(|i| (i as i32 * 37) % 23 - 11);
        let src = d;
        hadamard4(&mut d);
        hadamard4(&mut d);
        for i in 0..16 {
            assert_eq!(d[i], src[i] * 16);
        }
        let mut c = [3, -7, 11, 5];
        hadamard2(&mut c);
        hadamard2(&mut c);
        assert_eq!(c, [12, -28, 44, 20]);
    }

    #[test]
    fn satd_of_flat_difference_is_its_dc() {
        assert_eq!(satd4(&[2; 16]), 16);
        assert_eq!(satd4(&[0; 16]), 0);
    }
}
