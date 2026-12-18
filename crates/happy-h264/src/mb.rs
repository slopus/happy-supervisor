//! What the encoder remembers about each coded macroblock: what neighbours predict from and
//! what the deblocking filter reads.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MbKind {
    #[default]
    Skip,
    /// P_L0_16x16 (or a partitioned P macroblock: `mvs` per 8x8 quadrant).
    Inter,
    I16,
    I4,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MbInfo {
    pub kind: MbKind,
    /// QP_Y as the decoder derives it (the previous macroblock's when no mb_qp_delta is coded).
    pub qp: u8,
    /// Motion vector per 8x8 quadrant (raster), quarter samples; zero for intra.
    pub mvs: [[i16; 2]; 4],
    /// TotalCoeff per luma 4x4 block, raster order (AC only for Intra_16x16).
    pub nnz: [u8; 16],
    /// TotalCoeff of the chroma AC blocks, raster order, Cb then Cr.
    pub nnz_c: [[u8; 4]; 2],
    /// Intra_4x4 prediction modes, raster order; 2 (DC) for every other kind.
    pub i4: [u8; 16],
    /// The QP the samples were last quantised with (kept while the macroblock is kept), which
    /// says how much refining a static macroblock would bring; 52 before the first frame.
    pub quant_qp: u8,
}

impl MbInfo {
    /// The motion vector of the 4x4 block at raster index `blk`.
    #[inline]
    pub fn mv_of(&self, blk: usize) -> [i32; 2] {
        let q = (blk / 8) * 2 + (blk % 4) / 2;
        [i32::from(self.mvs[q][0]), i32::from(self.mvs[q][1])]
    }

    /// The reference index a neighbour presents to motion vector prediction: -1 for intra.
    #[inline]
    pub fn ref_idx(&self) -> i8 {
        if self.kind.is_intra() { -1 } else { 0 }
    }
}

/// A neighbouring partition for motion vector prediction (8.4.1.3).
#[derive(Clone, Copy)]
pub struct Neighbour {
    pub available: bool,
    pub ref_idx: i8,
    pub mv: [i32; 2],
}

impl Neighbour {
    pub const NONE: Self = Self {
        available: false,
        ref_idx: -1,
        mv: [0, 0],
    };

    pub fn of(info: &MbInfo, blk: usize) -> Self {
        let ref_idx = info.ref_idx();
        Self {
            available: true,
            ref_idx,
            mv: if ref_idx < 0 { [0, 0] } else { info.mv_of(blk) },
        }
    }
}

fn median(a: i32, b: i32, c: i32) -> i32 {
    a.max(b).min(a.min(b).max(c))
}

/// The motion vector predictor from neighbours A, B, C (C already replaced by D when C is not
/// available), for reference index 0 (8.4.1.3.1).
pub fn mvp(a: Neighbour, mut b: Neighbour, mut c: Neighbour) -> [i32; 2] {
    if !b.available && !c.available && a.available {
        b = a;
        c = a;
    }
    let matches = [a, b, c].iter().filter(|n| n.ref_idx == 0).count();
    if matches == 1 {
        if a.ref_idx == 0 {
            return a.mv;
        }
        if b.ref_idx == 0 {
            return b.mv;
        }
        return c.mv;
    }
    [
        median(a.mv[0], b.mv[0], c.mv[0]),
        median(a.mv[1], b.mv[1], c.mv[1]),
    ]
}

/// The P_Skip motion vector (8.4.1.1).
pub fn skip_mv(a: Neighbour, b: Neighbour, c: Neighbour) -> [i32; 2] {
    if !a.available
        || !b.available
        || (a.ref_idx == 0 && a.mv == [0, 0])
        || (b.ref_idx == 0 && b.mv == [0, 0])
    {
        return [0, 0];
    }
    mvp(a, b, c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(mv: [i32; 2]) -> Neighbour {
        Neighbour {
            available: true,
            ref_idx: 0,
            mv,
        }
    }

    #[test]
    fn prediction_rules() {
        assert_eq!(mvp(n([1, 2]), n([5, -3]), n([3, 9])), [3, 2]);
        // Only B refers to picture 0.
        let intra = Neighbour {
            available: true,
            ref_idx: -1,
            mv: [0, 0],
        };
        assert_eq!(mvp(intra, n([7, 7]), intra), [7, 7]);
        // Only A available: B and C take A.
        assert_eq!(mvp(n([4, -4]), Neighbour::NONE, Neighbour::NONE), [4, -4]);
        assert_eq!(skip_mv(n([4, 4]), Neighbour::NONE, Neighbour::NONE), [0, 0]);
        assert_eq!(skip_mv(n([4, 4]), n([0, 0]), n([8, 8])), [0, 0]);
        assert_eq!(skip_mv(n([4, 4]), n([2, 0]), n([8, 8])), [4, 4]);
    }
}
