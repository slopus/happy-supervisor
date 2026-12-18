//! One slice: a band of whole macroblock rows, analysed (motion search, complexity) and then
//! coded (mode decision, transform, CAVLC, reconstruction) on its own thread. A slice reads the
//! reference picture and the source shared, and writes only its own band.

use crate::bits::{BitWriter, se_len};
use crate::cavlc::write_block;
use crate::deblock::BandPlanes;
use crate::inter::{
    HalfPlanes, mc_chroma, mc_luma, mc_luma_planes, sad8, sad16, sad16_limit, satd16,
};
use crate::intra::{self, Edges};
use crate::mb::{MbInfo, MbKind, Neighbour, mvp, skip_mv};
use crate::params::SliceHeader;
use crate::picture::{PAD, Picture};
use crate::rc::{SlicePlan, lambda, rate};
use crate::tables::{BLK_XY, CBP_INTER_CODE, CBP_INTRA_CODE, RASTER_BLK, ZIGZAG, chroma_qp};
use crate::transform::{Quant, fdct4, hadamard2, hadamard4, idct4, satd4};

/// How many bits a slice codes before it reports them to the other slices.
const REPORT_BITS: usize = 4096;

/// The source picture in the coded size (whole macroblocks).
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub y: &'a [u8],
    pub ys: usize,
    pub u: &'a [u8],
    pub v: &'a [u8],
    pub cs: usize,
}

/// What every slice of a frame shares.
pub struct FrameCtx<'a> {
    pub mb_w: usize,
    pub src: Source<'a>,
    /// The reference picture; `None` for an IDR.
    pub refp: Option<&'a Picture>,
    /// The reference's half-sample planes, when this frame computed them.
    pub half: Option<&'a HalfPlanes>,
    pub header: SliceHeader,
    /// Per macroblock: whether it is coded (damaged), or kept as it was.
    pub code: &'a [bool],
    /// A global motion candidate in quarter samples (scrolling).
    pub global: Option<[i32; 2]>,
    /// The largest motion vector components, quarter samples.
    pub mv_max: [i32; 2],
    pub search_range: i32,
    pub subpel: bool,
}

/// The analysis of one macroblock.
#[derive(Clone, Copy, Debug, Default)]
pub struct Analysis {
    pub mv: [i32; 2],
    /// SAD at `mv`.
    pub sad: u32,
    /// The rate-control complexity: the cheaper of inter and intra cost estimates.
    pub cplx: u32,
}

/// The parts of the reconstruction, the macroblock records and the analyses a slice owns.
pub struct Band<'a> {
    pub row0: usize,
    pub rows: usize,
    pub planes: BandPlanes<'a>,
    pub info: &'a mut [MbInfo],
}

/// What coding a slice produced.
#[derive(Default, Debug, Clone)]
pub struct SliceStats {
    pub rbsp: Vec<u8>,
    pub bits: usize,
    /// Σ complexity · rate(QP) over coded macroblocks.
    pub predicted: f64,
    pub qp_sum: u64,
    pub coded: usize,
    pub skipped: usize,
    pub intra: usize,
    /// Time spent analysing, coding and filtering, without waiting.
    pub micros: f64,
}

/// A macroblock's coded syntax, filled before it is written.
struct Coded {
    kind: MbKind,
    i16_mode: u8,
    chroma_mode: u8,
    /// Intra_4x4 modes by raster block.
    i4: [u8; 16],
    mvd: [i32; 2],
    cbp_luma: u8,
    cbp_chroma: u8,
    /// Luma levels per raster block, in scan order (Intra_16x16: AC at 1..16).
    luma: [[i32; 16]; 16],
    /// Intra_16x16 DC levels in scan order.
    dc: [i32; 16],
    cdc: [[i32; 4]; 2],
    /// Chroma AC levels per component and block, scan order at 1..16.
    cac: [[[i32; 16]; 4]; 2],
}

impl Coded {
    fn new() -> Self {
        Self {
            kind: MbKind::Skip,
            i16_mode: 0,
            chroma_mode: 0,
            i4: [2; 16],
            mvd: [0, 0],
            cbp_luma: 0,
            cbp_chroma: 0,
            luma: [[0; 16]; 16],
            dc: [0; 16],
            cdc: [[0; 4]; 2],
            cac: [[[0; 16]; 4]; 2],
        }
    }
}

/// x264's decimation score of a block of levels in scan order: how little coding it would
/// lose by dropping it (9 means never).
fn decimate_score(levels: &[i32]) -> u32 {
    const TABLE: [u32; 16] = [3, 2, 2, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut idx = levels.len() as isize - 1;
    while idx >= 0 && levels[idx as usize] == 0 {
        idx -= 1;
    }
    let mut score = 0;
    while idx >= 0 {
        if levels[idx as usize].unsigned_abs() > 1 {
            return 9;
        }
        idx -= 1;
        let mut run = 0;
        while idx >= 0 && levels[idx as usize] == 0 {
            idx -= 1;
            run += 1;
        }
        score += TABLE[run];
    }
    score
}

#[inline]
fn mv_bits(mv: [i32; 2], pred: [i32; 2]) -> u32 {
    se_len(mv[0] - pred[0]) + se_len(mv[1] - pred[1])
}

/// The analysis of macroblock rows: motion search and complexity.
pub struct Analyser<'f> {
    pub f: &'f FrameCtx<'f>,
}

impl Analyser<'_> {
    /// Analyses macroblock row `my` into `row` (which holds the previous frame's analyses,
    /// whose vectors seed the search) and returns its total complexity. Rows are independent,
    /// so any thread may take any row: the left neighbour and the previous frame predict.
    pub fn analyse_row(&self, my: usize, row: &mut [Analysis], qp: u8) -> u64 {
        let lam = lambda(qp);
        let mut total = 0u64;
        let mut left: Option<[i32; 2]> = None;
        for mx in 0..self.f.mb_w {
            let a = if !self.f.code[my * self.f.mb_w + mx] {
                left = None;
                Analysis::default()
            } else if self.f.refp.is_none() {
                Analysis {
                    mv: [0, 0],
                    sad: 0,
                    cplx: self.intra_estimate(mx, my),
                }
            } else {
                let pred = left.unwrap_or([0, 0]);
                let near = [
                    left.unwrap_or([0, 0]),
                    row[mx].mv,
                    row.get(mx + 1).map_or([0, 0], |r| r.mv),
                ];
                let (mv, sad, cost) = self.search(mx, my, pred, &near, lam);
                let mut cplx = cost;
                if sad > 16 * 16 * 6 {
                    cplx = cplx.min(self.intra_estimate(mx, my) + 4 * lam);
                }
                left = Some(mv);
                Analysis { mv, sad, cplx }
            };
            row[mx] = a;
            total += u64::from(a.cplx);
        }
        total
    }

    /// The best Intra_16x16 SAD of DC, vertical and horizontal predicted from the source
    /// itself: the intra complexity estimate.
    fn intra_estimate(&self, mx: usize, my: usize) -> u32 {
        let s = self.f.src;
        let x0 = mx * 16;
        let y0 = my * 16;
        let org = y0 * s.ys + x0;
        let mut top = [0u8; 16];
        let mut left = [0u8; 16];
        let has_top = my > 0;
        let has_left = mx > 0;
        if has_top {
            top.copy_from_slice(&s.y[org - s.ys..org - s.ys + 16]);
        }
        if has_left {
            for (k, l) in left.iter_mut().enumerate() {
                *l = s.y[org + k * s.ys - 1];
            }
        }
        let e = Edges {
            top: has_top.then_some(&top[..]),
            left: has_left.then_some(&left[..]),
            top_left: None,
        };
        let mut best = u32::MAX;
        let mut pred = [0u8; 256];
        for mode in [intra::I16_DC, intra::I16_V, intra::I16_H] {
            if intra::i16_available(mode, &e) {
                intra::pred16(mode, &e, &mut pred);
                best = best.min(sad16(&s.y[org..], s.ys, &pred, 16));
            }
        }
        best
    }

    /// Clamps an integer motion vector (whole samples) so the block stays near the picture and
    /// within the level's range, leaving room for sub-sample refinement.
    #[inline]
    fn clamp_int(&self, mx: usize, my: usize, v: [i32; 2]) -> [i32; 2] {
        let r = self.f.refp.unwrap();
        let margin = (PAD as i32) - 8;
        let x0 = (mx * 16) as i32;
        let y0 = (my * 16) as i32;
        let lim_x = self.f.mv_max[0] / 4 - 1;
        let lim_y = self.f.mv_max[1] / 4 - 1;
        let lo_x = (-margin - x0).max(-lim_x);
        let hi_x = (r.y.width as i32 + margin - 16 - x0).min(lim_x);
        let lo_y = (-margin - y0).max(-lim_y);
        let hi_y = (r.y.height as i32 + margin - 16 - y0).min(lim_y);
        [v[0].clamp(lo_x, hi_x), v[1].clamp(lo_y, hi_y)]
    }

    /// Motion search: predictors, then a diamond, then half and quarter samples around the
    /// best. Returns the vector (quarter samples), its SAD and its cost.
    fn search(
        &self,
        mx: usize,
        my: usize,
        pred: [i32; 2],
        near: &[[i32; 2]; 3],
        lam: u32,
    ) -> ([i32; 2], u32, u32) {
        let r = self.f.refp.unwrap();
        let s = self.f.src;
        let src = &s.y[my * 16 * s.ys + mx * 16..];
        let x0 = (mx * 16) as isize;
        let y0 = (my * 16) as isize;
        let int_cost = |v: [i32; 2], limit: u32| -> (u32, u32) {
            let at = r.y.at(x0 + v[0] as isize, y0 + v[1] as isize);
            let sad = sad16_limit(src, s.ys, &r.y.data[at..], r.y.stride, limit);
            (sad, sad + lam * mv_bits([v[0] * 4, v[1] * 4], pred))
        };
        let round = |v: [i32; 2]| [(v[0] + 2) >> 2, (v[1] + 2) >> 2];

        let mut best = self.clamp_int(mx, my, [0, 0]);
        let (mut best_sad, mut best_cost) = int_cost(best, u32::MAX);
        let mut cands = [[0i32; 2]; 7];
        let mut n = 0;
        let mut push = |v: [i32; 2]| {
            cands[n] = v;
            n += 1;
        };
        push(round(pred));
        for v in near {
            push(round(*v));
        }
        if let Some(g) = self.f.global {
            push(round(g));
        }
        for &c in &cands[..n] {
            let c = self.clamp_int(mx, my, c);
            if c == best {
                continue;
            }
            let (sad, cost) = int_cost(c, best_cost);
            if cost < best_cost {
                best = c;
                best_sad = sad;
                best_cost = cost;
            }
        }

        // Small diamond until it stops improving, within the search range of the start.
        if best_sad > 0 {
            let start = best;
            let range = self.f.search_range;
            for _ in 0..range * 2 {
                let mut moved = false;
                let center = best;
                for d in [[0, -1], [-1, 0], [1, 0], [0, 1]] {
                    let c = [center[0] + d[0], center[1] + d[1]];
                    if (c[0] - start[0]).abs() > range || (c[1] - start[1]).abs() > range {
                        continue;
                    }
                    let c = self.clamp_int(mx, my, c);
                    if c == center {
                        continue;
                    }
                    let (sad, cost) = int_cost(c, best_cost);
                    if cost < best_cost {
                        best = c;
                        best_sad = sad;
                        best_cost = cost;
                        moved = true;
                    }
                }
                if !moved || best_sad == 0 {
                    break;
                }
            }
        }

        let mut mv = [best[0] * 4, best[1] * 4];
        if self.f.subpel && best_sad > 64 {
            let mut buf = [0u8; 256];
            for step in [2, 1] {
                let center = mv;
                // A small diamond: the diagonals rarely win, and cost as much again.
                for d in [[0, -1], [-1, 0], [1, 0], [0, 1]] {
                    let c = [center[0] + d[0] * step, center[1] + d[1] * step];
                    if c[0].abs() > self.f.mv_max[0] || c[1].abs() > self.f.mv_max[1] {
                        continue;
                    }
                    mc16(self.f, mx, my, c, &mut buf);
                    let sad = sad16(src, s.ys, &buf, 16);
                    let cost = sad + lam * mv_bits(c, pred);
                    if cost < best_cost {
                        mv = c;
                        best_sad = sad;
                        best_cost = cost;
                    }
                }
            }
        }
        (mv, best_sad, best_cost)
    }
}

/// The 16x16 luma prediction of macroblock (mx, my) with `mv`.
#[inline]
fn mc16(f: &FrameCtx, mx: usize, my: usize, mv: [i32; 2], out: &mut [u8; 256]) {
    let r = f.refp.unwrap();
    let (x, y) = ((mx * 16) as isize, (my * 16) as isize);
    if let Some(hp) = f.half
        && mc_luma_planes(&r.y, hp, x, y, mv, out)
    {
        return;
    }
    mc_luma(&r.y, x, y, mv, 16, 16, out);
}

pub struct SliceCoder<'f, 'b, 'p> {
    f: &'f FrameCtx<'f>,
    band: &'b mut Band<'p>,
    /// The band's analyses.
    ana: &'b [Analysis],
    w: BitWriter,
    qp_prev: u8,
    skip_run: u32,
    stats: SliceStats,
    c: Coded,
}

impl<'f, 'b, 'p> SliceCoder<'f, 'b, 'p> {
    pub fn new(f: &'f FrameCtx<'f>, band: &'b mut Band<'p>, ana: &'b [Analysis]) -> Self {
        Self {
            f,
            band,
            ana,
            w: BitWriter::with_capacity(4096),
            qp_prev: 0,
            skip_run: 0,
            stats: SliceStats::default(),
            c: Coded::new(),
        }
    }

    // ---- Geometry -------------------------------------------------------------------------

    #[inline]
    fn mb_index(&self, mx: usize, my: usize) -> usize {
        (my - self.band.row0) * self.f.mb_w + mx
    }

    /// The offset of luma sample (x, y) in the band (y absolute, inside the band).
    #[inline]
    fn yo(&self, x: usize, y: usize) -> usize {
        (y - self.band.row0 * 16) * self.band.planes.ys + self.band.planes.ypad + x
    }

    #[inline]
    fn co(&self, x: usize, y: usize) -> usize {
        (y - self.band.row0 * 8) * self.band.planes.cs + self.band.planes.cpad + x
    }

    /// Whether the macroblocks to the left, above, above-right and above-left are available.
    #[inline]
    fn avail(&self, mx: usize, my: usize) -> (bool, bool, bool, bool) {
        let top = my > self.band.row0;
        (mx > 0, top, top && mx + 1 < self.f.mb_w, top && mx > 0)
    }

    /// Neighbours A, B, C (or D) of a 16x16 partition from the macroblock records.
    fn neighbours(&self, mx: usize, my: usize) -> (Neighbour, Neighbour, Neighbour) {
        let (l, t, tr, tl) = self.avail(mx, my);
        let info = &*self.band.info;
        let at = |x: usize, y: usize| &info[(y - self.band.row0) * self.f.mb_w + x];
        let a = if l {
            Neighbour::of(at(mx - 1, my), 3)
        } else {
            Neighbour::NONE
        };
        let b = if t {
            Neighbour::of(at(mx, my - 1), 12)
        } else {
            Neighbour::NONE
        };
        let c = if tr {
            Neighbour::of(at(mx + 1, my - 1), 12)
        } else if tl {
            Neighbour::of(at(mx - 1, my - 1), 15)
        } else {
            Neighbour::NONE
        };
        (a, b, c)
    }

    // ---- Coding ---------------------------------------------------------------------------

    /// Codes the band: the slice header, every macroblock, and the trailing bits.
    pub fn encode(mut self, plan: SlicePlan<'_>) -> SliceStats {
        let f = self.f;
        let mut header = f.header;
        header.first_mb = (self.band.row0 * f.mb_w) as u32;
        header.qp = plan.frame_qp;
        header.write(&mut self.w);
        self.qp_prev = plan.frame_qp;
        let idr = f.refp.is_none();
        let start_bits = self.w.bit_len();

        let mut predicted = 0.0;
        let mut reported = start_bits;
        let mut pending = 0;
        let mut qp = plan.frame_qp;
        for r in 0..self.band.rows {
            let my = self.band.row0 + r;
            if r > 0 {
                qp = plan.row_qp();
            }
            for mx in 0..f.mb_w {
                let i = self.mb_index(mx, my);
                let gi = my * f.mb_w + mx;
                let own = (self.w.bit_len() - reported) as u64;
                // Near the cap the rest of the frame is coarse, and past it, skipped.
                let over = plan.past_cap(own, 1.0);
                let mb_qp = if plan.past_cap(own, 0.8) {
                    qp.max(plan.frame_qp.saturating_add(8)).min(plan.qp_max)
                } else {
                    qp
                };
                if idr {
                    if over {
                        self.code_intra_flat(mx, my);
                    } else {
                        self.code_intra_mb(mx, my, mb_qp, true, None);
                    }
                } else if !f.code[gi] || over {
                    self.keep_mb(mx, my);
                } else {
                    self.code_p_mb(mx, my, mb_qp);
                }
                let cplx = self.ana[i].cplx;
                pending += u64::from(cplx);
                if cplx > 0 && (idr || f.code[gi]) {
                    let used = self.band.info[i].qp;
                    predicted += f64::from(cplx) * rate(used);
                    self.stats.qp_sum += u64::from(used);
                    self.stats.coded += 1;
                }
                // Other slices see this one's spending often enough that, together, they cannot
                // run far past the cap.
                let now = self.w.bit_len();
                if now - reported >= REPORT_BITS || mx + 1 == f.mb_w {
                    plan.progress.report((now - reported) as u64, pending);
                    reported = now;
                    pending = 0;
                }
            }
        }
        if self.skip_run > 0 {
            self.w.ue(self.skip_run);
        }
        self.stats.predicted = predicted;
        self.w.trailing();
        self.stats.bits = self.w.bit_len();
        let mut stats = std::mem::take(&mut self.stats);
        stats.rbsp = std::mem::take(&mut self.w).finish();
        stats
    }

    /// An undamaged macroblock: the reference's samples as they are. P_Skip when the skip
    /// vector is zero, otherwise a P_L0_16x16 with a zero vector and no residual.
    fn keep_mb(&mut self, mx: usize, my: usize) {
        let (a, b, c) = self.neighbours(mx, my);
        let smv = skip_mv(a, b, c);
        let i = self.mb_index(mx, my);
        self.predict_inter(mx, my, [0, 0]);
        let qp = self.qp_prev;
        let info = &mut self.band.info[i];
        *info = MbInfo {
            kind: MbKind::Skip,
            qp,
            mvs: [[0; 2]; 4],
            nnz: [0; 16],
            nnz_c: [[0; 4]; 2],
            i4: [2; 16],
            quant_qp: info.quant_qp,
        };
        if smv == [0, 0] {
            self.skip_run += 1;
            self.stats.skipped += 1;
        } else {
            info.kind = MbKind::Inter;
            let pred = mvp(a, b, c);
            self.w.ue(self.skip_run);
            self.skip_run = 0;
            self.w.ue(0); // mb_type P_L0_16x16
            self.w.se(-pred[0]);
            self.w.se(-pred[1]);
            self.w.ue(u32::from(CBP_INTER_CODE[0]));
        }
    }

    /// Writes the motion-compensated prediction of macroblock (mx, my) into the band as its
    /// reconstruction.
    fn predict_inter(&mut self, mx: usize, my: usize, mv: [i32; 2]) {
        let r = self.f.refp.unwrap();
        let mut py = [0u8; 256];
        let mut pu = [0u8; 64];
        let mut pv = [0u8; 64];
        let (x0, y0) = ((mx * 16) as isize, (my * 16) as isize);
        mc_luma(&r.y, x0, y0, mv, 16, 16, &mut py);
        mc_chroma(&r.u, x0 / 2, y0 / 2, mv, 8, 8, &mut pu);
        mc_chroma(&r.v, x0 / 2, y0 / 2, mv, 8, 8, &mut pv);
        self.store_luma(mx, my, &py);
        self.store_chroma(mx, my, &pu, &pv);
    }

    fn store_luma(&mut self, mx: usize, my: usize, px: &[u8; 256]) {
        let ys = self.band.planes.ys;
        let o = self.yo(mx * 16, my * 16);
        for (y, row) in px.chunks_exact(16).enumerate() {
            self.band.planes.y[o + y * ys..o + y * ys + 16].copy_from_slice(row);
        }
    }

    fn store_chroma(&mut self, mx: usize, my: usize, pu: &[u8; 64], pv: &[u8; 64]) {
        let cs = self.band.planes.cs;
        let o = self.co(mx * 8, my * 8);
        for y in 0..8 {
            self.band.planes.u[o + y * cs..o + y * cs + 8].copy_from_slice(&pu[y * 8..y * 8 + 8]);
            self.band.planes.v[o + y * cs..o + y * cs + 8].copy_from_slice(&pv[y * 8..y * 8 + 8]);
        }
    }

    /// A damaged macroblock of a P slice: skip, inter or intra.
    fn code_p_mb(&mut self, mx: usize, my: usize, qp: u8) {
        let f = self.f;
        let r = f.refp.unwrap();
        let i = self.mb_index(mx, my);
        let lam = lambda(qp);
        let (a, b, c) = self.neighbours(mx, my);
        let pred = mvp(a, b, c);
        let smv = skip_mv(a, b, c);
        let ana = self.ana[i];
        let s = f.src;
        let sorg = my * 16 * s.ys + mx * 16;
        let (x0, y0) = ((mx * 16) as isize, (my * 16) as isize);

        let mut py = [0u8; 256];
        let mut mv = ana.mv;
        mc16(f, mx, my, mv, &mut py);
        let mut cost = ana.sad + lam * (mv_bits(mv, pred) + 1);
        if smv != mv {
            let mut ps = [0u8; 256];
            mc16(f, mx, my, smv, &mut ps);
            let sad = sad16(&s.y[sorg..], s.ys, &ps, 16);
            if sad <= cost {
                mv = smv;
                py = ps;
                cost = sad;
            }
        }

        // Intra competes unless the prediction is nearly exact: smooth game scenery often
        // predicts better from its neighbours than from the last frame.
        if cost > 16 * 4 + 8 * lam {
            let inter_satd = satd16(&s.y[sorg..], s.ys, &py, 16) + lam * (mv_bits(mv, pred) + 1);
            let best = self.best_i16(mx, my);
            if best.1 + 6 * lam < inter_satd {
                self.code_intra_mb(mx, my, qp, false, Some(best));
                return;
            }
        }

        // Inter: the residual of the prediction.
        let mut pu = [0u8; 64];
        let mut pv = [0u8; 64];
        mc_chroma(&r.u, x0 / 2, y0 / 2, mv, 8, 8, &mut pu);
        mc_chroma(&r.v, x0 / 2, y0 / 2, mv, 8, 8, &mut pv);
        let q = Quant::new(qp, false);
        let qc = Quant::new(chroma_qp(qp), false);
        self.c.kind = MbKind::Inter;
        self.c.mvd = [mv[0] - pred[0], mv[1] - pred[1]];
        self.residual_luma_inter(mx, my, &py, &q);
        self.residual_chroma(mx, my, &pu, &pv, &qc, false);

        let info = &mut self.band.info[i];
        let m = [mv[0] as i16, mv[1] as i16];
        info.mvs = [m; 4];
        info.quant_qp = qp;
        info.i4 = [2; 16];
        if mv == smv && self.c.cbp_luma == 0 && self.c.cbp_chroma == 0 {
            info.kind = MbKind::Skip;
            info.qp = self.qp_prev;
            info.nnz = [0; 16];
            info.nnz_c = [[0; 4]; 2];
            self.skip_run += 1;
            self.stats.skipped += 1;
            return;
        }
        info.kind = MbKind::Inter;
        self.write_mb(mx, my, qp, false);
    }

    /// The best Intra_16x16 mode by SATD against the reconstruction's edges, and its cost.
    fn best_i16(&self, mx: usize, my: usize) -> (u8, u32) {
        let (top, left, tl) = self.luma_edges16(mx, my);
        let e = Edges {
            top: top.as_ref().map(|t| &t[..]),
            left: left.as_ref().map(|l| &l[..]),
            top_left: tl,
        };
        let s = self.f.src;
        let sorg = my * 16 * s.ys + mx * 16;
        let mut pred = [0u8; 256];
        let mut best = (intra::I16_DC, u32::MAX);
        for mode in [intra::I16_V, intra::I16_H, intra::I16_DC, intra::I16_PLANE] {
            if !intra::i16_available(mode, &e) {
                continue;
            }
            intra::pred16(mode, &e, &mut pred);
            let cost = satd16(&s.y[sorg..], s.ys, &pred, 16);
            if cost < best.1 {
                best = (mode, cost);
            }
        }
        best
    }

    /// The reconstructed row above, column to the left and corner of a macroblock, where
    /// available (same slice).
    fn luma_edges16(
        &self,
        mx: usize,
        my: usize,
    ) -> (Option<[u8; 16]>, Option<[u8; 16]>, Option<u8>) {
        let (l, t, _, tl) = self.avail(mx, my);
        let ys = self.band.planes.ys;
        let y = &self.band.planes.y;
        let o = if t || l { self.yo(mx * 16, my * 16) } else { 0 };
        let top = t.then(|| {
            let mut a = [0u8; 16];
            a.copy_from_slice(&y[o - ys..o - ys + 16]);
            a
        });
        let left = l.then(|| core::array::from_fn(|k| y[o + k * ys - 1]));
        let corner = tl.then(|| y[o - ys - 1]);
        (top, left, corner)
    }

    fn chroma_edges(
        &self,
        plane: &[u8],
        mx: usize,
        my: usize,
    ) -> (Option<[u8; 8]>, Option<[u8; 8]>, Option<u8>) {
        let (l, t, _, tl) = self.avail(mx, my);
        let cs = self.band.planes.cs;
        let o = if t || l { self.co(mx * 8, my * 8) } else { 0 };
        let top = t.then(|| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&plane[o - cs..o - cs + 8]);
            a
        });
        let left = l.then(|| core::array::from_fn(|k| plane[o + k * cs - 1]));
        let corner = tl.then(|| plane[o - cs - 1]);
        (top, left, corner)
    }

    /// Codes an intra macroblock, choosing between Intra_16x16 and Intra_4x4.
    fn code_intra_mb(
        &mut self,
        mx: usize,
        my: usize,
        qp: u8,
        i_slice: bool,
        i16: Option<(u8, u32)>,
    ) {
        let lam = lambda(qp);
        let q = Quant::new(qp, true);
        let qc = Quant::new(chroma_qp(qp), true);
        let (mode16, cost16) = i16.unwrap_or_else(|| self.best_i16(mx, my));

        // Intra_4x4 when 16x16 does not already predict well.
        let mut use_i4 = false;
        if cost16 > 16 * 16 * 2 {
            let cost4 = self.code_i4(mx, my, &q, lam);
            use_i4 = cost4 + 4 * lam < cost16;
        }
        if !use_i4 {
            self.code_i16(mx, my, mode16, &q);
        }
        self.chroma_intra(mx, my, &qc);

        let i = self.mb_index(mx, my);
        let info = &mut self.band.info[i];
        info.kind = self.c.kind;
        info.mvs = [[0; 2]; 4];
        info.quant_qp = qp;
        info.i4 = if use_i4 { self.c.i4 } else { [2; 16] };
        self.stats.intra += 1;
        self.write_mb(mx, my, qp, i_slice);
    }

    /// An intra macroblock with DC prediction and no residual, for an IDR past its cap, which
    /// cannot skip: about ten bits.
    fn code_intra_flat(&mut self, mx: usize, my: usize) {
        let q = Quant::new(51, true).starved();
        self.code_i16(mx, my, intra::I16_DC, &q);
        self.chroma_intra(mx, my, &Quant::new(chroma_qp(51), true).starved());
        let i = self.mb_index(mx, my);
        let info = &mut self.band.info[i];
        info.kind = MbKind::I16;
        info.mvs = [[0; 2]; 4];
        info.quant_qp = 51;
        info.i4 = [2; 16];
        self.stats.intra += 1;
        self.write_mb(mx, my, 51, true);
    }

    /// Chooses the chroma mode and codes the chroma residual of an intra macroblock.
    fn chroma_intra(&mut self, mx: usize, my: usize, qc: &Quant) {
        let (tu, lu, cu) = self.chroma_edges(&*self.band.planes.u, mx, my);
        let (tv, lv, cv) = self.chroma_edges(&*self.band.planes.v, mx, my);
        let eu = Edges {
            top: tu.as_ref().map(|t| &t[..]),
            left: lu.as_ref().map(|l| &l[..]),
            top_left: cu,
        };
        let ev = Edges {
            top: tv.as_ref().map(|t| &t[..]),
            left: lv.as_ref().map(|l| &l[..]),
            top_left: cv,
        };
        let s = self.f.src;
        let corg = my * 8 * s.cs + mx * 8;
        let mut best = (intra::C_DC, u32::MAX);
        let mut pu = [0u8; 64];
        let mut pv = [0u8; 64];
        for mode in [intra::C_DC, intra::C_H, intra::C_V, intra::C_PLANE] {
            if !intra::chroma_available(mode, &eu) {
                continue;
            }
            intra::pred_chroma(mode, &eu, &mut pu);
            intra::pred_chroma(mode, &ev, &mut pv);
            let cost = sad8(&s.u[corg..], s.cs, &pu, 8) + sad8(&s.v[corg..], s.cs, &pv, 8);
            if cost < best.1 {
                best = (mode, cost);
            }
        }
        intra::pred_chroma(best.0, &eu, &mut pu);
        intra::pred_chroma(best.0, &ev, &mut pv);
        self.c.chroma_mode = best.0;
        self.residual_chroma(mx, my, &pu, &pv, qc, true);
    }

    /// Codes Intra_16x16 with `mode`: prediction, residual with the DC Hadamard, and
    /// reconstruction.
    fn code_i16(&mut self, mx: usize, my: usize, mode: u8, q: &Quant) {
        let (top, left, tl) = self.luma_edges16(mx, my);
        let e = Edges {
            top: top.as_ref().map(|t| &t[..]),
            left: left.as_ref().map(|l| &l[..]),
            top_left: tl,
        };
        let mut pred = [0u8; 256];
        intra::pred16(mode, &e, &mut pred);
        let s = self.f.src;
        let sorg = my * 16 * s.ys + mx * 16;

        let mut coefs = [[0i32; 16]; 16];
        let mut dc = [0i32; 16];
        let mut ac_nz = false;
        for (blk, coef) in coefs.iter_mut().enumerate() {
            let (bx, by) = (blk % 4, blk / 4);
            for y in 0..4 {
                for x in 0..4 {
                    let sy = by * 4 + y;
                    let sx = bx * 4 + x;
                    coef[y * 4 + x] =
                        i32::from(s.y[sorg + sy * s.ys + sx]) - i32::from(pred[sy * 16 + sx]);
                }
            }
            fdct4(coef);
            dc[blk] = coef[0];
            coef[0] = 0;
            ac_nz |= q.quant4(coef, 1);
        }
        hadamard4(&mut dc);
        q.quant_dc(&mut dc, 2);

        self.c.kind = MbKind::I16;
        self.c.i16_mode = mode;
        self.c.cbp_luma = if ac_nz { 15 } else { 0 };
        for k in 0..16 {
            self.c.dc[k] = dc[ZIGZAG[k]];
        }
        for (blk, coef) in coefs.iter().enumerate() {
            let out = &mut self.c.luma[blk];
            for k in 0..16 {
                out[k] = if ac_nz { coef[ZIGZAG[k]] } else { 0 };
            }
        }

        // Reconstruction as the decoder does it.
        let mut f = dc;
        hadamard4(&mut f);
        q.dequant_luma_dc(&mut f);
        let mut recon = [0u8; 256];
        for (blk, coef) in coefs.iter_mut().enumerate() {
            if !ac_nz {
                coef.fill(0);
            }
            q.dequant4(coef, 1);
            coef[0] = f[blk];
            idct4(coef);
            let (bx, by) = (blk % 4, blk / 4);
            for y in 0..4 {
                for x in 0..4 {
                    let at = (by * 4 + y) * 16 + bx * 4 + x;
                    recon[at] = (i32::from(pred[at]) + coef[y * 4 + x]).clamp(0, 255) as u8;
                }
            }
        }
        self.store_luma(mx, my, &recon);
    }

    /// Codes Intra_4x4 block by block (each predicts from the ones before) and returns its cost.
    fn code_i4(&mut self, mx: usize, my: usize, q: &Quant, lam: u32) -> u32 {
        let (l_ok, t_ok, tr_ok, _) = self.avail(mx, my);
        let i = self.mb_index(mx, my);
        let ys = self.band.planes.ys;
        let s = self.f.src;
        let sorg = my * 16 * s.ys + mx * 16;
        let o = self.yo(mx * 16, my * 16);
        let left_modes: Option<[u8; 16]> = l_ok.then(|| self.band.info[i - 1].i4);
        let top_modes: Option<[u8; 16]> = t_ok.then(|| self.band.info[i - self.f.mb_w].i4);
        let mut modes = [2u8; 16];
        let mut total = 0u32;
        self.c.kind = MbKind::I4;
        self.c.cbp_luma = 0;

        for blk in 0..16 {
            let (bx, by) = BLK_XY[blk];
            let rb = by * 4 + bx;
            let bo = o + by * 4 * ys + bx * 4;
            let y = &self.band.planes.y;
            let has_top = by > 0 || t_ok;
            let has_left = bx > 0 || l_ok;
            let has_tr = if by == 0 {
                if bx < 3 { t_ok } else { tr_ok }
            } else {
                bx < 3 && RASTER_BLK[(by - 1) * 4 + bx + 1] < blk
            };
            let mut top = [0u8; 8];
            if has_top {
                top[..4].copy_from_slice(&y[bo - ys..bo - ys + 4]);
                if has_tr {
                    top[4..].copy_from_slice(&y[bo - ys + 4..bo - ys + 8]);
                } else {
                    let last = top[3];
                    top[4..].fill(last);
                }
            }
            let left: [u8; 4] =
                core::array::from_fn(|k| if has_left { y[bo + k * ys - 1] } else { 0 });
            let corner = (has_top && has_left).then(|| y[bo - ys - 1]);
            let e = Edges {
                top: has_top.then_some(&top[..]),
                left: has_left.then_some(&left[..]),
                top_left: corner,
            };

            // The predicted mode (8.3.1.1).
            let ma = if bx > 0 {
                Some(modes[rb - 1])
            } else {
                left_modes.map(|m| m[by * 4 + 3])
            };
            let mb_ = if by > 0 {
                Some(modes[rb - 4])
            } else {
                top_modes.map(|m| m[12 + bx])
            };
            let predicted = match (ma, mb_) {
                (Some(a), Some(b)) => a.min(b),
                _ => 2,
            };

            let mut src = [0u8; 16];
            for yy in 0..4 {
                src[yy * 4..yy * 4 + 4]
                    .copy_from_slice(&s.y[sorg + (by * 4 + yy) * s.ys + bx * 4..][..4]);
            }
            // Fast decision: vertical, horizontal, DC and the predicted mode, then the two
            // directions beside the best of those.
            let mut best = (2u8, u32::MAX, [0u8; 16]);
            let mut pred = [0u8; 16];
            let mut tried = 0u16;
            let mut try_mode = |mode: u8, best: &mut (u8, u32, [u8; 16])| {
                if tried & (1 << mode) != 0 || !intra::i4_available(mode, &e) {
                    return;
                }
                tried |= 1 << mode;
                intra::pred4(mode, &e, &mut pred);
                let diff: [i32; 16] =
                    core::array::from_fn(|k| i32::from(src[k]) - i32::from(pred[k]));
                let bits = if mode == predicted { 1 } else { 4 };
                let cost = satd4(&diff) + lam * bits;
                if cost < best.1 {
                    *best = (mode, cost, pred);
                }
            };
            for mode in [intra::I4_V, intra::I4_H, intra::I4_DC, predicted] {
                try_mode(mode, &mut best);
            }
            let around: [u8; 2] = match best.0 {
                intra::I4_V => [intra::I4_VL, intra::I4_VR],
                intra::I4_H => [intra::I4_HD, intra::I4_HU],
                _ => [intra::I4_DDL, intra::I4_DDR],
            };
            for mode in around {
                try_mode(mode, &mut best);
            }
            let (mode, cost, pred) = best;
            modes[rb] = mode;
            total += cost;

            let mut coef: [i32; 16] =
                core::array::from_fn(|k| i32::from(src[k]) - i32::from(pred[k]));
            fdct4(&mut coef);
            let nz = q.quant4(&mut coef, 0);
            for k in 0..16 {
                self.c.luma[rb][k] = coef[ZIGZAG[k]];
            }
            if nz {
                self.c.cbp_luma |= 1 << ((by / 2) * 2 + bx / 2);
            }
            q.dequant4(&mut coef, 0);
            idct4(&mut coef);
            let y = &mut self.band.planes.y;
            for yy in 0..4 {
                for xx in 0..4 {
                    y[bo + yy * ys + xx] = (i32::from(pred[yy * 4 + xx])
                        + if nz { coef[yy * 4 + xx] } else { 0 })
                    .clamp(0, 255) as u8;
                }
            }
        }
        self.c.i4 = modes;
        total
    }

    /// Transforms, quantises (with decimation) and reconstructs the luma residual of an inter
    /// prediction.
    fn residual_luma_inter(&mut self, mx: usize, my: usize, pred: &[u8; 256], q: &Quant) {
        let s = self.f.src;
        let sorg = my * 16 * s.ys + mx * 16;
        let mut coefs = [[0i32; 16]; 16];
        let mut score8 = [0u32; 4];
        let mut nz8 = [false; 4];
        for (rb, coef) in coefs.iter_mut().enumerate() {
            let (bx, by) = (rb % 4, rb / 4);
            for y in 0..4 {
                let srow = &s.y[sorg + (by * 4 + y) * s.ys + bx * 4..][..4];
                let prow = &pred[(by * 4 + y) * 16 + bx * 4..][..4];
                for x in 0..4 {
                    coef[y * 4 + x] = i32::from(srow[x]) - i32::from(prow[x]);
                }
            }
            fdct4(coef);
            let nz = q.quant4(coef, 0);
            let b8 = (by / 2) * 2 + bx / 2;
            if nz {
                let mut scan = [0i32; 16];
                for k in 0..16 {
                    scan[k] = coef[ZIGZAG[k]];
                }
                score8[b8] += decimate_score(&scan);
                nz8[b8] = true;
            }
        }
        // Drop 8x8 blocks, or the whole macroblock's luma, whose few small levels would cost
        // more than they bring back.
        let total: u32 = score8.iter().sum();
        for b8 in 0..4 {
            if total < 6 || score8[b8] < 4 {
                nz8[b8] = false;
            }
        }
        self.c.cbp_luma = 0;
        let mut recon = *pred;
        for (rb, coef) in coefs.iter_mut().enumerate() {
            let (bx, by) = (rb % 4, rb / 4);
            let b8 = (by / 2) * 2 + bx / 2;
            if !nz8[b8] {
                coef.fill(0);
            }
            for k in 0..16 {
                self.c.luma[rb][k] = coef[ZIGZAG[k]];
            }
            if !nz8[b8] || coef.iter().all(|&c| c == 0) {
                continue;
            }
            self.c.cbp_luma |= 1 << b8;
            q.dequant4(coef, 0);
            idct4(coef);
            for y in 0..4 {
                for x in 0..4 {
                    let at = (by * 4 + y) * 16 + bx * 4 + x;
                    recon[at] = (i32::from(pred[at]) + coef[y * 4 + x]).clamp(0, 255) as u8;
                }
            }
        }
        self.store_luma(mx, my, &recon);
    }

    /// Codes and reconstructs both chroma components against their predictions.
    fn residual_chroma(
        &mut self,
        mx: usize,
        my: usize,
        pu: &[u8; 64],
        pv: &[u8; 64],
        qc: &Quant,
        intra: bool,
    ) {
        let s = self.f.src;
        let corg = my * 8 * s.cs + mx * 8;
        let mut coefs = [[[0i32; 16]; 4]; 2];
        let mut dcs = [[0i32; 4]; 2];
        let mut any_dc = false;
        let mut any_ac = false;
        let mut ac_score = 0;
        for (comp, (src, pred)) in [(s.u, pu), (s.v, pv)].into_iter().enumerate() {
            for blk in 0..4 {
                let (bx, by) = (blk % 2, blk / 2);
                let coef = &mut coefs[comp][blk];
                for y in 0..4 {
                    for x in 0..4 {
                        let sy = by * 4 + y;
                        let sx = bx * 4 + x;
                        coef[y * 4 + x] =
                            i32::from(src[corg + sy * s.cs + sx]) - i32::from(pred[sy * 8 + sx]);
                    }
                }
                fdct4(coef);
                dcs[comp][blk] = coef[0];
                coef[0] = 0;
                if qc.quant4(coef, 1) {
                    any_ac = true;
                    let mut scan = [0i32; 15];
                    for k in 1..16 {
                        scan[k - 1] = coef[ZIGZAG[k]];
                    }
                    ac_score += decimate_score(&scan);
                }
            }
            hadamard2(&mut dcs[comp]);
            any_dc |= qc.quant_dc(&mut dcs[comp], 1);
        }
        if !intra && any_ac && ac_score < 7 {
            any_ac = false;
        }
        self.c.cbp_chroma = if any_ac {
            2
        } else if any_dc {
            1
        } else {
            0
        };
        let mut out = [[0u8; 64]; 2];
        for comp in 0..2 {
            let pred = if comp == 0 { pu } else { pv };
            self.c.cdc[comp] = dcs[comp];
            let mut f = dcs[comp];
            hadamard2(&mut f);
            qc.dequant_chroma_dc(&mut f);
            for blk in 0..4 {
                let coef = &mut coefs[comp][blk];
                if !any_ac {
                    coef.fill(0);
                }
                for k in 0..16 {
                    self.c.cac[comp][blk][k] = coef[ZIGZAG[k]];
                }
                qc.dequant4(coef, 1);
                coef[0] = f[blk];
                idct4(coef);
                let (bx, by) = (blk % 2, blk / 2);
                for y in 0..4 {
                    for x in 0..4 {
                        let at = (by * 4 + y) * 8 + bx * 4 + x;
                        out[comp][at] = (i32::from(pred[at]) + coef[y * 4 + x]).clamp(0, 255) as u8;
                    }
                }
            }
        }
        self.store_chroma(mx, my, &out[0], &out[1]);
    }

    // ---- Writing --------------------------------------------------------------------------

    /// nC for a luma block at raster (bx, by) of the current macroblock (9.2.1), from `cur`, the
    /// TotalCoeffs written so far in this macroblock.
    fn nc_luma(&self, mx: usize, my: usize, cur: &[u8; 16], bx: usize, by: usize) -> i32 {
        let (l, t, _, _) = self.avail(mx, my);
        let i = self.mb_index(mx, my);
        let a = if bx > 0 {
            Some(cur[by * 4 + bx - 1])
        } else if l {
            Some(self.band.info[i - 1].nnz[by * 4 + 3])
        } else {
            None
        };
        let b = if by > 0 {
            Some(cur[(by - 1) * 4 + bx])
        } else if t {
            Some(self.band.info[i - self.f.mb_w].nnz[12 + bx])
        } else {
            None
        };
        combine(a, b)
    }

    fn nc_chroma(
        &self,
        mx: usize,
        my: usize,
        comp: usize,
        cur: &[u8; 4],
        bx: usize,
        by: usize,
    ) -> i32 {
        let (l, t, _, _) = self.avail(mx, my);
        let i = self.mb_index(mx, my);
        let a = if bx > 0 {
            Some(cur[by * 2])
        } else if l {
            Some(self.band.info[i - 1].nnz_c[comp][by * 2 + 1])
        } else {
            None
        };
        let b = if by > 0 {
            Some(cur[bx])
        } else if t {
            Some(self.band.info[i - self.f.mb_w].nnz_c[comp][2 + bx])
        } else {
            None
        };
        combine(a, b)
    }

    /// Writes the macroblock layer of `self.c` and records its TotalCoeffs and QP.
    fn write_mb(&mut self, mx: usize, my: usize, qp: u8, i_slice: bool) {
        let i = self.mb_index(mx, my);
        if !i_slice {
            self.w.ue(self.skip_run);
            self.skip_run = 0;
        }
        let c = &self.c;
        let cbp = c.cbp_luma | (c.cbp_chroma << 4);
        let intra_offset = if i_slice { 0 } else { 5 };
        match c.kind {
            MbKind::I4 => {
                self.w.ue(intra_offset);
                for blk in 0..16 {
                    let (bx, by) = BLK_XY[blk];
                    let rb = by * 4 + bx;
                    let predicted = self.i4_predicted(mx, my, rb);
                    let mode = c.i4[rb];
                    if mode == predicted {
                        self.w.flag(true);
                    } else {
                        self.w.flag(false);
                        self.w
                            .put(3, u32::from(if mode < predicted { mode } else { mode - 1 }));
                    }
                }
                self.w.ue(u32::from(c.chroma_mode));
                self.w.ue(u32::from(CBP_INTRA_CODE[usize::from(cbp)]));
            }
            MbKind::I16 => {
                let t = 1
                    + u32::from(c.i16_mode)
                    + 4 * u32::from(c.cbp_chroma)
                    + if c.cbp_luma != 0 { 12 } else { 0 };
                self.w.ue(intra_offset + t);
                self.w.ue(u32::from(c.chroma_mode));
            }
            _ => {
                self.w.ue(0); // P_L0_16x16
                self.w.se(c.mvd[0]);
                self.w.se(c.mvd[1]);
                self.w.ue(u32::from(CBP_INTER_CODE[usize::from(cbp)]));
            }
        }
        let coded_qp = if cbp != 0 || c.kind == MbKind::I16 {
            let mut delta = i32::from(qp) - i32::from(self.qp_prev);
            if delta > 25 {
                delta -= 52;
            } else if delta < -26 {
                delta += 52;
            }
            self.w.se(delta);
            self.qp_prev = qp;
            qp
        } else {
            self.qp_prev
        };

        // Residual.
        let mut nnz = [0u8; 16];
        if c.kind == MbKind::I16 {
            let nc = self.nc_luma(mx, my, &nnz, 0, 0);
            let dc = self.c.dc;
            write_block(&mut self.w, &dc, nc);
        }
        for b8 in 0..4 {
            if self.c.cbp_luma & (1 << b8) == 0 {
                continue;
            }
            for sub in 0..4 {
                let blk = b8 * 4 + sub;
                let (bx, by) = BLK_XY[blk];
                let rb = by * 4 + bx;
                let nc = self.nc_luma(mx, my, &nnz, bx, by);
                let levels = self.c.luma[rb];
                let start = usize::from(self.c.kind == MbKind::I16);
                nnz[rb] = write_block(&mut self.w, &levels[start..], nc);
            }
        }
        let mut nnz_c = [[0u8; 4]; 2];
        if self.c.cbp_chroma != 0 {
            for comp in 0..2 {
                let dc = self.c.cdc[comp];
                write_block(&mut self.w, &dc, -1);
            }
        }
        if self.c.cbp_chroma == 2 {
            for comp in 0..2 {
                for blk in 0..4 {
                    let (bx, by) = (blk % 2, blk / 2);
                    let nc = self.nc_chroma(mx, my, comp, &nnz_c[comp], bx, by);
                    let levels = self.c.cac[comp][blk];
                    nnz_c[comp][blk] = write_block(&mut self.w, &levels[1..], nc);
                }
            }
        }
        let info = &mut self.band.info[i];
        info.qp = coded_qp;
        info.nnz = nnz;
        info.nnz_c = nnz_c;
    }

    /// predIntra4x4PredMode of raster block `rb` (8.3.1.1).
    fn i4_predicted(&self, mx: usize, my: usize, rb: usize) -> u8 {
        let (bx, by) = (rb % 4, rb / 4);
        let (l, t, _, _) = self.avail(mx, my);
        let i = self.mb_index(mx, my);
        let a = if bx > 0 {
            Some(self.c.i4[rb - 1])
        } else if l {
            Some(self.band.info[i - 1].i4[by * 4 + 3])
        } else {
            None
        };
        let b = if by > 0 {
            Some(self.c.i4[rb - 4])
        } else if t {
            Some(self.band.info[i - self.f.mb_w].i4[12 + bx])
        } else {
            None
        };
        match (a, b) {
            (Some(a), Some(b)) => a.min(b),
            _ => 2,
        }
    }
}

#[inline]
fn combine(a: Option<u8>, b: Option<u8>) -> i32 {
    match (a, b) {
        (Some(a), Some(b)) => (i32::from(a) + i32::from(b) + 1) >> 1,
        (Some(a), None) => i32::from(a),
        (None, Some(b)) => i32::from(b),
        (None, None) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimation_scores() {
        assert_eq!(decimate_score(&[0; 16]), 0);
        assert_eq!(
            decimate_score(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            3
        );
        assert_eq!(
            decimate_score(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            9
        );
        let mut v = [0; 16];
        v[15] = -1;
        assert_eq!(decimate_score(&v), 0);
    }
}
