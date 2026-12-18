//! The in-loop deblocking filter (8.7) over a band of macroblock rows, exactly as the decoder
//! runs it, so the encoder's reference matches the decoder's picture.

use crate::mb::{MbInfo, MbKind};
use crate::tables::{ALPHA, BETA, TC0, chroma_qp};

/// Mutable access to a band of a picture: rows `row0 * 16..` of each plane, each slice starting
/// at the band's first row and including the horizontal padding.
pub struct BandPlanes<'a> {
    pub y: &'a mut [u8],
    pub u: &'a mut [u8],
    pub v: &'a mut [u8],
    pub ys: usize,
    pub cs: usize,
    pub ypad: usize,
    pub cpad: usize,
}

/// Filters the macroblocks of `info` (a band of `mb_w`-wide rows), in raster order. `top_edge`
/// says whether the band's first row filters its top edge (with the previous band's last row,
/// which must then be reachable at negative offsets: `y`, `u` and `v` begin `lead` rows early).
pub fn deblock_band(
    p: &mut BandPlanes,
    info: &[MbInfo],
    mb_w: usize,
    lead: usize,
    above: Option<&[MbInfo]>,
) {
    let rows = info.len() / mb_w;
    for my in 0..rows {
        for mx in 0..mb_w {
            let cur = &info[my * mb_w + mx];
            let left = (mx > 0).then(|| &info[my * mb_w + mx - 1]);
            let top = if my > 0 {
                Some(&info[(my - 1) * mb_w + mx])
            } else {
                above.map(|a| &a[mx])
            };
            filter_mb(p, cur, left, top, mx, my, lead);
        }
    }
}

/// The boundary strengths of the four edges in one direction: `bs[edge][i]` for the i-th 4x4
/// block along the edge. `vertical` edges separate columns.
fn strengths(cur: &MbInfo, nb: Option<&MbInfo>, vertical: bool) -> [[u8; 4]; 4] {
    let mut bs = [[0u8; 4]; 4];
    let cur_intra = cur.kind.is_intra();
    for (edge, row) in bs.iter_mut().enumerate() {
        let (p_mb, p_off) = if edge == 0 {
            match nb {
                Some(n) => (n, 3),
                None => continue,
            }
        } else {
            (cur, edge - 1)
        };
        for (i, b) in row.iter_mut().enumerate() {
            // Raster indices of the 4x4 blocks holding q0 and p0.
            let (q, p) = if vertical {
                (i * 4 + edge, i * 4 + p_off)
            } else {
                (edge * 4 + i, p_off * 4 + i)
            };
            *b = if cur_intra || p_mb.kind.is_intra() {
                if edge == 0 { 4 } else { 3 }
            } else if cur.nnz[q] != 0 || p_mb.nnz[p] != 0 {
                2
            } else {
                let (mq, mp) = (cur.mv_of(q), p_mb.mv_of(p));
                u8::from((mq[0] - mp[0]).abs() >= 4 || (mq[1] - mp[1]).abs() >= 4)
            };
        }
    }
    bs
}

fn filter_mb(
    p: &mut BandPlanes,
    cur: &MbInfo,
    left: Option<&MbInfo>,
    top: Option<&MbInfo>,
    mx: usize,
    my: usize,
    lead: usize,
) {
    let qp = cur.qp;
    let cqp = chroma_qp(qp);
    let vbs = strengths(cur, left, true);
    let hbs = strengths(cur, top, false);
    let ys = p.ys;
    let cs = p.cs;
    let yorg = (lead + my * 16) * ys + p.ypad + mx * 16;
    let corg = (lead / 2 + my * 8) * cs + p.cpad + mx * 8;
    let avg = |a: u8, b: u8| (u16::from(a) + u16::from(b)).div_ceil(2) as u8;

    // Luma: vertical edges left to right, then horizontal edges top to bottom.
    for (edge, bs) in vbs.iter().enumerate() {
        if (edge == 0 && left.is_none()) || bs == &[0; 4] {
            continue;
        }
        let qpav = if edge == 0 {
            avg(left.unwrap().qp, qp)
        } else {
            qp
        };
        let lanes_bs: [u8; 16] = core::array::from_fn(|r| bs[r / 4]);
        let base = yorg + edge * 4 - 4;
        let mut lanes = [[0u8; 16]; 8];
        for r in 0..16 {
            let row: &[u8; 8] = p.y[base + r * ys..base + r * ys + 8].try_into().unwrap();
            for k in 0..8 {
                lanes[k][r] = row[k];
            }
        }
        filter_lanes::<16, false>(&mut lanes, &lanes_bs, qpav);
        for r in 0..16 {
            let row = &mut p.y[base + r * ys..base + r * ys + 8];
            for k in 1..7 {
                row[k] = lanes[k][r];
            }
        }
    }
    for (edge, bs) in hbs.iter().enumerate() {
        if (edge == 0 && top.is_none()) || bs == &[0; 4] {
            continue;
        }
        let qpav = if edge == 0 {
            avg(top.unwrap().qp, qp)
        } else {
            qp
        };
        let lanes_bs: [u8; 16] = core::array::from_fn(|i| bs[i / 4]);
        let base = yorg + edge * 4 * ys - 4 * ys;
        let mut lanes = [[0u8; 16]; 8];
        for (k, lane) in lanes.iter_mut().enumerate() {
            lane.copy_from_slice(&p.y[base + k * ys..base + k * ys + 16]);
        }
        filter_lanes::<16, false>(&mut lanes, &lanes_bs, qpav);
        for (k, lane) in lanes.iter().enumerate().take(7).skip(1) {
            p.y[base + k * ys..base + k * ys + 16].copy_from_slice(lane);
        }
    }

    // Chroma: edges 0 and 2 of luma (chroma samples 0 and 4); each chroma sample takes the bS
    // of the luma samples it covers.
    for plane in [&mut *p.u, &mut *p.v] {
        for (cedge, ledge) in [(0usize, 0usize), (1, 2)] {
            if (ledge == 0 && left.is_none()) || vbs[ledge] == [0; 4] {
                continue;
            }
            let qpav = if ledge == 0 {
                avg(chroma_qp(left.unwrap().qp), cqp)
            } else {
                cqp
            };
            let lanes_bs: [u8; 8] = core::array::from_fn(|r| vbs[ledge][r / 2]);
            let base = corg + cedge * 4 - 4;
            let mut lanes = [[0u8; 8]; 8];
            for r in 0..8 {
                for k in 0..8 {
                    lanes[k][r] = plane[base + r * cs + k];
                }
            }
            filter_lanes::<8, true>(&mut lanes, &lanes_bs, qpav);
            for r in 0..8 {
                plane[base + r * cs + 3] = lanes[3][r];
                plane[base + r * cs + 4] = lanes[4][r];
            }
        }
        for (cedge, ledge) in [(0usize, 0usize), (1, 2)] {
            if (ledge == 0 && top.is_none()) || hbs[ledge] == [0; 4] {
                continue;
            }
            let qpav = if ledge == 0 {
                avg(chroma_qp(top.unwrap().qp), cqp)
            } else {
                cqp
            };
            let lanes_bs: [u8; 8] = core::array::from_fn(|i| hbs[ledge][i / 2]);
            let base = corg + cedge * 4 * cs - 4 * cs;
            let mut lanes = [[0u8; 8]; 8];
            for (k, lane) in lanes.iter_mut().enumerate() {
                lane.copy_from_slice(&plane[base + k * cs..base + k * cs + 8]);
            }
            filter_lanes::<8, true>(&mut lanes, &lanes_bs, qpav);
            plane[base + 3 * cs..base + 3 * cs + 8].copy_from_slice(&lanes[3]);
            plane[base + 4 * cs..base + 4 * cs + 8].copy_from_slice(&lanes[4]);
        }
    }
}

/// Filters `N` lines across one edge at once (8.7.2.3, 8.7.2.4): `px` holds p3, p2, p1, p0, q0,
/// q1, q2, q3, each with a sample per line, and `bs` the strength per line. Every line computes
/// every case and then selects, without branches, which vectorises.
#[inline(always)]
fn filter_lanes<const N: usize, const CHROMA: bool>(px: &mut [[u8; N]; 8], bs: &[u8; N], qpav: u8) {
    let index_a = usize::from(qpav);
    let alpha = i16::from(ALPHA[index_a]);
    let beta = i16::from(BETA[index_a]);
    let t = TC0[index_a];
    let tc0_of = [0i16, i16::from(t[0]), i16::from(t[1]), i16::from(t[2]), 0];
    let tc0v: [i16; N] = core::array::from_fn(|i| tc0_of[usize::from(bs[i].min(4))]);
    let mut v = [[0i16; N]; 8];
    for k in 0..8 {
        for i in 0..N {
            v[k][i] = i16::from(px[k][i]);
        }
    }
    let [p3, p2, p1, p0, q0, q1, q2, q3] = v;
    let mut o = [[0i16; N]; 6];
    for i in 0..N {
        let (p3, p2, p1, p0, q0, q1, q2, q3) =
            (p3[i], p2[i], p1[i], p0[i], q0[i], q1[i], q2[i], q3[i]);
        let b = i16::from(bs[i]);
        let tc0 = tc0v[i];
        let filter = (b != 0)
            & ((p0 - q0).abs() < alpha)
            & ((p1 - p0).abs() < beta)
            & ((q1 - q0).abs() < beta);
        let ap = (p2 - p0).abs() < beta;
        let aq = (q2 - q0).abs() < beta;
        // bS 1 to 3.
        let tc = if CHROMA {
            tc0 + 1
        } else {
            tc0 + i16::from(ap) + i16::from(aq)
        };
        let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).max(-tc).min(tc);
        let w_p0 = (p0 + delta).clamp(0, 255);
        let w_q0 = (q0 - delta).clamp(0, 255);
        let avg = (p0 + q0 + 1) >> 1;
        let w_p1 = if !CHROMA & ap {
            p1 + ((p2 + avg - (p1 << 1)) >> 1).max(-tc0).min(tc0)
        } else {
            p1
        };
        let w_q1 = if !CHROMA & aq {
            q1 + ((q2 + avg - (q1 << 1)) >> 1).max(-tc0).min(tc0)
        } else {
            q1
        };
        // bS 4.
        let strong = !CHROMA & ((p0 - q0).abs() < ((alpha >> 2) + 2));
        let sp = strong & ap;
        let sq = strong & aq;
        let s_p0 = if sp {
            (p2 + 2 * p1 + 2 * p0 + 2 * q0 + q1 + 4) >> 3
        } else {
            (2 * p1 + p0 + q1 + 2) >> 2
        };
        let s_p1 = if sp { (p2 + p1 + p0 + q0 + 2) >> 2 } else { p1 };
        let s_p2 = if sp {
            (2 * p3 + 3 * p2 + p1 + p0 + q0 + 4) >> 3
        } else {
            p2
        };
        let s_q0 = if sq {
            (p1 + 2 * p0 + 2 * q0 + 2 * q1 + q2 + 4) >> 3
        } else {
            (2 * q1 + q0 + p1 + 2) >> 2
        };
        let s_q1 = if sq { (p0 + q0 + q1 + q2 + 2) >> 2 } else { q1 };
        let s_q2 = if sq {
            (2 * q3 + 3 * q2 + q1 + q0 + p0 + 4) >> 3
        } else {
            q2
        };
        let four = b == 4;
        let n = [
            if four { s_p2 } else { p2 },
            if four { s_p1 } else { w_p1 },
            if four { s_p0 } else { w_p0 },
            if four { s_q0 } else { w_q0 },
            if four { s_q1 } else { w_q1 },
            if four { s_q2 } else { q2 },
        ];
        let orig = [p2, p1, p0, q0, q1, q2];
        for k in 0..6 {
            o[k][i] = if filter { n[k] } else { orig[k] };
        }
    }
    for k in 0..6 {
        for i in 0..N {
            px[k + 1][i] = o[k][i] as u8;
        }
    }
}

impl MbKind {
    #[inline]
    pub fn is_intra(self) -> bool {
        matches!(self, MbKind::I16 | MbKind::I4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::tests::Rng;

    /// The filters one line at a time, straight from the spec's equations.
    mod scalar {
        use crate::tables::{ALPHA, BETA, TC0};

        /// Filters one line of luma samples across an edge: `at` is q0, and `step` goes from p0 to q0.
        #[inline]
        pub fn filter_luma(s: &mut [u8], at: usize, step: usize, bs: u8, qpav: u8) {
            let index_a = usize::from(qpav);
            let alpha = i32::from(ALPHA[index_a]);
            let beta = i32::from(BETA[index_a]);
            let px = |k: usize| i32::from(s[at - (k + 1) * step]);
            let qx = |k: usize| i32::from(s[at + k * step]);
            let (p0, p1, p2) = (px(0), px(1), px(2));
            let (q0, q1, q2) = (qx(0), qx(1), qx(2));
            if (p0 - q0).abs() >= alpha || (p1 - p0).abs() >= beta || (q1 - q0).abs() >= beta {
                return;
            }
            let ap = (p2 - p0).abs();
            let aq = (q2 - q0).abs();
            if bs < 4 {
                let tc0 = i32::from(TC0[index_a][usize::from(bs) - 1]);
                let tc = tc0 + i32::from(ap < beta) + i32::from(aq < beta);
                let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).max(-tc).min(tc);
                s[at - step] = (p0 + delta).clamp(0, 255) as u8;
                s[at] = (q0 - delta).clamp(0, 255) as u8;
                if ap < beta {
                    s[at - 2 * step] = (p1
                        + ((p2 + ((p0 + q0 + 1) >> 1) - (p1 << 1)) >> 1)
                            .max(-tc0)
                            .min(tc0)) as u8;
                }
                if aq < beta {
                    s[at + step] = (q1
                        + ((q2 + ((p0 + q0 + 1) >> 1) - (q1 << 1)) >> 1)
                            .max(-tc0)
                            .min(tc0)) as u8;
                }
            } else {
                let strong = (p0 - q0).abs() < ((alpha >> 2) + 2);
                let (p3, q3) = (px(3), qx(3));
                if ap < beta && strong {
                    s[at - step] = ((p2 + 2 * p1 + 2 * p0 + 2 * q0 + q1 + 4) >> 3) as u8;
                    s[at - 2 * step] = ((p2 + p1 + p0 + q0 + 2) >> 2) as u8;
                    s[at - 3 * step] = ((2 * p3 + 3 * p2 + p1 + p0 + q0 + 4) >> 3) as u8;
                } else {
                    s[at - step] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
                }
                if aq < beta && strong {
                    s[at] = ((p1 + 2 * p0 + 2 * q0 + 2 * q1 + q2 + 4) >> 3) as u8;
                    s[at + step] = ((p0 + q0 + q1 + q2 + 2) >> 2) as u8;
                    s[at + 2 * step] = ((2 * q3 + 3 * q2 + q1 + q0 + p0 + 4) >> 3) as u8;
                } else {
                    s[at] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
                }
            }
        }

        /// Filters one line of chroma samples across an edge (chromaStyleFilteringFlag).
        #[inline]
        pub fn filter_chroma(s: &mut [u8], at: usize, step: usize, bs: u8, qpav: u8) {
            let index_a = usize::from(qpav);
            let alpha = i32::from(ALPHA[index_a]);
            let beta = i32::from(BETA[index_a]);
            let p0 = i32::from(s[at - step]);
            let p1 = i32::from(s[at - 2 * step]);
            let q0 = i32::from(s[at]);
            let q1 = i32::from(s[at + step]);
            if (p0 - q0).abs() >= alpha || (p1 - p0).abs() >= beta || (q1 - q0).abs() >= beta {
                return;
            }
            if bs < 4 {
                let tc = i32::from(TC0[index_a][usize::from(bs) - 1]) + 1;
                let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).max(-tc).min(tc);
                s[at - step] = (p0 + delta).clamp(0, 255) as u8;
                s[at] = (q0 - delta).clamp(0, 255) as u8;
            } else {
                s[at - step] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
                s[at] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
            }
        }
    }

    #[test]
    fn lane_filter_matches_the_line_by_line_equations() {
        let mut rng = Rng(31);
        for iter in 0..20_000 {
            let chroma = iter % 3 == 0;
            let qp = rng.below(52) as u8;
            // Smooth edges with small steps, so most lines pass the thresholds.
            let mut lines = [[0u8; 8]; 16];
            for line in lines.iter_mut() {
                let base = rng.below(256) as i32;
                let step = rng.below(40) as i32 - 20;
                for (k, v) in line.iter_mut().enumerate() {
                    let jitter = rng.below(7) as i32 - 3;
                    *v = (base + if k >= 4 { step } else { 0 } + jitter).clamp(0, 255) as u8;
                }
            }
            let bs: [u8; 16] = core::array::from_fn(|_| rng.below(5) as u8);
            let mut lanes = [[0u8; 16]; 8];
            for (i, line) in lines.iter().enumerate() {
                for k in 0..8 {
                    lanes[k][i] = line[k];
                }
            }
            if chroma {
                filter_lanes::<16, true>(&mut lanes, &bs, qp);
            } else {
                filter_lanes::<16, false>(&mut lanes, &bs, qp);
            }
            for (i, line) in lines.iter_mut().enumerate() {
                if bs[i] > 0 {
                    if chroma {
                        scalar::filter_chroma(line, 4, 1, bs[i], qp);
                    } else {
                        scalar::filter_luma(line, 4, 1, bs[i], qp);
                    }
                }
                for k in 0..8 {
                    assert_eq!(
                        lanes[k][i], line[k],
                        "qp {qp} bs {} chroma {chroma} line {line:?}",
                        bs[i]
                    );
                }
            }
        }
    }
}
