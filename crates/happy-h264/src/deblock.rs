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

    // Luma: vertical edges left to right, then horizontal edges top to bottom.
    for (edge, bs) in vbs.iter().enumerate() {
        if edge == 0 && left.is_none() {
            continue;
        }
        let qpav = if edge == 0 {
            (u16::from(left.unwrap().qp) + u16::from(qp)).div_ceil(2) as u8
        } else {
            qp
        };
        for (i, &b) in bs.iter().enumerate() {
            if b == 0 {
                continue;
            }
            for k in 0..4 {
                let at = yorg + (i * 4 + k) * ys + edge * 4;
                filter_luma(p.y, at, 1, b, qpav);
            }
        }
    }
    for (edge, bs) in hbs.iter().enumerate() {
        if edge == 0 && top.is_none() {
            continue;
        }
        let qpav = if edge == 0 {
            (u16::from(top.unwrap().qp) + u16::from(qp)).div_ceil(2) as u8
        } else {
            qp
        };
        for (i, &b) in bs.iter().enumerate() {
            if b == 0 {
                continue;
            }
            for k in 0..4 {
                let at = yorg + edge * 4 * ys + i * 4 + k;
                filter_luma(p.y, at, ys, b, qpav);
            }
        }
    }

    // Chroma: edges 0 and 2 of luma (chroma samples 0 and 4); each chroma sample takes the bS
    // of the luma samples it covers.
    for plane in [&mut *p.u, &mut *p.v] {
        for (cedge, ledge) in [(0usize, 0usize), (1, 2)] {
            if ledge == 0 && left.is_none() {
                continue;
            }
            let qpav = if ledge == 0 {
                (u16::from(chroma_qp(left.unwrap().qp)) + u16::from(cqp)).div_ceil(2) as u8
            } else {
                cqp
            };
            for k in 0..8 {
                let b = vbs[ledge][k / 2];
                if b != 0 {
                    filter_chroma(plane, corg + k * cs + cedge * 4, 1, b, qpav);
                }
            }
        }
        for (cedge, ledge) in [(0usize, 0usize), (1, 2)] {
            if ledge == 0 && top.is_none() {
                continue;
            }
            let qpav = if ledge == 0 {
                (u16::from(chroma_qp(top.unwrap().qp)) + u16::from(cqp)).div_ceil(2) as u8
            } else {
                cqp
            };
            for k in 0..8 {
                let b = hbs[ledge][k / 2];
                if b != 0 {
                    filter_chroma(plane, corg + cedge * 4 * cs + k, cs, b, qpav);
                }
            }
        }
    }
}

/// Filters one line of luma samples across an edge: `at` is q0, and `step` goes from p0 to q0.
#[inline]
fn filter_luma(s: &mut [u8], at: usize, step: usize, bs: u8, qpav: u8) {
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
        let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
        s[at - step] = (p0 + delta).clamp(0, 255) as u8;
        s[at] = (q0 - delta).clamp(0, 255) as u8;
        if ap < beta {
            s[at - 2 * step] = (p1 + ((p2 + ((p0 + q0 + 1) >> 1) - (p1 << 1)) >> 1).clamp(-tc0, tc0)) as u8;
        }
        if aq < beta {
            s[at + step] = (q1 + ((q2 + ((p0 + q0 + 1) >> 1) - (q1 << 1)) >> 1).clamp(-tc0, tc0)) as u8;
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
fn filter_chroma(s: &mut [u8], at: usize, step: usize, bs: u8, qpav: u8) {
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
        let delta = ((((q0 - p0) << 2) + (p1 - q1) + 4) >> 3).clamp(-tc, tc);
        s[at - step] = (p0 + delta).clamp(0, 255) as u8;
        s[at] = (q0 - delta).clamp(0, 255) as u8;
    } else {
        s[at - step] = ((2 * p1 + p0 + q1 + 2) >> 2) as u8;
        s[at] = ((2 * q1 + q0 + p1 + 2) >> 2) as u8;
    }
}

impl MbKind {
    #[inline]
    pub fn is_intra(self) -> bool {
        matches!(self, MbKind::I16 | MbKind::I4)
    }
}
