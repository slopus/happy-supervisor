//! Intra prediction (8.3): Intra_4x4, Intra_16x16 and chroma, from neighbouring samples that
//! are `None` when not available for prediction.

/// The neighbours of a block: `top` holds the row above (for 4x4 blocks, eight samples with the
/// above-right ones already substituted when missing), `left` the column to the left, and
/// `top_left` the corner.
pub struct Edges<'a> {
    pub top: Option<&'a [u8]>,
    pub left: Option<&'a [u8]>,
    pub top_left: Option<u8>,
}

/// Intra_16x16 modes (Table 7-11): vertical, horizontal, DC, plane.
pub const I16_V: u8 = 0;
pub const I16_H: u8 = 1;
pub const I16_DC: u8 = 2;
pub const I16_PLANE: u8 = 3;

/// Chroma modes (Table 7-16): DC, horizontal, vertical, plane.
pub const C_DC: u8 = 0;
pub const C_H: u8 = 1;
pub const C_V: u8 = 2;
pub const C_PLANE: u8 = 3;

#[inline]
fn clip(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Whether Intra_16x16 `mode` can be used with these edges.
pub fn i16_available(mode: u8, e: &Edges) -> bool {
    match mode {
        I16_V => e.top.is_some(),
        I16_H => e.left.is_some(),
        I16_DC => true,
        _ => e.top.is_some() && e.left.is_some() && e.top_left.is_some(),
    }
}

/// Intra_16x16 prediction (8.3.3).
pub fn pred16(mode: u8, e: &Edges, out: &mut [u8; 256]) {
    match mode {
        I16_V => {
            let top = e.top.expect("vertical needs the top row");
            for row in out.as_chunks_mut::<16>().0 {
                row.copy_from_slice(&top[..16]);
            }
        }
        I16_H => {
            let left = e.left.expect("horizontal needs the left column");
            for (row, &l) in out.as_chunks_mut::<16>().0.iter_mut().zip(left) {
                row.fill(l);
            }
        }
        I16_DC => {
            let dc = match (e.top, e.left) {
                (Some(t), Some(l)) => {
                    let s: u32 = t[..16].iter().chain(&l[..16]).map(|&v| u32::from(v)).sum();
                    (s + 16) >> 5
                }
                (Some(t), None) => (t[..16].iter().map(|&v| u32::from(v)).sum::<u32>() + 8) >> 4,
                (None, Some(l)) => (l[..16].iter().map(|&v| u32::from(v)).sum::<u32>() + 8) >> 4,
                (None, None) => 128,
            };
            out.fill(dc as u8);
        }
        _ => {
            let (t, l, tl) = (
                e.top.unwrap(),
                e.left.unwrap(),
                i32::from(e.top_left.unwrap()),
            );
            let p = |i: i32| -> i32 { if i < 0 { tl } else { i32::from(t[i as usize]) } };
            let q = |i: i32| -> i32 { if i < 0 { tl } else { i32::from(l[i as usize]) } };
            let mut h = 0;
            let mut v = 0;
            for x in 0..8 {
                h += (x + 1) * (p(8 + x) - p(6 - x));
                v += (x + 1) * (q(8 + x) - q(6 - x));
            }
            let a = 16 * (i32::from(l[15]) + i32::from(t[15]));
            let b = (5 * h + 32) >> 6;
            let c = (5 * v + 32) >> 6;
            for y in 0..16 {
                for x in 0..16 {
                    out[y * 16 + x] = clip((a + b * (x as i32 - 7) + c * (y as i32 - 7) + 16) >> 5);
                }
            }
        }
    }
}

/// Whether chroma `mode` can be used with these edges.
pub fn chroma_available(mode: u8, e: &Edges) -> bool {
    match mode {
        C_DC => true,
        C_H => e.left.is_some(),
        C_V => e.top.is_some(),
        _ => e.top.is_some() && e.left.is_some() && e.top_left.is_some(),
    }
}

/// Chroma prediction of one 8x8 4:2:0 component (8.3.4).
pub fn pred_chroma(mode: u8, e: &Edges, out: &mut [u8; 64]) {
    match mode {
        C_DC => {
            for blk in 0..4 {
                let (bx, by) = (blk % 2 * 4, blk / 2 * 4);
                let top = e
                    .top
                    .map(|t| t[bx..bx + 4].iter().map(|&v| u32::from(v)).sum::<u32>());
                let left = e
                    .left
                    .map(|l| l[by..by + 4].iter().map(|&v| u32::from(v)).sum::<u32>());
                // Blocks on the diagonal use both; the top-right block prefers the top, the
                // bottom-left the left (8.3.4.1 to 8.3.4.3).
                let dc = match (blk, top, left) {
                    (0 | 3, Some(t), Some(l)) => (t + l + 4) >> 3,
                    (1, Some(t), _) | (0 | 3, Some(t), None) => (t + 2) >> 2,
                    (2, _, Some(l)) | (0 | 3, None, Some(l)) => (l + 2) >> 2,
                    (1, None, Some(l)) => (l + 2) >> 2,
                    (2, Some(t), None) => (t + 2) >> 2,
                    _ => 128,
                };
                for y in 0..4 {
                    out[(by + y) * 8 + bx..(by + y) * 8 + bx + 4].fill(dc as u8);
                }
            }
        }
        C_H => {
            let left = e.left.unwrap();
            for (row, &l) in out.as_chunks_mut::<8>().0.iter_mut().zip(left) {
                row.fill(l);
            }
        }
        C_V => {
            let top = e.top.unwrap();
            for row in out.as_chunks_mut::<8>().0 {
                row.copy_from_slice(&top[..8]);
            }
        }
        _ => {
            let (t, l, tl) = (
                e.top.unwrap(),
                e.left.unwrap(),
                i32::from(e.top_left.unwrap()),
            );
            let p = |i: i32| -> i32 { if i < 0 { tl } else { i32::from(t[i as usize]) } };
            let q = |i: i32| -> i32 { if i < 0 { tl } else { i32::from(l[i as usize]) } };
            let mut h = 0;
            let mut v = 0;
            for x in 0..4 {
                h += (x + 1) * (p(4 + x) - p(2 - x));
                v += (x + 1) * (q(4 + x) - q(2 - x));
            }
            let a = 16 * (i32::from(l[7]) + i32::from(t[7]));
            let b = (34 * h + 32) >> 6;
            let c = (34 * v + 32) >> 6;
            for y in 0..8 {
                for x in 0..8 {
                    out[y * 8 + x] = clip((a + b * (x as i32 - 3) + c * (y as i32 - 3) + 16) >> 5);
                }
            }
        }
    }
}

/// Intra_4x4 modes (Table 8-2).
pub const I4_V: u8 = 0;
pub const I4_H: u8 = 1;
pub const I4_DC: u8 = 2;
pub const I4_DDL: u8 = 3;
pub const I4_DDR: u8 = 4;
pub const I4_VR: u8 = 5;
pub const I4_HD: u8 = 6;
pub const I4_VL: u8 = 7;
pub const I4_HU: u8 = 8;

/// Whether Intra_4x4 `mode` can be used with these edges.
pub fn i4_available(mode: u8, e: &Edges) -> bool {
    match mode {
        I4_V | I4_DDL | I4_VL => e.top.is_some(),
        I4_H | I4_HU => e.left.is_some(),
        I4_DC => true,
        _ => e.top.is_some() && e.left.is_some() && e.top_left.is_some(),
    }
}

/// Intra_4x4 prediction (8.3.1.2); `top` has eight samples.
pub fn pred4(mode: u8, e: &Edges, out: &mut [u8; 16]) {
    let t = |i: usize| -> u32 { u32::from(e.top.unwrap()[i]) };
    let l = |i: usize| -> u32 { u32::from(e.left.unwrap()[i]) };
    // p[x, y] with x, y from -1: index -1 is the corner.
    match mode {
        I4_V => {
            let top = e.top.unwrap();
            for row in out.as_chunks_mut::<4>().0 {
                row.copy_from_slice(&top[..4]);
            }
        }
        I4_H => {
            let left = e.left.unwrap();
            for (row, &v) in out.as_chunks_mut::<4>().0.iter_mut().zip(left) {
                row.fill(v);
            }
        }
        I4_DC => {
            let dc = match (e.top, e.left) {
                (Some(_), Some(_)) => {
                    (t(0) + t(1) + t(2) + t(3) + l(0) + l(1) + l(2) + l(3) + 4) >> 3
                }
                (Some(_), None) => (t(0) + t(1) + t(2) + t(3) + 2) >> 2,
                (None, Some(_)) => (l(0) + l(1) + l(2) + l(3) + 2) >> 2,
                (None, None) => 128,
            };
            out.fill(dc as u8);
        }
        I4_DDL => {
            for y in 0..4 {
                for x in 0..4 {
                    let v = if x == 3 && y == 3 {
                        (t(6) + 3 * t(7) + 2) >> 2
                    } else {
                        (t(x + y) + 2 * t(x + y + 1) + t(x + y + 2) + 2) >> 2
                    };
                    out[y * 4 + x] = v as u8;
                }
            }
        }
        _ => {
            let tl = u32::from(e.top_left.unwrap_or(0));
            // Edge samples as one array: z[0..4] = left bottom-up reversed... use p(x, y).
            let p = |x: i32, y: i32| -> u32 {
                if y == -1 {
                    if x == -1 { tl } else { t(x as usize) }
                } else {
                    l(y as usize)
                }
            };
            for y in 0..4i32 {
                for x in 0..4i32 {
                    let v = match mode {
                        I4_DDR => {
                            if x > y {
                                (p(x - y - 2, -1) + 2 * p(x - y - 1, -1) + p(x - y, -1) + 2) >> 2
                            } else if x < y {
                                (p(-1, y - x - 2) + 2 * p(-1, y - x - 1) + p(-1, y - x) + 2) >> 2
                            } else {
                                (p(0, -1) + 2 * p(-1, -1) + p(-1, 0) + 2) >> 2
                            }
                        }
                        I4_VR => {
                            let z = 2 * x - y;
                            match z {
                                0 | 2 | 4 | 6 => {
                                    (p(x - (y >> 1) - 1, -1) + p(x - (y >> 1), -1) + 1) >> 1
                                }
                                1 | 3 | 5 => {
                                    (p(x - (y >> 1) - 2, -1)
                                        + 2 * p(x - (y >> 1) - 1, -1)
                                        + p(x - (y >> 1), -1)
                                        + 2)
                                        >> 2
                                }
                                -1 => (p(-1, 0) + 2 * p(-1, -1) + p(0, -1) + 2) >> 2,
                                _ => (p(-1, y - 1) + 2 * p(-1, y - 2) + p(-1, y - 3) + 2) >> 2,
                            }
                        }
                        I4_HD => {
                            let z = 2 * y - x;
                            match z {
                                0 | 2 | 4 | 6 => {
                                    (p(-1, y - (x >> 1) - 1) + p(-1, y - (x >> 1)) + 1) >> 1
                                }
                                1 | 3 | 5 => {
                                    (p(-1, y - (x >> 1) - 2)
                                        + 2 * p(-1, y - (x >> 1) - 1)
                                        + p(-1, y - (x >> 1))
                                        + 2)
                                        >> 2
                                }
                                -1 => (p(-1, 0) + 2 * p(-1, -1) + p(0, -1) + 2) >> 2,
                                _ => (p(x - 1, -1) + 2 * p(x - 2, -1) + p(x - 3, -1) + 2) >> 2,
                            }
                        }
                        I4_VL => {
                            let i = (x + (y >> 1)) as usize;
                            if y % 2 == 0 {
                                (t(i) + t(i + 1) + 1) >> 1
                            } else {
                                (t(i) + 2 * t(i + 1) + t(i + 2) + 2) >> 2
                            }
                        }
                        _ => {
                            // Horizontal-up.
                            let z = x + 2 * y;
                            match z {
                                0 | 2 | 4 => {
                                    let i = (y + (x >> 1)) as usize;
                                    (l(i) + l(i + 1) + 1) >> 1
                                }
                                1 | 3 => {
                                    let i = (y + (x >> 1)) as usize;
                                    (l(i) + 2 * l(i + 1) + l(i + 2) + 2) >> 2
                                }
                                5 => (l(2) + 3 * l(3) + 2) >> 2,
                                _ => l(3),
                            }
                        }
                    };
                    out[(y * 4 + x) as usize] = v as u8;
                }
            }
        }
    }
}
