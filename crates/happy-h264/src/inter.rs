//! Inter prediction as the decoder does it (8.4.2.2): quarter-sample luma with the 6-tap filter,
//! eighth-sample chroma, plus the block costs the motion search uses.

use crate::picture::Plane;

#[inline]
fn clip(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// The 6-tap filter (1, -5, 20, 20, -5, 1) at `i` with step `s`, unrounded.
#[inline(always)]
fn tap6(p: &[u8], i: usize, s: usize) -> i32 {
    let g = |k: usize| i32::from(p[k]);
    g(i - 2 * s) - 5 * g(i - s) + 20 * g(i) + 20 * g(i + s) - 5 * g(i + 2 * s) + g(i + 3 * s)
}

/// Source samples for interpolation: `data[base]` is the block's integer origin, with at least
/// two samples before and three after in both directions.
#[derive(Clone, Copy)]
struct Src<'a> {
    data: &'a [u8],
    base: usize,
    stride: usize,
}

/// Full-sample copy at offset (dx, dy).
fn full(s: Src, dx: usize, dy: usize, w: usize, h: usize, out: &mut [u8]) {
    for y in 0..h {
        let i = s.base + (y + dy) * s.stride + dx;
        out[y * w..y * w + w].copy_from_slice(&s.data[i..i + w]);
    }
}

/// `b` (horizontal half sample) for each sample at offset (0, dy).
fn half_h(s: Src, dy: usize, w: usize, h: usize, out: &mut [u8]) {
    for y in 0..h {
        let row = s.base + (y + dy) * s.stride;
        for x in 0..w {
            out[y * w + x] = clip((tap6(s.data, row + x, 1) + 16) >> 5);
        }
    }
}

/// `h` (vertical half sample) for each sample at offset (dx, 0).
fn half_v(s: Src, dx: usize, w: usize, h: usize, out: &mut [u8]) {
    for y in 0..h {
        let row = s.base + y * s.stride + dx;
        for x in 0..w {
            out[y * w + x] = clip((tap6(s.data, row + x, s.stride) + 16) >> 5);
        }
    }
}

/// `j` (centre half sample) from unrounded horizontal intermediates.
fn half_c(s: Src, w: usize, h: usize, out: &mut [u8]) {
    let mut tmp = [0i32; 21 * 16];
    for y in 0..h + 5 {
        let row = s.base + y * s.stride - 2 * s.stride;
        for x in 0..w {
            tmp[y * w + x] = tap6(s.data, row + x, 1);
        }
    }
    for y in 0..h {
        for x in 0..w {
            let t = |k: usize| tmp[(y + k) * w + x];
            let v = t(0) - 5 * t(1) + 20 * t(2) + 20 * t(3) - 5 * t(4) + t(5);
            out[y * w + x] = clip((v + 512) >> 10);
        }
    }
}

#[inline]
fn avg(a: &[u8], b: &[u8], out: &mut [u8]) {
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = ((u16::from(x) + u16::from(y) + 1) >> 1) as u8;
    }
}

/// Luma prediction of a `w` x `h` block (at most 16 x 16) whose top-left sample is (x, y), with
/// motion vector `mv` in quarter samples, into `out` (stride `w`).
pub fn mc_luma(r: &Plane, x: isize, y: isize, mv: [i32; 2], w: usize, h: usize, out: &mut [u8]) {
    let xi = x + (mv[0] >> 2) as isize;
    let yi = y + (mv[1] >> 2) as isize;
    let (xf, yf) = ((mv[0] & 3) as usize, (mv[1] & 3) as usize);
    if r.contains(xi - 2, yi - 2, w + 5, h + 5) {
        let s = Src {
            data: &r.data,
            base: r.at(xi, yi),
            stride: r.stride,
        };
        interp(s, xf, yf, w, h, out);
    } else {
        // The decoder clamps every coordinate into the picture (8-228, 8-229).
        let mut patch = [0u8; 21 * 21];
        for py in 0..h + 5 {
            for px in 0..w + 5 {
                patch[py * 21 + px] = r.clamped(xi - 2 + px as isize, yi - 2 + py as isize);
            }
        }
        let s = Src {
            data: &patch,
            base: 2 * 21 + 2,
            stride: 21,
        };
        interp(s, xf, yf, w, h, out);
    }
}

fn interp(s: Src, xf: usize, yf: usize, w: usize, h: usize, out: &mut [u8]) {
    let n = w * h;
    let mut a = [0u8; 256];
    let mut b = [0u8; 256];
    match (xf, yf) {
        (0, 0) => full(s, 0, 0, w, h, out),
        (2, 0) => half_h(s, 0, w, h, out),
        (0, 2) => half_v(s, 0, w, h, out),
        (2, 2) => half_c(s, w, h, out),
        (1 | 3, 0) => {
            full(s, xf / 2, 0, w, h, &mut a);
            half_h(s, 0, w, h, &mut b);
            avg(&a[..n], &b[..n], out);
        }
        (0, 1 | 3) => {
            full(s, 0, yf / 2, w, h, &mut a);
            half_v(s, 0, w, h, &mut b);
            avg(&a[..n], &b[..n], out);
        }
        (2, _) => {
            // f and q: b of this row or the next, with j.
            half_h(s, yf / 2, w, h, &mut a);
            half_c(s, w, h, &mut b);
            avg(&a[..n], &b[..n], out);
        }
        (_, 2) => {
            // i and k: h of this column or the next, with j.
            half_v(s, xf / 2, w, h, &mut a);
            half_c(s, w, h, &mut b);
            avg(&a[..n], &b[..n], out);
        }
        _ => {
            // e, g, p, r: the diagonal pairs of b and h.
            half_h(s, yf / 2, w, h, &mut a);
            half_v(s, xf / 2, w, h, &mut b);
            avg(&a[..n], &b[..n], out);
        }
    }
}

/// Chroma prediction (8.4.2.2.2) of a `w` x `h` block at chroma sample (x, y), with the luma
/// motion vector `mv` (eighth chroma samples in 4:2:0).
pub fn mc_chroma(r: &Plane, x: isize, y: isize, mv: [i32; 2], w: usize, h: usize, out: &mut [u8]) {
    let xi = x + (mv[0] >> 3) as isize;
    let yi = y + (mv[1] >> 3) as isize;
    let (xf, yf) = ((mv[0] & 7) as u16, (mv[1] & 7) as u16);
    let wa = (8 - xf) * (8 - yf);
    let wb = xf * (8 - yf);
    let wc = (8 - xf) * yf;
    let wd = xf * yf;
    if r.contains(xi, yi, w + 1, h + 1) {
        let s = r.stride;
        let base = r.at(xi, yi);
        if xf == 0 && yf == 0 {
            for row in 0..h {
                let i = base + row * s;
                out[row * w..row * w + w].copy_from_slice(&r.data[i..i + w]);
            }
            return;
        }
        for row in 0..h {
            let i = base + row * s;
            let top = &r.data[i..i + w + 1];
            let bot = &r.data[i + s..i + s + w + 1];
            for col in 0..w {
                let v = wa * u16::from(top[col])
                    + wb * u16::from(top[col + 1])
                    + wc * u16::from(bot[col])
                    + wd * u16::from(bot[col + 1]);
                out[row * w + col] = ((v + 32) >> 6) as u8;
            }
        }
    } else {
        for row in 0..h {
            for col in 0..w {
                let (px, py) = (xi + col as isize, yi + row as isize);
                let v = wa * u16::from(r.clamped(px, py))
                    + wb * u16::from(r.clamped(px + 1, py))
                    + wc * u16::from(r.clamped(px, py + 1))
                    + wd * u16::from(r.clamped(px + 1, py + 1));
                out[row * w + col] = ((v + 32) >> 6) as u8;
            }
        }
    }
}

/// The reference's half-sample planes, the same shape as its luma plane: at each position
/// (x, y), `h` holds b at (x + 1/2, y), `v` holds h at (x, y + 1/2), and `c` holds j at
/// (x + 1/2, y + 1/2). Positions whose filter taps leave the padded plane hold 0 and are never
/// read: [`mc_luma_planes`] reads only where [`mc_luma`]'s fast path would.
pub struct HalfPlanes {
    pub h: Plane,
    pub v: Plane,
    pub c: Plane,
}

impl HalfPlanes {
    pub fn new(like: &Plane) -> Self {
        Self {
            h: like.clone(),
            v: like.clone(),
            c: like.clone(),
        }
    }
}

/// The 6-tap filter over six equally long rows, lane by lane.
#[inline(always)]
fn tap_rows(out: &mut [i16], r: [&[u8]; 6]) {
    let n = out.len();
    let (a, b, c, d, e, f) = (
        &r[0][..n],
        &r[1][..n],
        &r[2][..n],
        &r[3][..n],
        &r[4][..n],
        &r[5][..n],
    );
    for i in 0..n {
        out[i] = i16::from(a[i]) + i16::from(f[i]) - 5 * (i16::from(b[i]) + i16::from(e[i]))
            + 20 * (i16::from(c[i]) + i16::from(d[i]));
    }
}

/// Rounds unrounded 6-tap sums to samples.
#[inline(always)]
fn round5(out: &mut [u8], t: &[i16]) {
    let t = &t[..out.len()];
    for (o, &v) in out.iter_mut().zip(t) {
        *o = (((v.max(-16) + 16) as u16) >> 5).min(255) as u8;
    }
}

/// Computes rows `y0..y1` (plane rows, counting the padding) of the half-sample planes of `r`
/// into `h`, `v` and `c`, which hold exactly those rows.
pub fn half_rows(r: &Plane, h: &mut [u8], v: &mut [u8], c: &mut [u8], y0: usize, y1: usize) {
    let s = r.stride;
    let rows = r.height + 2 * r.pad;
    let cols = r.width + 2 * r.pad;
    // Columns and rows whose taps stay inside the plane.
    let (x_lo, x_hi) = (2, cols - 3);
    let n = x_hi - x_lo;
    let d = &r.data;
    // Unrounded horizontal taps (b1) for rows y0 - 2 .. y1 + 3, as the centre plane needs.
    let b_lo = y0.max(2) - 2;
    let b_hi = (y1 + 3).min(rows);
    let mut b1 = vec![0i16; (b_hi - b_lo) * n];
    for y in b_lo..b_hi {
        let row = &d[y * s..y * s + cols];
        let shifted: [&[u8]; 6] = core::array::from_fn(|k| &row[x_lo + k - 2..]);
        tap_rows(&mut b1[(y - b_lo) * n..(y - b_lo + 1) * n], shifted);
    }
    let mut tmp = vec![0i16; n];
    for y in y0..y1 {
        let o = (y - y0) * s;
        let bo = (y - b_lo) * n;
        round5(&mut h[o + x_lo..o + x_hi], &b1[bo..bo + n]);
        if y < 2 || y + 3 >= rows {
            continue;
        }
        // Vertical taps: h from the samples, and j from the b1 rows.
        let col: [&[u8]; 6] = core::array::from_fn(|k| &d[(y + k - 2) * s + x_lo..]);
        tap_rows(&mut tmp, col);
        round5(&mut v[o + x_lo..o + x_hi], &tmp);
        let brow: [&[i16]; 6] = core::array::from_fn(|k| &b1[(y + k - 2 - b_lo) * n..][..n]);
        let (a, b, cc, dd, e, f) = (brow[0], brow[1], brow[2], brow[3], brow[4], brow[5]);
        let co = &mut c[o + x_lo..o + x_hi];
        for i in 0..n {
            let t = i32::from(a[i]) + i32::from(f[i]) - 5 * (i32::from(b[i]) + i32::from(e[i]))
                + 20 * (i32::from(cc[i]) + i32::from(dd[i]));
            co[i] = ((t + 512) >> 10).clamp(0, 255) as u8;
        }
    }
}

/// Luma prediction of a 16x16 block from the half-sample planes: the same samples as
/// [`mc_luma`], or `false` when the block is too close to the edge for the planes.
#[inline]
pub fn mc_luma_planes(
    r: &Plane,
    hp: &HalfPlanes,
    x: isize,
    y: isize,
    mv: [i32; 2],
    out: &mut [u8; 256],
) -> bool {
    let xi = x + (mv[0] >> 2) as isize;
    let yi = y + (mv[1] >> 2) as isize;
    if !r.contains(xi - 2, yi - 2, 21, 21) {
        return false;
    }
    let (xf, yf) = (mv[0] & 3, mv[1] & 3);
    let at = r.at(xi, yi);
    let s = r.stride;
    // The one or two planes (with offsets) the position averages, as in Table 8-12.
    let (p, q): (&[u8], Option<&[u8]>) = match (xf, yf) {
        (0, 0) => (&r.data[at..], None),
        (2, 0) => (&hp.h.data[at..], None),
        (0, 2) => (&hp.v.data[at..], None),
        (2, 2) => (&hp.c.data[at..], None),
        (1, 0) => (&r.data[at..], Some(&hp.h.data[at..])),
        (3, 0) => (&r.data[at + 1..], Some(&hp.h.data[at..])),
        (0, 1) => (&r.data[at..], Some(&hp.v.data[at..])),
        (0, 3) => (&r.data[at + s..], Some(&hp.v.data[at..])),
        (2, 1) => (&hp.h.data[at..], Some(&hp.c.data[at..])),
        (2, 3) => (&hp.h.data[at + s..], Some(&hp.c.data[at..])),
        (1, 2) => (&hp.v.data[at..], Some(&hp.c.data[at..])),
        (3, 2) => (&hp.v.data[at + 1..], Some(&hp.c.data[at..])),
        (1, 1) => (&hp.h.data[at..], Some(&hp.v.data[at..])),
        (3, 1) => (&hp.h.data[at..], Some(&hp.v.data[at + 1..])),
        (1, 3) => (&hp.h.data[at + s..], Some(&hp.v.data[at..])),
        _ => (&hp.h.data[at + s..], Some(&hp.v.data[at + 1..])),
    };
    for (row, o) in out.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let a: &[u8; 16] = p[row * s..row * s + 16].try_into().unwrap();
        match q {
            None => o.copy_from_slice(a),
            Some(q) => {
                let b: &[u8; 16] = q[row * s..row * s + 16].try_into().unwrap();
                for i in 0..16 {
                    o[i] = ((u16::from(a[i]) + u16::from(b[i]) + 1) >> 1) as u8;
                }
            }
        }
    }
    true
}

/// SAD of a 16x16 block against `b` (stride `sb`), `a` having stride `sa`.
#[inline]
pub fn sad16(a: &[u8], sa: usize, b: &[u8], sb: usize) -> u32 {
    let mut sum = 0u32;
    for y in 0..16 {
        let ra: &[u8; 16] = a[y * sa..y * sa + 16].try_into().unwrap();
        let rb: &[u8; 16] = b[y * sb..y * sb + 16].try_into().unwrap();
        let mut s = 0u16;
        for i in 0..16 {
            s += u16::from(ra[i].abs_diff(rb[i]));
        }
        sum += u32::from(s);
    }
    sum
}

/// SAD of a 16x16 block against `b` until it exceeds `limit`, checked every four rows.
#[inline]
pub fn sad16_limit(a: &[u8], sa: usize, b: &[u8], sb: usize, limit: u32) -> u32 {
    let mut sum = 0u32;
    for q in 0..4 {
        for y in q * 4..q * 4 + 4 {
            let ra: &[u8; 16] = a[y * sa..y * sa + 16].try_into().unwrap();
            let rb: &[u8; 16] = b[y * sb..y * sb + 16].try_into().unwrap();
            let mut s = 0u16;
            for i in 0..16 {
                s += u16::from(ra[i].abs_diff(rb[i]));
            }
            sum += u32::from(s);
        }
        if sum > limit {
            return sum;
        }
    }
    sum
}

/// SATD of a 16x16 block of `a` (stride `sa`) against `b` (stride `sb`): the sum over its
/// 4x4 blocks of [`satd4`](crate::transform::satd4).
pub fn satd16(a: &[u8], sa: usize, b: &[u8], sb: usize) -> u32 {
    satd_rows::<16>(a, sa, b, sb)
}

/// SATD of an 8x8 block.
#[cfg(test)]
pub fn satd8(a: &[u8], sa: usize, b: &[u8], sb: usize) -> u32 {
    satd_rows::<8>(a, sa, b, sb)
}

/// Four rows at a time: the vertical Hadamard lane by lane, then the horizontal one per group
/// of four lanes, where |x + y| + |x - y| = 2 max(|x|, |y|) halves the work.
#[inline(always)]
fn satd_rows<const W: usize>(a: &[u8], sa: usize, b: &[u8], sb: usize) -> u32 {
    let mut sum = 0u32;
    for band in 0..W / 4 {
        let mut d = [[0i16; W]; 4];
        for (r, row) in d.iter_mut().enumerate() {
            let y = band * 4 + r;
            let ra: &[u8; W] = a[y * sa..y * sa + W].try_into().unwrap();
            let rb: &[u8; W] = b[y * sb..y * sb + W].try_into().unwrap();
            for i in 0..W {
                row[i] = i16::from(ra[i]) - i16::from(rb[i]);
            }
        }
        let mut v = [[0i16; W]; 4];
        for i in 0..W {
            let s01 = d[0][i] + d[1][i];
            let d01 = d[0][i] - d[1][i];
            let s23 = d[2][i] + d[3][i];
            let d23 = d[2][i] - d[3][i];
            v[0][i] = s01 + s23;
            v[1][i] = s01 - s23;
            v[2][i] = d01 - d23;
            v[3][i] = d01 + d23;
        }
        for row in &v {
            for g in 0..W / 4 {
                let x = &row[g * 4..g * 4 + 4];
                let p = x[0] + x[1];
                let q = x[2] + x[3];
                let m = x[0] - x[1];
                let n = x[2] - x[3];
                sum += u32::from(p.unsigned_abs().max(q.unsigned_abs()))
                    + u32::from(m.unsigned_abs().max(n.unsigned_abs()));
            }
        }
    }
    sum
}

/// SAD of an 8x8 block.
#[inline]
pub fn sad8(a: &[u8], sa: usize, b: &[u8], sb: usize) -> u32 {
    let mut sum = 0u32;
    for y in 0..8 {
        let ra: &[u8; 8] = a[y * sa..y * sa + 8].try_into().unwrap();
        let rb: &[u8; 8] = b[y * sb..y * sb + 8].try_into().unwrap();
        for i in 0..8 {
            sum += u32::from(ra[i].abs_diff(rb[i]));
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::tests::Rng;

    /// The spec's sample-by-sample derivation (8.4.2.2.1), straight from its equations with
    /// clamped coordinates, as the reference for [`mc_luma`].
    fn reference(r: &Plane, x: isize, y: isize, mv: [i32; 2]) -> [u8; 256] {
        let g = |px: isize, py: isize| i32::from(r.clamped(px, py));
        let b1 = |px: isize, py: isize| {
            g(px - 2, py) - 5 * g(px - 1, py) + 20 * g(px, py) + 20 * g(px + 1, py)
                - 5 * g(px + 2, py)
                + g(px + 3, py)
        };
        let h1 = |px: isize, py: isize| {
            g(px, py - 2) - 5 * g(px, py - 1) + 20 * g(px, py) + 20 * g(px, py + 1)
                - 5 * g(px, py + 2)
                + g(px, py + 3)
        };
        let c = |v: i32| v.clamp(0, 255);
        let b = |px, py| c((b1(px, py) + 16) >> 5);
        let h = |px, py| c((h1(px, py) + 16) >> 5);
        let j = |px: isize, py: isize| {
            let j1 = b1(px, py - 2) - 5 * b1(px, py - 1) + 20 * b1(px, py) + 20 * b1(px, py + 1)
                - 5 * b1(px, py + 2)
                + b1(px, py + 3);
            c((j1 + 512) >> 10)
        };
        let mut out = [0u8; 256];
        for by in 0..16 {
            for bx in 0..16 {
                let px = x + bx + (mv[0] >> 2) as isize;
                let py = y + by + (mv[1] >> 2) as isize;
                let a2 = |p: i32, q: i32| (p + q + 1) >> 1;
                let v = match (mv[0] & 3, mv[1] & 3) {
                    (0, 0) => g(px, py),
                    (0, 1) => a2(g(px, py), h(px, py)),
                    (0, 2) => h(px, py),
                    (0, 3) => a2(g(px, py + 1), h(px, py)),
                    (1, 0) => a2(g(px, py), b(px, py)),
                    (1, 1) => a2(b(px, py), h(px, py)),
                    (1, 2) => a2(h(px, py), j(px, py)),
                    (1, 3) => a2(h(px, py), b(px, py + 1)),
                    (2, 0) => b(px, py),
                    (2, 1) => a2(b(px, py), j(px, py)),
                    (2, 2) => j(px, py),
                    (2, 3) => a2(j(px, py), b(px, py + 1)),
                    (3, 0) => a2(b(px, py), g(px + 1, py)),
                    (3, 1) => a2(b(px, py), h(px + 1, py)),
                    (3, 2) => a2(j(px, py), h(px + 1, py)),
                    _ => a2(b(px, py + 1), h(px + 1, py)),
                };
                out[(by * 16 + bx) as usize] = v as u8;
            }
        }
        out
    }

    #[test]
    fn luma_interpolation_matches_the_equations() {
        let mut rng = Rng(77);
        let mut p = Plane::new(64, 48, 48);
        for v in p.data.iter_mut() {
            *v = rng.next() as u8;
        }
        p.extend();
        for _ in 0..400 {
            let x = rng.below(64) as isize - 8;
            let y = rng.below(48) as isize - 8;
            let mv = [rng.below(1200) as i32 - 600, rng.below(1200) as i32 - 600];
            let mut out = [0u8; 256];
            mc_luma(&p, x, y, mv, 16, 16, &mut out);
            assert_eq!(out, reference(&p, x, y, mv), "at ({x}, {y}) mv {mv:?}");
        }
    }

    #[test]
    fn half_planes_match_the_direct_interpolation() {
        let mut rng = Rng(99);
        let mut p = Plane::new(64, 48, 48);
        for v in p.data.iter_mut() {
            *v = rng.next() as u8;
        }
        p.extend();
        let mut hp = HalfPlanes::new(&p);
        let rows = p.height + 2 * p.pad;
        // In two bands, as the slices compute them.
        let split = 37 * p.stride;
        let (h0, h1) = hp.h.data.split_at_mut(split);
        let (v0, v1) = hp.v.data.split_at_mut(split);
        let (c0, c1) = hp.c.data.split_at_mut(split);
        half_rows(&p, h0, v0, c0, 0, 37);
        half_rows(&p, h1, v1, c1, 37, rows);
        let mut checked = 0;
        for _ in 0..3000 {
            let x = rng.below(140) as isize - 70;
            let y = rng.below(130) as isize - 65;
            let mv = [rng.below(64) as i32 - 32, rng.below(64) as i32 - 32];
            let mut a = [0u8; 256];
            let mut b = [0u8; 256];
            if mc_luma_planes(&p, &hp, x, y, mv, &mut a) {
                mc_luma(&p, x, y, mv, 16, 16, &mut b);
                assert_eq!(a, b, "at ({x}, {y}) mv {mv:?}");
                checked += 1;
            }
        }
        assert!(checked > 500);
    }

    #[test]
    fn sad_and_satd() {
        let a = [10u8; 256];
        let mut b = [10u8; 256];
        b[17] = 14;
        assert_eq!(sad16(&a, 16, &b, 16), 4);
        assert_eq!(satd16(&a, 16, &a, 16), 0);
        // Against the 4x4 reference on random blocks.
        let mut rng = Rng(5);
        for _ in 0..200 {
            let x: Vec<u8> = (0..256).map(|_| rng.next() as u8).collect();
            let y: Vec<u8> = (0..256).map(|_| rng.next() as u8).collect();
            let mut want = 0;
            for by in 0..4 {
                for bx in 0..4 {
                    let d: [i32; 16] = core::array::from_fn(|k| {
                        let at = (by * 4 + k / 4) * 16 + bx * 4 + k % 4;
                        i32::from(x[at]) - i32::from(y[at])
                    });
                    want += crate::transform::satd4(&d);
                }
            }
            assert_eq!(satd16(&x, 16, &y, 16), want);
            let mut want8 = 0;
            for by in 0..2 {
                for bx in 0..2 {
                    let d: [i32; 16] = core::array::from_fn(|k| {
                        let at = (by * 4 + k / 4) * 16 + bx * 4 + k % 4;
                        i32::from(x[at]) - i32::from(y[at])
                    });
                    want8 += crate::transform::satd4(&d);
                }
            }
            assert_eq!(satd8(&x, 16, &y, 16), want8);
        }
    }
}
