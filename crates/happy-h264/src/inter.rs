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

/// SATD of a `w` x `h` block (multiples of 4) of `a` (stride `sa`) against `b` (stride `sb`).
pub fn satd(a: &[u8], sa: usize, b: &[u8], sb: usize, w: usize, h: usize) -> u32 {
    let mut sum = 0;
    for by in (0..h).step_by(4) {
        for bx in (0..w).step_by(4) {
            let mut d = [0i32; 16];
            for y in 0..4 {
                for x in 0..4 {
                    d[y * 4 + x] = i32::from(a[(by + y) * sa + bx + x])
                        - i32::from(b[(by + y) * sb + bx + x]);
                }
            }
            sum += crate::transform::satd4(&d);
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
    fn sad_and_satd() {
        let a = [10u8; 256];
        let mut b = [10u8; 256];
        b[17] = 14;
        assert_eq!(sad16(&a, 16, &b, 16), 4);
        assert_eq!(satd(&a, 16, &a, 16, 16, 16), 0);
        assert!(satd(&a, 16, &b, 16, 16, 16) > 0);
    }
}
