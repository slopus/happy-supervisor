//! PVQ codeword enumeration (RFC 6716 §4.3.4.2), as in libopus `cwrs.c`.

#[cfg(feature = "decoder")]
use crate::range::RangeDecoder;
use crate::range::RangeEncoder;
use crate::tables::PVQ_U_DATA;

const ROW: [usize; 15] = [
    0, 176, 351, 525, 698, 870, 1041, 1131, 1178, 1207, 1226, 1240, 1248, 1254, 1257,
];

#[inline]
fn row(n: usize, k: usize) -> u32 {
    PVQ_U_DATA[ROW[n] + k]
}

/// U(n, k): the number of sign-less codewords, from the table.
#[inline]
fn u(n: usize, k: usize) -> u32 {
    row(n.min(k), n.max(k))
}

/// V(n, k): the number of codewords of `k` pulses in `n` dimensions.
#[inline]
fn v(n: usize, k: usize) -> u32 {
    u(n, k).wrapping_add(u(n, k + 1))
}

fn icwrs(n: usize, y: &[i32]) -> u32 {
    debug_assert!(n >= 2);
    let mut j = n - 1;
    let mut i = (y[j] < 0) as u32;
    let mut k = y[j].unsigned_abs() as usize;
    loop {
        j -= 1;
        i = i.wrapping_add(u(n - j, k));
        k += y[j].unsigned_abs() as usize;
        if y[j] < 0 {
            i = i.wrapping_add(u(n - j, k + 1));
        }
        if j == 0 {
            break;
        }
    }
    i
}

/// Encodes the pulse vector `y` of `k` pulses.
pub fn encode_pulses(y: &[i32], n: usize, k: usize, enc: &mut RangeEncoder) {
    debug_assert!(k > 0);
    enc.uint(icwrs(n, y), v(n, k));
}

#[cfg(feature = "decoder")]
fn cwrsi(mut n: usize, mut k: usize, mut i: u32, y: &mut [i32]) -> f32 {
    let mut yy = 0f32;
    let mut at = 0;
    while n > 2 {
        let mut p;
        let s: i32;
        let k0 = k;
        if k >= n {
            p = row(n, k + 1);
            s = -((i >= p) as i32);
            i -= p & s as u32;
            let q = row(n, n);
            if q > i {
                k = n;
                loop {
                    k -= 1;
                    p = row(k, n);
                    if p <= i {
                        break;
                    }
                }
            } else {
                p = row(n, k);
                while p > i {
                    k -= 1;
                    p = row(n, k);
                }
            }
            i -= p;
        } else {
            p = row(k, n);
            let q = row(k + 1, n);
            if p <= i && i < q {
                i -= p;
                y[at] = 0;
                at += 1;
                n -= 1;
                continue;
            }
            s = -((i >= q) as i32);
            i -= q & s as u32;
            loop {
                k -= 1;
                p = row(k, n);
                if p <= i {
                    break;
                }
            }
            i -= p;
        }
        let val = (k0 as i32 - k as i32 + s) ^ s;
        y[at] = val;
        at += 1;
        yy += (val * val) as f32;
        n -= 1;
    }
    // n == 2
    let p = 2 * k as u32 + 1;
    let s = -((i >= p) as i32);
    i -= p & s as u32;
    let k0 = k;
    k = ((i + 1) >> 1) as usize;
    if k != 0 {
        i -= 2 * k as u32 - 1;
    }
    let val = (k0 as i32 - k as i32 + s) ^ s;
    y[at] = val;
    yy += (val * val) as f32;
    // n == 1
    let s = -(i as i32);
    let val = (k as i32 + s) ^ s;
    y[at + 1] = val;
    yy += (val * val) as f32;
    yy
}

/// Decodes `k` pulses in `n` dimensions into `y`, returning their energy.
#[cfg(feature = "decoder")]
pub fn decode_pulses(y: &mut [i32], n: usize, k: usize, dec: &mut RangeDecoder<'_>) -> f32 {
    let i = dec.uint(v(n, k));
    cwrsi(n, k, i, y)
}

#[cfg(all(test, feature = "decoder"))]
mod tests {
    use super::*;

    #[test]
    fn every_small_codeword_round_trips() {
        for n in 2..=8usize {
            for k in 1..=6usize {
                let total = v(n, k);
                for idx in 0..total.min(3000) {
                    let mut y = vec![0; n];
                    let yy = cwrsi(n, k, idx, &mut y);
                    assert_eq!(y.iter().map(|v| v.abs()).sum::<i32>() as usize, k);
                    assert_eq!(yy, y.iter().map(|v| (v * v) as f32).sum::<f32>());
                    assert_eq!(icwrs(n, &y), idx);
                }
            }
        }
        assert_eq!(v(2, 2), 8);
        assert_eq!(v(4, 4), 192);
    }
}
