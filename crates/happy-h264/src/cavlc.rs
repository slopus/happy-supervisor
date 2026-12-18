//! `residual_block_cavlc()` (7.3.5.3.2, 9.2): coeff_token, the trailing ones' signs, levels,
//! total_zeros and run_before.

use crate::bits::BitWriter;
use crate::tables::{COEFF_TOKEN, RUN_BEFORE, TOTAL_ZEROS, TOTAL_ZEROS_DC};

/// The nC class of Table 9-5 for `nc` (-1 for chroma DC).
#[inline]
fn class(nc: i32) -> usize {
    match nc {
        -1 => 4,
        0 | 1 => 0,
        2 | 3 => 1,
        4..=7 => 2,
        _ => 3,
    }
}

#[inline]
fn code(w: &mut BitWriter, (bits, len): (u16, u8)) {
    debug_assert!(len > 0, "a VLC cell without a code");
    w.put(u32::from(len), u32::from(bits));
}

/// Writes one block of `coeff.len()` coefficients (`maxNumCoeff`: 4, 15 or 16) in scan order,
/// predicted with `nc`, and returns its TotalCoeff. Levels must be within ±2047.
pub fn write_block(w: &mut BitWriter, coeff: &[i32], nc: i32) -> u8 {
    let max = coeff.len();
    // Non-zero coefficients, highest frequency first.
    let mut level = [0i32; 16];
    let mut pos = [0usize; 16];
    let mut total = 0;
    for i in (0..max).rev() {
        if coeff[i] != 0 {
            level[total] = coeff[i];
            pos[total] = i;
            total += 1;
        }
    }
    let mut ones = 0;
    while ones < 3 && ones < total && level[ones].abs() == 1 {
        ones += 1;
    }
    code(w, COEFF_TOKEN[class(nc)][total][ones]);
    if total == 0 {
        return 0;
    }
    for &l in &level[..ones] {
        w.flag(l < 0);
    }

    let mut suffix_length: u32 = u32::from(total > 10 && ones < 3);
    for (n, &value) in level[..total].iter().enumerate().skip(ones) {
        let mut lc = if value > 0 {
            2 * value - 2
        } else {
            -2 * value - 1
        };
        if n == ones && ones < 3 {
            lc -= 2;
        }
        let (prefix, size, suffix) = if suffix_length == 0 {
            if lc < 14 {
                (lc, 0, 0)
            } else if lc < 30 {
                (14, 4, lc - 14)
            } else {
                (15, 12, lc - 30)
            }
        } else if lc < (15 << suffix_length) {
            (
                lc >> suffix_length,
                suffix_length,
                lc & ((1 << suffix_length) - 1),
            )
        } else {
            (15, 12, lc - (15 << suffix_length))
        };
        debug_assert!(
            suffix < 1 << 12,
            "level {value} beyond Baseline's level_prefix"
        );
        // level_prefix zeros, its one, then the suffix.
        w.put(prefix as u32 + 1, 1);
        w.put(size, suffix as u32);
        if suffix_length == 0 {
            suffix_length = 1;
        }
        if value.abs() > (3 << (suffix_length - 1)) && suffix_length < 6 {
            suffix_length += 1;
        }
    }

    let total_zeros = pos[0] + 1 - total;
    if total < max {
        if max == 4 {
            code(w, TOTAL_ZEROS_DC[total][total_zeros]);
        } else {
            code(w, TOTAL_ZEROS[total][total_zeros]);
        }
    }
    let mut zeros_left = total_zeros;
    for i in 0..total - 1 {
        if zeros_left == 0 {
            break;
        }
        let run = pos[i] - pos[i + 1] - 1;
        code(w, RUN_BEFORE[zeros_left.min(7)][run]);
        zeros_left -= run;
    }
    total as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::tests::{BitReader, Rng};

    fn read_vlc<const N: usize>(r: &mut BitReader, table: &[(u16, u8); N]) -> usize {
        let (mut bits, mut len) = (0u16, 0u8);
        loop {
            bits = (bits << 1) | r.bit() as u16;
            len += 1;
            if let Some(i) = table.iter().position(|&c| c == (bits, len)) {
                return i;
            }
            assert!(len <= 16, "no code matches");
        }
    }

    /// A direct transcription of the parsing process (9.2) as the reference reader.
    fn read_block(r: &mut BitReader, nc: i32, max: usize) -> Vec<i32> {
        let cls = class(nc);
        let (mut bits, mut len) = (0u16, 0u8);
        let (total, ones) = 'found: loop {
            bits = (bits << 1) | r.bit() as u16;
            len += 1;
            for (t, row) in COEFF_TOKEN[cls].iter().enumerate() {
                for (o, &c) in row.iter().enumerate() {
                    if c.1 > 0 && c == (bits, len) {
                        break 'found (t, o);
                    }
                }
            }
            assert!(len <= 16);
        };
        let mut coeff = vec![0; max];
        if total == 0 {
            return coeff;
        }
        let mut level = vec![0i32; total];
        let mut suffix_length = u32::from(total > 10 && ones < 3);
        for (i, l) in level.iter_mut().enumerate() {
            if i < ones {
                *l = if r.bit() == 1 { -1 } else { 1 };
                continue;
            }
            let mut prefix = 0;
            while r.bit() == 0 {
                prefix += 1;
            }
            let size = if prefix == 14 && suffix_length == 0 {
                4
            } else if prefix >= 15 {
                prefix - 3
            } else {
                suffix_length
            };
            let mut lc = (prefix.min(15) << suffix_length) as i32;
            if size > 0 {
                lc += r.bits(size) as i32;
            }
            if prefix >= 15 && suffix_length == 0 {
                lc += 15;
            }
            if i == ones && ones < 3 {
                lc += 2;
            }
            *l = if lc % 2 == 0 {
                (lc + 2) >> 1
            } else {
                (-lc - 1) >> 1
            };
            if suffix_length == 0 {
                suffix_length = 1;
            }
            if l.abs() > (3 << (suffix_length - 1)) && suffix_length < 6 {
                suffix_length += 1;
            }
        }
        let mut zeros_left = if total < max {
            if max == 4 {
                read_vlc(r, &TOTAL_ZEROS_DC[total])
            } else {
                read_vlc(r, &TOTAL_ZEROS[total])
            }
        } else {
            0
        };
        let mut runs = vec![0; total];
        for run in runs.iter_mut().take(total - 1) {
            if zeros_left > 0 {
                *run = read_vlc(r, &RUN_BEFORE[zeros_left.min(7)]);
                zeros_left -= *run;
            }
        }
        runs[total - 1] = zeros_left;
        let mut at: isize = -1;
        for i in (0..total).rev() {
            at += runs[i] as isize + 1;
            coeff[at as usize] = level[i];
        }
        coeff
    }

    #[test]
    fn random_blocks_round_trip_through_the_reference_reader() {
        let mut rng = Rng(0xdead_beef);
        for iter in 0..200_000 {
            let max = [4, 15, 16][rng.below(3) as usize];
            let nc = if max == 4 { -1 } else { rng.below(17) as i32 };
            let density = rng.below(17);
            let mut coeff = vec![0i32; max];
            for c in coeff.iter_mut() {
                if rng.below(16) < density {
                    let mag = match rng.below(4) {
                        0 => 1,
                        1 => 1 + rng.below(3) as i32,
                        2 => 1 + rng.below(40) as i32,
                        _ => 1 + rng.below(2047) as i32,
                    };
                    *c = if rng.below(2) == 0 { mag } else { -mag };
                }
            }
            let mut w = BitWriter::new();
            let total = write_block(&mut w, &coeff, nc);
            let len = w.bit_len();
            w.trailing();
            let data = w.finish();
            let mut r = BitReader::new(&data);
            let back = read_block(&mut r, nc, max);
            assert_eq!(back, coeff, "iteration {iter}, nc {nc}");
            assert_eq!(r.pos(), len);
            assert_eq!(
                usize::from(total),
                coeff.iter().filter(|&&c| c != 0).count()
            );
        }
    }
}
