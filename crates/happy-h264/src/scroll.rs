//! Scroll and move detection: the dominant vertical or horizontal shift of the damaged region
//! between the previous source frame and this one, from row and column hashes. The motion
//! search starts from it, so scrolled text costs motion vectors instead of residual.

const PRIME: u64 = 0x0000_0100_0000_01b3;
const SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// The hash of `row`, and whether it is flat (one value throughout), which matches anywhere.
/// Four interleaved lanes keep the multiplications independent.
fn row_hash(row: &[u8]) -> (u64, bool) {
    let mut h = [SEED, SEED ^ 1, SEED ^ 2, SEED ^ 3];
    let splat = u64::from_ne_bytes([row[0]; 8]);
    let mut same = 0u64;
    let mut chunks = row.chunks_exact(32);
    for c in &mut chunks {
        for (k, lane) in h.iter_mut().enumerate() {
            let v = u64::from_ne_bytes(c[k * 8..k * 8 + 8].try_into().unwrap());
            same |= v ^ splat;
            *lane = (*lane ^ v).wrapping_mul(PRIME);
        }
    }
    let mut tail = SEED;
    for &b in chunks.remainder() {
        same |= u64::from(b ^ row[0]);
        tail = (tail ^ u64::from(b)).wrapping_mul(PRIME);
    }
    let hash = h.iter().fold(tail, |acc, &x| (acc ^ x).wrapping_mul(PRIME));
    (hash, same == 0)
}

/// What the lines agree on.
enum Vote {
    /// A shift `d`: current line `i` shows previous line `i + d`.
    Shift(i32),
    /// Lines match previous ones, but not as one shift (or not shifted).
    Still,
    /// Few lines match anything: camera-like content that does not move as a whole.
    Unmatched,
}

/// The shift most lines agree on. `cur` and `prev` are the lines' hashes with flatness.
fn vote(cur: &[(u64, bool)], prev: &[(u64, bool)], max_shift: usize) -> Vote {
    let mut sorted: Vec<(u64, u32)> = prev
        .iter()
        .enumerate()
        .filter(|(_, (_, flat))| !flat)
        .map(|(i, &(h, _))| (h, i as u32))
        .collect();
    sorted.sort_unstable();
    let mut votes = vec![0u32; 2 * max_shift + 1];
    let mut lines = 0;
    let mut matched = 0;
    for (i, &(h, flat)) in cur.iter().enumerate() {
        if flat {
            continue;
        }
        lines += 1;
        let start = sorted.partition_point(|&(x, _)| x < h);
        matched += u32::from(sorted.get(start).is_some_and(|&(x, _)| x == h));
        for &(x, j) in sorted[start..].iter().take(8) {
            if x != h {
                break;
            }
            let d = j as isize - i as isize;
            if d.unsigned_abs() <= max_shift {
                votes[(d + max_shift as isize) as usize] += 1;
            }
        }
    }
    if matched * 10 < lines || lines == 0 {
        return Vote::Unmatched;
    }
    let (best, &count) = votes
        .iter()
        .enumerate()
        .max_by_key(|&(i, &v)| (v, usize::MAX - i))
        .unwrap();
    let d = best as i32 - max_shift as i32;
    let still = votes[max_shift];
    if d != 0 && count >= 4 && count * 4 >= lines && count > still {
        Vote::Shift(d)
    } else {
        Vote::Still
    }
}

/// A plane region: luma samples with a stride.
#[derive(Clone, Copy)]
pub struct Luma<'a> {
    pub data: &'a [u8],
    pub stride: usize,
    pub width: usize,
    pub height: usize,
}

/// The shift of the region `x0..x1` x `y0..y1` (samples) from `prev` to `cur`, as a motion
/// vector in whole samples: vertical first, then horizontal.
pub fn detect(
    cur: Luma,
    prev: Luma,
    (x0, x1, y0, y1): (usize, usize, usize, usize),
    max_shift: usize,
) -> Option<[i32; 2]> {
    if x1 - x0 < 16 || y1 - y0 < 16 {
        return None;
    }
    // Vertical: rows of the region against rows of the previous frame around it.
    let py0 = y0.saturating_sub(max_shift);
    let py1 = (y1 + max_shift).min(prev.height);
    let rows = |l: Luma, a: usize, b: usize| -> Vec<(u64, bool)> {
        (a..b)
            .map(|y| row_hash(&l.data[y * l.stride + x0..y * l.stride + x1]))
            .collect()
    };
    let cur_rows = rows(cur, y0, y1);
    let prev_rows = rows(prev, py0, py1);
    // Shifts are relative to the current line, so offset the previous lines' indices.
    if let Vote::Shift(d) = vote_offset(&cur_rows, &prev_rows, y0 - py0, max_shift) {
        return Some([0, d]);
    }
    // Horizontal: columns of every other row, hashed with shifts and adds (h * 33 + v), which
    // vectorise across the row.
    let px0 = x0.saturating_sub(max_shift);
    let px1 = (x1 + max_shift).min(prev.width);
    let cols = |l: Luma, a: usize, b: usize| -> Vec<(u64, bool)> {
        let mut h = vec![5381u32; b - a];
        let mut lo = vec![255u8; b - a];
        let mut hi = vec![0u8; b - a];
        for y in (y0..y1).step_by(2) {
            let row = &l.data[y * l.stride + a..y * l.stride + b];
            for i in 0..row.len() {
                h[i] = (h[i] << 5)
                    .wrapping_add(h[i])
                    .wrapping_add(u32::from(row[i]));
                lo[i] = lo[i].min(row[i]);
                hi[i] = hi[i].max(row[i]);
            }
        }
        h.into_iter()
            .zip(lo.into_iter().zip(hi))
            .map(|(h, (lo, hi))| (u64::from(h), lo == hi))
            .collect()
    };
    let cur_cols = cols(cur, x0, x1);
    let prev_cols = cols(prev, px0, px1);
    match vote_offset(&cur_cols, &prev_cols, x0 - px0, max_shift) {
        Vote::Shift(d) => Some([d, 0]),
        _ => None,
    }
}

/// [`vote`] where `prev` starts `offset` lines before `cur`.
fn vote_offset(cur: &[(u64, bool)], prev: &[(u64, bool)], offset: usize, max_shift: usize) -> Vote {
    // Pad `cur` with flat lines at the front so both index the same way.
    let mut aligned = vec![(0u64, true); offset];
    aligned.extend_from_slice(cur);
    vote(&aligned, prev, max_shift)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::tests::Rng;

    fn text_page(w: usize, h: usize, seed: u64) -> Vec<u8> {
        let mut rng = Rng(seed);
        let mut p = vec![255u8; w * h];
        for line in 0..h / 12 {
            for x in 0..w {
                for y in 2..10 {
                    if rng.below(5) == 0 {
                        p[(line * 12 + y) * w + x] = 0;
                    }
                }
            }
        }
        p
    }

    #[test]
    fn finds_a_vertical_scroll() {
        let (w, h) = (320, 480);
        let page = text_page(w, h + 100, 5);
        let prev = &page[..w * h];
        let cur = &page[37 * w..37 * w + w * h];
        // The content moved up by 37 rows: line i now shows previous line i + 37.
        assert_eq!(
            detect(luma(cur, w, h), luma(prev, w, h), (0, w, 0, h), 128),
            Some([0, 37])
        );
        assert_eq!(
            detect(luma(prev, w, h), luma(prev, w, h), (0, w, 0, h), 128),
            None
        );
    }

    #[test]
    fn finds_a_horizontal_move() {
        let (w, h) = (320, 160);
        let page = text_page(w + 64, h, 9);
        let mut prev = vec![0u8; w * h];
        let mut cur = vec![0u8; w * h];
        for y in 0..h {
            prev[y * w..y * w + w].copy_from_slice(&page[y * (w + 64)..y * (w + 64) + w]);
            cur[y * w..y * w + w].copy_from_slice(&page[y * (w + 64) + 20..y * (w + 64) + 20 + w]);
        }
        assert_eq!(
            detect(luma(&cur, w, h), luma(&prev, w, h), (0, w, 0, h), 64),
            Some([20, 0])
        );
    }

    fn luma(data: &[u8], w: usize, h: usize) -> Luma<'_> {
        Luma {
            data,
            stride: w,
            width: w,
            height: h,
        }
    }
}
