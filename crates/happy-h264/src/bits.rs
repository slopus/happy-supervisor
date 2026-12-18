//! Bit-level writing: the RBSP bit writer with Exp-Golomb codes (7.2, 9.1) and Annex B framing
//! with emulation prevention (7.4.1).

/// Writes bits most significant first into a byte vector.
#[derive(Default, Clone)]
pub struct BitWriter {
    buf: Vec<u8>,
    /// Pending bits, right-aligned: the low `n` bits of `acc`.
    acc: u64,
    n: u32,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            acc: 0,
            n: 0,
        }
    }

    /// Writes the low `len` bits of `value` (`len` up to 32).
    #[inline]
    pub fn put(&mut self, len: u32, value: u32) {
        debug_assert!(len <= 32);
        debug_assert!(len == 32 || value >> len == 0);
        if len == 0 {
            return;
        }
        self.acc = (self.acc << len) | u64::from(value);
        self.n += len;
        if self.n >= 32 {
            self.n -= 32;
            let word = (self.acc >> self.n) as u32;
            self.buf.extend_from_slice(&word.to_be_bytes());
            self.acc &= (1u64 << self.n) - 1;
        }
    }

    #[inline]
    pub fn flag(&mut self, bit: bool) {
        self.put(1, u32::from(bit));
    }

    /// `ue(v)`: unsigned Exp-Golomb.
    #[inline]
    pub fn ue(&mut self, value: u32) {
        let v = u64::from(value) + 1;
        let bits = 64 - v.leading_zeros();
        let len = 2 * bits - 1;
        if len <= 32 {
            self.put(len, v as u32);
        } else {
            self.put(bits - 1, 0);
            self.put(1, 1);
            self.put(bits - 1, (v & ((1u64 << (bits - 1)) - 1)) as u32);
        }
    }

    /// `se(v)`: signed Exp-Golomb.
    #[inline]
    pub fn se(&mut self, value: i32) {
        self.ue(se_code(value));
    }

    /// Bits written so far.
    #[inline]
    pub fn bit_len(&self) -> usize {
        self.buf.len() * 8 + self.n as usize
    }

    /// `rbsp_trailing_bits()`: a one, then zeros to the byte boundary.
    pub fn trailing(&mut self) {
        self.flag(true);
        let pad = (8 - self.n % 8) % 8;
        self.put(pad, 0);
    }

    /// The bytes written; the writer must be byte aligned.
    pub fn finish(mut self) -> Vec<u8> {
        assert!(self.n.is_multiple_of(8), "an RBSP ends byte aligned");
        while self.n > 0 {
            self.n -= 8;
            self.buf.push((self.acc >> self.n) as u8);
        }
        self.buf
    }
}

/// The `codeNum` of `se(v)` for `value` (Table 9-3).
#[inline]
pub fn se_code(value: i32) -> u32 {
    if value > 0 {
        (value as u32) * 2 - 1
    } else {
        value.unsigned_abs() * 2
    }
}

/// The length in bits of `ue(v)` for `value`.
#[inline]
pub fn ue_len(value: u32) -> u32 {
    let v = u64::from(value) + 1;
    2 * (64 - v.leading_zeros()) - 1
}

/// The length in bits of `se(v)` for `value`.
#[inline]
pub fn se_len(value: i32) -> u32 {
    ue_len(se_code(value))
}

/// NAL unit types this encoder writes (Table 7-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NalType {
    Slice = 1,
    Idr = 5,
    Sps = 7,
    Pps = 8,
}

/// Appends one Annex B NAL unit: a four-byte start code, the header, and `rbsp` with
/// `emulation_prevention_three_byte`s inserted (7.4.1).
pub fn write_nal(out: &mut Vec<u8>, ref_idc: u8, kind: NalType, rbsp: &[u8]) {
    out.reserve(rbsp.len() + rbsp.len() / 64 + 8);
    out.extend_from_slice(&[0, 0, 0, 1, (ref_idc << 5) | kind as u8]);
    let mut zeros = 0;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(3);
            zeros = 0;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    // An RBSP ending in a zero byte (cabac_zero_words only) would need a trailing 0x03; ours end
    // in rbsp_stop_one_bit, so the last byte is never zero.
    debug_assert!(rbsp.last().is_none_or(|&b| b != 0));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A reader of what [`BitWriter`] writes, for the tests.
    pub struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> BitReader<'a> {
        pub fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }

        pub fn bit(&mut self) -> u32 {
            let byte = self.data[self.pos / 8];
            let bit = (byte >> (7 - self.pos % 8)) & 1;
            self.pos += 1;
            u32::from(bit)
        }

        pub fn bits(&mut self, n: u32) -> u32 {
            (0..n).fold(0, |acc, _| (acc << 1) | self.bit())
        }

        pub fn ue(&mut self) -> u32 {
            let mut zeros = 0;
            while self.bit() == 0 {
                zeros += 1;
                assert!(zeros < 32, "ue(v) longer than 32 bits");
            }
            ((1u64 << zeros) - 1 + u64::from(self.bits(zeros))) as u32
        }

        pub fn se(&mut self) -> i32 {
            let k = self.ue();
            if k % 2 == 1 {
                k.div_ceil(2) as i32
            } else {
                -((k / 2) as i32)
            }
        }

        pub fn pos(&self) -> usize {
            self.pos
        }
    }

    /// Removes emulation prevention bytes.
    pub fn unescape(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut zeros = 0;
        for &b in data {
            if zeros >= 2 && b == 3 {
                zeros = 0;
                continue;
            }
            out.push(b);
            zeros = if b == 0 { zeros + 1 } else { 0 };
        }
        out
    }

    /// A deterministic xorshift generator for the randomized tests.
    pub struct Rng(pub u64);

    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        pub fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Item {
        Bits(u32, u32),
        Ue(u32),
        Se(i32),
    }

    #[test]
    fn exp_golomb_known_codes() {
        let mut w = BitWriter::new();
        w.ue(0); // 1
        w.ue(1); // 010
        w.ue(2); // 011
        w.ue(3); // 00100
        w.se(-1); // 011
        w.se(2); // 00100
        w.trailing();
        // 1010 0110 0100 0110 0100 1000 = 1 010 011 00100 011 00100 1 + pad
        assert_eq!(w.finish(), vec![0b1010_0110, 0b0100_0110, 0b0100_1000]);
        assert_eq!(ue_len(0), 1);
        assert_eq!(ue_len(6), 5);
        assert_eq!(ue_len(7), 7);
        assert_eq!(se_len(-3), 5);
        assert_eq!(ue_len(u32::MAX - 1), 63);
    }

    #[test]
    fn random_sequences_round_trip() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..2000 {
            let count = rng.below(200) as usize;
            let mut items = Vec::with_capacity(count);
            let mut w = BitWriter::new();
            for _ in 0..count {
                let item = match rng.below(3) {
                    0 => {
                        let len = rng.below(33) as u32;
                        let v = if len == 0 {
                            0
                        } else {
                            (rng.next() as u32) >> (32 - len)
                        };
                        Item::Bits(len, v)
                    }
                    1 => Item::Ue((rng.next() as u32) >> rng.below(32)),
                    _ => Item::Se(((rng.next() as i32) >> rng.below(32)).max(-(1 << 30))),
                };
                match item {
                    Item::Bits(len, v) => w.put(len, v),
                    Item::Ue(v) => w.ue(v),
                    Item::Se(v) => w.se(v),
                }
                items.push(item);
            }
            let len = w.bit_len();
            w.trailing();
            let rbsp = w.finish();
            let mut nal = Vec::new();
            write_nal(&mut nal, 3, NalType::Slice, &rbsp);
            // No start code emulation inside the payload.
            for win in nal[5..].windows(3) {
                assert!(
                    !(win[0] == 0 && win[1] == 0 && win[2] <= 2),
                    "emulated start code"
                );
            }
            assert_eq!(unescape(&nal[5..]), rbsp);
            let mut r = BitReader::new(&rbsp);
            for item in items {
                match item {
                    Item::Bits(l, v) => assert_eq!(r.bits(l), v),
                    Item::Ue(v) => assert_eq!(r.ue(), v),
                    Item::Se(v) => assert_eq!(r.se(), v),
                }
            }
            assert_eq!(r.pos(), len);
            assert_eq!(r.bit(), 1, "rbsp_stop_one_bit");
        }
    }

    #[test]
    fn escapes_every_dangerous_pattern() {
        let rbsp = [0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 4, 0x80];
        let mut nal = Vec::new();
        write_nal(&mut nal, 0, NalType::Slice, &rbsp);
        assert_eq!(
            &nal[5..],
            &[
                0, 0, 3, 0, 0, 3, 0, 1, 0, 0, 3, 2, 0, 0, 3, 3, 0, 0, 4, 0x80
            ]
        );
    }
}
