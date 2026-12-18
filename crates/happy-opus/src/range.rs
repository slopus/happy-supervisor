//! The range coder (RFC 6716 §4.1 and §5.1), as in libopus `entenc.c` and `entdec.c`.
//!
//! Both sides keep the same `nbits_total` and `rng`, so [`RangeEncoder::tell`] and
//! [`RangeDecoder::tell`] agree symbol for symbol, which every bit-allocation decision relies on.

/// Bits per output symbol.
const SYM_BITS: u32 = 8;
/// Bits in the state registers.
const CODE_BITS: u32 = 32;
const SYM_MAX: u32 = (1 << SYM_BITS) - 1;
const CODE_SHIFT: u32 = CODE_BITS - SYM_BITS - 1;
const CODE_TOP: u32 = 1 << (CODE_BITS - 1);
const CODE_BOT: u32 = CODE_TOP >> SYM_BITS;
#[cfg(feature = "decoder")]
const CODE_EXTRA: u32 = (CODE_BITS - 2) % SYM_BITS + 1;
const WINDOW_SIZE: u32 = 32;
/// Bits of an unsigned integer that go through the range coder (the rest are raw).
const UINT_BITS: u32 = 8;
/// Fractional resolution of [`tell_frac`](RangeEncoder::tell_frac): 1/8 bit.
pub const BITRES: i32 = 3;

/// Number of bits needed to hold `v`: 0 for 0, else `floor(log2(v)) + 1`.
#[inline]
pub fn ilog(v: u32) -> i32 {
    (32 - v.leading_zeros()) as i32
}

fn tell_frac(nbits_total: i32, rng: u32) -> u32 {
    const CORRECTION: [u32; 8] = [35733, 38967, 42495, 46340, 50535, 55109, 60097, 65535];
    let nbits = (nbits_total as u32) << BITRES;
    let mut l = ilog(rng);
    let r = rng >> (l - 16);
    let mut b = (r >> 12) - 8;
    b += (r > CORRECTION[b as usize]) as u32;
    l = (l << 3) + b as i32;
    nbits.wrapping_sub(l as u32)
}

/// The range encoder. It writes range-coded symbols from the front of its buffer and raw bits
/// from the back, as the decoder reads them.
#[derive(Clone)]
pub struct RangeEncoder {
    buf: Vec<u8>,
    storage: u32,
    end_offs: u32,
    end_window: u32,
    nend_bits: i32,
    nbits_total: i32,
    offs: u32,
    rng: u32,
    val: u32,
    ext: u32,
    rem: i32,
    error: bool,
}

impl RangeEncoder {
    /// An encoder writing at most `size` bytes.
    pub fn new(size: usize) -> Self {
        RangeEncoder {
            buf: vec![0; size],
            storage: size as u32,
            end_offs: 0,
            end_window: 0,
            nend_bits: 0,
            nbits_total: CODE_BITS as i32 + 1,
            offs: 0,
            rng: CODE_TOP,
            val: 0,
            ext: 0,
            rem: -1,
            error: false,
        }
    }

    fn write_byte(&mut self, value: u32) {
        if self.offs + self.end_offs >= self.storage {
            self.error = true;
            return;
        }
        self.buf[self.offs as usize] = value as u8;
        self.offs += 1;
    }

    fn write_byte_at_end(&mut self, value: u32) {
        if self.offs + self.end_offs >= self.storage {
            self.error = true;
            return;
        }
        self.end_offs += 1;
        self.buf[(self.storage - self.end_offs) as usize] = value as u8;
    }

    fn carry_out(&mut self, c: i32) {
        if c as u32 != SYM_MAX {
            let carry = c >> SYM_BITS;
            if self.rem >= 0 {
                self.write_byte((self.rem + carry) as u32);
            }
            if self.ext > 0 {
                let sym = (SYM_MAX as i32 + carry) as u32 & SYM_MAX;
                while self.ext > 0 {
                    self.write_byte(sym);
                    self.ext -= 1;
                }
            }
            self.rem = c & SYM_MAX as i32;
        } else {
            self.ext += 1;
        }
    }

    #[inline]
    fn normalize(&mut self) {
        while self.rng <= CODE_BOT {
            self.carry_out((self.val >> CODE_SHIFT) as i32);
            self.val = (self.val << SYM_BITS) & (CODE_TOP - 1);
            self.rng <<= SYM_BITS;
            self.nbits_total += SYM_BITS as i32;
        }
    }

    /// Encodes the symbol `[fl, fh)` out of `ft`.
    pub fn encode(&mut self, fl: u32, fh: u32, ft: u32) {
        let r = self.rng / ft;
        if fl > 0 {
            self.val = self.val.wrapping_add(self.rng - r * (ft - fl));
            self.rng = r * (fh - fl);
        } else {
            self.rng -= r * (ft - fh);
        }
        self.normalize();
    }

    /// Encodes the symbol `[fl, fh)` out of `1 << bits`.
    pub fn encode_bin(&mut self, fl: u32, fh: u32, bits: u32) {
        let r = self.rng >> bits;
        if fl > 0 {
            self.val = self.val.wrapping_add(self.rng - r * ((1 << bits) - fl));
            self.rng = r * (fh - fl);
        } else {
            self.rng -= r * ((1 << bits) - fh);
        }
        self.normalize();
    }

    /// Encodes a bit whose probability of being one is `1 / (1 << logp)`.
    pub fn bit_logp(&mut self, val: bool, logp: u32) {
        let mut r = self.rng;
        let l = self.val;
        let s = r >> logp;
        r -= s;
        if val {
            self.val = l.wrapping_add(r);
        }
        self.rng = if val { s } else { r };
        self.normalize();
    }

    /// Encodes symbol `s` of an inverse CDF table with `1 << ftb` total.
    pub fn icdf(&mut self, s: usize, icdf: &[u8], ftb: u32) {
        let r = self.rng >> ftb;
        if s > 0 {
            self.val = self.val.wrapping_add(self.rng - r * icdf[s - 1] as u32);
            self.rng = r * (icdf[s - 1] as u32 - icdf[s] as u32);
        } else {
            self.rng -= r * icdf[s] as u32;
        }
        self.normalize();
    }

    /// Encodes `fl` uniformly in `[0, ft)`.
    pub fn uint(&mut self, fl: u32, ft: u32) {
        debug_assert!(ft > 1);
        let ft = ft - 1;
        let mut ftb = ilog(ft) as u32;
        if ftb > UINT_BITS {
            ftb -= UINT_BITS;
            let ft1 = (ft >> ftb) + 1;
            let fl1 = fl >> ftb;
            self.encode(fl1, fl1 + 1, ft1);
            self.bits(fl & ((1 << ftb) - 1), ftb);
        } else {
            self.encode(fl, fl + 1, ft + 1);
        }
    }

    /// Writes `bits` raw bits at the end of the buffer.
    pub fn bits(&mut self, fl: u32, bits: u32) {
        debug_assert!(bits > 0);
        let mut window = self.end_window;
        let mut used = self.nend_bits;
        if used as u32 + bits > WINDOW_SIZE {
            loop {
                self.write_byte_at_end(window & SYM_MAX);
                window >>= SYM_BITS;
                used -= SYM_BITS as i32;
                if used < SYM_BITS as i32 {
                    break;
                }
            }
        }
        window |= fl << used;
        used += bits as i32;
        self.end_window = window;
        self.nend_bits = used;
        self.nbits_total += bits as i32;
    }

    /// Shrinks the buffer to `size` bytes, moving the raw bits written at the end.
    pub fn shrink(&mut self, size: u32) {
        debug_assert!(self.offs + self.end_offs <= size);
        let end = self.end_offs as usize;
        let from = (self.storage - self.end_offs) as usize;
        let to = size as usize - end;
        self.buf.copy_within(from..from + end, to);
        self.storage = size;
        self.buf.truncate(size as usize);
    }

    /// Flushes the coder. The output is then [`buffer`](Self::buffer).
    pub fn done(&mut self) {
        let mut l = CODE_BITS as i32 - ilog(self.rng);
        let mut msk = (CODE_TOP - 1) >> l;
        let mut end = self.val.wrapping_add(msk) & !msk;
        if (end | msk) >= self.val.wrapping_add(self.rng) {
            l += 1;
            msk >>= 1;
            end = self.val.wrapping_add(msk) & !msk;
        }
        while l > 0 {
            self.carry_out((end >> CODE_SHIFT) as i32);
            end = (end << SYM_BITS) & (CODE_TOP - 1);
            l -= SYM_BITS as i32;
        }
        if self.rem >= 0 || self.ext > 0 {
            self.carry_out(0);
        }
        let mut window = self.end_window;
        let mut used = self.nend_bits;
        while used >= SYM_BITS as i32 {
            self.write_byte_at_end(window & SYM_MAX);
            window >>= SYM_BITS;
            used -= SYM_BITS as i32;
        }
        if !self.error {
            let start = self.offs as usize;
            let stop = (self.storage - self.end_offs) as usize;
            self.buf[start..stop].fill(0);
            if used > 0 {
                if self.end_offs >= self.storage {
                    self.error = true;
                } else {
                    let l = -l;
                    if self.offs + self.end_offs >= self.storage && l < used {
                        window &= (1 << l) - 1;
                        self.error = true;
                    }
                    let at = (self.storage - self.end_offs - 1) as usize;
                    self.buf[at] |= window as u8;
                }
            }
        }
    }

    /// Bits used so far, rounded up.
    #[inline]
    pub fn tell(&self) -> i32 {
        self.nbits_total - ilog(self.rng)
    }

    /// Bits used so far in 1/8 bits, rounded up.
    #[inline]
    pub fn tell_frac(&self) -> u32 {
        tell_frac(self.nbits_total, self.rng)
    }

    /// Counts `bits` more bits as used, as if zeros had been coded (a silent frame).
    pub fn add_tell(&mut self, bits: i32) {
        self.nbits_total += bits;
    }

    /// The size of the buffer, as given or shrunk.
    pub fn storage(&self) -> u32 {
        self.storage
    }

    /// The final range, which a decoder of the same stream reproduces exactly.
    pub fn rng(&self) -> u32 {
        self.rng
    }

    /// Whether the encoder ran out of room.
    pub fn error(&self) -> bool {
        self.error
    }

    /// The whole buffer, `storage` bytes.
    pub fn buffer(&self) -> &[u8] {
        &self.buf[..self.storage as usize]
    }
}

/// The range decoder. Reading past either end of the buffer yields zeros, never a panic.
#[cfg(feature = "decoder")]
#[derive(Clone)]
pub struct RangeDecoder<'a> {
    buf: &'a [u8],
    storage: u32,
    end_offs: u32,
    end_window: u32,
    nend_bits: i32,
    nbits_total: i32,
    offs: u32,
    rng: u32,
    val: u32,
    ext: u32,
    rem: i32,
    error: bool,
}

#[cfg(feature = "decoder")]
impl<'a> RangeDecoder<'a> {
    /// A decoder over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        let mut d = RangeDecoder {
            buf,
            storage: buf.len() as u32,
            end_offs: 0,
            end_window: 0,
            nend_bits: 0,
            nbits_total: CODE_BITS as i32 + 1
                - (((CODE_BITS - CODE_EXTRA) / SYM_BITS) * SYM_BITS) as i32,
            offs: 0,
            rng: 1 << CODE_EXTRA,
            val: 0,
            ext: 0,
            rem: 0,
            error: false,
        };
        d.rem = d.read_byte();
        d.val = d.rng - 1 - (d.rem as u32 >> (SYM_BITS - CODE_EXTRA));
        d.normalize();
        d
    }

    fn read_byte(&mut self) -> i32 {
        if self.offs < self.storage {
            let b = self.buf[self.offs as usize];
            self.offs += 1;
            b as i32
        } else {
            0
        }
    }

    fn read_byte_from_end(&mut self) -> u32 {
        if self.end_offs < self.storage {
            self.end_offs += 1;
            self.buf[(self.storage - self.end_offs) as usize] as u32
        } else {
            0
        }
    }

    #[inline]
    fn normalize(&mut self) {
        while self.rng <= CODE_BOT {
            self.nbits_total += SYM_BITS as i32;
            self.rng <<= SYM_BITS;
            let mut sym = self.rem;
            self.rem = self.read_byte();
            sym = (sym << SYM_BITS | self.rem) >> (SYM_BITS - CODE_EXTRA);
            self.val =
                ((self.val << SYM_BITS).wrapping_add(SYM_MAX & !(sym as u32))) & (CODE_TOP - 1);
        }
    }

    /// Counts `bits` more bits as read (a silent frame).
    pub fn add_tell(&mut self, bits: i32) {
        self.nbits_total += bits;
    }

    /// Returns the cumulative frequency of the next symbol out of `ft`; follow with
    /// [`update`](Self::update).
    pub fn decode(&mut self, ft: u32) -> u32 {
        self.ext = self.rng / ft;
        let s = self.val / self.ext;
        ft - (s + 1).min(ft)
    }

    /// As [`decode`](Self::decode) with `ft = 1 << bits`.
    pub fn decode_bin(&mut self, bits: u32) -> u32 {
        self.ext = self.rng >> bits;
        let s = self.val / self.ext;
        (1 << bits) - (s + 1).min(1 << bits)
    }

    /// Consumes the symbol `[fl, fh)` out of `ft`.
    pub fn update(&mut self, fl: u32, fh: u32, ft: u32) {
        let s = self.ext.wrapping_mul(ft - fh);
        self.val = self.val.wrapping_sub(s);
        self.rng = if fl > 0 {
            self.ext.wrapping_mul(fh - fl)
        } else {
            self.rng.wrapping_sub(s)
        };
        self.normalize();
    }

    /// Decodes a bit whose probability of being one is `1 / (1 << logp)`.
    pub fn bit_logp(&mut self, logp: u32) -> bool {
        let r = self.rng;
        let d = self.val;
        let s = r >> logp;
        let ret = d < s;
        if !ret {
            self.val = d - s;
        }
        self.rng = if ret { s } else { r - s };
        self.normalize();
        ret
    }

    /// Decodes a symbol of an inverse CDF table with `1 << ftb` total.
    pub fn icdf(&mut self, icdf: &[u8], ftb: u32) -> usize {
        let mut s = self.rng;
        let d = self.val;
        let r = s >> ftb;
        let mut ret = 0;
        let mut t;
        loop {
            t = s;
            s = r * icdf[ret] as u32;
            if d >= s {
                break;
            }
            ret += 1;
        }
        self.val = d - s;
        self.rng = t - s;
        self.normalize();
        ret
    }

    /// Decodes an integer uniform in `[0, ft)`.
    pub fn uint(&mut self, ft: u32) -> u32 {
        debug_assert!(ft > 1);
        let ft = ft - 1;
        let mut ftb = ilog(ft) as u32;
        if ftb > UINT_BITS {
            ftb -= UINT_BITS;
            let ft1 = (ft >> ftb) + 1;
            let s = self.decode(ft1);
            self.update(s, s + 1, ft1);
            let t = s << ftb | self.bits(ftb);
            if t <= ft {
                return t;
            }
            self.error = true;
            ft
        } else {
            let s = self.decode(ft + 1);
            self.update(s, s + 1, ft + 1);
            s
        }
    }

    /// Reads `bits` raw bits from the end of the buffer.
    pub fn bits(&mut self, bits: u32) -> u32 {
        let mut window = self.end_window;
        let mut available = self.nend_bits;
        if (available as u32) < bits {
            loop {
                window |= self.read_byte_from_end() << available;
                available += SYM_BITS as i32;
                if available > (WINDOW_SIZE - SYM_BITS) as i32 {
                    break;
                }
            }
        }
        let ret = window & ((1u64 << bits) - 1) as u32;
        window = if bits >= 32 { 0 } else { window >> bits };
        available -= bits as i32;
        self.end_window = window;
        self.nend_bits = available;
        self.nbits_total += bits as i32;
        ret
    }

    /// Bits used so far, rounded up.
    #[inline]
    pub fn tell(&self) -> i32 {
        self.nbits_total - ilog(self.rng)
    }

    /// Bits used so far in 1/8 bits, rounded up.
    #[inline]
    pub fn tell_frac(&self) -> u32 {
        tell_frac(self.nbits_total, self.rng)
    }

    /// The final range after decoding, equal to the encoder's.
    pub fn rng(&self) -> u32 {
        self.rng
    }

    /// The buffer's size in bytes.
    pub fn storage(&self) -> u32 {
        self.storage
    }
}

/// The Laplace-distributed energy residuals (libopus `laplace.c`).
const LAPLACE_MINP: u32 = 1;
const LAPLACE_NMIN: u32 = 16;

fn laplace_freq1(fs0: u32, decay: i32) -> u32 {
    let ft = 32768 - LAPLACE_MINP * (2 * LAPLACE_NMIN) - fs0;
    ((ft as i32 * (16384 - decay)) >> 15) as u32
}

impl RangeEncoder {
    /// Encodes `value` with the Laplace model of probability `fs` at zero and decay `decay`.
    /// Values beyond what fits are clamped, and the clamped value is returned.
    pub fn laplace(&mut self, value: i32, mut fs: u32, decay: i32) -> i32 {
        let mut val = value;
        let mut fl = 0u32;
        let mut out = value;
        if val != 0 {
            let s = -((val < 0) as i32);
            val = (val + s) ^ s;
            fl = fs;
            fs = laplace_freq1(fs, decay);
            let mut i = 1;
            while fs > 0 && i < val {
                fs *= 2;
                fl += fs + 2 * LAPLACE_MINP;
                fs = ((fs as i32 * decay) >> 15) as u32;
                i += 1;
            }
            if fs == 0 {
                let mut ndi_max = 32768 - fl as i32 + LAPLACE_MINP as i32 - 1;
                ndi_max = (ndi_max - s) >> 1;
                let di = (val - i).min(ndi_max - 1);
                fl = (fl as i32 + (2 * di + 1 + s) * LAPLACE_MINP as i32) as u32;
                fs = LAPLACE_MINP.min(32768 - fl);
                out = (i + di + s) ^ s;
            } else {
                fs += LAPLACE_MINP;
                fl += fs & !(s as u32);
            }
        }
        self.encode_bin(fl, fl + fs, 15);
        out
    }
}

#[cfg(feature = "decoder")]
impl RangeDecoder<'_> {
    /// Decodes a Laplace-distributed value (see [`RangeEncoder::laplace`]).
    pub fn laplace(&mut self, mut fs: u32, decay: i32) -> i32 {
        let mut val = 0;
        let fm = self.decode_bin(15);
        let mut fl = 0;
        if fm >= fs {
            val += 1;
            fl = fs;
            fs = laplace_freq1(fs, decay) + LAPLACE_MINP;
            while fs > LAPLACE_MINP && fm >= fl + 2 * fs {
                fs *= 2;
                fl += fs;
                fs = (((fs - 2 * LAPLACE_MINP) as i32 * decay) >> 15) as u32;
                fs += LAPLACE_MINP;
                val += 1;
            }
            if fs <= LAPLACE_MINP {
                let di = (fm - fl) >> 1;
                val += di as i32;
                fl += 2 * di * LAPLACE_MINP;
            }
            if fm < fl + fs {
                val = -val;
            } else {
                fl += fs;
            }
        }
        self.update(fl, (fl + fs).min(32768), 32768);
        val
    }
}

#[cfg(all(test, feature = "decoder"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_symbol_kind() {
        let mut enc = RangeEncoder::new(1000);
        let icdf = [200u8, 120, 40, 0];
        for i in 0..200u32 {
            enc.encode(i % 7, i % 7 + 1, 7);
            enc.bit_logp(i % 3 == 0, 2 + i % 5);
            enc.icdf((i % 4) as usize, &icdf, 8);
            enc.uint(i * 977 % 100_000, 100_000);
            enc.bits(i % 13, 4);
            enc.laplace(i as i32 % 9 - 4, 6000, 11000);
        }
        let tell = enc.tell();
        enc.done();
        assert!(!enc.error());
        let rng = enc.rng();
        let buf = enc.buffer().to_vec();
        let mut dec = RangeDecoder::new(&buf);
        for i in 0..200u32 {
            let s = dec.decode(7);
            assert_eq!(s, i % 7);
            dec.update(s, s + 1, 7);
            assert_eq!(dec.bit_logp(2 + i % 5), i % 3 == 0);
            assert_eq!(dec.icdf(&icdf, 8), (i % 4) as usize);
            assert_eq!(dec.uint(100_000), i * 977 % 100_000);
            assert_eq!(dec.bits(4), i % 13);
            assert_eq!(dec.laplace(6000, 11000), i as i32 % 9 - 4);
        }
        assert_eq!(dec.tell(), tell);
        assert_eq!(dec.rng(), rng);
    }

    #[test]
    fn a_new_coder_claims_one_bit() {
        assert_eq!(RangeEncoder::new(10).tell(), 1);
        assert_eq!(RangeEncoder::new(10).tell_frac(), 8);
    }
}

/// One side of the range coder, so code shared by the encoder and the decoder (bit allocation,
/// band quantization) is written once. Encoding writes the given value and returns it; decoding
/// ignores it and returns what it read.
pub trait Coder {
    /// Whether this is the encoder.
    const ENCODE: bool;
    fn tell_frac(&self) -> u32;
    fn code_bit_logp(&mut self, val: bool, logp: u32) -> bool;
    fn code_uint(&mut self, val: u32, ft: u32) -> u32;
    fn code_bits(&mut self, val: u32, bits: u32) -> u32;
}

impl Coder for RangeEncoder {
    const ENCODE: bool = true;
    #[inline]
    fn tell_frac(&self) -> u32 {
        RangeEncoder::tell_frac(self)
    }
    #[inline]
    fn code_bit_logp(&mut self, val: bool, logp: u32) -> bool {
        self.bit_logp(val, logp);
        val
    }
    #[inline]
    fn code_uint(&mut self, val: u32, ft: u32) -> u32 {
        self.uint(val, ft);
        val
    }
    #[inline]
    fn code_bits(&mut self, val: u32, bits: u32) -> u32 {
        self.bits(val, bits);
        val
    }
}

#[cfg(feature = "decoder")]
impl Coder for RangeDecoder<'_> {
    const ENCODE: bool = false;
    #[inline]
    fn tell_frac(&self) -> u32 {
        RangeDecoder::tell_frac(self)
    }
    #[inline]
    fn code_bit_logp(&mut self, _val: bool, logp: u32) -> bool {
        self.bit_logp(logp)
    }
    #[inline]
    fn code_uint(&mut self, _val: u32, ft: u32) -> u32 {
        self.uint(ft)
    }
    #[inline]
    fn code_bits(&mut self, _val: u32, bits: u32) -> u32 {
        self.bits(bits)
    }
}
