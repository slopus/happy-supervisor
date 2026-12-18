//! The CELT-only Opus decoder: packet parsing (RFC 6716 §3) and CELT decoding (§4.3), as in
//! libopus `opus.c`, `opus_decoder.c` and `celt_decoder.c` (float build, 48 kHz), including
//! the packet loss concealment.

use crate::Error;
use crate::bands::{self, QuantParams, anti_collapse, denormalise_bands, lcg_rand};
use crate::celt_encoder::{SPREAD_ICDF, TAPSET_ICDF, TF_SELECT_TABLE, TRIM_ICDF};
use crate::energy::{Bands, unquant_coarse_energy, unquant_energy_finalise, unquant_fine_energy};
use crate::mdct;
use crate::pitch::{self, COMBFILTER_MINPERIOD};
use crate::range::{BITRES, RangeDecoder};
use crate::rate::{
    MAX_LM, MAX_PERIOD, NB_EBANDS, OVERLAP, PREEMPH, SHORT_MDCT_SIZE, compute_allocation, eband,
    init_caps,
};
use crate::tables::WINDOW;
use crate::vq::{SPREAD_NORMAL, renormalise_vector};

const DECODE_BUFFER_SIZE: usize = 2048;
const LPC_ORDER: usize = 24;
const PLC_PITCH_LAG_MAX: usize = 720;
const PLC_PITCH_LAG_MIN: usize = 100;

/// A parsed Opus packet (RFC 6716 §3): its TOC and its frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The configuration number (0 to 31, §3.1).
    pub config: u8,
    /// Whether the frames are stereo.
    pub stereo: bool,
    /// Samples per channel of each frame at 48 kHz.
    pub frame_size: usize,
    /// The compressed frames.
    pub frames: Vec<&'a [u8]>,
}

impl Packet<'_> {
    /// Whether the frames are CELT-only (configs 16 to 31).
    pub fn is_celt(&self) -> bool {
        self.config >= 16
    }

    /// The last coded CELT band for the packet's bandwidth.
    fn end_band(&self) -> usize {
        match (self.config - 16) >> 2 {
            0 => 13,
            1 => 17,
            2 => 19,
            _ => 21,
        }
    }
}

fn parse_size(data: &[u8]) -> Option<(usize, usize)> {
    match data {
        [] => None,
        [b0, ..] if *b0 < 252 => Some((*b0 as usize, 1)),
        [_] => None,
        [b0, b1, ..] => Some((4 * *b1 as usize + *b0 as usize, 2)),
    }
}

/// Splits a packet into its frames, enforcing every rule of RFC 6716 §3.4.
pub fn parse_packet(data: &[u8]) -> Result<Packet<'_>, Error> {
    let bad = Error::InvalidPacket;
    let (&toc, mut rest) = data.split_first().ok_or(bad("empty packet"))?;
    let config = toc >> 3;
    let frame_size = match config {
        0..=11 => [480, 960, 1920, 2880][(config & 3) as usize],
        12..=15 => [480, 960][(config & 1) as usize],
        _ => [120, 240, 480, 960][(config & 3) as usize],
    };
    let mut sizes = Vec::new();
    match toc & 3 {
        0 => sizes.push(rest.len()),
        1 => {
            if rest.len() % 2 != 0 {
                return Err(bad("code 1 packet with an odd payload"));
            }
            sizes.extend([rest.len() / 2; 2]);
        }
        2 => {
            let (s, bytes) = parse_size(rest).ok_or(bad("truncated frame length"))?;
            rest = &rest[bytes..];
            if s > rest.len() {
                return Err(bad("frame longer than the packet"));
            }
            sizes.extend([s, rest.len() - s]);
        }
        _ => {
            let (&ch, r) = rest.split_first().ok_or(bad("missing frame count"))?;
            rest = r;
            let count = (ch & 0x3f) as usize;
            if count == 0 || frame_size * count > 5760 {
                return Err(bad("bad frame count"));
            }
            let mut pad = 0usize;
            if ch & 0x40 != 0 {
                loop {
                    let (&p, r) = rest.split_first().ok_or(bad("truncated padding"))?;
                    rest = r;
                    let tmp = if p == 255 { 254 } else { p as usize };
                    pad += tmp;
                    if p != 255 {
                        break;
                    }
                }
                if pad > rest.len() {
                    return Err(bad("padding longer than the packet"));
                }
            }
            let mut len = rest.len() - pad;
            if ch & 0x80 != 0 {
                let mut last = len;
                for _ in 0..count - 1 {
                    let (s, bytes) =
                        parse_size(&rest[..len]).ok_or(bad("truncated frame length"))?;
                    rest = &rest[bytes..];
                    len -= bytes;
                    if s > len {
                        return Err(bad("frame longer than the packet"));
                    }
                    last = last
                        .checked_sub(bytes + s)
                        .ok_or(bad("frames longer than the packet"))?;
                    sizes.push(s);
                }
                sizes.push(last);
            } else {
                if !len.is_multiple_of(count) {
                    return Err(bad("CBR frames of unequal size"));
                }
                sizes.extend(std::iter::repeat_n(len / count, count));
            }
            let _ = &mut len;
        }
    }
    if sizes.iter().any(|&s| s > 1275) {
        return Err(bad("frame longer than 1275 bytes"));
    }
    let mut frames = Vec::with_capacity(sizes.len());
    for s in sizes {
        let (f, r) = rest.split_at(s);
        frames.push(f);
        rest = r;
    }
    Ok(Packet {
        config,
        stereo: toc & 4 != 0,
        frame_size,
        frames,
    })
}

/// The CELT decoder state.
struct CeltDecoder {
    channels: usize,
    rng: u32,
    last_pitch_index: usize,
    loss_count: i32,
    skip_plc: bool,
    postfilter_period: usize,
    postfilter_period_old: usize,
    postfilter_gain: f32,
    postfilter_gain_old: f32,
    postfilter_tapset: usize,
    postfilter_tapset_old: usize,
    preemph_mem: [f32; 2],
    decode_mem: Vec<Vec<f32>>,
    lpc: [[f32; LPC_ORDER]; 2],
    old_band_e: Bands,
    old_log_e: Bands,
    old_log_e2: Bands,
    background_log_e: Bands,
}

impl CeltDecoder {
    fn new(channels: usize) -> Self {
        CeltDecoder {
            channels,
            rng: 0,
            last_pitch_index: 0,
            loss_count: 0,
            skip_plc: true,
            postfilter_period: 0,
            postfilter_period_old: 0,
            postfilter_gain: 0.0,
            postfilter_gain_old: 0.0,
            postfilter_tapset: 0,
            postfilter_tapset_old: 0,
            preemph_mem: [0.0; 2],
            decode_mem: vec![vec![0.0; DECODE_BUFFER_SIZE + OVERLAP]; channels],
            lpc: [[0.0; LPC_ORDER]; 2],
            old_band_e: [0.0; 2 * NB_EBANDS],
            old_log_e: [-28.0; 2 * NB_EBANDS],
            old_log_e2: [-28.0; 2 * NB_EBANDS],
            background_log_e: [0.0; 2 * NB_EBANDS],
        }
    }

    /// Inverse MDCTs of the bands of `x` into the end of the decode buffers.
    #[allow(clippy::too_many_arguments)]
    fn synthesis(
        &mut self,
        x: &[f32],
        start: usize,
        eff_end: usize,
        c: usize,
        is_transient: bool,
        lm: usize,
        silence: bool,
        n: usize,
    ) {
        let cc = self.channels;
        let m = 1 << lm;
        let (b, nb, shift) = if is_transient {
            (m, SHORT_MDCT_SIZE, MAX_LM)
        } else {
            (1, SHORT_MDCT_SIZE << lm, MAX_LM - lm)
        };
        let mut freq = vec![0f32; n];
        let out_at = DECODE_BUFFER_SIZE - n;
        if cc == 2 && c == 1 {
            denormalise_bands(x, &mut freq, &self.old_band_e, start, eff_end, m, silence);
            for ch in 0..2 {
                for blk in 0..b {
                    let out = &mut self.decode_mem[ch][out_at + nb * blk..];
                    mdct::backward(&freq[blk..], out, &WINDOW, OVERLAP, shift, b);
                }
            }
        } else if cc == 1 && c == 2 {
            let mut freq2 = vec![0f32; n];
            denormalise_bands(x, &mut freq, &self.old_band_e, start, eff_end, m, silence);
            denormalise_bands(
                &x[n..],
                &mut freq2,
                &self.old_band_e[NB_EBANDS..],
                start,
                eff_end,
                m,
                silence,
            );
            for i in 0..n {
                freq[i] = 0.5 * freq[i] + 0.5 * freq2[i];
            }
            for blk in 0..b {
                let out = &mut self.decode_mem[0][out_at + nb * blk..];
                mdct::backward(&freq[blk..], out, &WINDOW, OVERLAP, shift, b);
            }
        } else {
            for ch in 0..cc {
                denormalise_bands(
                    &x[ch * n..],
                    &mut freq,
                    &self.old_band_e[ch * NB_EBANDS..],
                    start,
                    eff_end,
                    m,
                    silence,
                );
                for blk in 0..b {
                    let out = &mut self.decode_mem[ch][out_at + nb * blk..];
                    mdct::backward(&freq[blk..], out, &WINDOW, OVERLAP, shift, b);
                }
            }
        }
    }

    fn deemphasis(&mut self, n: usize, pcm: &mut Vec<f32>) {
        let cc = self.channels;
        let at = pcm.len();
        pcm.resize(at + n * cc, 0.0);
        for ch in 0..cc {
            let mut m = self.preemph_mem[ch];
            let x = &self.decode_mem[ch][DECODE_BUFFER_SIZE - n..DECODE_BUFFER_SIZE];
            for j in 0..n {
                let tmp = x[j] + 1e-30 + m;
                m = PREEMPH * tmp;
                pcm[at + j * cc + ch] = tmp * (1.0 / 32768.0);
            }
            self.preemph_mem[ch] = m;
        }
    }

    fn postfilter(&mut self, n: usize, lm: usize, pitch: usize, gain: f32, tapset: usize) {
        let out_at = DECODE_BUFFER_SIZE - n;
        for ch in 0..self.channels {
            self.postfilter_period = self.postfilter_period.max(COMBFILTER_MINPERIOD);
            self.postfilter_period_old = self.postfilter_period_old.max(COMBFILTER_MINPERIOD);
            let buf = &mut self.decode_mem[ch];
            pitch::comb_filter(
                buf,
                out_at,
                None,
                out_at,
                self.postfilter_period_old,
                self.postfilter_period,
                SHORT_MDCT_SIZE,
                self.postfilter_gain_old,
                self.postfilter_gain,
                self.postfilter_tapset_old,
                self.postfilter_tapset,
                &WINDOW,
                OVERLAP,
            );
            if lm != 0 {
                pitch::comb_filter(
                    buf,
                    out_at + SHORT_MDCT_SIZE,
                    None,
                    out_at + SHORT_MDCT_SIZE,
                    self.postfilter_period,
                    pitch,
                    n - SHORT_MDCT_SIZE,
                    self.postfilter_gain,
                    gain,
                    self.postfilter_tapset,
                    tapset,
                    &WINDOW,
                    OVERLAP,
                );
            }
        }
        self.postfilter_period_old = self.postfilter_period;
        self.postfilter_gain_old = self.postfilter_gain;
        self.postfilter_tapset_old = self.postfilter_tapset;
        self.postfilter_period = pitch;
        self.postfilter_gain = gain;
        self.postfilter_tapset = tapset;
        if lm != 0 {
            self.postfilter_period_old = self.postfilter_period;
            self.postfilter_gain_old = self.postfilter_gain;
            self.postfilter_tapset_old = self.postfilter_tapset;
        }
    }

    fn shift_buffers(&mut self, n: usize, keep: usize) {
        for buf in self.decode_mem.iter_mut() {
            buf.copy_within(n..n + DECODE_BUFFER_SIZE - n + keep, 0);
        }
    }

    /// Conceals a lost frame of `n` samples (libopus `celt_decode_lost`).
    fn decode_lost(&mut self, n: usize, lm: usize, end: usize, pcm: &mut Vec<f32>) {
        let c = self.channels;
        let noise_based = self.loss_count >= 5 || self.skip_plc;
        if noise_based {
            let start = 0;
            let eff_end = end.min(NB_EBANDS);
            let mut x = vec![0f32; c * n];
            let decay = if self.loss_count == 0 { 1.5 } else { 0.5 };
            for ch in 0..c {
                for i in start..end {
                    let k = ch * NB_EBANDS + i;
                    self.old_band_e[k] = self.background_log_e[k].max(self.old_band_e[k] - decay);
                }
            }
            let mut seed = self.rng;
            for ch in 0..c {
                for i in start..eff_end {
                    let boffs = n * ch + ((eband(i) as usize) << lm);
                    let blen = ((eband(i + 1) - eband(i)) as usize) << lm;
                    for v in &mut x[boffs..boffs + blen] {
                        seed = lcg_rand(seed);
                        *v = (seed as i32 >> 20) as f32;
                    }
                    renormalise_vector(&mut x[boffs..boffs + blen], 1.0);
                }
            }
            self.rng = seed;
            self.shift_buffers(n, OVERLAP >> 1);
            self.synthesis(&x, start, eff_end, c, false, lm, false, n);
        } else {
            let mut fade = 1.0f32;
            let pitch_index;
            if self.loss_count == 0 {
                let mut lp = vec![0f32; DECODE_BUFFER_SIZE >> 1];
                let refs: Vec<&[f32]> = self
                    .decode_mem
                    .iter()
                    .map(|v| &v[..DECODE_BUFFER_SIZE])
                    .collect();
                pitch::pitch_downsample(&refs, &mut lp, DECODE_BUFFER_SIZE);
                let p = pitch::pitch_search(
                    &lp[PLC_PITCH_LAG_MAX >> 1..],
                    &lp,
                    DECODE_BUFFER_SIZE - PLC_PITCH_LAG_MAX,
                    PLC_PITCH_LAG_MAX - PLC_PITCH_LAG_MIN,
                );
                pitch_index = PLC_PITCH_LAG_MAX - p;
                self.last_pitch_index = pitch_index;
            } else {
                pitch_index = self.last_pitch_index;
                fade = 0.8;
            }
            let exc_length = (2 * pitch_index).min(MAX_PERIOD);
            for ch in 0..c {
                let mut exc_buf = [0f32; MAX_PERIOD + LPC_ORDER];
                exc_buf.copy_from_slice(
                    &self.decode_mem[ch]
                        [DECODE_BUFFER_SIZE - MAX_PERIOD - LPC_ORDER..DECODE_BUFFER_SIZE],
                );
                if self.loss_count == 0 {
                    let mut ac = [0f32; LPC_ORDER + 1];
                    pitch::autocorr(&exc_buf[LPC_ORDER..], &mut ac, LPC_ORDER, &WINDOW);
                    ac[0] *= 1.0001;
                    for (i, a) in ac.iter_mut().enumerate().skip(1) {
                        *a -= *a * (0.008 * 0.008) * i as f32 * i as f32;
                    }
                    pitch::lpc(&mut self.lpc[ch], &ac, LPC_ORDER);
                }
                let lpc = self.lpc[ch];
                {
                    // The excitation of the exc_length samples before the loss (FIR, summed
                    // oldest tap first as celt_fir does).
                    let from = LPC_ORDER + MAX_PERIOD - exc_length;
                    let mut tmp = vec![0f32; exc_length];
                    for (i, t) in tmp.iter_mut().enumerate() {
                        let mut sum = exc_buf[from + i];
                        for j in 0..LPC_ORDER {
                            sum += lpc[LPC_ORDER - 1 - j] * exc_buf[from + i - LPC_ORDER + j];
                        }
                        *t = sum;
                    }
                    exc_buf[from..from + exc_length].copy_from_slice(&tmp);
                }
                let exc = &exc_buf[LPC_ORDER..];
                let decay = {
                    let mut e1 = 1f32;
                    let mut e2 = 1f32;
                    let decay_length = exc_length >> 1;
                    for i in 0..decay_length {
                        let e = exc[MAX_PERIOD - decay_length + i];
                        e1 += e * e;
                        let e = exc[MAX_PERIOD - 2 * decay_length + i];
                        e2 += e * e;
                    }
                    e1 = e1.min(e2);
                    (e1 / e2).sqrt()
                };
                let buf = &mut self.decode_mem[ch];
                buf.copy_within(n..DECODE_BUFFER_SIZE, 0);
                let extrapolation_offset = MAX_PERIOD - pitch_index;
                let extrapolation_len = n + OVERLAP;
                let mut attenuation = fade * decay;
                let mut s1 = 0f32;
                let mut j = 0;
                for i in 0..extrapolation_len {
                    if j >= pitch_index {
                        j -= pitch_index;
                        attenuation *= decay;
                    }
                    buf[DECODE_BUFFER_SIZE - n + i] = attenuation * exc[extrapolation_offset + j];
                    let tmp = buf[DECODE_BUFFER_SIZE - MAX_PERIOD - n + extrapolation_offset + j];
                    s1 += tmp * tmp;
                    j += 1;
                }
                {
                    // The synthesis filter (IIR), continuing from the last decoded samples.
                    let mut mem = [0f32; LPC_ORDER];
                    for (i, m) in mem.iter_mut().enumerate() {
                        *m = buf[DECODE_BUFFER_SIZE - n - 1 - i];
                    }
                    let at = DECODE_BUFFER_SIZE - n;
                    celt_iir(&mut buf[at..at + extrapolation_len], &lpc, &mem);
                }
                {
                    let at = DECODE_BUFFER_SIZE - n;
                    let mut s2 = 0f32;
                    for v in &buf[at..at + extrapolation_len] {
                        s2 += v * v;
                    }
                    // Written so that a NaN from the IIR filter also mutes it.
                    #[allow(clippy::neg_cmp_op_on_partial_ord)]
                    if !(s1 > 0.2 * s2) {
                        buf[at..at + extrapolation_len].fill(0.0);
                    } else if s1 < s2 {
                        let ratio = ((s1 + 1.0) / (s2 + 1.0)).sqrt();
                        for i in 0..OVERLAP {
                            let g = 1.0 - WINDOW[i] * (1.0 - ratio);
                            buf[at + i] *= g;
                        }
                        for v in &mut buf[at + OVERLAP..at + extrapolation_len] {
                            *v *= ratio;
                        }
                    }
                }
                let mut etmp = [0f32; OVERLAP];
                pitch::comb_filter(
                    &mut etmp,
                    0,
                    Some(&*buf),
                    DECODE_BUFFER_SIZE,
                    self.postfilter_period,
                    self.postfilter_period,
                    OVERLAP,
                    -self.postfilter_gain,
                    -self.postfilter_gain,
                    self.postfilter_tapset,
                    self.postfilter_tapset,
                    &WINDOW,
                    0,
                );
                for i in 0..OVERLAP / 2 {
                    buf[DECODE_BUFFER_SIZE + i] =
                        WINDOW[i] * etmp[OVERLAP - 1 - i] + WINDOW[OVERLAP - i - 1] * etmp[i];
                }
            }
        }
        self.loss_count += 1;
        self.deemphasis(n, pcm);
    }

    /// Decodes one CELT frame of `n` samples per channel with `c` coded channels.
    fn decode(
        &mut self,
        data: &[u8],
        n: usize,
        c: usize,
        end: usize,
        pcm: &mut Vec<f32>,
    ) -> Result<u32, Error> {
        let lm = (0..=MAX_LM)
            .find(|&l| SHORT_MDCT_SIZE << l == n)
            .expect("valid frame size");
        if data.len() <= 1 {
            self.decode_lost(n, lm, end, pcm);
            return Ok(0);
        }
        let cc = self.channels;
        let m = 1usize << lm;
        let start = 0usize;
        let eff_end = end.min(NB_EBANDS);
        self.skip_plc = self.loss_count != 0;
        let mut dec = RangeDecoder::new(data);
        if c == 1 {
            for i in 0..NB_EBANDS {
                self.old_band_e[i] = self.old_band_e[i].max(self.old_band_e[NB_EBANDS + i]);
            }
        }
        let len = data.len() as i32;
        let mut total_bits = len * 8;
        let mut tell = dec.tell();
        let silence = if tell >= total_bits {
            true
        } else if tell == 1 {
            dec.bit_logp(15)
        } else {
            false
        };
        if silence {
            tell = len * 8;
            dec.add_tell(tell - dec.tell());
        }
        let mut postfilter_gain = 0f32;
        let mut postfilter_pitch = 0usize;
        let mut postfilter_tapset = 0usize;
        if start == 0 && tell + 16 <= total_bits {
            if dec.bit_logp(1) {
                let octave = dec.uint(6);
                postfilter_pitch = ((16 << octave) + dec.bits(4 + octave) - 1) as usize;
                let qg = dec.bits(3);
                if dec.tell() + 2 <= total_bits {
                    postfilter_tapset = dec.icdf(&TAPSET_ICDF, 2);
                }
                postfilter_gain = 0.09375 * (qg + 1) as f32;
            }
            tell = dec.tell();
        }
        let is_transient = if lm > 0 && tell + 3 <= total_bits {
            let t = dec.bit_logp(3);
            tell = dec.tell();
            t
        } else {
            false
        };
        let short_blocks = is_transient;
        let intra_ener = if tell + 3 <= total_bits {
            dec.bit_logp(3)
        } else {
            false
        };
        unquant_coarse_energy(
            start,
            end,
            &mut self.old_band_e,
            intra_ener,
            &mut dec,
            c,
            lm,
        );
        let mut tf_res = [0i32; NB_EBANDS];
        tf_decode(start, end, is_transient, &mut tf_res, lm, &mut dec);
        tell = dec.tell();
        let mut spread_decision = SPREAD_NORMAL;
        if tell + 4 <= total_bits {
            spread_decision = dec.icdf(&SPREAD_ICDF, 5) as i32;
        }
        let mut cap = [0i32; NB_EBANDS];
        init_caps(&mut cap, lm as i32, c as i32);
        let mut offsets = [0i32; NB_EBANDS];
        let mut dynalloc_logp = 6;
        total_bits <<= BITRES;
        let mut tell = dec.tell_frac() as i32;
        for i in start..end {
            let width = (c as i32 * (eband(i + 1) - eband(i))) << lm;
            let quanta = (width << BITRES).min((6 << BITRES).max(width));
            let mut dynalloc_loop_logp = dynalloc_logp;
            let mut boost = 0;
            while tell + (dynalloc_loop_logp << BITRES) < total_bits && boost < cap[i] {
                let flag = dec.bit_logp(dynalloc_loop_logp as u32);
                tell = dec.tell_frac() as i32;
                if !flag {
                    break;
                }
                boost += quanta;
                total_bits -= quanta;
                dynalloc_loop_logp = 1;
            }
            offsets[i] = boost;
            if boost > 0 {
                dynalloc_logp = 2.max(dynalloc_logp - 1);
            }
        }
        let alloc_trim = if tell + (6 << BITRES) <= total_bits {
            dec.icdf(&TRIM_ICDF, 7) as i32
        } else {
            5
        };
        let mut bits = ((len * 8) << BITRES) - dec.tell_frac() as i32 - 1;
        let anti_collapse_rsv = if is_transient && lm >= 2 && bits >= (lm as i32 + 2) << BITRES {
            1 << BITRES
        } else {
            0
        };
        bits -= anti_collapse_rsv;
        let alloc = compute_allocation(
            start, end, &offsets, &cap, alloc_trim, 0, false, bits, c as i32, lm as i32, &mut dec,
            0, 0,
        );
        unquant_fine_energy(start, end, &mut self.old_band_e, &alloc.ebits, &mut dec, c);
        self.shift_buffers(n, OVERLAP / 2);
        let mut collapse_masks = [0u8; 2 * NB_EBANDS];
        let mut x = vec![0f32; c * n];
        let zero_e: Bands = [0.0; 2 * NB_EBANDS];
        let params = QuantParams {
            start,
            end,
            band_e: &zero_e,
            pulses: &alloc.pulses,
            short_blocks,
            spread: spread_decision,
            dual_stereo: alloc.dual_stereo,
            intensity: alloc.intensity,
            tf_res: &tf_res,
            total_bits: len * (8 << BITRES) - anti_collapse_rsv,
            balance: alloc.balance,
            lm,
            coded_bands: alloc.coded_bands,
            complexity: 0,
            disable_inv: cc == 1,
        };
        bands::quant_all_bands(
            &params,
            &mut x,
            c,
            &mut collapse_masks,
            &mut dec,
            &mut self.rng,
        );
        let anti_collapse_on = anti_collapse_rsv > 0 && dec.bits(1) != 0;
        unquant_energy_finalise(
            start,
            end,
            &mut self.old_band_e,
            &alloc.ebits,
            &alloc.fine_priority,
            len * 8 - dec.tell(),
            &mut dec,
            c,
        );
        if anti_collapse_on {
            anti_collapse(
                &mut x,
                &collapse_masks,
                lm,
                c,
                n,
                start,
                end,
                &self.old_band_e,
                &self.old_log_e,
                &self.old_log_e2,
                &alloc.pulses,
                self.rng,
            );
        }
        if silence {
            self.old_band_e = [-28.0; 2 * NB_EBANDS];
        }
        self.synthesis(&x, start, eff_end, c, is_transient, lm, silence, n);
        self.postfilter(n, lm, postfilter_pitch, postfilter_gain, postfilter_tapset);
        if c == 1 {
            let (a, b) = self.old_band_e.split_at_mut(NB_EBANDS);
            b.copy_from_slice(a);
        }
        if !is_transient {
            self.old_log_e2 = self.old_log_e;
            self.old_log_e = self.old_band_e;
            let max_background_increase = if self.loss_count < 10 {
                m as f32 * 0.001
            } else {
                1.0
            };
            for i in 0..2 * NB_EBANDS {
                self.background_log_e[i] =
                    (self.background_log_e[i] + max_background_increase).min(self.old_band_e[i]);
            }
        } else {
            for i in 0..2 * NB_EBANDS {
                self.old_log_e[i] = self.old_log_e[i].min(self.old_band_e[i]);
            }
        }
        for ch in 0..2 {
            for i in end..NB_EBANDS {
                self.old_band_e[ch * NB_EBANDS + i] = 0.0;
                self.old_log_e[ch * NB_EBANDS + i] = -28.0;
                self.old_log_e2[ch * NB_EBANDS + i] = -28.0;
            }
        }
        self.rng = dec.rng();
        self.deemphasis(n, pcm);
        self.loss_count = 0;
        if dec.tell() > 8 * len {
            return Err(Error::InvalidPacket(
                "CELT frame used more bits than it has",
            ));
        }
        Ok(self.rng)
    }
}

fn tf_decode(
    start: usize,
    end: usize,
    is_transient: bool,
    tf_res: &mut [i32; NB_EBANDS],
    lm: usize,
    dec: &mut RangeDecoder<'_>,
) {
    let it = is_transient as usize;
    let mut budget = dec.storage() * 8;
    let mut tell = dec.tell() as u32;
    let mut logp = if is_transient { 2 } else { 4 };
    let tf_select_rsv = lm > 0 && tell + logp < budget;
    budget -= tf_select_rsv as u32;
    let mut tf_changed = 0;
    let mut curr = 0;
    for r in tf_res.iter_mut().take(end).skip(start) {
        if tell + logp <= budget {
            curr ^= dec.bit_logp(logp) as i32;
            tell = dec.tell() as u32;
            tf_changed |= curr;
        }
        *r = curr;
        logp = if is_transient { 4 } else { 5 };
    }
    let mut tf_select = 0;
    if tf_select_rsv
        && TF_SELECT_TABLE[lm][4 * it + tf_changed as usize]
            != TF_SELECT_TABLE[lm][4 * it + 2 + tf_changed as usize]
    {
        tf_select = dec.bit_logp(1) as usize;
    }
    for r in tf_res.iter_mut().take(end).skip(start) {
        *r = TF_SELECT_TABLE[lm][4 * it + 2 * tf_select + *r as usize] as i32;
    }
}

/// A CELT-only Opus decoder at 48 kHz. SILK and hybrid packets are refused with
/// [`Error::Unsupported`].
pub struct Decoder {
    channels: usize,
    celt: CeltDecoder,
    /// Samples per channel of the last frame, for concealment.
    last_frame_size: usize,
    got_packet: bool,
    /// The last coded band of the last packet, for concealment.
    last_end: usize,
    final_range: u32,
    /// The soft clipper's state per channel, for 16-bit output.
    softclip_mem: [f32; 2],
}

impl Decoder {
    /// A decoder producing `channels` (1 or 2) interleaved channels, whatever the packets'
    /// channel count (a mono stream is copied to both channels, a stereo one down-mixed).
    pub fn new(channels: usize) -> Result<Self, Error> {
        if channels != 1 && channels != 2 {
            return Err(Error::InvalidConfig("channels must be 1 or 2"));
        }
        Ok(Decoder {
            channels,
            celt: CeltDecoder::new(channels),
            last_frame_size: 480,
            got_packet: false,
            last_end: NB_EBANDS,
            final_range: 0,
            softclip_mem: [0.0; 2],
        })
    }

    /// Forgets all history.
    pub fn reset(&mut self) {
        *self = Decoder::new(self.channels).expect("valid channels");
    }

    /// The range coder's final state after the last frame of the last packet (0 for a
    /// concealed one), as libopus `OPUS_GET_FINAL_RANGE` reports it.
    pub fn final_range(&self) -> u32 {
        self.final_range
    }

    /// Decodes one packet (or conceals one lost packet, for `None`) and appends interleaved
    /// samples (full scale ±1.0) to `out`. Returns the samples per channel appended.
    pub fn decode_float(
        &mut self,
        packet: Option<&[u8]>,
        out: &mut Vec<f32>,
    ) -> Result<usize, Error> {
        self.softclip_mem = [0.0; 2];
        self.decode(packet, out)
    }

    /// As [`decode_float`](Self::decode_float), with 16-bit samples soft-clipped and rounded
    /// as libopus `opus_decode` does.
    pub fn decode_i16(
        &mut self,
        packet: Option<&[u8]>,
        out: &mut Vec<i16>,
    ) -> Result<usize, Error> {
        let mut f = Vec::new();
        let n = self.decode(packet, &mut f)?;
        // libopus clips decoded packets only, not concealment.
        if packet.is_some_and(|p| !p.is_empty()) {
            soft_clip(&mut f, self.channels, &mut self.softclip_mem);
        }
        out.extend(
            f.iter()
                .map(|&v| (v * 32768.0).clamp(-32768.0, 32767.0).round_ties_even() as i16),
        );
        Ok(n)
    }

    fn decode(&mut self, packet: Option<&[u8]>, out: &mut Vec<f32>) -> Result<usize, Error> {
        let Some(data) = packet.filter(|d| !d.is_empty()) else {
            let n = self.last_frame_size;
            self.conceal(n, out);
            return Ok(n);
        };
        let p = parse_packet(data)?;
        // Frames of at most one byte carry nothing and are concealed, whatever their mode.
        if p.frames.iter().all(|f| f.len() <= 1) {
            let n = p.frame_size * p.frames.len();
            self.conceal(n, out);
            self.last_frame_size = n;
            return Ok(n);
        }
        if !p.is_celt() {
            return Err(Error::Unsupported(
                "SILK and hybrid packets are not decoded",
            ));
        }
        let c = 1 + p.stereo as usize;
        let end = p.end_band();
        let mut rng = 0;
        for f in &p.frames {
            rng = self.celt.decode(f, p.frame_size, c, end, out)?;
        }
        self.last_end = end;
        self.got_packet = true;
        self.last_frame_size = p.frame_size * p.frames.len();
        self.final_range = rng;
        Ok(self.last_frame_size)
    }

    /// Conceals `n` lost samples per channel: silence before the first packet, else in
    /// frames of at most 20 ms, as libopus does.
    fn conceal(&mut self, n: usize, out: &mut Vec<f32>) {
        if !self.got_packet {
            out.resize(out.len() + n * self.channels, 0.0);
        } else {
            let mut left = n;
            while left > 0 {
                let f = [960, 480, 240, 120]
                    .into_iter()
                    .find(|&f| f <= left)
                    .unwrap_or(120);
                self.celt.decode_lost(f, lm_of(f), self.last_end, out);
                left -= f.min(left);
            }
        }
        self.final_range = 0;
    }
}

/// `celt_iir` in place: `x` through `1 / A(z)`, with the past outputs `mem` (newest first),
/// in libopus' order of operations (four outputs at a time, `x.len()` a multiple of 4).
fn celt_iir(x: &mut [f32], den: &[f32; LPC_ORDER], mem: &[f32; LPC_ORDER]) {
    let n = x.len();
    debug_assert_eq!(n % 4, 0);
    // y holds the negated outputs, oldest first.
    let mut y = vec![0f32; n + LPC_ORDER];
    for i in 0..LPC_ORDER {
        y[i] = -mem[LPC_ORDER - i - 1];
    }
    for i in (0..n).step_by(4) {
        let mut sum = [x[i], x[i + 1], x[i + 2], x[i + 3]];
        for j in 0..LPC_ORDER {
            let r = den[LPC_ORDER - 1 - j];
            for (k, s) in sum.iter_mut().enumerate() {
                *s += r * y[i + j + k];
            }
        }
        y[i + LPC_ORDER] = -sum[0];
        sum[1] += y[i + LPC_ORDER] * den[0];
        y[i + LPC_ORDER + 1] = -sum[1];
        sum[2] += y[i + LPC_ORDER + 1] * den[0];
        sum[2] += y[i + LPC_ORDER] * den[1];
        y[i + LPC_ORDER + 2] = -sum[2];
        sum[3] += y[i + LPC_ORDER + 2] * den[0];
        sum[3] += y[i + LPC_ORDER + 1] * den[1];
        sum[3] += y[i + LPC_ORDER] * den[2];
        y[i + LPC_ORDER + 3] = -sum[3];
        x[i..i + 4].copy_from_slice(&sum);
    }
}

/// libopus `opus_pcm_soft_clip`: bends the waves that go past full scale back under it, with
/// a curve that continues across frames through `mem`.
fn soft_clip(x: &mut [f32], c: usize, mem: &mut [f32; 2]) {
    let n = x.len() / c;
    if n == 0 {
        return;
    }
    for v in x.iter_mut() {
        *v = v.clamp(-2.0, 2.0);
    }
    for ch in 0..c {
        let at = |i: usize| i * c + ch;
        let mut a = mem[ch];
        // Continue the previous frame's curve up to its zero crossing.
        for i in 0..n {
            let v = x[at(i)];
            if v * a >= 0.0 {
                break;
            }
            x[at(i)] = v + a * v * v;
        }
        let mut curr = 0;
        let x0 = x[at(0)];
        loop {
            let Some(i) = (curr..n).find(|&i| x[at(i)] > 1.0 || x[at(i)] < -1.0) else {
                a = 0.0;
                break;
            };
            let mut peak_pos = i;
            let (mut start, mut end) = (i, i);
            let mut maxval = x[at(i)].abs();
            while start > 0 && x[at(i)] * x[at(start - 1)] >= 0.0 {
                start -= 1;
            }
            while end < n && x[at(i)] * x[at(end)] >= 0.0 {
                if x[at(end)].abs() > maxval {
                    maxval = x[at(end)].abs();
                    peak_pos = end;
                }
                end += 1;
            }
            // Clipping before the first zero crossing.
            let special = start == 0 && x[at(i)] * x[at(0)] >= 0.0;
            // maxval + a * maxval^2 = 1, boosted by 2^-22.
            a = (maxval - 1.0) / (maxval * maxval);
            a += a * 2.4e-7;
            if x[at(i)] > 0.0 {
                a = -a;
            }
            for j in start..end {
                let v = x[at(j)];
                x[at(j)] = v + a * v * v;
            }
            if special && peak_pos >= 2 {
                // A linear ramp from the first sample to the peak avoids a discontinuity.
                let mut offset = x0 - x[at(0)];
                let delta = offset / peak_pos as f32;
                for j in curr..peak_pos {
                    offset -= delta;
                    x[at(j)] = (x[at(j)] + offset).clamp(-1.0, 1.0);
                }
            }
            curr = end;
            if curr == n {
                break;
            }
        }
        mem[ch] = a;
    }
}

fn lm_of(n: usize) -> usize {
    (0..=MAX_LM)
        .find(|&l| SHORT_MDCT_SIZE << l == n)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_frame_packing() {
        // Code 0.
        let p = parse_packet(&[0xF8, 1, 2, 3]).unwrap();
        assert_eq!((p.config, p.stereo, p.frame_size), (31, false, 960));
        assert_eq!(p.frames, vec![&[1u8, 2, 3][..]]);
        // Code 1: two equal frames.
        let p = parse_packet(&[0xF5, 1, 2, 3, 4]).unwrap();
        assert!(p.stereo);
        assert_eq!((p.config, p.frame_size), (30, 480));
        assert_eq!(p.frames, vec![&[1u8, 2][..], &[3, 4][..]]);
        assert!(parse_packet(&[0xE5, 1, 2, 3]).is_err());
        // Code 2: explicit first length.
        let p = parse_packet(&[0xE6, 1, 9, 8, 7]).unwrap();
        assert_eq!(p.frames, vec![&[9u8][..], &[8, 7][..]]);
        // Code 3, VBR with padding: 2 frames, 1 padding byte.
        let p = parse_packet(&[0xE7, 0xC2, 1, 2, 5, 6, 6, 7, 0]).unwrap();
        assert_eq!(p.frames, vec![&[5u8, 6][..], &[6, 7][..]]);
        // Code 3, CBR, 3 frames.
        let p = parse_packet(&[0xE7, 0x03, 1, 2, 3]).unwrap();
        assert_eq!(p.frames.len(), 3);
        assert!(parse_packet(&[0xE7, 0x00]).is_err());
        assert!(parse_packet(&[]).is_err());
    }
}
