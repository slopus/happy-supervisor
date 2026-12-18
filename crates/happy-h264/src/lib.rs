//! happy-h264: a low-latency H.264 encoder for screen and game streaming, in safe Rust.
//!
//! It writes Constrained Baseline (profile 66 with constraint_set0 and 1) in Annex B: CAVLC,
//! 4:2:0 8-bit, picture order count type 2, one reference frame, no B-frames, SPS and PPS in
//! band before every IDR. Any conforming decoder plays it, and the encoder's reconstruction is
//! the decoder's picture, bit for bit.
//!
//! What makes it fit screens and games:
//!
//! * A [`DamageMap`] says which macroblocks changed. The others are kept as they are (P_Skip, or
//!   a zero vector when the skip vector is not zero) without analysis.
//! * Scrolls and window moves are found from row and column hashes and seed the motion search,
//!   so moved text costs motion vectors, not residual.
//! * CBR with a VBV of about one frame: a QP per frame from a target size, re-planned at every
//!   macroblock row, with a hard cap on the frame size.
//! * Horizontal slices coded in parallel, one frame in flight, no lookahead.
//!
//! ```no_run
//! use happy_h264::{Config, Encoder, I420Frame};
//! let mut enc = Encoder::new(Config::new(1920, 1080, 60.0, 20_000_000)).unwrap();
//! let (y, u, v) = (vec![0u8; 1920 * 1080], vec![128u8; 960 * 540], vec![128u8; 960 * 540]);
//! let frame = I420Frame::new(1920, 1080, &y, 1920, &u, 960, &v, 960);
//! let mut out = Vec::new();
//! let info = enc.encode(&frame, None, &mut out).unwrap();
//! assert!(info.idr);
//! ```

#![forbid(unsafe_code)]

mod bits;
mod cavlc;
mod deblock;
mod inter;
mod intra;
mod mb;
mod params;
mod picture;
mod rc;
mod scroll;
mod slice;
mod tables;
mod transform;

use std::sync::{Barrier, Mutex};
use std::time::Instant;

use bits::{NalType, write_nal};
use deblock::{BandPlanes, deblock_band};
use mb::MbInfo;
pub use params::Color;
use params::{SliceHeader, Sps, level_for, max_mv_y, pps_rbsp};
use picture::{Picture, Plane};
use rc::{FramePlan, RateControl, SlicePlan};
use slice::{Analysis, Band, FrameCtx, SliceCoder, SliceStats, Source};

/// How the deblocking filter runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Deblocking {
    /// On, except across slice edges (`disable_deblocking_filter_idc` 2): each slice filters
    /// its own band in parallel.
    #[default]
    WithinSlices,
    /// On across every edge (idc 0), in a second pass over the whole picture after the slices.
    Full,
    /// Off (idc 1).
    Off,
}

impl Deblocking {
    fn idc(self) -> u8 {
        match self {
            Deblocking::Full => 0,
            Deblocking::Off => 1,
            Deblocking::WithinSlices => 2,
        }
    }
}

/// Encoder settings. [`Config::new`] fills in the defaults.
#[derive(Clone, Debug)]
pub struct Config {
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    /// Target bitrate in bits per second.
    pub bitrate: u64,
    /// Number of slices, coded in parallel; 0 picks one per core, up to 8 and the macroblock
    /// rows.
    pub slices: usize,
    pub deblocking: Deblocking,
    /// VBV size in frames at the target bitrate.
    pub vbv_frames: f64,
    /// How much larger than an average frame an IDR may be.
    pub idr_size_factor: f64,
    /// A hard cap on any frame's size in bytes, on top of the VBV.
    pub max_frame_bytes: Option<usize>,
    pub qp_min: u8,
    pub qp_max: u8,
    /// A constant QP instead of rate control.
    pub fixed_qp: Option<u8>,
    pub color: Color,
    /// Detect scrolls and moves to seed the motion search.
    pub scroll_detection: bool,
    /// Motion search range around the best predictor, in whole samples.
    pub search_range: u32,
    /// Refine motion vectors to quarter samples.
    pub subpel: bool,
    /// Re-code static macroblocks that were coded coarsely (after an IDR or a burst of change)
    /// when a frame leaves budget over, so a still screen sharpens over a few frames.
    pub refresh: bool,
    /// The QP refreshing aims for; macroblocks quantised at least 4 above it are refreshed.
    pub refresh_qp: u8,
}

impl Config {
    pub fn new(width: u32, height: u32, fps: f64, bitrate: u64) -> Self {
        Self {
            width,
            height,
            fps,
            bitrate,
            slices: 0,
            deblocking: Deblocking::default(),
            vbv_frames: 1.0,
            idr_size_factor: 3.0,
            max_frame_bytes: None,
            qp_min: 12,
            qp_max: 51,
            fixed_qp: None,
            color: Color::default(),
            scroll_detection: true,
            search_range: 16,
            subpel: true,
            refresh: true,
            refresh_qp: 24,
        }
    }
}

/// A frame in I420: three planes with their strides. `y` holds at least `height` rows of
/// `y_stride`, and `u` and `v` hold `(height + 1) / 2` rows of their strides.
#[derive(Clone, Copy, Debug)]
pub struct I420Frame<'a> {
    pub width: u32,
    pub height: u32,
    pub y: &'a [u8],
    pub y_stride: usize,
    pub u: &'a [u8],
    pub u_stride: usize,
    pub v: &'a [u8],
    pub v_stride: usize,
    /// Capture time in microseconds. When given, the rate control's buffer drains by the real
    /// time between frames (frames come only when the screen changes); otherwise by one frame
    /// interval.
    pub timestamp_us: Option<u64>,
}

impl<'a> I420Frame<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        width: u32,
        height: u32,
        y: &'a [u8],
        y_stride: usize,
        u: &'a [u8],
        u_stride: usize,
        v: &'a [u8],
        v_stride: usize,
    ) -> Self {
        Self {
            width,
            height,
            y,
            y_stride,
            u,
            u_stride,
            v,
            v_stride,
            timestamp_us: None,
        }
    }
}

/// Which 16x16 macroblocks changed since the previous frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamageMap {
    mb_w: usize,
    mb_h: usize,
    bits: Vec<u64>,
}

impl DamageMap {
    /// An empty map for a frame of `width` x `height`.
    pub fn new(width: u32, height: u32) -> Self {
        let mb_w = (width as usize).div_ceil(16);
        let mb_h = (height as usize).div_ceil(16);
        Self {
            mb_w,
            mb_h,
            bits: vec![0; (mb_w * mb_h).div_ceil(64)],
        }
    }

    /// A map with every macroblock damaged.
    pub fn full(width: u32, height: u32) -> Self {
        let mut d = Self::new(width, height);
        d.add_rect(0, 0, width, height);
        d
    }

    pub fn mb_width(&self) -> usize {
        self.mb_w
    }

    pub fn mb_height(&self) -> usize {
        self.mb_h
    }

    /// Marks macroblock (mx, my); out of range is ignored.
    pub fn mark(&mut self, mx: usize, my: usize) {
        if mx < self.mb_w && my < self.mb_h {
            let i = my * self.mb_w + mx;
            self.bits[i / 64] |= 1 << (i % 64);
        }
    }

    /// Marks every macroblock the rectangle of samples touches (clipped to the frame).
    pub fn add_rect(&mut self, x: u32, y: u32, w: u32, h: u32) {
        if w == 0 || h == 0 {
            return;
        }
        let x0 = x as usize / 16;
        let y0 = y as usize / 16;
        let x1 = ((x as usize + w as usize).div_ceil(16)).min(self.mb_w);
        let y1 = ((y as usize + h as usize).div_ceil(16)).min(self.mb_h);
        for my in y0..y1 {
            for mx in x0..x1 {
                self.mark(mx, my);
            }
        }
    }

    pub fn is_damaged(&self, mx: usize, my: usize) -> bool {
        let i = my * self.mb_w + mx;
        self.bits[i / 64] & (1 << (i % 64)) != 0
    }

    pub fn count(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&b| b == 0)
    }

    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

/// What [`Encoder::encode`] produced.
#[derive(Clone, Debug, PartialEq)]
pub struct FrameInfo {
    pub idr: bool,
    /// Bytes appended to the output.
    pub bytes: usize,
    /// Average QP of the coded macroblocks (the frame QP when none was coded).
    pub qp_avg: f32,
    pub encode_us: u64,
    pub slices: usize,
    /// Macroblocks coded as P_Skip, intra, and in all.
    pub skipped_mbs: usize,
    pub intra_mbs: usize,
    pub mbs: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The configuration cannot be encoded; the text says why.
    Config(String),
    /// The frame's size differs from the encoder's.
    FrameSize {
        expected: (u32, u32),
        got: (u32, u32),
    },
    /// A plane is shorter than its stride and the frame's height need.
    PlaneTooSmall(&'static str),
    /// The damage map's size differs from the frame's.
    DamageSize,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Config(why) => write!(f, "invalid encoder configuration: {why}"),
            Error::FrameSize { expected, got } => write!(
                f,
                "frame is {}x{}, the encoder is {}x{}",
                got.0, got.1, expected.0, expected.1
            ),
            Error::PlaneTooSmall(plane) => write!(f, "the {plane} plane is too small"),
            Error::DamageSize => write!(f, "the damage map's size differs from the frame's"),
        }
    }
}

impl std::error::Error for Error {}

/// The H.264 encoder: one frame in, one access unit out.
pub struct Encoder {
    cfg: Config,
    mb_w: usize,
    mb_h: usize,
    level: u8,
    sps: Vec<u8>,
    pps: Vec<u8>,
    cur: Picture,
    refp: Picture,
    info: Vec<MbInfo>,
    ana: Vec<Analysis>,
    code: Vec<bool>,
    rc: RateControl,
    frame_num: u32,
    idr_pic_id: u32,
    force_idr: bool,
    have_ref: bool,
    /// The source in coded size, when the input is not a multiple of 16 or is too short.
    padded: [Vec<u8>; 3],
    /// The previous frame's source luma, for scroll detection.
    prev_luma: Vec<u8>,
    prev_valid: bool,
    /// Where the next refresh scan starts.
    refresh_cursor: usize,
}

impl Encoder {
    pub fn new(cfg: Config) -> Result<Self, Error> {
        if cfg.width < 16 || cfg.height < 16 || cfg.width > 8192 || cfg.height > 8192 {
            return Err(Error::Config(format!(
                "{}x{} is outside 16x16 to 8192x8192",
                cfg.width, cfg.height
            )));
        }
        if cfg.width % 2 != 0 || cfg.height % 2 != 0 {
            return Err(Error::Config("4:2:0 needs an even width and height".into()));
        }
        if !(cfg.fps > 0.0 && cfg.fps <= 1000.0) {
            return Err(Error::Config(format!("{} fps", cfg.fps)));
        }
        if cfg.bitrate < 10_000 {
            return Err(Error::Config("the bitrate is below 10 kbit/s".into()));
        }
        if cfg.qp_min > cfg.qp_max || cfg.qp_max > 51 {
            return Err(Error::Config("QPs must satisfy qp_min <= qp_max <= 51".into()));
        }
        if cfg.fixed_qp.is_some_and(|q| q > 51) {
            return Err(Error::Config("the fixed QP is above 51".into()));
        }
        let mb_w = (cfg.width as usize).div_ceil(16);
        let mb_h = (cfg.height as usize).div_ceil(16);
        let level = level_for(mb_w, mb_h, cfg.fps, cfg.bitrate);
        let sps = Sps {
            level,
            mb_w,
            mb_h,
            width: cfg.width as usize,
            height: cfg.height as usize,
            fps: cfg.fps,
            color: cfg.color,
        }
        .rbsp();
        let mut rc = RateControl::new(cfg.bitrate, cfg.fps);
        rc.vbv_frames = cfg.vbv_frames.max(0.1);
        rc.idr_factor = cfg.idr_size_factor.max(1.0);
        rc.max_frame_bits = cfg.max_frame_bytes.map(|b| b as u64 * 8);
        rc.qp_min = cfg.qp_min;
        rc.qp_max = cfg.qp_max;
        rc.fixed_qp = cfg.fixed_qp;
        let n = mb_w * mb_h;
        Ok(Self {
            mb_w,
            mb_h,
            level,
            sps,
            pps: pps_rbsp(),
            cur: Picture::new(mb_w, mb_h),
            refp: Picture::new(mb_w, mb_h),
            info: vec![
                MbInfo {
                    quant_qp: 52,
                    ..MbInfo::default()
                };
                n
            ],
            ana: vec![Analysis::default(); n],
            code: vec![true; n],
            rc,
            frame_num: 0,
            idr_pic_id: 0,
            force_idr: true,
            have_ref: false,
            padded: [Vec::new(), Vec::new(), Vec::new()],
            prev_luma: vec![0; mb_w * 16 * mb_h * 16],
            prev_valid: false,
            refresh_cursor: 0,
            cfg,
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// `level_idc` of the stream.
    pub fn level(&self) -> u8 {
        self.level
    }

    /// The WebCodecs codec string, `avc3.42c0LL`.
    pub fn codec_string(&self) -> String {
        format!("avc3.42c0{:02x}", self.level)
    }

    /// Makes the next frame an IDR, with SPS and PPS before it.
    pub fn force_idr(&mut self) {
        self.force_idr = true;
    }

    /// Changes the target bitrate from the next frame on. The level stays what the encoder was
    /// created with.
    pub fn set_bitrate(&mut self, bitrate: u64) {
        let bitrate = bitrate.max(10_000);
        self.cfg.bitrate = bitrate;
        self.rc.bitrate = bitrate;
    }

    /// Changes the deblocking filter from the next frame on.
    pub fn set_deblocking(&mut self, deblocking: Deblocking) {
        self.cfg.deblocking = deblocking;
    }

    /// Changes the frame size: the next frame is an IDR with a new SPS.
    pub fn reconfigure(&mut self, width: u32, height: u32) -> Result<(), Error> {
        let mut cfg = self.cfg.clone();
        cfg.width = width;
        cfg.height = height;
        let mut next = Encoder::new(cfg)?;
        next.idr_pic_id = self.idr_pic_id;
        next.rc.k_from(&self.rc);
        *self = next;
        Ok(())
    }

    /// The last frame's reconstruction (what a decoder shows), cropped, as I420 planes.
    pub fn reconstruction(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let w = self.cfg.width as usize;
        let h = self.cfg.height as usize;
        let crop = |p: &Plane, w: usize, h: usize| {
            let mut out = Vec::with_capacity(w * h);
            for y in 0..h {
                let o = p.row(y);
                out.extend_from_slice(&p.data[o..o + w]);
            }
            out
        };
        (
            crop(&self.refp.y, w, h),
            crop(&self.refp.u, w / 2, h / 2),
            crop(&self.refp.v, w / 2, h / 2),
        )
    }

    fn slice_rows(&self) -> Vec<(usize, usize)> {
        let n = if self.cfg.slices == 0 {
            std::thread::available_parallelism().map_or(1, |n| n.get()).min(8)
        } else {
            self.cfg.slices
        }
        .clamp(1, self.mb_h);
        let mut rows = Vec::with_capacity(n);
        let mut row0 = 0;
        for i in 0..n {
            let r = self.mb_h / n + usize::from(i < self.mb_h % n);
            rows.push((row0, r));
            row0 += r;
        }
        rows
    }

    /// Encodes one frame and appends its access unit (Annex B) to `out`. `damage` says which
    /// macroblocks changed since the previous frame; `None` means all of them.
    pub fn encode(
        &mut self,
        frame: &I420Frame,
        damage: Option<&DamageMap>,
        out: &mut Vec<u8>,
    ) -> Result<FrameInfo, Error> {
        let start = Instant::now();
        if (frame.width, frame.height) != (self.cfg.width, self.cfg.height) {
            return Err(Error::FrameSize {
                expected: (self.cfg.width, self.cfg.height),
                got: (frame.width, frame.height),
            });
        }
        let (w, h) = (frame.width as usize, frame.height as usize);
        if frame.y_stride < w || frame.y.len() < frame.y_stride * (h - 1) + w {
            return Err(Error::PlaneTooSmall("Y"));
        }
        if frame.u_stride < w / 2 || frame.u.len() < frame.u_stride * (h / 2 - 1) + w / 2 {
            return Err(Error::PlaneTooSmall("U"));
        }
        if frame.v_stride < w / 2 || frame.v.len() < frame.v_stride * (h / 2 - 1) + w / 2 {
            return Err(Error::PlaneTooSmall("V"));
        }
        if let Some(d) = damage
            && (d.mb_w, d.mb_h) != (self.mb_w, self.mb_h)
        {
            return Err(Error::DamageSize);
        }

        let idr = self.force_idr || !self.have_ref;
        let (mb_w, mb_h) = (self.mb_w, self.mb_h);
        for my in 0..mb_h {
            for mx in 0..mb_w {
                self.code[my * mb_w + mx] = idr || damage.is_none_or(|d| d.is_damaged(mx, my));
            }
        }
        let damaged = self.code.iter().filter(|&&c| c).count();
        if idr {
            self.frame_num = 0;
            self.rc.reset_buffer();
        }
        self.rc.drain(frame.timestamp_us);

        // Everything below borrows the encoder's parts separately.
        let mut source_bufs = std::mem::take(&mut self.padded);
        let src = Encoder::source_with(&mut source_bufs, mb_w, mb_h, frame);
        if !idr && self.cfg.refresh && damaged * 4 < mb_w * mb_h {
            self.select_refresh(src);
        }
        let coded = self.code.iter().filter(|&&c| c).count();

        let mv_max = [8188, max_mv_y(self.level)];
        let global = if !idr && self.cfg.scroll_detection && self.prev_valid && damaged > 0 {
            self.detect_scroll(src).map(|g| {
                [
                    (g[0] * 4).clamp(-mv_max[0], mv_max[0]),
                    (g[1] * 4).clamp(-mv_max[1], mv_max[1]),
                ]
            })
        } else {
            None
        };

        let header = SliceHeader {
            first_mb: 0,
            idr,
            frame_num: self.frame_num,
            idr_pic_id: self.idr_pic_id,
            qp: 26,
            deblock: self.cfg.deblocking.idc(),
        };
        let slices = self.slice_rows();
        let n = slices.len();
        let post_deblock = self.cfg.deblocking == Deblocking::Full && n > 1;
        let in_slice_deblock = match self.cfg.deblocking {
            Deblocking::Off => false,
            Deblocking::WithinSlices => true,
            Deblocking::Full => n == 1,
        };
        let analysis_qp = self.rc.last_qp(idr);
        let total_coded = coded;

        let ctx = FrameCtx {
            mb_w,
            mb_h,
            src,
            refp: if idr { None } else { Some(&self.refp) },
            header,
            code: &self.code,
            global,
            mv_max,
            search_range: self.cfg.search_range.clamp(1, 64) as i32,
            subpel: self.cfg.subpel,
        };
        let rc = &self.rc;

        // Split the reconstruction and the records into one band per slice.
        let mut bands = Vec::with_capacity(n);
        {
            let cur = &mut self.cur;
            let (ys, cs) = (cur.y.stride, cur.u.stride);
            let (ypad, cpad) = (cur.y.pad, cur.u.pad);
            let mut y_rest = &mut cur.y.data[ypad * ys..(ypad + mb_h * 16) * ys];
            let mut u_rest = &mut cur.u.data[cpad * cs..(cpad + mb_h * 8) * cs];
            let mut v_rest = &mut cur.v.data[cpad * cs..(cpad + mb_h * 8) * cs];
            let mut info_rest = &mut self.info[..];
            let mut ana_rest = &mut self.ana[..];
            for &(row0, rows) in &slices {
                let (y, yr) = y_rest.split_at_mut(rows * 16 * ys);
                let (u, ur) = u_rest.split_at_mut(rows * 8 * cs);
                let (v, vr) = v_rest.split_at_mut(rows * 8 * cs);
                let (info, ir) = info_rest.split_at_mut(rows * mb_w);
                let (ana, ar) = ana_rest.split_at_mut(rows * mb_w);
                y_rest = yr;
                u_rest = ur;
                v_rest = vr;
                info_rest = ir;
                ana_rest = ar;
                bands.push(Band {
                    row0,
                    rows,
                    planes: BandPlanes {
                        y,
                        u,
                        v,
                        ys,
                        cs,
                        ypad,
                        cpad,
                    },
                    info,
                    ana,
                });
            }
        }

        let shared = Mutex::new((vec![0u64; n], None::<FramePlan>));
        let barrier = Barrier::new(n);
        let (ywidth, cwidth) = (mb_w * 16, mb_w * 8);
        let run = |i: usize, band: &mut Band| -> SliceStats {
            let mut coder = SliceCoder::new(&ctx, band);
            let cplx = coder.analyse(analysis_qp);
            shared.lock().unwrap().0[i] = cplx;
            if barrier.wait().is_leader() {
                let mut s = shared.lock().unwrap();
                let total: u64 = s.0.iter().sum();
                s.1 = Some(rc.plan(idr, total as f64, total_coded));
            }
            barrier.wait();
            let (plan, share) = {
                let s = shared.lock().unwrap();
                let total: u64 = s.0.iter().sum();
                let share = if total > 0 {
                    s.0[i] as f64 / total as f64
                } else {
                    1.0 / n as f64
                };
                (s.1.unwrap(), share)
            };
            let slice_plan = SlicePlan {
                frame_qp: plan.qp,
                qp_min: rc.qp_min,
                qp_max: rc.qp_max,
                budget: if plan.target_bits == f64::MAX {
                    f64::MAX
                } else {
                    plan.target_bits * share
                },
                cap: if plan.cap_bits == f64::MAX {
                    f64::MAX
                } else {
                    plan.cap_bits * (share * 0.8 + 0.2 / n as f64)
                },
                k: plan.k,
                complexity: cplx as f64,
            };
            let coder = SliceCoder::new(&ctx, band);
            let stats = coder.encode(slice_plan);
            if in_slice_deblock {
                deblock_band(&mut band.planes, band.info, mb_w, 0, None);
            }
            if !post_deblock {
                let p = &mut band.planes;
                Plane::extend_rows(p.y, p.ys, ywidth, p.ypad);
                Plane::extend_rows(p.u, p.cs, cwidth, p.cpad);
                Plane::extend_rows(p.v, p.cs, cwidth, p.cpad);
            }
            stats
        };
        let results: Vec<SliceStats> = if n == 1 {
            vec![run(0, &mut bands[0])]
        } else {
            std::thread::scope(|s| {
                let handles: Vec<_> = bands
                    .iter_mut()
                    .enumerate()
                    .map(|(i, band)| s.spawn(move || run(i, band)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("a slice thread panicked"))
                    .collect()
            })
        };
        drop(bands);
        let frame_qp = shared.lock().unwrap().1.map_or(26, |p| p.qp);
        drop(ctx);

        if post_deblock {
            let cur = &mut self.cur;
            let (ys, cs) = (cur.y.stride, cur.u.stride);
            let (ypad, cpad) = (cur.y.pad, cur.u.pad);
            let mut planes = BandPlanes {
                y: &mut cur.y.data[ypad * ys..(ypad + mb_h * 16) * ys],
                u: &mut cur.u.data[cpad * cs..(cpad + mb_h * 8) * cs],
                v: &mut cur.v.data[cpad * cs..(cpad + mb_h * 8) * cs],
                ys,
                cs,
                ypad,
                cpad,
            };
            deblock_band(&mut planes, &self.info, mb_w, 0, None);
            self.cur.extend();
        } else {
            self.cur.y.extend_top_bottom();
            self.cur.u.extend_top_bottom();
            self.cur.v.extend_top_bottom();
        }

        // The access unit.
        let before = out.len();
        if idr {
            write_nal(out, 3, NalType::Sps, &self.sps);
            write_nal(out, 3, NalType::Pps, &self.pps);
        }
        let kind = if idr { NalType::Idr } else { NalType::Slice };
        let mut predicted = 0.0;
        let mut qp_sum = 0;
        let mut qp_n = 0;
        let (mut skipped, mut intra) = (0, 0);
        for s in &results {
            write_nal(out, if idr { 3 } else { 2 }, kind, &s.rbsp);
            predicted += s.predicted;
            qp_sum += s.qp_sum;
            qp_n += s.coded;
            skipped += s.skipped;
            intra += s.intra;
        }
        let qp_avg = if qp_n > 0 {
            qp_sum as f64 / qp_n as f64
        } else {
            f64::from(frame_qp)
        };
        let bytes = out.len() - before;
        self.rc.update(idr, (bytes * 8) as f64, predicted, qp_n, qp_avg);

        // The previous source luma for the next scroll detection.
        if self.cfg.scroll_detection {
            let cw = mb_w * 16;
            for my in 0..mb_h {
                for mx in 0..mb_w {
                    if !self.code[my * mb_w + mx] {
                        continue;
                    }
                    for y in my * 16..my * 16 + 16 {
                        let s = y * src.ys + mx * 16;
                        let d = y * cw + mx * 16;
                        self.prev_luma[d..d + 16].copy_from_slice(&src.y[s..s + 16]);
                    }
                }
            }
            self.prev_valid = true;
        }
        self.padded = source_bufs;

        std::mem::swap(&mut self.cur, &mut self.refp);
        self.have_ref = true;
        if idr {
            self.force_idr = false;
            self.idr_pic_id = (self.idr_pic_id + 1) % 65536;
        }
        self.frame_num = (self.frame_num + 1) % (1 << params::LOG2_MAX_FRAME_NUM);

        Ok(FrameInfo {
            idr,
            bytes,
            qp_avg: qp_avg as f32,
            encode_us: start.elapsed().as_micros() as u64,
            slices: n,
            skipped_mbs: skipped,
            intra_mbs: intra,
            mbs: mb_w * mb_h,
        })
    }

    fn source_with<'a>(
        bufs: &'a mut [Vec<u8>; 3],
        mb_w: usize,
        mb_h: usize,
        frame: &I420Frame<'a>,
    ) -> Source<'a> {
        let (cw, ch) = (mb_w * 16, mb_h * 16);
        let (fw, fh) = (frame.width as usize, frame.height as usize);
        if fw == cw && fh == ch && frame.u_stride == frame.v_stride {
            return Source {
                y: frame.y,
                ys: frame.y_stride,
                u: frame.u,
                v: frame.v,
                cs: frame.u_stride,
            };
        }
        fn pad(dst: &mut Vec<u8>, src: &[u8], stride: usize, w: usize, h: usize, cw: usize, ch: usize) {
            dst.resize(cw * ch, 0);
            for y in 0..ch {
                let sy = y.min(h - 1);
                let row = &src[sy * stride..sy * stride + w];
                let out = &mut dst[y * cw..y * cw + cw];
                out[..w].copy_from_slice(row);
                let last = row[w - 1];
                out[w..].fill(last);
            }
        }
        let [py, pu, pv] = bufs;
        pad(py, frame.y, frame.y_stride, fw, fh, cw, ch);
        pad(pu, frame.u, frame.u_stride, fw / 2, fh / 2, cw / 2, ch / 2);
        pad(pv, frame.v, frame.v_stride, fw / 2, fh / 2, cw / 2, ch / 2);
        Source {
            y: py,
            ys: cw,
            u: pu,
            v: pv,
            cs: cw / 2,
        }
    }

    /// Marks static macroblocks for re-coding, while their estimated cost fits half a frame's
    /// budget: those quantised well above `refresh_qp` whose reference still differs from the
    /// source. The scan continues where the last one stopped.
    fn select_refresh(&mut self, src: Source) {
        let goal = self.cfg.refresh_qp.max(self.cfg.qp_min);
        let budget = self.rc.refresh_budget();
        if budget <= 0.0 {
            return;
        }
        let k = self.rc.k_p();
        let step = rc::qstep(goal);
        let n = self.mb_w * self.mb_h;
        let mut spent = 0.0;
        for visited in 0..n {
            let i = (self.refresh_cursor + visited) % n;
            if self.code[i] || self.info[i].quant_qp < goal + 4 {
                continue;
            }
            let (mx, my) = (i % self.mb_w, i / self.mb_w);
            let so = my * 16 * src.ys + mx * 16;
            let ro = self.refp.y.row(my * 16) + mx * 16;
            let sad = inter::sad16(&src.y[so..], src.ys, &self.refp.y.data[ro..], self.refp.y.stride);
            if sad < 256 {
                // Already as good as the goal would make it.
                self.info[i].quant_qp = goal;
                continue;
            }
            spent += k * f64::from(sad) / step + 24.0;
            self.code[i] = true;
            if spent > budget {
                self.refresh_cursor = (i + 1) % n;
                return;
            }
        }
        self.refresh_cursor = 0;
    }

    /// The scroll or move of the damaged region's bounding box, in whole samples.
    fn detect_scroll(&self, src: Source) -> Option<[i32; 2]> {
        let (mut x0, mut x1, mut y0, mut y1) = (usize::MAX, 0, usize::MAX, 0);
        for my in 0..self.mb_h {
            for mx in 0..self.mb_w {
                if self.code[my * self.mb_w + mx] {
                    x0 = x0.min(mx);
                    x1 = x1.max(mx + 1);
                    y0 = y0.min(my);
                    y1 = y1.max(my + 1);
                }
            }
        }
        if x1 == 0 {
            return None;
        }
        let (cw, ch) = (self.mb_w * 16, self.mb_h * 16);
        let cur = scroll::Luma {
            data: src.y,
            stride: src.ys,
            width: cw,
            height: ch,
        };
        let prev = scroll::Luma {
            data: &self.prev_luma,
            stride: cw,
            width: cw,
            height: ch,
        };
        let max_shift = (ch / 2).min(max_mv_y(self.level) as usize / 4);
        scroll::detect(cur, prev, (x0 * 16, x1 * 16, y0 * 16, y1 * 16), max_shift)
    }
}

