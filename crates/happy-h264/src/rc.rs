//! Rate control: CBR with a VBV of about one frame. Each frame's QP comes from a target size and
//! a model `bits ≈ k · complexity · qstep(QP)^-α` whose `k` adapts per frame type; inside a frame,
//! each slice re-plans its QP at every macroblock row from the bits it has spent, and a hard cap
//! stops a frame from growing past the buffer.

use std::sync::atomic::{AtomicU64, Ordering};

/// The quantiser step size for `qp` (it doubles every 6).
#[inline]
pub fn qstep(qp: u8) -> f64 {
    0.625 * f64::powf(2.0, f64::from(qp) / 6.0)
}

/// How the bits of a macroblock scale with its QP: `qstep^-ALPHA`. Bits fall faster than the
/// step grows, as more coefficients quantise to zero.
pub const ALPHA: f64 = 1.5;

/// The model's bits per unit of complexity at `qp`, without `k`.
#[inline]
pub fn rate(qp: u8) -> f64 {
    qstep(qp).powf(-ALPHA)
}

/// The Lagrange multiplier for SAD and SATD costs at `qp`, as x264 tabulates it.
#[inline]
pub fn lambda(qp: u8) -> u32 {
    (f64::powf(2.0, (f64::from(qp) - 12.0) / 6.0))
        .round()
        .max(1.0) as u32
}

#[derive(Clone, Debug)]
pub struct RateControl {
    pub bitrate: u64,
    pub fps: f64,
    /// Buffer size in frames of the average size.
    pub vbv_frames: f64,
    /// How much larger than an average frame an IDR may be.
    pub idr_factor: f64,
    pub max_frame_bits: Option<u64>,
    pub qp_min: u8,
    pub qp_max: u8,
    pub fixed_qp: Option<u8>,
    /// Bits sent beyond what the channel drained so far.
    fullness: f64,
    last_ts: Option<u64>,
    k: [f64; 2],
    last_qp: [f64; 2],
}

/// The plan for one frame.
#[derive(Clone, Copy, Debug)]
pub struct FramePlan {
    pub qp: u8,
    pub target_bits: f64,
    pub cap_bits: f64,
}

impl RateControl {
    pub fn new(bitrate: u64, fps: f64) -> Self {
        Self {
            bitrate,
            fps,
            vbv_frames: 1.0,
            idr_factor: 3.0,
            max_frame_bits: None,
            qp_min: 12,
            qp_max: 51,
            fixed_qp: None,
            fullness: 0.0,
            last_ts: None,
            k: [3.0, 3.0],
            last_qp: [30.0, 30.0],
        }
    }

    pub fn frame_bits(&self) -> f64 {
        self.bitrate as f64 / self.fps
    }

    /// Drains the buffer for the time since the last frame: `timestamp_us` when known, else one
    /// frame interval.
    pub fn drain(&mut self, timestamp_us: Option<u64>) {
        let elapsed = match (timestamp_us, self.last_ts) {
            (Some(now), Some(last)) if now > last => (now - last) as f64 / 1e6,
            (Some(_), Some(_)) => 0.0,
            _ => 1.0 / self.fps,
        };
        if timestamp_us.is_some() {
            self.last_ts = timestamp_us;
        }
        self.fullness = (self.fullness - elapsed * self.bitrate as f64).max(0.0);
    }

    /// Picks the frame's QP for the total `complexity` of what it codes. `count` is the number of
    /// coded macroblocks, whose headers cost bits whatever the QP.
    pub fn plan(&self, idr: bool, complexity: f64, count: usize) -> FramePlan {
        let t = usize::from(idr);
        let fb = self.frame_bits();
        let vbv = fb * self.vbv_frames;
        let (target, mut cap) = if idr {
            (fb * self.idr_factor, fb * (self.idr_factor + 1.0))
        } else {
            // Spend what the buffer has room for, spread over a few frames.
            let room = (vbv - self.fullness).max(0.0);
            let target = (fb + room * 0.25 - self.fullness * 0.5).max(fb * 0.25);
            (target, (fb + vbv - self.fullness).max(fb * 0.5))
        };
        if let Some(max) = self.max_frame_bits {
            cap = cap.min(max as f64);
        }
        let target = target.min(cap * 0.9);
        let k = self.k[t];
        if let Some(qp) = self.fixed_qp {
            return FramePlan {
                qp,
                target_bits: f64::MAX,
                cap_bits: f64::MAX,
            };
        }
        let header = if idr { 12.0 } else { 6.0 } * count as f64;
        let predict = |q: u8| k * complexity * rate(q) + header;
        let mut qp = (self.qp_min..=self.qp_max)
            .find(|&q| predict(q) <= target)
            .unwrap_or(self.qp_max);
        if !idr && complexity > 0.0 {
            // Constant quality beats chasing the model's noise: move a few steps from the last P
            // frame, and further only to keep the frame well clear of the cap.
            let last = self.last_qp[t].round() as u8;
            qp = qp.clamp(last.saturating_sub(3), last.saturating_add(3));
            qp = qp.clamp(self.qp_min, self.qp_max);
            while qp < self.qp_max && predict(qp) > cap * 0.7 {
                qp += 1;
            }
        }
        FramePlan {
            qp,
            target_bits: target,
            cap_bits: cap,
        }
    }

    /// Learns from a coded frame: `bits` it took, `predicted`, the model's `complexity · rate`
    /// summed over its macroblocks at the QPs they used, and `qp`, the frame's planned QP.
    pub fn update(&mut self, idr: bool, bits: f64, predicted: f64, count: usize, qp: u8) {
        let t = usize::from(idr);
        self.fullness += bits;
        let header = if idr { 12.0 } else { 6.0 } * count as f64;
        if predicted > 1.0 && count > 0 {
            let observed = ((bits - header).max(bits * 0.2) / predicted).clamp(0.05, 50.0);
            // Learn fast: content on a screen changes abruptly.
            self.k[t] = self.k[t] * 0.4 + observed * 0.6;
            if idr {
                // The P frames after it start near its quality.
                self.last_qp[0] = f64::from(qp) + 2.0;
            }
            self.last_qp[t] = f64::from(qp);
        }
    }

    /// Bits a P frame may spend refreshing static macroblocks: half a frame, when the buffer
    /// is not already filling.
    pub fn refresh_budget(&self) -> f64 {
        let fb = self.frame_bits();
        if self.fixed_qp.is_some() {
            return fb;
        }
        if self.fullness > fb * self.vbv_frames * 0.5 {
            return 0.0;
        }
        fb * 0.5
    }

    /// The model's coefficient for P frames.
    pub fn k_p(&self) -> f64 {
        self.k[0]
    }

    /// The average QP of the last frame of this type, for the analysis' λ.
    pub fn last_qp(&self, idr: bool) -> u8 {
        self.last_qp[usize::from(idr)].round().clamp(0.0, 51.0) as u8
    }

    /// Carries the learnt model over to a new encoder (after a size change).
    pub fn k_from(&mut self, other: &RateControl) {
        self.k = other.k;
        self.last_qp = other.last_qp;
    }

    pub fn reset_buffer(&mut self) {
        self.fullness = 0.0;
    }
}

/// What the slices of a frame have coded so far. Slices run in parallel and report each row,
/// so every slice re-plans against the whole frame's spending rather than a guessed share.
#[derive(Debug, Default)]
pub struct Progress {
    bits: AtomicU64,
    done: AtomicU64,
}

impl Progress {
    /// Adds a row's `bits` and the analysis complexity it covered.
    pub fn report(&self, bits: u64, complexity: u64) {
        self.bits.fetch_add(bits, Ordering::Relaxed);
        self.done.fetch_add(complexity, Ordering::Relaxed);
    }

    pub fn bits(&self) -> u64 {
        self.bits.load(Ordering::Relaxed)
    }
}

/// Re-plans a slice's QP at each macroblock row from what the whole frame has spent.
#[derive(Clone, Copy, Debug)]
pub struct SlicePlan<'a> {
    pub frame_qp: u8,
    pub qp_min: u8,
    pub qp_max: u8,
    /// The frame's target and cap in bits, `f64::MAX` at a fixed QP.
    pub target: f64,
    pub cap: f64,
    /// The frame's total analysis complexity.
    pub complexity: f64,
    pub progress: &'a Progress,
}

impl SlicePlan<'_> {
    /// The QP for the next row. The frame QP holds while the frame heads for its target: a
    /// constant QP gives the best quality for its size. It rises when the frame heads well
    /// past the target, and steeply near the cap, and falls a little when the frame is
    /// clearly cheaper than planned.
    pub fn row_qp(&self) -> u8 {
        if self.target == f64::MAX {
            return self.frame_qp;
        }
        let spent = self.progress.bits() as f64;
        let done = self.progress.done.load(Ordering::Relaxed) as f64;
        let mut dq = 0.0;
        if done > self.complexity * 0.1 {
            let ratio = spent * self.complexity / done / self.target;
            if ratio > 1.25 {
                dq = (6.0 * (ratio / 1.25).log2()).min(6.0);
            } else if ratio < 0.6 {
                dq = -(6.0 * (0.6 / ratio.max(1e-3)).log2()).min(2.0);
            }
        }
        if spent > self.cap * 0.7 {
            dq = dq.max(8.0);
        }
        (f64::from(self.frame_qp) + dq)
            .round()
            .clamp(f64::from(self.qp_min), f64::from(self.qp_max)) as u8
    }

    /// Whether the frame, with `own` bits this slice has not reported yet, passed `share` of
    /// its cap.
    pub fn past_cap(&self, own: u64, share: f64) -> bool {
        (self.progress.bits() + own) as f64 > self.cap * share
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_lambdas() {
        assert!((qstep(4) - 1.0).abs() < 0.01);
        assert!((qstep(28) - 16.0).abs() < 0.2);
        assert_eq!(lambda(12), 1);
        assert_eq!(lambda(30), 8);
        assert_eq!(lambda(51), 91);
    }

    #[test]
    fn a_simpler_frame_gets_a_lower_qp() {
        let rc = RateControl::new(10_000_000, 60.0);
        let hard = rc.plan(false, 4_000_000.0, 3600);
        let easy = rc.plan(false, 400_000.0, 3600);
        assert!(easy.qp < hard.qp, "{easy:?} {hard:?}");
        let idr = rc.plan(true, 4_000_000.0, 3600);
        assert!(idr.target_bits > hard.target_bits);
    }

    #[test]
    fn overspending_raises_the_row_qp() {
        let progress = Progress::default();
        let plan = SlicePlan {
            frame_qp: 30,
            qp_min: 10,
            qp_max: 51,
            target: 100_000.0,
            cap: 200_000.0,
            complexity: 1_000_000.0,
            progress: &progress,
        };
        assert_eq!(plan.row_qp(), 30);
        progress.report(50_000, 500_000);
        assert_eq!(plan.row_qp(), 30);
        progress.report(20_000, 0);
        // Heading for 140 000 bits: 6·log2(1.4 / 1.25) ≈ 1 step up.
        assert_eq!(plan.row_qp(), 31);
        progress.report(80_000, 0);
        assert_eq!(plan.row_qp(), 38);
        assert!(plan.past_cap(30_000, 0.8));
        assert!(!plan.past_cap(0, 0.8));
        let cheap = Progress::default();
        cheap.report(10_000, 500_000);
        assert_eq!(
            SlicePlan {
                progress: &cheap,
                ..plan
            }
            .row_qp(),
            28
        );
    }
}
