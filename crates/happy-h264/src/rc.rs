//! Rate control: CBR with a VBV of about one frame. Each frame's QP comes from a target size and
//! a model `bits ≈ k · complexity / qstep(QP)` whose `k` adapts per frame type; inside a frame,
//! each slice re-plans its QP at every macroblock row from the bits it has spent, and a hard cap
//! stops a frame from growing past the buffer.

/// The quantiser step size for `qp` (it doubles every 6).
#[inline]
pub fn qstep(qp: u8) -> f64 {
    0.625 * f64::powf(2.0, f64::from(qp) / 6.0)
}

/// The QP whose step is closest to `step`.
pub fn qp_for_step(step: f64) -> f64 {
    6.0 * (step.max(1e-3) / 0.625).log2()
}

/// The Lagrange multiplier for SAD and SATD costs at `qp`, as x264 tabulates it.
#[inline]
pub fn lambda(qp: u8) -> u32 {
    (f64::powf(2.0, (f64::from(qp) - 12.0) / 6.0)).round().max(1.0) as u32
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
    pub k: f64,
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
                k,
            };
        }
        let header = if idr { 12.0 } else { 6.0 } * count as f64;
        let mut qp = self.qp_max;
        for q in self.qp_min..=self.qp_max {
            if k * complexity / qstep(q) + header <= target {
                qp = q;
                break;
            }
        }
        // Avoid big swings between consecutive P frames that the model alone would allow.
        if !idr && complexity > 0.0 {
            let last = self.last_qp[t];
            qp = (f64::from(qp)).clamp(last - 8.0, last + 12.0).round() as u8;
            qp = qp.clamp(self.qp_min, self.qp_max);
        }
        FramePlan {
            qp,
            target_bits: target,
            cap_bits: cap,
            k,
        }
    }

    /// Learns from a coded frame: `bits` it took and `predicted`, the model's `complexity /
    /// qstep` summed over its macroblocks at the QPs they used.
    pub fn update(&mut self, idr: bool, bits: f64, predicted: f64, count: usize, qp_avg: f64) {
        let t = usize::from(idr);
        self.fullness += bits;
        let header = if idr { 12.0 } else { 6.0 } * count as f64;
        if predicted > 1.0 && count > 0 {
            let observed = ((bits - header).max(bits * 0.2) / predicted).clamp(0.05, 50.0);
            // Learn fast: content on a screen changes abruptly.
            self.k[t] = self.k[t] * 0.4 + observed * 0.6;
            if idr {
                // A P frame of new content behaves like intra coding.
                self.k[0] = self.k[0].max(observed * 0.5);
            }
            self.last_qp[t] = qp_avg;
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

/// Re-plans the QP of a slice at a macroblock row from what it spent so far.
#[derive(Clone, Copy, Debug)]
pub struct SlicePlan {
    pub frame_qp: u8,
    pub qp_min: u8,
    pub qp_max: u8,
    pub budget: f64,
    pub cap: f64,
    pub k: f64,
    pub complexity: f64,
}

impl SlicePlan {
    /// The QP for the rest of the slice: `spent` bits so far, `predicted_done` the model's
    /// prediction (without k) for the rows done, `done` their complexity.
    pub fn row_qp(&self, spent: f64, predicted_done: f64, done: f64) -> u8 {
        if self.budget == f64::MAX {
            return self.frame_qp;
        }
        let remaining = self.complexity - done;
        if remaining <= 0.0 {
            return self.frame_qp;
        }
        // How far the model is off in this slice, trusted more as the slice goes on.
        let prior = 0.15 * self.budget;
        let rho = (spent + prior) / (self.k * predicted_done + prior);
        let left = self.budget - spent;
        let qp = if left <= self.budget * 0.02 {
            f64::from(self.frame_qp) + 10.0
        } else {
            qp_for_step(rho * self.k * remaining / left)
        };
        let lo = f64::from(self.frame_qp) - 4.0;
        let hi = f64::from(self.frame_qp) + 10.0;
        (qp.clamp(lo, hi).round() as u8).clamp(self.qp_min, self.qp_max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_lambdas() {
        assert!((qstep(4) - 1.0).abs() < 0.01);
        assert!((qstep(28) - 16.0).abs() < 0.2);
        assert!((qp_for_step(qstep(33)) - 33.0).abs() < 1e-9);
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
        let plan = SlicePlan {
            frame_qp: 30,
            qp_min: 10,
            qp_max: 51,
            budget: 100_000.0,
            cap: 200_000.0,
            k: 3.0,
            complexity: 1_000_000.0,
        };
        let on_track = plan.row_qp(50_000.0, 50_000.0 / 3.0, 500_000.0);
        let over = plan.row_qp(90_000.0, 50_000.0 / 3.0, 500_000.0);
        assert!(over > on_track + 3, "{on_track} {over}");
    }
}
