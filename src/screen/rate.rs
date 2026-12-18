//! When a layer makes an IDR, and what bitrate it aims at (screens.md, Video and Feedback).
//! Time is passed in, in milliseconds. No I/O here.

use std::collections::{HashMap, VecDeque};

use crate::protocol::ViewerId;

use super::wire::Report;

/// The fewest milliseconds between two requested IDRs of one layer.
pub const IDR_GAP_MS: u64 = 250;
/// A safety IDR comes at least this often.
pub const IDR_SAFETY_MS: u64 = 10_000;

/// Why a frame is an IDR, which decides how large it may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idr {
    /// A layer starts, a viewer joins, or one recovers: the first picture someone sees, given
    /// about four frame-times so it is not starved.
    Entry,
    /// The periodic safety IDR, held to the usual one-frame cap.
    Periodic,
}

/// One layer's IDR decisions: the first frame, one per 250 ms when asked, one per 10 s anyway.
/// Every request inside the window is served by the same IDR.
#[derive(Debug, Default)]
pub struct Keyframes {
    last: Option<u64>,
    pending: bool,
    /// IDRs made since [`Keyframes::take_count`].
    count: u32,
}

impl Keyframes {
    /// A viewer, or the relay for a new subscriber, asks for one.
    pub fn request(&mut self) {
        self.pending = true;
    }

    /// Starts over, as a layer that stopped and starts again: its next frame is an IDR.
    pub fn reset(&mut self) {
        self.last = None;
    }

    /// Whether the frame encoded now must be an IDR, and why: a layer's first frame or one
    /// asked for (a join, a recovery) is an entry, the 10 s one is periodic. Counts it.
    pub fn next_idr(&mut self, now_ms: u64) -> Option<Idr> {
        let why = match self.last {
            None => Some(Idr::Entry),
            Some(last) => {
                let since = now_ms.saturating_sub(last);
                if self.pending && since >= IDR_GAP_MS {
                    Some(Idr::Entry)
                } else if since >= IDR_SAFETY_MS {
                    Some(Idr::Periodic)
                } else {
                    None
                }
            }
        };
        if why.is_some() {
            self.last = Some(now_ms);
            self.pending = false;
            self.count += 1;
        }
        why
    }

    pub fn take_count(&mut self) -> u32 {
        std::mem::take(&mut self.count)
    }
}

/// A viewer's reports count once it has stayed on the layer this long.
pub const SETTLE_MS: u64 = 5_000;
/// Reports older than this no longer count.
pub const STALE_MS: u64 = 3_000;
/// Jitter above this, and above twice the viewer's own recent minimum, is congestion.
pub const JITTER_FLOOR_MS: f32 = 20.0;
const JITTER_WINDOW_MS: u64 = 10_000;
/// At most one cut per this long.
const CUT_GAP_MS: u64 = 2_000;
/// Clean time before the target rises again.
const CLEAN_MS: u64 = 5_000;

struct Reporter {
    /// When this viewer's run of reports on the layer began.
    since_ms: u64,
    last_ms: u64,
    report: Report,
    jitter: VecDeque<(u64, f32)>,
}

impl Reporter {
    fn congested(&self) -> bool {
        let floor = self
            .jitter
            .iter()
            .map(|(_, j)| *j)
            .fold(f32::INFINITY, f32::min);
        self.report.skipped_groups > 0
            || (self.report.jitter_ms > JITTER_FLOOR_MS && self.report.jitter_ms > 2.0 * floor)
    }
}

/// One layer's target bitrate: AIMD on its viewers' reports, in 1 s steps. Cut to 80% when a
/// settled viewer lags, at most every 2 s and never below 30% of the default; up 5% a second
/// after 5 clean seconds.
pub struct Bitrate {
    default: u32,
    target: u32,
    last_cut: Option<u64>,
    clean_since: u64,
    reporters: HashMap<ViewerId, Reporter>,
}

impl Bitrate {
    pub fn new(default_bps: u32, now_ms: u64) -> Bitrate {
        Bitrate {
            default: default_bps,
            target: default_bps,
            last_cut: None,
            clean_since: now_ms,
            reporters: HashMap::new(),
        }
    }

    pub fn target(&self) -> u32 {
        self.target
    }

    pub fn default_bps(&self) -> u32 {
        self.default
    }

    /// A viewer's report for this layer.
    pub fn report(&mut self, viewer: &ViewerId, report: Report, now_ms: u64) {
        let reporter = self
            .reporters
            .entry(viewer.clone())
            .or_insert_with(|| Reporter {
                since_ms: now_ms,
                last_ms: now_ms,
                report: Report::default(),
                jitter: VecDeque::new(),
            });
        if now_ms.saturating_sub(reporter.last_ms) > STALE_MS {
            reporter.since_ms = now_ms;
            reporter.jitter.clear();
        }
        reporter.last_ms = now_ms;
        reporter.jitter.push_back((now_ms, report.jitter_ms));
        while reporter
            .jitter
            .front()
            .is_some_and(|(at, _)| now_ms.saturating_sub(*at) > JITTER_WINDOW_MS)
        {
            reporter.jitter.pop_front();
        }
        reporter.report = report;
    }

    /// Viewers that reported on this layer within [`STALE_MS`].
    pub fn viewers(&self, now_ms: u64) -> u32 {
        self.reporters
            .values()
            .filter(|r| now_ms.saturating_sub(r.last_ms) <= STALE_MS)
            .count() as u32
    }

    /// One step, once a second. The new target when it changed.
    pub fn step(&mut self, now_ms: u64) -> Option<u32> {
        self.reporters
            .retain(|_, r| now_ms.saturating_sub(r.last_ms) <= 4 * STALE_MS);
        let congested = self.reporters.values().any(|r| {
            now_ms.saturating_sub(r.last_ms) <= STALE_MS
                && now_ms.saturating_sub(r.since_ms) >= SETTLE_MS
                && r.congested()
        });
        let before = self.target;
        if congested {
            self.clean_since = now_ms;
            if self
                .last_cut
                .is_none_or(|at| now_ms.saturating_sub(at) >= CUT_GAP_MS)
            {
                let floor = self.default / 10 * 3;
                self.target = (self.target / 5 * 4).max(floor);
                self.last_cut = Some(now_ms);
            }
        } else if now_ms.saturating_sub(self.clean_since) >= CLEAN_MS {
            self.target = (self.target + self.target / 20).min(self.default);
        }
        (self.target != before).then_some(self.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idrs_come_first_on_request_and_on_a_timer() {
        let mut keys = Keyframes::default();
        assert_eq!(keys.next_idr(1_000), Some(Idr::Entry), "the first frame");
        assert_eq!(keys.next_idr(1_016), None);
        keys.request();
        assert_eq!(keys.next_idr(1_100), None, "inside 250 ms");
        keys.request();
        assert_eq!(
            keys.next_idr(1_250),
            Some(Idr::Entry),
            "both requests, one IDR"
        );
        assert_eq!(keys.next_idr(1_600), None, "nothing pending");
        assert_eq!(keys.next_idr(11_250), Some(Idr::Periodic), "the safety IDR");
        keys.reset();
        assert_eq!(keys.next_idr(11_260), Some(Idr::Entry), "a restarted layer");
        assert_eq!(keys.take_count(), 4);
        assert_eq!(keys.take_count(), 0);
    }

    fn viewer(n: u8) -> ViewerId {
        ViewerId::try_from(format!("{n:032x}")).unwrap()
    }

    fn report(skipped: u32, jitter: f32) -> Report {
        Report {
            skipped_groups: skipped,
            jitter_ms: jitter,
            ..Report::default()
        }
    }

    #[test]
    fn a_settled_lagging_viewer_cuts_and_a_clean_run_restores() {
        let mut rate = Bitrate::new(10_000_000, 0);
        let mut t = 0;
        // Settling: a fresh viewer's skips do not count for 5 s.
        while t < 5_000 {
            rate.report(&viewer(1), report(1, 3.0), t);
            assert_eq!(rate.step(t), None, "{t}");
            t += 1_000;
        }
        rate.report(&viewer(1), report(1, 3.0), t);
        assert_eq!(rate.step(t), Some(8_000_000));
        t += 1_000;
        rate.report(&viewer(1), report(1, 3.0), t);
        assert_eq!(rate.step(t), None, "one cut per 2 s");
        let mut cuts = vec![];
        for _ in 0..20 {
            t += 1_000;
            rate.report(&viewer(1), report(2, 3.0), t);
            cuts.extend(rate.step(t));
        }
        assert_eq!(cuts.last(), Some(&3_000_000), "the floor is 30%");
        // Clean: 5 s later it climbs 5% a second, up to the default.
        let mut rises = vec![];
        for _ in 0..60 {
            t += 1_000;
            rate.report(&viewer(1), report(0, 3.0), t);
            rises.extend(rate.step(t));
        }
        assert_eq!(rises.first(), Some(&3_150_000));
        assert_eq!(rate.target(), 10_000_000);
        assert_eq!(rate.viewers(t), 1);
    }

    #[test]
    fn jitter_counts_against_the_viewers_own_floor() {
        let mut rate = Bitrate::new(1_000_000, 0);
        for t in (0..=6_000).step_by(1_000) {
            // A steady 30 ms is this viewer's normal: no cut.
            rate.report(&viewer(1), report(0, 30.0), t);
            assert_eq!(rate.step(t), None);
        }
        rate.report(&viewer(1), report(0, 70.0), 7_000);
        assert_eq!(rate.step(7_000), Some(800_000));
        // A stale viewer no longer counts.
        assert_eq!(rate.step(11_000), None);
        assert_eq!(rate.viewers(11_000), 0);
    }
}
