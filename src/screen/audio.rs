//! The PCM ring between an audio source and the encoder (screens.md, Audio). Samples arrive in
//! whatever chunks the OS delivers; they leave as 10 ms frames stamped with their capture time.

use std::collections::VecDeque;

use super::platform::AUDIO_FRAME_SAMPLES;

/// Interleaved stereo.
pub const CHANNELS: usize = 2;
/// Samples per second, per channel.
pub const RATE: u64 = 48_000;
/// At most 100 ms waits in the ring. Older audio is dropped, never queued.
pub const MAX_BUFFERED: usize = 10 * AUDIO_FRAME_SAMPLES;
/// Timestamps follow the sample count unless the clock disagrees by more than this.
pub const RESYNC_US: u64 = 20_000;
/// One frame, 480 samples per channel.
pub const FRAME_US: u64 = 10_000;

/// Interleaved f32 samples, with when the newest one arrived.
#[derive(Debug, Default)]
pub struct PcmRing {
    samples: VecDeque<f32>,
    /// When the newest sample arrived, in µs of the media clock.
    end_us: u64,
    /// Where the next frame starts if the stream ran on without a gap.
    next_us: Option<u64>,
    last_us: Option<u64>,
    dropped: u64,
}

impl PcmRing {
    /// Adds samples that arrived at `now_us`; the last of them was captured then. Whole frames
    /// (a left and a right sample) only.
    pub fn push(&mut self, samples: &[f32], now_us: u64) {
        debug_assert_eq!(samples.len() % CHANNELS, 0);
        self.samples.extend(samples);
        self.end_us = now_us;
        let excess = self.samples.len().saturating_sub(MAX_BUFFERED);
        if excess > 0 {
            self.samples.drain(..excess);
            self.dropped += excess as u64;
            self.next_us = None;
        }
    }

    /// The oldest 10 ms into `out` ([`AUDIO_FRAME_SAMPLES`] samples), and the capture time of
    /// its first sample. Frames are 10 ms apart while the source keeps time. When the clock says
    /// they are more than [`RESYNC_US`] late (a gap, a suspended sink, dropped audio) the time
    /// jumps to the clock; when they run that far ahead (a burst, or a sample clock faster than
    /// ours) frames come 5 ms apart until they meet it, so times only go up.
    pub fn pop(&mut self, out: &mut [f32]) -> Option<u64> {
        if self.samples.len() < AUDIO_FRAME_SAMPLES || out.len() < AUDIO_FRAME_SAMPLES {
            return None;
        }
        let buffered = (self.samples.len() / CHANNELS) as u64;
        let measured = self.end_us.saturating_sub(buffered * 1_000_000 / RATE);
        let at = match (self.next_us, self.last_us) {
            (Some(next), Some(last)) if measured + RESYNC_US < next => {
                measured.max(last + FRAME_US / 2)
            }
            (Some(next), _) if measured <= next + RESYNC_US => next,
            (_, Some(last)) => measured.max(last + 1),
            (_, None) => measured,
        };
        for (slot, sample) in out
            .iter_mut()
            .zip(self.samples.drain(..AUDIO_FRAME_SAMPLES))
        {
            *slot = sample;
        }
        self.last_us = Some(at);
        self.next_us = Some(at + FRAME_US);
        Some(at)
    }

    /// Samples dropped because the ring was full, since the last call.
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }
}

/// Little-endian f32 samples from `bytes`, appended to `out`, whole frames only. What is left of
/// a frame split across reads stays in `carry` for the next call.
pub fn f32le_frames(carry: &mut Vec<u8>, bytes: &[u8], out: &mut Vec<f32>) {
    const FRAME: usize = CHANNELS * 4;
    carry.extend_from_slice(bytes);
    let whole = carry.len() / FRAME * FRAME;
    out.extend(
        carry[..whole]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b)),
    );
    carry.drain(..whole);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(frames: usize, value: f32) -> Vec<f32> {
        vec![value; frames * CHANNELS]
    }

    #[test]
    fn steady_audio_is_stamped_10_ms_apart() {
        let mut ring = PcmRing::default();
        let mut out = vec![0.0; AUDIO_FRAME_SAMPLES];
        let mut stamps = Vec::new();
        // 5 ms chunks arriving with a little jitter.
        for i in 0..20u64 {
            let jitter = [3000, 0, 4000, 1000][i as usize % 4];
            ring.push(&chunk(240, i as f32), 1_000_000 + (i + 1) * 5000 + jitter);
            while let Some(at) = ring.pop(&mut out) {
                stamps.push(at);
            }
        }
        assert_eq!(stamps.len(), 10);
        assert_eq!(stamps[0], 1_000_000);
        assert!(stamps.windows(2).all(|w| w[1] - w[0] == FRAME_US));
        assert_eq!(out[0], 18.0);
        assert_eq!(out[AUDIO_FRAME_SAMPLES - 1], 19.0);
    }

    #[test]
    fn a_gap_resyncs_to_the_clock() {
        let mut ring = PcmRing::default();
        let mut out = vec![0.0; AUDIO_FRAME_SAMPLES];
        ring.push(&chunk(480, 0.0), 2_010_000);
        assert_eq!(ring.pop(&mut out), Some(2_000_000));
        // The sink was suspended for a second.
        ring.push(&chunk(480, 0.0), 3_020_000);
        assert_eq!(ring.pop(&mut out), Some(3_010_000));
        // 15 ms late is jitter: the count wins.
        ring.push(&chunk(480, 0.0), 3_045_000);
        assert_eq!(ring.pop(&mut out), Some(3_020_000));
    }

    #[test]
    fn a_burst_slews_back_without_going_back() {
        let mut ring = PcmRing::default();
        let mut out = vec![0.0; AUDIO_FRAME_SAMPLES];
        ring.push(&chunk(480, 0.0), 5_010_000);
        assert_eq!(ring.pop(&mut out), Some(5_000_000));
        // A burst whose clock says it began before the last frame.
        ring.push(&chunk(4800, 0.0), 5_050_000);
        assert_eq!(ring.pop(&mut out), Some(5_005_000));
        assert_eq!(ring.pop(&mut out), Some(5_010_000));
    }

    #[test]
    fn a_full_ring_drops_the_oldest() {
        let mut ring = PcmRing::default();
        let mut out = vec![0.0; AUDIO_FRAME_SAMPLES];
        for i in 0..12 {
            ring.push(&chunk(480, i as f32), 1_000_000 + i * 10_000);
        }
        assert_eq!(ring.take_dropped(), 2 * AUDIO_FRAME_SAMPLES as u64);
        assert_eq!(ring.take_dropped(), 0);
        assert_eq!(ring.pop(&mut out), Some(1_010_000));
        assert_eq!(out[0], 2.0);
        assert_eq!(ring.pop(&mut out), Some(1_020_000));
    }

    #[test]
    fn split_frames_wait_for_their_rest() {
        let mut carry = Vec::new();
        let mut out = Vec::new();
        let bytes: Vec<u8> = [0.5f32, -0.5, 0.25, -0.25]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        f32le_frames(&mut carry, &bytes[..11], &mut out);
        assert_eq!(out, [0.5, -0.5]);
        assert_eq!(carry.len(), 3);
        f32le_frames(&mut carry, &bytes[11..], &mut out);
        assert_eq!(out, [0.5, -0.5, 0.25, -0.25]);
        assert!(carry.is_empty());
    }
}
