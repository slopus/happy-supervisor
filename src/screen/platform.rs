//! What a screen stream needs from its OS (screens.md, The host): frames, the cursor, input,
//! and audio, each behind a trait so the stream itself is the same everywhere.

use std::sync::Arc;
use std::time::Duration;

use crate::error::Result;
use crate::protocol::{ScreenInput, ScreenSource};

use super::convert::I420;
use super::encode::Damage;
use super::input::InputSink;
use super::wire::CursorShape;

/// One captured frame, converted.
pub struct Captured {
    pub frame: Arc<I420>,
    /// What changed since the previous frame; empty for a repeat.
    pub damage: Vec<Damage>,
    /// The capture time on the host clock ([`super::mono_us`]).
    pub timestamp_us: u64,
    pub capture_ms: f32,
    pub convert_ms: f32,
}

/// Frames from a display or an app.
pub trait Source: Send {
    /// The captured size now.
    fn size(&self) -> (u32, u32);
    /// Waits up to `timeout` for a changed frame. With `force` it captures at once, changed or
    /// not. `Ok(None)` when nothing changed in time.
    fn next(&mut self, timeout: Duration, force: bool) -> Result<Option<Captured>>;
}

/// Where the cursor is and what it looks like.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PointerSample {
    /// The hotspot in captured pixels; may lie outside the frame.
    pub x: i32,
    pub y: i32,
    pub shape_id: u32,
    pub hidden: bool,
    pub grabbed: bool,
}

pub trait Pointer: Send {
    /// The cursor now. `probe_grab` allows a (cheap, rate-limited) check for a pointer grab.
    fn sample(&mut self, probe_grab: bool) -> Result<PointerSample>;
    /// Shapes seen since the last call.
    fn take_new_shapes(&mut self) -> Vec<CursorShape>;
}

/// Input into the captured display or app.
pub trait Controls: InputSink + Send {
    /// Sends what the last batch queued; an error ends the stream.
    fn flush(&mut self) -> Result<()>;
    /// The captured size changed.
    fn set_size(&mut self, width: u32, height: u32);
    /// Brings the captured app to the front before an agent acts (macOS), so keys reach it.
    fn focus(&mut self) {}
}

/// 10 ms of interleaved stereo at 48 kHz: 480 frames, 960 samples.
pub const AUDIO_FRAME_SAMPLES: usize = 960;

/// Audio of what is captured: interleaved stereo f32 at 48 kHz.
pub trait AudioSource: Send {
    /// The next 10 ms into `pcm` ([`AUDIO_FRAME_SAMPLES`] samples) and the capture time of its
    /// first sample, in µs of [`super::mono_us`]; `None` when nothing came within `timeout`
    /// (nothing plays, or the sink is suspended). An error ends the stream's audio.
    fn read(&mut self, pcm: &mut [f32], timeout: Duration) -> Result<Option<u64>>;
    /// Samples dropped since the last call because the encoder fell behind.
    fn take_dropped(&mut self) -> u64 {
        0
    }
}

/// Turns 10 ms of audio into one Opus packet. happy-opus implements it.
pub trait AudioEncoder: Send {
    fn encode(&mut self, pcm: &[f32], out: &mut Vec<u8>) -> Result<()>;
}

/// Everything a stream needs from the OS, opened for one source.
pub struct Platform {
    pub source: Box<dyn Source>,
    pub pointer: Box<dyn Pointer>,
    pub controls: Option<Box<dyn Controls>>,
    pub audio: Option<(Box<dyn AudioSource>, Box<dyn AudioEncoder>)>,
    /// What was opened, as `screen.start` reports it.
    pub resolved: ScreenSource,
    pub input: ScreenInput,
}
