//! The Linux platform: an X11 display (x11.rs), gamepads through uinput (uinput.rs).

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{ScreenInput, ScreenSource};

use super::convert::{I420, bgra_to_i420};
use super::encode::Damage;
use super::input::InputSink;
use super::platform::{AudioSource, Captured, Controls, Platform, Pointer, PointerSample, Source};
use super::wire::{CursorShape, Gamepad};
use super::x11;

/// Whether images come through MIT-SHM. The plain `GetImage` path needs no shared file.
pub const USE_SHM: bool = true;

pub fn open(source: Option<ScreenSource>) -> Result<Platform> {
    let display = match source {
        Some(ScreenSource::Display(display)) => display,
        Some(ScreenSource::App(_)) => {
            return Err(Error::new(
                ErrorKind::NotSupported,
                "app sources are macOS only: name an X11 display on Linux",
            ));
        }
        None => x11::default_display()
            .ok_or_else(|| Error::not_found("no X11 display: set DISPLAY or start Xvfb"))?,
    };
    let capture = x11::Capture::open(&display, USE_SHM)?;
    let pointer = x11::Cursor::open(&display)?;
    let (controls, input) = match x11::Input::open(&display) {
        Ok(mut input) => {
            let pads = super::uinput::Pads::open();
            let gamepad = pads.is_some();
            input.pads = pads.map(|p| Box::new(p) as Box<dyn x11::GamepadSink>);
            (
                Some(Box::new(XControls(input)) as Box<dyn Controls>),
                ScreenInput {
                    keyboard: true,
                    mouse: true,
                    gamepad,
                },
            )
        }
        Err(err) => {
            tracing::warn!("screen input is off: {err}");
            (None, ScreenInput::default())
        }
    };
    // The default sink's monitor, when there is an encoder for it. A missing sound server costs
    // the stream its audio, nothing else.
    let audio = super::new_audio_encoder().and_then(|encoder| match super::pulse::Pulse::open() {
        Ok(pulse) => Some((Box::new(pulse) as Box<dyn AudioSource>, encoder)),
        Err(err) => {
            tracing::warn!("screen audio is off: {}", err.message);
            None
        }
    });
    Ok(Platform {
        source: Box::new(XSource {
            capture,
            pool: Vec::new(),
            last: None,
        }),
        pointer: Box::new(XPointer(pointer)),
        controls,
        audio,
        resolved: ScreenSource::Display(display),
        input,
    })
}

struct XSource {
    capture: x11::Capture,
    /// Frames the layers let go of, reused.
    pool: Vec<Arc<I420>>,
    last: Option<Arc<I420>>,
}

impl XSource {
    fn frame(&mut self) -> I420 {
        let reusable = self.pool.iter().position(|f| Arc::strong_count(f) == 1);
        match reusable {
            Some(i) => Arc::try_unwrap(self.pool.swap_remove(i)).unwrap_or_default(),
            None => I420::default(),
        }
    }
}

impl Source for XSource {
    fn size(&self) -> (u32, u32) {
        (
            u32::from(self.capture.width),
            u32::from(self.capture.height),
        )
    }

    fn next(&mut self, timeout: Duration, force: bool) -> Result<Option<Captured>> {
        if !force && !self.capture.wait_damage(timeout)? {
            return Ok(None);
        }
        let started = Instant::now();
        let timestamp_us = super::mono_us();
        let (width, height) = (self.capture.width as usize, self.capture.height as usize);
        let mut frame = self.frame();
        let (pixels, rects) = match self.capture.capture() {
            Ok(captured) => captured,
            Err(err) if !x11::is_gone(&err) => {
                // The screen changed size under the request: take the new one next time.
                if self.capture.refresh_size()? {
                    return self.next(Duration::ZERO, true);
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let captured = started.elapsed();
        bgra_to_i420(pixels, width * 4, width, height, &mut frame);
        let convert_ms = (started.elapsed() - captured).as_secs_f32() * 1000.0;
        let damage = if force && rects.is_empty() {
            vec![Damage {
                x: 0,
                y: 0,
                width: width as u32,
                height: height as u32,
            }]
        } else {
            rects
                .into_iter()
                .map(|r| Damage {
                    x: u32::from(r.x),
                    y: u32::from(r.y),
                    width: u32::from(r.width),
                    height: u32::from(r.height),
                })
                .collect()
        };
        let frame = Arc::new(frame);
        if let Some(last) = self.last.replace(frame.clone()) {
            self.pool.push(last);
            self.pool.truncate(4);
        }
        Ok(Some(Captured {
            frame,
            damage,
            timestamp_us,
            capture_ms: captured.as_secs_f32() * 1000.0,
            convert_ms,
        }))
    }
}

struct XPointer(x11::Cursor);

impl Pointer for XPointer {
    fn sample(&mut self, probe_grab: bool) -> Result<PointerSample> {
        let s = self.0.sample(probe_grab)?;
        Ok(PointerSample {
            x: i32::from(s.x),
            y: i32::from(s.y),
            shape_id: s.shape_id,
            hidden: s.hidden,
            grabbed: s.grabbed,
        })
    }

    fn take_new_shapes(&mut self) -> Vec<CursorShape> {
        self.0.take_new_shapes()
    }
}

struct XControls(x11::Input);

impl InputSink for XControls {
    fn move_abs(&mut self, x: u16, y: u16) {
        self.0.move_abs(x, y)
    }
    fn move_rel(&mut self, dx: i16, dy: i16) {
        self.0.move_rel(dx, dy)
    }
    fn button(&mut self, button: u8, down: bool) {
        self.0.button(button, down)
    }
    fn wheel(&mut self, dx: i32, dy: i32) {
        self.0.wheel(dx, dy)
    }
    fn key(&mut self, usage: u16, down: bool) {
        self.0.key(usage, down)
    }
    fn text(&mut self, text: &str) {
        self.0.text(text)
    }
    fn gamepad(&mut self, pad: &Gamepad) {
        self.0.gamepad(pad)
    }
}

impl Controls for XControls {
    fn flush(&mut self) -> Result<()> {
        self.0.flush();
        match self.0.failed.take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn set_size(&mut self, width: u32, height: u32) {
        self.0.set_size(width as u16, height as u16);
    }
}

/// Whether this machine can capture at all, for NodeInfo: an X11 display may appear later, so
/// only the build decides.
pub fn gamepads_available() -> bool {
    super::uinput::available()
}
