//! X11 (screens.md, The host): capture of a display's root window after DAMAGE says it changed,
//! its cursor through XFIXES, and input through XTEST. Pure Rust (x11rb); MIT-SHM images land in
//! a file under `/dev/shm` that the node reads back, so no memory is mapped.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsFd as _;
use std::os::unix::fs::FileExt as _;
use std::time::{Duration, Instant};

use x11rb::connection::{Connection as _, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::damage::{self, ConnectionExt as _};
use x11rb::protocol::shm::{self, ConnectionExt as _};
use x11rb::protocol::xfixes::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{self, ConnectionExt as _};
use x11rb::protocol::xtest::{self, ConnectionExt as _};
use x11rb::rust_connection::RustConnection;

use crate::error::{Error, ErrorKind, Result};

use super::input::InputSink;
use super::wire::{CursorShape, Gamepad, MAX_SHAPE_SIDE, button};

/// A changed area, in source pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

fn connect(display: &str) -> Result<(RustConnection, xproto::Screen)> {
    let (conn, screen) = RustConnection::connect(Some(display))
        .map_err(|err| Error::not_found(format!("cannot open X11 display {display}: {err}")))?;
    let screen = conn.setup().roots[screen].clone();
    Ok((conn, screen))
}

fn gone(display: &str, err: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Io,
        format!("the X server on {display} closed the connection: {err}"),
    )
}

/// Whether an error came from losing the display.
pub fn is_gone(err: &Error) -> bool {
    err.kind == ErrorKind::Io && err.message.starts_with("the X server on ")
}

/// The X server with the lowest display number that has a socket.
pub fn default_display() -> Option<String> {
    if let Ok(display) = std::env::var("DISPLAY")
        && !display.is_empty()
    {
        return Some(display);
    }
    let mut numbers: Vec<u32> = std::fs::read_dir("/tmp/.X11-unix")
        .ok()?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name();
            name.to_str()?.strip_prefix('X')?.parse().ok()
        })
        .collect();
    numbers.sort();
    numbers.first().map(|n| format!(":{n}"))
}

/// Captures one display's root window.
pub struct Capture {
    display: String,
    conn: RustConnection,
    root: xproto::Window,
    damage: damage::Damage,
    pub width: u16,
    pub height: u16,
    shm: Option<Shm>,
    /// The latest image, BGRX rows of `width * 4` bytes.
    pixels: Vec<u8>,
    /// Damage since the last capture.
    dirty: Vec<Rect>,
}

struct Shm {
    seg: shm::Seg,
    file: File,
    len: usize,
}

impl Capture {
    /// Opens `display`. With `use_shm`, images come through MIT-SHM where the server has it;
    /// otherwise, or without it, through plain `GetImage`.
    pub fn open(display: &str, use_shm: bool) -> Result<Capture> {
        let (conn, screen) = connect(display)?;
        let root = screen.root;
        let gone = |err: &dyn std::fmt::Display| gone(display, err);
        let has = |conn: &RustConnection, name| {
            conn.extension_information(name)
                .map(|info| info.is_some())
                .map_err(|e| gone(&e))
        };
        if !has(&conn, damage::X11_EXTENSION_NAME)? {
            return Err(Error::new(
                ErrorKind::NotSupported,
                format!("the X server on {display} has no DAMAGE extension"),
            ));
        }
        let format = conn
            .setup()
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .map(|f| f.bits_per_pixel);
        if format != Some(32) || conn.setup().image_byte_order != xproto::ImageOrder::LSB_FIRST {
            return Err(Error::new(
                ErrorKind::NotSupported,
                format!(
                    "the X server on {display} is not 32 bits per pixel, little-endian (depth {})",
                    screen.root_depth
                ),
            ));
        }
        conn.damage_query_version(1, 1)
            .map_err(|e| gone(&e))?
            .reply()
            .map_err(|e| gone(&e))?;
        let damage = conn.generate_id().map_err(|e| gone(&e))?;
        conn.damage_create(damage, root, damage::ReportLevel::DELTA_RECTANGLES)
            .map_err(|e| gone(&e))?;
        let geometry = conn
            .get_geometry(root)
            .map_err(|e| gone(&e))?
            .reply()
            .map_err(|e| gone(&e))?;
        let mut capture = Capture {
            display: display.to_string(),
            conn,
            root,
            damage,
            width: geometry.width,
            height: geometry.height,
            shm: None,
            pixels: Vec::new(),
            dirty: Vec::new(),
        };
        if use_shm && has(&capture.conn, shm::X11_EXTENSION_NAME)? {
            match capture.attach_shm() {
                Ok(shm) => capture.shm = Some(shm),
                Err(err) => tracing::info!("MIT-SHM unavailable, using GetImage: {err}"),
            }
        }
        capture.conn.flush().map_err(|e| gone(&e))?;
        Ok(capture)
    }

    fn attach_shm(&self) -> Result<Shm> {
        let len = self.width as usize * self.height as usize * 4;
        let path = format!(
            "/dev/shm/happy-screen-{}-{}",
            std::process::id(),
            self.damage
        );
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        let _ = std::fs::remove_file(&path);
        file.set_len(len as u64)?;
        let fd = file.try_clone()?;
        let seg = self.conn.generate_id().map_err(|e| self.gone(e))?;
        self.conn
            .shm_query_version()
            .map_err(|e| self.gone(e))?
            .reply()
            .map_err(|e| self.gone(e))?;
        // Writable: ShmGetImage has the server write the image into the segment.
        self.conn
            .shm_attach_fd(seg, std::os::fd::OwnedFd::from(fd), false)
            .map_err(|e| self.gone(e))?
            .check()
            .map_err(|e| Error::new(ErrorKind::Io, format!("ShmAttachFd failed: {e}")))?;
        Ok(Shm { seg, file, len })
    }

    fn gone(&self, err: impl std::fmt::Display) -> Error {
        gone(&self.display, err)
    }

    pub fn uses_shm(&self) -> bool {
        self.shm.is_some()
    }

    /// Waits up to `timeout` for damage; whether there is any since the last capture.
    pub fn wait_damage(&mut self, timeout: Duration) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            while let Some(event) = self.conn.poll_for_event().map_err(|e| self.gone(e))? {
                if let Event::DamageNotify(notify) = event {
                    self.dirty.push(Rect {
                        x: notify.area.x.max(0) as u16,
                        y: notify.area.y.max(0) as u16,
                        width: notify.area.width,
                        height: notify.area.height,
                    });
                }
            }
            if !self.dirty.is_empty() {
                return Ok(true);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            wait_readable(self.conn.stream().as_fd(), left);
        }
    }

    /// Captures the root window, taking the damage collected so far: the BGRX pixels (rows of
    /// `width * 4` bytes) and what changed since the previous capture.
    pub fn capture(&mut self) -> Result<(&[u8], Vec<Rect>)> {
        // Subtract first: damage arriving while the image is read lands in the next capture.
        self.conn
            .damage_subtract(self.damage, x11rb::NONE, x11rb::NONE)
            .map_err(|e| self.gone(e))?;
        let dirty = std::mem::take(&mut self.dirty);
        let (w, h) = (self.width, self.height);
        match &self.shm {
            Some(shm) => {
                let reply = self
                    .conn
                    .shm_get_image(
                        self.root,
                        0,
                        0,
                        w,
                        h,
                        !0,
                        xproto::ImageFormat::Z_PIXMAP.into(),
                        shm.seg,
                        0,
                    )
                    .map_err(|e| self.gone(e))?
                    .reply()
                    .map_err(|e| self.resized_or_gone(e))?;
                let len = (reply.size as usize).min(shm.len);
                self.pixels.resize(len, 0);
                shm.file.read_exact_at(&mut self.pixels, 0)?;
            }
            None => {
                let reply = self
                    .conn
                    .get_image(xproto::ImageFormat::Z_PIXMAP, self.root, 0, 0, w, h, !0)
                    .map_err(|e| self.gone(e))?
                    .reply()
                    .map_err(|e| self.resized_or_gone(e))?;
                self.pixels = reply.data;
            }
        }
        if self.pixels.len() < w as usize * h as usize * 4 {
            return Err(Error::new(ErrorKind::Io, "the X server sent a short image"));
        }
        Ok((&self.pixels, dirty))
    }

    /// A failed image request: the screen changed size (`Match`), or the display went away.
    fn resized_or_gone(&self, err: x11rb::errors::ReplyError) -> Error {
        match err {
            x11rb::errors::ReplyError::X11Error(e) => {
                Error::new(ErrorKind::Io, format!("the image request failed: {e:?}"))
            }
            other => self.gone(other),
        }
    }

    /// The root window's size now, re-read after a failed capture.
    pub fn refresh_size(&mut self) -> Result<bool> {
        let geometry = self
            .conn
            .get_geometry(self.root)
            .map_err(|e| self.gone(e))?
            .reply()
            .map_err(|e| self.gone(e))?;
        if (geometry.width, geometry.height) == (self.width, self.height) {
            return Ok(false);
        }
        self.width = geometry.width;
        self.height = geometry.height;
        if let Some(shm) = self.shm.take() {
            let _ = self.conn.shm_detach(shm.seg);
            self.shm = self.attach_shm().ok();
        }
        Ok(true)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if let Some(shm) = &self.shm {
            let _ = self.conn.shm_detach(shm.seg);
        }
        let _ = self.conn.damage_destroy(self.damage);
        let _ = self.conn.flush();
    }
}

/// Waits until `fd` is readable or `timeout` passes.
fn wait_readable(fd: std::os::fd::BorrowedFd<'_>, timeout: Duration) {
    let mut poll = [nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN)];
    let ms = timeout.as_millis().min(u16::MAX as u128) as u16;
    let _ = nix::poll::poll(&mut poll, nix::poll::PollTimeout::from(ms));
}

/// What the cursor looks like and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorSample {
    /// The hotspot, in root-window pixels.
    pub x: i16,
    pub y: i16,
    pub shape_id: u32,
    /// The image is fully transparent: the app hid the pointer.
    pub hidden: bool,
    /// Another client holds an active pointer grab.
    pub grabbed: bool,
}

/// Follows the cursor through XFIXES.
pub struct Cursor {
    display: String,
    conn: RustConnection,
    root: xproto::Window,
    /// Shapes by the server's cursor serial.
    shapes: HashMap<u32, (u32, bool)>,
    /// New shapes not yet taken by [`Cursor::take_new_shapes`].
    new_shapes: Vec<CursorShape>,
    serial: Option<u32>,
    last_grab_probe: Option<Instant>,
    grabbed: bool,
}

impl Cursor {
    pub fn open(display: &str) -> Result<Cursor> {
        let (conn, screen) = connect(display)?;
        let gone = |e: &dyn std::fmt::Display| gone(display, e);
        if conn
            .extension_information(xfixes::X11_EXTENSION_NAME)
            .map_err(|e| gone(&e))?
            .is_none()
        {
            return Err(Error::new(
                ErrorKind::NotSupported,
                format!("the X server on {display} has no XFIXES extension"),
            ));
        }
        conn.xfixes_query_version(5, 0)
            .map_err(|e| gone(&e))?
            .reply()
            .map_err(|e| gone(&e))?;
        conn.xfixes_select_cursor_input(screen.root, xfixes::CursorNotifyMask::DISPLAY_CURSOR)
            .map_err(|e| gone(&e))?;
        conn.flush().map_err(|e| gone(&e))?;
        Ok(Cursor {
            display: display.to_string(),
            conn,
            root: screen.root,
            shapes: HashMap::new(),
            new_shapes: Vec::new(),
            serial: None,
            last_grab_probe: None,
            grabbed: false,
        })
    }

    fn gone(&self, err: impl std::fmt::Display) -> Error {
        gone(&self.display, err)
    }

    /// The cursor now. Reads its image only when it changed, and probes for a pointer grab at
    /// most once a second while the cursor is visible (`probe_grab`).
    pub fn sample(&mut self, probe_grab: bool) -> Result<CursorSample> {
        let mut changed = self.serial.is_none();
        while let Some(event) = self.conn.poll_for_event().map_err(|e| self.gone(e))? {
            if let Event::XfixesCursorNotify(notify) = event {
                changed |= Some(notify.cursor_serial) != self.serial;
            }
        }
        if changed {
            let image = self
                .conn
                .xfixes_get_cursor_image()
                .map_err(|e| self.gone(e))?
                .reply()
                .map_err(|e| self.gone(e))?;
            self.serial = Some(image.cursor_serial);
            if let std::collections::hash_map::Entry::Vacant(entry) =
                self.shapes.entry(image.cursor_serial)
            {
                let (shape, hidden) = shape_of(&image);
                entry.insert((shape.id, hidden));
                self.new_shapes.push(shape);
            }
        }
        let (shape_id, hidden) = self
            .serial
            .and_then(|serial| self.shapes.get(&serial).copied())
            .unwrap_or((0, false));
        let pointer = self
            .conn
            .query_pointer(self.root)
            .map_err(|e| self.gone(e))?
            .reply()
            .map_err(|e| self.gone(e))?;
        if hidden {
            self.grabbed = false;
        } else if probe_grab
            && self
                .last_grab_probe
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
        {
            self.last_grab_probe = Some(Instant::now());
            self.grabbed = self.probe_grab()?;
        }
        Ok(CursorSample {
            x: pointer.root_x,
            y: pointer.root_y,
            shape_id,
            hidden,
            grabbed: self.grabbed,
        })
    }

    /// Whether another client holds the pointer: a grab of ours fails with `AlreadyGrabbed`.
    /// One that succeeds is released at once.
    fn probe_grab(&self) -> Result<bool> {
        let reply = self
            .conn
            .grab_pointer(
                false,
                self.root,
                xproto::EventMask::NO_EVENT,
                xproto::GrabMode::ASYNC,
                xproto::GrabMode::ASYNC,
                x11rb::NONE,
                x11rb::NONE,
                x11rb::CURRENT_TIME,
            )
            .map_err(|e| self.gone(e))?
            .reply()
            .map_err(|e| self.gone(e))?;
        if reply.status == xproto::GrabStatus::SUCCESS {
            self.conn
                .ungrab_pointer(x11rb::CURRENT_TIME)
                .map_err(|e| self.gone(e))?;
            self.conn.flush().map_err(|e| self.gone(e))?;
        }
        Ok(reply.status == xproto::GrabStatus::ALREADY_GRABBED)
    }

    /// Shapes seen since the last call.
    pub fn take_new_shapes(&mut self) -> Vec<CursorShape> {
        std::mem::take(&mut self.new_shapes)
    }
}

/// A cursor image as a shape: premultiplied ARGB to straight RGBA, cut to 256×256.
fn shape_of(image: &xfixes::GetCursorImageReply) -> (CursorShape, bool) {
    let (w, h) = (
        image.width.min(MAX_SHAPE_SIDE),
        image.height.min(MAX_SHAPE_SIDE),
    );
    let mut rgba = Vec::with_capacity(w as usize * h as usize * 4);
    let mut hidden = true;
    for row in 0..h as usize {
        for col in 0..w as usize {
            let argb = image
                .cursor_image
                .get(row * image.width as usize + col)
                .copied()
                .unwrap_or(0);
            let a = (argb >> 24) as u8;
            let straight = |c: u32| -> u8 {
                let c = (c & 0xff) as u16;
                match a {
                    0 => 0,
                    255 => c as u8,
                    a => ((c * 255 + u16::from(a) / 2) / u16::from(a)).min(255) as u8,
                }
            };
            hidden &= a == 0;
            rgba.extend_from_slice(&[straight(argb >> 16), straight(argb >> 8), straight(argb), a]);
        }
    }
    let (hot_x, hot_y) = (
        image.xhot.min(w.saturating_sub(1)),
        image.yhot.min(h.saturating_sub(1)),
    );
    let id = CursorShape::id_of(hot_x, hot_y, w, h, &rgba);
    let shape = CursorShape {
        id,
        hot_x,
        hot_y,
        width: w,
        height: h,
        rgba,
    };
    (shape, hidden || w == 0 || h == 0)
}

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION_NOTIFY: u8 = 6;
const SHIFT_L: u32 = 0xffe1;

/// Input into a display through XTEST. Gamepads go to `pads` when there is one.
pub struct Input {
    display: String,
    conn: RustConnection,
    root: xproto::Window,
    width: u16,
    height: u16,
    min_keycode: u8,
    max_keycode: u8,
    per_keycode: u8,
    /// Keysyms, `per_keycode` per keycode from `min_keycode`.
    keysyms: Vec<u32>,
    /// Keycodes with no keysym, for typing keysyms the keymap lacks.
    spare: Vec<u8>,
    next_spare: usize,
    pub pads: Option<Box<dyn GamepadSink>>,
    /// The first X error, which ends the stream.
    pub failed: Option<Error>,
}

/// Where gamepad states go (uinput on Linux).
pub trait GamepadSink: Send {
    fn set(&mut self, pad: &Gamepad);
}

impl Input {
    pub fn open(display: &str) -> Result<Input> {
        let (conn, screen) = connect(display)?;
        let gone_ = |e: &dyn std::fmt::Display| gone(display, e);
        if conn
            .extension_information(xtest::X11_EXTENSION_NAME)
            .map_err(|e| gone_(&e))?
            .is_none()
        {
            return Err(Error::new(
                ErrorKind::NotSupported,
                format!("the X server on {display} has no XTEST extension"),
            ));
        }
        conn.xtest_get_version(2, 2)
            .map_err(|e| gone_(&e))?
            .reply()
            .map_err(|e| gone_(&e))?;
        let (min_keycode, max_keycode) = (conn.setup().min_keycode, conn.setup().max_keycode);
        let mut input = Input {
            display: display.to_string(),
            conn,
            root: screen.root,
            width: screen.width_in_pixels,
            height: screen.height_in_pixels,
            min_keycode,
            max_keycode,
            per_keycode: 0,
            keysyms: Vec::new(),
            spare: Vec::new(),
            next_spare: 0,
            pads: None,
            failed: None,
        };
        input.read_keymap()?;
        Ok(input)
    }

    /// Follows a change of the captured size, for absolute moves.
    pub fn set_size(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
    }

    fn read_keymap(&mut self) -> Result<()> {
        let count = self.max_keycode - self.min_keycode + 1;
        let reply = self
            .conn
            .get_keyboard_mapping(self.min_keycode, count)
            .map_err(|e| gone(&self.display, e))?
            .reply()
            .map_err(|e| gone(&self.display, e))?;
        self.per_keycode = reply.keysyms_per_keycode;
        self.keysyms = reply.keysyms;
        let per = self.per_keycode.max(1) as usize;
        self.spare = self
            .keysyms
            .chunks(per)
            .enumerate()
            .filter(|(_, syms)| syms.iter().all(|&s| s == 0))
            .map(|(i, _)| self.min_keycode + i as u8)
            .rev()
            .take(8)
            .collect();
        Ok(())
    }

    /// The keycode with `keysym` in `column` (0 unshifted, 1 shifted).
    fn keycode(&self, keysym: u32, column: usize) -> Option<u8> {
        let per = self.per_keycode.max(1) as usize;
        if column >= per {
            return None;
        }
        self.keysyms
            .chunks(per)
            .position(|syms| syms[column] == keysym)
            .map(|i| self.min_keycode + i as u8)
    }

    fn fake(&mut self, kind: u8, detail: u8, x: i16, y: i16, root: xproto::Window) {
        if self.failed.is_some() {
            return;
        }
        if let Err(err) = self.conn.xtest_fake_input(kind, detail, 0, root, x, y, 0) {
            self.failed = Some(gone(&self.display, err));
        }
    }

    fn tap(&mut self, keycode: u8, shift: bool) {
        let shift_code = shift.then(|| self.keycode(SHIFT_L, 0)).flatten();
        if let Some(code) = shift_code {
            self.fake(KEY_PRESS, code, 0, 0, x11rb::NONE);
        }
        self.fake(KEY_PRESS, keycode, 0, 0, x11rb::NONE);
        self.fake(KEY_RELEASE, keycode, 0, 0, x11rb::NONE);
        if let Some(code) = shift_code {
            self.fake(KEY_RELEASE, code, 0, 0, x11rb::NONE);
        }
    }

    /// Types `keysym`: from the keymap when it has it, else on a spare keycode remapped to it.
    fn type_keysym(&mut self, keysym: u32) {
        if let Some(code) = self.keycode(keysym, 0) {
            return self.tap(code, false);
        }
        if let Some(code) = self.keycode(keysym, 1) {
            return self.tap(code, true);
        }
        if self.spare.is_empty() {
            return;
        }
        let code = self.spare[self.next_spare % self.spare.len()];
        self.next_spare += 1;
        let per = self.per_keycode.max(1);
        let mut syms = vec![0u32; per as usize];
        syms[0] = keysym;
        if per > 1 {
            syms[1] = keysym;
        }
        if let Err(err) = self.conn.change_keyboard_mapping(1, code, per, &syms) {
            self.failed = Some(gone(&self.display, err));
            return;
        }
        let start = (code - self.min_keycode) as usize * per as usize;
        self.keysyms[start..start + per as usize].copy_from_slice(&syms);
        // The client reads the new mapping before the key: a round trip orders them.
        let _ = self.conn.get_input_focus().map(|c| c.reply());
        self.tap(code, false);
        // Leave the spare unmapped again, so the keymap the app sees stays the server's.
        syms.fill(0);
        let _ = self.conn.change_keyboard_mapping(1, code, per, &syms);
        self.keysyms[start..start + per as usize].fill(0);
    }

    /// Sends what was queued. Called after each batch.
    pub fn flush(&mut self) {
        if self.failed.is_none()
            && let Err(err) = self.conn.flush()
        {
            self.failed = Some(gone(&self.display, err));
        }
    }
}

impl InputSink for Input {
    fn move_abs(&mut self, x: u16, y: u16) {
        // Nearest pixel, the inverse of the cursor track's mapping.
        let px = ((u32::from(x) * u32::from(self.width.saturating_sub(1)) + 32767) / 65535) as i16;
        let py = ((u32::from(y) * u32::from(self.height.saturating_sub(1)) + 32767) / 65535) as i16;
        let root = self.root;
        self.fake(MOTION_NOTIFY, 0, px, py, root);
    }

    fn move_rel(&mut self, dx: i16, dy: i16) {
        self.fake(MOTION_NOTIFY, 1, dx, dy, x11rb::NONE);
    }

    fn button(&mut self, bit: u8, down: bool) {
        let detail = match bit {
            button::LEFT => 1,
            button::MIDDLE => 2,
            button::RIGHT => 3,
            button::BACK => 8,
            button::FORWARD => 9,
            _ => return,
        };
        let kind = if down { BUTTON_PRESS } else { BUTTON_RELEASE };
        self.fake(kind, detail, 0, 0, x11rb::NONE);
    }

    fn wheel(&mut self, dx: i32, dy: i32) {
        for (count, positive, negative) in [(dy, 5, 4), (dx, 7, 6)] {
            let detail = if count > 0 { positive } else { negative };
            for _ in 0..count.unsigned_abs().min(64) {
                self.fake(BUTTON_PRESS, detail, 0, 0, x11rb::NONE);
                self.fake(BUTTON_RELEASE, detail, 0, 0, x11rb::NONE);
            }
        }
    }

    fn key(&mut self, usage: u16, down: bool) {
        let Some(keysym) = super::keymap::keysym(usage) else {
            return;
        };
        let Some(code) = self.keycode(keysym, 0).or_else(|| self.keycode(keysym, 1)) else {
            if down {
                self.type_keysym(keysym);
            }
            return;
        };
        let kind = if down { KEY_PRESS } else { KEY_RELEASE };
        self.fake(kind, code, 0, 0, x11rb::NONE);
    }

    fn text(&mut self, text: &str) {
        for c in text.chars() {
            self.type_keysym(super::keymap::char_keysym(c));
        }
    }

    fn gamepad(&mut self, pad: &Gamepad) {
        if let Some(pads) = self.pads.as_mut() {
            pads.set(pad);
        }
    }
}
