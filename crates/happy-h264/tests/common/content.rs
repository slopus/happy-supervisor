//! Deterministic test content: a synthetic desktop (text, scrolling, a moving window), a
//! game-like 3D scene, and noise, as I420 frames with the damage a capturer would report.

#![allow(dead_code)]

/// One frame: planes (Y, then U and V at half size) and the changed rectangles (x, y, w, h).
pub struct Frame {
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
    /// `None` when everything changed.
    pub damage: Option<Vec<(u32, u32, u32, u32)>>,
}

#[derive(Clone, Copy)]
pub enum Kind {
    Desktop,
    Game,
    Noise,
}

impl Kind {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "desktop" => Some(Kind::Desktop),
            "game" => Some(Kind::Game),
            "noise" => Some(Kind::Noise),
            _ => None,
        }
    }
}

pub struct Generator {
    pub width: usize,
    pub height: usize,
    kind: Kind,
    t: usize,
    /// The desktop's state.
    scroll: usize,
    win: (i32, i32),
    prev_win: (i32, i32),
    rng: u64,
}

const WHITE: (u8, u8, u8) = (235, 128, 128);
const BLACK: (u8, u8, u8) = (16, 128, 128);
const DESK: (u8, u8, u8) = (180, 140, 110);
const BAR: (u8, u8, u8) = (40, 135, 125);
const TITLE: (u8, u8, u8) = (70, 170, 110);
const RED: (u8, u8, u8) = (80, 100, 220);

impl Generator {
    pub fn new(kind: Kind, width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            kind,
            t: 0,
            scroll: 0,
            win: (width as i32 / 8, height as i32 / 3),
            prev_win: (width as i32 / 8, height as i32 / 3),
            rng: 0x1234_5678_9abc_def1,
        }
    }

    fn next_rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    pub fn next_frame(&mut self) -> Frame {
        let f = match self.kind {
            Kind::Desktop => self.desktop(),
            Kind::Game => self.game(),
            Kind::Noise => self.noise(),
        };
        self.t += 1;
        f
    }

    fn blank(&self, c: (u8, u8, u8)) -> Frame {
        let (w, h) = (self.width, self.height);
        Frame {
            y: vec![c.0; w * h],
            u: vec![c.1; w / 2 * (h / 2)],
            v: vec![c.2; w / 2 * (h / 2)],
            damage: None,
        }
    }

    fn noise(&mut self) -> Frame {
        let mut f = self.blank(BLACK);
        for i in 0..f.y.len() {
            f.y[i] = self.next_rand() as u8;
        }
        for i in 0..f.u.len() {
            let r = self.next_rand();
            f.u[i] = r as u8;
            f.v[i] = (r >> 8) as u8;
        }
        f
    }

    /// A textured ground plane seen in perspective from a camera that moves forward and turns,
    /// under a sky with drifting clouds.
    fn game(&mut self) -> Frame {
        let (w, h) = (self.width, self.height);
        let mut f = self.blank(BLACK);
        let t = self.t as f64;
        let horizon = h as f64 * 0.4;
        let yaw = (t * 0.01).sin() * 0.6;
        let (sy, cy) = yaw.sin_cos();
        let cam_z = t * 0.35;
        let cam_x = (t * 0.02).sin() * 4.0;
        for py in 0..h {
            for px in 0..w {
                let (yv, uv, vv);
                let fx = (px as f64 - w as f64 / 2.0) / (w as f64 / 2.0);
                if (py as f64) > horizon + 1.0 {
                    let depth = 40.0 / (py as f64 - horizon);
                    let lx = fx * depth * 1.6;
                    let lz = depth;
                    let wx = cam_x + lx * cy - lz * sy;
                    let wz = cam_z + lx * sy + lz * cy;
                    let tex = texture(wx, wz);
                    let fog = (1.0 - (depth / 60.0)).clamp(0.2, 1.0);
                    yv = 16.0 + (tex.0 * fog + 140.0 * (1.0 - fog)) * 0.85;
                    uv = 128.0 + (tex.1 - 128.0) * fog;
                    vv = 128.0 + (tex.2 - 128.0) * fog;
                } else {
                    let sky = py as f64 / horizon;
                    let cloud =
                        value_noise(px as f64 / 40.0 + t * 0.05 + yaw * 8.0, py as f64 / 20.0);
                    yv = 120.0 + 60.0 * sky + 50.0 * (cloud - 0.5).max(0.0) * 2.0;
                    uv = 160.0 - 20.0 * sky;
                    vv = 110.0;
                }
                f.y[py * w + px] = yv.clamp(16.0, 235.0) as u8;
                if px % 2 == 0 && py % 2 == 0 {
                    let ci = (py / 2) * (w / 2) + px / 2;
                    f.u[ci] = uv.clamp(16.0, 240.0) as u8;
                    f.v[ci] = vv.clamp(16.0, 240.0) as u8;
                }
            }
        }
        // A sprite flying across.
        let sx = ((t * 7.0) as usize) % (w + 64);
        let syy = h / 5 + ((t * 0.2).sin() * 20.0) as usize;
        fill_rect(&mut f, w, sx as i32 - 32, syy as i32, 32, 18, RED);
        f
    }

    fn desktop(&mut self) -> Frame {
        let (w, h) = (self.width, self.height);
        let mut f = self.blank(DESK);
        let mut damage = Vec::new();
        // Taskbar.
        let bar_h = (h / 20).max(12) as i32;
        fill_rect(&mut f, w, 0, h as i32 - bar_h, w as i32, bar_h, BAR);
        // A clock in the taskbar that changes every 60 frames.
        let clock = (self.t / 60) as u32;
        draw_text(
            &mut f,
            w,
            w as i32 - 60,
            h as i32 - bar_h + 2,
            &format!("{:02}:{:02}", clock / 60, clock % 60),
            WHITE,
            BAR,
        );
        if self.t.is_multiple_of(60) {
            damage.push((w as u32 - 64, h as u32 - bar_h as u32, 64, bar_h as u32));
        }

        // An editor window whose text scrolls in bursts: 30 frames scrolling, 30 still.
        let (ex, ey, ew, eh) = (
            w as i32 / 20,
            h as i32 / 20,
            w as i32 * 11 / 20,
            h as i32 * 16 / 20,
        );
        let scrolling = (self.t / 30) % 2 == 1;
        if scrolling {
            self.scroll += 3;
        }
        fill_rect(&mut f, w, ex, ey, ew, 14, TITLE);
        draw_text(&mut f, w, ex + 4, ey + 2, "editor.rs", WHITE, TITLE);
        fill_rect(&mut f, w, ex, ey + 14, ew, eh - 14, WHITE);
        let line_h = 12;
        let first = self.scroll / line_h;
        let offset = (self.scroll % line_h) as i32;
        let mut line = first;
        let mut yy = ey + 16 - offset;
        while yy < ey + eh {
            let text = line_text(line);
            draw_text_clipped(
                &mut f,
                w,
                ex + 4,
                yy,
                &text,
                BLACK,
                WHITE,
                (ex, ex + ew, ey + 14, ey + eh),
            );
            line += 1;
            yy += line_h as i32;
        }
        if scrolling || self.t == 0 {
            damage.push((ex as u32, (ey + 14) as u32, ew as u32, (eh - 14) as u32));
        }
        // A blinking cursor.
        let cursor_on = (self.t / 20).is_multiple_of(2);
        if cursor_on {
            fill_rect(&mut f, w, ex + 100, ey + 30, 2, 10, BLACK);
        }
        if self.t.is_multiple_of(20) {
            damage.push(((ex + 100) as u32, (ey + 30) as u32, 2, 10));
        }

        // A small window dragged around in a loop.
        let (ww, wh) = (w as i32 / 4, h as i32 / 4);
        let phase = self.t as f64 * 0.05;
        self.prev_win = self.win;
        self.win = (
            (w as f64 * 0.55 + (phase.cos() * w as f64 * 0.15)) as i32,
            (h as f64 * 0.35 + (phase.sin() * h as f64 * 0.2)) as i32,
        );
        let moving = (self.t / 45) % 3 != 2;
        if !moving {
            self.win = self.prev_win;
        }
        let (wx, wy) = self.win;
        fill_rect(&mut f, w, wx, wy, ww, 14, RED);
        draw_text(&mut f, w, wx + 4, wy + 2, "chat", WHITE, RED);
        fill_rect(&mut f, w, wx, wy + 14, ww, wh - 14, WHITE);
        for i in 0..(wh / 12 - 2).max(0) {
            draw_text_clipped(
                &mut f,
                w,
                wx + 4,
                wy + 18 + i * 12,
                &line_text(1000 + i as usize),
                BLACK,
                WHITE,
                (wx, wx + ww, wy + 14, wy + wh),
            );
        }
        if self.win != self.prev_win || self.t == 0 {
            for (x, y) in [self.win, self.prev_win] {
                damage.push((
                    x.max(0) as u32,
                    y.max(0) as u32,
                    ww as u32 + 1,
                    wh as u32 + 1,
                ));
            }
            // What the window uncovered shows the editor or the desktop again.
        }
        f.damage = if self.t == 0 { None } else { Some(damage) };
        f
    }
}

fn line_text(n: usize) -> String {
    const WORDS: [&str; 16] = [
        "fn", "let", "mut", "encode", "frame", "slice", "self", "return", "match", "Some", "None",
        "if", "else", "for", "in", "qp",
    ];
    let mut s = String::new();
    let mut x = (n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let indent = (n % 4) * 2;
    s.extend(std::iter::repeat_n(' ', indent));
    for _ in 0..(3 + n % 6) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(WORDS[(x % 16) as usize]);
        s.push(' ');
    }
    s
}

fn fill_rect(f: &mut Frame, w: usize, x: i32, y: i32, rw: i32, rh: i32, c: (u8, u8, u8)) {
    let h = f.y.len() / w;
    for py in y.max(0)..(y + rh).min(h as i32) {
        for px in x.max(0)..(x + rw).min(w as i32) {
            f.y[py as usize * w + px as usize] = c.0;
            if px % 2 == 0 && py % 2 == 0 {
                let ci = (py as usize / 2) * (w / 2) + px as usize / 2;
                f.u[ci] = c.1;
                f.v[ci] = c.2;
            }
        }
    }
}

/// A 5x7 pseudo glyph for each character, from a hash, drawn in a 6x10 cell.
fn glyph(c: char) -> u64 {
    if c == ' ' {
        return 0;
    }
    let mut x = (c as u64).wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x5bd1_e995;
    x ^= x >> 29;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 32;
    x | 0b11111 // a stroke on the first row keeps every glyph visible
}

fn draw_text(f: &mut Frame, w: usize, x: i32, y: i32, s: &str, fg: (u8, u8, u8), bg: (u8, u8, u8)) {
    draw_text_clipped(
        f,
        w,
        x,
        y,
        s,
        fg,
        bg,
        (i32::MIN, i32::MAX, i32::MIN, i32::MAX),
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_text_clipped(
    f: &mut Frame,
    w: usize,
    x: i32,
    y: i32,
    s: &str,
    fg: (u8, u8, u8),
    bg: (u8, u8, u8),
    clip: (i32, i32, i32, i32),
) {
    let (left, right, top, bottom) = clip;
    let h = (f.y.len() / w) as i32;
    for (i, c) in s.chars().enumerate() {
        let g = glyph(c);
        for gy in 0..7 {
            for gx in 0..5 {
                let on = g >> (gy * 5 + gx) & 1 == 1;
                let px = x + i as i32 * 6 + gx;
                let py = y + gy + 1;
                if px < left.max(0)
                    || px >= right.min(w as i32)
                    || py < top.max(0)
                    || py >= bottom.min(h)
                {
                    continue;
                }
                let col = if on { fg } else { bg };
                f.y[py as usize * w + px as usize] = col.0;
            }
        }
    }
}

fn hash2(x: i64, y: i64) -> f64 {
    let mut h = (x as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (y as u64).wrapping_mul(0xc2b2_ae3d_27d4_eb4f);
    h ^= h >> 31;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 29;
    (h & 0xffff) as f64 / 65535.0
}

fn value_noise(x: f64, y: f64) -> f64 {
    let (xi, yi) = (x.floor(), y.floor());
    let (fx, fy) = (x - xi, y - yi);
    let s = |t: f64| t * t * (3.0 - 2.0 * t);
    let (sx, sy) = (s(fx), s(fy));
    let (xi, yi) = (xi as i64, yi as i64);
    let a = hash2(xi, yi);
    let b = hash2(xi + 1, yi);
    let c = hash2(xi, yi + 1);
    let d = hash2(xi + 1, yi + 1);
    a + (b - a) * sx + (c - a) * sy + (a - b - c + d) * sx * sy
}

/// Ground texture: tiles with grass-like noise and roads.
fn texture(x: f64, z: f64) -> (f64, f64, f64) {
    let n = value_noise(x * 2.0, z * 2.0) * 0.6 + value_noise(x * 8.0, z * 8.0) * 0.4;
    let road = (x.rem_euclid(8.0) < 1.2) || (z.rem_euclid(12.0) < 1.0);
    if road {
        (90.0 + n * 40.0, 128.0, 128.0)
    } else {
        let tile = ((x.floor() as i64 + z.floor() as i64) & 1) as f64;
        (
            70.0 + n * 110.0 + tile * 15.0,
            100.0 + n * 10.0,
            115.0 - n * 10.0,
        )
    }
}
