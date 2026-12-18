//! BGRA → I420 (BT.709, limited range) once per captured frame, and each ladder layer scaled
//! from that: halved with a 2×2 box while the layer is at most half the size, then bilinear.
//! Plain loops over rows that the compiler vectorizes. No I/O here.

/// An I420 picture with tight strides: `width` for Y, `(width + 1) / 2` for U and V.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct I420 {
    pub width: usize,
    pub height: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

impl I420 {
    pub fn new(width: usize, height: usize) -> I420 {
        let (cw, ch) = (width.div_ceil(2), height.div_ceil(2));
        I420 {
            width,
            height,
            y: vec![16; width * height],
            u: vec![128; cw * ch],
            v: vec![128; cw * ch],
        }
    }

    pub fn chroma_width(&self) -> usize {
        self.width.div_ceil(2)
    }

    pub fn chroma_height(&self) -> usize {
        self.height.div_ceil(2)
    }

    /// Resizes in place, keeping the allocation when it can.
    fn reshape(&mut self, width: usize, height: usize) {
        if (self.width, self.height) != (width, height) {
            let (cw, ch) = (width.div_ceil(2), height.div_ceil(2));
            self.width = width;
            self.height = height;
            self.y.resize(width * height, 16);
            self.u.resize(cw * ch, 128);
            self.v.resize(cw * ch, 128);
        }
    }
}

#[cfg(target_os = "linux")]
impl openh264::formats::YUVSource for I420 {
    fn dimensions(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    fn strides(&self) -> (usize, usize, usize) {
        let cw = self.chroma_width();
        (self.width, cw, cw)
    }

    fn y(&self) -> &[u8] {
        &self.y
    }

    fn u(&self) -> &[u8] {
        &self.u
    }

    fn v(&self) -> &[u8] {
        &self.v
    }
}

/// Converts BGRX/BGRA rows (`stride` bytes apart; alpha ignored) into `out`, resized to
/// `width × height`. Chroma is the average of each 2×2 block.
pub fn bgra_to_i420(src: &[u8], stride: usize, width: usize, height: usize, out: &mut I420) {
    out.reshape(width, height);
    let cw = out.chroma_width();
    for cy in 0..out.chroma_height() {
        let r0 = 2 * cy;
        let r1 = (r0 + 1).min(height - 1);
        let row0 = &src[r0 * stride..r0 * stride + width * 4];
        let row1 = &src[r1 * stride..r1 * stride + width * 4];
        let (y0, rest) = out.y[r0 * width..].split_at_mut(width);
        let y1 = if r1 != r0 {
            Some(&mut rest[..width])
        } else {
            None
        };
        luma_row(row0, y0);
        if let Some(y1) = y1 {
            luma_row(row1, y1);
        }
        let u = &mut out.u[cy * cw..(cy + 1) * cw];
        let v = &mut out.v[cy * cw..(cy + 1) * cw];
        for cx in 0..cw {
            let a = 8 * cx;
            let b = (a + 4).min(width * 4 - 4);
            let sum = |i: usize| {
                u32::from(row0[a + i])
                    + u32::from(row0[b + i])
                    + u32::from(row1[a + i])
                    + u32::from(row1[b + i])
            };
            let (bl, g, r) = (sum(0) as i32, sum(1) as i32, sum(2) as i32);
            // The sums are 4× the average, so shift by 10 instead of 8.
            u[cx] = (((-26 * r - 86 * g + 112 * bl + 512) >> 10) + 128) as u8;
            v[cx] = (((112 * r - 102 * g - 10 * bl + 512) >> 10) + 128) as u8;
        }
    }
}

fn luma_row(src: &[u8], dst: &mut [u8]) {
    for (px, y) in src.as_chunks::<4>().0.iter().zip(dst.iter_mut()) {
        let (b, g, r) = (u32::from(px[0]), u32::from(px[1]), u32::from(px[2]));
        *y = (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16) as u8;
    }
}

/// NV12 (a luma plane, then interleaved Cb Cr at half size, each with its row stride) into
/// `out`, as ScreenCaptureKit delivers it. Both are video range, so it is a copy.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn nv12_to_i420(
    luma: &[u8],
    luma_stride: usize,
    chroma: &[u8],
    chroma_stride: usize,
    width: usize,
    height: usize,
    out: &mut I420,
) {
    out.reshape(width, height);
    for (row, dst) in out.y.chunks_exact_mut(width).enumerate() {
        dst.copy_from_slice(&luma[row * luma_stride..][..width]);
    }
    let cw = out.chroma_width();
    for row in 0..out.chroma_height() {
        let src = &chroma[row * chroma_stride..][..cw * 2];
        let (u, v) = (&mut out.u[row * cw..][..cw], &mut out.v[row * cw..][..cw]);
        for (i, pair) in src.as_chunks::<2>().0.iter().enumerate() {
            u[i] = pair[0];
            v[i] = pair[1];
        }
    }
}

/// `frame` into NV12 planes with the given row strides, as VideoToolbox takes it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn i420_to_nv12(
    frame: &I420,
    luma: &mut [u8],
    luma_stride: usize,
    chroma: &mut [u8],
    chroma_stride: usize,
) {
    let width = frame.width;
    for (row, src) in frame.y.chunks_exact(width).enumerate() {
        luma[row * luma_stride..][..width].copy_from_slice(src);
    }
    let cw = frame.chroma_width();
    for row in 0..frame.chroma_height() {
        let dst = &mut chroma[row * chroma_stride..][..cw * 2];
        let (u, v) = (&frame.u[row * cw..][..cw], &frame.v[row * cw..][..cw]);
        for (i, pair) in dst.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            *pair = [u[i], v[i]];
        }
    }
}

/// `src` scaled into `out` at `width × height` (both even, at most `src`'s size).
pub fn scale(src: &I420, width: usize, height: usize, out: &mut I420, scratch: &mut I420) {
    if (width, height) == (src.width, src.height) {
        out.clone_from(src);
        return;
    }
    // Halve with a box while the target is at most half: sharp and alias-free.
    let mut current: Option<I420> = None;
    loop {
        let from = current.as_ref().unwrap_or(src);
        if width * 2 > from.width || height * 2 > from.height {
            break;
        }
        let mut half = std::mem::take(scratch);
        halve(from, &mut half);
        if let Some(previous) = current.replace(half) {
            *scratch = previous;
        }
    }
    let from = current.as_ref().unwrap_or(src);
    out.reshape(width, height);
    if (from.width, from.height) == (width, height) {
        out.clone_from(from);
    } else {
        bilinear(&from.y, from.width, from.height, &mut out.y, width, height);
        let (cw, ch) = (out.chroma_width(), out.chroma_height());
        let (fcw, fch) = (from.chroma_width(), from.chroma_height());
        bilinear(&from.u, fcw, fch, &mut out.u, cw, ch);
        bilinear(&from.v, fcw, fch, &mut out.v, cw, ch);
    }
    if let Some(last) = current {
        *scratch = last;
    }
}

fn halve(src: &I420, out: &mut I420) {
    let (w, h) = (src.width / 2, src.height / 2);
    out.reshape(w, h);
    halve_plane(&src.y, src.width, &mut out.y, w, h);
    let (cw, ch) = (out.chroma_width(), out.chroma_height());
    halve_plane(&src.u, src.chroma_width(), &mut out.u, cw, ch);
    halve_plane(&src.v, src.chroma_width(), &mut out.v, cw, ch);
}

fn halve_plane(src: &[u8], stride: usize, dst: &mut [u8], w: usize, h: usize) {
    let rows = src.len() / stride;
    for y in 0..h {
        let r0 = &src[(2 * y) * stride..][..stride];
        let r1 = &src[(2 * y + 1).min(rows - 1) * stride..][..stride];
        let out = &mut dst[y * w..(y + 1) * w];
        for (x, o) in out.iter_mut().enumerate() {
            let a = 2 * x;
            let b = (a + 1).min(stride - 1);
            let sum = u16::from(r0[a]) + u16::from(r0[b]) + u16::from(r1[a]) + u16::from(r1[b]);
            *o = ((sum + 2) >> 2) as u8;
        }
    }
}

/// Bilinear resampling with pixel centers aligned, in 16.16 fixed point.
fn bilinear(src: &[u8], sw: usize, sh: usize, dst: &mut [u8], dw: usize, dh: usize) {
    let step_x = ((sw << 16) / dw) as i64;
    let step_y = ((sh << 16) / dh) as i64;
    let xs: Vec<(usize, usize, u32)> = (0..dw)
        .map(|x| {
            let fx = ((x as i64 * step_x) + step_x / 2 - (1 << 15)).max(0);
            let x0 = ((fx >> 16) as usize).min(sw - 1);
            let x1 = (x0 + 1).min(sw - 1);
            (x0, x1, (fx & 0xffff) as u32 >> 8)
        })
        .collect();
    for y in 0..dh {
        let fy = ((y as i64 * step_y) + step_y / 2 - (1 << 15)).max(0);
        let y0 = ((fy >> 16) as usize).min(sh - 1);
        let y1 = (y0 + 1).min(sh - 1);
        let wy = (fy & 0xffff) as u32 >> 8;
        let (r0, r1) = (&src[y0 * sw..][..sw], &src[y1 * sw..][..sw]);
        let out = &mut dst[y * dw..(y + 1) * dw];
        for (o, &(x0, x1, wx)) in out.iter_mut().zip(&xs) {
            let top = u32::from(r0[x0]) * (256 - wx) + u32::from(r0[x1]) * wx;
            let bottom = u32::from(r1[x0]) * (256 - wx) + u32::from(r1[x1]) * wx;
            *o = ((top * (256 - wy) + bottom * wy + (1 << 15)) >> 16) as u8;
        }
    }
}

/// A layer's size: the source scaled to fit `max_w × max_h`, keeping its aspect, even.
pub fn fit(src_w: usize, src_h: usize, max_w: usize, max_h: usize) -> (usize, usize) {
    let scale = f64::min(
        1.0,
        f64::min(max_w as f64 / src_w as f64, max_h as f64 / src_h as f64),
    );
    let even = |v: f64, max: usize| (((v / 2.0).round() as usize) * 2).min(max & !1).max(2);
    (
        even(src_w as f64 * scale, src_w),
        even(src_h as f64 * scale, src_h),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nv12_round_trips_through_i420() {
        // 4×2 with padded rows: luma stride 6, chroma stride 6.
        let luma = [1, 2, 3, 4, 0, 0, 5, 6, 7, 8, 0, 0];
        let chroma = [10, 20, 11, 21, 0, 0];
        let mut frame = I420::default();
        nv12_to_i420(&luma, 6, &chroma, 6, 4, 2, &mut frame);
        assert_eq!(frame.y, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(frame.u, [10, 11]);
        assert_eq!(frame.v, [20, 21]);
        let (mut y, mut uv) = ([9u8; 16], [9u8; 8]);
        i420_to_nv12(&frame, &mut y, 8, &mut uv, 8);
        assert_eq!(y, [1, 2, 3, 4, 9, 9, 9, 9, 5, 6, 7, 8, 9, 9, 9, 9]);
        assert_eq!(uv, [10, 20, 11, 21, 9, 9, 9, 9]);
    }

    fn solid(w: usize, h: usize, bgra: [u8; 4]) -> Vec<u8> {
        bgra.repeat(w * h)
    }

    #[test]
    fn colors_land_on_bt709_limited_range() {
        let mut out = I420::default();
        for (bgra, yuv) in [
            ([0, 0, 0, 0], (16, 128, 128)),
            ([255, 255, 255, 0], (235, 128, 128)),
            ([0, 0, 255, 0], (63, 102, 240)),
            ([0, 255, 0, 0], (172, 42, 26)),
            ([255, 0, 0, 0], (32, 240, 118)),
        ] {
            bgra_to_i420(&solid(4, 2, bgra), 16, 4, 2, &mut out);
            assert_eq!((out.y[0], out.u[0], out.v[0]), yuv, "{bgra:?}");
            assert!(out.y.iter().all(|&y| y == yuv.0));
        }
    }

    #[test]
    fn odd_sizes_and_padded_strides_convert() {
        let (w, h, stride) = (3, 3, 16);
        let mut src = vec![0xaa; stride * h];
        for row in src.chunks_mut(stride) {
            row[..w * 4].copy_from_slice(&[255, 255, 255, 0].repeat(w));
        }
        let mut out = I420::default();
        bgra_to_i420(&src, stride, w, h, &mut out);
        assert_eq!((out.y.len(), out.u.len()), (9, 4));
        assert!(out.y.iter().all(|&y| y == 235));
        assert!(out.u.iter().all(|&u| u == 128));
    }

    #[test]
    fn scaling_keeps_flat_color_and_averages_edges() {
        let mut src = I420::new(1920, 1080);
        src.y.fill(100);
        let (mut out, mut scratch) = (I420::default(), I420::default());
        for (w, h) in [(1280, 720), (854, 480), (960, 540), (1920, 1080)] {
            scale(&src, w, h, &mut out, &mut scratch);
            assert_eq!((out.width, out.height), (w, h));
            assert_eq!(out.u.len(), w.div_ceil(2) * h.div_ceil(2));
            assert!(out.y.iter().all(|&y| y == 100), "{w}x{h}");
        }
        // A 1-pixel checkerboard halves to its average.
        let mut board = I420::new(4, 4);
        for (i, y) in board.y.iter_mut().enumerate() {
            *y = if (i % 4 + i / 4) % 2 == 0 { 0 } else { 200 };
        }
        scale(&board, 2, 2, &mut out, &mut scratch);
        assert_eq!(out.y, [100; 4]);
    }

    #[test]
    fn layers_fit_and_stay_even() {
        assert_eq!(fit(1920, 1080, 1280, 720), (1280, 720));
        assert_eq!(fit(1920, 1080, 854, 480), (854, 480));
        assert_eq!(fit(3840, 2160, 2560, 1440), (2560, 1440));
        assert_eq!(fit(1366, 768, 854, 480), (854, 480));
        assert_eq!(fit(1001, 999, 4000, 4000), (1000, 998));
        assert_eq!(fit(1080, 1920, 1280, 720), (406, 720));
    }
}
