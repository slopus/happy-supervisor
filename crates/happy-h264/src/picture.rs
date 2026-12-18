//! Pictures: three planes with padding around them, so motion compensation can read past the
//! edges the way the decoder clamps coordinates (8.4.2.2).

/// Luma padding in samples. Motion vectors may point further out; those reads take the slow,
/// clamping path.
pub const PAD: usize = 48;

#[derive(Clone)]
pub struct Plane {
    pub data: Vec<u8>,
    pub stride: usize,
    /// The coded size, a multiple of the macroblock size.
    pub width: usize,
    pub height: usize,
    pub pad: usize,
}

impl Plane {
    pub fn new(width: usize, height: usize, pad: usize) -> Self {
        let stride = (width + 2 * pad).next_multiple_of(32);
        Self {
            data: vec![0; stride * (height + 2 * pad)],
            stride,
            width,
            height,
            pad,
        }
    }

    /// The index of sample (x, y), which may lie in the padding.
    #[inline]
    pub fn at(&self, x: isize, y: isize) -> usize {
        ((y + self.pad as isize) * self.stride as isize + x + self.pad as isize) as usize
    }

    /// The offset of the first sample of picture row `y`.
    #[inline]
    pub fn row(&self, y: usize) -> usize {
        (y + self.pad) * self.stride + self.pad
    }

    /// Sample (x, y) with the coordinates clamped into the picture.
    #[inline]
    pub fn clamped(&self, x: isize, y: isize) -> u8 {
        let x = x.clamp(0, self.width as isize - 1);
        let y = y.clamp(0, self.height as isize - 1);
        self.data[self.at(x, y)]
    }

    /// Whether the block of `w` x `h` at (x, y) lies inside the padded area.
    #[inline]
    pub fn contains(&self, x: isize, y: isize, w: usize, h: usize) -> bool {
        let p = self.pad as isize;
        x >= -p
            && y >= -p
            && x + w as isize <= self.width as isize + p
            && y + h as isize <= self.height as isize + p
    }

    /// Replicates the edge samples into the padding of rows `y0..y1` (left and right).
    pub fn extend_rows(data: &mut [u8], stride: usize, width: usize, pad: usize) {
        for row in data.chunks_exact_mut(stride) {
            let left = row[pad];
            let right = row[pad + width - 1];
            row[..pad].fill(left);
            row[pad + width..pad + width + pad].fill(right);
        }
    }

    /// Replicates the first and last rows into the top and bottom padding (after the sides).
    pub fn extend_top_bottom(&mut self) {
        let s = self.stride;
        let first = self.pad * s;
        let last = (self.pad + self.height - 1) * s;
        for y in 0..self.pad {
            self.data.copy_within(first..first + s, y * s);
            self.data
                .copy_within(last..last + s, (self.pad + self.height + y) * s);
        }
    }

    /// Fills all of the padding from the picture's edges.
    pub fn extend(&mut self) {
        let (s, w, p) = (self.stride, self.width, self.pad);
        let rows = &mut self.data[p * s..(p + self.height) * s];
        Self::extend_rows(rows, s, w, p);
        self.extend_top_bottom();
    }
}

/// A reconstructed picture in the encoder's coded size.
#[derive(Clone)]
pub struct Picture {
    pub y: Plane,
    pub u: Plane,
    pub v: Plane,
}

impl Picture {
    pub fn new(mb_w: usize, mb_h: usize) -> Self {
        Self {
            y: Plane::new(mb_w * 16, mb_h * 16, PAD),
            u: Plane::new(mb_w * 8, mb_h * 8, PAD / 2),
            v: Plane::new(mb_w * 8, mb_h * 8, PAD / 2),
        }
    }

    pub fn extend(&mut self) {
        self.y.extend();
        self.u.extend();
        self.v.extend();
    }
}
