//! `screen.snapshot`'s pictures (api.md): a captured I420 frame as RGB, scaled to fit, and
//! written as a baseline JPEG or a PNG. Plain Rust, no I/O.

use super::convert::{I420, fit, scale};

/// A frame scaled to at most `max_width` pixels across, never up, as RGB rows top to bottom.
pub struct Rgb {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

/// The size a frame of `width × height` is snapshotted at for `max_width`.
pub fn snapshot_size(width: usize, height: usize, max_width: usize) -> (usize, usize) {
    if width <= max_width {
        (width, height)
    } else {
        fit(width, height, max_width, usize::MAX)
    }
}

/// Scales `frame` to [`snapshot_size`] and converts it to RGB (BT.709, limited range, as the
/// capture made it).
pub fn to_rgb(frame: &I420, max_width: usize) -> Rgb {
    let (width, height) = snapshot_size(frame.width, frame.height, max_width);
    let scaled;
    let frame = if (width, height) == (frame.width, frame.height) {
        frame
    } else {
        let (mut out, mut scratch) = (I420::default(), I420::default());
        scale(frame, width, height, &mut out, &mut scratch);
        scaled = out;
        &scaled
    };
    let mut pixels = Vec::with_capacity(width * height * 3);
    let cw = frame.chroma_width();
    for row in 0..height {
        for col in 0..width {
            let y = (f32::from(frame.y[row * width + col]) - 16.0) * (255.0 / 219.0);
            let c = (row / 2) * cw + col / 2;
            let u = (f32::from(frame.u[c]) - 128.0) * (255.0 / 224.0);
            let v = (f32::from(frame.v[c]) - 128.0) * (255.0 / 224.0);
            let r = y + 1.5748 * v;
            let g = y - 0.187_324 * u - 0.468_124 * v;
            let b = y + 1.8556 * u;
            pixels.extend([r, g, b].map(|x| x.round().clamp(0.0, 255.0) as u8));
        }
    }
    Rgb {
        width,
        height,
        pixels,
    }
}

/// A PNG of `rgb`: 8-bit RGB, every row filtered with Sub, deflated.
pub fn png(rgb: &Rgb) -> Vec<u8> {
    use std::io::Write as _;

    let stride = rgb.width * 3;
    let mut filtered = Vec::with_capacity((stride + 1) * rgb.height);
    for row in rgb.pixels.chunks_exact(stride.max(1)).take(rgb.height) {
        filtered.push(1);
        for (i, &byte) in row.iter().enumerate() {
            let left = if i >= 3 { row[i - 3] } else { 0 };
            filtered.push(byte.wrapping_sub(left));
        }
    }
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    let _ = zlib.write_all(&filtered);
    let idat = zlib.finish().unwrap_or_default();

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend((rgb.width as u32).to_be_bytes());
    ihdr.extend((rgb.height as u32).to_be_bytes());
    ihdr.extend([8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &idat);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend(kind);
    out.extend(data);
    out.extend(crc.sum().to_be_bytes());
}

// ---------------------------------------------------------------------------------------------
// Baseline JPEG (ITU T.81): JFIF, 4:2:0, the standard Huffman tables of Annex K.

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const LUMA_QUANT: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

const CHROMA_QUANT: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_VALUES: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
const AC_LUMA_VALUES: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];
const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77];
const AC_CHROMA_VALUES: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

/// A Huffman table as (code, length) per symbol.
struct Huffman([(u16, u8); 256]);

impl Huffman {
    fn new(bits: &[u8; 16], values: &[u8]) -> Huffman {
        let mut table = [(0u16, 0u8); 256];
        let mut code = 0u16;
        let mut k = 0;
        for (len, &count) in bits.iter().enumerate() {
            for _ in 0..count {
                table[values[k] as usize] = (code, len as u8 + 1);
                code += 1;
                k += 1;
            }
            code <<= 1;
        }
        Huffman(table)
    }
}

struct Bits {
    out: Vec<u8>,
    acc: u32,
    count: u32,
}

impl Bits {
    fn put(&mut self, code: u16, len: u8) {
        self.acc = (self.acc << len) | u32::from(code);
        self.count += u32::from(len);
        while self.count >= 8 {
            let byte = (self.acc >> (self.count - 8)) as u8;
            self.out.push(byte);
            if byte == 0xff {
                self.out.push(0);
            }
            self.count -= 8;
        }
        self.acc &= (1 << self.count) - 1;
    }

    fn flush(&mut self) {
        if self.count > 0 {
            let pad = 8 - self.count as u8;
            self.put((1 << pad) - 1, pad);
        }
    }
}

/// The bit length and bits of a coefficient, as T.81 F.1.2.1 codes it.
fn magnitude(value: i32) -> (u8, u16) {
    let size = (32 - value.unsigned_abs().leading_zeros()) as u8;
    let bits = if value < 0 { value - 1 } else { value };
    (size, (bits as u16) & ((1u32 << size) - 1) as u16)
}

/// Quality 1 to 100 into a quantization table, as libjpeg scales the Annex K ones.
fn quant_table(base: &[u8; 64], quality: u8) -> [u8; 64] {
    let q = u32::from(quality.clamp(1, 100));
    let factor = if q < 50 { 5000 / q } else { 200 - 2 * q };
    base.map(|v| ((u32::from(v) * factor + 50) / 100).clamp(1, 255) as u8)
}

/// The 8×8 forward DCT of `block` (level-shifted samples), quantized by `quant` (natural
/// order), into zigzag order.
fn dct_quantize(block: &[f32; 64], quant: &[u8; 64], cos: &[[f32; 8]; 8]) -> [i32; 64] {
    let mut rows = [0f32; 64];
    for y in 0..8 {
        for u in 0..8 {
            rows[y * 8 + u] = (0..8).map(|x| block[y * 8 + x] * cos[u][x]).sum();
        }
    }
    let mut out = [0i32; 64];
    for (k, &natural) in ZIGZAG.iter().enumerate() {
        let (v, u) = (natural / 8, natural % 8);
        let sum: f32 = (0..8).map(|y| rows[y * 8 + u] * cos[v][y]).sum();
        out[k] = (sum / 4.0 / f32::from(quant[natural])).round() as i32;
    }
    out
}

struct Component<'a> {
    quant: &'a [u8; 64],
    dc: &'a Huffman,
    ac: &'a Huffman,
    previous: i32,
}

fn encode_block(bits: &mut Bits, block: &[f32; 64], c: &mut Component<'_>, cos: &[[f32; 8]; 8]) {
    let coefficients = dct_quantize(block, c.quant, cos);
    let diff = coefficients[0] - c.previous;
    c.previous = coefficients[0];
    let (size, value) = magnitude(diff);
    let (code, len) = c.dc.0[size as usize];
    bits.put(code, len);
    bits.put(value, size);
    let mut zeros = 0;
    for &coefficient in &coefficients[1..] {
        if coefficient == 0 {
            zeros += 1;
            continue;
        }
        while zeros > 15 {
            let (code, len) = c.ac.0[0xf0];
            bits.put(code, len);
            zeros -= 16;
        }
        let (size, value) = magnitude(coefficient);
        let (code, len) = c.ac.0[(zeros << 4 | size) as usize];
        bits.put(code, len);
        bits.put(value, size);
        zeros = 0;
    }
    if zeros > 0 {
        let (code, len) = c.ac.0[0x00];
        bits.put(code, len);
    }
}

fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
    out.extend([0xff, marker]);
    out.extend(((body.len() + 2) as u16).to_be_bytes());
    out.extend(body);
}

/// A baseline JFIF JPEG of `rgb` at `quality` (1 to 100), chroma subsampled 4:2:0.
pub fn jpeg(rgb: &Rgb, quality: u8) -> Vec<u8> {
    let (width, height) = (rgb.width, rgb.height);
    let luma_quant = quant_table(&LUMA_QUANT, quality);
    let chroma_quant = quant_table(&CHROMA_QUANT, quality);
    let mut cos = [[0f32; 8]; 8];
    for (u, row) in cos.iter_mut().enumerate() {
        for (x, value) in row.iter_mut().enumerate() {
            let scale = if u == 0 {
                std::f32::consts::FRAC_1_SQRT_2
            } else {
                1.0
            };
            *value = scale * (((2 * x + 1) as f32 * u as f32 * std::f32::consts::PI) / 16.0).cos();
        }
    }

    let mut out = vec![0xff, 0xd8];
    segment(&mut out, 0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    for (id, table) in [(0u8, &luma_quant), (1, &chroma_quant)] {
        let mut body = vec![id];
        body.extend(ZIGZAG.iter().map(|&n| table[n]));
        segment(&mut out, 0xdb, &body);
    }
    let mut sof = vec![8];
    sof.extend((height as u16).to_be_bytes());
    sof.extend((width as u16).to_be_bytes());
    sof.extend([3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    segment(&mut out, 0xc0, &sof);
    for (class_id, bits, values) in [
        (0x00u8, &DC_LUMA_BITS, &DC_VALUES[..]),
        (0x10, &AC_LUMA_BITS, &AC_LUMA_VALUES[..]),
        (0x01, &DC_CHROMA_BITS, &DC_VALUES[..]),
        (0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALUES[..]),
    ] {
        let mut body = vec![class_id];
        body.extend(bits);
        body.extend(values);
        segment(&mut out, 0xc4, &body);
    }
    segment(&mut out, 0xda, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);

    let (dc_luma, ac_luma) = (
        Huffman::new(&DC_LUMA_BITS, &DC_VALUES),
        Huffman::new(&AC_LUMA_BITS, &AC_LUMA_VALUES),
    );
    let (dc_chroma, ac_chroma) = (
        Huffman::new(&DC_CHROMA_BITS, &DC_VALUES),
        Huffman::new(&AC_CHROMA_BITS, &AC_CHROMA_VALUES),
    );
    let mut y = Component {
        quant: &luma_quant,
        dc: &dc_luma,
        ac: &ac_luma,
        previous: 0,
    };
    let mut cb = Component {
        quant: &chroma_quant,
        dc: &dc_chroma,
        ac: &ac_chroma,
        previous: 0,
    };
    let mut cr = Component {
        quant: &chroma_quant,
        dc: &dc_chroma,
        ac: &ac_chroma,
        previous: 0,
    };
    let mut bits = Bits {
        out,
        acc: 0,
        count: 0,
    };
    // Full-range BT.601 YCbCr, as JFIF has it, of the pixel at (x, y), edges repeated.
    let sample = |x: usize, y: usize| -> [f32; 3] {
        let i = (y.min(height - 1) * width + x.min(width - 1)) * 3;
        let [r, g, b] = [0, 1, 2].map(|k| f32::from(rgb.pixels[i + k]));
        [
            0.299 * r + 0.587 * g + 0.114 * b,
            -0.168_736 * r - 0.331_264 * g + 0.5 * b + 128.0,
            0.5 * r - 0.418_688 * g - 0.081_312 * b + 128.0,
        ]
    };
    for my in (0..height).step_by(16) {
        for mx in (0..width).step_by(16) {
            let mut mcu = [[0f32; 3]; 256];
            for dy in 0..16 {
                for dx in 0..16 {
                    mcu[dy * 16 + dx] = sample(mx + dx, my + dy);
                }
            }
            for (bx, by) in [(0, 0), (8, 0), (0, 8), (8, 8)] {
                let mut block = [0f32; 64];
                for (i, value) in block.iter_mut().enumerate() {
                    *value = mcu[(by + i / 8) * 16 + bx + i % 8][0] - 128.0;
                }
                encode_block(&mut bits, &block, &mut y, &cos);
            }
            for (k, component) in [(1, &mut cb), (2, &mut cr)] {
                let mut block = [0f32; 64];
                for (i, value) in block.iter_mut().enumerate() {
                    let (x, y) = (2 * (i % 8), 2 * (i / 8));
                    let sum = mcu[y * 16 + x][k]
                        + mcu[y * 16 + x + 1][k]
                        + mcu[(y + 1) * 16 + x][k]
                        + mcu[(y + 1) * 16 + x + 1][k];
                    *value = sum / 4.0 - 128.0;
                }
                encode_block(&mut bits, &block, component, &cos);
            }
        }
    }
    bits.flush();
    let mut out = bits.out;
    out.extend([0xff, 0xd9]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient(width: usize, height: usize) -> I420 {
        let mut frame = I420::new(width, height);
        for row in 0..height {
            for col in 0..width {
                frame.y[row * width + col] = (16 + (col * 219) / width.max(1)) as u8;
            }
        }
        frame
    }

    #[test]
    fn snapshots_shrink_to_fit_and_never_grow() {
        assert_eq!(snapshot_size(2560, 1440, 1568), (1568, 882));
        assert_eq!(snapshot_size(1280, 720, 1568), (1280, 720));
        let rgb = to_rgb(&gradient(64, 32), 32);
        assert_eq!((rgb.width, rgb.height), (32, 16));
        assert_eq!(rgb.pixels.len(), 32 * 16 * 3);
        // Limited-range black and white come out as full-range 0 and 255.
        let mut frame = I420::new(2, 2);
        frame.y = vec![16, 235, 16, 235];
        let rgb = to_rgb(&frame, 64);
        assert_eq!(&rgb.pixels[..6], &[0, 0, 0, 255, 255, 255]);
    }

    #[test]
    fn png_has_its_chunks_and_inflates_to_the_rows() {
        use std::io::Read as _;

        let rgb = Rgb {
            width: 3,
            height: 2,
            pixels: vec![
                10, 20, 30, 40, 50, 60, 70, 80, 90, 1, 2, 3, 4, 5, 6, 7, 8, 9,
            ],
        };
        let png = png(&rgb);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..29], &[0, 0, 0, 3, 0, 0, 0, 2, 8, 2, 0, 0, 0]);
        // The IHDR CRC of this header.
        let mut crc = flate2::Crc::new();
        crc.update(&png[12..29]);
        assert_eq!(&png[29..33], &crc.sum().to_be_bytes());
        let idat_len = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
        assert_eq!(&png[37..41], b"IDAT");
        let mut rows = Vec::new();
        flate2::read::ZlibDecoder::new(&png[41..41 + idat_len])
            .read_to_end(&mut rows)
            .unwrap();
        assert_eq!(
            rows,
            [
                1, 10, 20, 30, 30, 30, 30, 30, 30, 30, 1, 1, 2, 3, 3, 3, 3, 3, 3, 3
            ]
        );
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));
    }

    #[test]
    fn jpeg_is_a_baseline_jfif_with_its_size() {
        let rgb = to_rgb(&gradient(100, 50), 1568);
        let jpeg = jpeg(&rgb, 85);
        assert_eq!(&jpeg[..4], &[0xff, 0xd8, 0xff, 0xe0]);
        assert_eq!(&jpeg[6..11], b"JFIF\0");
        let sof = jpeg.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        assert_eq!(&jpeg[sof + 5..sof + 9], &[0, 50, 0, 100]);
        assert!(jpeg.ends_with(&[0xff, 0xd9]));
        // A flat picture costs next to nothing; scan data never holds a bare marker.
        let flat = Rgb {
            width: 64,
            height: 64,
            pixels: vec![128; 64 * 64 * 3],
        };
        let small = super::jpeg(&flat, 85);
        assert!(small.len() < 1000, "{} bytes", small.len());
        let scan = small.windows(2).position(|w| w == [0xff, 0xda]).unwrap() + 14;
        let data = &small[scan..small.len() - 2];
        assert!(
            data.windows(2).all(|w| w[0] != 0xff || w[1] == 0),
            "unstuffed 0xff in the scan"
        );
    }

    #[test]
    fn coefficients_code_as_t81_says() {
        assert_eq!(magnitude(0), (0, 0));
        assert_eq!(magnitude(1), (1, 1));
        assert_eq!(magnitude(-1), (1, 0));
        assert_eq!(magnitude(5), (3, 5));
        assert_eq!(magnitude(-5), (3, 2));
        let dc = Huffman::new(&DC_LUMA_BITS, &DC_VALUES);
        assert_eq!(dc.0[0], (0b00, 2));
        assert_eq!(dc.0[1], (0b010, 3));
        assert_eq!(dc.0[11], (0b1_1111_1110, 9));
        assert_eq!(quant_table(&LUMA_QUANT, 50), LUMA_QUANT);
        assert_eq!(quant_table(&LUMA_QUANT, 100), [1; 64]);
    }
}
