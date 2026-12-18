#![allow(dead_code)]

pub mod content;

use std::path::PathBuf;
use std::process::Command;

/// The NAL units of an Annex B stream, without start codes.
pub fn nal_units(stream: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= stream.len() {
        if stream[i] == 0 && stream[i + 1] == 0 && stream[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut units = Vec::new();
    for (n, &s) in starts.iter().enumerate() {
        let mut end = starts.get(n + 1).map_or(stream.len(), |&e| e - 3);
        while end > s && stream[end - 1] == 0 {
            end -= 1;
        }
        units.push(&stream[s..end]);
    }
    units
}

/// A decoded frame as I420 planes, cropped.
pub type Yuv = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Decodes with kodecs-h264, failing on any error.
pub fn decode_kodecs(stream: &[u8]) -> Vec<Yuv> {
    let mut dec = kodecs_h264::Decoder::new();
    let mut frames = Vec::new();
    let take = |p: &kodecs_h264::Picture, frames: &mut Vec<Yuv>| {
        let plane = |i: usize| {
            let r = p.plane(i);
            let mut out = Vec::with_capacity(r.width * r.height);
            for y in 0..r.height {
                out.extend_from_slice(&r.data[y * r.stride..y * r.stride + r.width]);
            }
            out
        };
        frames.push((plane(0), plane(1), plane(2)));
    };
    for (i, unit) in nal_units(stream).into_iter().enumerate() {
        let mut d = dec.unit(i as u64);
        d.push(unit)
            .unwrap_or_else(|e| panic!("kodecs: unit {i}: {e:?}"));
        d.finish()
            .unwrap_or_else(|e| panic!("kodecs: unit {i}: {e:?}"));
        while let Some(p) = dec.next_picture() {
            take(p, &mut frames);
        }
    }
    dec.flush().expect("kodecs flush");
    while let Some(p) = dec.next_picture() {
        take(p, &mut frames);
    }
    frames
}

pub fn scratch_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("happy-h264");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn have_ffmpeg() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Decodes with FFmpeg's h264 decoder with every error check on, or `None` without ffmpeg.
pub fn decode_ffmpeg(stream: &[u8], name: &str, width: usize, height: usize) -> Option<Vec<Yuv>> {
    if !have_ffmpeg() {
        eprintln!("ffmpeg not found: skipping the FFmpeg oracle");
        return None;
    }
    let dir = scratch_dir();
    let input = dir.join(format!("{name}.h264"));
    let output = dir.join(format!("{name}.yuv"));
    std::fs::write(&input, stream).unwrap();
    let out = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-v",
            "error",
            "-y",
            "-threads",
            "1",
            "-err_detect",
            "explode",
            "-xerror",
        ])
        .args(["-c:v", "h264", "-f", "h264", "-i"])
        .arg(&input)
        .args(["-f", "rawvideo", "-pix_fmt", "yuv420p"])
        .arg(&output)
        .output()
        .expect("run ffmpeg");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "ffmpeg failed on {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = std::fs::read(&output).unwrap();
    let (ys, cs) = (width * height, width / 2 * (height / 2));
    let frame = ys + 2 * cs;
    assert_eq!(raw.len() % frame, 0);
    Some(
        raw.chunks_exact(frame)
            .map(|f| {
                (
                    f[..ys].to_vec(),
                    f[ys..ys + cs].to_vec(),
                    f[ys + cs..].to_vec(),
                )
            })
            .collect(),
    )
}

/// PSNR of two planes in dB (99 when equal).
pub fn psnr(a: &[u8], b: &[u8]) -> f64 {
    let mse: f64 = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| (f64::from(x) - f64::from(y)).powi(2))
        .sum::<f64>()
        / a.len() as f64;
    if mse == 0.0 {
        99.0
    } else {
        10.0 * (255.0f64 * 255.0 / mse).log10()
    }
}

/// Where two frames first differ, for a failure message.
pub fn first_difference(a: &Yuv, b: &Yuv, width: usize) -> String {
    for (name, pa, pb, w) in [
        ("Y", &a.0, &b.0, width),
        ("U", &a.1, &b.1, width / 2),
        ("V", &a.2, &b.2, width / 2),
    ] {
        if let Some(i) = pa.iter().zip(pb.iter()).position(|(x, y)| x != y) {
            let n = pa.iter().zip(pb.iter()).filter(|(x, y)| x != y).count();
            return format!(
                "{name} differs at ({}, {}) (macroblock {}, {}): {} vs {}; {n} samples differ",
                i % w,
                i / w,
                i % w / (16 >> usize::from(name != "Y")),
                i / w / (16 >> usize::from(name != "Y")),
                pa[i],
                pb[i]
            );
        }
    }
    "equal".into()
}
