//! Encodes test content or a raw I420 file and reports sizes, QPs and timing per frame.
//!
//! ```text
//! cargo run --release -p happy-h264 --example h264enc -- \
//!     --content desktop|game|noise | --input file.yuv \
//!     --size 1920x1080 --fps 60 --frames 300 --bitrate 20000000 [--slices 8] [--qp 26] \
//!     [--vbv frames] [--idr-factor 3] [--range 16] [--no-subpel] [--no-scroll]
//!     [--no-damage] [--deblock within|full|off] [--out out.h264] [--recon recon.yuv] [--source src.yuv] [--quiet]
//! ```

#[path = "../tests/common/content.rs"]
mod content;

use std::io::{Read, Write};
use std::time::Instant;

use happy_h264::{Config, DamageMap, Deblocking, Encoder, I420Frame};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let has = |name: &str| args.iter().any(|a| a == name);
    let size = get("--size").unwrap_or_else(|| "1280x720".into());
    let (w, h) = size.split_once('x').expect("--size WxH");
    let (w, h): (usize, usize) = (w.parse().unwrap(), h.parse().unwrap());
    let fps: f64 = get("--fps").map_or(60.0, |v| v.parse().unwrap());
    let frames: usize = get("--frames").map_or(120, |v| v.parse().unwrap());
    let bitrate: u64 = get("--bitrate").map_or(10_000_000, |v| v.parse().unwrap());
    let mut cfg = Config::new(w as u32, h as u32, fps, bitrate);
    if let Some(s) = get("--slices") {
        cfg.slices = s.parse().unwrap();
    }
    if let Some(q) = get("--qp") {
        cfg.fixed_qp = Some(q.parse().unwrap());
    }
    if let Some(d) = get("--deblock") {
        cfg.deblocking = match d.as_str() {
            "full" => Deblocking::Full,
            "off" => Deblocking::Off,
            _ => Deblocking::WithinSlices,
        };
    }
    if let Some(v) = get("--vbv") {
        cfg.vbv_frames = v.parse().unwrap();
    }
    if let Some(f) = get("--idr-factor") {
        cfg.idr_size_factor = f.parse().unwrap();
    }
    if let Some(r) = get("--range") {
        cfg.search_range = r.parse().unwrap();
    }
    if has("--no-subpel") {
        cfg.subpel = false;
    }
    if has("--no-scroll") {
        cfg.scroll_detection = false;
    }
    let quiet = has("--quiet");
    let use_damage = !has("--no-damage");

    let mut enc = Encoder::new(cfg).unwrap();
    let mut out_file = get("--out").map(|p| std::fs::File::create(p).unwrap());
    let mut recon_file = get("--recon").map(|p| std::fs::File::create(p).unwrap());
    let mut source_file = get("--source").map(|p| std::fs::File::create(p).unwrap());
    let mut input =
        get("--input").map(|p| std::io::BufReader::new(std::fs::File::open(p).unwrap()));
    let mut generator = get("--content")
        .map(|c| content::Generator::new(content::Kind::parse(&c).expect("content"), w, h));

    let mut times = Vec::new();
    let mut total_bytes = 0usize;
    let mut stream = Vec::new();
    let (ys, cs) = (w * h, w / 2 * (h / 2));
    let start = Instant::now();
    for i in 0..frames {
        let (y, u, v, damage) = if let Some(g) = generator.as_mut() {
            let f = g.next_frame();
            (f.y, f.u, f.v, f.damage)
        } else {
            let r = input.as_mut().expect("--content or --input");
            let mut buf = vec![0u8; ys + 2 * cs];
            if r.read_exact(&mut buf).is_err() {
                break;
            }
            let v = buf.split_off(ys + cs);
            let u = buf.split_off(ys);
            (buf, u, v, None)
        };
        let dmg = if use_damage {
            damage.map(|rects| {
                let mut d = DamageMap::new(w as u32, h as u32);
                for (x, y, rw, rh) in rects {
                    d.add_rect(x, y, rw, rh);
                }
                d
            })
        } else {
            None
        };
        let mut frame = I420Frame::new(w as u32, h as u32, &y, w, &u, w / 2, &v, w / 2);
        frame.timestamp_us = Some((i as f64 * 1e6 / fps) as u64);
        stream.clear();
        let t0 = Instant::now();
        let info = enc.encode(&frame, dmg.as_ref(), &mut stream).unwrap();
        let us = t0.elapsed().as_micros() as u64;
        times.push(us);
        total_bytes += info.bytes;
        if !quiet {
            println!(
                "frame {i:4} {} {:8} bytes qp {:5.1} skip {:5} intra {:5} {:6} us",
                if info.idr { "I" } else { "P" },
                info.bytes,
                info.qp_avg,
                info.skipped_mbs,
                info.intra_mbs,
                us
            );
        }
        if let Some(f) = out_file.as_mut() {
            f.write_all(&stream).unwrap();
        }
        if let Some(f) = recon_file.as_mut() {
            let (ry, ru, rv) = enc.reconstruction();
            f.write_all(&ry).unwrap();
            f.write_all(&ru).unwrap();
            f.write_all(&rv).unwrap();
        }
        if let Some(f) = source_file.as_mut() {
            f.write_all(&y).unwrap();
            f.write_all(&u).unwrap();
            f.write_all(&v).unwrap();
        }
    }
    let n = times.len();
    let wall = start.elapsed().as_secs_f64();
    let mut sorted = times.clone();
    sorted.sort_unstable();
    let pct = |p: f64| sorted[((n as f64 - 1.0) * p).round() as usize] as f64 / 1000.0;
    let p_frames: Vec<u64> = times.iter().skip(1).copied().collect();
    let mean = p_frames.iter().sum::<u64>() as f64 / p_frames.len().max(1) as f64 / 1000.0;
    println!(
        "{n} frames {w}x{h} slices {}: {:.0} kbit/s (target {}), encode ms mean {mean:.2} p50 {:.2} p95 {:.2} max {:.2}; wall {wall:.1}s",
        enc.config().slices,
        total_bytes as f64 * 8.0 / (n as f64 / fps) / 1000.0,
        bitrate / 1000,
        pct(0.5),
        pct(0.95),
        pct(1.0)
    );
}
