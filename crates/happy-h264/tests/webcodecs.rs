//! Decodes encoded streams with Chromium's WebCodecs `VideoDecoder`, as viewers do, and checks
//! that every frame equals the encoder's reconstruction. Runs when `HAPPY_H264_CHROMIUM` names a
//! Chromium binary and `node` (22 or later) is on the PATH; otherwise it says so and passes.

mod common;

use std::fmt::Write as _;
use std::process::Command;

use common::content::{Generator, Kind};
use common::scratch_dir;
use happy_h264::{Config, DamageMap, Deblocking, Encoder, I420Frame};

struct Stream {
    name: &'static str,
    codec: String,
    width: usize,
    height: usize,
    /// One access unit per frame, and whether it is an IDR.
    chunks: Vec<(Vec<u8>, bool)>,
    hashes: Vec<u32>,
}

fn encode(
    name: &'static str,
    kind: Kind,
    width: usize,
    height: usize,
    frames: usize,
    cfg: impl Fn(&mut Config),
) -> Stream {
    let mut config = Config::new(width as u32, height as u32, 60.0, 4_000_000);
    cfg(&mut config);
    let mut enc = Encoder::new(config).unwrap();
    let mut source = Generator::new(kind, width, height);
    let mut stream = Stream {
        name,
        codec: enc.codec_string(),
        width,
        height,
        chunks: Vec::new(),
        hashes: Vec::new(),
    };
    for _ in 0..frames {
        let f = source.next_frame();
        let frame = I420Frame::new(
            width as u32,
            height as u32,
            &f.y,
            width,
            &f.u,
            width / 2,
            &f.v,
            width / 2,
        );
        let damage = f.damage.as_ref().map(|rects| {
            let mut d = DamageMap::new(width as u32, height as u32);
            for &(x, y, w, h) in rects {
                d.add_rect(x, y, w, h);
            }
            d
        });
        let mut out = Vec::new();
        let info = enc.encode(&frame, damage.as_ref(), &mut out).unwrap();
        stream.chunks.push((out, info.idr));
        let (y, u, v) = enc.reconstruction();
        stream.hashes.push(fnv(&[y, u, v].concat()));
    }
    stream
}

fn fnv(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * k)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn chromium_webcodecs_decodes_every_frame_exactly() {
    let Some(chrome) = std::env::var_os("HAPPY_H264_CHROMIUM") else {
        eprintln!("HAPPY_H264_CHROMIUM is not set: skipping the WebCodecs check");
        return;
    };
    assert_eq!(base64(b"Ma"), "TWE=");
    assert_eq!(base64(b"Man"), "TWFu");
    assert_eq!(base64(b"M"), "TQ==");

    let streams = [
        encode("desktop", Kind::Desktop, 640, 360, 40, |c| c.slices = 2),
        encode("game", Kind::Game, 1280, 720, 30, |c| {
            c.slices = 4;
            c.deblocking = Deblocking::Full;
        }),
        encode("game-1080p", Kind::Game, 1920, 1080, 10, |c| {
            c.bitrate = 10_000_000
        }),
        encode("noise-cropped", Kind::Noise, 202, 118, 8, |c| {
            c.bitrate = 800_000
        }),
    ];
    let mut tests = String::from("[");
    for s in &streams {
        write!(
            tests,
            r#"{{"name":"{}","codec":"{}","w":{},"h":{},"chunks":["#,
            s.name, s.codec, s.width, s.height
        )
        .unwrap();
        for (i, (data, key)) in s.chunks.iter().enumerate() {
            let sep = if i > 0 { "," } else { "" };
            write!(tests, r#"{sep}["{}",{key}]"#, base64(data)).unwrap();
        }
        let hashes: Vec<String> = s.hashes.iter().map(u32::to_string).collect();
        write!(tests, r#"],"hashes":[{}]}},"#, hashes.join(",")).unwrap();
    }
    tests.pop();
    tests.push(']');

    let here = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/webcodecs");
    let page = std::fs::read_to_string(format!("{here}/page.html"))
        .unwrap()
        .replace("/*TESTS*/", &tests);
    let dir = scratch_dir().join("webcodecs");
    std::fs::create_dir_all(&dir).unwrap();
    let page_path = dir.join("page.html");
    std::fs::write(&page_path, page).unwrap();
    let out = Command::new("node")
        .arg(format!("{here}/run.mjs"))
        .arg(&chrome)
        .arg(&page_path)
        .arg(dir.join("profile"))
        .output()
        .expect("node runs");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.starts_with("DONE"),
        "no result from Chromium: {text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for s in &streams {
        let n = s.hashes.len();
        let want = format!("{}: {} decoded {n}/{n} exact {n}", s.name, s.codec);
        assert!(
            text.lines().any(|l| l == want),
            "want {want:?}, got:\n{text}"
        );
    }
}
