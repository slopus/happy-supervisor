//! Decoder conformance: every stream decodes without error in two independent decoders,
//! kodecs-h264 (pure Rust, in process) and FFmpeg's h264 (`-err_detect explode`, when ffmpeg is
//! installed), and every decoded frame equals the encoder's own reconstruction bit for bit.
//! That proves the prediction, transforms, motion compensation and deblocking match the spec.

mod common;

use common::content::{Generator, Kind};
use common::{Yuv, decode_ffmpeg, decode_kodecs, first_difference};
use happy_h264::{Config, DamageMap, Deblocking, Encoder, FrameInfo, I420Frame};

struct Run {
    name: &'static str,
    kind: Kind,
    width: usize,
    height: usize,
    frames: usize,
    damage: bool,
}

/// Encodes `run`, checks both decoders against the reconstruction, and returns the frames'
/// infos.
fn check(
    run: Run,
    configure: impl Fn(&mut Config),
    mut before: impl FnMut(usize, &mut Encoder),
) -> Vec<FrameInfo> {
    let (w, h) = (run.width, run.height);
    let mut cfg = Config::new(w as u32, h as u32, 30.0, 2_000_000);
    configure(&mut cfg);
    let mut enc = Encoder::new(cfg).unwrap();
    let mut source = Generator::new(run.kind, w, h);
    let mut stream = Vec::new();
    let mut recon: Vec<Yuv> = Vec::new();
    let mut infos = Vec::new();
    let mut sizes = Vec::new();
    for i in 0..run.frames {
        let f = source.next_frame();
        let frame = I420Frame::new(w as u32, h as u32, &f.y, w, &f.u, w / 2, &f.v, w / 2);
        let damage = if run.damage {
            f.damage.as_ref().map(|rects| {
                let mut d = DamageMap::new(w as u32, h as u32);
                for &(x, y, rw, rh) in rects {
                    d.add_rect(x, y, rw, rh);
                }
                d
            })
        } else {
            None
        };
        before(i, &mut enc);
        let info = enc.encode(&frame, damage.as_ref(), &mut stream).unwrap();
        sizes.push((info.idr, info.bytes, info.qp_avg));
        infos.push(info);
        recon.push(enc.reconstruction());
    }
    let compare = |decoder: &str, decoded: &[Yuv]| {
        assert_eq!(
            decoded.len(),
            recon.len(),
            "{decoder} decoded a different number of frames of {}",
            run.name
        );
        for (i, (d, r)) in decoded.iter().zip(&recon).enumerate() {
            assert!(
                d == r,
                "{}: frame {i} from {decoder} differs from the reconstruction: {} (frames: {sizes:?})",
                run.name,
                first_difference(d, r, w)
            );
        }
    };
    compare("kodecs-h264", &decode_kodecs(&stream));
    if let Some(ff) = decode_ffmpeg(&stream, run.name, w, h) {
        compare("FFmpeg", &ff);
    }
    infos
}

#[test]
fn intra_frames_at_every_qp_band() {
    for qp in [0u8, 10, 20, 26, 33, 40, 51] {
        let infos = check(
            Run {
                name: "intra",
                kind: Kind::Desktop,
                width: 176,
                height: 144,
                frames: 3,
                damage: false,
            },
            |c| {
                c.fixed_qp = Some(qp);
                c.slices = 1;
            },
            |_, e| e.force_idr(),
        );
        assert!(infos.iter().all(|i| i.idr));
    }
}

#[test]
fn intra_game_and_noise() {
    check(
        Run {
            name: "intra_game",
            kind: Kind::Game,
            width: 160,
            height: 128,
            frames: 2,
            damage: false,
        },
        |c| c.fixed_qp = Some(24),
        |_, e| e.force_idr(),
    );
    check(
        Run {
            name: "intra_noise",
            kind: Kind::Noise,
            width: 64,
            height: 48,
            frames: 2,
            damage: false,
        },
        |c| c.fixed_qp = Some(4),
        |_, e| e.force_idr(),
    );
}

#[test]
fn p_frames_at_fixed_qps() {
    for qp in [6u8, 18, 28, 38, 50] {
        check(
            Run {
                name: "p_fixed",
                kind: Kind::Game,
                width: 192,
                height: 144,
                frames: 6,
                damage: false,
            },
            |c| {
                c.fixed_qp = Some(qp);
                c.slices = 2;
            },
            |_, _| {},
        );
    }
}

#[test]
fn desktop_with_damage_scrolling_and_rate_control() {
    let infos = check(
        Run {
            name: "desktop",
            kind: Kind::Desktop,
            width: 320,
            height: 240,
            frames: 70,
            damage: true,
        },
        |c| {
            c.bitrate = 1_500_000;
            c.slices = 4;
        },
        |_, _| {},
    );
    // Undamaged macroblocks are skipped.
    assert!(
        infos[1..].iter().any(|i| i.skipped_mbs > i.mbs / 2),
        "{infos:?}"
    );
}

#[test]
fn game_with_rate_control_and_full_deblocking() {
    check(
        Run {
            name: "game_full_deblock",
            kind: Kind::Game,
            width: 256,
            height: 192,
            frames: 12,
            damage: false,
        },
        |c| {
            c.bitrate = 800_000;
            c.slices = 3;
            c.deblocking = Deblocking::Full;
        },
        |_, _| {},
    );
}

#[test]
fn deblocking_off_and_switched_per_frame() {
    check(
        Run {
            name: "deblock_switch",
            kind: Kind::Game,
            width: 128,
            height: 96,
            frames: 9,
            damage: false,
        },
        |c| {
            c.fixed_qp = Some(36);
            c.slices = 2;
        },
        |i, e| {
            e.set_deblocking(match i % 3 {
                0 => Deblocking::Off,
                1 => Deblocking::Full,
                _ => Deblocking::WithinSlices,
            })
        },
    );
}

#[test]
fn cropped_sizes() {
    for (w, h) in [(202, 118), (66, 34), (16, 16)] {
        check(
            Run {
                name: "cropped",
                kind: Kind::Game,
                width: w,
                height: h,
                frames: 4,
                damage: false,
            },
            |c| c.bitrate = 500_000,
            |_, _| {},
        );
    }
}

#[test]
fn noise_at_high_and_low_rates() {
    for bitrate in [20_000_000u64, 100_000] {
        check(
            Run {
                name: "noise",
                kind: Kind::Noise,
                width: 96,
                height: 64,
                frames: 5,
                damage: false,
            },
            |c| {
                c.bitrate = bitrate;
                c.qp_min = 0;
            },
            |_, _| {},
        );
    }
}

#[test]
fn the_frame_cap_holds_on_noise() {
    // Noise at QP 51 needs about 40 kB a frame at this size; past the cap an IDR codes flat
    // intra macroblocks and a P frame skips. Each slice may run one report interval (512 bytes)
    // and a macroblock past what the others have seen.
    for slices in [1, 4] {
        let infos = check(
            Run {
                name: "noise_cap",
                kind: Kind::Noise,
                width: 320,
                height: 192,
                frames: 4,
                damage: false,
            },
            |c| {
                c.bitrate = 200_000;
                c.max_frame_bytes = Some(4000);
                c.slices = slices;
            },
            |_, _| {},
        );
        let slack = 100 + if slices > 1 { slices * 700 } else { 300 };
        for info in &infos {
            assert!(info.bytes <= 4000 + slack, "{slices} slices: {info:?}");
        }
    }
}

#[test]
fn a_larger_cap_for_one_idr() {
    // 2 Mbit/s at 30 fps is about 8.3 kB a frame. Frame 0 is capped at one frame, the forced IDR
    // at frame 3 at four, and frame 4 at one again.
    let frame = 2_000_000 / 8 / 30;
    let infos = check(
        Run {
            name: "idr_cap",
            kind: Kind::Game,
            width: 640,
            height: 368,
            frames: 6,
            damage: false,
        },
        |c| c.max_frame_bytes = Some(frame),
        |i, e| match i {
            3 => {
                e.set_max_frame_bytes(Some(4 * frame));
                e.force_idr();
            }
            4 => e.set_max_frame_bytes(Some(frame)),
            _ => {}
        },
    );
    assert!(infos[0].idr && infos[3].idr);
    assert!(infos[0].bytes <= frame + 300, "{:?}", infos[0]);
    assert!(
        infos[3].bytes > infos[0].bytes * 2,
        "{:?} {:?}",
        infos[0],
        infos[3]
    );
    assert!(infos[3].bytes <= 4 * frame + 300, "{:?}", infos[3]);
    assert!(
        infos[3].qp_avg < infos[0].qp_avg,
        "{:?} {:?}",
        infos[0],
        infos[3]
    );
    for info in &infos[4..] {
        assert!(info.bytes <= frame + 300, "{info:?}");
    }
}

#[test]
fn forced_idrs_and_bitrate_changes() {
    let infos = check(
        Run {
            name: "idr_bitrate",
            kind: Kind::Desktop,
            width: 192,
            height: 128,
            frames: 12,
            damage: true,
        },
        |c| c.slices = 2,
        |i, e| {
            if i == 5 {
                e.force_idr();
            }
            if i == 7 {
                e.set_bitrate(300_000);
            }
        },
    );
    let idrs: Vec<usize> = infos
        .iter()
        .enumerate()
        .filter(|(_, f)| f.idr)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(idrs, vec![0, 5]);
}

#[test]
fn reconfigure_makes_an_idr_with_the_new_size() {
    let mut enc = Encoder::new(Config::new(64, 48, 30.0, 500_000)).unwrap();
    let mut stream = Vec::new();
    let mut sizes = Vec::new();
    for (i, (w, h)) in [(64usize, 48usize), (64, 48), (96, 64), (96, 64)]
        .into_iter()
        .enumerate()
    {
        if i == 2 {
            enc.reconfigure(w as u32, h as u32).unwrap();
        }
        let mut source = Generator::new(Kind::Game, w, h);
        let f = source.next_frame();
        let frame = I420Frame::new(w as u32, h as u32, &f.y, w, &f.u, w / 2, &f.v, w / 2);
        let info = enc.encode(&frame, None, &mut stream).unwrap();
        assert_eq!(info.idr, i == 0 || i == 2);
        sizes.push((enc.reconstruction(), w));
    }
    let decoded = decode_kodecs(&stream);
    assert_eq!(decoded.len(), 4);
    for (d, (r, w)) in decoded.iter().zip(&sizes) {
        assert!(d == r, "{}", first_difference(d, r, *w));
    }
}
