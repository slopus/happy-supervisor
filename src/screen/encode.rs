//! The video encoder seam (screens.md, Video): an I420 frame and what changed in, an Annex-B
//! access unit out. happy-h264 (Linux, safe Rust) and VideoToolbox (macOS) sit behind it.

use crate::error::Result;

use super::convert::I420;

/// A changed area, in the frame's own pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damage {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// One encoded frame: Annex B, with SPS and PPS before an IDR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessUnit {
    pub data: Vec<u8>,
    pub idr: bool,
}

pub use super::rate::Idr;

/// What a layer encodes with: no B-frames, no lookahead, one frame in flight, CBR.
pub trait VideoEncoder: Send {
    /// Encodes `frame`, captured at `timestamp_us` ([`super::mono_us`]). `damage` lists what
    /// changed since the previous frame given (empty for a repeat of it); an encoder may skip
    /// the blocks outside it. `None` when the encoder produced nothing for this frame.
    fn encode(
        &mut self,
        frame: &I420,
        damage: &[Damage],
        timestamp_us: u64,
    ) -> Result<Option<AccessUnit>>;
    /// Makes the next frame an IDR.
    fn force_idr(&mut self, why: Idr);
    /// The target bitrate, from the next frame on.
    fn set_bitrate(&mut self, bps: u32);
    /// A new frame size: the next frame is an IDR with a new SPS.
    fn reconfigure(&mut self, width: u32, height: u32) -> Result<()>;
}

/// The `avc3.PPCCLL` codec string of an access unit's SPS, when it has one.
pub fn codec_string(annex_b: &[u8]) -> Option<String> {
    nal_units(annex_b)
        .find(|nal| nal.first().is_some_and(|h| h & 0x1f == 7) && nal.len() >= 4)
        .map(|sps| format!("avc3.{:02x}{:02x}{:02x}", sps[1], sps[2], sps[3]))
}

/// The NAL units of an Annex-B stream, without their start codes.
pub fn nal_units(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let ends: Vec<usize> = starts
        .iter()
        .skip(1)
        .map(|&next| {
            // A 4-byte start code's leading zero belongs to it, not to the NAL before.
            let mut end = next - 3;
            while end > 0 && data[end - 1] == 0 {
                end -= 1;
            }
            end
        })
        .chain(std::iter::once(data.len()))
        .collect();
    starts
        .into_iter()
        .zip(ends)
        .map(move |(start, end)| &data[start..end.max(start)])
}

/// The H.264 level for a size and rate (Table A-1), as `level_idc`.
pub fn level_for(width: u32, height: u32, fps: u32) -> u8 {
    let mbs = width.div_ceil(16) * height.div_ceil(16);
    let rate = mbs * fps;
    // (level_idc, max frame size in MBs, max MB rate)
    const LEVELS: [(u8, u32, u32); 12] = [
        (30, 1_620, 40_500),
        (31, 3_600, 108_000),
        (32, 5_120, 216_000),
        (40, 8_192, 245_760),
        (41, 8_192, 245_760),
        (42, 8_704, 522_240),
        (50, 22_080, 589_824),
        (51, 36_864, 983_040),
        (52, 36_864, 2_073_600),
        (60, 139_264, 4_177_920),
        (61, 139_264, 8_355_840),
        (62, 139_264, 16_711_680),
    ];
    LEVELS
        .iter()
        .find(|(_, frame, rate_max)| mbs <= *frame && rate <= *rate_max)
        .map_or(62, |(level, _, _)| *level)
}

#[cfg(target_os = "linux")]
pub use happy::HappyH264;

#[cfg(target_os = "linux")]
mod happy {
    use happy_h264::{Config, DamageMap, Encoder, I420Frame};

    use super::{AccessUnit, Damage, Idr, VideoEncoder};
    use crate::error::{Error, ErrorKind, Result};
    use crate::screen::convert::I420;

    /// A frame's hard cap, in frame-times at the target bitrate.
    const FRAME_CAP: f64 = 1.0;
    /// An entry IDR's cap (Idr::Entry).
    const ENTRY_CAP: f64 = 4.0;
    /// Slices encode in parallel: one per core, at most this many.
    const MAX_SLICES: usize = 8;

    /// happy-h264: Constrained Baseline, CBR with a one-frame VBV and a one-frame hard cap,
    /// sliced across cores, with damage as its macroblock map and the static-area refinement
    /// on.
    pub struct HappyH264 {
        encoder: Encoder,
        fps: u32,
        bitrate: u32,
        damage: DamageMap,
        out: Vec<u8>,
        /// The cap goes back to one frame after this frame.
        entry: bool,
    }

    fn io(err: happy_h264::Error) -> Error {
        Error::new(ErrorKind::Io, format!("happy-h264: {err}"))
    }

    fn cap_bytes(bitrate: u32, fps: u32, frames: f64) -> usize {
        (f64::from(bitrate) / 8.0 / f64::from(fps.max(1)) * frames) as usize
    }

    impl HappyH264 {
        pub fn new(width: u32, height: u32, fps: u32, bitrate: u32) -> Result<HappyH264> {
            let mut config = Config::new(width, height, f64::from(fps), u64::from(bitrate));
            config.slices = std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(MAX_SLICES);
            // The first frame is an entry IDR.
            config.max_frame_bytes = Some(cap_bytes(bitrate, fps, ENTRY_CAP));
            // An IDR may use nearly all of its cap: 3.6 of the 4 frames of an entry, and the
            // one-frame cap bounds the periodic ones.
            config.idr_size_factor = 3.6;
            config.refresh = true;
            Ok(HappyH264 {
                encoder: Encoder::new(config).map_err(io)?,
                fps,
                bitrate,
                damage: DamageMap::new(width, height),
                out: Vec::new(),
                entry: true,
            })
        }

        fn cap(&mut self, frames: f64) {
            self.encoder
                .set_max_frame_bytes(Some(cap_bytes(self.bitrate, self.fps, frames)));
        }
    }

    impl VideoEncoder for HappyH264 {
        fn encode(
            &mut self,
            frame: &I420,
            damage: &[Damage],
            timestamp_us: u64,
        ) -> Result<Option<AccessUnit>> {
            let (w, h) = (frame.width as u32, frame.height as u32);
            let cw = frame.chroma_width();
            let mut picture =
                I420Frame::new(w, h, &frame.y, frame.width, &frame.u, cw, &frame.v, cw);
            picture.timestamp_us = Some(timestamp_us);
            self.damage.clear();
            for d in damage {
                self.damage.add_rect(d.x, d.y, d.width, d.height);
            }
            self.out.clear();
            let info = self
                .encoder
                .encode(&picture, Some(&self.damage), &mut self.out)
                .map_err(io)?;
            if std::mem::take(&mut self.entry) {
                self.cap(FRAME_CAP);
            }
            Ok(Some(AccessUnit {
                data: self.out.clone(),
                idr: info.idr,
            }))
        }

        fn force_idr(&mut self, why: Idr) {
            if why == Idr::Entry {
                self.entry = true;
                self.cap(ENTRY_CAP);
            }
            self.encoder.force_idr();
        }

        fn set_bitrate(&mut self, bps: u32) {
            self.bitrate = bps;
            self.encoder.set_bitrate(u64::from(bps));
            self.cap(if self.entry { ENTRY_CAP } else { FRAME_CAP });
        }

        fn reconfigure(&mut self, width: u32, height: u32) -> Result<()> {
            self.encoder.reconfigure(width, height).map_err(io)?;
            self.damage = DamageMap::new(width, height);
            // Whoever watches sees the new size first: an entry.
            self.entry = true;
            self.cap(ENTRY_CAP);
            Ok(())
        }
    }
}

/// An access unit in AVCC form (each NAL unit after a 4-byte big-endian length), as VideoToolbox
/// writes it, in Annex B with `parameter_sets` (SPS, PPS) before an IDR. `None` when a length
/// runs past the end. The second value says whether it holds an IDR slice.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn avcc_to_annex_b(avcc: &[u8], parameter_sets: &[&[u8]]) -> Option<(Vec<u8>, bool)> {
    let mut nals = Vec::new();
    let mut rest = avcc;
    while !rest.is_empty() {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*len) as usize;
        if len == 0 || len > tail.len() {
            return None;
        }
        nals.push(&tail[..len]);
        rest = &tail[len..];
    }
    let idr = nals.iter().any(|nal| nal[0] & 0x1f == 5);
    let mut out = Vec::with_capacity(avcc.len() + 64);
    let sets: &[&[u8]] = if idr { parameter_sets } else { &[] };
    for nal in sets.iter().chain(nals.iter()) {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(nal);
    }
    Some((out, idr))
}

#[cfg(test)]
mod tests {
    #[test]
    fn avcc_becomes_annex_b_with_parameter_sets_before_an_idr() {
        let sps: &[u8] = &[0x67, 0x64, 0x00, 0x1f];
        let pps: &[u8] = &[0x68, 0xee];
        let idr = [0, 0, 0, 2, 0x06, 0x05, 0, 0, 0, 3, 0x65, 0x88, 0x84];
        assert_eq!(
            super::avcc_to_annex_b(&idr, &[sps, pps]),
            Some((
                vec![
                    0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1f, 0, 0, 0, 1, 0x68, 0xee, 0, 0, 0, 1, 0x06,
                    0x05, 0, 0, 0, 1, 0x65, 0x88, 0x84
                ],
                true
            ))
        );
        let p = [0, 0, 0, 2, 0x41, 0x9a];
        assert_eq!(
            super::avcc_to_annex_b(&p, &[sps, pps]),
            Some((vec![0, 0, 0, 1, 0x41, 0x9a], false))
        );
        assert_eq!(super::avcc_to_annex_b(&[0, 0, 0, 9, 0x41], &[]), None);
    }

    use super::*;

    #[test]
    fn nal_units_split_on_both_start_codes() {
        let data = [
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 1, 0x65, 0x88,
        ];
        let nals: Vec<&[u8]> = nal_units(&data).collect();
        assert_eq!(
            nals,
            [&[0x67, 0x42, 0xc0, 0x1f][..], &[0x68, 0xce], &[0x65, 0x88]]
        );
        assert_eq!(codec_string(&data).as_deref(), Some("avc3.42c01f"));
        assert_eq!(codec_string(&data[11..]), None);
    }

    #[test]
    fn levels_fit_size_and_rate() {
        assert_eq!(level_for(640, 480, 30), 30);
        assert_eq!(level_for(854, 480, 30), 31);
        assert_eq!(level_for(1280, 720, 30), 31);
        assert_eq!(level_for(1280, 720, 60), 32);
        assert_eq!(level_for(1920, 1080, 30), 40);
        assert_eq!(level_for(1920, 1080, 60), 42);
        assert_eq!(level_for(2560, 1440, 60), 51);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn happy_h264_makes_annex_b_idrs_on_demand() {
        let mut encoder = HappyH264::new(320, 240, 30, 500_000).unwrap();
        let mut frame = I420::new(320, 240);
        let first = encoder.encode(&frame, &[], 1_000_000).unwrap().unwrap();
        assert!(first.idr);
        let types: Vec<u8> = nal_units(&first.data).map(|n| n[0] & 0x1f).collect();
        assert_eq!(&types[..2], &[7, 8], "SPS and PPS lead the IDR");
        assert!(types.contains(&5));
        let codec = codec_string(&first.data).unwrap();
        assert!(codec.starts_with("avc3.42"), "{codec}");
        frame.y[0] = 200;
        let damage = [Damage {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        }];
        let second = encoder.encode(&frame, &damage, 1_033_333).unwrap().unwrap();
        assert!(!second.idr);
        assert!(nal_units(&second.data).all(|n| n[0] & 0x1f == 1));
        encoder.set_bitrate(250_000);
        encoder.force_idr(Idr::Entry);
        let third = encoder.encode(&frame, &[], 1_066_666).unwrap().unwrap();
        assert!(third.idr);
        assert_eq!(nal_units(&third.data).next().map(|n| n[0] & 0x1f), Some(7));
        encoder.reconfigure(160, 120).unwrap();
        let small = I420::new(160, 120);
        let fourth = encoder.encode(&small, &[], 1_100_000).unwrap().unwrap();
        assert!(fourth.idr, "a new size starts with an IDR");
    }

    /// An entry IDR gets about four frames; the periodic one is held to one (happy-h264 lets an
    /// IDR run a little past its cap: past it, macroblocks are flat DC without residual).
    #[cfg(target_os = "linux")]
    #[test]
    fn entry_idrs_get_a_larger_budget() {
        let (w, h, fps, bitrate) = (640usize, 360usize, 30u32, 1_000_000u32);
        let frame_bytes = bitrate as usize / 8 / fps as usize;
        let mut frame = I420::new(w, h);
        // Detailed content (text-like stripes and a gradient), so an IDR wants far more than
        // one frame's bits.
        for (i, y) in frame.y.iter_mut().enumerate() {
            let (px, py) = (i % w, i / w);
            *y = if (px / 3 + py / 5) % 4 == 0 {
                235
            } else {
                (16 + (px * 3 + py) % 200) as u8
            };
        }
        let mut encoder = HappyH264::new(w as u32, h as u32, fps, bitrate).unwrap();
        let mut at = 1_000_000;
        let mut next = |encoder: &mut HappyH264| {
            at += 1_000_000 / u64::from(fps);
            encoder.encode(&frame, &[], at).unwrap().unwrap()
        };
        let entry = next(&mut encoder);
        assert!(entry.idr);
        for _ in 0..5 {
            assert!(!next(&mut encoder).idr);
        }
        encoder.force_idr(Idr::Periodic);
        let periodic = next(&mut encoder);
        encoder.force_idr(Idr::Entry);
        let rejoin = next(&mut encoder);
        let after = next(&mut encoder);
        eprintln!(
            "one frame {frame_bytes} B: entry IDR {}, periodic {}, rejoin {}",
            entry.data.len(),
            periodic.data.len(),
            rejoin.data.len()
        );
        assert!(periodic.idr && rejoin.idr && !after.idr);
        assert!(
            periodic.data.len() < 2 * frame_bytes,
            "a periodic IDR stays small"
        );
        for idr in [&entry, &rejoin] {
            assert!(
                idr.data.len() > 2 * periodic.data.len(),
                "an entry IDR gets more"
            );
            assert!(
                idr.data.len() < 5 * frame_bytes,
                "and stays near four frames"
            );
        }
    }
}
