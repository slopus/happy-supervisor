//! The video encoder seam (screens.md, Video): an I420 frame and what changed in, an Annex-B
//! access unit out. openh264 (Linux) and VideoToolbox (macOS) sit behind it, so a pure-Rust
//! encoder can replace either.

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

/// What a layer encodes with: no B-frames, no lookahead, one frame in flight, CBR.
pub trait VideoEncoder: Send {
    /// Encodes `frame`. `damage` lists what changed since the previous frame given (empty for
    /// a repeat of it); an encoder may use it to skip unchanged blocks. `None` when the encoder
    /// produced nothing for this frame.
    fn encode(&mut self, frame: &I420, damage: &[Damage]) -> Result<Option<AccessUnit>>;
    /// Makes the next frame an IDR.
    fn force_idr(&mut self);
    /// The target bitrate, from the next frame on.
    fn set_bitrate(&mut self, bps: u32);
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
pub use openh264_encoder::OpenH264;

#[cfg(target_os = "linux")]
mod openh264_encoder {
    use openh264::OpenH264API;
    use openh264::encoder::{
        BitRate, Complexity, Encoder, EncoderConfig, FrameRate, FrameType, IntraFramePeriod, Level,
        Profile, RateControlMode, UsageType, VuiConfig,
    };

    use super::{AccessUnit, Damage, VideoEncoder};
    use crate::error::{Error, ErrorKind, Result};
    use crate::screen::convert::I420;

    /// openh264, built from source: Constrained Baseline, CBR, IDRs only when asked. A new
    /// bitrate takes effect at the next IDR, where the encoder is made again with it: the
    /// wrapper changes it only through openh264's raw C API.
    pub struct OpenH264 {
        encoder: Encoder,
        size: (u32, u32, u32),
        bitrate: u32,
        pending: Option<u32>,
        force: bool,
    }

    fn level(idc: u8) -> Level {
        match idc {
            ..=30 => Level::Level_3_0,
            31 => Level::Level_3_1,
            32 => Level::Level_3_2,
            40 => Level::Level_4_0,
            41 => Level::Level_4_1,
            42 => Level::Level_4_2,
            50 => Level::Level_5_0,
            51 => Level::Level_5_1,
            _ => Level::Level_5_2,
        }
    }

    impl OpenH264 {
        pub fn new(width: u32, height: u32, fps: u32, bitrate: u32) -> Result<OpenH264> {
            Ok(OpenH264 {
                encoder: Self::encoder(width, height, fps, bitrate)?,
                size: (width, height, fps),
                bitrate,
                pending: None,
                force: false,
            })
        }

        fn encoder(width: u32, height: u32, fps: u32, bitrate: u32) -> Result<Encoder> {
            let threads = ((width * height) / (1280 * 720)).clamp(1, 4) as u16;
            let config = EncoderConfig::new()
                .usage_type(UsageType::CameraVideoRealTime)
                .profile(Profile::Baseline)
                .level(level(super::level_for(width, height, fps)))
                .rate_control_mode(RateControlMode::Bitrate)
                .bitrate(BitRate::from_bps(bitrate))
                .max_frame_rate(FrameRate::from_hz(fps as f32))
                .skip_frames(false)
                .scene_change_detect(false)
                .background_detection(false)
                .adaptive_quantization(false)
                .complexity(Complexity::Low)
                .intra_frame_period(IntraFramePeriod::from_num_frames(0))
                .num_threads(threads)
                .vui(VuiConfig::bt709());
            Encoder::with_api_config(OpenH264API::from_source(), config)
                .map_err(|e| Error::new(ErrorKind::Io, format!("openh264: {e}")))
        }
    }

    impl VideoEncoder for OpenH264 {
        fn encode(&mut self, frame: &I420, _damage: &[Damage]) -> Result<Option<AccessUnit>> {
            if std::mem::take(&mut self.force) {
                match self.pending.take() {
                    // A fresh encoder starts with an IDR.
                    Some(bitrate) => {
                        let (w, h, fps) = self.size;
                        self.encoder = Self::encoder(w, h, fps, bitrate)?;
                        self.bitrate = bitrate;
                    }
                    None => self.encoder.force_intra_frame(),
                }
            }
            let stream = self
                .encoder
                .encode(frame)
                .map_err(|e| Error::new(ErrorKind::Io, format!("openh264: {e}")))?;
            let idr = matches!(stream.frame_type(), FrameType::IDR);
            if matches!(stream.frame_type(), FrameType::Skip | FrameType::Invalid) {
                return Ok(None);
            }
            Ok(Some(AccessUnit {
                data: stream.to_vec(),
                idr,
            }))
        }

        fn force_idr(&mut self) {
            self.force = true;
        }

        fn set_bitrate(&mut self, bps: u32) {
            self.pending = (bps != self.bitrate).then_some(bps);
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
    fn openh264_makes_annex_b_idrs_on_demand() {
        let mut encoder = OpenH264::new(320, 240, 30, 500_000).unwrap();
        let mut frame = I420::new(320, 240);
        let first = encoder.encode(&frame, &[]).unwrap().unwrap();
        assert!(first.idr);
        let types: Vec<u8> = nal_units(&first.data).map(|n| n[0] & 0x1f).collect();
        assert_eq!(&types[..2], &[7, 8], "SPS and PPS lead the IDR");
        assert!(types.contains(&5));
        let codec = codec_string(&first.data).unwrap();
        assert!(codec.starts_with("avc3.42"), "{codec}");
        frame.y[0] = 200;
        let second = encoder.encode(&frame, &[]).unwrap().unwrap();
        assert!(!second.idr);
        assert!(nal_units(&second.data).all(|n| n[0] & 0x1f == 1));
        encoder.set_bitrate(250_000);
        encoder.force_idr();
        let third = encoder.encode(&frame, &[]).unwrap().unwrap();
        assert!(third.idr);
        assert_eq!(nal_units(&third.data).next().map(|n| n[0] & 0x1f), Some(7));
    }
}
