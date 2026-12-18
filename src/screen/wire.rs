//! The plain objects of happy-stream-v1 (screens.md): cursor states and shapes, pings and
//! pongs, input batches, feedback and stats. Binary fields are little-endian. No I/O here.

use serde::{Deserialize, Serialize};

use crate::protocol::{LayerStats, Percentiles};

/// A `cursor` object: 10 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursorState {
    /// The hotspot, 0 to 65535 of the frame's width and height.
    pub x: u16,
    pub y: u16,
    pub visible: bool,
    pub shape_id: u32,
    /// The app grabbed or hid the pointer.
    pub captured: bool,
}

impl CursorState {
    pub fn encode(&self) -> [u8; 10] {
        let mut out = [0u8; 10];
        out[0..2].copy_from_slice(&self.x.to_le_bytes());
        out[2..4].copy_from_slice(&self.y.to_le_bytes());
        out[4] = self.visible as u8;
        out[5..9].copy_from_slice(&self.shape_id.to_le_bytes());
        out[9] = self.captured as u8;
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<CursorState> {
        let bytes: &[u8; 10] = bytes.try_into().ok()?;
        Some(CursorState {
            x: u16::from_le_bytes([bytes[0], bytes[1]]),
            y: u16::from_le_bytes([bytes[2], bytes[3]]),
            visible: bytes[4] != 0,
            shape_id: u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]),
            captured: bytes[9] != 0,
        })
    }
}

/// The largest cursor image side.
pub const MAX_SHAPE_SIDE: u16 = 256;

/// A `cursor.shapes` object: one image, straight-alpha RGBA rows top to bottom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorShape {
    pub id: u32,
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl CursorShape {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.rgba.len());
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.hot_x.to_le_bytes());
        out.extend_from_slice(&self.hot_y.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.rgba);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<CursorShape> {
        let mut r = Reader(bytes);
        let id = r.u32()?;
        let (hot_x, hot_y, width, height) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        if width > MAX_SHAPE_SIDE || height > MAX_SHAPE_SIDE {
            return None;
        }
        let rgba = r.0;
        (rgba.len() == width as usize * height as usize * 4).then(|| CursorShape {
            id,
            hot_x,
            hot_y,
            width,
            height,
            rgba: rgba.to_vec(),
        })
    }

    /// The ID an image gets: the same image always gets the same one (FNV-1a of everything but
    /// the ID). Never 0, which a viewer reads as "no shape yet".
    pub fn id_of(hot_x: u16, hot_y: u16, width: u16, height: u16, rgba: &[u8]) -> u32 {
        let mut hash: u32 = 0x811c_9dc5;
        let head = [hot_x, hot_y, width, height];
        for byte in head
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .chain(rgba.iter().copied())
        {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash.max(1)
    }
}

/// A `ping` object's plain payload: the viewer's clock.
pub fn decode_ping(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// A `pong` object: 40 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pong {
    pub viewer: [u8; 16],
    pub viewer_t0: u64,
    pub host_recv: u64,
    pub host_send: u64,
}

impl Pong {
    pub fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..16].copy_from_slice(&self.viewer);
        out[16..24].copy_from_slice(&self.viewer_t0.to_le_bytes());
        out[24..32].copy_from_slice(&self.host_recv.to_le_bytes());
        out[32..40].copy_from_slice(&self.host_send.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Pong> {
        let mut r = Reader(bytes);
        let viewer = r.take(16)?.try_into().ok()?;
        let pong = Pong {
            viewer,
            viewer_t0: r.u64()?,
            host_recv: r.u64()?,
            host_send: r.u64()?,
        };
        r.0.is_empty().then_some(pong)
    }
}

/// One gamepad's whole state (screens.md, Input batches).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gamepad {
    pub index: u8,
    /// W3C standard mapping, bit `i` for button `i`.
    pub buttons: u32,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub lt: u8,
    pub rt: u8,
}

/// Mouse buttons in a `Buttons` mask.
pub mod button {
    pub const LEFT: u8 = 1;
    pub const RIGHT: u8 = 2;
    pub const MIDDLE: u8 = 4;
    pub const BACK: u8 = 8;
    pub const FORWARD: u8 = 16;
    pub const ALL: [u8; 5] = [LEFT, RIGHT, MIDDLE, BACK, FORWARD];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputEvent {
    MoveAbs { x: u16, y: u16 },
    MoveRel { dx: i16, dy: i16 },
    Buttons(u8),
    Wheel { dx: i16, dy: i16 },
    Key { usage: u16, down: bool },
    Text(String),
    Gamepad(Gamepad),
    Held(Vec<u16>),
}

/// An `input` object's plain payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputBatch {
    pub seq: u64,
    pub viewer_time: u64,
    pub events: Vec<InputEvent>,
}

impl InputBatch {
    /// Parses a batch. One unknown or truncated event drops the whole batch.
    pub fn decode(bytes: &[u8]) -> Option<InputBatch> {
        let mut r = Reader(bytes);
        let seq = r.u64()?;
        let viewer_time = r.u64()?;
        let count = r.u8()?;
        let mut events = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let event = match r.u8()? {
                0x01 => InputEvent::MoveAbs {
                    x: r.u16()?,
                    y: r.u16()?,
                },
                0x02 => InputEvent::MoveRel {
                    dx: r.i16()?,
                    dy: r.i16()?,
                },
                0x03 => InputEvent::Buttons(r.u8()?),
                0x04 => InputEvent::Wheel {
                    dx: r.i16()?,
                    dy: r.i16()?,
                },
                0x05 => InputEvent::Key {
                    usage: r.u16()?,
                    down: r.u8()? != 0,
                },
                0x06 => {
                    let len = r.u8()? as usize;
                    InputEvent::Text(String::from_utf8(r.take(len)?.to_vec()).ok()?)
                }
                0x07 => InputEvent::Gamepad(Gamepad {
                    index: r.u8()?,
                    buttons: r.u32()?,
                    lx: r.i16()?,
                    ly: r.i16()?,
                    rx: r.i16()?,
                    ry: r.i16()?,
                    lt: r.u8()?,
                    rt: r.u8()?,
                }),
                0x08 => {
                    let count = r.u8()?;
                    let usages = (0..count).map(|_| r.u16()).collect::<Option<_>>()?;
                    InputEvent::Held(usages)
                }
                _ => return None,
            };
            events.push(event);
        }
        r.0.is_empty().then_some(InputBatch {
            seq,
            viewer_time,
            events,
        })
    }

    /// The batch's bytes, as a viewer sends them. Text over 255 bytes and held sets over 255
    /// keys are cut.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.viewer_time.to_le_bytes());
        out.push(self.events.len().min(255) as u8);
        for event in self.events.iter().take(255) {
            match event {
                InputEvent::MoveAbs { x, y } => {
                    out.push(0x01);
                    out.extend_from_slice(&x.to_le_bytes());
                    out.extend_from_slice(&y.to_le_bytes());
                }
                InputEvent::MoveRel { dx, dy } => {
                    out.push(0x02);
                    out.extend_from_slice(&dx.to_le_bytes());
                    out.extend_from_slice(&dy.to_le_bytes());
                }
                InputEvent::Buttons(mask) => out.extend_from_slice(&[0x03, *mask]),
                InputEvent::Wheel { dx, dy } => {
                    out.push(0x04);
                    out.extend_from_slice(&dx.to_le_bytes());
                    out.extend_from_slice(&dy.to_le_bytes());
                }
                InputEvent::Key { usage, down } => {
                    out.push(0x05);
                    out.extend_from_slice(&usage.to_le_bytes());
                    out.push(*down as u8);
                }
                InputEvent::Text(text) => {
                    let mut end = text.len().min(255);
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    out.extend_from_slice(&[0x06, end as u8]);
                    out.extend_from_slice(&text.as_bytes()[..end]);
                }
                InputEvent::Gamepad(pad) => {
                    out.extend_from_slice(&[0x07, pad.index]);
                    out.extend_from_slice(&pad.buttons.to_le_bytes());
                    for axis in [pad.lx, pad.ly, pad.rx, pad.ry] {
                        out.extend_from_slice(&axis.to_le_bytes());
                    }
                    out.extend_from_slice(&[pad.lt, pad.rt]);
                }
                InputEvent::Held(usages) => {
                    out.extend_from_slice(&[0x08, usages.len().min(255) as u8]);
                    for usage in usages.iter().take(255) {
                        out.extend_from_slice(&usage.to_le_bytes());
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdrReason {
    Join,
    Loss,
    Switch,
}

/// A viewer's once-a-second report on its layer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Report {
    pub layer: u8,
    pub fps: f32,
    pub decode_ms: f32,
    pub jitter_ms: f32,
    pub late: u32,
    pub skipped_groups: u32,
    pub rtt_ms: f32,
    pub kbps: u32,
    pub g2g_ms: f32,
}

/// A `feedback` object's plain payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Feedback {
    Idr { layer: u8, reason: IdrReason },
    Report(Report),
}

/// A `stats` object's plain payload: `screen.stats` without the stream and interval.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStats {
    pub capture_ms: Percentiles,
    pub convert_ms: Percentiles,
    pub encode_ms: Percentiles,
    pub publish_ms: Percentiles,
    pub layers: Vec<LayerStats>,
    pub viewers: u32,
}

/// Reads little-endian fields off the front of a slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn i16(&mut self) -> Option<i16> {
        Some(i16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_states_are_ten_bytes() {
        let state = CursorState {
            x: 0x1234,
            y: 0xfffe,
            visible: true,
            shape_id: 0xdead_beef,
            captured: false,
        };
        let bytes = state.encode();
        assert_eq!(
            bytes,
            [0x34, 0x12, 0xfe, 0xff, 1, 0xef, 0xbe, 0xad, 0xde, 0]
        );
        assert_eq!(CursorState::decode(&bytes), Some(state));
        assert_eq!(CursorState::decode(&bytes[..9]), None);
    }

    #[test]
    fn cursor_shapes_carry_their_image() {
        let rgba = vec![255, 0, 0, 255, 0, 255, 0, 128];
        let shape = CursorShape {
            id: CursorShape::id_of(1, 0, 2, 1, &rgba),
            hot_x: 1,
            hot_y: 0,
            width: 2,
            height: 1,
            rgba: rgba.clone(),
        };
        let bytes = shape.encode();
        assert_eq!(&bytes[4..12], &[1, 0, 0, 0, 2, 0, 1, 0]);
        assert_eq!(CursorShape::decode(&bytes), Some(shape.clone()));
        assert_eq!(CursorShape::decode(&bytes[..bytes.len() - 1]), None);
        assert_eq!(
            CursorShape::id_of(1, 0, 2, 1, &rgba),
            shape.id,
            "the same image keeps its ID"
        );
        assert_ne!(CursorShape::id_of(0, 0, 2, 1, &rgba), shape.id);
    }

    #[test]
    fn pongs_echo_the_ping() {
        let pong = Pong {
            viewer: [0xab; 16],
            viewer_t0: 5,
            host_recv: 6,
            host_send: 7,
        };
        let bytes = pong.encode();
        assert_eq!(&bytes[16..24], &5u64.to_le_bytes());
        assert_eq!(Pong::decode(&bytes), Some(pong));
        assert_eq!(decode_ping(&9u64.to_le_bytes()), Some(9));
        assert_eq!(decode_ping(&[1, 2]), None);
    }

    #[test]
    fn input_batches_round_trip() {
        let batch = InputBatch {
            seq: 3,
            viewer_time: 1_000_000,
            events: vec![
                InputEvent::MoveAbs { x: 32768, y: 1 },
                InputEvent::MoveRel { dx: -5, dy: 7 },
                InputEvent::Buttons(button::LEFT | button::MIDDLE),
                InputEvent::Wheel { dx: 0, dy: -120 },
                InputEvent::Key {
                    usage: 0x04,
                    down: true,
                },
                InputEvent::Text("héllo".to_string()),
                InputEvent::Gamepad(Gamepad {
                    index: 1,
                    buttons: 0b101,
                    lx: -32768,
                    ly: 32767,
                    rx: 0,
                    ry: 1,
                    lt: 255,
                    rt: 0,
                }),
                InputEvent::Held(vec![0x04, 0xe1]),
            ],
        };
        let bytes = batch.encode();
        assert_eq!(
            &bytes[..17],
            &[3, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x42, 0x0f, 0, 0, 0, 0, 0, 8]
        );
        assert_eq!(&bytes[17..22], &[0x01, 0x00, 0x80, 0x01, 0x00]);
        assert_eq!(InputBatch::decode(&bytes), Some(batch));
        // Truncated, trailing bytes, or an unknown event: the whole batch is dropped.
        assert_eq!(InputBatch::decode(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(InputBatch::decode(&longer), None);
        let mut unknown = bytes[..17].to_vec();
        unknown[16] = 1;
        unknown.push(0x09);
        assert_eq!(InputBatch::decode(&unknown), None);
    }

    #[test]
    fn feedback_is_tagged_json() {
        let idr: Feedback =
            serde_json::from_str(r#"{"t":"idr","layer":0,"reason":"join"}"#).unwrap();
        assert_eq!(
            idr,
            Feedback::Idr {
                layer: 0,
                reason: IdrReason::Join
            }
        );
        let report: Feedback = serde_json::from_str(
            r#"{"t":"report","layer":1,"fps":59.8,"decodeMs":2.1,"jitterMs":3.0,"late":0,"skippedGroups":2,"rttMs":24,"kbps":17800,"g2gMs":38}"#,
        )
        .unwrap();
        let Feedback::Report(report) = report else {
            panic!("not a report");
        };
        assert_eq!(
            (report.layer, report.skipped_groups, report.kbps),
            (1, 2, 17800)
        );
        // A report missing fields still counts.
        let sparse: Feedback = serde_json::from_str(r#"{"t":"report","layer":2}"#).unwrap();
        assert!(matches!(sparse, Feedback::Report(Report { layer: 2, .. })));
        assert!(serde_json::from_str::<Feedback>(r#"{"t":"nope"}"#).is_err());
    }
}
