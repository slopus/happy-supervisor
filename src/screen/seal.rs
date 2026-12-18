//! Sealing (screens.md, Keys and Objects): happy-calls-frame-v1 for every object but the
//! catalog, the per-viewer input keys, and the hang legacy container around each object.
//!
//! A track's key is HKDF-SHA256 of the stream's key with an empty salt and the info
//! `happy-calls-frame-v1/<sender>/<track>`. An object is AES-256-GCM with the nonce four zero
//! bytes and the counter big-endian, the timestamp (µs, big-endian) as additional data, and the
//! payload `0x01 ‖ counter ‖ ciphertext ‖ tag`. AES runs on the CPU's AES instructions (ring).

use bytes::{BufMut, Bytes, BytesMut};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};

/// The scheme catalogs name in `encryption`.
pub const SCHEME: &str = "happy-calls-frame-v1";

const VERSION: u8 = 0x01;
const COUNTER_LEN: usize = 8;
const TAG_LEN: usize = 16;

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf(ikm: &[u8; 32], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Salt::new(HKDF_SHA256, &[])
        .extract(ikm)
        .expand(&[info.as_bytes()], Len32)
        .and_then(|okm| okm.fill(&mut out))
        .expect("32 bytes are a valid HKDF-SHA256 output");
    out
}

/// One sender's track key.
pub fn track_key(key: &[u8; 32], sender: &str, track: &str) -> [u8; 32] {
    hkdf(key, &format!("{SCHEME}/{sender}/{track}"))
}

/// A viewer's input key: what the cluster hands a viewer allowed to control.
pub fn input_key(control_key: &[u8; 32], viewer_id: &str) -> [u8; 32] {
    hkdf(control_key, &format!("happy-stream-v1/input/{viewer_id}"))
}

fn aead_key(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("a 32-byte AES-256 key"))
}

fn nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(nonce)
}

/// Seals one track's objects. Its counter starts at `start` and only goes up, so a sender
/// restarted with the same key starts past every counter it used (screens.md, Counters).
pub struct Sealer {
    key: LessSafeKey,
    counter: u64,
}

impl Sealer {
    pub fn new(key: &[u8; 32], sender: &str, track: &str, start: u64) -> Sealer {
        Sealer {
            key: aead_key(&track_key(key, sender, track)),
            counter: start,
        }
    }

    /// A track's sealer whose counter starts at the current Unix time in microseconds.
    pub fn now(key: &[u8; 32], sender: &str, track: &str) -> Sealer {
        Sealer::new(key, sender, track, unix_micros())
    }

    /// The sealed payload of the next object.
    pub fn seal(&mut self, timestamp_us: u64, plain: &[u8]) -> Bytes {
        let counter = self.counter;
        self.counter += 1;
        let mut out = BytesMut::with_capacity(1 + COUNTER_LEN + plain.len() + TAG_LEN);
        out.put_u8(VERSION);
        out.put_u64(counter);
        out.put_slice(plain);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                nonce(counter),
                Aad::from(timestamp_us.to_be_bytes()),
                &mut out[1 + COUNTER_LEN..],
            )
            .expect("an object is far below AES-GCM's limit");
        out.put_slice(tag.as_ref());
        out.freeze()
    }

    /// The object for the wire: the hang legacy container around the sealed payload.
    pub fn object(&mut self, timestamp_us: u64, plain: &[u8]) -> Bytes {
        let sealed = self.seal(timestamp_us, plain);
        container(timestamp_us, &sealed)
    }
}

/// Opens one sender's track.
pub struct Opener(LessSafeKey);

impl Opener {
    pub fn new(key: &[u8; 32], sender: &str, track: &str) -> Opener {
        Opener(aead_key(&track_key(key, sender, track)))
    }

    /// The counter and plain payload of an object timestamped `timestamp_us`, or `None` when
    /// this track's key did not seal it at that timestamp.
    pub fn open(&self, timestamp_us: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
        let (&version, rest) = payload.split_first()?;
        if version != VERSION || rest.len() < COUNTER_LEN + TAG_LEN {
            return None;
        }
        let (counter, sealed) = rest.split_at(COUNTER_LEN);
        let counter = u64::from_be_bytes(counter.try_into().ok()?);
        let mut buf = sealed.to_vec();
        let plain = self
            .0
            .open_in_place(
                nonce(counter),
                Aad::from(timestamp_us.to_be_bytes()),
                &mut buf,
            )
            .ok()?
            .len();
        buf.truncate(plain);
        Some((counter, buf))
    }

    /// Opens a whole object: the container's timestamp, the counter and the plain payload.
    pub fn open_object(&self, object: &[u8]) -> Option<(u64, u64, Vec<u8>)> {
        let (timestamp, payload) = uncontain(object)?;
        let (counter, plain) = self.open(timestamp, payload)?;
        Some((timestamp, counter, plain))
    }
}

/// The hang legacy container: the timestamp in µs as a QUIC varint, then the payload.
pub fn container(timestamp_us: u64, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(8 + payload.len());
    put_varint(&mut out, timestamp_us);
    out.put_slice(payload);
    out.freeze()
}

/// The timestamp and payload of a hang legacy container.
pub fn uncontain(object: &[u8]) -> Option<(u64, &[u8])> {
    let first = *object.first()?;
    let len = 1usize << (first >> 6);
    let head = object.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for &byte in &head[1..] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, &object[len..]))
}

fn put_varint(out: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => out.put_u8(value as u8),
        0x40..=0x3fff => out.put_u16(0x4000 | value as u16),
        0x4000..=0x3fff_ffff => out.put_u32(0x8000_0000 | value as u32),
        _ => out.put_u64(0xc000_0000_0000_0000 | (value & 0x3fff_ffff_ffff_ffff)),
    }
}

pub fn unix_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    #[test]
    fn the_calls_vectors_hold() {
        // happy-cluster crates/hc-calls/vectors/frame-v1.json, copied as is.
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("vectors/frame-v1.json")).unwrap();
        assert_eq!(vectors["scheme"], SCHEME);
        let cases = vectors["cases"].as_array().unwrap();
        assert!(cases.len() >= 3);
        for case in cases {
            let call_key = key(case["callKey"].as_str().unwrap());
            let sender = case["participantId"].as_str().unwrap();
            let track = case["track"].as_str().unwrap();
            let counter = case["counter"].as_u64().unwrap();
            let timestamp = case["timestampUs"].as_u64().unwrap();
            let plain = hex(case["plaintext"].as_str().unwrap());
            let frame = hex(case["frame"].as_str().unwrap());
            assert_eq!(
                track_key(&call_key, sender, track).to_vec(),
                hex(case["senderKey"].as_str().unwrap()),
                "{}",
                case["name"]
            );
            let mut sealer = Sealer::new(&call_key, sender, track, counter);
            assert_eq!(sealer.seal(timestamp, &plain).to_vec(), frame);
            let opener = Opener::new(&call_key, sender, track);
            assert_eq!(opener.open(timestamp, &frame), Some((counter, plain)));
            assert_eq!(opener.open(timestamp + 1, &frame), None);
        }
    }

    #[test]
    fn input_keys_are_per_viewer() {
        let control = [7u8; 32];
        let a = input_key(&control, "8f14e45fceea167a5a36dedd4bea2543");
        let b = input_key(&control, "00000000000000000000000000000001");
        assert_ne!(a, b);
        assert_eq!(
            a.to_vec(),
            hex("ab333a80bf9794bbdebaad22e00c886c95e18cf6b10e37d2a6f57e03194dc480")
        );
        let mut sealer = Sealer::new(&a, "8f14e45fceea167a5a36dedd4bea2543", "input", 9);
        let object = sealer.object(1_000_000, b"batch");
        let right = Opener::new(&a, "8f14e45fceea167a5a36dedd4bea2543", "input");
        assert_eq!(
            right.open_object(&object),
            Some((1_000_000, 9, b"batch".to_vec()))
        );
        let wrong = Opener::new(&b, "8f14e45fceea167a5a36dedd4bea2543", "input");
        assert_eq!(wrong.open_object(&object), None);
    }

    #[test]
    fn containers_carry_varint_timestamps() {
        for (timestamp, head) in [
            (0u64, vec![0x00]),
            (63, vec![0x3f]),
            (64, vec![0x40, 0x40]),
            (16_383, vec![0x7f, 0xff]),
            (1_234_567, vec![0x80, 0x12, 0xd6, 0x87]),
            (1u64 << 40, vec![0xc0, 0, 0x01, 0, 0, 0, 0, 0]),
        ] {
            let object = container(timestamp, b"xy");
            assert_eq!(&object[..head.len()], head.as_slice(), "{timestamp}");
            assert_eq!(uncontain(&object), Some((timestamp, &b"xy"[..])));
        }
        assert_eq!(uncontain(&[0x80, 0x01]), None);
        assert_eq!(uncontain(&[]), None);
    }
}
