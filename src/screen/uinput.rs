//! Virtual gamepads through `/dev/uinput` (screens.md, The host): one Xbox 360-shaped device per
//! pad index, made when the pad is first used. The one OS boundary of this file is `ioctl` and
//! `write` on that device; every `unsafe` block is here.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

use super::wire::Gamepad;
use super::x11::GamepadSink;

/// The most pads.
const MAX_PADS: usize = 4;

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_ABS: u16 = 3;

/// W3C standard mapping buttons 0 to 16 → Linux key codes; `None` for the ones that are axes.
const BUTTONS: [Option<u16>; 17] = [
    Some(0x130), // 0 A: BTN_SOUTH
    Some(0x131), // 1 B: BTN_EAST
    Some(0x133), // 2 X: BTN_X
    Some(0x134), // 3 Y: BTN_Y
    Some(0x136), // 4 LB: BTN_TL
    Some(0x137), // 5 RB: BTN_TR
    None,        // 6 LT: ABS_Z
    None,        // 7 RT: ABS_RZ
    Some(0x13a), // 8 back: BTN_SELECT
    Some(0x13b), // 9 start: BTN_START
    Some(0x13d), // 10 left stick: BTN_THUMBL
    Some(0x13e), // 11 right stick: BTN_THUMBR
    None,        // 12-15 d-pad: ABS_HAT0Y and ABS_HAT0X
    None,
    None,
    None,
    Some(0x13c), // 16 home: BTN_MODE
];

const ABS_X: u16 = 0;
const ABS_Y: u16 = 1;
const ABS_Z: u16 = 2;
const ABS_RX: u16 = 3;
const ABS_RY: u16 = 4;
const ABS_RZ: u16 = 5;
const ABS_HAT0X: u16 = 0x10;
const ABS_HAT0Y: u16 = 0x11;

/// The events that put a device in `pad`'s state.
pub fn events(pad: &Gamepad) -> Vec<(u16, u16, i32)> {
    let mut out = Vec::new();
    for (bit, code) in BUTTONS.iter().enumerate() {
        if let Some(code) = code {
            out.push((EV_KEY, *code, (pad.buttons >> bit & 1) as i32));
        }
    }
    let pressed = |bit: u32| (pad.buttons >> bit & 1) as i32;
    out.extend([
        (EV_ABS, ABS_X, i32::from(pad.lx)),
        (EV_ABS, ABS_Y, i32::from(pad.ly)),
        (EV_ABS, ABS_RX, i32::from(pad.rx)),
        (EV_ABS, ABS_RY, i32::from(pad.ry)),
        (EV_ABS, ABS_Z, i32::from(pad.lt)),
        (EV_ABS, ABS_RZ, i32::from(pad.rt)),
        (EV_ABS, ABS_HAT0Y, pressed(13) - pressed(12)),
        (EV_ABS, ABS_HAT0X, pressed(15) - pressed(14)),
        (EV_SYN, 0, 0),
    ]);
    out
}

/// `/dev/uinput` can be opened for writing.
pub fn available() -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/uinput")
        .is_ok()
}

/// The virtual pads of one stream.
pub struct Pads {
    devices: Vec<Option<File>>,
}

impl Pads {
    pub fn open() -> Option<Pads> {
        available().then(|| Pads {
            devices: (0..MAX_PADS).map(|_| None).collect(),
        })
    }
}

impl GamepadSink for Pads {
    fn set(&mut self, pad: &Gamepad) {
        let Some(slot) = self.devices.get_mut(pad.index as usize) else {
            return;
        };
        if slot.is_none() {
            match create(pad.index) {
                Ok(device) => *slot = Some(device),
                Err(err) => {
                    tracing::warn!("a virtual gamepad could not be made: {err}");
                    return;
                }
            }
        }
        if let Some(device) = slot
            && let Err(err) = write_events(device, &events(pad))
        {
            tracing::warn!("a virtual gamepad stopped taking input: {err}");
            *slot = None;
        }
    }
}

impl Drop for Pads {
    fn drop(&mut self) {
        for device in self.devices.iter().flatten() {
            // SAFETY: UI_DEV_DESTROY takes no argument and the descriptor is open.
            unsafe { libc::ioctl(device.as_raw_fd(), io(2)) };
        }
    }
}

const fn io(nr: u64) -> libc::Ioctl {
    ((b'U' as u64) << 8 | nr) as libc::Ioctl
}

const fn iow(nr: u64, size: usize) -> libc::Ioctl {
    (1u64 << 30 | (size as u64) << 16 | (b'U' as u64) << 8 | nr) as libc::Ioctl
}

fn check(result: libc::c_int) -> std::io::Result<()> {
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn create(index: u8) -> std::io::Result<File> {
    let device = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/uinput")?;
    let fd = device.as_raw_fd();
    let set_bit = |nr: u64, bit: u16| {
        // SAFETY: UI_SET_*BIT takes its argument by value; the descriptor is open.
        check(unsafe { libc::ioctl(fd, iow(nr, 4), libc::c_int::from(bit)) })
    };
    set_bit(100, EV_KEY)?;
    set_bit(100, EV_ABS)?;
    for code in BUTTONS.iter().flatten() {
        set_bit(101, *code)?;
    }
    let axes = [
        (ABS_X, -32768, 32767),
        (ABS_Y, -32768, 32767),
        (ABS_RX, -32768, 32767),
        (ABS_RY, -32768, 32767),
        (ABS_Z, 0, 255),
        (ABS_RZ, 0, 255),
        (ABS_HAT0X, -1, 1),
        (ABS_HAT0Y, -1, 1),
    ];
    for (code, minimum, maximum) in axes {
        set_bit(103, code)?;
        let setup = libc::uinput_abs_setup {
            code,
            absinfo: libc::input_absinfo {
                value: 0,
                minimum,
                maximum,
                fuzz: 0,
                flat: 0,
                resolution: 0,
            },
        };
        // SAFETY: UI_ABS_SETUP reads one `uinput_abs_setup`, which outlives the call.
        check(unsafe {
            libc::ioctl(
                fd,
                iow(4, std::mem::size_of::<libc::uinput_abs_setup>()),
                &setup,
            )
        })?;
    }
    let mut name = [0 as libc::c_char; 80];
    for (dst, src) in name
        .iter_mut()
        .zip(format!("Happy virtual gamepad {}", index + 1).bytes())
    {
        *dst = src as libc::c_char;
    }
    let setup = libc::uinput_setup {
        id: libc::input_id {
            bustype: 0x03, // BUS_USB
            vendor: 0x045e,
            product: 0x028e,
            version: 0x0110,
        },
        name,
        ff_effects_max: 0,
    };
    // SAFETY: UI_DEV_SETUP reads one `uinput_setup`, which outlives the call.
    check(unsafe {
        libc::ioctl(
            fd,
            iow(3, std::mem::size_of::<libc::uinput_setup>()),
            &setup,
        )
    })?;
    // SAFETY: UI_DEV_CREATE takes no argument and the descriptor is open.
    check(unsafe { libc::ioctl(fd, io(1)) })?;
    Ok(device)
}

fn write_events(device: &mut File, events: &[(u16, u16, i32)]) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(events.len() * std::mem::size_of::<libc::input_event>());
    for &(type_, code, value) in events {
        let event = libc::input_event {
            time: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            type_,
            code,
            value,
        };
        // SAFETY: `input_event` is plain old data with no padding the kernel reads; its bytes
        // are viewed for the length of this statement only.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&raw const event).cast::<u8>(),
                std::mem::size_of::<libc::input_event>(),
            )
        };
        buf.extend_from_slice(bytes);
    }
    device.write_all(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_map_to_xbox_events() {
        let pad = Gamepad {
            index: 0,
            buttons: 1 | 1 << 12 | 1 << 15 | 1 << 16,
            lx: -32768,
            ly: 100,
            rx: 0,
            ry: 0,
            lt: 255,
            rt: 3,
        };
        let events = events(&pad);
        assert!(events.contains(&(EV_KEY, 0x130, 1)));
        assert!(events.contains(&(EV_KEY, 0x131, 0)));
        assert!(events.contains(&(EV_KEY, 0x13c, 1)));
        assert!(events.contains(&(EV_ABS, ABS_X, -32768)));
        assert!(events.contains(&(EV_ABS, ABS_Z, 255)));
        assert!(events.contains(&(EV_ABS, ABS_HAT0Y, -1)), "d-pad up");
        assert!(events.contains(&(EV_ABS, ABS_HAT0X, 1)), "d-pad right");
        assert_eq!(events.last(), Some(&(EV_SYN, 0, 0)));
        assert_eq!(io(1), 0x5501 as libc::Ioctl);
        assert_eq!(iow(100, 4), 0x4004_5564 as libc::Ioctl);
    }
}
