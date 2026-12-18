//! Viewers' input, as a state machine (screens.md, Input batches): who may control, replay
//! checks on the sealing counter, merging several controllers, and releasing everything a viewer
//! holds when it falls silent, leaves or loses control. The platform backend is an [`InputSink`];
//! time is passed in. No I/O here.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::protocol::{ScreenViewer, ViewerId};

use super::wire::{Gamepad, InputBatch, InputEvent, button};

/// A viewer that sends nothing for this long has everything it holds released.
pub const SILENCE_MS: u64 = 3_000;
/// The wheel delta of one notch.
pub const NOTCH: i32 = 120;

/// Where input goes: XTEST and uinput on Linux, `CGEventPost` on macOS. Each call is one
/// change of the merged state.
pub trait InputSink {
    /// `x` and `y` are 0 to 65535 of the captured frame.
    fn move_abs(&mut self, x: u16, y: u16);
    fn move_rel(&mut self, dx: i16, dy: i16);
    /// One bit of [`button`].
    fn button(&mut self, button: u8, down: bool);
    /// Whole notches; positive `dy` scrolls down, positive `dx` right.
    fn wheel(&mut self, dx: i32, dy: i32);
    /// A USB HID keyboard usage (page 0x07).
    fn key(&mut self, usage: u16, down: bool);
    fn text(&mut self, text: &str);
    /// The whole state of virtual pad `pad.index`; all zero releases it.
    fn gamepad(&mut self, pad: &Gamepad);
}

/// Why an input object was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// Not on the allow-list, or not allowed to control.
    NotAllowed,
    /// Its counter is at or below one already accepted.
    Replayed,
    /// It does not parse.
    Malformed,
}

#[derive(Default)]
struct Viewer {
    control: bool,
    expires_at: u64,
    /// The highest sealing counter accepted.
    counter: Option<u64>,
    /// When the last batch was accepted, or the viewer was allowed.
    seen_ms: u64,
    keys: BTreeSet<u16>,
    buttons: u8,
    pads: BTreeMap<u8, Gamepad>,
    wheel: (i32, i32),
    /// Batches accepted.
    batches: u64,
}

impl Viewer {
    fn holds_anything(&self) -> bool {
        !self.keys.is_empty() || self.buttons != 0 || !self.pads.is_empty()
    }
}

/// Who an input event comes from: a viewer, or the agent of `screen.act` (api.md), which holds
/// keys and buttons apart from every viewer and is never released for silence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who<'a> {
    Viewer(&'a ViewerId),
    Agent,
}

/// The input of one screen stream.
#[derive(Default)]
pub struct InputState {
    viewers: HashMap<ViewerId, Viewer>,
    agent: Viewer,
    /// How many viewers hold each key and each button.
    keys: HashMap<u16, u32>,
    buttons: [u32; 5],
}

impl InputState {
    /// Replaces the allow-list. A viewer that left it or lost `control` has everything released.
    /// A viewer that stays keeps its replay counter.
    pub fn set_viewers(&mut self, set: &[ScreenViewer], now_ms: u64, sink: &mut dyn InputSink) {
        let wanted: HashMap<&ViewerId, &ScreenViewer> =
            set.iter().map(|v| (&v.viewer_id, v)).collect();
        let gone: Vec<ViewerId> = self
            .viewers
            .keys()
            .filter(|id| !wanted.contains_key(id))
            .cloned()
            .collect();
        for id in gone {
            self.release(Who::Viewer(&id), sink);
            self.viewers.remove(&id);
        }
        for entry in set {
            let viewer = self
                .viewers
                .entry(entry.viewer_id.clone())
                .or_insert_with(|| Viewer {
                    seen_ms: now_ms,
                    ..Viewer::default()
                });
            let lost = viewer.control && !entry.control;
            viewer.control = entry.control;
            viewer.expires_at = entry.expires_at;
            if lost {
                self.release(Who::Viewer(&entry.viewer_id), sink);
            }
        }
        self.expire(now_ms, sink);
    }

    /// Whether `viewer` is on the allow-list and not expired.
    pub fn allowed(&self, viewer: &ViewerId, now_ms: u64) -> bool {
        self.viewers
            .get(viewer)
            .is_some_and(|v| now_ms < v.expires_at)
    }

    /// Whether `viewer` may send input now.
    pub fn may_control(&self, viewer: &ViewerId, now_ms: u64) -> bool {
        self.viewers
            .get(viewer)
            .is_some_and(|v| v.control && now_ms < v.expires_at)
    }

    /// The allow-listed viewers.
    pub fn viewer_ids(&self) -> impl Iterator<Item = &ViewerId> {
        self.viewers.keys()
    }

    /// Takes one opened `input` object: its sealing counter and plain payload.
    pub fn accept(
        &mut self,
        viewer_id: &ViewerId,
        counter: u64,
        payload: &[u8],
        now_ms: u64,
        sink: &mut dyn InputSink,
    ) -> Result<(), Dropped> {
        if !self.may_control(viewer_id, now_ms) {
            return Err(Dropped::NotAllowed);
        }
        let viewer = self.viewers.get_mut(viewer_id).ok_or(Dropped::NotAllowed)?;
        if viewer.counter.is_some_and(|last| counter <= last) {
            return Err(Dropped::Replayed);
        }
        let batch = InputBatch::decode(payload).ok_or(Dropped::Malformed)?;
        let viewer = self.viewers.get_mut(viewer_id).ok_or(Dropped::NotAllowed)?;
        viewer.counter = Some(counter);
        viewer.seen_ms = now_ms;
        viewer.batches += 1;
        for event in batch.events {
            self.apply(Who::Viewer(viewer_id), event, sink);
        }
        Ok(())
    }

    /// Applies one event of the agent's (`screen.act`).
    pub fn agent(&mut self, event: InputEvent, sink: &mut dyn InputSink) {
        self.apply(Who::Agent, event, sink);
    }

    /// Releases every key and button the agent holds.
    pub fn release_agent(&mut self, sink: &mut dyn InputSink) {
        self.release(Who::Agent, sink);
    }

    /// The keys the agent holds.
    pub fn agent_keys(&self) -> impl Iterator<Item = u16> + '_ {
        self.agent.keys.iter().copied()
    }

    /// Releases what viewers silent for [`SILENCE_MS`] hold, and drops expired viewers.
    pub fn tick(&mut self, now_ms: u64, sink: &mut dyn InputSink) {
        let silent: Vec<ViewerId> = self
            .viewers
            .iter()
            .filter(|(_, v)| v.holds_anything() && now_ms.saturating_sub(v.seen_ms) >= SILENCE_MS)
            .map(|(id, _)| id.clone())
            .collect();
        for id in silent {
            self.release(Who::Viewer(&id), sink);
        }
        self.expire(now_ms, sink);
    }

    /// Releases everything every viewer holds, as a stream stops.
    pub fn release_all(&mut self, sink: &mut dyn InputSink) {
        let ids: Vec<ViewerId> = self.viewers.keys().cloned().collect();
        for id in ids {
            self.release(Who::Viewer(&id), sink);
        }
        self.release(Who::Agent, sink);
    }

    fn expire(&mut self, now_ms: u64, sink: &mut dyn InputSink) {
        let expired: Vec<ViewerId> = self
            .viewers
            .iter()
            .filter(|(_, v)| now_ms >= v.expires_at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.release(Who::Viewer(&id), sink);
            self.viewers.remove(&id);
        }
    }

    fn holder(&mut self, who: Who<'_>) -> Option<&mut Viewer> {
        match who {
            Who::Viewer(id) => self.viewers.get_mut(id),
            Who::Agent => Some(&mut self.agent),
        }
    }

    fn apply(&mut self, id: Who<'_>, event: InputEvent, sink: &mut dyn InputSink) {
        match event {
            InputEvent::MoveAbs { x, y } => sink.move_abs(x, y),
            InputEvent::MoveRel { dx, dy } => sink.move_rel(dx, dy),
            InputEvent::Buttons(mask) => self.set_buttons(id, mask, sink),
            InputEvent::Wheel { dx, dy } => {
                let Some(viewer) = self.holder(id) else {
                    return;
                };
                viewer.wheel.0 += i32::from(dx);
                viewer.wheel.1 += i32::from(dy);
                let notches = (viewer.wheel.0 / NOTCH, viewer.wheel.1 / NOTCH);
                viewer.wheel.0 -= notches.0 * NOTCH;
                viewer.wheel.1 -= notches.1 * NOTCH;
                if notches != (0, 0) {
                    sink.wheel(notches.0, notches.1);
                }
            }
            InputEvent::Key { usage, down } => self.set_key(id, usage, down, sink),
            InputEvent::Text(text) => sink.text(&text),
            InputEvent::Gamepad(pad) => {
                let Some(viewer) = self.holder(id) else {
                    return;
                };
                if pad == neutral(pad.index) {
                    viewer.pads.remove(&pad.index);
                } else {
                    viewer.pads.insert(pad.index, pad);
                }
                sink.gamepad(&pad);
            }
            InputEvent::Held(usages) => {
                let held: BTreeSet<u16> = usages.into_iter().collect();
                let stale: Vec<u16> = self
                    .holder(id)
                    .map(|v| v.keys.difference(&held).copied().collect())
                    .unwrap_or_default();
                for usage in stale {
                    self.set_key(id, usage, false, sink);
                }
            }
        }
    }

    fn set_key(&mut self, id: Who<'_>, usage: u16, down: bool, sink: &mut dyn InputSink) {
        let Some(viewer) = self.holder(id) else {
            return;
        };
        let changed = if down {
            viewer.keys.insert(usage)
        } else {
            viewer.keys.remove(&usage)
        };
        if !changed {
            // A repeat of a held key (auto-repeat) types again; a repeated release does nothing.
            if down {
                sink.key(usage, true);
            }
            return;
        }
        let count = self.keys.entry(usage).or_default();
        if down {
            *count += 1;
            if *count == 1 {
                sink.key(usage, true);
            }
        } else {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.keys.remove(&usage);
                sink.key(usage, false);
            }
        }
    }

    fn set_buttons(&mut self, id: Who<'_>, mask: u8, sink: &mut dyn InputSink) {
        let Some(viewer) = self.holder(id) else {
            return;
        };
        let before = viewer.buttons;
        viewer.buttons = mask & 0x1f;
        for (i, bit) in button::ALL.into_iter().enumerate() {
            match (before & bit != 0, mask & bit != 0) {
                (false, true) => {
                    self.buttons[i] += 1;
                    if self.buttons[i] == 1 {
                        sink.button(bit, true);
                    }
                }
                (true, false) => {
                    self.buttons[i] = self.buttons[i].saturating_sub(1);
                    if self.buttons[i] == 0 {
                        sink.button(bit, false);
                    }
                }
                _ => {}
            }
        }
    }

    /// Releases every key, button and pad `id` holds.
    fn release(&mut self, id: Who<'_>, sink: &mut dyn InputSink) {
        let Some(viewer) = self.holder(id) else {
            return;
        };
        let keys: Vec<u16> = viewer.keys.iter().copied().collect();
        let pads: Vec<u8> = viewer.pads.keys().copied().collect();
        for usage in keys {
            self.set_key(id, usage, false, sink);
        }
        self.set_buttons(id, 0, sink);
        if let Some(viewer) = self.holder(id) {
            viewer.pads.clear();
            viewer.wheel = (0, 0);
        }
        for index in pads {
            sink.gamepad(&neutral(index));
        }
    }
}

fn neutral(index: u8) -> Gamepad {
    Gamepad {
        index,
        ..Gamepad::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Log(Vec<String>);

    impl InputSink for Log {
        fn move_abs(&mut self, x: u16, y: u16) {
            self.0.push(format!("abs {x} {y}"));
        }
        fn move_rel(&mut self, dx: i16, dy: i16) {
            self.0.push(format!("rel {dx} {dy}"));
        }
        fn button(&mut self, button: u8, down: bool) {
            self.0.push(format!("button {button} {down}"));
        }
        fn wheel(&mut self, dx: i32, dy: i32) {
            self.0.push(format!("wheel {dx} {dy}"));
        }
        fn key(&mut self, usage: u16, down: bool) {
            self.0.push(format!("key {usage} {down}"));
        }
        fn text(&mut self, text: &str) {
            self.0.push(format!("text {text}"));
        }
        fn gamepad(&mut self, pad: &Gamepad) {
            self.0
                .push(format!("pad {} {} {}", pad.index, pad.buttons, pad.lx));
        }
    }

    impl Log {
        fn take(&mut self) -> Vec<String> {
            std::mem::take(&mut self.0)
        }
    }

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn id(text: &str) -> ViewerId {
        ViewerId::try_from(text).unwrap()
    }

    fn viewer(text: &str, control: bool) -> ScreenViewer {
        ScreenViewer {
            viewer_id: id(text),
            control,
            expires_at: 100_000,
        }
    }

    fn batch(events: Vec<InputEvent>) -> Vec<u8> {
        InputBatch {
            seq: 0,
            viewer_time: 0,
            events,
        }
        .encode()
    }

    fn key(usage: u16, down: bool) -> InputEvent {
        InputEvent::Key { usage, down }
    }

    #[test]
    fn only_controlling_viewers_on_the_list_drive_input() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true), viewer(B, false)], 0, &mut log);
        let move_to = batch(vec![InputEvent::MoveAbs { x: 1, y: 2 }]);
        assert_eq!(state.accept(&id(A), 1, &move_to, 10, &mut log), Ok(()));
        assert_eq!(
            state.accept(&id(B), 1, &move_to, 10, &mut log),
            Err(Dropped::NotAllowed)
        );
        let stranger = id("cccccccccccccccccccccccccccccccc");
        assert_eq!(
            state.accept(&stranger, 1, &move_to, 10, &mut log),
            Err(Dropped::NotAllowed)
        );
        assert_eq!(log.take(), ["abs 1 2"]);
        assert_eq!(
            state.accept(&id(A), 2, b"junk", 10, &mut log),
            Err(Dropped::Malformed)
        );
        // Past its expiry a viewer is refused, and dropped at the next tick.
        assert_eq!(
            state.accept(&id(A), 3, &move_to, 100_000, &mut log),
            Err(Dropped::NotAllowed)
        );
        state.tick(100_000, &mut log);
        assert!(!state.allowed(&id(A), 0));
    }

    #[test]
    fn replayed_counters_are_dropped() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true)], 0, &mut log);
        let press = batch(vec![key(4, true)]);
        assert_eq!(state.accept(&id(A), 7, &press, 1, &mut log), Ok(()));
        assert_eq!(
            state.accept(&id(A), 7, &press, 2, &mut log),
            Err(Dropped::Replayed)
        );
        assert_eq!(
            state.accept(&id(A), 6, &press, 2, &mut log),
            Err(Dropped::Replayed)
        );
        // Renewing the viewer keeps its counter.
        state.set_viewers(&[viewer(A, true)], 3, &mut log);
        assert_eq!(
            state.accept(&id(A), 7, &press, 4, &mut log),
            Err(Dropped::Replayed)
        );
        assert_eq!(log.take(), ["key 4 true"]);
    }

    #[test]
    fn keys_and_buttons_merge_across_controllers() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true), viewer(B, true)], 0, &mut log);
        state
            .accept(
                &id(A),
                1,
                &batch(vec![key(4, true), InputEvent::Buttons(1)]),
                1,
                &mut log,
            )
            .unwrap();
        state
            .accept(
                &id(B),
                1,
                &batch(vec![key(4, true), InputEvent::Buttons(3)]),
                2,
                &mut log,
            )
            .unwrap();
        assert_eq!(log.take(), ["key 4 true", "button 1 true", "button 2 true"]);
        state
            .accept(
                &id(A),
                2,
                &batch(vec![key(4, false), InputEvent::Buttons(0)]),
                3,
                &mut log,
            )
            .unwrap();
        assert!(log.take().is_empty(), "B still holds them");
        state
            .accept(
                &id(B),
                2,
                &batch(vec![InputEvent::Held(vec![]), InputEvent::Buttons(0)]),
                4,
                &mut log,
            )
            .unwrap();
        assert_eq!(
            log.take(),
            ["key 4 false", "button 1 false", "button 2 false"]
        );
    }

    #[test]
    fn nothing_stays_stuck() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true), viewer(B, true)], 0, &mut log);
        let pad = Gamepad {
            index: 0,
            buttons: 1,
            lx: 100,
            ..Gamepad::default()
        };
        state
            .accept(
                &id(A),
                1,
                &batch(vec![
                    key(4, true),
                    key(5, true),
                    InputEvent::Buttons(4),
                    InputEvent::Gamepad(pad),
                ]),
                1_000,
                &mut log,
            )
            .unwrap();
        state
            .accept(&id(B), 1, &batch(vec![key(6, true)]), 1_000, &mut log)
            .unwrap();
        log.take();
        // A held-set without 5 releases it.
        state
            .accept(
                &id(A),
                2,
                &batch(vec![InputEvent::Held(vec![4])]),
                2_000,
                &mut log,
            )
            .unwrap();
        assert_eq!(log.take(), ["key 5 false"]);
        // B falls silent for 3 s: its key goes up; A, heard 2 s ago, keeps its own.
        state.tick(3_999, &mut log);
        assert!(log.take().is_empty());
        state.tick(4_000, &mut log);
        assert_eq!(log.take(), ["key 6 false"]);
        // A loses control: everything it holds is released.
        state.set_viewers(&[viewer(A, false)], 4_100, &mut log);
        assert_eq!(log.take(), ["key 4 false", "button 4 false", "pad 0 0 0"]);
    }

    #[test]
    fn leaving_the_list_releases_and_wheels_count_notches() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true)], 0, &mut log);
        let wheel = |dy| InputEvent::Wheel { dx: 0, dy };
        state
            .accept(
                &id(A),
                1,
                &batch(vec![wheel(60), wheel(60), wheel(-250), key(9, true)]),
                1,
                &mut log,
            )
            .unwrap();
        assert_eq!(log.take(), ["wheel 0 1", "wheel 0 -2", "key 9 true"]);
        state.set_viewers(&[], 2, &mut log);
        assert_eq!(log.take(), ["key 9 false"]);
        assert!(!state.allowed(&id(A), 2));
    }

    #[test]
    fn the_agent_holds_apart_from_viewers_and_is_never_silenced() {
        let (mut state, mut log) = (InputState::default(), Log::default());
        state.set_viewers(&[viewer(A, true)], 0, &mut log);
        state
            .accept(&id(A), 1, &batch(vec![key(26, true)]), 1, &mut log)
            .unwrap();
        state.agent(
            InputEvent::Key {
                usage: 26,
                down: true,
            },
            &mut log,
        );
        state.agent(
            InputEvent::Key {
                usage: 4,
                down: true,
            },
            &mut log,
        );
        state.agent(InputEvent::Buttons(button::LEFT), &mut log);
        assert_eq!(log.take(), ["key 26 true", "key 4 true", "button 1 true"]);
        // Silence releases the viewer's hold, not the agent's: W stays down.
        state.tick(10_000, &mut log);
        assert!(log.take().is_empty());
        assert_eq!(state.agent_keys().collect::<Vec<_>>(), [4, 26]);
        state.release_agent(&mut log);
        assert_eq!(
            log.take(),
            ["key 4 false", "key 26 false", "button 1 false"]
        );
        // A stream that stops releases the agent too.
        state.agent(
            InputEvent::Key {
                usage: 7,
                down: true,
            },
            &mut log,
        );
        state.release_all(&mut log);
        assert_eq!(log.take(), ["key 7 true", "key 7 false"]);
    }
}
