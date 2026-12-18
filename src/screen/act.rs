//! `screen.act` (api.md) as input events: an agent's actions, in snapshot pixels, become the
//! same [`InputEvent`]s viewers send, with the waits between them. No I/O here.

use std::time::Duration;

use crate::protocol::{ScreenAction, ScreenButton, ScreenPoint};

use super::input::NOTCH;
use super::wire::{InputEvent, button};

/// One step of an act: an event for the stream's input, or a pause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Event(InputEvent),
    Wait(Duration),
}

/// How long a button stays down in a click, and the gap between the clicks of a double click.
const PRESS: Duration = Duration::from_millis(30);
const BETWEEN_CLICKS: Duration = Duration::from_millis(60);
/// A drag moves in this many steps, this far apart.
const DRAG_STEPS: i32 = 10;
const DRAG_STEP: Duration = Duration::from_millis(20);

/// Where snapshot pixels land: the captured size, and captured pixels per snapshot pixel.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Geometry {
    pub width: u32,
    pub height: u32,
    pub scale: f32,
}

impl Geometry {
    /// The `MoveAbs` of a snapshot point: its captured pixel, clamped to the frame, as 0 to 65535
    /// so that the sinks' rounding lands on that pixel.
    pub fn abs(&self, point: ScreenPoint) -> InputEvent {
        let axis = |v: i32, size: u32| -> u16 {
            let span = size.saturating_sub(1);
            if span == 0 {
                return 0;
            }
            let pixel = ((v as f32 * self.scale).round() as i64).clamp(0, i64::from(span)) as u64;
            ((pixel * 65535 + u64::from(span) / 2) / u64::from(span)) as u16
        };
        InputEvent::MoveAbs {
            x: axis(point.x, self.width),
            y: axis(point.y, self.height),
        }
    }
}

fn bit(button: Option<ScreenButton>) -> u8 {
    match button.unwrap_or_default() {
        ScreenButton::Left => button::LEFT,
        ScreenButton::Right => button::RIGHT,
        ScreenButton::Middle => button::MIDDLE,
    }
}

/// The steps of `actions`. `buttons` is the mask the agent holds before them; clicks and drags
/// add their button to it and take it away again.
pub fn plan(actions: &[ScreenAction], geometry: Geometry, buttons: u8) -> Vec<Step> {
    let mut steps = Vec::new();
    let event = |steps: &mut Vec<Step>, e: InputEvent| steps.push(Step::Event(e));
    for action in actions {
        match action {
            ScreenAction::Move(point) => event(&mut steps, geometry.abs(*point)),
            ScreenAction::Click(click) => {
                let bit = bit(click.button);
                event(
                    &mut steps,
                    geometry.abs(ScreenPoint {
                        x: click.x,
                        y: click.y,
                    }),
                );
                for i in 0..click.count.unwrap_or(1) {
                    if i > 0 {
                        steps.push(Step::Wait(BETWEEN_CLICKS));
                    }
                    event(&mut steps, InputEvent::Buttons(buttons | bit));
                    steps.push(Step::Wait(PRESS));
                    event(&mut steps, InputEvent::Buttons(buttons & !bit));
                }
            }
            ScreenAction::Drag(drag) => {
                event(&mut steps, geometry.abs(drag.from));
                event(&mut steps, InputEvent::Buttons(buttons | button::LEFT));
                steps.push(Step::Wait(PRESS));
                for i in 1..=DRAG_STEPS {
                    let lerp = |a: i32, b: i32| a + (b - a) * i / DRAG_STEPS;
                    let at = ScreenPoint {
                        x: lerp(drag.from.x, drag.to.x),
                        y: lerp(drag.from.y, drag.to.y),
                    };
                    event(&mut steps, geometry.abs(at));
                    steps.push(Step::Wait(DRAG_STEP));
                }
                event(&mut steps, InputEvent::Buttons(buttons & !button::LEFT));
            }
            ScreenAction::Scroll(scroll) => {
                event(
                    &mut steps,
                    geometry.abs(ScreenPoint {
                        x: scroll.x,
                        y: scroll.y,
                    }),
                );
                let notches = |n: i32| (n.clamp(-100, 100) * NOTCH) as i16;
                event(
                    &mut steps,
                    InputEvent::Wheel {
                        dx: notches(scroll.dx),
                        dy: notches(scroll.dy),
                    },
                );
            }
            ScreenAction::Type(text) => event(&mut steps, InputEvent::Text(text.clone())),
            ScreenAction::Key(keys) => {
                for &usage in keys.usages() {
                    event(&mut steps, InputEvent::Key { usage, down: true });
                }
                for &usage in keys.usages().iter().rev() {
                    event(&mut steps, InputEvent::Key { usage, down: false });
                }
            }
            ScreenAction::KeyDown(keys) => {
                for &usage in keys.usages() {
                    event(&mut steps, InputEvent::Key { usage, down: true });
                }
            }
            ScreenAction::KeyUp(keys) => {
                for &usage in keys.usages() {
                    event(&mut steps, InputEvent::Key { usage, down: false });
                }
            }
            ScreenAction::Wait(ms) => steps.push(Step::Wait(Duration::from_millis(u64::from(*ms)))),
        }
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ScreenActParams, ScreenClick, ScreenDrag, ScreenKeys, ScreenScroll};

    const GEOMETRY: Geometry = Geometry {
        width: 1281,
        height: 721,
        scale: 2.0,
    };

    fn keys(text: &str) -> ScreenKeys {
        ScreenKeys::try_from(text.to_string()).unwrap()
    }

    #[test]
    fn snapshot_pixels_scale_and_clamp_to_the_frame() {
        assert_eq!(
            GEOMETRY.abs(ScreenPoint { x: 0, y: 0 }),
            InputEvent::MoveAbs { x: 0, y: 0 }
        );
        // 320 × 2 = pixel 640 of a 1281-wide frame: halfway.
        assert_eq!(
            GEOMETRY.abs(ScreenPoint { x: 320, y: 180 }),
            InputEvent::MoveAbs { x: 32768, y: 32768 }
        );
        assert_eq!(
            GEOMETRY.abs(ScreenPoint { x: 5000, y: -3 }),
            InputEvent::MoveAbs { x: 65535, y: 0 }
        );
    }

    #[test]
    fn a_double_right_click_presses_twice_and_keeps_what_was_held() {
        let steps = plan(
            &[ScreenAction::Click(ScreenClick {
                x: 0,
                y: 0,
                button: Some(ScreenButton::Right),
                count: Some(2),
            })],
            GEOMETRY,
            button::LEFT,
        );
        assert_eq!(
            steps,
            [
                Step::Event(InputEvent::MoveAbs { x: 0, y: 0 }),
                Step::Event(InputEvent::Buttons(3)),
                Step::Wait(PRESS),
                Step::Event(InputEvent::Buttons(1)),
                Step::Wait(BETWEEN_CLICKS),
                Step::Event(InputEvent::Buttons(3)),
                Step::Wait(PRESS),
                Step::Event(InputEvent::Buttons(1)),
            ]
        );
    }

    #[test]
    fn keys_combos_scrolls_drags_and_waits() {
        let steps = plan(
            &[
                ScreenAction::Key(keys("cmd+shift+t")),
                ScreenAction::KeyDown(keys("w")),
                ScreenAction::Wait(2000),
                ScreenAction::KeyUp(keys("w")),
                ScreenAction::Scroll(ScreenScroll {
                    x: 0,
                    y: 0,
                    dx: -1,
                    dy: 3,
                }),
                ScreenAction::Type("hi".to_string()),
            ],
            GEOMETRY,
            0,
        );
        let key = |usage, down| Step::Event(InputEvent::Key { usage, down });
        assert_eq!(
            steps,
            [
                key(0xe3, true),
                key(0xe1, true),
                key(0x17, true),
                key(0x17, false),
                key(0xe1, false),
                key(0xe3, false),
                key(0x1a, true),
                Step::Wait(Duration::from_secs(2)),
                key(0x1a, false),
                Step::Event(InputEvent::MoveAbs { x: 0, y: 0 }),
                Step::Event(InputEvent::Wheel { dx: -120, dy: 360 }),
                Step::Event(InputEvent::Text("hi".to_string())),
            ]
        );
        let drag = plan(
            &[ScreenAction::Drag(ScreenDrag {
                from: ScreenPoint { x: 0, y: 0 },
                to: ScreenPoint { x: 320, y: 180 },
            })],
            GEOMETRY,
            0,
        );
        assert_eq!(drag[1], Step::Event(InputEvent::Buttons(1)));
        assert_eq!(
            drag[drag.len() - 3],
            Step::Event(InputEvent::MoveAbs { x: 32768, y: 32768 })
        );
        assert_eq!(drag.last(), Some(&Step::Event(InputEvent::Buttons(0))));
        assert_eq!(drag.len(), 3 + 2 * DRAG_STEPS as usize + 1);
    }

    #[test]
    fn the_api_md_example_plans() {
        let params: ScreenActParams = crate::wire::from_value(crate::testkit::cbor(
            serde_json::json!({ "streamId": "pv1", "actions": [
                { "click": { "x": 640, "y": 52 } },
                { "type": "https://example.com" },
                { "key": "Return" },
                { "wait": 500 } ] }),
        ))
        .unwrap();
        let steps = plan(&params.actions, GEOMETRY, 0);
        assert_eq!(steps.len(), 4 + 1 + 2 + 1);
        assert_eq!(steps.last(), Some(&Step::Wait(Duration::from_millis(500))));
    }
}
