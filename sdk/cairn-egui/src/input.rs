//! Translates `cairn_window::WindowEvent`s into `egui::RawInput` events.

use cairn_window::{Modifiers, PointerButton, WindowEvent};
use egui::{Event, Key, Modifiers as EguiMods, PointerButton as EguiBtn, Pos2, RawInput, Rect, Vec2};

pub struct InputState {
    pub pointer_pos: Pos2,
    pub mods: EguiMods,
    pub screen_w: u32,
    pub screen_h: u32,
    pub events: Vec<Event>,
    pub close_requested: bool,
    pub resized: bool,
    pub dirty: bool,
}

impl InputState {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            pointer_pos: Pos2::ZERO,
            mods: EguiMods::NONE,
            screen_w: width,
            screen_h: height,
            events: Vec::new(),
            close_requested: false,
            resized: false,
            dirty: true,
        }
    }

    pub fn push_window_event(&mut self, ev: WindowEvent) {
        self.dirty = true;
        match ev {
            WindowEvent::Close => {
                self.close_requested = true;
            }
            WindowEvent::Resize { width, height } => {
                self.screen_w = width.max(1);
                self.screen_h = height.max(1);
                self.resized = true;
            }
            WindowEvent::SakToggle => {}
            WindowEvent::PointerMove { x, y, mods } => {
                self.mods = map_mods(mods);
                self.pointer_pos = Pos2::new(x as f32, y as f32);
                self.events.push(Event::PointerMoved(self.pointer_pos));
            }
            WindowEvent::PointerButton {
                button,
                pressed,
                x,
                y,
                mods,
            } => {
                self.mods = map_mods(mods);
                self.pointer_pos = Pos2::new(x as f32, y as f32);
                self.events.push(Event::PointerMoved(self.pointer_pos));
                if let Some(btn) = map_button(button) {
                    self.events.push(Event::PointerButton {
                        pos: self.pointer_pos,
                        button: btn,
                        pressed,
                        modifiers: self.mods,
                    });
                }
            }
            WindowEvent::PointerScroll { dx, dy, mods } => {
                self.mods = map_mods(mods);
                self.events.push(Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Line,
                    delta: Vec2::new(dx as f32, dy as f32),
                    modifiers: self.mods,
                });
            }
            WindowEvent::Key {
                code,
                ascii,
                pressed,
                mods,
            } => {
                self.mods = map_mods(mods);
                if let Some(key) = map_evdev_key(code) {
                    self.events.push(Event::Key {
                        key,
                        physical_key: Some(key),
                        pressed,
                        repeat: false,
                        modifiers: self.mods,
                    });
                }
                if pressed && !mods.ctrl && !mods.alt && (0x20..=0x7E).contains(&ascii) {
                    let mut s = String::with_capacity(1);
                    s.push(ascii as char);
                    self.events.push(Event::Text(s));
                }
            }
        }
    }

    pub fn take_raw_input(&mut self, time_secs: f64) -> RawInput {
        RawInput {
            screen_rect: Some(Rect::from_min_size(
                Pos2::ZERO,
                Vec2::new(self.screen_w as f32, self.screen_h as f32),
            )),
            time: Some(time_secs),
            modifiers: self.mods,
            events: core::mem::take(&mut self.events),
            ..RawInput::default()
        }
    }
}

fn map_mods(m: Modifiers) -> EguiMods {
    EguiMods {
        alt: m.alt,
        ctrl: m.ctrl,
        shift: m.shift,
        mac_cmd: false,
        command: m.ctrl,
    }
}

fn map_button(b: PointerButton) -> Option<EguiBtn> {
    match b {
        PointerButton::Primary => Some(EguiBtn::Primary),
        PointerButton::Secondary => Some(EguiBtn::Secondary),
        PointerButton::Middle => Some(EguiBtn::Middle),
        PointerButton::Other(_) => None,
    }
}

/// Maps Linux evdev keycodes (used by `cairn-input` / `fb-svc`) to `egui::Key`.
fn map_evdev_key(code: u32) -> Option<Key> {
    Some(match code {
        1 => Key::Escape,
        2 => Key::Num1,
        3 => Key::Num2,
        4 => Key::Num3,
        5 => Key::Num4,
        6 => Key::Num5,
        7 => Key::Num6,
        8 => Key::Num7,
        9 => Key::Num8,
        10 => Key::Num9,
        11 => Key::Num0,
        12 => Key::Minus,
        13 => Key::Equals,
        14 => Key::Backspace,
        15 => Key::Tab,
        16 => Key::Q,
        17 => Key::W,
        18 => Key::E,
        19 => Key::R,
        20 => Key::T,
        21 => Key::Y,
        22 => Key::U,
        23 => Key::I,
        24 => Key::O,
        25 => Key::P,
        28 => Key::Enter,
        30 => Key::A,
        31 => Key::S,
        32 => Key::D,
        33 => Key::F,
        34 => Key::G,
        35 => Key::H,
        36 => Key::J,
        37 => Key::K,
        38 => Key::L,
        44 => Key::Z,
        45 => Key::X,
        46 => Key::C,
        47 => Key::V,
        48 => Key::B,
        49 => Key::N,
        50 => Key::M,
        57 => Key::Space,
        59 => Key::F1,
        60 => Key::F2,
        61 => Key::F3,
        62 => Key::F4,
        63 => Key::F5,
        64 => Key::F6,
        65 => Key::F7,
        66 => Key::F8,
        67 => Key::F9,
        68 => Key::F10,
        87 => Key::F11,
        88 => Key::F12,
        102 => Key::Home,
        103 => Key::ArrowUp,
        104 => Key::PageUp,
        105 => Key::ArrowLeft,
        106 => Key::ArrowRight,
        107 => Key::End,
        108 => Key::ArrowDown,
        109 => Key::PageDown,
        110 => Key::Insert,
        111 => Key::Delete,
        _ => return None,
    })
}
