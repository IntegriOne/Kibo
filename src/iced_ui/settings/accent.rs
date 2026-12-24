//! Accent colour changes stay local to the picker until Apply.
use super::{preferences::Accent, *};
use iced::{
    Center, Fill, Point, Rectangle, Renderer, Size, Theme, keyboard, mouse,
    widget::{Action, canvas, column, *},
};

const PRESETS: [(&str, [u8; 3]); 24] = [
    ("Kibo sand", [0xEE, 0xDE, 0xC5]),
    ("Kibo blue", [0x26, 0x63, 0x9C]),
    ("Ocean", [0x1E, 0x7B, 0xC0]),
    ("Sky", [0x3A, 0x9A, 0xD9]),
    ("Royal", [0x2D, 0x6C, 0xDF]),
    ("Cobalt", [0x24, 0x57, 0xA6]),
    ("Navy", [0x1F, 0x4E, 0x79]),
    ("Cornflower", [0x4A, 0x7F, 0xD6]),
    ("Cyan", [0x00, 0x96, 0xC7]),
    ("Teal", [0x00, 0x8C, 0x99]),
    ("Aqua", [0x00, 0xA2, 0xB9]),
    ("Deep teal", [0x00, 0x70, 0x7A]),
    ("Emerald", [0x1E, 0x8E, 0x5A]),
    ("Jade", [0x00, 0x93, 0x6E]),
    ("Forest", [0x2E, 0x7D, 0x4F]),
    ("Olive", [0x6B, 0x8E, 0x23]),
    ("Indigo", [0x4B, 0x4F, 0xB8]),
    ("Violet", [0x6A, 0x4B, 0xC4]),
    ("Purple", [0x7B, 0x3F, 0xA0]),
    ("Plum", [0x8E, 0x3B, 0x78]),
    ("Magenta", [0xB8, 0x32, 0x7A]),
    ("Crimson", [0xB3, 0x26, 0x3E]),
    ("Slate", [0x4A, 0x5A, 0x6E]),
    ("Graphite", [0x3C, 0x3F, 0x44]),
];

#[derive(Debug, Clone)]
pub enum Input {
    Open,
    Pick([u8; 3]),
    Hex(String),
    Hue(f32),
    Shade(f32, f32),
    Cancel,
    Apply,
}

fn send(value: Input) -> M {
    M::Settings(Event::Accent(value))
}

fn parse(text: &str) -> Option<Accent> {
    let trimmed = text.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let [_, r, g, b] = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
    Some(Accent::from_rgb([r, g, b]))
}

fn hsv(h: f32, s: f32, v: f32) -> Color {
    let channel = |n: f32| {
        let k = (n + h * 6.) % 6.;
        v * (1. - s * k.min(4. - k).clamp(0., 1.))
    };
    Color::from_rgb(channel(5.), channel(3.), channel(1.))
}

#[derive(Default)]
pub(super) struct Picker {
    hex: String,
    h: f32,
    s: f32,
    v: f32,
}

impl Picker {
    fn set(&mut self, accent: Accent) {
        let Color { r, g, b, .. } = accent.color();
        let max = r.max(g).max(b);
        let delta = max - r.min(g).min(b);
        self.v = max;
        // Preserve hue for grey and saturation for black so dragging back
        // out of the corners restores the user's previous colour.
        if max > 0. {
            self.s = delta / max;
        }
        if delta > 0. {
            let sector = if max == r {
                (g - b) / delta
            } else if max == g {
                2. + (b - r) / delta
            } else {
                4. + (r - g) / delta
            };
            self.h = sector.rem_euclid(6.) / 6.;
        }
        self.hex = accent.hex();
    }

    fn value(&self) -> Accent {
        let [r, g, b, _] = hsv(self.h, self.s, self.v).into_rgba8();
        Accent::from_rgb([r, g, b])
    }
}

impl Settings {
    pub(crate) fn picking_accent(&self) -> bool {
        self.accent.is_some()
    }
    pub(crate) fn cancel_accent(&mut self) {
        self.accent = None;
    }
    pub(super) fn picker_input(&mut self, input: Input) -> Option<Accent> {
        if matches!(input, Input::Open) {
            let mut picker = Picker::default();
            picker.set(self.store.current.accent);
            self.accent = Some(picker);
            return None;
        }
        let picker = self.accent.as_mut()?;
        match input {
            Input::Open => unreachable!(),
            Input::Cancel => self.cancel_accent(),
            Input::Apply => {
                let chosen = parse(&picker.hex)?;
                self.cancel_accent();
                return Some(chosen);
            }
            Input::Hex(text) => {
                if let Some(value) = parse(&text) {
                    picker.set(value);
                }
                picker.hex = text;
            }
            Input::Pick(rgb) => picker.set(Accent::from_rgb(rgb)),
            Input::Hue(h) => {
                picker.h = h;
                picker.hex = picker.value().hex();
            }
            Input::Shade(s, v) => {
                picker.s = s;
                picker.v = v;
                picker.hex = picker.value().hex();
            }
        }
        None
    }
}
impl App {
    pub(crate) fn settings_accent_key(&mut self, event: &keyboard::Event) -> Task<M> {
        use keyboard::key::Named;
        if let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(key),
            repeat: false,
            ..
        } = event
        {
            let input = match key {
                Named::Escape => Input::Cancel,
                Named::Enter => Input::Apply,
                _ => return Task::none(),
            };
            return self.settings_event(Event::Accent(input));
        }
        Task::none()
    }
}

struct Area<'a> {
    picker: &'a Picker,
    hue: bool,
}

impl canvas::Program<M> for Area<'_> {
    type State = bool;
    fn update(
        &self,
        drag: &mut bool,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<M>> {
        use mouse::{Button, Event as Mouse};
        match event {
            canvas::Event::Mouse(Mouse::ButtonPressed(Button::Left)) if cursor.is_over(bounds) => {
                *drag = true
            }
            canvas::Event::Mouse(Mouse::CursorMoved { .. }) if *drag => {}
            canvas::Event::Mouse(Mouse::ButtonReleased(Button::Left) | Mouse::CursorLeft)
            | canvas::Event::Window(window::Event::Unfocused) => {
                *drag = false;
                return None;
            }
            _ => return None,
        }
        let p = cursor.position()?;
        let x = ((p.x - bounds.x) / bounds.width).clamp(0., 1.);
        let y = ((p.y - bounds.y) / bounds.height).clamp(0., 1.);
        let input = if self.hue {
            Input::Hue(y)
        } else {
            Input::Shade(x, 1. - y)
        };
        Some(Action::publish(send(input)).and_capture())
    }

    fn mouse_interaction(
        &self,
        drag: &bool,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if *drag || cursor.is_over(bounds) {
            mouse::Interaction::Crosshair
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        _: &bool,
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        use canvas::{Path, Stroke, gradient::Linear};
        let p = self.picker;
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let (w, h) = (bounds.width, bounds.height);
        let vertical = Linear::new(Point::ORIGIN, Point::new(0., h));
        let marker = if self.hue {
            let rainbow = (0..=6).fold(vertical, |bar, i| {
                let value = i as f32 / 6.;
                bar.add_stop(value, hsv(value, 1., 1.))
            });
            frame.fill_rectangle(Point::ORIGIN, bounds.size(), rainbow);
            Path::rectangle(
                Point::new(1., (p.h * h - 2.).clamp(1., h - 5.)),
                Size::new(w - 2., 4.),
            )
        } else {
            let horizontal = Linear::new(Point::ORIGIN, Point::new(w, 0.))
                .add_stop(0., WHITE)
                .add_stop(1., hsv(p.h, 1., 1.));
            frame.fill_rectangle(Point::ORIGIN, bounds.size(), horizontal);
            frame.fill_rectangle(
                Point::ORIGIN,
                bounds.size(),
                vertical
                    .add_stop(0., Color::TRANSPARENT)
                    .add_stop(1., Color::BLACK),
            );
            Path::circle(
                Point::new(
                    (p.s * w).clamp(6., w - 6.),
                    ((1. - p.v) * h).clamp(6., h - 6.),
                ),
                5.,
            )
        };
        for (width, color) in [(3., Color::BLACK), (1.5, WHITE)] {
            frame.stroke(
                &marker,
                Stroke::default().with_width(width).with_color(color),
            );
        }
        vec![frame.into_geometry()]
    }
}

fn sample(color: Color, dark: bool) -> View<'static> {
    let (bg, ink, line) = if dark {
        (DARK_BG, DARK_INK, Color::from_rgb8(0x35, 0x30, 0x2B))
    } else {
        (BG, INK, LINE)
    };
    let accent = if color == ACCENT && !dark {
        ACCENT_LIGHT
    } else if dark {
        Color::from_rgb(
            (color.r * 1.25).min(1.),
            (color.g * 1.25).min(1.),
            (color.b * 1.25).min(1.),
        )
    } else {
        color
    };
    let solid = move |color, w, h| {
        container(space())
            .width(w)
            .height(h)
            .style(move |_| container::background(color))
    };
    let tab = column![label("Proxy").color(ink), solid(accent, 36, 3)].spacing(3);
    let action = container(bold("Scan").color(on_accent(color)))
        .padding([5, 14])
        .style(move |_| container::background(color));
    container(
        column![
            bold(if dark { "Dark" } else { "Light" }).color(ink),
            row![
                tab,
                label("Target").color(ink),
                label("Repeater").color(ink)
            ]
            .spacing(15),
            row![action, label("Open the report").color(accent)]
                .spacing(12)
                .align_y(Center),
            row![
                label("◉").color(accent),
                label("Crawl and audit").color(ink),
                space().width(6),
                row![solid(color, 54, 6), solid(line, 36, 6)]
            ]
            .spacing(5)
            .align_y(Center)
        ]
        .spacing(10),
    )
    .style(move |_| container::Style {
        background: Some(bg.into()),
        border: iced::Border::default().color(line).width(1).rounded(6),
        ..Default::default()
    })
    .width(256)
    .padding(14)
    .into()
}

impl Picker {
    pub(super) fn view(&self) -> View<'_> {
        let color = self.value().color();
        let mut swatches = column![].spacing(6);
        for group in PRESETS.chunks(12) {
            let mut chips = row![].spacing(6);
            for &(name, rgb) in group {
                let c = Accent::from_rgb(rgb).color();
                let mark = label(if c == color { "✓" } else { "" }).color(on_accent(c));
                let chip = container(mark)
                    .center(24)
                    .style(move |_| container::background(c));
                chips = chips.push(tooltip(
                    control(chip, send(Input::Pick(rgb)), CLEAR).padding(0),
                    paper(label(name), HEAD).padding(5),
                    tooltip::Position::Top,
                ));
            }
            swatches = swatches.push(chips);
        }
        let valid = parse(&self.hex).is_some();
        let hex = row![
            label("Hex"),
            field("#RRGGBB", &self.hex, |v| send(Input::Hex(v)))
                .id("accent-hex")
                .width(100)
                .on_submit(send(Input::Apply)),
            label(if valid {
                ""
            } else {
                "Enter a colour as #RRGGBB"
            })
            .size(12)
        ]
        .spacing(8)
        .align_y(Center);
        let custom = row![
            canvas(Area {
                picker: self,
                hue: false
            })
            .width(Fill)
            .height(168),
            canvas(Area {
                picker: self,
                hue: true
            })
            .width(22)
            .height(168)
        ]
        .spacing(10);
        let left = column![
            bold("Colours"),
            swatches,
            space().height(2),
            bold("Custom"),
            custom,
            hex
        ]
        .spacing(8)
        .width(354);
        let right = column![bold("Preview"), sample(color, false), sample(color, true)].spacing(9);
        let ratio = 1.05 / (luminance(color) + 0.05);
        let feedback = if ratio < 3. {
            "This colour is light. Links and the selected tab may be hard to read on the light theme.".to_owned()
        } else {
            format!(
                "Contrast against white: {ratio:.1} to 1, {}.",
                if ratio >= 4.5 {
                    "good for text"
                } else {
                    "fine for buttons and lines"
                }
            )
        };
        let buttons = row![
            btn("Default", send(Input::Pick(PRESETS[0].1))),
            space().width(Fill),
            primary("Apply", M::Ignore).on_press_maybe(valid.then_some(send(Input::Apply))),
            btn("Cancel", send(Input::Cancel))
        ]
        .spacing(7);
        let dialog = column![
            title("Accent colour").size(17),
            hline(),
            row![left, right].spacing(20),
            label(feedback),
            buttons
        ]
        .spacing(12)
        .padding(18)
        .width(666);
        let modal = opaque(paper(paper(dialog, WHITE), LINE).padding(1));
        stack![
            opaque(
                container(space())
                    .center(Fill)
                    .style(|_| container::background(Color::from_rgba(0., 0., 0., 0.28)))
            ),
            container(modal).center(Fill)
        ]
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_palette_and_greys_round_trip_without_losing_the_hue() {
        let mut p = Picker::default();
        for (name, rgb) in PRESETS {
            let a = Accent::from_rgb(rgb);
            p.set(a);
            assert_eq!(p.value(), a, "{name}");
            assert_eq!(parse(&p.hex), Some(a));
        }
        p.set(Accent::from_rgb([0, 255, 0]));
        p.set(Accent::from_rgb([0, 0, 0]));
        assert_eq!(p.value().hex(), "#000000");
        p.v = 1.;
        assert_eq!(p.value().hex(), "#00FF00");
        assert_eq!(on_accent(WHITE), Color::from_rgb8(28, 28, 28));
        assert_eq!(on_accent(ACCENT), Color::from_rgb8(28, 28, 28));
        assert_eq!(on_accent(Color::from_rgb8(38, 99, 156)), WHITE);
        assert_eq!(parse("  e45f2c  ").unwrap().hex(), "#E45F2C");
        for invalid in ["#F00", "#FFFFFF00", "##123456", "+12345", "１２３"] {
            assert!(parse(invalid).is_none());
        }
    }
    #[test]
    fn picker_rejects_invalid_hex_and_cancels_without_changing_the_active_accent() {
        let mut app = App::default();
        let _ = app.update(Page::Display.open());
        let id = app.settings.id.unwrap();
        for action in [
            Input::Open,
            Input::Hue(0.5),
            Input::Shade(1., 1.),
            Input::Hex("#oops".into()),
            Input::Apply,
        ] {
            let _ = app.update(send(action));
        }
        assert!(app.settings.picking_accent());
        drop(app.window_view(id));
        let _ = app.update(send(Input::Cancel));
        assert_eq!(app.settings.store.current.accent, Accent::Sand);
        for action in [Input::Open, Input::Hex("e45f2c".into()), Input::Apply] {
            let _ = app.update(send(action));
        }
        assert!(!app.settings.picking_accent());
        assert_eq!(app.settings.store.current.accent.hex(), "#E45F2C");
        assert_eq!(
            app.settings.store.current.theme().palette().primary,
            Color::from_rgb8(228, 95, 44)
        );
        assert!(!app.dirty);
        let _ = app.update(send(Input::Open));
        let _ = app.update(M::Close(id));
        assert!(!app.settings.picking_accent());
    }
}
