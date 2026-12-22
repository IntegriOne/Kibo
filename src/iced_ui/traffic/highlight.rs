use super::*;
use iced::{Border, Color, widget::column};
use kibo::core::Highlight::{self, *};

const COLORS: [Highlight; 9] = [Red, Orange, Yellow, Green, Cyan, Blue, Pink, Magenta, Grey];

fn rgb(mark: Highlight) -> Color {
    let hex: u32 = match mark {
        Red => 0xff6b6b,
        Orange => 0xffa94d,
        Yellow => 0xffe066,
        Green => 0x8ce99a,
        Cyan => 0x66d9e8,
        Blue => 0x74c0fc,
        Pink => 0xfaa2c1,
        Magenta => 0xe599f7,
        Grey => 0xced4da,
    };
    Color::from_rgb8((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub(crate) fn history_row<'a>(
    content: impl Into<View<'a>>,
    message: M,
    mark: Option<Highlight>,
    selected: bool,
    striped: bool,
) -> Button<'a, M> {
    let base = if selected {
        Color::from_rgb8(202, 218, 240)
    } else if striped {
        BG
    } else {
        WHITE
    };
    let row = control(content, message, base).padding(0).width(Fill);
    let Some(mark) = mark else { return row };
    row.style(move |theme: &iced::Theme, status| {
        let dark = theme.extended_palette().is_dark;
        let tint = rgb(mark).scale_alpha(if dark { 0.32 } else { 0.68 });
        let width = if selected {
            2.
        } else if status == button::Status::Hovered {
            1.
        } else {
            0.
        };
        button::Style {
            background: Some(tint.into()),
            border: Border::default().color(surface(theme, ACCENT)).width(width),
            ..Default::default()
        }
    })
}

fn swatch<'a>(mark: Option<Highlight>, selected: bool, action: M) -> Button<'a, M> {
    let symbol = if selected {
        "✓"
    } else if mark.is_none() {
        "×"
    } else {
        ""
    };
    button(label(symbol).color(Color::BLACK).center().width(Fill))
        .width(28)
        .height(25)
        .padding(3)
        .on_press(action)
        .style(move |theme: &iced::Theme, status| button::Style {
            background: Some(mark.map_or(WHITE, rgb).into()),
            border: Border::default()
                .rounded(2)
                .color(if selected || status == button::Status::Hovered {
                    surface(theme, ACCENT)
                } else {
                    LINE
                })
                .width(if selected { 2. } else { 1. }),
            ..Default::default()
        })
}

fn palette() -> impl Iterator<Item = Option<Highlight>> {
    std::iter::once(None).chain(COLORS.map(Some))
}

pub(super) fn frame_palette(current: Option<Highlight>) -> View<'static> {
    choices(current, |mark| {
        M::Traffic(E::Frames(frames::Action::Highlight(mark)))
    })
}

pub(crate) fn choices(
    current: Option<Highlight>,
    send: impl Fn(Option<Highlight>) -> M,
) -> View<'static> {
    choices_with_width(current, 28., send)
}

pub(super) fn choices_with_width(
    current: Option<Highlight>,
    width: f32,
    send: impl Fn(Option<Highlight>) -> M,
) -> View<'static> {
    palette()
        .fold(row![].spacing(5), |row, mark| {
            let action = send(mark);
            row.push(tooltip(
                swatch(mark, current == mark, action).width(width),
                label(mark.map_or_else(|| "None".into(), |m| format!("{m:?}"))),
                tooltip::Position::Top,
            ))
        })
        .wrap()
        .into()
}

impl App {
    pub(crate) fn highlight_menu(&self) -> View<'_> {
        let selected = self.selected_requests();
        let host = selected
            .first()
            .and_then(|&i| self.project.entries[i].url.host_str())
            .unwrap_or("");
        let items = palette().fold(column![].spacing(2), |items, mark| {
            let checked = selected
                .iter()
                .all(|&i| self.project.entries[i].highlight == mark);
            let action = M::Traffic(E::Highlight(mark));
            let name = mark.map_or_else(|| "None".into(), |m| format!("{m:?}"));
            items.push(
                row![
                    swatch(mark, checked, action.clone()),
                    control(
                        row![
                            label(name).width(74),
                            label(host).wrapping(text::Wrapping::None)
                        ]
                        .clip(true),
                        action,
                        CLEAR
                    )
                    .padding([4, 6])
                    .width(Fill)
                ]
                .spacing(4)
                .align_y(Center),
            )
        });
        scrollable(items.width(Fill))
            .width(286)
            .height(iced::Length::Shrink)
            .into()
    }

    pub(crate) fn history_note_dialog(&self, i: usize) -> View<'_> {
        let save = M::Traffic(E::SaveNote(i));
        column![
            field("Notes", &self.traffic.note_text, |s| M::Traffic(
                E::NoteChanged(s)
            ))
            .id("history-note")
            .on_submit(save.clone()),
            row![
                space().width(Fill),
                btn("Cancel", M::Dismiss),
                primary("OK", save)
            ]
            .spacing(8)
        ]
        .spacing(12)
        .into()
    }
}
