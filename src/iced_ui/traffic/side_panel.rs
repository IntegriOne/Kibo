//! Vertical tool strip for the site map. Notes and Organizer share one
//! annotation, so changes round-trip through ordinary project saves.
use super::{App, Event as E, M, Tab, View};
use crate::{settings, widgets::*};
use iced::{
    Center, Fill, Rectangle, Renderer, Theme, Vector, mouse,
    widget::{column, *},
};

pub(crate) struct VerticalLabel(pub(crate) &'static str);
impl canvas::Program<M> for VerticalLabel {
    type State = ();
    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        frame.translate(Vector::new(bounds.width / 2., bounds.height / 2.));
        frame.rotate(std::f32::consts::FRAC_PI_2);
        frame.fill_text(canvas::Text {
            content: self.0.to_owned(),
            color: theme.palette().text,
            font: FACE,
            size: 14.into(),
            align_x: iced::widget::text::Alignment::Center,
            align_y: iced::alignment::Vertical::Center,
            ..Default::default()
        });
        vec![frame.into_geometry()]
    }
}

#[derive(Default)]
pub(super) struct Notes {
    pub open: bool,
    pub(super) index: Option<usize>,
    pub(super) buffer: text_editor::Content,
}
impl App {
    pub(super) fn sync_notes(&mut self, selected: Option<usize>) {
        let intercept = self.intercept_page();
        let notes = &mut self.traffic.notes;
        if self.tab != Tab::Organizer && ((!intercept && self.tab != Tab::Target) || !notes.open) {
            notes.index = None;
            return;
        }
        if selected != notes.index {
            notes.index = selected;
            let value = selected
                .and_then(|i| {
                    self.traffic
                        .organizer
                        .entries(self.tab, &self.project)
                        .get(i)
                })
                .and_then(|e| e.annotation.as_ref())
                .map_or("", |a| a.notes.as_str());
            notes.buffer = text_editor::Content::with_text(value);
        }
    }

    pub(super) fn edit_note(&mut self, id: usize, action: text_editor::Action) {
        let intercept = self.intercept_page();
        let notes = &mut self.traffic.notes;
        if (self.tab != Tab::Organizer && ((!intercept && self.tab != Tab::Target) || !notes.open))
            || notes.index != Some(id)
        {
            return;
        }
        let Some(entry) = self
            .traffic
            .organizer
            .entry_mut(self.tab, &mut self.project, id)
        else {
            return;
        };
        let edit = action.is_edit();
        notes.buffer.perform(action);
        if edit {
            let value = notes.buffer.text();
            if entry.annotation.as_ref().map_or("", |a| a.notes.as_str()) != value {
                entry
                    .annotation
                    .get_or_insert_with(|| super::organizer::bookmark(self.tab))
                    .notes = value;
                self.traffic.index.note_changed();
                crate::record_dirty(&mut self.dirty, &mut self.project_revision);
            }
        }
    }

    pub(super) fn inspector_panel<'a>(
        &'a self,
        inspector: View<'a>,
        width: f32,
        short: bool,
    ) -> View<'a> {
        if self.tab != Tab::Target && !self.intercept_page() {
            return container(inspector).width(width).height(Fill).into();
        }
        let notes = &self.traffic.notes;
        let panel: View = if notes.open {
            if self.intercept_page()
                && let Some(panel) = self
                    .live_notes_panel()
                    .or_else(|| self.archived_notes_panel())
            {
                panel
            } else if let Some(i) = notes.index {
                let heading = row![
                    title("Notes"),
                    space().width(Fill),
                    btn("×", M::Traffic(E::Inspector))
                ]
                .align_y(Center);
                let editor =
                    crate::shortcuts::editor(&notes.buffer, move |a| M::Traffic(E::EditNote(i, a)))
                        .font(FACE)
                        .size(14)
                        .height(Fill)
                        .placeholder("Add notes to this exchange");
                paper(
                    column![
                        heading,
                        hline(),
                        editor,
                        label("Notes are saved in Organizer with the project.").size(12)
                    ]
                    .spacing(6)
                    .padding(7),
                    BG,
                )
                .width(Fill)
                .height(Fill)
                .into()
            } else {
                inspector
            }
        } else {
            inspector
        };
        let mut strip = column![].align_x(Center).height(Fill);
        for (value, code, name) in [
            (false, "\u{e8a1}", "Inspector"),
            (true, "\u{e70b}", "Notes"),
        ] {
            let mut item = column![glyph(code, "•", 14.)].align_x(Center).spacing(5);
            if !short {
                item = item.push(
                    canvas(VerticalLabel(name))
                        .height(if value { 54 } else { 78 })
                        .width(28),
                );
            }
            let bg = if notes.open == value {
                iced::Color::from_rgb8(202, 218, 240)
            } else {
                CLEAR
            };
            strip = strip.push(tooltip(
                control(
                    container(item).center_x(35),
                    M::Traffic(E::Notes(value)),
                    bg,
                )
                .padding([9, 0]),
                paper(label(name), HEAD).padding(6),
                tooltip::Position::Left,
            ));
        }
        strip = strip.push(space().height(Fill)).push(tooltip(
            control(
                container(glyph("\u{e713}", "⚙", 17.)).center(34),
                settings::Page::SidePanel.open(),
                CLEAR,
            )
            .padding(0),
            paper(label("Side panel settings"), HEAD).padding(6),
            tooltip::Position::Left,
        ));
        let rail = paper(strip, BG).width(36);
        if self.traffic.inspector_left {
            row![rail, vline(), panel]
        } else {
            row![panel, vline(), rail]
        }
        .width(width)
        .height(Fill)
        .into()
    }
}
