//! Pretty and Raw use a single text buffer, just like an editable MessageEditor.
use super::*;
use iced::widget::column;
use message_view::{Action as PaneAction, Mode};

impl App {
    pub(crate) fn intercept_options(&self, response: bool) -> &message_view::Options {
        let queue = &self.traffic.intercept;
        if let Some(pane) = queue.live_pane() {
            return &pane.options;
        }
        &self.panes[usize::from(response)].options
    }

    /// Resolve the tab against the same row that produced the click. The
    /// existing edit and preview actions own search, focus and hex history.
    pub(super) fn switch_http_mode(&mut self, target: Target, mode: Mode) -> Option<A> {
        if !self.intercept_page() {
            return None;
        }
        let q = &mut self.traffic.intercept;
        if q.tool_target() != Some(target) {
            return None;
        }
        let (draft, response, pane, edit, preview) = match target {
            Target::Http(id, response) => {
                let draft = q.edits.get_mut(&(id, response))?;
                if mode == Mode::Hex && !draft.raw.is_empty() {
                    return Some(A::OpenHex(id, response));
                }
                (
                    draft,
                    response,
                    &mut self.panes[usize::from(response)],
                    A::Edit,
                    A::Preview(id, response),
                )
            }
            Target::Local(id) => {
                let held = q
                    .live()
                    .filter(|h| h.is_editable() && h.websocket_frame().is_none())?;
                let response = held.response;
                (
                    q.live_edits.get_mut(&id)?,
                    response,
                    q.live_http_pane.as_mut()?,
                    A::LiveEdit(id),
                    A::LivePreview(id),
                )
            }
            Target::Frame(_) => return None,
        };
        match mode {
            Mode::Pretty | Mode::Raw => {
                draft.pretty = Some(mode == Mode::Pretty);
                Some(edit)
            }
            Mode::Render if !response => None,
            _ => {
                // Preview sync scrolls to the beginning when the mode changes.
                let _ = pane.handle(response, PaneAction::Mode(mode));
                (!draft.preview).then_some(preview)
            }
        }
    }

    pub(super) fn http_editor<'a>(
        &'a self,
        draft: &'a Draft,
        target: Target,
        response: bool,
        width: f32,
    ) -> View<'a> {
        let prefs = &self.settings.store.current;
        let views = &prefs.editor_views[usize::from(response)];
        let pretty = draft.pretty.unwrap_or(prefs.pretty) && views.shown(Mode::Pretty);
        let options = self.intercept_options(response);
        let (mode, body) = if let Some(hex) = &draft.hex
            && let Target::Http(id, side) = target
        {
            (
                Mode::Hex,
                hex.view(move |action| send(A::HttpHex(id, side, action))),
            )
        } else {
            let text = pretty.then(|| draft.text());
            let input = self.intercept_editor(&draft.editor, text, response, target, width);
            let input = if options.endings {
                Self::with_line_endings(&draft.editor, input)
            } else {
                input
            };
            (if pretty { Mode::Pretty } else { Mode::Raw }, input)
        };
        let mut tabs = message_view::mode_tabs(
            mode,
            views.enabled(response, true),
            width - 95.,
            self.height / self.zoom < 680.,
            if width < 420. { 7 } else { 15 },
            move |mode| send(A::HttpMode(target, mode)),
        );
        tabs = tabs.push(message_view::view_settings());
        if mode != Mode::Hex {
            let toggle = |action| match target {
                Target::Local(id) => send(A::LivePane(id, action)),
                _ => M::Pane(response, action),
            };
            tabs = tabs
                .push(message_view::wrap_toggle(
                    options.no_wrap,
                    toggle(PaneAction::Wrap),
                ))
                .push(message_view::endings_toggle(
                    options.endings,
                    toggle(PaneAction::Endings),
                ));
        }
        column![tabs, hline(), draft.encoding_notice(), body]
            .width(Fill)
            .height(Fill)
            .into()
    }
}
