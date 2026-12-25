//! Keep the original editable scratch comparison alongside the legacy item lists.
use super::{Event, M, View};
use crate::widgets::*;
use iced::{
    Center, Fill, Font, Task,
    widget::{column, *},
};
use kibo::analysis::{self, Mode};

#[derive(Default)]
pub(super) struct Scratch {
    pub visible: bool,
    inputs: [text_editor::Content; 2],
    pending_load: [Option<iced::widget::Id>; 2],
    mode: Mode,
    output: String,
    output_view: text_editor::Content,
}

#[derive(Clone, Debug)]
pub enum Action {
    Show(bool),
    Edit(usize, text_editor::Action),
    OutputEdit(text_editor::Action),
    Load(usize),
    FileLoaded(usize, iced::widget::Id, Result<Option<String>, String>),
    Clear(usize),
    Swap,
    SetMode(Mode),
    Run,
    Copy,
}

fn send(action: Action) -> M {
    M::Comparer(Event::Manual(action))
}

impl Scratch {
    fn set_output(&mut self, value: String) {
        self.output_view = if value.is_empty() {
            text_editor::Content::new()
        } else {
            text_editor::Content::with_text(&value)
        };
        self.output = value;
    }

    pub fn copy_text(&self) -> String {
        self.output_view
            .selection()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.output.clone())
    }

    pub(super) fn load_file_with(
        &mut self,
        i: usize,
        select: impl std::future::Future<Output = Option<std::path::PathBuf>> + Send + 'static,
    ) -> Task<M> {
        if i >= 2 {
            return Task::none();
        }
        let req = iced::widget::Id::unique();
        self.pending_load[i] = Some(req.clone());
        Task::perform(
            async move {
                let Some(path) = select.await else {
                    return Ok(None);
                };
                match crate::workers::run(move || {
                    kibo::read_local(&path)
                        .and_then(|data| Ok(String::from_utf8(data)?))
                        .map_err(|e| format!("Unable to load text. {e}"))
                })
                .await
                {
                    Ok(Ok(text)) => Ok(Some(text)),
                    Ok(Err(err)) => Err(err),
                    Err(err) => Err(format!("Unable to load text. {err}")),
                }
            },
            move |res| send(Action::FileLoaded(i, req.clone(), res)),
        )
    }

    pub fn update(&mut self, action: Action) -> Task<M> {
        use self::Action::*;
        match action {
            Show(value) => {
                self.visible = value;
                if !value {
                    self.pending_load = [None, None];
                }
            }
            Edit(i, action) if i < 2 => {
                if action.is_edit() {
                    self.set_output(String::new());
                }
                self.inputs[i].perform(action);
            }
            Edit(_, _) => {}
            OutputEdit(action) => {
                if !action.is_edit() {
                    self.output_view.perform(action);
                }
            }
            Load(i) if i < 2 => {
                return self.load_file_with(i, async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Load text file")
                        .pick_file()
                        .await
                        .map(|f| f.path().to_owned())
                });
            }
            Load(_) => {}
            FileLoaded(i, req, result) if i < 2 => {
                if self.pending_load[i].as_ref() != Some(&req) {
                    return Task::none();
                }
                self.pending_load[i] = None;
                match result {
                    Ok(Some(input)) => {
                        self.inputs[i] = text_editor::Content::with_text(&input);
                        self.set_output(String::new());
                    }
                    Ok(None) => {}
                    Err(err) => self.set_output(err),
                }
            }
            FileLoaded(_, _, _) => {}
            Clear(i) if i < 2 => {
                self.pending_load[i] = None;
                self.inputs[i] = text_editor::Content::new();
                self.set_output(String::new());
            }
            Clear(_) => {}
            Swap => {
                self.pending_load = [None, None];
                self.inputs.swap(0, 1);
                self.set_output(String::new());
            }
            SetMode(mode) => {
                self.mode = mode;
                self.set_output(String::new());
            }
            Run => {
                let next = match analysis::compare(
                    &self.inputs[0].text(),
                    &self.inputs[1].text(),
                    self.mode,
                ) {
                    Ok(s) if s.is_empty() => "Identical inputs".into(),
                    Ok(s) => s,
                    Err(e) => e.to_string(),
                };
                self.set_output(next);
            }
            Copy => {
                let text = self.copy_text();
                if !text.is_empty() {
                    return iced::clipboard::write(text);
                }
            }
        }
        Task::none()
    }

    fn pane(&self, i: usize) -> View<'_> {
        column![
            row![
                bold(if i == 0 { "Item A" } else { "Item B" }),
                btn("Load", send(Action::Load(i))),
                btn("Clear", send(Action::Clear(i)))
            ]
            .align_y(Center)
            .spacing(8),
            crate::shortcuts::editor(&self.inputs[i], move |a| send(Action::Edit(i, a)))
                .font(Font::MONOSPACE)
                .size(13)
                .height(Fill)
        ]
        .spacing(8)
        .width(Fill)
        .height(Fill)
        .into()
    }

    pub fn view(&self) -> View<'_> {
        let mut controls = row![
            link("‹ Item lists", send(Action::Show(false))),
            space().width(Fill)
        ]
        .spacing(9)
        .align_y(Center);
        for mode in [Mode::Lines, Mode::Words, Mode::Bytes] {
            controls = controls.push(control(
                label(format!("{mode:?}")),
                send(Action::SetMode(mode)),
                if self.mode == mode { SELECTED } else { HEAD },
            ));
        }
        controls = controls
            .push(btn("Swap", send(Action::Swap)))
            .push(primary("Compare", send(Action::Run)));
        let mut panel = column![
            controls,
            row![self.pane(0), self.pane(1)].spacing(12).height(Fill)
        ]
        .spacing(10)
        .padding(12);
        if !self.output.is_empty() {
            let copy_label = if self.output_view.selection().is_some_and(|s| !s.is_empty()) {
                "Copy selection"
            } else {
                "Copy result"
            };
            panel = panel.push(link(copy_label, send(Action::Copy))).push(
                crate::shortcuts::editor(&self.output_view, |a| send(Action::OutputEdit(a)))
                    .font(Font::MONOSPACE)
                    .size(13)
                    .height(Fill),
            );
        }
        panel.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_comparison_runs_in_all_modes_and_clears_stale_results() {
        let mut scratch = Scratch::default();
        let _ = scratch.update(Action::Show(true));
        scratch.inputs = [
            text_editor::Content::with_text("left"),
            text_editor::Content::with_text("right"),
        ];
        for mode in [Mode::Lines, Mode::Words, Mode::Bytes] {
            let _ = scratch.update(Action::SetMode(mode));
            let _ = scratch.update(Action::Run);
            assert!(!scratch.output.is_empty());
            assert_eq!(scratch.copy_text(), scratch.output);
            drop(scratch.view());
            let _ = scratch.update(Action::Swap);
            assert!(scratch.output.is_empty());
        }
    }

    #[test]
    fn manual_output_supports_selection_and_blocks_mutations() {
        let mut scratch = Scratch {
            inputs: [
                text_editor::Content::with_text("alpha beta"),
                text_editor::Content::with_text("alpha gamma"),
            ],
            ..Default::default()
        };
        let _ = scratch.update(Action::SetMode(Mode::Words));
        let _ = scratch.update(Action::Run);
        let original = scratch.output.clone();
        assert!(!original.is_empty());

        // Edits to the output editor are ignored so the diff result stays read-only.
        let _ = scratch.update(Action::OutputEdit(text_editor::Action::Edit(
            text_editor::Edit::Insert('X'),
        )));
        assert_eq!(scratch.output_view.text().trim_end(), original.trim_end());

        // Selection actions work and narrow copy_text to the selected substring.
        let _ = scratch.update(Action::OutputEdit(text_editor::Action::SelectAll));
        assert_eq!(scratch.copy_text().trim_end(), original.trim_end());
        let _ = scratch.update(Action::Copy);
    }

    #[tokio::test]
    async fn manual_file_load_runs_on_worker_and_handles_cancel_and_clear() {
        use iced::futures::StreamExt;
        use iced_runtime::Action as RuntimeAction;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("left.txt");
        std::fs::write(&file_path, "worker loaded text").unwrap();

        let mut scratch = Scratch::default();
        // Cancel dialog cleanly through load_file_with without error.
        let cancel_task = scratch.load_file_with(0, std::future::ready(None));
        let mut cancel_stream = iced_runtime::task::into_stream(cancel_task).unwrap();
        let Some(RuntimeAction::Output(M::Comparer(Event::Manual(cancel_ev)))) =
            cancel_stream.next().await
        else {
            panic!("expected FileLoaded(Ok(None)) on cancel");
        };
        let _ = scratch.update(cancel_ev);
        assert!(scratch.pending_load[0].is_none());
        assert!(scratch.output.is_empty());

        // Picked file reads off UI thread via load_file_with + crate::workers::run.
        let task = scratch.load_file_with(0, std::future::ready(Some(file_path)));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(RuntimeAction::Output(M::Comparer(Event::Manual(loaded)))) = stream.next().await
        else {
            panic!("expected worker FileLoaded output");
        };
        let _ = scratch.update(loaded);
        assert_eq!(scratch.inputs[0].text().trim_end(), "worker loaded text");

        // Non-UTF-8 file surfaces a clear error message without panicking.
        let bad_path = dir.path().join("invalid.bin");
        std::fs::write(&bad_path, [0xffu8, 0xfe, 0x00]).unwrap();
        let err_task = scratch.load_file_with(0, std::future::ready(Some(bad_path)));
        let mut err_stream = iced_runtime::task::into_stream(err_task).unwrap();
        let Some(RuntimeAction::Output(M::Comparer(Event::Manual(err_ev)))) =
            err_stream.next().await
        else {
            panic!("expected error FileLoaded output");
        };
        let _ = scratch.update(err_ev);
        assert!(scratch.output.contains("Unable to load text"));

        // Stale load result after Clear is discarded cleanly.
        let stale_path = dir.path().join("stale.txt");
        std::fs::write(&stale_path, "stale").unwrap();
        let stale_task = scratch.load_file_with(0, std::future::ready(Some(stale_path)));
        let _ = scratch.update(Action::Clear(0));
        let mut stale_stream = iced_runtime::task::into_stream(stale_task).unwrap();
        let Some(RuntimeAction::Output(M::Comparer(Event::Manual(stale_ev)))) =
            stale_stream.next().await
        else {
            panic!("expected stale FileLoaded output");
        };
        let _ = scratch.update(stale_ev);
        assert!(scratch.inputs[0].text().trim().is_empty());
    }
}
