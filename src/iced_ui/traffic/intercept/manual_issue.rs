//! Record an issue without retaining a reference to an active queue row.
use super::*;
use iced::widget::column;
use kibo::core::{
    issue::{Confidence, Severity},
    manual_issue::ManualIssue,
};

pub(crate) struct Form {
    issue: ManualIssue,
    detail: text_editor::Content,
    error: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub(crate) enum Event {
    Open(Target, u64),
    OpenHistory(usize),
    OpenHistoryWithEvidence(usize, String),
    Title(String),
    Evidence(String),
    Severity(Severity),
    Confidence(Confidence),
    Detail(text_editor::Action),
    Save,
}

pub(crate) fn open_history_issue_command(index: usize) -> M {
    event(Event::OpenHistory(index))
}

pub(crate) fn open_history_issue_with_evidence_command(index: usize, evidence: String) -> M {
    event(Event::OpenHistoryWithEvidence(index, evidence))
}

fn event(event: Event) -> M {
    send(A::Issue(event))
}

impl Queue {
    pub(super) fn record_issue_command(&self) -> Option<M> {
        let (target, revision) = self.http_target()?;
        Some(event(Event::Open(target, revision)))
    }

    pub(super) fn issue_form(&self) -> View<'_> {
        let Some(form) = &self.issue else {
            return btn("Close", M::Dismiss).into();
        };
        let issue = &form.issue;
        let save = event(Event::Save);
        let attachment = if issue.has_response() {
            "A copy of the request and response will be saved in this project."
        } else {
            "A copy of the request will be saved in this project."
        };
        column![
            title("Record an issue"),
            container(label(issue.location()).size(13))
                .max_height(40)
                .clip(true),
            label(attachment).size(13),
            label("Title"),
            text_input("Issue title", &issue.title)
                .id("intercept-issue-title")
                .on_input(|s| event(Event::Title(s)))
                .on_submit(save.clone()),
            row![
                column![
                    label("Severity"),
                    pick_list(
                        [
                            Severity::High,
                            Severity::Medium,
                            Severity::Low,
                            Severity::Information
                        ],
                        Some(issue.severity),
                        |v| event(Event::Severity(v))
                    )
                    .width(Fill),
                ]
                .spacing(4)
                .width(Fill),
                column![
                    label("Confidence"),
                    pick_list(
                        [Confidence::Certain, Confidence::Firm, Confidence::Tentative],
                        Some(issue.confidence),
                        |v| event(Event::Confidence(v))
                    )
                    .width(Fill),
                ]
                .spacing(4)
                .width(Fill),
            ]
            .spacing(12),
            label("Evidence (optional)"),
            text_input(
                "Selected text or response snippet to highlight",
                &issue.evidence
            )
            .id("intercept-issue-evidence")
            .on_input(|s| event(Event::Evidence(s))),
            label("Detail"),
            text_editor(&form.detail)
                .height(126)
                .on_action(|a| event(Event::Detail(a))),
            form.error.map(|reason| label(reason).size(13)),
            row![
                space().width(Fill),
                btn("Cancel", M::Dismiss),
                primary("Save issue", save)
            ]
            .spacing(8)
        ]
        .width(456)
        .spacing(8)
        .into()
    }
}

impl App {
    fn issue_snapshot(&self, target: Target, revision: u64) -> Option<ManualIssue> {
        let entry = self.intercept_snapshot(target, revision)?;
        let response = (!entry.response.is_empty())
            .then(|| entry.http_encoding[1].bytes(&entry.response).into_owned());
        Some(ManualIssue::new(
            &entry.url,
            entry.http_encoding[0].bytes(&entry.request).into_owned(),
            response,
        ))
    }

    pub(super) fn issue_event(&mut self, action: Event) -> Task<M> {
        let popup = Popup::Intercept(Menu::RecordIssue);
        if let Event::Open(target, revision) = action {
            let Some(issue) = self.issue_snapshot(target, revision) else {
                self.popup = None;
                self.status = "The selected HTTP request is no longer available.".into();
                return Task::none();
            };
            self.traffic.intercept.issue = Some(Box::new(Form {
                issue,
                detail: text_editor::Content::new(),
                error: None,
            }));
            self.popup = Some(popup);
            return operation::focus("intercept-issue-title");
        }
        if let Event::OpenHistory(index) | Event::OpenHistoryWithEvidence(index, _) = &action {
            let evidence = match &action {
                Event::OpenHistoryWithEvidence(_, text) => text.clone(),
                _ => String::new(),
            };
            let Some(entry) = self.project.entries.get(*index) else {
                self.popup = None;
                self.status = "The selected HTTP request is no longer available.".into();
                return Task::none();
            };
            let response = (!entry.response.is_empty())
                .then(|| entry.http_encoding[1].bytes(&entry.response).into_owned());
            let issue = ManualIssue::new(
                &entry.url,
                entry.http_encoding[0].bytes(&entry.request).into_owned(),
                response,
            )
            .with_evidence(evidence);
            self.traffic.intercept.issue = Some(Box::new(Form {
                issue,
                detail: text_editor::Content::new(),
                error: None,
            }));
            self.popup = Some(popup);
            return operation::focus("intercept-issue-title");
        }
        if self.popup != Some(popup) {
            return Task::none();
        }
        let Some(form) = &mut self.traffic.intercept.issue else {
            return Task::none();
        };
        match action {
            Event::Open(..) | Event::OpenHistory(_) | Event::OpenHistoryWithEvidence(..) => {
                unreachable!()
            }
            Event::Title(value) => {
                form.issue.title = value;
                form.error = None;
            }
            Event::Evidence(value) => form.issue.evidence = value,
            Event::Severity(value) => form.issue.severity = value,
            Event::Confidence(value) => form.issue.confidence = value,
            Event::Detail(action) => form.detail.perform(action),
            Event::Save => {
                if let Err(reason) = form.issue.record(&mut self.project, &form.detail.text()) {
                    form.error = Some(reason);
                    return operation::focus("intercept-issue-title");
                }
                self.popup = None;
                self.mark_dirty();
                self.reset_issue_selection();
                self.status = "Manual issue saved in All issues.".into();
            }
        }
        Task::none()
    }
}
