//! Informational and error notices from ui.NoticeDialog.

#[derive(Clone, Copy)]
pub enum Kind {
    Info,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub button: Option<usize>,
    pub ticked: bool,
}
impl Answer {
    pub fn dismissed(&self) -> bool {
        self.button.is_none()
    }
}

pub struct NoticeDialog {
    pub kind: Kind,
    pub title: String,
    pub text: String,
    pub list_heading: Option<String>,
    pub items: Vec<String>,
    pub tick_label: Option<String>,
    pub primary: Option<usize>,
    pub buttons: Vec<String>,
    ticked: bool,
}

pub fn wrap(text: &str, width: f32, mut measure: impl FnMut(&str) -> f32) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.trim_end_matches(' ').split(' ') {
            if line.is_empty() {
                line.push_str(word);
                continue;
            }
            let cut = line.len();
            line.push(' ');
            line.push_str(word);
            if measure(&line) > width {
                line.truncate(cut);
                lines.push(line);
                line = word.into();
            }
        }
        lines.push(line);
    }
    lines
}
impl NoticeDialog {
    pub fn new(
        kind: Kind,
        title: String,
        text: String,
        buttons: Vec<String>,
        primary: Option<usize>,
    ) -> Self {
        Self {
            kind,
            title,
            text,
            buttons,
            primary,
            list_heading: None,
            items: Vec::new(),
            tick_label: None,
            ticked: false,
        }
    }
}
