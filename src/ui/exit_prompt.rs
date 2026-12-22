//! In-window confirmation from ui.ExitPrompt.

pub fn risk(scan_running: bool, unsaved_data: bool) -> &'static str {
    match (scan_running, unsaved_data) {
        (true, true) => "A scan is running and this project is not saved to a file.",
        (true, false) => "A scan is running and will be stopped.",
        (false, true) => "This project is not saved to a file, so its contents will be lost.",
        (false, false) => "",
    }
}

pub struct Question {
    pub heading: String,
    pub message: String,
    pub confirm: String,
    pub confirm_tip: String,
    pub cancel_tip: String,
}
#[derive(Default)]
pub struct ExitPrompt {
    pending: Option<Question>,
    first_frame: bool,
}
impl ExitPrompt {
    pub fn ask_exit(&mut self, message: &str) {
        self.ask(Question {
            heading: "Exit Kibo?".into(),
            message: message.into(),
            confirm: "Exit".into(),
            confirm_tip: "Close Kibo".into(),
            cancel_tip: "Keep Kibo open".into(),
        });
    }
    pub fn ask(&mut self, question: Question) {
        if self.pending.is_none() {
            self.pending = Some(question);
            self.first_frame = true;
        }
    }
    pub fn is_open(&self) -> bool {
        self.pending.is_some()
    }
}
