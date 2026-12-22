//! Confirm changes and preserve the current project from ui.Restart.
use super::exit_prompt::{ExitPrompt, Question};
use std::{ffi::OsString, io, path::Path};

pub fn cost(change: &str, temporary: bool, has_contents: bool, scanning: bool) -> String {
    let mut text = format!("Kibo restarts to apply {change}.");
    text.push_str(if !temporary {
        " The project is saved first and opened again."
    } else if has_contents {
        " This project is temporary and not saved to a file, so its contents will be lost."
    } else {
        " It comes back with a new temporary project."
    });
    if scanning {
        text.push_str(" A scan is running and will be stopped.");
    }
    text
}

pub fn arguments(launched: &[OsString], project: Option<&Path>) -> io::Result<Vec<OsString>> {
    let mut args: Vec<_> = launched
        .iter()
        .filter(|arg| {
            let name = arg.to_string_lossy().to_ascii_lowercase();
            ![".osuite", ".otrap", ".osrust"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        })
        .cloned()
        .collect();
    if let Some(path) = project {
        args.push(std::path::absolute(path)?.into_os_string());
    }
    Ok(args)
}

#[derive(Default)]
pub struct Restart {
    prompt: ExitPrompt,
}
impl Restart {
    pub fn ask(&mut self, change: &str, temporary: bool, has_contents: bool, scanning: bool) {
        self.prompt.ask(Question {
            heading: "Restart Kibo?".into(),
            message: cost(change, temporary, has_contents, scanning),
            confirm: "Restart".into(),
            confirm_tip: "Apply the change and start Kibo again".into(),
            cancel_tip: "Leave the setting as it is".into(),
        });
    }
}
