//! Project selection from startup arguments.
use super::state_io;
use std::{ffi::OsString, path::PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchOptions {
    pub print_scale: bool,
    pub debug: bool,
    pub project_file: Option<PathBuf>,
}

pub fn parse_args(args: &[OsString]) -> LaunchOptions {
    let mut options = LaunchOptions::default();
    for arg in args {
        let text = arg.to_string_lossy();
        if text == "--print-scale" {
            options.print_scale = true;
        } else if text == "--debug" {
            options.debug = true;
        } else if !text.starts_with("--") && state_io::is_project_name(&text) && options.project_file.is_none() {
            options.project_file = Some(PathBuf::from(arg));
        }
    }
    options
}
