//! SQL injection probe definition (from `intruder.sqli.Probe`).

use crate::intruder::sqli::technique::Technique;

pub const MAX_DELAY_SECONDS: u32 = 5;
pub const MOST_LIKELY: u32 = 1;
pub const LEAST_LIKELY: u32 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeRole {
    True,
    False,
}

impl ProbeRole {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "TRUE" => Ok(Self::True),
            "FALSE" => Ok(Self::False),
            _ => Err("a boolean probe's role is TRUE or FALSE".to_string()),
        }
    }
}

/// One SQLi detection payload and its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub text: String,
    pub technique: Technique,
    pub context: String,
    pub pair: String,
    pub role: Option<ProbeRole>,
    pub delay_seconds: u32,
    pub priority: u32,
    pub note: String,
}
