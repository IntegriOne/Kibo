//! Database error regex signature (from `intruder.sqli.ErrorSignature`).

use regex::Regex;

/// Pattern in a response body/headers identifying a specific DBMS.
#[derive(Debug, Clone)]
pub struct ErrorSignature {
    pub label: String,
    pub pattern: Regex,
}
