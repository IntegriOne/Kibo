//! Per-DBMS probe and error signature bundle (from `intruder.sqli.Dbms`).

use crate::intruder::sqli::{error_signature::ErrorSignature, probe::Probe};

/// One database's SQL injection probes and error signatures.
#[derive(Debug, Clone)]
pub struct Dbms {
    pub id: String,
    pub title: String,
    pub probes: Vec<Probe>,
    pub signatures: Vec<ErrorSignature>,
}
