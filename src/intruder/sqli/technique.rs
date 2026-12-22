//! SQL injection detection technique (from `intruder.sqli.Technique`).

/// How a probe reveals that an input reaches a database query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Technique {
    Error,
    Boolean,
    Time,
}

impl Technique {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "ERROR" => Ok(Self::Error),
            "BOOLEAN" => Ok(Self::Boolean),
            "TIME" => Ok(Self::Time),
            other => Err(format!("unknown technique '{other}'")),
        }
    }
}
