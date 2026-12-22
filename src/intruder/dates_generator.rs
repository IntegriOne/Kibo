//! Date range payload generator (from `intruder.DatesGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use chrono::{Days, Months, NaiveDate};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DateStepUnit {
    #[default]
    Days,
    Weeks,
    Months,
    Years,
}
impl DateStepUnit {
    pub const ALL: [Self; 4] = [Self::Days, Self::Weeks, Self::Months, Self::Years];

    pub fn label(self) -> &'static str {
        match self {
            Self::Days => "Days",
            Self::Weeks => "Weeks",
            Self::Months => "Months",
            Self::Years => "Years",
        }
    }
}

/// Generates formatted date strings stepped between `from` and `to`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatesGenerator {
    pub from: String,
    pub to: String,
    pub step_text: String,
    pub unit: DateStepUnit,
    pub pattern: String,
}

impl Default for DatesGenerator {
    fn default() -> Self {
        Self {
            from: "2020-01-01".to_string(),
            to: "2020-12-31".to_string(),
            step_text: "1".to_string(),
            unit: DateStepUnit::Days,
            pattern: "yyyy-MM-dd".to_string(),
        }
    }
}

impl DatesGenerator {
    fn parse_date(s: &str) -> Option<NaiveDate> {
        NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok()
    }

    fn step_val(&self) -> u32 {
        self.step_text.trim().parse::<u32>().unwrap_or(1).max(1)
    }

    fn advance(d: NaiveDate, step: u32, unit: DateStepUnit) -> Option<NaiveDate> {
        match unit {
            DateStepUnit::Days => d.checked_add_days(Days::new(u64::from(step))),
            DateStepUnit::Weeks => d.checked_add_days(Days::new(u64::from(step) * 7)),
            DateStepUnit::Months => d.checked_add_months(Months::new(step)),
            DateStepUnit::Years => d.checked_add_months(Months::new(step.saturating_mul(12))),
        }
    }

    fn chrono_pattern(&self) -> String {
        let p = self.pattern.trim();
        if p.is_empty() || p == "yyyy-MM-dd" {
            return "%Y-%m-%d".to_string();
        }
        if p.contains('%') {
            return p.to_string();
        }
        translate_rust_date_pattern(p)
    }
}

fn translate_rust_date_pattern(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            i += 1;
            if i < chars.len() && chars[i] == '\'' {
                out.push('\'');
                i += 1;
                continue;
            }
            while i < chars.len() {
                if chars[i] == '\'' {
                    i += 1;
                    if i < chars.len() && chars[i] == '\'' {
                        out.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    if chars[i] == '%' {
                        out.push_str("%%");
                    } else {
                        out.push(chars[i]);
                    }
                    i += 1;
                }
            }
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i] == ch {
            i += 1;
        }
        let run = i - start;
        match (ch, run) {
            ('y', 4..) => out.push_str("%Y"),
            ('y', 2) => out.push_str("%y"),
            ('y', _) => out.push_str("%Y"),
            ('M', 4..) => out.push_str("%B"),
            ('M', 3) => out.push_str("%b"),
            ('M', 2) => out.push_str("%m"),
            ('M', 1) => out.push_str("%-m"),
            ('d', 2..) => out.push_str("%d"),
            ('d', 1) => out.push_str("%-d"),
            ('E', 4..) => out.push_str("%A"),
            ('E', _) => out.push_str("%a"),
            ('D', _) => out.push_str("%j"),
            _ => {
                for _ in 0..run {
                    if ch == '%' {
                        out.push_str("%%");
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
    }
    out
}

impl PayloadGenerator for DatesGenerator {
    fn label(&self) -> &'static str {
        "dates"
    }

    fn count(&self) -> Option<usize> {
        let (Some(f), Some(t)) = (Self::parse_date(&self.from), Self::parse_date(&self.to)) else {
            return Some(0);
        };
        if f > t {
            return Some(0);
        }
        let step = self.step_val();
        let mut n = 0usize;
        let mut cur = Some(f);
        while let Some(d) = cur {
            if d > t || n >= CAP {
                break;
            }
            n += 1;
            cur = Self::advance(d, step, self.unit);
        }
        Some(n)
    }

    fn generate(&self) -> Vec<String> {
        let (Some(f), Some(t)) = (Self::parse_date(&self.from), Self::parse_date(&self.to)) else {
            return Vec::new();
        };
        if f > t {
            return Vec::new();
        }
        let fmt = self.chrono_pattern();
        let step = self.step_val();
        let mut out = Vec::new();
        let mut cur = Some(f);
        while let Some(d) = cur {
            if d > t || out.len() >= CAP {
                break;
            }
            let mut formatted = String::new();
            if std::fmt::Write::write_fmt(&mut formatted, format_args!("{}", d.format(&fmt)))
                .is_err()
            {
                formatted.clear();
                let _ = std::fmt::Write::write_fmt(
                    &mut formatted,
                    format_args!("{}", d.format("%Y-%m-%d")),
                );
            }
            out.push(formatted);
            cur = Self::advance(d, step, self.unit);
        }
        out
    }
}
