//! Attack configuration validation dialog state (from `intruder.AttackConfigDialog`).

/// Decision returned by the configuration error dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigDecision {
    Pending,
    IgnoreAndStart,
    GoBack,
}

/// Modal confirmation state when starting an attack with configuration issues.
#[derive(Debug, Clone, Default)]
pub struct AttackConfigDialog {
    pub open: bool,
    pub errors: Vec<String>,
    pub decision: ConfigDecision,
}

impl Default for ConfigDecision {
    fn default() -> Self {
        Self::Pending
    }
}

impl AttackConfigDialog {
    pub fn show(&mut self, errors: Vec<String>) {
        self.errors = errors;
        self.decision = ConfigDecision::Pending;
        self.open = !self.errors.is_empty();
    }
}
