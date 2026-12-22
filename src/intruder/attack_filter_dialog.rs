//! Edit filters for local result archives without changing the original file.
use super::attack_filter::AttackFilter;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    View,
    Import,
}

pub struct AttackFilterDialog {
    original: AttackFilter,
    draft: AttackFilter,
    mode: Mode,
}
pub enum Decision {
    Open,
    Cancel,
    Apply(AttackFilter),
}

impl AttackFilterDialog {
    pub fn new(mode: Mode, filter: &AttackFilter) -> Self {
        Self {
            original: filter.clone(),
            draft: filter.clone(),
            mode,
        }
    }
    pub fn original(&self) -> &AttackFilter {
        &self.original
    }
    pub fn draft(&self) -> &AttackFilter {
        &self.draft
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_filter_dialog_retains_original_snapshot() {
        let mut initial = AttackFilter::default();
        initial.term = "admin".into();
        let dlg = AttackFilterDialog::new(Mode::View, &initial);
        assert_eq!(dlg.original().term, "admin");
    }
}
