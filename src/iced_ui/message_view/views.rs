//! Legacy InterfacePages has independent request and response view lists.
use super::Mode;
use serde::{Deserialize, Serialize};

const REQUEST: [Mode; 8] = [
    Mode::Pretty,
    Mode::Raw,
    Mode::Hex,
    Mode::Headers,
    Mode::Query,
    Mode::Body,
    Mode::Cookies,
    Mode::Attributes,
];
const RESPONSE: [Mode; 5] = [
    Mode::Pretty,
    Mode::Raw,
    Mode::Hex,
    Mode::Render,
    Mode::Headers,
];

impl Mode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pretty => "Pretty",
            Self::Raw => "Raw",
            Self::Hex => "Hex",
            Self::Render => "Render",
            Self::Headers => "Headers",
            Self::Query => "Query params",
            Self::Body => "Body params",
            Self::Cookies => "Cookies",
            Self::Attributes => "Attributes",
        }
    }

    pub(crate) fn table(self) -> bool {
        matches!(
            self,
            Self::Headers | Self::Query | Self::Body | Self::Cookies | Self::Attributes
        )
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct EditorViews {
    order: Vec<Mode>,
    visible: Vec<Mode>,
    wrapped: Vec<Mode>,
}

impl Default for EditorViews {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            visible: vec![Mode::Pretty, Mode::Raw, Mode::Hex, Mode::Render],
            wrapped: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ViewChange {
    Show(Mode, bool),
    Wrap(Mode, bool),
    Move(Mode, bool),
    Reset,
}

impl EditorViews {
    pub(crate) fn restore_order(&mut self, response: bool, names: &str) {
        // The original editor appends missing views in factory order, even when importing
        // over a layout that was previously rearranged.
        self.order.clear();
        let defaults = self.ordered(response);
        for name in names.split('|') {
            if let Some(&mode) = defaults.iter().find(|mode| mode.label() == name)
                && !self.order.contains(&mode)
            {
                self.order.push(mode);
            }
        }
    }

    pub(crate) fn ordered(&self, response: bool) -> Vec<Mode> {
        let defaults = if response {
            &RESPONSE[..]
        } else {
            &REQUEST[..]
        };
        let mut order = Vec::with_capacity(defaults.len());
        for &mode in self.order.iter().chain(defaults) {
            if defaults.contains(&mode) && !order.contains(&mode) {
                order.push(mode);
            }
        }
        order
    }

    pub(crate) fn shown(&self, mode: Mode) -> bool {
        mode == Mode::Raw || self.visible.contains(&mode)
    }

    pub(crate) fn enabled(&self, response: bool, tables: bool) -> Vec<Mode> {
        let mut modes = self.ordered(response);
        modes.retain(|&mode| self.shown(mode) && (tables || !mode.table()));
        modes
    }

    pub(crate) fn wraps(&self, mode: Mode) -> bool {
        self.wrapped.contains(&mode)
    }

    pub(crate) fn change(&mut self, response: bool, change: ViewChange) {
        fn set(list: &mut Vec<Mode>, mode: Mode, on: bool) {
            list.retain(|item| *item != mode);
            if on {
                list.push(mode);
            }
        }
        match change {
            ViewChange::Show(mode, on) if mode != Mode::Raw => set(&mut self.visible, mode, on),
            ViewChange::Wrap(mode, on) if mode.table() => set(&mut self.wrapped, mode, on),
            ViewChange::Move(mode, up) => {
                let mut order = self.ordered(response);
                if let Some(at) = order.iter().position(|m| *m == mode)
                    && let Some(to) = at.checked_add_signed(if up { -1 } else { 1 })
                    && to < order.len()
                {
                    order.swap(at, to);
                    self.order = order;
                }
            }
            ViewChange::Reset => *self = Self::default(),
            _ => {}
        }
    }
}
