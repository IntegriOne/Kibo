#[derive(Default)]
pub(super) struct CachePolicy {
    public: bool,
    shared_freshness: Option<bool>,
    restricted: bool,
    ambiguous: bool,
}

impl CachePolicy {
    pub(super) fn observe(&mut self, value: &str) {
        let mut start = 0;
        let mut quoted = false;
        let mut escaped = false;
        for (i, b) in value.bytes().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' if quoted => escaped = true,
                b'"' => quoted = !quoted,
                b',' if !quoted => {
                    self.directive(&value[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        if quoted {
            self.ambiguous = true;
        } else {
            self.directive(&value[start..]);
        }
    }

    pub(super) fn explicitly_shared(&self) -> bool {
        !self.restricted && !self.ambiguous && (self.public || self.shared_freshness == Some(true))
    }

    fn directive(&mut self, directive: &str) {
        let directive = directive.trim();
        if directive.is_empty() {
            return;
        }
        let (name, argument) = directive
            .split_once('=')
            .map_or((directive, None), |(name, arg)| {
                (name.trim(), Some(arg.trim()))
            });
        if !super::is_token(name) {
            self.ambiguous = true;
        } else if name.eq_ignore_ascii_case("private") || name.eq_ignore_ascii_case("no-store") {
            // Treat qualified private conservatively: it may exclude the cookie field.
            self.restricted = true;
        } else if name.eq_ignore_ascii_case("public") {
            self.public |= argument.is_none();
        } else if name.eq_ignore_ascii_case("s-maxage") {
            let positive = argument
                .filter(|arg| !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_digit()))
                .map(|arg| arg.bytes().any(|b| b != b'0'));
            self.ambiguous |= self.shared_freshness.is_some() || positive.is_none();
            self.shared_freshness = positive;
        }
    }
}
