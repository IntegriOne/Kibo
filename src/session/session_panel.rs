//! Local cookie jar view, editor and Settings > Sessions layout from SessionPanel.
use super::{cookie::Cookie, cookie_jar::CookieJar, session_manager};

pub use session_manager::JAR_TOOLS;

pub fn jar_key(tool: &str) -> String {
    session_manager::jar_key(tool)
}

#[derive(Default)]
pub struct SessionPanel {
    open: bool,
    rows: Vec<Cookie>,
    selected: Option<String>,
}
impl SessionPanel {
    pub fn open_cookie_jar(&mut self, jar: &CookieJar) {
        self.open = true;
        self.refresh(jar);
    }
    pub fn refresh(&mut self, jar: &CookieJar) {
        self.rows = jar.all();
        if self.selected_cookie().is_none() {
            self.selected = None;
        }
    }
    fn selected_cookie(&self) -> Option<&Cookie> {
        let key = self.selected.as_deref()?;
        self.rows.iter().find(|row| row.key() == key)
    }
}

/// Keep rejection visible to the user whenever `CookieJar::set` would refuse the normalized entry.
pub fn validation_error(cookie: &Cookie) -> Option<&'static str> {
    let name = cookie.name.trim();
    if name.is_empty() {
        return Some("Enter a name.");
    }
    if name.contains(['=', ';', '\0', '\r', '\n']) {
        return Some("Invalid cookie name.");
    }
    if cookie.value.contains([';', '\0', '\r', '\n']) {
        return Some("Invalid cookie value.");
    }
    if cookie.domain.contains(['\0', '\r', '\n']) || cookie.path.contains(['\0', '\r', '\n']) {
        return Some("Invalid domain or path.");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_panel_jar_key_matches_session_manager_and_validates_cookies() {
        assert_eq!(jar_key("proxy"), "sessions.jar.proxy");
        assert_eq!(jar_key("scanner"), session_manager::jar_key("scanner"));

        let mut c = Cookie::default();
        assert!(validation_error(&c).is_some());
        c.name = "sid".into();
        c.value = "abc".into();
        assert!(validation_error(&c).is_none());
        c.name = "bad=name".into();
        assert!(validation_error(&c).is_some());
    }
}
