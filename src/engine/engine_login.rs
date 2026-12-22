//! Offline interpretation of archived login outcomes from EngineLogin.
use super::login_flow::asks_for_password;

pub const CONTEXT: &str = "Kibo login";

/// Only non-secret observations are needed to render the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub submitted: bool,
    pub status: u16,
    pub password_form: Option<bool>,
    pub session_observed: bool,
}

impl Observation {
    pub fn from_saved_page(
        method: &str,
        body_length: usize,
        status: u16,
        html: &str,
        session_observed: bool,
    ) -> Self {
        Self {
            submitted: method != "GET" && body_length > 0,
            status,
            password_form: (status == 200 && html.contains('<')).then(|| asks_for_password(html)),
            session_observed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NoRequests,
    NoSubmission,
    FormReturned,
    NoSession,
    SessionObserved,
}

impl Outcome {
    pub fn detail(self) -> &'static str {
        match self {
            Self::NoRequests => "No requests were recorded.",
            Self::NoSubmission => "The recording contains no form submission.",
            Self::FormReturned => "The login form was displayed again.",
            Self::NoSession => "The recording contains no indication of a session.",
            Self::SessionObserved => "A session was recorded.",
        }
    }
}

/// A session observation is historical evidence, not proof of a current login.
pub fn judge(seen: &[Observation]) -> Outcome {
    if seen.is_empty() {
        return Outcome::NoRequests;
    }
    let Some(sent) = seen.iter().rposition(|row| row.submitted) else {
        return Outcome::NoSubmission;
    };
    if seen[sent + 1..].iter().any(|row| row.session_observed) {
        return Outcome::SessionObserved;
    }
    let form = seen[sent..]
        .iter()
        .rev()
        .filter(|row| row.status == 200)
        .find_map(|row| row.password_form);
    if form == Some(true) {
        Outcome::FormReturned
    } else {
        Outcome::NoSession
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_login_judges_incomplete_history_returned_form_and_observed_session() {
        assert_eq!(judge(&[]), Outcome::NoRequests);
        let get_only = Observation::from_saved_page("GET", 0, 200, "<form></form>", false);
        assert_eq!(judge(&[get_only]), Outcome::NoSubmission);

        let post_login = Observation::from_saved_page(
            "POST",
            24,
            200,
            "<form><input type=\"password\"></form>",
            false,
        );
        assert_eq!(judge(&[post_login]), Outcome::FormReturned);

        let after_ok = Observation::from_saved_page("GET", 0, 200, "<h1>Welcome</h1>", true);
        assert_eq!(judge(&[post_login, after_ok]), Outcome::SessionObserved);
    }
}
