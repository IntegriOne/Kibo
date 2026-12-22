//! Sample catalogue from script.Samples. Keep editor templates
//! alongside their Rust implementations so local actions need no JVM.
use super::{
    api::{
        http_request_response::HttpRequestResponse,
        issue::{Issue, Severity},
        utilities::Utilities,
    },
    check_fn::CheckFn,
    custom_action_fn::CustomActionFn,
};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    LogStatus,
    CopyBody,
    SetHeader,
    SignExample,
}

pub const CUSTOM_ACTIONS: [(&str, &str, Action); 4] = [
    (
        "Log status code",
        r#"// void action(HttpRequestResponse requestResponse, Utilities utilities)
// Shows the status code of the response.
if (requestResponse.hasResponse()) utilities.log("Status: " + requestResponse.response().statusCode());
else utilities.log("No response yet");
"#,
        Action::LogStatus,
    ),
    (
        "Copy response body",
        r#"// void action(HttpRequestResponse requestResponse, Utilities utilities)
// Puts the response body on the clipboard.
if (requestResponse.hasResponse()) {
    utilities.clipboard(requestResponse.response().bodyText());
    utilities.log("Copied " + requestResponse.response().body().length + " bytes");
} else {
    utilities.log("No response yet");
}
"#,
        Action::CopyBody,
    ),
    (
        "Set a header",
        r#"// void action(HttpRequestResponse requestResponse, Utilities utilities)
// Sets X-Custom on the request being edited. Nothing is sent until you send it.
requestResponse.setRequest(requestResponse.request().withHeader("X-Custom", "1"));
"#,
        Action::SetHeader,
    ),
    (
        "Re-sign request (HMAC)",
        r#"// void action(HttpRequestResponse requestResponse, Utilities utilities)
// Local example with a public placeholder key. Do not save real keys in scripts.
byte[] key = utilities.bytes("change-me");
String ts = String.valueOf(System.currentTimeMillis() / 1000);
HttpRequest r = requestResponse.request().withHeader("X-Timestamp", ts);
r = r.withHeader("X-Signature", utilities.hex(utilities.hmacSha256(key, utilities.concat(utilities.bytes(ts), r.body()))));
requestResponse.setRequest(r);
utilities.log("signed at " + ts);
"#,
        Action::SignExample,
    ),
];

impl CustomActionFn for Action {
    fn action(&self, exchange: &mut HttpRequestResponse, tools: &Utilities) -> Result<(), String> {
        if tools.is_cancelled() {
            return Err("interrupted".into());
        }
        match self {
            Self::LogStatus => match exchange.response() {
                Some(response) => tools.log(format!("Status: {}", response.status_code())),
                None => tools.log("No response yet"),
            },
            Self::CopyBody => match exchange.response() {
                Some(response) => {
                    tools.clipboard(&response.body_text());
                    tools.log(format!("Copied {} bytes", response.body().len()));
                }
                None => tools.log("No response yet"),
            },
            Self::SetHeader => {
                exchange.set_request(exchange.request().with_header("X-Custom", "1"))
            }
            Self::SignExample => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_secs()
                    .to_string();
                let request = exchange.request().with_header("X-Timestamp", &ts);
                let bytes = tools.concat(&[ts.as_bytes(), request.body()]);
                let signature = tools.hmac_sha256(b"change-me", &bytes)?;
                exchange.set_request(request.with_header("X-Signature", &tools.hex(&signature)));
                tools.log(format!("signed at {ts}"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct ExposedKeyId;

pub const SCAN_CHECKS: [(&str, &str, ExposedKeyId); 1] = [(
    "Leaked AWS access key",
    r#"// List<Issue> check(HttpRequestResponse base, Utilities utilities)
// Report a possible exposed key ID without copying it into evidence.
if (!base.hasResponse()) return List.of();
if (utilities.find("AKIA[0-9A-Z]{16}", base.response().bodyText()) == null) return List.of();
return List.of(Issue.of("AWS access key in a response", Issue.Severity.HIGH)
        .detail("The response holds what looks like an AWS access key id.")
        .remediation("Remove the key from the response, and rotate it.")
        .evidence("[redacted key ID]"));
"#,
    ExposedKeyId,
)];

impl CheckFn for ExposedKeyId {
    fn check(
        &self,
        exchange: &HttpRequestResponse,
        tools: &Utilities,
    ) -> Result<Vec<Issue>, String> {
        let Some(response) = exchange.response() else {
            return Ok(Vec::new());
        };
        if tools
            .find("AKIA[0-9A-Z]{16}", &response.body_text())?
            .is_none()
        {
            return Ok(Vec::new());
        }
        Ok(vec![
            Issue::new("AWS access key in a response", Severity::High)?
                .with_detail("The response holds what looks like an AWS access key id.")
                .with_remediation("Remove the key from the response, and rotate it.")
                .with_evidence("[redacted key ID]"),
        ])
    }
}
