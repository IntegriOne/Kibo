//! Local certificate download page and the Kibo welcome page.

use std::fmt::Write;

const HOME: &str = "https://github.com/open-web-security/open-suite";
const DOCS_URL: &str = "https://github.com/open-web-security/open-suite/tree/main/docs";

fn logo_png() -> &'static str {
    use base64::{Engine, engine::general_purpose::STANDARD};
    static DATA: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| STANDARD.encode(include_bytes!("../../assets/kibo_128.png")));
    &DATA
}

pub(super) fn listener_html(
    origin: &str,
    mode: super::proxy_listener::Cert,
    fingerprint: &str,
    protocol: Option<&'static str>,
) -> String {
    use super::proxy_listener::Cert;
    let logo = logo_png();
    let label = match mode {
        Cert::SelfSigned => "Self-signed server certificate",
        Cert::Custom => "Custom server certificate",
        _ => "Kibo CA certificate",
    };
    let origin = html_escape::encode_text(origin);
    let fingerprint = html_escape::encode_text(fingerprint);
    let check = match protocol {
        Some("HTTP") => "<p>HTTP proxy check passed.</p>",
        Some("HTTPS") => "<p>HTTPS proxy check passed.</p>",
        _ => "",
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:image/png;base64,{logo}">
<title>Kibo · Certificate</title>
</head>
<body>
<h1>Kibo</h1>
<p>Listener <code>{origin}/</code></p>
{check}
<p><a href="/cert/der" download>Download {label} (DER)</a></p>
<p>SHA-256<br><code style="overflow-wrap:anywhere">{fingerprint}</code></p>
</body>
</html>"#
    )
}

pub fn html(port: u16, _ca_pem: &str) -> String {
    let logo = logo_png();
    let mut b = String::with_capacity(8192 + logo.len());
    b.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Kibo</title>\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><style>\
         *{box-sizing:border-box}html,body{margin:0}\
         body{font:16px/1.6 system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c2733;background:#F0F5FC;\
         min-height:100vh;display:flex;flex-direction:column}\
         .hero{position:relative;overflow:hidden;background:#0B0B1E;color:#fff;padding:64px 40px 150px;\
         background-image:radial-gradient(45% 60% at 50% 0%,rgba(38,99,156,.20),transparent 70%)}\
         .hero svg.lines{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}\
         .in{position:relative;max-width:1180px;margin:0 auto;display:flex;gap:32px;align-items:flex-start}\
         .mark{flex:none;width:84px;height:84px;margin-top:14px;border-radius:16px;background:#17172C;border:1px solid rgba(38,99,156,.55);\
         box-shadow:0 0 22px rgba(38,99,156,.35);display:flex;align-items:center;justify-content:center}.mark img{width:100%;height:100%;border-radius:inherit;background:white}\
         h1{font-size:88px;line-height:1.1;margin:0;font-weight:800;letter-spacing:-2.5px;white-space:nowrap}h1 span{color:#26639C}\
         .lead{font-size:28px;line-height:1.4;color:#E6E6EE;max-width:740px;margin:26px 0 0}\
         .note{font:15px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#C9C9D6;margin:22px 0 0}\
         a.btn{display:inline-block;font-weight:700;color:#fff;background:#26639C;text-decoration:none;border-radius:3px}\
         a.btn:hover{background:#1E4F7D}.hero a.btn{font-size:18px;padding:18px 36px;margin-top:36px}\
         .cols{flex:1;display:grid;grid-template-columns:repeat(4,1fr);gap:40px;padding:76px 40px 40px}\
         .cols h2{font-size:21px;margin:0 0 12px;color:#0B0B1E}.cols p{margin:0 0 24px;color:#4A5563;min-height:78px}\
         .cols a.btn{font-size:15px;padding:11px 20px}\
         footer{text-align:center;padding:26px 40px 22px;font-size:13px}footer a{color:#1c2733}footer code{display:block;overflow-wrap:anywhere;margin-top:6px}\
         @media(max-width:1300px){h1{font-size:56px;letter-spacing:-1.5px;white-space:normal}.lead{font-size:22px}.cols{grid-template-columns:repeat(2,1fr)}.cols p{min-height:0}}\
         @media(max-width:640px){.in{flex-direction:column}h1{font-size:44px}.cols{grid-template-columns:1fr}}\
         </style></head><body>",
    );
    let _res = write!(
        b,
        "<div class=\"hero\">\
         <svg class=\"lines\" viewBox=\"0 0 1900 620\" preserveAspectRatio=\"xMidYMid slice\" fill=\"none\" stroke=\"#26639C\" stroke-opacity=\".13\" stroke-width=\"2\">\
         <path d=\"M-40 560 L420 40 L900 40\"/><path d=\"M300 620 L640 250 L1500 250 L1500 620\"/><path d=\"M1180 620 L1620 90 L1960 90\"/><path d=\"M1700 300 L1960 20\"/></svg>\
         <div class=\"in\"><div class=\"mark\"><img src=\"data:image/png;base64,{logo}\" alt=\"Kibo\"></div><div>\
         <h1>Kibo, <span>open source.</span></h1>\
         <p class=\"lead\">A complete toolkit for web security testing, free for everyone: proxy, repeater, intruder, scanner and more in one application.</p>\
         <p class=\"note\">Free to use, study and change.</p>\
         <a class=\"btn\" href=\"{HOME}\">Learn more</a>\
         </div></div></div>"
    );
    b.push_str("<div class=\"cols\">");
    column(
        &mut b,
        "Documentation",
        "Learn what each tool does and how to use it, with the guide that is kept up to date with every release.",
        "Read the documentation",
        DOCS_URL,
    );
    column(
        &mut b,
        "Latest release",
        "Explore releases of the upstream project.",
        "Upstream releases",
        &format!("{HOME}/releases/latest"),
    );
    column(
        &mut b,
        "Report a problem",
        "Found a fault, or missing something you need? Tell us about it and follow its progress.",
        "Open an issue",
        &format!("{HOME}/issues"),
    );
    column(
        &mut b,
        "Source code",
        "View the upstream source code for Kibo.",
        "View the source",
        HOME,
    );
    let _ = write!(
        b,
        "</div><footer>Local listener on port {port} &middot; <a href=\"/cert/download\">Kibo CA certificate</a>"
    );
    b.push_str("</footer></body></html>");
    b
}

fn column(out: &mut String, title: &str, text: &str, button: &str, link: &str) {
    let _res = write!(
        out,
        "<div><h2>{title}</h2><p>{text}</p><a class=\"btn\" href=\"{link}\">{button}</a></div>"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::proxy_listener::Cert;

    #[test]
    fn start_page_matches_rust_structure_and_loads_nothing_externally() {
        let html_doc = html(8085, "x");
        assert!(html_doc.contains("<h1>Kibo, <span>open source.</span></h1>"));
        assert_eq!(html_doc.matches("<h2>").count(), 4);
        assert_eq!(html_doc.matches("class=\"btn\"").count(), 5);
        assert!(html_doc.contains("href=\"/cert/download\""));
        assert!(html_doc.contains("Local listener on port 8085"));
        assert!(!html_doc.contains("8080"));
        assert!(!html_doc.contains("<form"));
        assert!(!html_doc.contains("<input"));
        assert!(!html_doc.contains("<script"));
        assert!(!html_doc.contains("src=\"http"));
        assert!(!html_doc.contains("url(http"));
        assert!(!html_doc.contains("<link"));

        let light = listener_html("http://127.0.0.1:8082", Cert::PerHost, "ABCD", None);
        assert!(light.contains("http://127.0.0.1:8082/"));
        assert!(light.contains("href=\"/cert/der\""));
        assert!(!light.contains("8080"));
        assert!(!light.contains("<form"));
        assert!(!light.contains("<input"));
        assert!(!light.contains("<script"));
        assert!(!light.contains("src=\"http"));
        assert!(!light.contains("url(http"));
    }
}
