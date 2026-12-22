//! Classification labels and ordered references from core.Classifications.
use super::issue::Issue;
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub label: String,
    pub link: String,
}

pub fn cwe_name(id: i32) -> &'static str {
    match id {
        16 => "Configuration",
        20 => "Improper Input Validation",
        22 => "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        78 => {
            "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
        }
        79 => {
            "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
        }
        89 => {
            "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
        }
        90 => {
            "Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')"
        }
        91 => "XML Injection (aka Blind XPath Injection)",
        93 => "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
        94 => "Improper Control of Generation of Code ('Code Injection')",
        97 => "Improper Neutralization of Server-Side Includes (SSI) Within a Web Page",
        98 => {
            "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')"
        }
        113 => {
            "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')"
        }
        116 => "Improper Encoding or Escaping of Output",
        119 => "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        120 => "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
        134 => "Use of Externally-Controlled Format String",
        190 => "Integer Overflow or Wraparound",
        200 => "Exposure of Sensitive Information to an Unauthorized Actor",
        201 => "Insertion of Sensitive Information Into Sent Data",
        205 => "Observable Behavioral Discrepancy",
        209 => "Generation of Error Message Containing Sensitive Information",
        215 => "Insertion of Sensitive Information Into Debugging Code",
        264 => "Permissions, Privileges, and Access Controls",
        284 => "Improper Access Control",
        285 => "Improper Authorization",
        287 => "Improper Authentication",
        295 => "Improper Certificate Validation",
        311 => "Missing Encryption of Sensitive Data",
        312 => "Cleartext Storage of Sensitive Information",
        315 => "Cleartext Storage of Sensitive Information in a Cookie",
        319 => "Cleartext Transmission of Sensitive Information",
        326 => "Inadequate Encryption Strength",
        327 => "Use of a Broken or Risky Cryptographic Algorithm",
        330 => "Use of Insufficiently Random Values",
        345 => "Insufficient Verification of Data Authenticity",
        346 => "Origin Validation Error",
        352 => "Cross-Site Request Forgery (CSRF)",
        359 => "Exposure of Private Personal Information to an Unauthorized Actor",
        384 => "Session Fixation",
        388 => "Error Handling",
        400 => "Uncontrolled Resource Consumption",
        425 => "Direct Request ('Forced Browsing')",
        434 => "Unrestricted Upload of File with Dangerous Type",
        436 => "Interpretation Conflict",
        444 => "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
        472 => "External Control of Assumed-Immutable Web Parameter",
        497 => "Exposure of Sensitive System Information to an Unauthorized Control Sphere",
        502 => "Deserialization of Untrusted Data",
        523 => "Unprotected Transport of Credentials",
        524 => "Use of Cache Containing Sensitive Information",
        525 => "Use of Web Browser Cache Containing Sensitive Information",
        530 => "Exposure of Backup File to an Unauthorized Control Sphere",
        538 => "Insertion of Sensitive Information into Externally-Accessible File or Directory",
        540 => "Inclusion of Sensitive Information in Source Code",
        541 => "Inclusion of Sensitive Information in an Include File",
        548 => "Exposure of Information Through Directory Listing",
        565 => "Reliance on Cookies without Validation and Integrity Checking",
        598 => "Use of GET Request Method With Sensitive Query Strings",
        601 => "URL Redirection to Untrusted Site ('Open Redirect')",
        611 => "Improper Restriction of XML External Entity Reference",
        613 => "Insufficient Session Expiration",
        614 => "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        615 => "Inclusion of Sensitive Information in Source Code Comments",
        639 => "Authorization Bypass Through User-Controlled Key",
        642 => "External Control of Critical State Data",
        643 => "Improper Neutralization of Data within XPath Expressions ('XPath Injection')",
        644 => "Improper Neutralization of HTTP Headers for Scripting Syntax",
        693 => "Protection Mechanism Failure",
        776 => {
            "Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')"
        }
        829 => "Inclusion of Functionality from Untrusted Control Sphere",
        917 => {
            "Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression Language Injection')"
        }
        918 => "Server-Side Request Forgery (SSRF)",
        933 => "OWASP Top Ten 2013 Category A5 - Security Misconfiguration",
        942 => "Permissive Cross-domain Policy with Untrusted Domains",
        943 => "Improper Neutralization of Special Elements in Data Query Logic",
        1004 => "Sensitive Cookie Without 'HttpOnly' Flag",
        1021 => "Improper Restriction of Rendered UI Layers or Frames",
        1022 => "Use of Web Link to Untrusted Target with window.opener Access",
        1104 => "Use of Unmaintained Third Party Components",
        1275 => "Sensitive Cookie with Improper SameSite Attribute",
        1336 => "Improper Neutralization of Special Elements Used in a Template Engine",
        1395 => "Dependency on Vulnerable Third-Party Component",
        _ => "",
    }
}

const TOP_10: [(&str, &str, &str); 10] = [
    (
        "OWASP_2021_A01",
        "OWASP Top 10 A01:2021 Broken Access Control",
        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    ),
    (
        "OWASP_2021_A02",
        "OWASP Top 10 A02:2021 Cryptographic Failures",
        "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    ),
    (
        "OWASP_2021_A03",
        "OWASP Top 10 A03:2021 Injection",
        "https://owasp.org/Top10/A03_2021-Injection/",
    ),
    (
        "OWASP_2021_A04",
        "OWASP Top 10 A04:2021 Insecure Design",
        "https://owasp.org/Top10/A04_2021-Insecure_Design/",
    ),
    (
        "OWASP_2021_A05",
        "OWASP Top 10 A05:2021 Security Misconfiguration",
        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    ),
    (
        "OWASP_2021_A06",
        "OWASP Top 10 A06:2021 Vulnerable and Outdated Components",
        "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    ),
    (
        "OWASP_2021_A07",
        "OWASP Top 10 A07:2021 Identification and Authentication Failures",
        "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    ),
    (
        "OWASP_2021_A08",
        "OWASP Top 10 A08:2021 Software and Data Integrity Failures",
        "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    ),
    (
        "OWASP_2021_A09",
        "OWASP Top 10 A09:2021 Security Logging and Monitoring Failures",
        "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
    ),
    (
        "OWASP_2021_A10",
        "OWASP Top 10 A10:2021 Server-Side Request Forgery (SSRF)",
        "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
    ),
];

pub fn of(issue: &Issue) -> Vec<Entry> {
    let mut entries = Vec::new();
    let id = issue.details().cwe;
    if id > 0 {
        let name = cwe_name(id);
        let label = if name.is_empty() {
            format!("CWE-{id}")
        } else {
            format!("CWE-{id}: {name}")
        };
        entries.push(Entry {
            label,
            link: format!("https://cwe.mitre.org/data/definitions/{id}.html"),
        });
    }
    let tags: Vec<_> = issue
        .details()
        .tags
        .iter()
        .map(|t| t.to_ascii_uppercase())
        .collect();
    for (key, label, link) in TOP_10 {
        if tags.iter().any(|t| t.contains(key)) {
            entries.push(Entry {
                label: label.into(),
                link: link.into(),
            });
        }
    }
    entries
}

pub fn references(issue: &Issue) -> Vec<&str> {
    let mut seen = HashSet::new();
    issue
        .details()
        .references
        .split(['\r', '\n', '\x0B', '\x0C', '\u{85}', '\u{2028}', '\u{2029}'])
        .map(|s| s.trim_matches(|c: char| c <= ' '))
        .filter(|&line| !line.is_empty() && seen.insert(line))
        .collect()
}
