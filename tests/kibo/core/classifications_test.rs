//! Source port of core.ClassificationsTest.
use kibo::core::{
    classifications::{of, references},
    issue::{Issue, Severity},
};

#[test]
fn classification_titles_and_unique_references() {
    let mut d = Issue::builder("Cross Site Scripting (Reflected)");
    d.cwe = 79;
    d.tags = vec!["OWASP_2021_A03".into(), "WSTG-v42-INPV-01".into()];
    d.references = "https://example.org/a\nhttps://example.org/a\n\nhttps://example.org/b".into();
    let finding = d.build();
    let entries = of(&finding);
    assert_eq!(entries.len(), 2);
    assert!(
        entries[0]
            .label
            .starts_with("CWE-79: Improper Neutralization of Input")
    );
    assert_eq!(
        entries[0].link,
        "https://cwe.mitre.org/data/definitions/79.html"
    );
    assert_eq!(entries[1].label, "OWASP Top 10 A03:2021 Injection");
    assert_eq!(
        references(&finding),
        ["https://example.org/a", "https://example.org/b"]
    );
}
#[test]
fn unknown_cwe_keeps_its_number() {
    let mut d = Issue::builder("x");
    d.cwe = 99999;
    assert_eq!(of(&d.build())[0].label, "CWE-99999");
    assert!(of(&Issue::builder("x").build()).is_empty());
}
#[test]
fn false_positive_preserves_original_severity() {
    let mut d = Issue::builder("x");
    d.severity = Severity::High;
    let mut finding = d.build();
    assert_eq!(finding.severity_label(), "High");
    finding.false_positive = true;
    assert_eq!(finding.severity_label(), "False positive");
    assert_eq!(finding.details().severity, Severity::High);
    assert!(finding.attack.is_empty());
}
