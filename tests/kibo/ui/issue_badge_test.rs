//! Source port of ui.IssueBadgeTest.
use kibo::{
    core::issue::{Confidence, Severity},
    issue_menu::{issue_glyph, issue_glyph_enum},
};

#[test]
fn confidence_decides_badge_glyph_before_severity() {
    assert_eq!(
        issue_glyph_enum(Severity::Low, Confidence::Tentative),
        "?",
        "a suspected finding"
    );
    assert_eq!(
        issue_glyph_enum(Severity::High, Confidence::Tentative),
        "?",
        "confidence decides before severity"
    );
    assert_eq!(
        issue_glyph_enum(Severity::Information, Confidence::Certain),
        "i",
        "an informational finding"
    );
    assert_eq!(
        issue_glyph_enum(Severity::High, Confidence::Certain),
        "!",
        "a confirmed finding"
    );
}

#[test]
fn string_badge_glyph_matches_severity_and_false_positive_rules() {
    assert_eq!(issue_glyph("Low", "Tentative"), "?");
    assert_eq!(issue_glyph("High", "Tentative"), "?");
    assert_eq!(issue_glyph("Low", "Certain"), "!");
    assert_eq!(issue_glyph("Medium", "Firm"), "!");
    assert_eq!(issue_glyph("High", "Certain"), "!");
    assert_eq!(issue_glyph("Information", "Certain"), "i");
    assert_eq!(issue_glyph("False positive", "Firm"), "i");
    assert_eq!(issue_glyph("False positive", "Tentative"), "?");
}
