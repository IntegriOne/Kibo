use kibo::analysis::{Mode, compare, statistics};

#[test]
fn distinguishes_equal_insert_delete_and_utf8_bytes() {
    assert!(compare("same", "same", Mode::Lines).unwrap().is_empty());
    let words = compare("red cat", "blue cat", Mode::Words).unwrap();
    assert!(words.contains("- red"));
    assert!(words.contains("+ blue"));
    let bytes = compare("é", "e", Mode::Bytes).unwrap();
    assert!(bytes.contains("c3 a9"));
}

#[test]
fn entropy_is_per_position_and_excludes_blank_lines() {
    let stats = statistics("ax\nay\n\nax\nay\n").unwrap();
    assert_eq!((stats.count, stats.unique), (4, 2));
    assert_eq!(stats.bits, [0.0, 1.0]);
    assert!(statistics("\n").is_err());
}
