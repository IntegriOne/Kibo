use kibo::{
    Entry, Project,
    engagement::{Kind, find_references, inspect_scope},
};
use serde_json::json;

fn response(url: &str, mime: &str, body: &str) -> Entry {
    let har = json!({"log":{"entries":[{"request":{"method":"GET","url":url},"response":{"status":200,"headers":[{"name":"Content-Type","value":mime}],"content":{"text":body}}}]}});
    Project::from_har(&serde_json::to_vec(&har).unwrap())
        .unwrap()
        .entries
        .remove(0)
}

#[test]
fn inspects_comments_and_scripts_only_in_the_selected_subtree() {
    let entries = [
        response(
            "https://example.invalid/docs",
            "text/html",
            "<!-- old capture -->",
        ),
        response(
            "https://example.invalid/docs-old",
            "text/html",
            "<!-- outside scope -->",
        ),
        response(
            "https://example.invalid:9443/docs",
            "text/html",
            "<!-- outside origin -->",
        ),
        response(
            "https://example.invalid/docs",
            "Text/HTML; charset=utf-8",
            r#"<!-- page note <script src="not-an-element.js"></script> --><script src="/other.js?a=1&amp;b=2"></script><script>const a = "https://example.invalid/path";
const b = "<!-- ignored -->"; // in source
/* block note */</script>"#,
        ),
        response(
            "https://example.invalid/docs/script.js",
            "application/javascript",
            "// standalone\nconst x = 1;",
        ),
        response(
            "https://example.invalid/docs/skip",
            "application/json",
            "<!-- not html -->",
        ),
    ];
    let inspection = inspect_scope(&entries, 0).unwrap();
    assert_eq!(inspection.inspected, 2);
    assert_eq!(inspection.hits.len(), 7);
    let has = |kind, text: &str| {
        inspection
            .hits
            .iter()
            .any(|hit| hit.kind == kind && hit.text == text)
    };
    assert!(has(Kind::ScriptReference, "/other.js?a=1&b=2"));
    assert!(has(Kind::ScriptComment, "standalone"));
    assert!(has(Kind::ScriptComment, "in source"));
    assert!(has(Kind::ScriptComment, "block note"));
    assert!(
        inspection
            .hits
            .iter()
            .all(|hit| [3, 4].contains(&hit.entry))
    );
}

#[test]
fn bounds_results_and_preserves_utf8_in_previews() {
    let long = format!(
        "<!--{}-->{}",
        "é".repeat(5000),
        "<!-- another -->".repeat(520)
    );
    let entries = [response("https://example.invalid/", "text/html", &long)];
    let inspection = inspect_scope(&entries, 0).unwrap();
    assert!(inspection.limited);
    assert_eq!(inspection.hits.len(), 512);
    let first = &inspection.hits[0];
    assert!(first.truncated);
    assert_eq!(first.text.len(), 8192);
    assert!(first.text.chars().all(|c| c == 'é'));
}

#[test]
fn finds_saved_html_references_by_origin_and_exact_path() {
    let entries = [
        response(
            "https://target.invalid:8443/docs/help?edition=2",
            "text/html",
            r#"<a href="/docs/help?edition=3">self</a>"#,
        ),
        response(
            "https://target.invalid:8443/docs/index.html",
            "text/html",
            r#"
            <a href="help?edition=1&amp;mode=full#intro">relative</a>
            <a href="help?edition=1&amp;mode=full#intro">duplicate</a>
            <iframe src="/docs/helper"></iframe>"#,
        ),
        response(
            "https://other.invalid/from.html",
            "text/html",
            r#"
            <base href="https://target.invalid:8443/docs/"><base href="https://other.invalid/">
            <form action="help"></form>
            <img src="//target.invalid:8443/docs/help#preview">"#,
        ),
        response(
            "https://other.invalid/no.html",
            "text/html",
            r#"
            <a href="https://target.invalid/docs/help">wrong port</a>
            <a href="http://target.invalid:8443/docs/help">wrong scheme</a>
            <a href="https://target.invalid:8443/docs/help/extra">different path</a>
            <span data-href="https://target.invalid:8443/docs/help">not a link</span>
            <!-- <a href="https://target.invalid:8443/docs/help">comment</a> -->
            <script>const s = '<a href="https://target.invalid:8443/docs/help">script</a>';</script>"#,
        ),
        response(
            "https://other.invalid/literal.js",
            "text/javascript",
            "const url = 'https://target.invalid:8443/docs/help';",
        ),
    ];
    let result = find_references(&entries, 0).unwrap();
    assert_eq!(result.inspected, 3);
    assert_eq!(result.hits.len(), 3);
    assert!(
        result
            .hits
            .iter()
            .all(|hit| hit.kind == Kind::PageReference)
    );
    assert!(
        result
            .hits
            .iter()
            .any(|hit| hit.entry == 1 && hit.text.ends_with("help?edition=1&mode=full#intro"))
    );
    assert!(
        result
            .hits
            .iter()
            .any(|hit| hit.entry == 2 && hit.text == "<form>  action = help")
    );
    assert!(result.hits.iter().any(|hit| {
        hit.entry == 2
            && hit
                .text
                .ends_with("//target.invalid:8443/docs/help#preview")
    }));
}
