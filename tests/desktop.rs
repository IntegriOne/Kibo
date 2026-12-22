use kibo::{Project, core};

#[path = "../src/ui/advisory.rs"]
pub mod advisory;
#[path = "kibo/ui/advisory_evidence_test.rs"]
mod advisory_evidence_test;
#[path = "kibo/ui/evidence_mark_test.rs"]
mod evidence_mark_test;
#[path = "kibo/ui/issue_badge_test.rs"]
mod issue_badge_test;
#[path = "kibo/ui/issue_burst_test.rs"]
mod issue_burst_test;
#[path = "kibo/dashboard/page_image_test.rs"]
mod page_image_test;
#[path = "../src/ui/untrusted.rs"]
pub mod untrusted;
#[path = "kibo/ui/untrusted_test.rs"]
mod untrusted_test;

const HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"Open Suite","version":"1"},"entries":[
{"startedDateTime":"2026-01-01T00:00:00Z","time":14,"request":{"method":"POST","url":"https://example.invalid:9443/check?q=1","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"text/plain"}],"postData":{"text":"hello"}},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"content":{"text":"result"}}},
{"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":404,"content":{"encoding":"base64","text":"bm90IGZvdW5k"}}}
]}}"#;

#[test]
fn imports_legacy_har_preserving_messages_and_origin() {
    let p = Project::from_har(HAR.as_bytes()).unwrap();
    assert_eq!(p.entries.len(), 2);
    let first = &p.entries[0];
    assert_eq!(first.origin(), "https://example.invalid:9443");
    assert_eq!(
        first.request,
        "POST /check?q=1 HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nhello"
    );
    assert_eq!(first.response, "HTTP/1.1 200 OK\r\n\r\nresult");
    assert!(p.entries[1].response.ends_with("not found"));
    assert!(Project::from_har(b"{}").is_err());
}

#[test]
fn websocket_frames_and_local_drafts_survive_save_without_changing_history() {
    let mut p = Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[{"type":"receive","time":12.5,"opcode":1,"data":"hello"}]}]}}"#).unwrap();
    let original = p.entries[0].request.clone();
    p.drafts.push(original.clone());
    p.drafts[0].push_str("edited");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.osrust");
    p.save(&path).unwrap();
    let reopened = Project::load(&path).unwrap();
    assert_eq!(reopened.entries[0].request, original);
    assert!(reopened.drafts[0].ends_with("edited"));
    assert_eq!(reopened.entries[0].frames[0].data, "hello");
    assert_eq!(reopened.filter("hello", false), vec![0]);
}
