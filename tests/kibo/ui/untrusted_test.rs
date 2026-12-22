//! Source port of ui.UntrustedTest.
use crate::untrusted::{Document, markup, text};
use std::{io::ErrorKind, net::TcpListener, time::Duration};

/// Keep a loopback sentinel open during parsing and the delayed-load interval.
fn offline(inspect: impl Fn(&str)) {
    let sentinel = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    sentinel.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", sentinel.local_addr().unwrap());
    inspect(&origin);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(sentinel.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}
#[test]
fn external_titles_remain_literal() {
    offline(|origin| {
        let title = format!("<html><img src='{origin}/title.png'>Legit");
        assert_eq!(text(&title).trim_start(), title);
    });
}
#[test]
fn application_labels_can_opt_in_to_formatting() {
    let bold = markup("<html><b>ours</b></html>");
    assert!(bold.spans().any(|(t, s)| t == "ours" && s.strong));
    let italic = markup("<html><i>ours</i></html>");
    assert!(italic.spans().any(|(t, s)| t == "ours" && s.italic));
}
#[test]
fn guard_tooltips_and_menus() {
    assert_eq!(text("<html><img src=x>"), " <html><img src=x>");
    assert_eq!(text("<HTML>x"), " <HTML>x");
    assert_eq!(text("example.com"), "example.com");
    assert_eq!(Option::<&str>::None.map(text), None);
}
#[test]
fn page_and_advisory_only_paint_the_words() {
    offline(|u| {
        let html = format!(
            r#"<html><head><link rel=stylesheet href='{u}/link.css'><style>@import url({u}/import.css);
          li{{list-style-image:url({u}/liststyle.png)}} p{{background:url({u}/bgshort.png)}}</style></head>
          <body background='{u}/bodybg.png'><img src='{u}/single.png'><img src={u}/unquoted.png>
          <img src="{u}/double.png"><IMG SRC = "{u}/upper.png">
          <div style="background-image:url({u}/css.png)">x</div><p>para</p><ul><li>one</li></ul>
          <table background='{u}/tablebg.png'><tr><td background='{u}/tdbg.png'>c</td></tr></table>
          <form action='{u}/form'><input type=image src='{u}/inputimage.png'><input type=text name=q></form>
          <object classid='javax.swing.JButton' data='{u}/object'></object><iframe src='{u}/iframe.html'></iframe>
          <a href='{u}/link'>l</a></body></html>"#
        );
        let page = Document::parse(&html);
        assert_eq!(
            page.words().split_whitespace().collect::<Vec<_>>(),
            ["x", "para", "one", "c", "l"]
        );
        let mut details = kibo::core::issue::Issue::builder("Stored evidence");
        details.evidence = html;
        use crate::advisory::{Advisory, Layout};
        let advisory = Advisory::new(&details.build(), Layout::Full, Default::default());
        let rendered = advisory.render([0; 3], [240; 3]);
        assert!(rendered.contains("&lt;img"));
        assert!(!rendered.contains("<img"));
    });
}
