use kibo::{
    Project,
    websocket::{Direction, FrameFilter},
};

#[test]
fn filters_har_frames_by_connection_direction_opcode_and_payload() {
    let project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[
            {"type":"send","opcode":1,"data":"H\u00c9LLO out"},
            {"type":"receive","opcode":2,"data":"SGVsbG8="},
            {"type":"S2C","opcode":1,"data":"H\u00c9LLO in"}]},
        {"request":{"method":"GET","url":"https://other.invalid/chat"},"response":{"status":101},"_webSocketMessages":[
            {"type":"unexpected","opcode":9,"data":"hello control"}]}
    ]}}"#).unwrap();
    let mut filter = FrameFilter::default();
    assert_eq!(
        project.frame_rows(&filter),
        [(1, 0), (0, 2), (0, 1), (0, 0)]
    );
    filter.query = "héllo".into();
    filter.direction = Some(Direction::Incoming);
    filter.opcode = Some(1);
    assert_eq!(project.frame_rows(&filter), [(0, 2)]);
    filter.query = "EXAMPLE.INVALID".into();
    filter.opcode = Some(2);
    assert_eq!(project.frame_rows(&filter), [(0, 1)]);
    filter.exchange = Some(1);
    assert!(project.frame_rows(&filter).is_empty());
    filter.query.clear();
    filter.opcode = Some(9);
    filter.direction = Some(Direction::Other);
    assert_eq!(project.frame_rows(&filter), [(1, 0)]);
    assert_eq!(project.entries[1].frames[0].direction, "unexpected");
}

#[test]
fn maps_saved_websocket_schemes_to_http_scope_without_changing_the_urls() {
    let mut project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"wss://example.invalid:9443/chat"},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"in"}]},
        {"request":{"method":"GET","url":"ws://example.invalid:9443/chat"},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"wrong scheme"}]},
        {"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[{"type":"send","opcode":1,"data":"wrong port"}]}
    ]}}"#).unwrap();
    project
        .scope
        .add("https://example.invalid:9443/chat", false, false)
        .unwrap();
    let filter = FrameFilter {
        in_scope_only: true,
        ..Default::default()
    };
    assert_eq!(project.frame_rows(&filter), [(0, 0)]);
    assert_eq!(project.filter_scoped("", false, true), [0]);
    assert_eq!(project.entries[0].url.scheme(), "wss");
}
