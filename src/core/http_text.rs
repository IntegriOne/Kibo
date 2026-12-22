pub(crate) fn response_parts(response: &str) -> (&str, &str) {
    let crlf = response
        .split_once('\n')
        .is_some_and(|(line, _)| line.ends_with('\r'));
    let separator = if crlf { "\r\n\r\n" } else { "\n\n" };
    let (head, body) = response.split_once(separator).unwrap_or((response, ""));
    let headers = head.split_once('\n').map_or("", |(_, headers)| headers);
    (headers, body)
}
