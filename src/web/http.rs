//! A small HTTP/1.1 client that forgives broken servers and lets us pick any `Host` header.

use crate::net::{Conn, QUIET, Target, connect_verified, within};
use std::borrow::Cow;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

pub const USER_AGENT: &str = concat!("Mozilla/5.0 (compatible; sploitscout/", env!("CARGO_PKG_VERSION"), ")");
/// Enough for any page worth fingerprinting.
pub const MAX_BODY: usize = 1024 * 1024;
/// Longer than the headers of any honest server, and more than it has.
const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct Response {
    /// 0 when the server answered with something that is not HTTP/1.x.
    pub status: u16,
    /// In the order they were sent, names as written by the server.
    pub headers: Vec<(String, String)>,
    /// Decoded (chunked encoding removed), at most [`MAX_BODY`] bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// First header with this name, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// Contents of `<title>`, tidied up. Empty titles count as none, and nobody needs a book.
    pub fn title(&self) -> Option<String> {
        let text = self.text();
        // ASCII lower-casing keeps every byte offset valid for the original text.
        let lower = text.to_ascii_lowercase();
        let open = lower.find("<title")?;
        let start = open + lower[open..].find('>')? + 1;
        let end = start + lower[start..].find("</title")?;
        let title: String = text[start..end].chars().take(1000).collect();
        let title = unescape(&title).split_whitespace().collect::<Vec<_>>().join(" ");
        (!title.is_empty()).then_some(title)
    }

    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308) && self.header("location").is_some()
    }
}

/// Decode the handful of HTML entities that show up in titles.
pub fn unescape(text: &str) -> String {
    const NAMED: [(&str, &str); 12] = [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&#039;", "'"),
        ("&apos;", "'"),
        ("&nbsp;", " "),
        ("&raquo;", "»"),
        ("&laquo;", "«"),
        ("&ndash;", "–"),
        ("&#8211;", "–"),
        ("&amp;", "&"),
    ];
    let mut out = text.to_string();
    for (from, to) in NAMED {
        if out.contains(from) {
            out = out.replace(from, to);
        }
    }
    out
}

/// A request in the making: `Request::get("/robots.txt").host("site.htb")`.
#[derive(Debug, Clone)]
pub struct Request {
    method: &'static str,
    path: String,
    host: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    pub fn get(path: impl Into<String>) -> Self {
        Request { method: "GET", path: path.into(), host: None, headers: vec![], body: vec![] }
    }

    pub fn post(path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Request { method: "POST", body: body.into(), ..Request::get(path) }
    }

    /// Override the `Host` header (default: the target's name, or its IP).
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn encode(&self, default_host: &str) -> Vec<u8> {
        let host = self.host.as_deref().unwrap_or(default_host);
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n",
            self.method,
            encode_path(&self.path)
        );
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if self.method != "GET" {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }

    /// Send it to a target over plain HTTP or HTTPS.
    pub async fn send(&self, target: &Target, tls: bool) -> io::Result<Response> {
        let mut conn = target.open(tls).await?;
        let default_port = if tls { 443 } else { 80 };
        let mut host = target.name.clone().unwrap_or_else(|| target.url_host());
        if target.port != default_port {
            host = format!("{host}:{}", target.port);
        }
        self.exchange(&mut conn, &host, target.timeout).await
    }

    /// Send it to a public HTTPS site, checking its certificate.
    pub async fn send_public(
        &self,
        host: &str,
        port: u16,
        limit: Duration,
        max: usize,
    ) -> io::Result<Response> {
        let mut conn = connect_verified(host, port, limit).await?;
        within(limit, conn.write_all(&self.encode(host))).await?;
        read_response(&mut conn, limit, max).await
    }

    async fn exchange(&self, conn: &mut Conn, host: &str, limit: Duration) -> io::Result<Response> {
        within(limit, conn.write_all(&self.encode(host))).await?;
        read_response(conn, limit * 2, MAX_BODY).await
    }
}

/// Request targets must not contain spaces or control characters.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') && path != "*" {
        out.push('/');
    }
    for b in path.bytes() {
        if b <= b' ' || b >= 0x7f || b == b'#' {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Read one response. `first` is how long to wait for it to start.
pub async fn read_response(conn: &mut Conn, first: Duration, max: usize) -> io::Result<Response> {
    let mut answer = Answer { max, ..Default::default() };
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // Once data flows, a pause longer than this means the server is done but left the line open.
        let wait = if answer.data.is_empty() { first } else { (QUIET * 6).max(first / 4) };
        match timeout(wait, conn.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                if answer.add(&buf[..n]) {
                    break;
                }
            }
            Ok(Err(e)) if answer.data.is_empty() => return Err(e),
            Ok(Err(_)) => break,
        }
    }
    if answer.data.is_empty() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(answer.finish())
}

/// An answer on its way in. However small the pieces are, no part of the body is looked at twice.
#[derive(Default)]
struct Answer {
    max: usize,
    data: Vec<u8>,
    /// Status and headers once they are complete, and where the body starts.
    head: Option<(Response, usize)>,
    chunks: Chunks,
}

impl Answer {
    /// Take in the next piece. True when nothing more will come, or nothing more is wanted.
    fn add(&mut self, piece: &[u8]) -> bool {
        self.data.extend_from_slice(piece);
        if self.head.is_none() {
            self.head = find_body(&self.data).map(|body| parse_head(&self.data, body));
        }
        let Some((res, start)) = &self.head else { return self.data.len() > MAX_HEAD };
        let body = &self.data[*start..];
        let complete = if is_chunked(res) {
            self.chunks.decode(body)
        } else {
            let length = res.header("content-length").and_then(|v| v.trim().parse().ok());
            matches!(res.status, 204 | 304) || length.is_some_and(|length: usize| body.len() >= length)
        };
        complete || body.len() >= self.max
    }

    fn finish(self) -> Response {
        let Answer { max, data, head, chunks } = self;
        let (mut res, start) = head.unwrap_or_else(|| parse_head(&data, data.len()));
        res.body = if is_chunked(&res) { chunks.body } else { data[start..].to_vec() };
        res.body.truncate(max);
        res.body.shrink_to_fit();
        res
    }
}

/// The body starts behind the first empty line.
fn find_body(data: &[u8]) -> Option<usize> {
    let crlf = memchr::memmem::find(data, b"\r\n\r\n").map(|i| i + 4);
    let lf = memchr::memmem::find(data, b"\n\n").map(|i| i + 2);
    crlf.into_iter().chain(lf).min()
}

/// Status and headers from the part before `body`, and where the body really starts: something that
/// is not HTTP has no headers, so all of it is body.
fn parse_head(data: &[u8], body: usize) -> (Response, usize) {
    let text = String::from_utf8_lossy(&data[..body]);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    if !first.starts_with("HTTP/") {
        return (Response::default(), 0);
    }
    let status = first.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let headers = lines.filter_map(|l| l.split_once(':')).take(MAX_HEADERS);
    let headers: Vec<_> = headers.map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    let start = if status == 0 && headers.is_empty() { 0 } else { body };
    (Response { status, headers, body: vec![] }, start)
}

fn is_chunked(res: &Response) -> bool {
    res.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

/// Undoes chunked encoding, and carries on where it stopped when more of the body has arrived.
#[derive(Default)]
struct Chunks {
    body: Vec<u8>,
    /// Everything before this place is decoded.
    at: usize,
    /// Bytes of the current chunk that are still to come.
    missing: usize,
}

impl Chunks {
    /// Decode what is there of the `raw` body. True when the last chunk was seen.
    fn decode(&mut self, raw: &[u8]) -> bool {
        loop {
            let chunk = &raw[self.at..raw.len().min(self.at.saturating_add(self.missing))];
            self.body.extend_from_slice(chunk);
            self.at += chunk.len();
            self.missing -= chunk.len();
            let Some(eol) = memchr::memchr(b'\n', &raw[self.at..]).filter(|_| self.missing == 0) else {
                return false;
            };
            let line = String::from_utf8_lossy(&raw[self.at..self.at + eol]);
            match line.split(';').next().unwrap_or("").trim() {
                // The line break behind a chunk.
                "" => self.at += eol + 1,
                size => match usize::from_str_radix(size, 16) {
                    Ok(0) => return true,
                    Ok(size) => (self.at, self.missing) = (self.at + eol + 1, size),
                    // Not really chunked: keep everything that follows.
                    Err(_) => self.missing = usize::MAX,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read an answer that arrives in pieces of this size. Also says if it was complete.
    fn read(raw: &[u8], piece: usize, max: usize) -> (Response, bool) {
        let mut answer = Answer { max, ..Default::default() };
        let complete = raw.chunks(piece).any(|piece| answer.add(piece));
        (answer.finish(), complete)
    }

    #[test]
    fn parses_headers_title_and_chunks() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\n\r\n\
                    1e\r\n<html><TITLE>\n A &amp; B </Tit\r\n8\r\nle></x>!\r\n0\r\n\r\n";
        for piece in [1, 2, 7, raw.len()] {
            let (r, complete) = read(raw, piece, MAX_BODY);
            assert_eq!((r.status, r.header("SERVER"), complete), (200, Some("nginx"), true));
            assert_eq!(r.text(), "<html><TITLE>\n A &amp; B </Title></x>!", "in pieces of {piece}");
            assert_eq!(r.title().as_deref(), Some("A & B"));
        }
    }

    #[test]
    fn survives_nonsense() {
        let parse = |raw: &[u8]| read(raw, raw.len(), 40);
        assert_eq!(parse(b"SSH-2.0-x\r\n").0.text(), "SSH-2.0-x\r\n");
        assert_eq!(parse(b"HTTP/1.1 abc\n\nx").0.status, 0);
        assert_eq!(parse(&[b'x'; 99]).0.body.len(), 40);
        assert_eq!(parse(b"HTTP/1.1 200\nA:b\n\nbody").0.text(), "body");
        assert_eq!(parse(b"HTTP/1.1 200\nA:b\n").0.header("a"), Some("b"));
        let chunked =
            |body: &str| parse(format!("HTTP/1.1 200\nTransfer-Encoding: chunked\n\n{body}").as_bytes());
        for (body, text, complete) in [
            ("ffffffff\r\nabc", "abc", false),
            ("ffffffffffffffff\r\nabc", "abc", false),
            ("<b>hi\n</b>", "<b>hi\n</b>", false),
            ("1\na2\nbc0\n", "abc", true),
        ] {
            let (res, done) = chunked(body);
            assert_eq!((res.text().as_ref(), done), (text, complete), "{body}");
        }
        assert_eq!(Response { body: b"<title>x".to_vec(), ..Default::default() }.title(), None);
    }

    #[test]
    fn endless_headers_are_cut_off() {
        let endless = b"a: b\n".repeat(400_000);
        let raw = [b"HTTP/1.1 200 OK\n", &endless[..], b"\nbody"].concat();
        let (res, complete) = read(&raw, 16 * 1024, MAX_BODY);
        assert_eq!((res.headers.len(), complete), (MAX_HEADERS, true));
    }

    #[test]
    fn paths_cannot_break_the_request() {
        assert_eq!(encode_path("a b\r\nX: 1"), "/a%20b%0D%0AX:%201");
    }
}
