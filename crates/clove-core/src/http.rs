use std::io::{self, Read};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;

pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub host: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

impl Request<'_> {
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let clean = |s: &str| !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
        if !clean(self.method) || !clean(self.target) || !clean(self.host) {
            return None;
        }
        if self
            .headers
            .iter()
            .any(|(name, value)| !clean(name) || !clean(value))
        {
            return None;
        }
        let mut out = Vec::new();
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.target.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\n");
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(b"\r\n");
        for (name, value) in self.headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !(self.method == "GET" && self.body.is_empty()) {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        out.extend_from_slice(self.body);
        Some(out)
    }
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    BadResponse(&'static str),
    BadRequest(&'static str),
    BodyTooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "http: {e}"),
            Error::BadResponse(what) => write!(f, "http: malformed response: {what}"),
            Error::BadRequest(what) => write!(f, "http: malformed request: {what}"),
            Error::BodyTooLarge => write!(f, "http: body exceeds the allowed size"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub fn read_response<R: Read>(reader: &mut R, max_body: usize) -> Result<Response, Error> {
    let (head, leftover) = read_head(reader)?;
    let text = std::str::from_utf8(&head).map_err(|_| Error::BadResponse("non-UTF-8 head"))?;
    let mut lines = text.split("\r\n");

    let status_line = lines.next().ok_or(Error::BadResponse("empty response"))?;
    let status = parse_status(status_line)?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(Error::BadResponse("header without a colon"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "content-length" {
            let n = decimal(&value).ok_or(Error::BadResponse("bad content-length"))?;
            if n > max_body {
                return Err(Error::BodyTooLarge);
            }
            if content_length.is_some_and(|seen| seen != n) {
                return Err(Error::BadResponse("conflicting content-length"));
            }
            content_length = Some(n);
        }
        if name == "transfer-encoding"
            && value
                .rsplit(',')
                .next()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
        headers.push((name, value));
    }

    let body = if chunked {
        read_chunked_body(reader, max_body)?
    } else {
        read_body(reader, leftover, content_length, max_body)?
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn read_head<R: Read>(reader: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(Error::BadResponse("header section too large"));
        }
        let n = reader.read(&mut byte)?;
        if n == 0 {
            return Err(Error::BadResponse("connection closed before end of head"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            buf.truncate(buf.len() - 4);
            return Ok((buf, Vec::new()));
        }
    }
}

const MAX_CHUNK_LINE: usize = 1024;

const MAX_TRAILER_BYTES: usize = 8 * 1024;

fn read_line<R: Read>(reader: &mut R, cap: usize) -> Result<Vec<u8>, Error> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if line.len() > cap {
            return Err(Error::BadResponse("line too long"));
        }
        if reader.read(&mut byte)? == 0 {
            return Err(Error::BadResponse("connection closed mid-line"));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
    }
}

fn read_chunked_body<R: Read>(reader: &mut R, max_body: usize) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    loop {
        let line = read_line(reader, MAX_CHUNK_LINE)?;
        let size_text = line.split(|&b| b == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| Error::BadResponse("non-UTF-8 chunk size"))?;
        let size = hex(size_text.trim()).ok_or(Error::BadResponse("bad chunk size"))?;
        if size == 0 {
            break;
        }
        if body.len().saturating_add(size) > max_body {
            return Err(Error::BodyTooLarge);
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..])?;
        if !read_line(reader, MAX_CHUNK_LINE)?.is_empty() {
            return Err(Error::BadResponse("chunk not terminated by CRLF"));
        }
    }
    let mut trailer_bytes = 0usize;
    loop {
        let line = read_line(reader, MAX_CHUNK_LINE)?;
        if line.is_empty() {
            return Ok(body);
        }
        trailer_bytes = trailer_bytes.saturating_add(line.len());
        if trailer_bytes > MAX_TRAILER_BYTES {
            return Err(Error::BadResponse("trailer section too large"));
        }
    }
}

fn read_body<R: Read>(
    reader: &mut R,
    mut body: Vec<u8>,
    content_length: Option<usize>,
    max_body: usize,
) -> Result<Vec<u8>, Error> {
    if let Some(len) = content_length {
        body.resize(len, 0);
        reader.read_exact(&mut body)?;
        return Ok(body);
    }
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Ok(body);
        }
        if body.len() + n > max_body {
            return Err(Error::BodyTooLarge);
        }
        body.extend_from_slice(&chunk[..n]);
    }
}

fn decimal(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn hex(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(value, 16).ok()
}

fn parse_status(line: &str) -> Result<u16, Error> {
    let mut parts = line.split(' ');
    let version = parts.next().ok_or(Error::BadResponse("no version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(Error::BadResponse("not HTTP/1.x"));
    }
    let code = parts.next().ok_or(Error::BadResponse("no status code"))?;
    code.parse()
        .map_err(|_| Error::BadResponse("non-numeric status code"))
}

impl Response {
    #[must_use]
    pub fn new(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        Response {
            status,
            headers: vec![("content-type".to_owned(), content_type.to_owned())],
            body,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).as_bytes(),
        );
        let mut has_length = false;
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("content-length") {
                has_length = true;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !has_length {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "",
    }
}

#[derive(Clone, Debug)]
pub struct ServerRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ServerRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    #[must_use]
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, q)| q)
    }
}

pub fn read_request<R: Read>(reader: &mut R, max_body: usize) -> Result<ServerRequest, Error> {
    let (head, _leftover) = read_head(reader)?;
    let text = std::str::from_utf8(&head).map_err(|_| Error::BadRequest("non-UTF-8 head"))?;
    let mut lines = text.split("\r\n");

    let request_line = lines.next().ok_or(Error::BadRequest("empty request"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(Error::BadRequest("no method"))?;
    let target = parts.next().ok_or(Error::BadRequest("no target"))?;
    let version = parts.next().ok_or(Error::BadRequest("no version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(Error::BadRequest("not HTTP/1.x"));
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(Error::BadRequest("header without a colon"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "content-length" {
            if content_length.is_some() {
                return Err(Error::BadRequest("more than one content-length"));
            }
            let n = decimal(&value).ok_or(Error::BadRequest("bad content-length"))?;
            if n > max_body {
                return Err(Error::BodyTooLarge);
            }
            content_length = Some(n);
        }
        if name == "transfer-encoding" {
            return Err(Error::BadRequest("transfer-encoding is not supported"));
        }
        headers.push((name, value));
    }
    let content_length = content_length.unwrap_or(0);

    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    Ok(ServerRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body,
    })
}

#[must_use]
pub fn percent_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

#[must_use]
pub fn percent_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn encodes_a_get() {
        let req = Request {
            method: "GET",
            target: "/announce?x=1",
            host: "tracker.i2p",
            headers: &[("User-Agent", crate::tracker::USER_AGENT)],
            body: &[],
        };
        let s = String::from_utf8(req.encode().expect("clean fields")).unwrap();
        assert_eq!(
            s,
            format!(
                "GET /announce?x=1 HTTP/1.1\r\nHost: tracker.i2p\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
                crate::tracker::USER_AGENT
            )
        );
    }

    #[test]
    fn bodies_still_declare_their_length() {
        let post = Request {
            method: "POST",
            target: "/v1/torrents",
            host: "clove",
            headers: &[],
            body: b"d4:infod',",
        };
        let s = String::from_utf8(post.encode().expect("clean fields")).unwrap();
        assert!(s.contains("Content-Length: 10\r\n"), "{s}");

        let empty_post = Request {
            method: "POST",
            target: "/v1/torrents/x/pause",
            host: "clove",
            headers: &[],
            body: &[],
        };
        let s = String::from_utf8(empty_post.encode().expect("clean fields")).unwrap();
        assert!(s.contains("Content-Length: 0\r\n"), "{s}");
    }

    #[test]
    fn reads_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello";
        let mut cur = Cursor::new(raw.to_vec());
        let resp = read_response(&mut cur, 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");
        assert_eq!(resp.header("content-type"), Some("text/plain"));
        assert_eq!(resp.header("CONTENT-TYPE"), Some("text/plain"));
    }

    #[test]
    fn reads_close_delimited_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: x\r\n\r\nbencoded-body-here";
        let mut cur = Cursor::new(raw.to_vec());
        let resp = read_response(&mut cur, 1024).unwrap();
        assert_eq!(resp.body, b"bencoded-body-here");
    }

    #[test]
    fn reads_a_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5\r\nd8:in\r\nd\r\ntervali1800ee\r\n0\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        let resp = read_response(&mut cur, 1024).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"d8:intervali1800ee");
    }

    #[test]
    fn reads_chunked_with_extensions_and_trailers() {
        let raw = b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n\
                    4;name=value\r\nabcd\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        let resp = read_response(&mut cur, 1024).unwrap();
        assert_eq!(resp.body, b"abcd");
    }

    #[test]
    fn reads_an_empty_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        assert!(read_response(&mut cur, 1024).unwrap().body.is_empty());
    }

    #[test]
    fn chunked_overrides_a_content_length_sent_alongside_it() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n\
                    2\r\nhi\r\n0\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        assert_eq!(read_response(&mut cur, 1024).unwrap().body, b"hi");
    }

    #[test]
    fn refuses_hostile_chunked_bodies() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (name, body) in [
            ("not hex", "zz\r\nabcd\r\n0\r\n\r\n".to_owned()),
            ("size line never ends", "1".repeat(4096)),
            ("chunk not CRLF-terminated", "2\r\nhiXX0\r\n\r\n".to_owned()),
            ("truncated mid-chunk", "8\r\nhi\r\n".to_owned()),
            ("no terminating chunk", "2\r\nhi\r\n".to_owned()),
        ] {
            let mut cur = Cursor::new(format!("{head}{body}").into_bytes());
            assert!(
                read_response(&mut cur, 1024).is_err(),
                "{name} was accepted"
            );
        }

        let mut over = String::from(head);
        for _ in 0..5 {
            over.push_str("100\r\n");
            over.push_str(&"x".repeat(256));
            over.push_str("\r\n");
        }
        over.push_str("0\r\n\r\n");
        let mut cur = Cursor::new(over.into_bytes());
        assert!(matches!(
            read_response(&mut cur, 1000),
            Err(Error::BodyTooLarge)
        ));

        let huge = format!("{head}ffffffffffffff\r\n");
        let mut cur = Cursor::new(huge.into_bytes());
        assert!(matches!(
            read_response(&mut cur, 1024),
            Err(Error::BodyTooLarge)
        ));
    }

    #[test]
    fn lengths_are_digits_and_nothing_else() {
        for value in ["+5", "-5", "", "0x5", "5.0", "٥"] {
            let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\nhello");
            assert!(
                matches!(
                    read_response(&mut Cursor::new(raw.into_bytes()), 1024),
                    Err(Error::BadResponse(_))
                ),
                "response accepted Content-Length {value:?}"
            );
            let raw = format!("POST /v1/torrents HTTP/1.1\r\nContent-Length: {value}\r\n\r\nhello");
            assert!(
                matches!(
                    read_request(&mut Cursor::new(raw.into_bytes()), 1024),
                    Err(Error::BadRequest(_))
                ),
                "request accepted Content-Length {value:?}"
            );
        }
        for size in ["+2", "-2", "0x2", "2g", ""] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\nhi\r\n0\r\n\r\n"
            );
            assert!(
                read_response(&mut Cursor::new(raw.into_bytes()), 1024).is_err(),
                "accepted chunk size {size:?}"
            );
        }
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length:   5  \r\n\r\nhello";
        assert_eq!(
            read_response(&mut Cursor::new(raw.to_vec()), 1024)
                .unwrap()
                .body,
            b"hello"
        );
    }

    #[test]
    fn a_response_with_conflicting_content_lengths_is_refused() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nabcde";
        assert!(matches!(
            read_response(&mut Cursor::new(raw.to_vec()), 1024),
            Err(Error::BadResponse(_))
        ));
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 3\r\n\r\nabcde";
        assert!(matches!(
            read_response(&mut Cursor::new(raw.to_vec()), 1024),
            Err(Error::BadResponse(_))
        ));
        let same = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde";
        assert_eq!(
            read_response(&mut Cursor::new(same.to_vec()), 1024)
                .unwrap()
                .body,
            b"abcde"
        );
    }

    #[test]
    fn rejects_bad_and_oversized() {
        let mut cur = Cursor::new(b"garbage\r\n\r\n".to_vec());
        assert!(matches!(
            read_response(&mut cur, 1024),
            Err(Error::BadResponse(_))
        ));

        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        assert!(matches!(
            read_response(&mut cur, 16),
            Err(Error::BodyTooLarge)
        ));

        let mut cur = Cursor::new(b"HTTP/1.1 200 OK\r\nX: y".to_vec());
        assert!(matches!(
            read_response(&mut cur, 1024),
            Err(Error::BadResponse(_))
        ));
    }

    #[test]
    fn percent_encoding_matches_spec() {
        assert_eq!(percent_encode(b"AZaz09-_.~"), "AZaz09-_.~");
        assert_eq!(percent_encode(&[0x00, 0xFF, b' ', b'/']), "%00%FF%20%2F");
        assert_eq!(percent_encode(&[0u8; 3]), "%00%00%00");
    }

    #[test]
    fn percent_decode_round_trips_and_passes_plus() {
        assert_eq!(percent_decode("hello%20world"), b"hello world");
        assert_eq!(percent_decode("a+b"), b"a+b");
        assert_eq!(
            percent_decode(&percent_encode(&[0u8, 0xFF, b'/'])),
            vec![0, 0xFF, b'/']
        );
        assert_eq!(percent_decode("%zz"), b"%zz");
    }

    #[test]
    fn reads_a_get_request() {
        let raw =
            b"GET /v1/torrents?verbose=1 HTTP/1.1\r\nHost: clove\r\nX-Clove-Token: secret\r\n\r\n";
        let mut cur = Cursor::new(raw.to_vec());
        let req = read_request(&mut cur, 1024).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path(), "/v1/torrents");
        assert_eq!(req.query(), Some("verbose=1"));
        assert_eq!(req.header("x-clove-token"), Some("secret"));
        assert!(req.body.is_empty());
    }

    #[test]
    fn reads_a_request_body() {
        let body = b"magnet:?xt";
        let mut bytes = format!(
            "POST /v1/torrents HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        let mut cur = Cursor::new(bytes);
        let req = read_request(&mut cur, 1024).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, body);
    }

    #[test]
    fn rejects_a_bad_request_line() {
        let mut cur = Cursor::new(b"NOPE\r\n\r\n".to_vec());
        assert!(matches!(
            read_request(&mut cur, 1024),
            Err(Error::BadRequest(_))
        ));
    }

    #[test]
    fn rejects_ambiguous_request_framing() {
        let two =
            b"POST /v1/torrents HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nabcde";
        let mut cur = Cursor::new(two.to_vec());
        assert!(matches!(
            read_request(&mut cur, 1024),
            Err(Error::BadRequest(_))
        ));

        let same =
            b"POST /v1/torrents HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc";
        let mut cur = Cursor::new(same.to_vec());
        assert!(read_request(&mut cur, 1024).is_err());

        let chunked =
            b"POST /v1/torrents HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let mut cur = Cursor::new(chunked.to_vec());
        assert!(matches!(
            read_request(&mut cur, 1024),
            Err(Error::BadRequest(_))
        ));

        let ok = b"POST /v1/torrents HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let mut cur = Cursor::new(ok.to_vec());
        assert_eq!(read_request(&mut cur, 1024).unwrap().body, b"abc");
    }

    #[test]
    fn response_encode_round_trips_through_the_parser() {
        let resp = Response::new(200, "application/json", b"{\"ok\":true}".to_vec());
        let bytes = resp.encode();
        let mut cur = Cursor::new(bytes);
        let parsed = read_response(&mut cur, 1024).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.header("content-type"), Some("application/json"));
        assert_eq!(parsed.header("content-length"), Some("11"));
        assert_eq!(parsed.body, b"{\"ok\":true}");
    }
}
