use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{Duration, Instant};

use i2pnet::DestHash;

use crate::bencode::{self, Value};
use crate::http;

pub const USER_AGENT: &str = "clove/2026.08";

pub const MIN_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(60);

pub const MAX_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Started,
    Stopped,
    Completed,
    Periodic,
}

impl Event {
    #[must_use]
    pub fn query_value(self) -> Option<&'static str> {
        match self {
            Event::Started => Some("started"),
            Event::Stopped => Some("stopped"),
            Event::Completed => Some("completed"),
            Event::Periodic => None,
        }
    }
}

pub struct AnnounceParams<'a> {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: Event,
    pub numwant: u32,
    pub our_dest_b64: &'a str,
}

pub fn build_announce(url: &str, params: &AnnounceParams) -> Result<(String, Vec<u8>), Error> {
    let parsed = crate::metainfo::TrackerUrl::parse(url).ok_or(Error::BadUrl)?;
    let sep = if parsed.path_and_query.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut target = String::from(&parsed.path_and_query);
    target.push(sep);
    let _ = write!(
        target,
        "info_hash={}&peer_id={}&port=6881&uploaded={}&downloaded={}&left={}&numwant={}&compact=1&ip={}",
        http::percent_encode(&params.info_hash),
        http::percent_encode(&params.peer_id),
        params.uploaded,
        params.downloaded,
        params.left,
        params.numwant,
        http::percent_encode(params.our_dest_b64.as_bytes()),
    );
    if let Some(event) = params.event.query_value() {
        target.push_str("&event=");
        target.push_str(event);
    }
    let request = http::Request {
        method: "GET",
        target: &target,
        host: &parsed.authority,
        headers: &[("User-Agent", USER_AGENT)],
        body: &[],
    };
    let encoded = request.encode().ok_or(Error::BadUrl)?;
    Ok((parsed.host, encoded))
}

#[must_use]
pub fn announced_url(host: &str, request: &[u8]) -> String {
    let line = request
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or_default();
    let target = std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("/");
    format!("http://{host}{}", redact_ip_param(target))
}

fn redact_ip_param(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_owned();
    };
    let mut out = String::with_capacity(target.len());
    out.push_str(path);
    for (i, field) in query.split('&').enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        match field.split_once('=') {
            Some(("ip", _)) => out.push_str("ip=<redacted>"),
            _ => out.push_str(field),
        }
    }
    out
}

const MAX_TRACKER_TEXT: usize = 512;

fn sanitise(text: &str) -> String {
    crate::text::scrub_bounded(text, MAX_TRACKER_TEXT)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnounceResponse {
    pub interval: u32,
    pub min_interval: Option<u32>,
    pub peers: Vec<DestHash>,
}

pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub fn parse_response(body: &[u8]) -> Result<AnnounceResponse, Error> {
    let root = bencode::decode(body).map_err(|_| Error::NotBencode {
        content_type: None,
        len: body.len(),
        preview: preview(body),
    })?;
    if let Some(reason) = root.get(b"failure reason").and_then(Value::as_str) {
        return Err(Error::TrackerFailure(sanitise(reason)));
    }
    let interval = root
        .get(b"interval")
        .and_then(Value::as_int)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::BadResponse("missing interval"))?;
    let min_interval = root
        .get(b"min interval")
        .and_then(Value::as_int)
        .and_then(|n| u32::try_from(n).ok());

    let peers = match root.get(b"peers") {
        Some(Value::Bytes(bytes)) => parse_compact_peers(bytes)?,
        Some(Value::List(list)) => parse_dict_peers(list)?,
        Some(_) => return Err(Error::BadResponse("peers has an unexpected type")),
        None => Vec::new(),
    };
    Ok(AnnounceResponse {
        interval,
        min_interval,
        peers,
    })
}

fn parse_compact_peers(bytes: &[u8]) -> Result<Vec<DestHash>, Error> {
    if !bytes.len().is_multiple_of(32) {
        return Err(Error::BadResponse("compact peers not a multiple of 32"));
    }
    Ok(bytes
        .chunks_exact(32)
        .map(|c| {
            let mut h = [0u8; 32];
            h.copy_from_slice(c);
            DestHash(h)
        })
        .collect())
}

fn parse_dict_peers(list: &[Value]) -> Result<Vec<DestHash>, Error> {
    let mut peers = Vec::with_capacity(list.len());
    for entry in list {
        let dest = entry
            .get(b"ip")
            .and_then(Value::as_str)
            .ok_or(Error::BadResponse("peer dict without ip"))?;
        if let Some(hash) = DestHash::from_b64_destination(dest) {
            peers.push(hash);
        }
    }
    Ok(peers)
}

pub struct AnnounceState {
    next_due: u64,
    started: bool,
    completed: bool,
    failures: u32,
    max_backoff: u64,
}

impl Default for AnnounceState {
    fn default() -> Self {
        AnnounceState {
            next_due: 0,
            started: false,
            completed: false,
            failures: 0,
            max_backoff: 30 * 60,
        }
    }
}

impl AnnounceState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn already_complete() -> Self {
        AnnounceState {
            completed: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn due(&self, now: u64) -> bool {
        now >= self.next_due
    }

    pub fn completion_due(&mut self) {
        if self.started && !self.completed {
            self.next_due = 0;
        }
    }

    #[must_use]
    pub fn next_event(&self, complete: bool) -> Event {
        if !self.started {
            Event::Started
        } else if complete && !self.completed {
            Event::Completed
        } else {
            Event::Periodic
        }
    }

    pub fn on_success(&mut self, now: u64, interval: u32, sent: Event) {
        self.on_success_with_min(now, interval, None, sent);
    }

    pub fn on_success_with_min(
        &mut self,
        now: u64,
        interval: u32,
        min_interval: Option<u32>,
        sent: Event,
    ) {
        self.started = true;
        if sent == Event::Completed {
            self.completed = true;
        }
        self.failures = 0;
        let floor = MIN_ANNOUNCE_INTERVAL.as_secs();
        let ceiling = MAX_ANNOUNCE_INTERVAL.as_secs();
        let wait = u64::from(interval)
            .max(u64::from(min_interval.unwrap_or(0)))
            .max(floor)
            .min(ceiling);
        self.next_due = now.saturating_add(wait);
    }

    pub fn on_failure(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        let base = 30u64;
        let shift = (self.failures - 1).min(6);
        let delay = base.saturating_mul(1u64 << shift).min(self.max_backoff);
        self.next_due = now.saturating_add(delay);
    }
}

pub const ANNOUNCE_DEADLINE: Duration = Duration::from_secs(120);

pub const ANNOUNCE_IO_TIMEOUT: Duration = Duration::from_secs(30);

struct Deadline<'a, S> {
    inner: &'a mut S,
    until: Instant,
}

impl<S> Deadline<'_, S> {
    fn check(&self) -> std::io::Result<()> {
        if Instant::now() >= self.until {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the tracker did not finish the exchange in time",
            ));
        }
        Ok(())
    }
}

impl<S: std::io::Read> std::io::Read for Deadline<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.check()?;
        self.inner.read(buf)
    }
}

impl<S: std::io::Write> std::io::Write for Deadline<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.check()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub fn announce_over<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    request: &[u8],
) -> Result<AnnounceResponse, Error> {
    announce_over_until(stream, request, Instant::now() + ANNOUNCE_DEADLINE)
}

fn announce_over_until<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    request: &[u8],
    until: Instant,
) -> Result<AnnounceResponse, Error> {
    let mut stream = Deadline {
        inner: stream,
        until,
    };
    stream.write_all(request).map_err(Error::Io)?;
    let response = http::read_response(&mut stream, MAX_RESPONSE_BYTES).map_err(Error::Http)?;
    if response.status != 200 {
        return Err(Error::HttpStatus(response.status));
    }
    parse_response(&response.body).map_err(|e| match e {
        Error::NotBencode { len, preview, .. } => Error::NotBencode {
            content_type: response.header("content-type").map(ToOwned::to_owned),
            len,
            preview,
        },
        other => other,
    })
}

#[derive(Debug)]
pub enum Error {
    BadUrl,
    Io(std::io::Error),
    Http(http::Error),
    HttpStatus(u16),
    TrackerFailure(String),
    BadResponse(&'static str),
    NotBencode {
        content_type: Option<String>,
        len: usize,
        preview: String,
    },
}

const PREVIEW_LEN: usize = 512;

fn preview(body: &[u8]) -> String {
    if body.is_empty() {
        return "<empty body>".to_owned();
    }
    if looks_like_html(body)
        && let Ok(text) = std::str::from_utf8(body)
    {
        return summarise_html(text);
    }
    let mut out: String = body
        .iter()
        .take(PREVIEW_LEN)
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    if body.len() > PREVIEW_LEN {
        out.push('…');
    }
    out
}

fn looks_like_html(body: &[u8]) -> bool {
    let start: Vec<u8> = body
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace)
        .take(16)
        .collect();
    start.starts_with(b"<!DOCTYPE")
        || start.starts_with(b"<!doctype")
        || start.starts_with(b"<html")
        || start.starts_with(b"<HTML")
}

fn summarise_html(text: &str) -> String {
    let mut out = String::from("HTML page");
    if let Some(title) = between(text, "<title", "</title>")
        && let Some((_, inner)) = title.split_once('>')
    {
        let title = collapse(inner);
        if !title.is_empty() {
            let _ = write!(out, " titled {title:?}");
        }
    }
    let words = collapse(&strip_markup(text));
    if !words.is_empty() {
        let shown: String = words.chars().take(PREVIEW_LEN / 2).collect();
        let _ = write!(out, "; text begins {shown:?}");
    }
    out
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)?;
    let rest = &text[start..];
    let end = rest.find(close)?;
    Some(&rest[..end])
}

fn strip_markup(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let skip_to = if opens_tag(rest, "head") {
            "</head>"
        } else if opens_tag(rest, "style") {
            "</style>"
        } else if opens_tag(rest, "script") {
            "</script>"
        } else {
            ">"
        };
        match rest.find(skip_to) {
            Some(i) => rest = &rest[i + skip_to.len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn opens_tag(rest: &str, name: &str) -> bool {
    let after = &rest[1.min(rest.len())..];
    after.len() > name.len()
        && after.is_char_boundary(name.len())
        && after[..name.len()].eq_ignore_ascii_case(name)
        && after[name.len()..].starts_with([' ', '>', '\t', '\n', '\r'])
}

fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadUrl => write!(f, "tracker: unparseable announce URL"),
            Error::Io(e) => write!(f, "tracker: {e}"),
            Error::Http(e) => write!(f, "tracker: {e}"),
            Error::HttpStatus(s) => write!(f, "tracker: HTTP status {s}"),
            Error::TrackerFailure(r) => write!(f, "tracker refused: {r}"),
            Error::BadResponse(w) => write!(f, "tracker: malformed response: {w}"),
            Error::NotBencode {
                content_type,
                len,
                preview,
            } => write!(
                f,
                "tracker: response is not bencode ({} bytes, content-type {}); it begins {preview:?}",
                len,
                content_type.as_deref().unwrap_or("unset"),
            ),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slash_in_the_query_of_an_empty_path_stays_in_the_query() {
        let (host, req) = build_announce("http://tracker.i2p?group=a/b", &params()).unwrap();
        assert_eq!(host, "tracker.i2p");
        assert!(req.starts_with(b"GET /?group=a/b&info_hash="));
    }
    use crate::bencode::encode;
    use std::collections::BTreeMap;

    #[test]
    fn user_agent_carries_the_release_name() {
        assert_eq!(USER_AGENT, format!("clove/{}", crate::VERSION));
    }

    fn params() -> AnnounceParams<'static> {
        AnnounceParams {
            info_hash: [0xAB; 20],
            peer_id: *b"-CV0001-abcdefghijkl",
            uploaded: 100,
            downloaded: 200,
            left: 300,
            event: Event::Started,
            numwant: 50,
            our_dest_b64: "MYDESTb64",
        }
    }

    #[test]
    fn builds_announce_preserving_existing_query() {
        let (host, req) =
            build_announce("http://tracker.postman.i2p/announce.php?x=1", &params()).unwrap();
        assert_eq!(host, "tracker.postman.i2p");
        let s = String::from_utf8(req).unwrap();
        assert!(s.starts_with("GET /announce.php?x=1&info_hash="));
        assert!(s.contains("&compact=1"));
        assert!(s.contains("&ip=MYDESTb64"));
        assert!(s.contains("&event=started"));
        assert!(s.contains("Host: tracker.postman.i2p\r\n"));
        assert!(s.contains(&format!("info_hash={}", "%AB".repeat(20))));
    }

    #[test]
    fn periodic_event_has_no_event_param() {
        let mut p = params();
        p.event = Event::Periodic;
        let (_, req) = build_announce("http://t.i2p/a", &p).unwrap();
        let s = String::from_utf8(req).unwrap();
        assert!(!s.contains("event="));
        assert!(s.starts_with("GET /a?info_hash="));
    }

    #[test]
    fn rejects_non_i2p_url() {
        assert!(matches!(
            build_announce("udp://t.i2p/a", &params()),
            Err(Error::BadUrl)
        ));
    }

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v))
                .collect::<BTreeMap<_, _>>(),
        )
    }

    #[test]
    fn parses_compact_response() {
        let mut peers = Vec::new();
        peers.extend_from_slice(&[0x11; 32]);
        peers.extend_from_slice(&[0x22; 32]);
        let body = encode(&dict(vec![
            ("interval", Value::Int(1800)),
            ("min interval", Value::Int(900)),
            ("peers", Value::Bytes(peers)),
        ]));
        let resp = parse_response(&body).unwrap();
        assert_eq!(resp.interval, 1800);
        assert_eq!(resp.min_interval, Some(900));
        assert_eq!(resp.peers, vec![DestHash([0x11; 32]), DestHash([0x22; 32])]);
    }

    #[test]
    fn rejects_misaligned_compact_peers() {
        let body = encode(&dict(vec![
            ("interval", Value::Int(60)),
            ("peers", Value::Bytes(vec![0u8; 33])),
        ]));
        assert!(matches!(parse_response(&body), Err(Error::BadResponse(_))));
    }

    #[test]
    fn surfaces_tracker_failure() {
        let body = encode(&dict(vec![(
            "failure reason",
            Value::Bytes(b"torrent not registered".to_vec()),
        )]));
        match parse_response(&body) {
            Err(Error::TrackerFailure(r)) => assert_eq!(r, "torrent not registered"),
            other => panic!("expected TrackerFailure, got {other:?}"),
        }
    }

    #[test]
    fn empty_peers_is_valid() {
        let body = encode(&dict(vec![("interval", Value::Int(1800))]));
        let resp = parse_response(&body).unwrap();
        assert!(resp.peers.is_empty());
    }

    #[test]
    fn state_machine_timing_and_events() {
        let mut st = AnnounceState::new();
        assert!(st.due(0));
        assert_eq!(st.next_event(false), Event::Started);

        st.on_success(0, 1800, Event::Started);
        assert!(!st.due(1799));
        assert!(st.due(1800));
        assert_eq!(st.next_event(false), Event::Periodic);
        assert_eq!(st.next_event(true), Event::Completed);

        st.on_success(2000, 5, Event::Periodic);
        assert!(!st.due(2000 + 59));
        assert!(st.due(2000 + 60));
    }

    #[test]
    fn an_absurd_interval_is_clamped_to_the_ceiling() {
        let ceiling = MAX_ANNOUNCE_INTERVAL.as_secs();
        let mut st = AnnounceState::new();
        st.on_success(1_000, u32::MAX, Event::Started);
        assert!(!st.due(1_000 + ceiling - 1), "the ceiling was not applied");
        assert!(st.due(1_000 + ceiling), "the ceiling is too high");
        st.on_success(u64::MAX, u32::MAX, Event::Periodic);
        assert!(!st.due(u64::MAX - 1));
    }

    #[test]
    fn min_interval_is_honoured_as_a_floor_under_the_ceiling() {
        let mut st = AnnounceState::new();
        st.on_success_with_min(0, 60, Some(900), Event::Started);
        assert!(!st.due(899), "min interval was ignored");
        assert!(st.due(900));
        st.on_success_with_min(1_000, 1_800, Some(300), Event::Periodic);
        assert!(!st.due(1_000 + 1_799));
        assert!(st.due(1_000 + 1_800));
        st.on_success_with_min(5_000, 1, Some(5), Event::Periodic);
        assert!(!st.due(5_000 + 59));
        assert!(st.due(5_000 + 60));
        let ceiling = MAX_ANNOUNCE_INTERVAL.as_secs();
        st.on_success_with_min(9_000, 60, Some(u32::MAX), Event::Periodic);
        assert!(!st.due(9_000 + ceiling - 1));
        assert!(st.due(9_000 + ceiling));
        let mut plain = AnnounceState::new();
        plain.on_success(0, 1_800, Event::Started);
        let mut none = AnnounceState::new();
        none.on_success_with_min(0, 1_800, None, Event::Started);
        assert_eq!(plain.next_due, none.next_due);
    }

    #[test]
    fn completed_is_reported_once_and_only_once() {
        let mut st = AnnounceState::new();
        assert_eq!(st.next_event(false), Event::Started);
        st.on_success(0, 60, Event::Started);

        assert_eq!(st.next_event(true), Event::Completed);
        st.on_success(60, 60, Event::Completed);
        assert_eq!(
            st.next_event(true),
            Event::Periodic,
            "completed was reported twice"
        );
        st.on_success(120, 60, Event::Periodic);
        assert_eq!(st.next_event(true), Event::Periodic);

        let mut later = AnnounceState::new();
        later.on_success(0, 60, Event::Started);
        assert_eq!(later.next_event(false), Event::Periodic);
        later.on_success(60, 60, Event::Periodic);
        assert_eq!(later.next_event(true), Event::Completed);
    }

    #[test]
    fn build_announce_refuses_what_the_filter_drops() {
        for url in [
            "http://tracker.postman.i2p/announce.php",
            "http://opentracker.dg2.i2p:80/announce",
            "http://x.b32.i2p/a?x=1",
        ] {
            assert!(crate::metainfo::is_i2p_tracker(url), "{url}");
            build_announce(url, &params()).expect(url);
        }
        for url in [
            "https://tracker.example.i2p/announce",
            "http://tracker.example.org/announce",
            "udp://tracker.example.i2p/announce",
            "http://1.2.3.4:6969/announce",
            "http://evil@host.i2p/announce",
            "not a url",
            "http://tracker.i2p#frag/announce",
            "http://tracker.i2p/announce#frag",
            "http://tracker.i2p:/announce",
            "http://tracker.i2p:0/announce",
            "http://tracker.i2p:99999/announce",
            "http://tracker.i2p:80x/announce",
            "http://.i2p/announce",
            "http://a..i2p/announce",
            "http://tracker.i2p/announce\r\nX-Evil: 1",
            "http://tracker.i2p/announce\nX-Evil: 1",
            "http://track\rer.i2p/announce",
            "http://tracker.i2p/ann ounce",
            "http://tracker.i2p/announce?x=%zz",
            "http://tracker.i2p/announce?x=%4",
        ] {
            assert!(!crate::metainfo::is_i2p_tracker(url), "{url}");
            assert!(
                matches!(build_announce(url, &params()), Err(Error::BadUrl)),
                "{url} was built into an announce"
            );
        }
    }

    #[test]
    fn a_query_with_no_path_is_not_part_of_the_hostname() {
        let (host, request) = build_announce("http://tracker.i2p?x=1", &params()).expect("built");
        assert_eq!(host, "tracker.i2p");
        let text = String::from_utf8(request).expect("ascii");
        assert!(text.starts_with("GET /?x=1&info_hash="), "{text}");
        assert!(text.contains("Host: tracker.i2p\r\n"), "{text}");
    }

    #[test]
    fn a_port_reaches_the_host_header_but_never_the_naming_lookup() {
        let (host, request) =
            build_announce("http://opentracker.dg2.i2p:80/announce", &params()).expect("built");
        assert_eq!(host, "opentracker.dg2.i2p", "the port must not be dialed");
        let text = String::from_utf8(request).expect("ascii");
        assert!(text.contains("Host: opentracker.dg2.i2p:80\r\n"), "{text}");
    }

    #[test]
    fn a_torrent_cannot_inject_a_header_into_our_announce() {
        assert!(matches!(
            build_announce("http://t.i2p/a\r\nX-Evil: 1", &params()),
            Err(Error::BadUrl)
        ));
        assert!(
            http::Request {
                method: "GET",
                target: "/a\r\nX-Evil: 1",
                host: "t.i2p",
                headers: &[],
                body: &[],
            }
            .encode()
            .is_none(),
            "the encoder must refuse a target that breaks the message"
        );
        assert!(
            http::Request {
                method: "GET",
                target: "/a",
                host: "t.i2p\r\nX-Evil: 1",
                headers: &[],
                body: &[],
            }
            .encode()
            .is_none(),
            "…and a host that does"
        );
        assert!(
            http::Request {
                method: "GET",
                target: "/a",
                host: "t.i2p",
                headers: &[("X", "1\r\nX-Evil: 1")],
                body: &[],
            }
            .encode()
            .is_none(),
            "…and a header value that does"
        );
    }

    #[test]
    fn a_tracker_failure_message_cannot_forge_a_log_line() {
        let body = encode(&dict(vec![(
            "failure reason",
            Value::Bytes(b"nope\r\ncloved: everything is fine\x1b[2J".to_vec()),
        )]));
        let Err(Error::TrackerFailure(text)) = parse_response(&body) else {
            panic!("a failure reason must surface as one");
        };
        assert!(
            !text.contains('\n') && !text.contains('\r') && !text.contains('\x1b'),
            "control characters survived: {text:?}"
        );
        assert!(
            text.starts_with("nope"),
            "the message is still readable: {text}"
        );

        let long = encode(&dict(vec![(
            "failure reason",
            Value::Bytes(vec![b'x'; 10_000]),
        )]));
        let Err(Error::TrackerFailure(text)) = parse_response(&long) else {
            panic!("expected a failure reason");
        };
        assert!(
            text.chars().count() <= MAX_TRACKER_TEXT + 1,
            "{}",
            text.len()
        );
    }

    #[test]
    fn failure_backoff_grows_and_caps() {
        let mut st = AnnounceState::new();
        st.on_failure(0);
        assert!(st.due(30) && !st.due(29));
        st.on_failure(30);
        assert!(st.due(30 + 60) && !st.due(30 + 59));
        for t in 0..20 {
            st.on_failure(t);
        }
        assert!(st.due(20 + 30 * 60));
    }

    struct Stub {
        to_read: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl std::io::Read for Stub {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.to_read.read(buf)
        }
    }
    impl std::io::Write for Stub {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_announced_url_is_reassembled_from_the_wire() {
        let (host, request) =
            build_announce("http://tracker2.postman.i2p/announce.php", &params()).unwrap();
        let url = announced_url(&host, &request);
        assert!(url.starts_with("http://tracker2.postman.i2p/announce.php?info_hash="));
        assert!(
            !url.contains("MYDESTb64"),
            "our destination must not reach a log: {url}"
        );
        assert!(url.contains("&ip=<redacted>"), "{url}");
        assert!(url.contains("&compact=1"), "{url}");
        assert!(url.contains("&event=started"), "{url}");
        assert!(
            url.contains(&format!("info_hash={}", "%AB".repeat(20))),
            "{url}"
        );
        assert!(
            !url.contains("HTTP/1.1"),
            "the version is not part of it: {url}"
        );
        assert!(
            !url.contains('\r') && !url.contains('\n'),
            "one line: {url}"
        );

        assert_eq!(announced_url("h", b""), "http://h/");
        assert_eq!(announced_url("h", b"GET"), "http://h/");
        assert_eq!(announced_url("h", &[0xff, 0xfe]), "http://h/");
    }

    #[test]
    fn announce_over_a_chunked_stream() {
        let mut peers = Vec::new();
        peers.extend_from_slice(&[0x77; 32]);
        peers.extend_from_slice(&[0x88; 32]);
        let body = encode(&dict(vec![
            ("interval", Value::Int(1800)),
            ("peers", Value::Bytes(peers)),
        ]));

        let split = body.len() / 2;
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in [&body[..split], &body[split..]] {
            raw.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            raw.extend_from_slice(part);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");

        let (_host, request) = build_announce("http://t.i2p/announce", &params()).unwrap();
        let mut stub = Stub {
            to_read: std::io::Cursor::new(raw),
            written: Vec::new(),
        };
        let response = announce_over(&mut stub, &request).expect("chunked announce");
        assert_eq!(response.interval, 1800);
        assert_eq!(response.peers.len(), 2);
    }

    #[test]
    fn finishing_brings_the_completion_announce_forward_exactly_once() {
        let mut st = AnnounceState::new();
        st.completion_due();
        assert_eq!(st.next_event(false), Event::Started);
        st.on_success(1_000, 1_800, Event::Started);
        assert!(!st.due(1_100), "the tracker asked for half an hour");

        st.completion_due();
        assert!(st.due(1_100), "a finished download waited out the interval");
        assert_eq!(st.next_event(true), Event::Completed);
        st.on_success(1_100, 1_800, Event::Completed);

        assert!(!st.due(1_200));
        st.completion_due();
        assert!(!st.due(1_200), "completion_due fired twice");
        assert_eq!(st.next_event(true), Event::Periodic);
    }

    #[test]
    fn a_torrent_that_was_already_complete_reports_no_snatch() {
        let mut already = AnnounceState::already_complete();
        assert_eq!(already.next_event(true), Event::Started, "still says hello");
        already.on_success(0, 60, Event::Started);
        assert_eq!(
            already.next_event(true),
            Event::Periodic,
            "a resumed seed reported a download it never did"
        );
        already.completion_due();
        assert!(
            !already.due(1),
            "and cannot bring an announce forward either"
        );

        let mut earned = AnnounceState::new();
        earned.on_success(0, 60, Event::Started);
        assert_eq!(earned.next_event(true), Event::Completed);
    }

    #[test]
    fn a_non_bencode_body_reports_what_it_actually_was() {
        let html = b"<html><head><title>500 Internal Server Error</title></head>";
        let Err(e) = parse_response(html) else {
            panic!("HTML is not a valid announce response");
        };
        let text = e.to_string();
        assert!(
            text.contains("HTML page") && text.contains("500 Internal Server Error"),
            "the error must identify the page, got: {text}"
        );

        let page = "<!DOCTYPE html>\n<html>\n<head>\n<style type=\"text/css\">\n:root{\n\
             --border_table:inset 0 0 0 1px rgba(255,255,255,.3);\n\
             --postman:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'\
             %3E%3Cpath fill='%23ffe1b2' d='M19.2 27.4c-1.4-.4-2.4.4-2.4 2 0 2 2 7 4 4z'\
             /%3E%3C/svg%3E\");\n}\n</style>\n<title>Postman's Tracker</title>\n</head>\n\
             <body>\n<h1>Welcome</h1>\n<p>Torrent index and tracker.</p>\n</body>\n</html>";
        let Err(styled) = parse_response(page.as_bytes()) else {
            panic!("a web page is not a valid announce response");
        };
        let text = styled.to_string();
        assert!(
            text.contains("Postman's Tracker"),
            "the title identifies the page, and must survive the stylesheet: {text}"
        );
        assert!(
            text.contains("Welcome") && text.contains("Torrent index"),
            "the page's visible words must come through: {text}"
        );
        assert!(
            !text.contains("--border_table") && !text.contains("image/svg"),
            "the stylesheet is the noise this exists to remove: {text}"
        );

        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\n<html>";
        let (_host, request) = build_announce("http://t.i2p/announce", &params()).unwrap();
        let mut stub = Stub {
            to_read: std::io::Cursor::new(raw.to_vec()),
            written: Vec::new(),
        };
        let Err(served_a_page) = announce_over(&mut stub, &request) else {
            panic!("a web page is not an announce response");
        };
        assert!(
            served_a_page.to_string().contains("text/html"),
            "the content type must reach the operator: {served_a_page}"
        );

        let Err(long) = parse_response(&[0x1b; 4096]) else {
            panic!("escape bytes are not a valid announce response");
        };
        let text = long.to_string();
        assert!(!text.contains('\u{1b}'), "control bytes must be scrubbed");
        assert!(
            text.len() < PREVIEW_LEN + 128,
            "the preview must stay bounded: {} chars",
            text.len()
        );

        let Err(empty) = parse_response(b"") else {
            panic!("an empty body is not a valid announce response");
        };
        assert!(empty.to_string().contains("empty"));
    }

    #[test]
    fn announce_over_a_stream() {
        let mut peers = Vec::new();
        peers.extend_from_slice(&[0x77; 32]);
        let resp_body = encode(&dict(vec![
            ("interval", Value::Int(1800)),
            ("peers", Value::Bytes(peers)),
        ]));
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            resp_body.len()
        )
        .into_bytes();
        raw.extend_from_slice(&resp_body);

        let (_host, request) = build_announce("http://t.i2p/announce", &params()).unwrap();
        let mut stub = Stub {
            to_read: std::io::Cursor::new(raw),
            written: Vec::new(),
        };
        let resp = announce_over(&mut stub, &request).unwrap();
        assert_eq!(resp.peers, vec![DestHash([0x77; 32])]);
        assert!(stub.written.starts_with(b"GET /announce?"));
    }

    #[test]
    fn a_tracker_that_drips_slowly_gives_up_on_a_deadline() {
        struct Drip {
            head: std::io::Cursor<Vec<u8>>,
        }
        impl std::io::Read for Drip {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.head.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                std::thread::sleep(Duration::from_millis(5));
                buf[0] = b'd';
                Ok(1)
            }
        }
        impl std::io::Write for Drip {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (_host, request) = build_announce("http://t.i2p/announce", &params()).unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n".to_vec();
        let mut drip = Drip {
            head: std::io::Cursor::new(head),
        };

        let started = Instant::now();
        let deadline = started + Duration::from_millis(200);
        let outcome = announce_over_until(&mut drip, &request, deadline);

        assert!(
            outcome.is_err(),
            "the body never arrived; this is not a win"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a drip held the announce thread for {:?}",
            started.elapsed()
        );
        let Err(Error::Http(http::Error::Io(e))) = outcome else {
            panic!("expected the deadline to surface as an I/O error");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
    }

    #[test]
    fn only_the_ip_parameter_is_redacted() {
        assert_eq!(
            redact_ip_param("/announce?info_hash=%AB&ip=SECRET&event=started"),
            "/announce?info_hash=%AB&ip=<redacted>&event=started"
        );
        assert_eq!(redact_ip_param("/a?ip=SECRET"), "/a?ip=<redacted>");
        assert_eq!(redact_ip_param("/a?ip=SECRET&x=1"), "/a?ip=<redacted>&x=1");
        assert_eq!(redact_ip_param("/a?skip=1&zip=2"), "/a?skip=1&zip=2");
        assert_eq!(redact_ip_param("/announce"), "/announce");
        assert_eq!(
            redact_ip_param("/a?ip=AA%3D%3D&x=1"),
            "/a?ip=<redacted>&x=1"
        );
    }
}
