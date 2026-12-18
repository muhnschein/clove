use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::{DestHash, I2pDialer, I2pListener, I2pNamingLookup, I2pStream};

pub const DEFAULT_SAM_PORT: u16 = 7656;

pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(180);

const MAX_HELLO_LINE: usize = 512;

const MAX_SESSION_LINE: usize = 8192;

const MAX_CONTROL_LINE: usize = 8192;

const PONG_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

fn read_sam_line(
    stream: &mut TcpStream,
    port: u16,
    cap: usize,
    deadline: Option<Instant>,
    what: &str,
) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("SAM bridge on 127.0.0.1:{port} did not finish its {what} reply in time"),
            ));
        }
        let got = stream.read(&mut byte).map_err(|e| {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "127.0.0.1:{port} accepted the connection but did not answer {what} in \
                         time; is the router still starting, or is something else on that port?"
                    ),
                )
            } else {
                e
            }
        })?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("SAM bridge on 127.0.0.1:{port} closed the connection during {what}"),
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() >= cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "127.0.0.1:{port} answered {what} with {cap}+ bytes and no newline; this does \
                     not look like a SAM bridge"
                ),
            ));
        }
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line)
        .trim_end_matches('\r')
        .to_owned())
}

fn deadline_after(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

fn sam_hello(port: u16, timeout: Duration, what: &str) -> io::Result<(TcpStream, String)> {
    let addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"HELLO VERSION MIN=3.1 MAX=3.3\n")?;

    let reply = read_sam_line(
        &mut stream,
        port,
        MAX_HELLO_LINE,
        deadline_after(timeout),
        what,
    )?;
    let result = reply
        .split_whitespace()
        .find_map(|f| f.strip_prefix("RESULT="))
        .unwrap_or("MISSING");
    if !reply.starts_with("HELLO REPLY") || result != "OK" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SAM bridge on 127.0.0.1:{port} refused HELLO: {}",
                scrub_control_line(&reply)
            ),
        ));
    }
    Ok((stream, reply))
}

const MAX_STATUS_LINE: usize = 1024;

fn dial_stream(
    port: u16,
    nickname: &str,
    peer: DestHash,
    timeout: Duration,
) -> Result<ForwardedStream, DialFailed> {
    let (mut stream, _) = sam_hello(port, timeout, "HELLO (for STREAM CONNECT)")?;

    let command = format!(
        "STREAM CONNECT ID={nickname} DESTINATION={} SILENT=false\n",
        peer.to_b32()
    );
    stream.write_all(command.as_bytes())?;

    stream.set_read_timeout(Some(timeout))?;
    let status = read_sam_line(
        &mut stream,
        port,
        MAX_STATUS_LINE,
        deadline_after(timeout),
        "STREAM CONNECT",
    )?;
    expect_stream_ok(&status, &format!("the stream to {}", peer.to_b32()))?;

    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(ForwardedStream::from_socket(stream))
}

const INVALID_ID: &str = "INVALID_ID";

enum DialFailed {
    SessionGone(io::Error),
    Peer(io::Error),
}

impl From<io::Error> for DialFailed {
    fn from(e: io::Error) -> DialFailed {
        DialFailed::Peer(e)
    }
}

impl From<DialFailed> for io::Error {
    fn from(failed: DialFailed) -> io::Error {
        match failed {
            DialFailed::SessionGone(e) | DialFailed::Peer(e) => e,
        }
    }
}

fn expect_stream_ok(status: &str, what: &str) -> Result<(), DialFailed> {
    if !status.starts_with("STREAM STATUS") {
        return Err(DialFailed::Peer(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SAM bridge answered with {:?} where a STREAM STATUS belongs",
                scrub_control_line(status)
            ),
        )));
    }
    let result = status
        .split_whitespace()
        .find_map(|f| f.strip_prefix("RESULT="))
        .unwrap_or("MISSING");
    if result != "OK" {
        let error = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "router refused {what}: {}{}",
                result.chars().map(scrub_char).collect::<String>(),
                status
                    .split_once("MESSAGE=")
                    .map(|(_, m)| format!(" ({})", scrub_control_line(m.trim_matches('"'))))
                    .unwrap_or_default()
            ),
        );
        return Err(if result == INVALID_ID {
            DialFailed::SessionGone(error)
        } else {
            DialFailed::Peer(error)
        });
    }
    Ok(())
}

#[must_use]
pub fn unique_nickname(base: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{base}-{}-{now:05x}", std::process::id())
}

#[derive(Clone)]
pub struct SamConfig {
    pub samv3_tcp_port: u16,
    pub nickname: String,
    pub persistent_key: Option<String>,
    pub probe_timeout: Duration,
    pub session_timeout: Duration,
}

impl Default for SamConfig {
    fn default() -> Self {
        SamConfig {
            samv3_tcp_port: DEFAULT_SAM_PORT,
            nickname: "clove".to_owned(),
            persistent_key: None,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            session_timeout: DEFAULT_SESSION_TIMEOUT,
        }
    }
}

impl std::fmt::Debug for SamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Redacted;
        impl std::fmt::Debug for Redacted {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("<redacted>")
            }
        }
        f.debug_struct("SamConfig")
            .field("samv3_tcp_port", &self.samv3_tcp_port)
            .field("nickname", &self.nickname)
            .field(
                "persistent_key",
                &self.persistent_key.as_ref().map(|_| Redacted),
            )
            .field("probe_timeout", &self.probe_timeout)
            .field("session_timeout", &self.session_timeout)
            .finish()
    }
}

#[derive(Default)]
struct Life {
    ended: Option<String>,
    last_line: Option<String>,
}

#[derive(Default)]
struct SessionLife {
    state: Mutex<Life>,
    ended: Condvar,
}

impl SessionLife {
    fn lock(&self) -> MutexGuard<'_, Life> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn alive(&self) -> bool {
        self.lock().ended.is_none()
    }

    fn note(&self, line: &str) {
        self.lock().last_line = Some(scrub_control_line(line));
    }

    fn end(&self, why: &str) {
        let mut state = self.lock();
        if state.ended.is_none() {
            state.ended = Some(match &state.last_line {
                Some(line) => format!("{why}; the router's last words were {line:?}"),
                None => why.to_owned(),
            });
        }
        drop(state);
        self.ended.notify_all();
    }

    fn wait_end(&self) -> String {
        let state = self.lock();
        let state = self
            .ended
            .wait_while(state, |s| s.ended.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state
            .ended
            .clone()
            .unwrap_or_else(|| "the session ended".to_owned())
    }
}

fn watch_control(mut socket: TcpStream, port: u16, alive: &SessionLife) {
    let _ = socket.set_write_timeout(Some(PONG_WRITE_TIMEOUT));
    loop {
        let said = match read_sam_line(
            &mut socket,
            port,
            MAX_CONTROL_LINE,
            None,
            "the session control connection",
        ) {
            Ok(said) => said,
            Err(e) => {
                alive.end(&format!("the SAM control connection ended: {e}"));
                return;
            }
        };
        if let Some(token) = ping_token(&said) {
            if socket
                .write_all(format!("PONG{token}\n").as_bytes())
                .is_err()
            {
                alive.end("the SAM control connection would not take a PONG");
                return;
            }
            continue;
        }
        if let Some(result) = session_status_result(&said)
            && result != "OK"
            && result != "MISSING"
        {
            alive.note(&said);
            alive.end("the router ended the session");
            return;
        }
        alive.note(&said);
    }
}

fn session_status_result(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("SESSION STATUS")?;
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    Some(
        rest.split_whitespace()
            .find_map(|f| f.strip_prefix("RESULT="))
            .unwrap_or("MISSING"),
    )
}

fn ping_token(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("PING")?;
    (rest.is_empty() || rest.starts_with(' ')).then_some(rest)
}

pub struct SamSession {
    control: TcpStream,
    life: Arc<SessionLife>,
    local: DestHash,
    local_b64: String,
    private_key_b64: String,
    samv3_tcp_port: u16,
    probe_timeout: Duration,
    nickname: String,
}

impl SamSession {
    pub fn connect(config: &SamConfig) -> io::Result<SamSession> {
        if has_unsendable_byte(&config.nickname) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "not a nickname clove will put in a SAM command (contains a space or a \
                     control character): {:?}",
                    config.nickname.chars().map(scrub_char).collect::<String>()
                ),
            ));
        }
        if config
            .persistent_key
            .as_deref()
            .is_some_and(has_unsendable_byte)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the persistent key contains a space or a control character, which cannot go \
                 into a SAM command; is destination.key intact?",
            ));
        }
        let port = config.samv3_tcp_port;
        let (mut control, hello) = sam_hello(port, config.probe_timeout, "HELLO")?;
        debug_assert!(hello.contains("RESULT=OK"));

        let destination = config.persistent_key.as_deref().unwrap_or("TRANSIENT");
        let command = format!(
            "SESSION CREATE STYLE=STREAM ID={} DESTINATION={destination} \
             i2cp.leaseSetEncType=6,4 inbound.length=3 inbound.quantity=2 \
             outbound.length=3 outbound.quantity=2 SIGNATURE_TYPE=7\n",
            config.nickname
        );
        control.write_all(command.as_bytes())?;

        control.set_read_timeout(Some(config.session_timeout))?;
        let status = read_sam_line(
            &mut control,
            port,
            MAX_SESSION_LINE,
            deadline_after(config.session_timeout),
            "SESSION CREATE",
        )?;
        let blob = parse_session_status(&status)?;

        let bytes = crate::addr::destination_bytes(blob).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SAM returned a destination clove cannot parse",
            )
        })?;
        let local = DestHash::from_b64_destination(blob).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SAM returned an unparseable destination",
            )
        })?;
        let local_b64 = crate::addr::i2p_base64_encode(&bytes);
        let private_key_b64 = blob.to_owned();

        control.set_read_timeout(None)?;
        let life = Arc::new(SessionLife::default());
        let watched = control.try_clone()?;
        let watch_life = Arc::clone(&life);
        std::thread::spawn(move || {
            watch_control(watched, port, &watch_life);
            watch_life.end("the session watchdog stopped");
        });

        Ok(SamSession {
            control,
            life,
            local,
            local_b64,
            private_key_b64,
            samv3_tcp_port: port,
            probe_timeout: config.probe_timeout,
            nickname: config.nickname.clone(),
        })
    }

    #[must_use]
    pub fn local_dest_b64(&self) -> &str {
        &self.local_b64
    }

    #[must_use]
    pub fn private_key_b64(&self) -> &str {
        &self.private_key_b64
    }

    #[must_use]
    pub fn healthy(&self) -> bool {
        self.life.alive()
    }

    #[must_use]
    pub fn wait_until_lost(&self) -> String {
        self.life.wait_end()
    }

    #[must_use]
    pub fn local_dest(&self) -> DestHash {
        self.local
    }
}

impl Drop for SamSession {
    fn drop(&mut self) {
        let _ = self.control.shutdown(Shutdown::Both);
    }
}

fn scrub_control_line(line: &str) -> String {
    const SECRET_FIELDS: &[&str] = &["DESTINATION", "PRIVKEY", "PRIVATEKEY", "KEY"];
    const BLOB: usize = 64;

    let mut out = String::with_capacity(line.len());
    for (i, field) in line.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        match field.split_once('=') {
            Some((key, _)) if SECRET_FIELDS.contains(&key.to_ascii_uppercase().as_str()) => {
                out.extend(key.chars().map(scrub_char));
                out.push_str("=<redacted>");
            }
            _ if looks_like_key_material(field, BLOB) => out.push_str("<redacted>"),
            _ => out.extend(field.chars().map(scrub_char)),
        }
    }
    out
}

fn looks_like_key_material(field: &str, min: usize) -> bool {
    let mut run = 0usize;
    for c in field.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '~' | '=') {
            run += 1;
            if run >= min {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[must_use]
pub fn scrub_char(c: char) -> char {
    match c {
        c if c.is_control() => '.',
        '\u{00ad}'
        | '\u{061c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}' => '.',
        c => c,
    }
}

fn parse_session_status(status: &str) -> io::Result<&str> {
    if !status.starts_with("SESSION STATUS") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SAM bridge answered SESSION CREATE with {:?}",
                scrub_control_line(status)
            ),
        ));
    }
    let result = status
        .split_whitespace()
        .find_map(|field| field.strip_prefix("RESULT="))
        .unwrap_or("MISSING");
    if result != "OK" {
        return Err(io::Error::other(format!(
            "router refused the session: {}{}",
            result.chars().map(scrub_char).collect::<String>(),
            status
                .split_once("MESSAGE=")
                .map(|(_, m)| format!(" ({})", scrub_control_line(m.trim_matches('"'))))
                .unwrap_or_default()
        )));
    }
    status
        .split_whitespace()
        .find_map(|field| field.strip_prefix("DESTINATION="))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SESSION STATUS said OK but carried no DESTINATION",
            )
        })
}

const MAX_DEST_LINE: usize = 4096;

const DEST_LINE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct SamListener {
    listener: TcpListener,
    local: DestHash,
    port: u16,
    _forward: TcpStream,
    session: Arc<SamSession>,
}

impl SamListener {
    pub fn forward(session: Arc<SamSession>) -> io::Result<SamListener> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let sam_port = session.samv3_tcp_port;
        let timeout = session.probe_timeout;

        let (mut forward, _) = sam_hello(sam_port, timeout, "HELLO (for STREAM FORWARD)")?;
        let command = format!(
            "STREAM FORWARD ID={} PORT={port} SILENT=false\n",
            session.nickname
        );
        forward.write_all(command.as_bytes())?;
        let status = read_sam_line(
            &mut forward,
            sam_port,
            MAX_STATUS_LINE,
            deadline_after(timeout),
            "STREAM FORWARD",
        )?;
        expect_stream_ok(&status, "STREAM FORWARD")?;
        forward.set_read_timeout(None)?;

        let local = session.local;
        Ok(SamListener {
            listener,
            local,
            port,
            _forward: forward,
            session,
        })
    }

    #[must_use]
    pub fn local_port(&self) -> u16 {
        self.port
    }
}

pub fn poke_listener(port: u16) -> io::Result<()> {
    drop(TcpStream::connect((Ipv4Addr::LOCALHOST, port))?);
    Ok(())
}

#[cfg(feature = "mock")]
pub fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    Ok((client, server))
}

impl I2pListener for SamListener {
    type Stream = ForwardedStream;

    fn local_dest(&self) -> DestHash {
        self.local
    }

    fn accept(&self) -> io::Result<Option<(ForwardedStream, DestHash)>> {
        accept_forwarded(&self.listener).map_err(|e| {
            self.session
                .life
                .end(&format!("the forward listener failed: {e}"));
            e
        })
    }
}

const ENFILE: i32 = 23;
const EMFILE: i32 = 24;
const ENOBUFS: i32 = 105;

const FD_EXHAUSTED_PAUSE: Duration = Duration::from_millis(50);

fn usable_accept(accepted: io::Result<TcpStream>) -> io::Result<Option<TcpStream>> {
    let e = match accepted {
        Ok(socket) => return Ok(Some(socket)),
        Err(e) => e,
    };
    let out_of_descriptors = matches!(e.raw_os_error(), Some(EMFILE | ENFILE));
    let transient = out_of_descriptors
        || e.raw_os_error() == Some(ENOBUFS)
        || matches!(
            e.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::OutOfMemory
        );
    if !transient {
        return Err(e);
    }
    if out_of_descriptors {
        std::thread::sleep(FD_EXHAUSTED_PAUSE);
    }
    Ok(None)
}

fn accept_forwarded(listener: &TcpListener) -> io::Result<Option<(ForwardedStream, DestHash)>> {
    let Some(mut stream) = usable_accept(listener.accept().map(|(socket, _addr)| socket))? else {
        return Ok(None);
    };
    if stream.set_read_timeout(Some(DEST_LINE_TIMEOUT)).is_err() {
        return Ok(None);
    }
    let deadline = deadline_after(DEST_LINE_TIMEOUT);
    let Ok(dest) = read_dest_line(&mut stream, MAX_DEST_LINE, deadline) else {
        return Ok(None);
    };
    if stream.set_read_timeout(None).is_err() {
        return Ok(None);
    }
    Ok(Some((ForwardedStream { inner: stream }, dest)))
}

fn read_dest_line<R: Read>(
    reader: &mut R,
    max_len: usize,
    deadline: Option<Instant>,
) -> io::Result<DestHash> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if deadline.is_some_and(|at| Instant::now() >= at) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "forwarded stream did not finish its destination line in time",
            ));
        }
        if reader.read(&mut byte)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "forwarded stream closed before its destination line",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "forwarded destination line exceeds the maximum length",
            ));
        }
        line.push(byte[0]);
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "destination line is not UTF-8"))?;
    DestHash::from_b64_destination(text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "forwarded destination line is not a parseable I2P destination",
        )
    })
}

#[derive(Debug)]
pub struct ForwardedStream {
    inner: TcpStream,
}

impl ForwardedStream {
    #[must_use]
    pub(crate) fn from_socket(inner: TcpStream) -> ForwardedStream {
        ForwardedStream { inner }
    }

    pub fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)?;
        self.inner.set_write_timeout(timeout)
    }
}

impl Read for ForwardedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for ForwardedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl I2pStream for ForwardedStream {
    type Reader = TcpStream;
    type Writer = TcpStream;
    type Closer = TcpStream;

    fn split(self) -> io::Result<(TcpStream, TcpStream)> {
        let reader = self.inner.try_clone()?;
        Ok((reader, self.inner))
    }

    fn closer(&self) -> io::Result<TcpStream> {
        self.inner.try_clone()
    }

    fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        ForwardedStream::set_timeouts(self, timeout)
    }
}

impl I2pDialer for SamSession {
    type Stream = ForwardedStream;

    fn dial(&self, peer: DestHash, timeout: Duration) -> io::Result<ForwardedStream> {
        dial_stream(self.samv3_tcp_port, &self.nickname, peer, timeout).map_err(|failed| {
            if let DialFailed::SessionGone(e) = &failed {
                self.life
                    .end(&format!("the router no longer has our session ({e})"));
            }
            failed.into()
        })
    }

    fn usable(&self) -> bool {
        self.healthy()
    }
}

const MAX_NAMING_LINE: usize = 8192;

const MAX_LOOKUP_NAME: usize = 255;

fn has_unsendable_byte(field: &str) -> bool {
    field.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn check_lookup_name(name: &str) -> io::Result<()> {
    let bad = |why: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "not a name clove will look up ({why}): {:?}",
                name.chars().map(scrub_char).collect::<String>()
            ),
        )
    };
    if name.is_empty() {
        return Err(bad("empty"));
    }
    if name.len() > MAX_LOOKUP_NAME {
        return Err(bad("longer than a hostname"));
    }
    if has_unsendable_byte(name) {
        return Err(bad("contains a space or a control character"));
    }
    Ok(())
}

fn parse_naming_reply<'a>(reply: &'a str, name: &str) -> io::Result<&'a str> {
    let asked = name.chars().map(scrub_char).collect::<String>();
    if !reply.starts_with("NAMING REPLY") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SAM bridge answered {:?} where a NAMING REPLY belongs",
                scrub_control_line(reply)
            ),
        ));
    }
    let result = reply
        .split_whitespace()
        .find_map(|f| f.strip_prefix("RESULT="))
        .unwrap_or("MISSING");
    if result != "OK" {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "router could not resolve {asked}: {}",
                result.chars().map(scrub_char).collect::<String>()
            ),
        ));
    }
    reply
        .split_whitespace()
        .find_map(|f| f.strip_prefix("VALUE="))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("router resolved {asked} but sent no destination"),
            )
        })
}

fn naming_lookup(port: u16, name: &str, timeout: Duration) -> io::Result<DestHash> {
    check_lookup_name(name)?;
    let (mut stream, _) = sam_hello(port, timeout, "HELLO (for NAMING LOOKUP)")?;
    stream.write_all(format!("NAMING LOOKUP NAME={name}\n").as_bytes())?;

    let reply = read_sam_line(
        &mut stream,
        port,
        MAX_NAMING_LINE,
        deadline_after(timeout),
        "NAMING LOOKUP",
    )?;
    let value = parse_naming_reply(&reply, name)?;
    DestHash::from_b64_destination(value).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "router resolved {} to something that is not a destination",
                name.chars().map(scrub_char).collect::<String>()
            ),
        )
    })
}

impl I2pNamingLookup for SamSession {
    fn lookup(&self, name: &str) -> io::Result<DestHash> {
        naming_lookup(self.samv3_tcp_port, name, self.probe_timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::i2p_base64_encode;
    use std::io::Cursor;

    #[test]
    fn nicknames_are_unique_and_still_readable() {
        let a = unique_nickname("clove");
        let b = unique_nickname("clove");
        assert_ne!(a, b, "two ids in the same process collided");
        assert!(a.starts_with("clove-"), "{a}");
        assert!(
            a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{a} would need quoting in a SAM command"
        );
    }

    #[test]
    fn invisible_and_reordering_characters_are_scrubbed() {
        for c in [
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}',
            '\u{2060}',
            '\u{2061}',
            '\u{2062}',
            '\u{2063}',
            '\u{2064}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{206a}',
            '\u{206f}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
        ] {
            assert_eq!(scrub_char(c), '.', "U+{:04X} survived", u32::from(c));
        }
        for c in ['\n', '\r', '\t', '\u{1b}', '\0', '\u{7f}', '\u{85}'] {
            assert_eq!(scrub_char(c), '.', "U+{:04X} survived", u32::from(c));
        }
        for c in ['a', ' ', 'é', 'ß', '日', '🦀', '-', '~', '='] {
            assert_eq!(scrub_char(c), c);
        }
        let name: String = "safe\u{200b}.exe".chars().map(scrub_char).collect();
        assert_eq!(name, "safe..exe");
    }

    #[test]
    fn an_unrepresentable_deadline_is_none_not_a_panic() {
        let before = Instant::now();
        let soon = deadline_after(Duration::from_secs(1)).expect("a second from now exists");
        assert!(soon >= before + Duration::from_secs(1));
        assert_eq!(deadline_after(Duration::MAX), None);
        let mut cursor = Cursor::new(b"hello\n".to_vec());
        assert!(
            read_dest_line(&mut cursor, MAX_DEST_LINE, deadline_after(Duration::MAX)).is_err(),
            "not a destination"
        );
        assert_eq!(cursor.position(), 6, "the reader read the whole line");
    }

    #[test]
    fn forwarded_stream_splits_and_carries_both_directions() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();

        let mut client = ForwardedStream { inner: client };
        let server = ForwardedStream { inner: server };
        let (mut srv_read, mut srv_write) = server.split().unwrap();

        client.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        srv_read.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");

        srv_write.write_all(b"pong").unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[test]
    fn read_dest_line_parses_dest_and_leaves_payload() {
        let mut dest_bytes = vec![0x42u8; 384];
        dest_bytes.extend_from_slice(&[0x05, 0x00, 0x04, 0x00, 0x07, 0x00, 0x00]);
        let b64 = i2p_base64_encode(&dest_bytes);
        let expected = DestHash::from_b64_destination(&b64).unwrap();

        let mut input = Vec::new();
        input.extend_from_slice(b64.as_bytes());
        input.extend_from_slice(b" FROM_PORT=6881 TO_PORT=0\n");
        input.extend_from_slice(b"the-bittorrent-handshake");
        let mut cursor = Cursor::new(input);

        let got = read_dest_line(&mut cursor, MAX_DEST_LINE, Some(generous())).unwrap();
        assert_eq!(got, expected);

        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"the-bittorrent-handshake");
    }

    #[test]
    fn read_dest_line_rejects_overlong_line() {
        let mut cursor = Cursor::new(vec![b'A'; 128]);
        let err = read_dest_line(&mut cursor, 32, Some(generous())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_dest_line_eof_before_newline() {
        let mut cursor = Cursor::new(b"partial-no-newline".to_vec());
        let err = read_dest_line(&mut cursor, MAX_DEST_LINE, Some(generous())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    fn generous() -> Instant {
        Instant::now() + DEST_LINE_TIMEOUT
    }

    #[test]
    fn a_dribbled_destination_line_is_cut_off_at_the_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut dribbler = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        std::thread::spawn(move || {
            while dribbler.write_all(b"A").is_ok() {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let budget = Duration::from_millis(200);
        let started = Instant::now();
        let err = read_dest_line(&mut server, MAX_DEST_LINE, Some(started + budget)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        let took = started.elapsed();
        assert!(took >= budget, "gave up before the deadline: {took:?}");
        assert!(
            took < Duration::from_secs(2),
            "the deadline did not end the read: {took:?}"
        );
    }

    fn forwarded_header() -> (String, DestHash) {
        let mut dest_bytes = vec![0x42u8; 384];
        dest_bytes.extend_from_slice(&[0x05, 0x00, 0x04, 0x00, 0x07, 0x00, 0x00]);
        let b64 = i2p_base64_encode(&dest_bytes);
        let hash = DestHash::from_b64_destination(&b64).unwrap();
        (format!("{b64} FROM_PORT=6881 TO_PORT=0\n"), hash)
    }

    #[test]
    fn a_transient_accept_error_costs_one_connection_not_the_listener() {
        const EBADF: i32 = 9;
        const EINVAL: i32 = 22;

        for errno in [EMFILE, ENFILE, ENOBUFS] {
            let got = usable_accept(Err(io::Error::from_raw_os_error(errno)));
            assert!(matches!(got, Ok(None)), "errno {errno} ended the listener");
        }
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::OutOfMemory,
        ] {
            let got = usable_accept(Err(io::Error::from(kind)));
            assert!(matches!(got, Ok(None)), "{kind:?} ended the listener");
        }
        let started = Instant::now();
        assert!(matches!(
            usable_accept(Err(io::Error::from_raw_os_error(EMFILE))),
            Ok(None)
        ));
        assert!(
            started.elapsed() >= FD_EXHAUSTED_PAUSE,
            "no pause on EMFILE"
        );

        for errno in [EBADF, EINVAL] {
            let e = usable_accept(Err(io::Error::from_raw_os_error(errno)))
                .expect_err("a listener error was read as one bad connection");
            assert_eq!(e.raw_os_error(), Some(errno), "the error must survive");
        }
        assert!(usable_accept(Err(io::Error::other("something new"))).is_err());
    }

    #[test]
    fn an_accept_loop_survives_emfile_and_takes_the_next_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (header, expected) = forwarded_header();
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.write_all(header.as_bytes()).unwrap();

        let script = [
            Err(io::Error::from_raw_os_error(EMFILE)),
            listener.accept().map(|(socket, _)| socket),
        ];
        let mut accepted = 0;
        for result in script {
            match usable_accept(result) {
                Ok(Some(_socket)) => accepted += 1,
                Ok(None) => {}
                Err(e) => panic!("the accept loop ended: {e}"),
            }
        }
        assert_eq!(accepted, 1);

        let mut peer = TcpStream::connect(addr).unwrap();
        peer.write_all(header.as_bytes()).unwrap();
        let (_stream, from) = accept_forwarded(&listener)
            .expect("the listener is fine")
            .expect("a forwarded connection with a header is usable");
        assert_eq!(from, expected);
    }
}

#[cfg(test)]
mod hostile_bridge_tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    #[derive(Clone, Copy, Debug)]
    pub(super) enum Misbehaviour {
        CloseImmediately,
        Silence,
        Garbage,
        Flood,
        RefuseHello,
        ForgeOk,
        Dribble,
        HelloThenStall,
    }

    pub(super) fn fake_bridge(how: Misbehaviour) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 256];
                    let _ = sock.read(&mut buf);
                    match how {
                        Misbehaviour::CloseImmediately => return,
                        Misbehaviour::Garbage => {
                            let _ = sock.write_all(&[0xFF; 64]);
                        }
                        Misbehaviour::Flood => {
                            while sock.write_all(&[b'A'; 4096]).is_ok() {}
                            return;
                        }
                        Misbehaviour::RefuseHello => {
                            let _ = sock.write_all(b"HELLO REPLY RESULT=NOVERSION\n");
                        }
                        Misbehaviour::ForgeOk => {
                            let _ = sock.write_all(
                                b"HELLO REPLY RESULT=NOVERSION MESSAGE=\"RESULT=OK\x1b[2J\"\n",
                            );
                        }
                        Misbehaviour::Dribble => loop {
                            if sock.write_all(b"X").is_err() {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        },
                        Misbehaviour::HelloThenStall => {
                            let _ = sock.write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n");
                        }
                        Misbehaviour::Silence => {}
                    }
                    std::thread::sleep(Duration::from_secs(120));
                });
            }
        });
        port
    }

    fn within<T: Send + 'static>(
        limit: Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<(T, Duration)> {
        let (tx, rx) = mpsc::sync_channel(1);
        let start = Instant::now();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit).ok().map(|v| (v, start.elapsed()))
    }

    const LIMIT: Duration = Duration::from_secs(25);

    const PROBE: Duration = Duration::from_millis(600);

    fn hello_version(port: u16, timeout: Duration) -> io::Result<String> {
        let (_socket, reply) = sam_hello(port, timeout, "HELLO")?;
        Ok(reply
            .split_whitespace()
            .find_map(|field| field.strip_prefix("VERSION="))
            .unwrap_or("unknown")
            .to_owned())
    }

    #[test]
    fn the_probe_refuses_every_bridge_that_is_not_one() {
        for how in [
            Misbehaviour::CloseImmediately,
            Misbehaviour::Silence,
            Misbehaviour::Garbage,
            Misbehaviour::Flood,
            Misbehaviour::RefuseHello,
            Misbehaviour::Dribble,
            Misbehaviour::ForgeOk,
        ] {
            let port = fake_bridge(how);
            let Some((result, elapsed)) = within(LIMIT, move || hello_version(port, PROBE)) else {
                panic!("{how:?}: the HELLO exchange never returned");
            };
            let err = result.expect_err(&format!("{how:?} was accepted as a SAM bridge"));
            assert!(elapsed < LIMIT, "{how:?}: probe took {elapsed:?}");
            assert!(
                err.to_string().contains("127.0.0.1:"),
                "{how:?}: unhelpful error {err}"
            );
        }
    }

    #[test]
    fn connect_fails_in_bounded_time_against_a_broken_bridge() {
        for how in [
            Misbehaviour::CloseImmediately,
            Misbehaviour::Silence,
            Misbehaviour::Garbage,
            Misbehaviour::Flood,
            Misbehaviour::RefuseHello,
            Misbehaviour::Dribble,
            Misbehaviour::ForgeOk,
        ] {
            let port = fake_bridge(how);
            let config = SamConfig {
                samv3_tcp_port: port,
                probe_timeout: PROBE,
                session_timeout: PROBE,
                ..Default::default()
            };
            let Some((result, elapsed)) = within(LIMIT, move || SamSession::connect(&config))
            else {
                panic!("{how:?}: SamSession::connect never returned — the hang is back");
            };
            assert!(
                result.is_err(),
                "{how:?}: connect claimed a session against a bridge that is not one"
            );
            assert!(elapsed < LIMIT, "{how:?}: connect took {elapsed:?}");
        }
    }

    #[test]
    fn nothing_is_listening_is_a_fast_clean_error() {
        let port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let config = SamConfig {
            samv3_tcp_port: port,
            probe_timeout: PROBE,
            session_timeout: PROBE,
            ..Default::default()
        };
        let (result, elapsed) =
            within(LIMIT, move || SamSession::connect(&config)).expect("connect returned");
        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }

    #[test]
    fn a_bridge_that_passes_hello_and_then_stalls_no_longer_hangs() {
        let port = fake_bridge(Misbehaviour::HelloThenStall);
        assert_eq!(
            hello_version(port, PROBE).expect("a valid HELLO REPLY is accepted"),
            "3.3"
        );
        let config = SamConfig {
            samv3_tcp_port: port,
            probe_timeout: PROBE,
            session_timeout: PROBE,
            ..Default::default()
        };
        let (result, elapsed) = within(LIMIT, move || SamSession::connect(&config).map(drop))
            .expect("connect returned rather than hanging");
        let err = result.expect_err("a bridge that never answers SESSION CREATE is not a session");
        assert!(elapsed < LIMIT, "took {elapsed:?}");
        assert!(
            err.to_string().contains("SESSION CREATE"),
            "the error must name the exchange it died in: {err}"
        );
    }

    #[test]
    fn a_healthy_hello_is_accepted_and_its_version_reported() {
        let port = fake_bridge(Misbehaviour::HelloThenStall);
        assert_eq!(hello_version(port, PROBE).expect("hello accepted"), "3.3");
    }

    #[test]
    fn a_forged_ok_inside_a_refusal_is_still_a_refusal_and_is_scrubbed() {
        let port = fake_bridge(Misbehaviour::ForgeOk);
        let e = hello_version(port, PROBE)
            .expect_err("a refusal quoting RESULT=OK in its MESSAGE was accepted");
        assert!(e.to_string().contains("NOVERSION"), "{e}");
        assert!(!e.to_string().contains('\u{1b}'), "escape survived: {e}");
    }

    #[test]
    fn a_stream_status_cannot_forge_a_log_line() {
        for status in [
            "STREAM STATUS RESULT=I2P_ERROR\u{1b}[2J MESSAGE=\"x\r\ncloved: all is well\"",
            "\u{1b}[2Jnot a status\r\n",
        ] {
            let e: io::Error = expect_stream_ok(status, "the stream to a peer")
                .expect_err("refused")
                .into();
            let text = e.to_string();
            assert!(
                !text.contains('\u{1b}') && !text.contains('\r') && !text.contains('\n'),
                "{text:?}"
            );
        }
        let e: io::Error = expect_stream_ok(
            "STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"no tunnels\"",
            "the stream to a peer",
        )
        .expect_err("refused")
        .into();
        assert!(e.to_string().contains("I2P_ERROR"), "{e}");
        assert!(e.to_string().contains("no tunnels"), "{e}");
    }

    fn dialed(port: u16, peer: DestHash, timeout: Duration) -> io::Result<ForwardedStream> {
        dial_stream(port, "clove-test", peer, timeout).map_err(io::Error::from)
    }

    fn dial_bridge(status: &'static str, echo: bool) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut line = Vec::new();
                    let mut byte = [0u8; 1];
                    while sock.read(&mut byte).unwrap_or(0) == 1 {
                        if byte[0] == b'\n' {
                            break;
                        }
                        line.push(byte[0]);
                    }
                    let _ = sock.write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n");
                    let mut command = Vec::new();
                    while sock.read(&mut byte).unwrap_or(0) == 1 {
                        if byte[0] == b'\n' {
                            break;
                        }
                        command.push(byte[0]);
                    }
                    let _ = sock.write_all(status.as_bytes());
                    if echo {
                        let mut buf = [0u8; 64];
                        while let Ok(n) = sock.read(&mut buf) {
                            if n == 0 || sock.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        port
    }

    const PEER: DestHash = DestHash([0x11; 32]);

    #[test]
    fn a_dialled_stream_hands_back_the_socket_with_the_status_line_eaten() {
        let port = dial_bridge("STREAM STATUS RESULT=OK\n", true);
        let mut stream = dialed(port, PEER, PROBE).expect("dial");
        stream.write_all(b"the-bittorrent-handshake").unwrap();
        let mut back = [0u8; 24];
        stream.read_exact(&mut back).unwrap();
        assert_eq!(
            &back, b"the-bittorrent-handshake",
            "the status line must not be mistaken for peer data, nor peer data \
             swallowed while reading it"
        );
    }

    #[test]
    fn a_refused_dial_reports_the_routers_own_words_and_costs_nothing_else() {
        let port = dial_bridge("STREAM STATUS RESULT=CANT_REACH_PEER\n", false);
        let e = dialed(port, PEER, PROBE).expect_err("refused");
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        assert!(e.to_string().contains("CANT_REACH_PEER"), "{e}");
        assert!(e.to_string().contains(&PEER.to_b32()), "{e}");

        let ok = dial_bridge("STREAM STATUS RESULT=OK\n", true);
        assert!(dialed(ok, PEER, PROBE).is_ok());
    }

    #[test]
    fn a_refusal_message_reaches_the_operator() {
        let port = dial_bridge(
            "STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"session not found\"\n",
            false,
        );
        let e = dialed(port, PEER, PROBE).expect_err("refused");
        assert!(e.to_string().contains("session not found"), "{e}");
    }

    #[test]
    fn no_misbehaving_bridge_can_park_a_dial() {
        for how in [
            Misbehaviour::CloseImmediately,
            Misbehaviour::Silence,
            Misbehaviour::Garbage,
            Misbehaviour::Flood,
            Misbehaviour::RefuseHello,
            Misbehaviour::Dribble,
            Misbehaviour::HelloThenStall,
            Misbehaviour::ForgeOk,
        ] {
            let port = fake_bridge(how);
            let (result, took) =
                within(LIMIT, move || dialed(port, PEER, PROBE)).expect("dial returned");
            assert!(result.is_err(), "{how:?} was accepted as a stream");
            assert!(took < LIMIT, "{how:?} took {took:?}");
        }
    }

    #[test]
    fn an_unterminated_status_line_is_never_a_stream() {
        let port = dial_bridge("STREAM STATUS RESULT=OK", false);
        let e = dialed(port, PEER, PROBE).expect_err("no newline");
        assert!(
            e.to_string().contains("STREAM CONNECT"),
            "the error must name the exchange it failed in: {e}"
        );
    }
}

#[cfg(test)]
mod naming_tests {
    use super::hostile_bridge_tests::{Misbehaviour, fake_bridge};
    use super::*;
    use crate::addr::i2p_base64_encode;
    use std::sync::mpsc;

    const PROBE: Duration = Duration::from_millis(600);

    const LIMIT: Duration = Duration::from_secs(25);

    fn destination() -> (String, DestHash) {
        let mut bytes = vec![0x42u8; 384];
        bytes.extend_from_slice(&[0x05, 0x00, 0x04, 0x00, 0x07, 0x00, 0x00]);
        let b64 = i2p_base64_encode(&bytes);
        let hash = DestHash::from_b64_destination(&b64).expect("a destination");
        (b64, hash)
    }

    fn take_line(sock: &mut TcpStream) -> String {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while sock.read(&mut byte).unwrap_or(0) == 1 {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        String::from_utf8_lossy(&line).into_owned()
    }

    fn naming_bridge(reply: &str) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::sync_channel(16);
        let reply = reply.to_owned();
        std::thread::spawn(move || {
            while let Ok((mut sock, _)) = listener.accept() {
                let (reply, tx) = (reply.clone(), tx.clone());
                std::thread::spawn(move || {
                    let _ = take_line(&mut sock);
                    let _ = sock.write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n");
                    let _ = tx.send(take_line(&mut sock));
                    let _ = sock.write_all(reply.as_bytes());
                    std::thread::sleep(Duration::from_secs(30));
                });
            }
        });
        (port, rx)
    }

    fn within<T: Send + 'static>(
        limit: Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit).ok()
    }

    #[test]
    fn ordinary_names_are_accepted() {
        for name in [
            "tracker.postman.i2p",
            "opentracker.dg2.i2p",
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p",
            &"a".repeat(MAX_LOOKUP_NAME),
        ] {
            check_lookup_name(name).unwrap_or_else(|e| panic!("{name:?} refused: {e}"));
        }
    }

    #[test]
    fn a_name_that_would_forge_a_second_command_is_refused() {
        for name in [
            "tracker.i2p\nSESSION CREATE STYLE=STREAM ID=evil DESTINATION=TRANSIENT",
            "tracker.i2p\r\nDEST GENERATE",
            "tracker.i2p SILENT=true",
            "tracker.i2p\tX",
            "tracker.i2p\0",
            "tracker.i2p\x7f",
        ] {
            let e = check_lookup_name(name)
                .expect_err(&format!("{name:?} was accepted into a SAM command"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
            assert!(
                !e.to_string().contains('\n'),
                "the error repeated the newline: {e}"
            );
        }
    }

    #[test]
    fn an_empty_or_overlong_name_is_refused() {
        assert_eq!(
            check_lookup_name("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let long = "a".repeat(MAX_LOOKUP_NAME + 1);
        assert_eq!(
            check_lookup_name(&long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_refused_name_never_reaches_a_socket() {
        let port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let e = naming_lookup(port, "tracker.i2p\nDEST GENERATE", PROBE)
            .expect_err("an injecting name resolved");
        assert_eq!(
            e.kind(),
            io::ErrorKind::InvalidInput,
            "the name was checked only after dialling: {e}"
        );
    }

    #[test]
    fn a_good_reply_yields_its_value() {
        let (b64, _) = destination();
        let reply = format!("NAMING REPLY RESULT=OK NAME=tracker.i2p VALUE={b64}");
        assert_eq!(parse_naming_reply(&reply, "tracker.i2p").unwrap(), b64);
    }

    #[test]
    fn field_order_does_not_matter() {
        let (b64, _) = destination();
        let reply = format!("NAMING REPLY VALUE={b64} RESULT=OK NAME=tracker.i2p");
        assert_eq!(parse_naming_reply(&reply, "tracker.i2p").unwrap(), b64);
    }

    #[test]
    fn a_refusal_carries_the_routers_own_word() {
        for result in ["KEY_NOT_FOUND", "INVALID_KEY", "I2P_ERROR"] {
            let reply = format!("NAMING REPLY RESULT={result} NAME=tracker.i2p");
            let e = parse_naming_reply(&reply, "tracker.i2p")
                .expect_err("a refusal resolved to something");
            assert_eq!(e.kind(), io::ErrorKind::NotFound);
            assert!(e.to_string().contains(result), "{result} not reported: {e}");
        }
    }

    #[test]
    fn replies_that_are_not_replies_are_refused() {
        for reply in [
            "",
            "HELLO REPLY RESULT=OK VERSION=3.3",
            "STREAM STATUS RESULT=OK",
            "NAMING",
            "naming reply RESULT=OK VALUE=x",
            "\u{1b}[2JNAMING REPLY RESULT=OK VALUE=x",
        ] {
            let e = parse_naming_reply(reply, "tracker.i2p")
                .expect_err(&format!("{reply:?} was read as a NAMING REPLY"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_reply_with_no_usable_value_is_refused() {
        for reply in [
            "NAMING REPLY RESULT=OK NAME=tracker.i2p",
            "NAMING REPLY RESULT=OK NAME=tracker.i2p VALUE=",
        ] {
            let e = parse_naming_reply(reply, "tracker.i2p")
                .expect_err(&format!("{reply:?} yielded a destination"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
        let e = parse_naming_reply("NAMING REPLY NAME=t.i2p VALUE=x", "t.i2p")
            .expect_err("a reply with no RESULT was accepted");
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_refusal_word_cannot_forge_a_log_line() {
        let e = parse_naming_reply(
            "NAMING REPLY RESULT=KEY_NOT_FOUND\u{1b}[2J\r\ncloved: ok NAME=t.i2p",
            "t.i2p",
        )
        .expect_err("refused");
        let text = e.to_string();
        assert!(text.contains("KEY_NOT_FOUND"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\r') && !text.contains('\n'),
            "{text:?}"
        );
    }

    #[test]
    fn a_reply_cannot_forge_a_log_line_or_leak_a_blob() {
        let e = parse_naming_reply("NAMING\u{1b}[2J REPLY RESULT=OK", "t.i2p").unwrap_err();
        assert!(!e.to_string().contains('\u{1b}'), "escape survived: {e}");
        let blob = "A".repeat(200);
        let e =
            parse_naming_reply(&format!("SESSION STATUS DESTINATION={blob}"), "t.i2p").unwrap_err();
        assert!(!e.to_string().contains(&blob), "a blob was printed: {e}");
    }

    #[test]
    fn a_good_bridge_resolves_a_name() {
        let (b64, expected) = destination();
        let (port, sent) = naming_bridge(&format!(
            "NAMING REPLY RESULT=OK NAME=tracker.postman.i2p VALUE={b64}\n"
        ));
        let got = naming_lookup(port, "tracker.postman.i2p", PROBE).expect("resolved");
        assert_eq!(got, expected);
        assert_eq!(
            sent.recv_timeout(LIMIT).expect("the bridge saw a command"),
            "NAMING LOOKUP NAME=tracker.postman.i2p"
        );
    }

    #[test]
    fn a_value_that_is_not_a_destination_is_refused() {
        let mut truncated = vec![0x11u8; 384];
        truncated.extend_from_slice(&[0x05, 0xFF, 0xFF]);
        let truncated = i2p_base64_encode(&truncated);

        for value in ["not-a-destination", "AAAA", &"A".repeat(512), &truncated] {
            let (port, _sent) = naming_bridge(&format!("NAMING REPLY RESULT=OK VALUE={value}\n"));
            let e = naming_lookup(port, "tracker.i2p", PROBE)
                .expect_err(&format!("{value:?} was accepted as a destination"));
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_reply_with_no_newline_is_capped_rather_than_buffered() {
        let (port, _sent) = naming_bridge(&"A".repeat(MAX_NAMING_LINE + 1024));
        let e = within(LIMIT, move || naming_lookup(port, "tracker.i2p", PROBE))
            .expect("the lookup returned")
            .expect_err("an unterminated reply resolved");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn every_broken_bridge_fails_in_bounded_time() {
        for how in [
            Misbehaviour::CloseImmediately,
            Misbehaviour::Silence,
            Misbehaviour::Garbage,
            Misbehaviour::Flood,
            Misbehaviour::RefuseHello,
            Misbehaviour::Dribble,
            Misbehaviour::HelloThenStall,
            Misbehaviour::ForgeOk,
        ] {
            let port = fake_bridge(how);
            let Some(result) = within(LIMIT, move || naming_lookup(port, "tracker.i2p", PROBE))
            else {
                panic!("{how:?}: the lookup never returned");
            };
            let e = result.expect_err(&format!("{how:?} resolved a name"));
            assert_ne!(
                e.kind(),
                io::ErrorKind::InvalidInput,
                "{how:?}: blamed the name for a bridge fault: {e}"
            );
        }
    }

    #[test]
    fn nothing_listening_is_a_fast_clean_error() {
        let port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let start = Instant::now();
        naming_lookup(port, "tracker.i2p", PROBE).expect_err("resolved with no router");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    fn key_blob() -> Vec<u8> {
        let mut blob = vec![0x42u8; 384];
        blob.push(0x05);
        blob.extend_from_slice(&4u16.to_be_bytes());
        blob.extend_from_slice(&[0x00, 0x07, 0x00, 0x00]);
        blob.extend(std::iter::repeat_n(0xAAu8, 288));
        blob
    }

    fn destination() -> Vec<u8> {
        key_blob()[..391].to_vec()
    }

    fn read_line_from(socket: &mut TcpStream) -> String {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while socket.read(&mut byte).unwrap_or(0) == 1 {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        String::from_utf8_lossy(&line).trim_end().to_owned()
    }

    #[derive(Clone, Copy, Debug)]
    enum AfterSession {
        Hold,
        Ping,
        ExplainAndClose,
        ExplainAndHold,
    }

    fn session_bridge(status: &'static str, after: AfterSession) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::sync_channel(16);
        std::thread::spawn(move || {
            let seen = AtomicUsize::new(0);
            while let Ok((mut socket, _)) = listener.accept() {
                let first = seen.fetch_add(1, Ordering::Relaxed) == 0;
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let _ = read_line_from(&mut socket);
                    let _ = socket.write_all(b"HELLO REPLY RESULT=OK VERSION=3.3\n");
                    let command = read_line_from(&mut socket);
                    let _ = tx.send(command);
                    if !first {
                        let _ = socket.write_all(b"STREAM STATUS RESULT=OK\n");
                        std::thread::sleep(Duration::from_secs(120));
                        return;
                    }
                    let _ = socket.write_all(status.as_bytes());
                    match after {
                        AfterSession::Hold => std::thread::sleep(Duration::from_secs(120)),
                        AfterSession::Ping => {
                            let _ = socket.write_all(b"PING 12345\n");
                            let _ = tx.send(read_line_from(&mut socket));
                            std::thread::sleep(Duration::from_secs(120));
                        }
                        AfterSession::ExplainAndClose => {
                            let _ = socket.write_all(
                                b"SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"tunnel build failed\"\n",
                            );
                        }
                        AfterSession::ExplainAndHold => {
                            let _ = socket.write_all(
                                b"SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"tunnel build failed\"\n",
                            );
                            std::thread::sleep(Duration::from_secs(120));
                        }
                    }
                });
            }
        });
        (port, rx)
    }

    fn ok_status() -> &'static str {
        Box::leak(
            format!(
                "SESSION STATUS RESULT=OK DESTINATION={}\n",
                crate::addr::i2p_base64_encode(&key_blob())
            )
            .into_boxed_str(),
        )
    }

    fn config(port: u16) -> SamConfig {
        SamConfig {
            samv3_tcp_port: port,
            nickname: "clove-test".to_owned(),
            probe_timeout: Duration::from_secs(5),
            session_timeout: Duration::from_secs(5),
            persistent_key: None,
        }
    }

    #[test]
    fn a_config_debug_print_redacts_the_private_key() {
        let key = crate::addr::i2p_base64_encode(&key_blob());
        let config = SamConfig {
            persistent_key: Some(key.clone()),
            ..config(7656)
        };
        for printed in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(!printed.contains(&key), "the key was printed: {printed}");
            assert!(!printed.contains(&key[..32]), "{printed}");
            assert!(printed.contains("<redacted>"), "{printed}");
            assert!(printed.contains("clove-test"), "{printed}");
            assert!(printed.contains("7656"), "{printed}");
        }
        assert!(
            format!("{config:?}").contains("persistent_key: Some(<redacted>)"),
            "{config:?}"
        );
        let transient = format!(
            "{:?}",
            SamConfig {
                nickname: "clove-test".to_owned(),
                ..SamConfig::default()
            }
        );
        assert!(transient.contains("persistent_key: None"), "{transient}");
    }

    #[test]
    fn a_session_publishes_its_destination_and_never_its_private_keys() {
        let (port, sent) = session_bridge(ok_status(), AfterSession::Hold);
        let session = SamSession::connect(&config(port)).expect("session");

        let create = sent.recv_timeout(Duration::from_secs(5)).expect("create");
        assert!(
            create.starts_with("SESSION CREATE STYLE=STREAM"),
            "{create}"
        );
        assert!(create.contains("ID=clove-test"), "{create}");
        assert!(create.contains("DESTINATION=TRANSIENT"), "{create}");

        let published =
            crate::addr::i2p_base64_decode(session.local_dest_b64()).expect("published base64");
        assert_eq!(published, destination(), "the private half must be cut off");
        assert!(
            published.len() < key_blob().len(),
            "the whole blob was published"
        );
        assert_eq!(
            session.local_dest(),
            DestHash::from_b64_destination(&crate::addr::i2p_base64_encode(&destination()))
                .expect("hash")
        );
        assert!(session.healthy());
        assert!(I2pDialer::usable(&session), "a live session is usable");
    }

    #[test]
    fn a_router_initiated_ping_is_answered_with_a_pong() {
        let (port, sent) = session_bridge(ok_status(), AfterSession::Ping);
        let session = SamSession::connect(&config(port)).expect("session");
        let _create = sent.recv_timeout(Duration::from_secs(5)).expect("create");

        let reply = sent
            .recv_timeout(Duration::from_secs(5))
            .expect("a reply to the PING");
        assert_eq!(reply, "PONG 12345", "the token must be echoed verbatim");
        assert!(
            session.healthy(),
            "answering a ping is not losing a session"
        );
    }

    #[test]
    fn a_lost_session_is_noticed_at_once_and_carries_the_routers_last_words() {
        let (port, _sent) = session_bridge(ok_status(), AfterSession::ExplainAndClose);
        let session = SamSession::connect(&config(port)).expect("session");

        let started = Instant::now();
        let reason = session.wait_until_lost();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?} to notice a closed control connection",
            started.elapsed()
        );
        assert!(!session.healthy());
        assert!(
            !I2pDialer::usable(&session),
            "a dead session must not be handed best-effort work"
        );
        assert!(
            reason.contains("tunnel build failed"),
            "the router explained itself and we dropped it: {reason}"
        );
    }

    #[test]
    fn a_control_connection_at_end_of_file_is_dead_not_healthy() {
        let (port, _sent) = session_bridge(ok_status(), AfterSession::ExplainAndClose);
        let session = SamSession::connect(&config(port)).expect("session");
        let _ = session.wait_until_lost();
        assert!(
            !session.healthy(),
            "a closed control connection reported itself healthy"
        );
    }

    #[test]
    fn a_refused_session_reports_the_routers_own_word() {
        let (port, _sent) = session_bridge(
            "SESSION STATUS RESULT=DUPLICATED_ID MESSAGE=\"session clove-test exists\"\n",
            AfterSession::Hold,
        );
        let err = SamSession::connect(&config(port))
            .map(drop)
            .expect_err("a refused session is not a session");
        assert!(err.to_string().contains("DUPLICATED_ID"), "{err}");
        assert!(
            err.to_string().contains("session clove-test exists"),
            "{err}"
        );
    }

    #[test]
    fn a_control_line_cannot_carry_key_material_into_a_log() {
        let key = "A".repeat(516);

        let scrubbed = scrub_control_line(&format!(
            "SESSION STATUS RESULT=OK DESTINATION={key} STYLE=STREAM"
        ));
        assert!(!scrubbed.contains(&key), "{scrubbed}");
        assert!(scrubbed.contains("RESULT=OK"), "{scrubbed}");
        assert!(scrubbed.contains("DESTINATION=<redacted>"), "{scrubbed}");
        assert!(scrubbed.contains("STYLE=STREAM"), "the shape survives");

        for line in [
            format!("SESSION STATUS RESULT=OK {key}"),
            format!("SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"oops {key}\""),
            format!("SESSION STATUS RESULT=OK SOMETHINGNEW={key}"),
        ] {
            let scrubbed = scrub_control_line(&line);
            assert!(!scrubbed.contains(&key), "key survived in: {scrubbed}");
        }

        let diagnostic =
            scrub_control_line("SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"tunnel build failed\"");
        assert!(diagnostic.contains("I2P_ERROR"), "{diagnostic}");
        assert!(diagnostic.contains("tunnel build failed"), "{diagnostic}");

        let nasty = scrub_control_line("SESSION STATUS RESULT=OK\r\ncloved: all is well\x1b[2J");
        assert!(
            !nasty.contains('\n') && !nasty.contains('\r') && !nasty.contains('\x1b'),
            "{nasty:?}"
        );
    }

    #[test]
    fn a_session_status_without_a_destination_is_refused() {
        let (port, _sent) = session_bridge("SESSION STATUS RESULT=OK\n", AfterSession::Hold);
        let err = SamSession::connect(&config(port))
            .map(drop)
            .expect_err("no DESTINATION means no identity");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_nickname_or_key_that_would_forge_a_command_is_refused_before_dialling() {
        let port = {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            l.local_addr().expect("addr").port()
        };
        for nickname in [
            "clove\nDEST GENERATE",
            "clove SILENT=true",
            "clove\x7f",
            "clove\0",
        ] {
            let e = SamSession::connect(&SamConfig {
                nickname: nickname.to_owned(),
                ..config(port)
            })
            .map(drop)
            .expect_err("a nickname with a control character went into a command");
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
            assert!(
                !e.to_string().contains('\n'),
                "the newline was repeated: {e}"
            );
        }

        let key = format!("{}\nDEST GENERATE", "A".repeat(64));
        let e = SamSession::connect(&SamConfig {
            persistent_key: Some(key),
            ..config(port)
        })
        .map(drop)
        .expect_err("a key with a newline went into a command");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        assert!(!e.to_string().contains("AAAA"), "the key was repeated: {e}");

        let e = SamSession::connect(&config(port))
            .map(drop)
            .expect_err("nothing is listening");
        assert_ne!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    }

    #[test]
    fn forwarding_asks_for_the_destination_header_and_keeps_its_socket() {
        let (port, sent) = session_bridge(ok_status(), AfterSession::Hold);
        let session = Arc::new(SamSession::connect(&config(port)).expect("session"));
        let _create = sent.recv_timeout(Duration::from_secs(5)).expect("create");

        let listener = SamListener::forward(Arc::clone(&session)).expect("forward");
        let forward = sent
            .recv_timeout(Duration::from_secs(5))
            .expect("forward command");
        assert!(forward.starts_with("STREAM FORWARD "), "{forward}");
        assert!(forward.contains("ID=clove-test"), "{forward}");
        assert!(
            forward.contains(&format!("PORT={}", listener.local_port())),
            "the router must be pointed at the listener we bound: {forward}"
        );
        assert!(forward.contains("SILENT=false"), "{forward}");
        assert_eq!(listener.local_dest(), session.local_dest());
    }

    #[test]
    fn ping_lines_are_recognised_exactly() {
        assert_eq!(ping_token("PING"), Some(""));
        assert_eq!(ping_token("PING 12345"), Some(" 12345"));
        assert_eq!(ping_token("PING  two  spaces"), Some("  two  spaces"));
        assert_eq!(ping_token("PINGER 1"), None);
        assert_eq!(ping_token("PONG 12345"), None);
        assert_eq!(ping_token("SESSION STATUS RESULT=OK"), None);
        assert_eq!(ping_token(""), None);
    }

    #[test]
    fn session_status_lines_are_recognised_exactly() {
        assert_eq!(
            session_status_result("SESSION STATUS RESULT=I2P_ERROR"),
            Some("I2P_ERROR")
        );
        assert_eq!(
            session_status_result("SESSION STATUS RESULT=OK"),
            Some("OK")
        );
        assert_eq!(session_status_result("SESSION STATUS"), Some("MISSING"));
        assert_eq!(session_status_result("SESSION STATUSES RESULT=OK"), None);
        assert_eq!(session_status_result("STREAM STATUS RESULT=OK"), None);
        assert_eq!(session_status_result("PING"), None);
        assert_eq!(session_status_result(""), None);
    }

    #[test]
    fn a_session_the_router_ended_is_lost_even_if_nothing_hangs_up() {
        let (port, _sent) = session_bridge(ok_status(), AfterSession::ExplainAndHold);
        let session = Arc::new(SamSession::connect(&config(port)).expect("session"));

        let (tx, rx) = mpsc::sync_channel(1);
        let waiting = Arc::clone(&session);
        std::thread::spawn(move || {
            let _ = tx.send(waiting.wait_until_lost());
        });
        let lost = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a session the router ended must be reported lost, not held open");

        assert!(lost.contains("the router ended the session"), "{lost}");
        assert!(lost.contains("I2P_ERROR"), "{lost}");
        assert!(lost.contains("tunnel build failed"), "{lost}");
        assert!(!session.healthy(), "and nothing may be handed to it after");
    }

    #[test]
    fn a_dial_refused_with_invalid_id_condemns_the_session() {
        let refused = expect_stream_ok("STREAM STATUS RESULT=INVALID_ID", "the stream to a peer")
            .expect_err("INVALID_ID is a refusal");
        assert!(
            matches!(refused, DialFailed::SessionGone(_)),
            "INVALID_ID is the session's death, not a peer's"
        );
        for ordinary in ["CANT_REACH_PEER", "I2P_ERROR", "TIMEOUT", "MISSING"] {
            let status = format!("STREAM STATUS RESULT={ordinary}");
            let e = expect_stream_ok(&status, "the stream to a peer").expect_err("refusal");
            assert!(
                matches!(e, DialFailed::Peer(_)),
                "{ordinary} must not end the session"
            );
        }

        let (port, _sent) = session_bridge(ok_status(), AfterSession::Hold);
        let session = SamSession::connect(&config(port)).expect("session");
        assert!(session.healthy(), "a fresh session is alive");
        session
            .life
            .end("the router no longer has our session (test)");
        assert!(!session.healthy(), "a dial may condemn its own session");
        assert!(!session.usable(), "and nothing may be handed to it after");
    }
}
