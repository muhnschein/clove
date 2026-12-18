use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

#[derive(Debug)]
pub struct ApiListener(UnixListener);

impl ApiListener {
    pub fn bind_unix(path: &Path) -> io::Result<ApiListener> {
        clear_stale_socket(path)?;
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(ApiListener(listener))
    }

    pub fn accept(&self) -> io::Result<ApiStream> {
        Ok(ApiStream(self.0.accept()?.0))
    }
}

pub fn connect_unix(path: &Path) -> io::Result<ApiStream> {
    Ok(ApiStream(UnixStream::connect(path)?))
}

fn clear_stale_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "something that is not a socket is in the way; not removing it",
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another process is already listening here (is cloved running?)",
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path),
        Err(e) => Err(e),
    }
}

#[derive(Debug)]
pub struct ApiStream(UnixStream);

impl ApiStream {
    #[must_use]
    pub fn from_unix(stream: UnixStream) -> ApiStream {
        ApiStream(stream)
    }

    pub fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)?;
        self.0.set_write_timeout(timeout)
    }
}

impl Read for ApiStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for ApiStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn unix_socket_round_trips() {
        let dir = std::env::temp_dir().join(format!("clove-api-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");

        let listener = ApiListener::bind_unix(&path).unwrap();
        let server = thread::spawn(move || {
            let mut conn = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).unwrap();
            conn.write_all(&buf).unwrap();
        });

        let mut client = connect_unix(&path).unwrap();
        client.write_all(b"ping").unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"ping");

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_socket_is_owner_only() {
        let dir = std::env::temp_dir().join(format!("clove-api-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let _listener = ApiListener::bind_unix(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the control socket is not owner-only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("clove-api-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_live_socket_is_not_taken_away_from_its_listener() {
        let dir = scratch("live");
        let path = dir.join("api.sock");
        let first = ApiListener::bind_unix(&path).unwrap();

        let err = ApiListener::bind_unix(&path).expect_err("a second bind on a live socket");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");

        let server = thread::spawn(move || {
            loop {
                let mut conn = first.accept().unwrap();
                let mut buf = [0u8; 5];
                if conn.read_exact(&mut buf).is_ok() {
                    return buf;
                }
            }
        });
        let mut client = connect_unix(&path).unwrap();
        client.write_all(b"still").unwrap();
        assert_eq!(&server.join().unwrap(), b"still");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_where_the_socket_belongs_is_refused_not_deleted() {
        let dir = scratch("notasocket");
        let path = dir.join("api.sock");
        std::fs::write(&path, b"precious").unwrap();

        let err = ApiListener::bind_unix(&path).expect_err("bound over a regular file");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"precious");

        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
        let err = ApiListener::bind_unix(&link).expect_err("bound over a symlink");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the symlink was removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_timeout_bounds_a_read_on_a_silent_connection() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut stream = ApiStream::from_unix(ours);
        stream
            .set_timeouts(Some(Duration::from_millis(100)))
            .unwrap();
        let started = std::time::Instant::now();
        let err = stream
            .read(&mut [0u8; 1])
            .expect_err("a read on a silent connection returned");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the timeout did not fire"
        );
    }

    #[test]
    fn a_stale_socket_is_replaced() {
        let dir = scratch("stale");
        let path = dir.join("api.sock");
        drop(ApiListener::bind_unix(&path).unwrap());
        assert!(
            path.exists(),
            "dropping a listener does not unlink its path"
        );

        let listener = ApiListener::bind_unix(&path).expect("rebind over a stale socket");
        drop(connect_unix(&path).expect("the new listener answers"));
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
