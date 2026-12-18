#![allow(clippy::disallowed_types)]

use std::io::{self, Read, Write};
use std::time::Duration;

pub mod addr;
pub mod api;
#[cfg(feature = "mock")]
pub mod mock;
pub mod naming;
pub mod sam;
pub mod supervisor;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DestHash(pub [u8; 32]);

pub trait I2pStream: Read + Write + Send + Sized {
    type Reader: Read + Send + 'static;
    type Writer: Write + Send + I2pClose + 'static;
    type Closer: I2pClose + Send + Sync + 'static;

    fn split(self) -> io::Result<(Self::Reader, Self::Writer)>;

    fn closer(&self) -> io::Result<Self::Closer>;

    fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        let _ = timeout;
        Ok(())
    }
}

pub trait I2pClose {
    fn close(&self);
}

impl I2pClose for std::net::TcpStream {
    fn close(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

pub trait I2pDialer {
    type Stream: I2pStream;

    fn dial(&self, peer: DestHash, timeout: Duration) -> io::Result<Self::Stream>;

    fn usable(&self) -> bool {
        true
    }
}

pub trait I2pListener {
    type Stream: I2pStream;

    fn local_dest(&self) -> DestHash;

    fn accept(&self) -> io::Result<Option<(Self::Stream, DestHash)>>;
}

impl<T: I2pDialer> I2pDialer for std::sync::Arc<T> {
    type Stream = T::Stream;

    fn dial(&self, peer: DestHash, timeout: Duration) -> io::Result<Self::Stream> {
        T::dial(self, peer, timeout)
    }

    fn usable(&self) -> bool {
        T::usable(self)
    }
}

pub trait I2pNamingLookup {
    fn lookup(&self, name: &str) -> io::Result<DestHash>;
}

impl<T: I2pNamingLookup> I2pNamingLookup for std::sync::Arc<T> {
    fn lookup(&self, name: &str) -> io::Result<DestHash> {
        T::lookup(self, name)
    }
}
