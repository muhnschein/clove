use i2pnet::DestHash;

use crate::bencode::{self, Value};

pub const MAX_PEX_PEERS: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PexMessage {
    pub added: Vec<DestHash>,
    pub dropped: Vec<DestHash>,
}

impl PexMessage {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.dropped.is_empty()
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut root = std::collections::BTreeMap::new();
        root.insert(b"added".to_vec(), Value::Bytes(pack(&self.added)));
        root.insert(b"dropped".to_vec(), Value::Bytes(pack(&self.dropped)));
        bencode::encode(&Value::Dict(root))
    }

    pub fn parse(payload: &[u8]) -> Result<PexMessage, Error> {
        let root = bencode::decode(payload).map_err(|_| Error::Malformed)?;
        let added = unpack(root.get(b"added"))?;
        let dropped = unpack(root.get(b"dropped"))?;
        if added.len() + dropped.len() > MAX_PEX_PEERS {
            return Err(Error::TooManyPeers);
        }
        Ok(PexMessage { added, dropped })
    }
}

fn pack(peers: &[DestHash]) -> Vec<u8> {
    let mut out = Vec::with_capacity(peers.len() * 32);
    for p in peers {
        out.extend_from_slice(&p.0);
    }
    out
}

fn unpack(field: Option<&Value>) -> Result<Vec<DestHash>, Error> {
    let bytes = match field {
        Some(Value::Bytes(b)) => b.as_slice(),
        Some(_) => return Err(Error::Malformed),
        None => return Ok(Vec::new()),
    };
    if !bytes.len().is_multiple_of(32) {
        return Err(Error::Malformed);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    TooManyPeers,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed => f.write_str("i2p_pex: malformed message"),
            Error::TooManyPeers => f.write_str("i2p_pex: too many peers (spam)"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let msg = PexMessage {
            added: vec![DestHash([1; 32]), DestHash([2; 32])],
            dropped: vec![DestHash([3; 32])],
        };
        assert_eq!(PexMessage::parse(&msg.encode()).unwrap(), msg);
    }

    #[test]
    fn empty_message() {
        let msg = PexMessage::default();
        assert!(msg.is_empty());
        assert_eq!(PexMessage::parse(&msg.encode()).unwrap(), msg);
    }

    #[test]
    fn absent_fields_are_empty() {
        let payload = bencode::encode(&Value::Dict(std::collections::BTreeMap::new()));
        assert_eq!(PexMessage::parse(&payload).unwrap(), PexMessage::default());
    }

    #[test]
    fn rejects_misaligned_hashes() {
        let payload = bencode::encode(&{
            let mut m = std::collections::BTreeMap::new();
            m.insert(b"added".to_vec(), Value::Bytes(vec![0u8; 40]));
            Value::Dict(m)
        });
        assert_eq!(PexMessage::parse(&payload), Err(Error::Malformed));
    }

    #[test]
    fn rejects_pex_spam() {
        let payload = bencode::encode(&{
            let mut m = std::collections::BTreeMap::new();
            m.insert(
                b"added".to_vec(),
                Value::Bytes(vec![0u8; 32 * (MAX_PEX_PEERS + 1)]),
            );
            Value::Dict(m)
        });
        assert_eq!(PexMessage::parse(&payload), Err(Error::TooManyPeers));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(PexMessage::parse(b"xxx"), Err(Error::Malformed));
    }
}
