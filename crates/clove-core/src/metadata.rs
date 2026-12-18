use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use sha1::{Digest, Sha1};

use crate::bencode::{self, Value};

pub const METADATA_PIECE_LEN: usize = 16 * 1024;

pub const MAX_METADATA_SIZE: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataMessage {
    Request {
        piece: u32,
    },
    Data {
        piece: u32,
        total_size: u32,
        data: Vec<u8>,
    },
    Reject {
        piece: u32,
    },
}

impl MetadataMessage {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut dict = BTreeMap::new();
        let (msg_type, piece, extra) = match self {
            MetadataMessage::Request { piece } => (0, *piece, None),
            MetadataMessage::Reject { piece } => (2, *piece, None),
            MetadataMessage::Data {
                piece,
                total_size,
                data,
            } => (1, *piece, Some((*total_size, data))),
        };
        dict.insert(b"msg_type".to_vec(), Value::Int(msg_type));
        dict.insert(b"piece".to_vec(), Value::Int(i64::from(piece)));
        if let Some((total_size, _)) = extra {
            dict.insert(b"total_size".to_vec(), Value::Int(i64::from(total_size)));
        }
        let mut out = bencode::encode(&Value::Dict(dict));
        if let Some((_, data)) = extra {
            out.extend_from_slice(data);
        }
        out
    }

    pub fn parse(payload: &[u8]) -> Result<MetadataMessage, Error> {
        let (header, consumed) = bencode::decode_prefix(payload).map_err(|_| Error::Malformed)?;
        let piece = header
            .get(b"piece")
            .and_then(Value::as_int)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::Malformed)?;
        match header.get(b"msg_type").and_then(Value::as_int) {
            Some(0) => Ok(MetadataMessage::Request { piece }),
            Some(2) => Ok(MetadataMessage::Reject { piece }),
            Some(1) => {
                let total_size = header
                    .get(b"total_size")
                    .and_then(Value::as_int)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(Error::Malformed)?;
                let data = payload[consumed..].to_vec();
                if data.len() > METADATA_PIECE_LEN {
                    return Err(Error::PieceTooLarge);
                }
                Ok(MetadataMessage::Data {
                    piece,
                    total_size,
                    data,
                })
            }
            _ => Err(Error::Malformed),
        }
    }
}

pub struct MetadataAssembler {
    total_size: usize,
    pieces: Vec<Option<Vec<u8>>>,
    have: usize,
}

impl MetadataAssembler {
    pub fn new(total_size: usize) -> Result<Self, Error> {
        if total_size == 0 || total_size > MAX_METADATA_SIZE {
            return Err(Error::BadSize);
        }
        let num_pieces = total_size.div_ceil(METADATA_PIECE_LEN);
        Ok(MetadataAssembler {
            total_size,
            pieces: vec![None; num_pieces],
            have: 0,
        })
    }

    #[must_use]
    pub fn num_pieces(&self) -> u32 {
        u32::try_from(self.pieces.len()).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn piece_len(&self, index: u32) -> usize {
        let start = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_mul(METADATA_PIECE_LEN));
        let Some(start) = start else {
            return 0;
        };
        if start >= self.total_size {
            return 0;
        }
        (self.total_size - start).min(METADATA_PIECE_LEN)
    }

    pub fn missing(&self) -> impl Iterator<Item = u32> + '_ {
        self.pieces
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.is_none().then_some(u32::try_from(i).unwrap_or(u32::MAX)))
    }

    pub fn add_piece(&mut self, index: u32, data: &[u8]) -> Result<(), Error> {
        let slot = usize::try_from(index)
            .ok()
            .filter(|&i| i < self.pieces.len());
        let Some(slot) = slot else {
            return Err(Error::BadPiece);
        };
        if data.len() != self.piece_len(index) {
            return Err(Error::BadPiece);
        }
        if self.pieces[slot].is_none() {
            self.pieces[slot] = Some(data.to_vec());
            self.have += 1;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.have == self.pieces.len()
    }

    #[must_use]
    pub fn finish(&self, expected_info_hash: [u8; 20]) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.total_size);
        for piece in &self.pieces {
            bytes.extend_from_slice(piece.as_ref()?);
        }
        let got: [u8; 20] = Sha1::digest(&bytes).into();
        (got == expected_info_hash).then_some(bytes)
    }
}

pub const METADATA_REQUEST_LIMIT: u32 = 128;

pub const METADATA_REQUEST_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct MetadataRequestBudget {
    limit: u32,
    window: Duration,
    window_start: Option<Instant>,
    used: u32,
}

impl Default for MetadataRequestBudget {
    fn default() -> Self {
        Self::new(METADATA_REQUEST_LIMIT, METADATA_REQUEST_WINDOW)
    }
}

impl MetadataRequestBudget {
    #[must_use]
    pub fn new(limit: u32, window: Duration) -> Self {
        MetadataRequestBudget {
            limit,
            window,
            window_start: None,
            used: 0,
        }
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        let expired = self
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= self.window);
        if expired {
            self.window_start = Some(now);
            self.used = 0;
        }
        if self.used >= self.limit {
            return false;
        }
        self.used += 1;
        true
    }

    #[must_use]
    pub fn remaining(&self) -> u32 {
        self.limit.saturating_sub(self.used)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    PieceTooLarge,
    BadSize,
    BadPiece,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed => f.write_str("ut_metadata: malformed message"),
            Error::PieceTooLarge => f.write_str("ut_metadata: piece exceeds 16 KiB"),
            Error::BadSize => f.write_str("ut_metadata: bad advertised total size"),
            Error::BadPiece => f.write_str("ut_metadata: piece index or length invalid"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_round_trips() {
        for msg in [
            MetadataMessage::Request { piece: 3 },
            MetadataMessage::Reject { piece: 7 },
            MetadataMessage::Data {
                piece: 0,
                total_size: 100,
                data: vec![9; 50],
            },
        ] {
            assert_eq!(MetadataMessage::parse(&msg.encode()).unwrap(), msg);
        }
    }

    #[test]
    fn data_message_separates_header_from_bytes() {
        let msg = MetadataMessage::Data {
            piece: 1,
            total_size: 20000,
            data: vec![0xAB; 3616],
        };
        let encoded = msg.encode();
        assert!(encoded.ends_with(&[0xAB; 3616]));
        assert_eq!(MetadataMessage::parse(&encoded).unwrap(), msg);
    }

    #[test]
    fn rejects_oversized_piece_and_garbage() {
        let msg = MetadataMessage::Data {
            piece: 0,
            total_size: 999_999,
            data: vec![0; METADATA_PIECE_LEN + 1],
        };
        assert_eq!(
            MetadataMessage::parse(&msg.encode()),
            Err(Error::PieceTooLarge)
        );
        assert_eq!(MetadataMessage::parse(b"garbage"), Err(Error::Malformed));
    }

    #[test]
    fn request_budget_limits_a_peer_per_window() {
        let window = Duration::from_secs(10);
        let mut budget = MetadataRequestBudget::new(3, window);
        let t0 = Instant::now();
        assert_eq!(budget.remaining(), 3);
        assert!(budget.allow(t0));
        assert!(budget.allow(t0 + Duration::from_secs(1)));
        assert!(budget.allow(t0 + Duration::from_secs(2)));
        assert_eq!(budget.remaining(), 0);
        for s in 3..10 {
            assert!(!budget.allow(t0 + Duration::from_secs(s)), "at +{s}s");
        }
        assert!(budget.allow(t0 + window));
        assert_eq!(budget.remaining(), 2);
        assert!(budget.allow(t0 + window * 5));
        assert_eq!(budget.remaining(), 2);

        let mut default = MetadataRequestBudget::default();
        let served = (0..=METADATA_REQUEST_LIMIT)
            .filter(|_| default.allow(t0))
            .count();
        assert_eq!(served, usize::try_from(METADATA_REQUEST_LIMIT).unwrap());
        assert!(
            MAX_METADATA_SIZE / METADATA_PIECE_LEN
                <= usize::try_from(METADATA_REQUEST_LIMIT).unwrap() * 4
        );
    }

    #[test]
    fn assembler_rejects_absurd_size() {
        assert_eq!(MetadataAssembler::new(0).err(), Some(Error::BadSize));
        assert_eq!(
            MetadataAssembler::new(MAX_METADATA_SIZE + 1).err(),
            Some(Error::BadSize)
        );
    }

    #[test]
    fn assembles_and_verifies() {
        let mut info: Vec<u8> = (0..METADATA_PIECE_LEN)
            .map(|i| u8::try_from(i % 256).unwrap_or(0))
            .collect();
        info.extend(std::iter::repeat_n(0xEE, 100));
        let hash: [u8; 20] = Sha1::digest(&info).into();

        let mut asm = MetadataAssembler::new(info.len()).unwrap();
        assert_eq!(asm.num_pieces(), 2);
        assert_eq!(asm.missing().collect::<Vec<_>>(), vec![0, 1]);

        asm.add_piece(1, &info[METADATA_PIECE_LEN..]).unwrap();
        assert!(!asm.is_complete());
        assert_eq!(asm.missing().collect::<Vec<_>>(), vec![0]);
        asm.add_piece(0, &info[..METADATA_PIECE_LEN]).unwrap();
        assert!(asm.is_complete());

        assert_eq!(asm.finish(hash), Some(info.clone()));
        assert_eq!(asm.finish([0; 20]), None);
    }

    #[test]
    fn assembler_rejects_bad_pieces() {
        let mut asm = MetadataAssembler::new(200).unwrap();
        assert_eq!(asm.add_piece(5, &[0; 200]), Err(Error::BadPiece));
        for huge in [1 << 18, u32::MAX / 2, u32::MAX] {
            assert_eq!(asm.piece_len(huge), 0, "index {huge}");
            assert_eq!(asm.add_piece(huge, &[]), Err(Error::BadPiece));
        }
        assert_eq!(asm.add_piece(0, &[0; 199]), Err(Error::BadPiece));
        assert!(asm.add_piece(0, &[0; 200]).is_ok());
    }
}
