use std::io::{self, Read, Write};

pub const PROTOCOL: &[u8; 19] = b"BitTorrent protocol";

pub const BLOCK_LEN: u32 = 16 * 1024;

pub const MAX_MESSAGE_LEN: u32 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockRequest {
    pub index: u32,
    pub begin: u32,
    pub length: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Message {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request(BlockRequest),
    Piece {
        index: u32,
        begin: u32,
        block: Vec<u8>,
    },
    Cancel(BlockRequest),
    HaveAll,
    HaveNone,
    SuggestPiece(u32),
    RejectRequest(BlockRequest),
    AllowedFast(u32),
    Extended {
        id: u8,
        payload: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnknownId(u8),
    BadLength,
    BlockTooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownId(id) => write!(f, "wire: unknown message id {id}"),
            Error::BadLength => write!(f, "wire: message body has the wrong length"),
            Error::BlockTooLarge => write!(f, "wire: block length exceeds the 16 KiB cap"),
        }
    }
}

impl std::error::Error for Error {}

const ID_CHOKE: u8 = 0;
const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_NOT_INTERESTED: u8 = 3;
const ID_HAVE: u8 = 4;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;
const ID_CANCEL: u8 = 8;
const ID_SUGGEST: u8 = 13;
const ID_HAVE_ALL: u8 = 14;
const ID_HAVE_NONE: u8 = 15;
const ID_REJECT: u8 = 16;
const ID_ALLOWED_FAST: u8 = 17;
const ID_EXTENDED: u8 = 20;

impl Message {
    pub fn parse(body: &[u8]) -> Result<Message, Error> {
        let Some((&id, rest)) = body.split_first() else {
            return Ok(Message::KeepAlive);
        };
        match id {
            ID_CHOKE => empty(rest, Message::Choke),
            ID_UNCHOKE => empty(rest, Message::Unchoke),
            ID_INTERESTED => empty(rest, Message::Interested),
            ID_NOT_INTERESTED => empty(rest, Message::NotInterested),
            ID_HAVE => Ok(Message::Have(u32_at(rest)?)),
            ID_BITFIELD => Ok(Message::Bitfield(rest.to_vec())),
            ID_REQUEST => Ok(Message::Request(block_request(rest)?)),
            ID_CANCEL => Ok(Message::Cancel(block_request(rest)?)),
            ID_PIECE => {
                if rest.len() < 8 {
                    return Err(Error::BadLength);
                }
                let index = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let begin = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let block = &rest[8..];
                if block.len() as u64 > u64::from(BLOCK_LEN) {
                    return Err(Error::BlockTooLarge);
                }
                Ok(Message::Piece {
                    index,
                    begin,
                    block: block.to_vec(),
                })
            }
            ID_SUGGEST => Ok(Message::SuggestPiece(u32_at(rest)?)),
            ID_HAVE_ALL => empty(rest, Message::HaveAll),
            ID_HAVE_NONE => empty(rest, Message::HaveNone),
            ID_REJECT => Ok(Message::RejectRequest(block_request(rest)?)),
            ID_ALLOWED_FAST => Ok(Message::AllowedFast(u32_at(rest)?)),
            ID_EXTENDED => {
                let Some((&sub, payload)) = rest.split_first() else {
                    return Err(Error::BadLength);
                };
                Ok(Message::Extended {
                    id: sub,
                    payload: payload.to_vec(),
                })
            }
            other => Err(Error::UnknownId(other)),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&[0, 0, 0, 0]);
        match self {
            Message::KeepAlive => {}
            Message::Choke => out.push(ID_CHOKE),
            Message::Unchoke => out.push(ID_UNCHOKE),
            Message::Interested => out.push(ID_INTERESTED),
            Message::NotInterested => out.push(ID_NOT_INTERESTED),
            Message::Have(index) => {
                out.push(ID_HAVE);
                out.extend_from_slice(&index.to_be_bytes());
            }
            Message::Bitfield(bits) => {
                out.push(ID_BITFIELD);
                out.extend_from_slice(bits);
            }
            Message::Request(b) => put_block(out, ID_REQUEST, *b),
            Message::Cancel(b) => put_block(out, ID_CANCEL, *b),
            Message::Piece {
                index,
                begin,
                block,
            } => {
                out.push(ID_PIECE);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(block);
            }
            Message::SuggestPiece(index) => {
                out.push(ID_SUGGEST);
                out.extend_from_slice(&index.to_be_bytes());
            }
            Message::HaveAll => out.push(ID_HAVE_ALL),
            Message::HaveNone => out.push(ID_HAVE_NONE),
            Message::RejectRequest(b) => put_block(out, ID_REJECT, *b),
            Message::AllowedFast(index) => {
                out.push(ID_ALLOWED_FAST);
                out.extend_from_slice(&index.to_be_bytes());
            }
            Message::Extended { id, payload } => {
                out.push(ID_EXTENDED);
                out.push(*id);
                out.extend_from_slice(payload);
            }
        }
        let body_len = u32::try_from(out.len() - start - 4).unwrap_or(u32::MAX);
        out[start..start + 4].copy_from_slice(&body_len.to_be_bytes());
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}

fn empty(rest: &[u8], msg: Message) -> Result<Message, Error> {
    if rest.is_empty() {
        Ok(msg)
    } else {
        Err(Error::BadLength)
    }
}

fn u32_at(rest: &[u8]) -> Result<u32, Error> {
    match rest {
        [a, b, c, d] => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(Error::BadLength),
    }
}

fn block_request(rest: &[u8]) -> Result<BlockRequest, Error> {
    let [i0, i1, i2, i3, b0, b1, b2, b3, l0, l1, l2, l3] = rest else {
        return Err(Error::BadLength);
    };
    let length = u32::from_be_bytes([*l0, *l1, *l2, *l3]);
    if length > BLOCK_LEN {
        return Err(Error::BlockTooLarge);
    }
    Ok(BlockRequest {
        index: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
        begin: u32::from_be_bytes([*b0, *b1, *b2, *b3]),
        length,
    })
}

fn put_block(out: &mut Vec<u8>, id: u8, b: BlockRequest) {
    out.push(id);
    out.extend_from_slice(&b.index.to_be_bytes());
    out.extend_from_slice(&b.begin.to_be_bytes());
    out.extend_from_slice(&b.length.to_be_bytes());
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handshake {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub extensions: Extensions,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Extensions {
    pub extended: bool,
    pub fast: bool,
}

pub const HANDSHAKE_LEN: usize = 68;

impl Handshake {
    #[must_use]
    pub fn encode(&self) -> [u8; HANDSHAKE_LEN] {
        let mut out = [0u8; HANDSHAKE_LEN];
        out[0] = 19;
        out[1..20].copy_from_slice(PROTOCOL);
        if self.extensions.fast {
            out[27] |= 0x04;
        }
        if self.extensions.extended {
            out[25] |= 0x10;
        }
        out[28..48].copy_from_slice(&self.info_hash);
        out[48..68].copy_from_slice(&self.peer_id);
        out
    }

    pub fn parse(buf: &[u8; HANDSHAKE_LEN]) -> Result<Handshake, HandshakeError> {
        if buf[0] != 19 || &buf[1..20] != PROTOCOL {
            return Err(HandshakeError::BadProtocol);
        }
        let mut info_hash = [0u8; 20];
        let mut peer_id = [0u8; 20];
        info_hash.copy_from_slice(&buf[28..48]);
        peer_id.copy_from_slice(&buf[48..68]);
        Ok(Handshake {
            info_hash,
            peer_id,
            extensions: Extensions {
                fast: buf[27] & 0x04 != 0,
                extended: buf[25] & 0x10 != 0,
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    BadProtocol,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("wire: not a BitTorrent handshake")
    }
}

impl std::error::Error for HandshakeError {}

pub fn read_frame<R: Read>(reader: &mut R, max_len: u32) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    read_frame_into(reader, max_len, &mut body)?;
    Ok(body)
}

pub fn read_frame_into<R: Read>(
    reader: &mut R,
    max_len: u32,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf);
    if len > max_len.min(MAX_MESSAGE_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wire: peer declared an oversized message",
        ));
    }
    body.clear();
    body.resize(len as usize, 0);
    reader.read_exact(body)
}

pub fn write_message<W: Write>(writer: &mut W, msg: &Message) -> io::Result<()> {
    writer.write_all(&msg.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(msg: &Message) {
        let frame = msg.encode();
        let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        assert_eq!(
            declared as usize,
            frame.len() - 4,
            "length prefix for {msg:?}"
        );
        let parsed = Message::parse(&frame[4..]).unwrap();
        assert_eq!(&parsed, msg);
    }

    #[test]
    fn all_messages_round_trip() {
        let block = BlockRequest {
            index: 3,
            begin: 16384,
            length: BLOCK_LEN,
        };
        for msg in [
            Message::KeepAlive,
            Message::Choke,
            Message::Unchoke,
            Message::Interested,
            Message::NotInterested,
            Message::Have(42),
            Message::Bitfield(vec![0xAB, 0xCD]),
            Message::Request(block),
            Message::Piece {
                index: 1,
                begin: 0,
                block: vec![9; 100],
            },
            Message::Cancel(block),
            Message::HaveAll,
            Message::HaveNone,
            Message::SuggestPiece(7),
            Message::RejectRequest(block),
            Message::AllowedFast(7),
            Message::Extended {
                id: 0,
                payload: b"d1:md6:ut_pexi1eee".to_vec(),
            },
        ] {
            roundtrip(&msg);
        }
    }

    #[test]
    fn keep_alive_is_empty_frame() {
        assert_eq!(Message::KeepAlive.encode(), vec![0, 0, 0, 0]);
        assert_eq!(Message::parse(&[]).unwrap(), Message::KeepAlive);
    }

    #[test]
    fn rejects_malformed_bodies() {
        assert_eq!(Message::parse(&[ID_CHOKE, 0]), Err(Error::BadLength));
        assert_eq!(Message::parse(&[ID_HAVE, 0, 0]), Err(Error::BadLength));
        assert_eq!(Message::parse(&[ID_REQUEST, 0, 0]), Err(Error::BadLength));
        assert_eq!(Message::parse(&[ID_EXTENDED]), Err(Error::BadLength));
        assert_eq!(Message::parse(&[99]), Err(Error::UnknownId(99)));
    }

    #[test]
    fn rejects_oversized_blocks() {
        let mut body = vec![ID_REQUEST];
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&(BLOCK_LEN + 1).to_be_bytes());
        assert_eq!(Message::parse(&body), Err(Error::BlockTooLarge));

        let mut body = vec![ID_PIECE];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend(vec![0u8; BLOCK_LEN as usize + 1]);
        assert_eq!(Message::parse(&body), Err(Error::BlockTooLarge));
    }

    #[test]
    fn handshake_round_trip_with_extensions() {
        let hs = Handshake {
            info_hash: [1; 20],
            peer_id: *b"-CV0001-abcdefghijkl",
            extensions: Extensions {
                extended: true,
                fast: true,
            },
        };
        let encoded = hs.encode();
        assert_eq!(encoded.len(), HANDSHAKE_LEN);
        assert_eq!(Handshake::parse(&encoded).unwrap(), hs);

        let plain = Handshake {
            extensions: Extensions::default(),
            ..hs
        };
        assert_eq!(Handshake::parse(&plain.encode()).unwrap(), plain);
    }

    #[test]
    fn handshake_rejects_wrong_protocol() {
        let mut buf = [0u8; HANDSHAKE_LEN];
        buf[0] = 19;
        buf[1..20].copy_from_slice(b"NotTorrent protocol");
        assert_eq!(Handshake::parse(&buf), Err(HandshakeError::BadProtocol));
    }

    #[test]
    fn framing_over_a_reader() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Message::Have(5)).unwrap();
        write_message(
            &mut buf,
            &Message::Piece {
                index: 0,
                begin: 0,
                block: vec![1, 2, 3],
            },
        )
        .unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let f1 = read_frame(&mut cursor, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(Message::parse(&f1).unwrap(), Message::Have(5));
        let f2 = read_frame(&mut cursor, MAX_MESSAGE_LEN).unwrap();
        assert_eq!(
            Message::parse(&f2).unwrap(),
            Message::Piece {
                index: 0,
                begin: 0,
                block: vec![1, 2, 3]
            }
        );
    }

    #[test]
    fn a_reused_frame_buffer_carries_nothing_between_messages() {
        let mut buf = Vec::new();
        write_message(
            &mut buf,
            &Message::Piece {
                index: 7,
                begin: 0,
                block: vec![0xAB; 4096],
            },
        )
        .unwrap();
        write_message(&mut buf, &Message::Have(5)).unwrap();
        write_message(&mut buf, &Message::KeepAlive).unwrap();
        write_message(&mut buf, &Message::Interested).unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let mut body = Vec::new();
        let expected = [
            Message::Piece {
                index: 7,
                begin: 0,
                block: vec![0xAB; 4096],
            },
            Message::Have(5),
            Message::KeepAlive,
            Message::Interested,
        ];
        for want in expected {
            read_frame_into(&mut cursor, MAX_MESSAGE_LEN, &mut body).unwrap();
            assert_eq!(Message::parse(&body).unwrap(), want);
        }
        assert!(read_frame_into(&mut cursor, MAX_MESSAGE_LEN, &mut body).is_err());
    }

    #[test]
    fn framing_rejects_oversized_declared_length() {
        let mut evil = Vec::new();
        evil.extend_from_slice(&(5000u32).to_be_bytes());
        let mut cursor = std::io::Cursor::new(evil);
        let err = read_frame(&mut cursor, 100).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
