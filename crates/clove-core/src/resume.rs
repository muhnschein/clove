use std::collections::BTreeMap;
use std::fmt;

use crate::bencode::{self, Value};

pub const VERSION: i64 = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resume {
    pub info_hash: [u8; 20],
    pub num_pieces: u32,
    pub have: Vec<u8>,
    pub verified: Vec<u8>,
    pub priorities: Vec<u8>,
    pub uploaded: u64,
    pub downloaded: u64,
    pub paused: bool,
    pub sequential: bool,
    pub added: u64,
    pub pause_reason: i64,
    pub seed_ratio_milli: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Bencode(bencode::Error),
    FutureVersion(i64),
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bencode(e) => write!(f, "resume: {e}"),
            Error::FutureVersion(v) => write!(
                f,
                "resume: file has format version {v}, this clove reads up to {VERSION}; refusing to touch it (upgrade clove or restore the older state file)"
            ),
            Error::Invalid(what) => write!(f, "resume: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<bencode::Error> for Error {
    fn from(e: bencode::Error) -> Self {
        Error::Bencode(e)
    }
}

#[must_use]
pub fn bitfield_len(num_pieces: u32) -> usize {
    num_pieces.div_ceil(8) as usize
}

const KEYS: [&[u8]; 14] = [
    b"version",
    b"info_hash",
    b"num_pieces",
    b"have",
    b"verified",
    b"priorities",
    b"uploaded",
    b"downloaded",
    b"trackers",
    b"paused",
    b"sequential",
    b"added",
    b"pause_reason",
    b"seed_ratio_milli",
];

struct Optional {
    paused: bool,
    sequential: bool,
    added: u64,
    pause_reason: i64,
    seed_ratio_milli: u64,
}

fn optional_fields(root: &Value) -> Optional {
    Optional {
        paused: root
            .get(b"paused")
            .and_then(Value::as_int)
            .is_some_and(|n| n != 0),
        sequential: root
            .get(b"sequential")
            .and_then(Value::as_int)
            .is_some_and(|n| n != 0),
        added: root
            .get(b"added")
            .and_then(Value::as_int)
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0),
        pause_reason: root
            .get(b"pause_reason")
            .and_then(Value::as_int)
            .unwrap_or(0),
        seed_ratio_milli: root
            .get(b"seed_ratio_milli")
            .and_then(Value::as_int)
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0),
    }
}

impl Resume {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut map = BTreeMap::new();
        let mut put = |key: &[u8], value: Value| {
            map.insert(key.to_vec(), value);
        };
        put(b"version", Value::Int(VERSION));
        put(b"info_hash", Value::Bytes(self.info_hash.to_vec()));
        put(b"num_pieces", Value::Int(i64::from(self.num_pieces)));
        put(b"have", Value::Bytes(self.have.clone()));
        put(b"verified", Value::Bytes(self.verified.clone()));
        put(b"priorities", Value::Bytes(self.priorities.clone()));
        put(
            b"uploaded",
            Value::Int(i64::try_from(self.uploaded).unwrap_or(i64::MAX)),
        );
        put(
            b"downloaded",
            Value::Int(i64::try_from(self.downloaded).unwrap_or(i64::MAX)),
        );
        put(b"paused", Value::Int(i64::from(self.paused)));
        put(b"sequential", Value::Int(i64::from(self.sequential)));
        put(
            b"added",
            Value::Int(i64::try_from(self.added).unwrap_or(i64::MAX)),
        );
        put(b"pause_reason", Value::Int(self.pause_reason));
        put(
            b"seed_ratio_milli",
            Value::Int(i64::try_from(self.seed_ratio_milli).unwrap_or(i64::MAX)),
        );
        bencode::encode(&Value::Dict(map))
    }

    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let root = bencode::decode(input)?;
        let dict = root
            .as_dict()
            .ok_or(Error::Invalid("top level is not a dictionary"))?;

        let version = root
            .get(b"version")
            .and_then(Value::as_int)
            .ok_or(Error::Invalid("missing version"))?;
        if version > VERSION {
            return Err(Error::FutureVersion(version));
        }
        if version < 1 {
            return Err(Error::Invalid("nonsense version"));
        }
        for key in dict.keys() {
            if !KEYS.contains(&key.as_slice()) {
                return Err(Error::Invalid("unknown key: version discipline violated"));
            }
        }

        let info_hash_raw = root
            .get(b"info_hash")
            .and_then(Value::as_bytes)
            .ok_or(Error::Invalid("missing info_hash"))?;
        let info_hash: [u8; 20] = info_hash_raw
            .try_into()
            .map_err(|_| Error::Invalid("info_hash is not 20 bytes"))?;

        let num_pieces = root
            .get(b"num_pieces")
            .and_then(Value::as_int)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or(Error::Invalid("bad num_pieces"))?;

        let have = bitfield(&root, b"have", num_pieces)?;
        let verified = bitfield(&root, b"verified", num_pieces)?;
        if verified.iter().zip(&have).any(|(&v, &h)| v & !h != 0) {
            return Err(Error::Invalid("verified claims a piece have does not"));
        }

        let priorities = root
            .get(b"priorities")
            .and_then(Value::as_bytes)
            .ok_or(Error::Invalid("missing priorities"))?
            .to_vec();
        if priorities.iter().any(|&p| p > 2) {
            return Err(Error::Invalid("priority out of range"));
        }

        let uploaded = counter(&root, b"uploaded")?;
        let downloaded = counter(&root, b"downloaded")?;

        let Optional {
            paused,
            sequential,
            added,
            pause_reason,
            seed_ratio_milli,
        } = optional_fields(&root);

        Ok(Resume {
            info_hash,
            num_pieces,
            have,
            verified,
            priorities,
            uploaded,
            downloaded,
            paused,
            sequential,
            added,
            pause_reason,
            seed_ratio_milli,
        })
    }
}

fn bitfield(root: &Value, key: &[u8], num_pieces: u32) -> Result<Vec<u8>, Error> {
    let bytes = root
        .get(key)
        .and_then(Value::as_bytes)
        .ok_or(Error::Invalid("missing bitfield"))?;
    if bytes.len() != bitfield_len(num_pieces) {
        return Err(Error::Invalid("bitfield length disagrees with num_pieces"));
    }
    let used = num_pieces % 8;
    if used != 0 {
        let mask = 0xFF_u8 >> used;
        if bytes.last().is_some_and(|&last| last & mask != 0) {
            return Err(Error::Invalid("bitfield has bits set past num_pieces"));
        }
    }
    Ok(bytes.to_vec())
}

fn counter(root: &Value, key: &[u8]) -> Result<u64, Error> {
    root.get(key)
        .and_then(Value::as_int)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(Error::Invalid("bad byte counter"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Resume {
        Resume {
            info_hash: [7; 20],
            num_pieces: 10,
            have: vec![0b1010_1010, 0b1100_0000],
            verified: vec![0b1010_1010, 0b1000_0000],
            priorities: vec![1, 0, 2],
            uploaded: 12345,
            downloaded: 67890,
            paused: true,
            sequential: true,
            added: 1_800_000_000,
            pause_reason: 1,
            seed_ratio_milli: 1_500,
        }
    }

    #[test]
    fn round_trips() {
        let r = sample();
        assert_eq!(Resume::decode(&r.encode()).unwrap(), r);
    }

    #[test]
    fn paused_round_trips_both_ways() {
        for paused in [false, true] {
            let mut r = sample();
            r.paused = paused;
            assert_eq!(Resume::decode(&r.encode()).unwrap().paused, paused);
        }
    }

    #[test]
    fn a_file_without_paused_reads_as_not_paused() {
        let mut r = sample();
        r.paused = false;
        let encoded = r.encode();
        let needle = b"6:pausedi0e";
        let pos = encoded
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        let mut stripped = encoded[..pos].to_vec();
        stripped.extend_from_slice(&encoded[pos + needle.len()..]);
        assert!(!Resume::decode(&stripped).unwrap().paused);
    }

    #[test]
    fn a_file_without_sequential_reads_as_rarest_first() {
        let mut r = sample();
        r.sequential = false;
        let encoded = r.encode();
        let needle = b"10:sequentiali0e";
        let pos = encoded
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        let mut stripped = encoded[..pos].to_vec();
        stripped.extend_from_slice(&encoded[pos + needle.len()..]);
        assert!(!Resume::decode(&stripped).unwrap().sequential);
    }

    #[test]
    fn a_file_without_added_sorts_first() {
        let mut r = sample();
        r.added = 0;
        let encoded = r.encode();
        let needle = b"5:addedi0e";
        let pos = encoded
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("the encoder writes `added`");
        let mut stripped = encoded[..pos].to_vec();
        stripped.extend_from_slice(&encoded[pos + needle.len()..]);
        assert_eq!(Resume::decode(&stripped).unwrap().added, 0);

        let mut negative = sample();
        negative.added = 0;
        let encoded = negative.encode();
        let mut patched = Vec::new();
        let pos = encoded
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("the encoder writes `added`");
        patched.extend_from_slice(&encoded[..pos]);
        patched.extend_from_slice(b"5:addedi-5e");
        patched.extend_from_slice(&encoded[pos + needle.len()..]);
        assert_eq!(Resume::decode(&patched).unwrap().added, 0);
    }

    #[test]
    fn refuses_the_future_cleanly() {
        let encoded = sample().encode();
        let current = format!("7:versioni{VERSION}e").into_bytes();
        let future = format!("7:versioni{}e", VERSION + 1).into_bytes();
        let pos = encoded
            .windows(current.len())
            .position(|w| w == current.as_slice())
            .expect("the encoder writes the current version");
        let mut r = encoded[..pos].to_vec();
        r.extend_from_slice(&future);
        r.extend_from_slice(&encoded[pos + current.len()..]);

        match Resume::decode(&r) {
            Err(Error::FutureVersion(v)) if v == VERSION + 1 => {}
            other => panic!("expected FutureVersion({}), got {other:?}", VERSION + 1),
        }
        assert!(Resume::decode(&encoded).is_ok());
    }

    #[test]
    fn a_v5_file_with_its_trackers_still_loads() {
        let encoded = sample().encode();
        let at = encoded
            .windows(10)
            .position(|w| w == b"8:uploaded")
            .expect("the encoder writes `uploaded`");
        let mut v5 = encoded[..at].to_vec();
        v5.extend_from_slice(b"8:trackersll21:http://tracker.i2p/aeee");
        v5.extend_from_slice(&encoded[at..]);

        let current = format!("7:versioni{VERSION}e").into_bytes();
        let pos = v5
            .windows(current.len())
            .position(|w| w == current.as_slice())
            .expect("the encoder writes the current version");
        let mut older = v5[..pos].to_vec();
        older.extend_from_slice(b"7:versioni5e");
        older.extend_from_slice(&v5[pos + current.len()..]);

        let read = Resume::decode(&older).expect("a v5 file must still load");
        assert_eq!(read.info_hash, sample().info_hash);
        assert_eq!(read.uploaded, sample().uploaded);
        let rewritten = read.encode();
        assert!(
            !rewritten.windows(8).any(|w| w == b"trackers"),
            "the retired key was written back out"
        );
    }

    #[test]
    fn refuses_unknown_keys() {
        let valid = sample().encode();
        let mut evil = b"d5:extrai1e".to_vec();
        evil.extend_from_slice(&valid[1..]);
        assert_eq!(
            Resume::decode(&evil),
            Err(Error::Invalid("unknown key: version discipline violated"))
        );
    }

    #[test]
    fn validates_bitfields() {
        let mut r = sample();
        r.have = vec![0xFF];
        assert!(matches!(
            Resume::decode(&r.encode()),
            Err(Error::Invalid(_))
        ));

        let mut r = sample();
        r.verified = vec![0xFF, 0b1100_0001];
        assert!(matches!(
            Resume::decode(&r.encode()),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn validates_fields() {
        let mut r = sample();
        r.priorities = vec![3];
        assert!(matches!(
            Resume::decode(&r.encode()),
            Err(Error::Invalid(_))
        ));

        for garbage in [&b""[..], b"le", b"d1:ai1ee", b"i42e"] {
            assert!(Resume::decode(garbage).is_err(), "accepted {garbage:?}");
        }
    }

    #[test]
    fn truncation_or_flips_never_pass() {
        let valid = sample().encode();
        for cut in 0..valid.len() {
            assert!(
                Resume::decode(&valid[..cut]).is_err(),
                "prefix {cut} decoded"
            );
        }
    }
}
