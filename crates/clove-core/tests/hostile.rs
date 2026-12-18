use std::collections::BTreeMap;
use std::io::Cursor;

use clove_core::bencode::{self, Value as Ben};
use clove_core::{extension, http, json, magnet, metadata, metainfo, pex, resume, tracker, wire};

const ROUNDS: usize = 3_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        usize::try_from(self.next() % n as u64).unwrap_or(0)
    }
}

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    const INTERESTING: [u8; 12] = [
        0x00, 0x01, 0x7F, 0x80, 0xFF, b'0', b'9', b'-', b':', b'e', b'i', b'd',
    ];
    let mut out = input.to_vec();
    match rng.below(6) {
        0 if !out.is_empty() => {
            let at = rng.below(out.len());
            out[at] ^= 1 << rng.below(8);
        }
        1 if !out.is_empty() => {
            let at = rng.below(out.len());
            out[at] = INTERESTING[rng.below(INTERESTING.len())];
        }
        2 if !out.is_empty() => {
            let keep = rng.below(out.len());
            out.truncate(keep);
        }
        3 => {
            let at = rng.below(out.len() + 1);
            out.insert(at, INTERESTING[rng.below(INTERESTING.len())]);
        }
        4 if out.len() > 2 => {
            let at = rng.below(out.len() - 1);
            let len = 1 + rng.below(out.len() - at - 1);
            out.drain(at..at + len);
        }
        _ if !out.is_empty() => {
            let at = rng.below(out.len());
            let len = 1 + rng.below(out.len() - at);
            let run: Vec<u8> = out[at..at + len].to_vec();
            out.extend_from_slice(&run);
        }
        _ => {}
    }
    out
}

fn sweep(name: &str, seeds: &[Vec<u8>], seed_value: u64, mut parse: impl FnMut(&[u8])) {
    assert!(!seeds.is_empty(), "{name}: no seed inputs");
    let mut rng = Rng(seed_value);
    for seed in seeds {
        parse(seed);
    }
    for round in 0..ROUNDS {
        let seed = &seeds[rng.below(seeds.len())];
        let mut case = mutate(&mut rng, seed);
        for _ in 0..rng.below(3) {
            case = mutate(&mut rng, &case);
        }
        let _ = (name, round);
        parse(&case);
    }
}

fn count_nodes(value: &Ben) -> usize {
    match value {
        Ben::Bytes(_) | Ben::Int(_) => 1,
        Ben::List(items) => 1 + items.iter().map(count_nodes).sum::<usize>(),
        Ben::Dict(map) => 1 + map.values().map(count_nodes).sum::<usize>(),
    }
}

fn torrent_bytes() -> Vec<u8> {
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), Ben::Int(16_384));
    info.insert(b"name".to_vec(), Ben::Bytes(b"hostile.bin".to_vec()));
    info.insert(b"piece length".to_vec(), Ben::Int(16_384));
    info.insert(b"pieces".to_vec(), Ben::Bytes(vec![0x5A; 20]));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        Ben::Bytes(b"http://tracker.i2p/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), Ben::Dict(info));
    bencode::encode(&Ben::Dict(root))
}

fn resume_bytes() -> Vec<u8> {
    resume::Resume {
        info_hash: [0x11; 20],
        num_pieces: 12,
        have: vec![0b1010_1010, 0b1111_0000],
        verified: vec![0b1010_1010, 0b1111_0000],
        priorities: vec![1, 0, 2],
        uploaded: 4_096,
        downloaded: 8_192,
        paused: false,
        sequential: false,
        added: 1_800_000_000,
        pause_reason: 0,
        seed_ratio_milli: 0,
    }
    .encode()
}

#[test]
fn bencode_survives_hostile_input() {
    let seeds = vec![
        torrent_bytes(),
        bencode::encode(&Ben::Int(-42)),
        bencode::encode(&Ben::Bytes(vec![0xFF; 40])),
        bencode::encode(&Ben::List(vec![Ben::Int(0), Ben::Bytes(b"x".to_vec())])),
        b"d3:onei1e3:twod5:threeleee".to_vec(),
    ];
    sweep("bencode", &seeds, 0x5EED_0001, |case| {
        if let Ok(value) = bencode::decode(case) {
            let again =
                bencode::decode(&bencode::encode(&value)).expect("re-encoded bencode must decode");
            assert_eq!(again, value, "bencode round trip disagreed");
            assert!(
                count_nodes(&value) <= bencode::node_budget(case.len()),
                "more values than the node budget for {} bytes",
                case.len()
            );
        }
        let _ = bencode::decode_prefix(case);
    });
}

#[test]
fn metainfo_survives_hostile_input() {
    let seeds = vec![torrent_bytes()];
    sweep("metainfo", &seeds, 0x5EED_0002, |case| {
        if let Ok(meta) = metainfo::MetaInfo::parse(case) {
            assert!(!meta.pieces.is_empty(), "accepted a torrent with no pieces");
            assert!(meta.piece_length > 0, "accepted a zero piece length");
            assert!(meta.files.len() <= metainfo::MAX_FILES);
            assert!(meta.pieces.len() <= metainfo::MAX_PIECES as usize);
            assert!(
                meta.trackers.iter().map(Vec::len).sum::<usize>() <= metainfo::MAX_TRACKERS,
                "accepted more trackers than the cap"
            );
            let sum: u64 = meta.files.iter().map(|f| f.length).sum();
            assert_eq!(sum, meta.total_length, "file lengths disagree with total");
            let mut paths: Vec<&[String]> = meta.files.iter().map(|f| f.path.as_slice()).collect();
            paths.sort_unstable();
            for pair in paths.windows(2) {
                assert_ne!(pair[0], pair[1], "accepted two files with one path");
                assert!(
                    !pair[1].starts_with(pair[0]),
                    "accepted a file path that is also a directory"
                );
            }
            for file in &meta.files {
                assert!(!file.path.is_empty(), "accepted an empty file path");
                for part in &file.path {
                    assert!(part != "." && part != ".." && !part.contains('/'));
                    assert!(!part.contains('\0'), "accepted NUL in a path");
                    assert!(
                        part.len() <= metainfo::MAX_COMPONENT_BYTES,
                        "accepted a component longer than a filename"
                    );
                }
            }
            for part in meta.files.iter().flat_map(|f| &f.path) {
                let shown = clove_core::text::scrub(part);
                assert!(
                    !shown.chars().any(char::is_control),
                    "a control character survived scrubbing: {shown:?}"
                );
            }
            assert!(
                !clove_core::text::scrub(&meta.name)
                    .chars()
                    .any(char::is_control),
                "a control character survived scrubbing the torrent name"
            );
        }
        let _ = metainfo::MetaInfo::from_info_dict(case);
    });
}

#[test]
fn resume_survives_hostile_input() {
    let seeds = vec![resume_bytes()];
    sweep("resume", &seeds, 0x5EED_0003, |case| {
        if let Ok(state) = resume::Resume::decode(case) {
            assert_eq!(
                state.have.len(),
                resume::bitfield_len(state.num_pieces),
                "have bitfield length disagrees with num_pieces"
            );
            assert_eq!(state.verified.len(), resume::bitfield_len(state.num_pieces));
            assert!(state.priorities.iter().all(|&p| p <= 2));
            let again = resume::Resume::decode(&state.encode()).expect("re-encoded resume decodes");
            assert_eq!(again, state, "resume round trip disagreed");
        }
    });
}

#[test]
fn json_survives_hostile_input() {
    let seeds = vec![
        br#"{"a":1,"b":[true,false,null],"c":{"d":"e"}}"#.to_vec(),
        r#"[-1.5e10,0,"\u00e9\ud83d\ude00","\\\/\b\f\n\r\t"]"#
            .as_bytes()
            .to_vec(),
        b"{}".to_vec(),
        b"[1e15,911111111111111111e1,-1e308,123456789012345678901234567890,1e400,0.5]".to_vec(),
    ];
    sweep("json", &seeds, 0x5EED_0004, |case| {
        if let Ok(text) = std::str::from_utf8(case)
            && let Ok(value) = json::parse(text)
        {
            let encoded = value.encode();
            let again = json::parse(&encoded).expect("re-encoded JSON parses");
            assert_eq!(again, value, "JSON round trip disagreed");
            assert!(
                !encoded.chars().any(char::is_control),
                "the JSON encoder emitted a control character"
            );
        }
        let _ = json::parse(&String::from_utf8_lossy(case));
    });
}

#[test]
fn http_survives_hostile_input() {
    let seeds = vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello".to_vec(),
        b"HTTP/1.0 404 Not Found\r\n\r\nbody-to-close".to_vec(),
        b"GET /v1/torrents?verbose=1 HTTP/1.1\r\nHost: clove\r\nX-Clove-Token: t\r\n\r\n".to_vec(),
        b"POST /v1/torrents HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody".to_vec(),
    ];
    sweep("http", &seeds, 0x5EED_0005, |case| {
        let _ = http::read_response(&mut Cursor::new(case), 64 * 1024);
        let _ = http::read_request(&mut Cursor::new(case), 64 * 1024);
        let _ = http::percent_decode(&String::from_utf8_lossy(case));
    });
}

#[test]
fn tracker_responses_survive_hostile_input() {
    let mut compact = b"d8:intervali1800e5:peers64:".to_vec();
    compact.extend_from_slice(&[0xAB; 64]);
    compact.push(b'e');
    let seeds = vec![
        compact,
        b"d14:failure reason17:torrent not founde".to_vec(),
        b"d8:intervali60e12:min intervali30e5:peers0:e".to_vec(),
    ];
    sweep("tracker", &seeds, 0x5EED_0006, |case| {
        if let Ok(response) = tracker::parse_response(case) {
            let mut state = tracker::AnnounceState::new();
            let now = 1_000_000u64;
            state.on_success(now, response.interval, tracker::Event::Periodic);
            let floor = tracker::MIN_ANNOUNCE_INTERVAL.as_secs();
            assert!(
                !state.due(now + floor - 1),
                "a hostile interval got us announcing inside the {floor}s floor"
            );
            let ceiling = tracker::MAX_ANNOUNCE_INTERVAL.as_secs();
            assert!(
                state.due(now + ceiling),
                "a hostile interval pushed the next announce past the {ceiling}s ceiling"
            );
            let mut with_min = tracker::AnnounceState::new();
            with_min.on_success_with_min(
                now,
                response.interval,
                response.min_interval,
                tracker::Event::Periodic,
            );
            assert!(!with_min.due(now + floor - 1) && with_min.due(now + ceiling));
        }
    });
}

#[test]
fn wire_messages_survive_hostile_input() {
    let seeds = vec![
        vec![0u8],
        vec![4, 0, 0, 0, 7],
        vec![5, 0xFF, 0x0F],
        vec![6, 0, 0, 0, 1, 0, 0, 0x40, 0, 0, 0, 0x40, 0],
        {
            let mut piece = vec![7, 0, 0, 0, 2, 0, 0, 0, 0];
            piece.extend_from_slice(&[0x5A; 64]);
            piece
        },
        vec![20, 0, b'd', b'e'],
    ];
    sweep("wire", &seeds, 0x5EED_0007, |case| {
        let _ = wire::Message::parse(case);
        let mut buf = [0u8; wire::HANDSHAKE_LEN];
        let take = case.len().min(wire::HANDSHAKE_LEN);
        buf[..take].copy_from_slice(&case[..take]);
        let _ = wire::Handshake::parse(&buf);
    });
}

#[test]
fn extension_payloads_survive_hostile_input() {
    let mut pex_payload = b"d5:added64:".to_vec();
    pex_payload.extend_from_slice(&[0x11; 64]);
    pex_payload.extend_from_slice(b"7:dropped32:");
    pex_payload.extend_from_slice(&[0x22; 32]);
    pex_payload.push(b'e');

    let mut metadata_payload = b"d8:msg_typei1e5:piecei0e10:total_sizei20eee".to_vec();
    metadata_payload.extend_from_slice(&[0x33; 20]);

    let handshake = b"d1:md9:ut_metadatai2e7:i2p_pexi1ee13:metadata_sizei20ee".to_vec();

    sweep("pex", &[pex_payload], 0x5EED_0008, |case| {
        if let Ok(message) = pex::PexMessage::parse(case) {
            assert!(message.added.len() + message.dropped.len() <= pex::MAX_PEX_PEERS);
        }
    });
    sweep("metadata", &[metadata_payload], 0x5EED_0009, |case| {
        let _ = metadata::MetadataMessage::parse(case);
    });
    sweep("extension", &[handshake], 0x5EED_000A, |case| {
        let _ = extension::Handshake::parse(case);
    });
}

#[test]
fn magnet_uris_survive_hostile_input() {
    let seeds = vec![
        b"magnet:?xt=urn:btih:58e2fc46a8dc57c78191f079648750b0644d03a2&dn=demo\
          &tr=http%3A%2F%2Ftracker.i2p%2Fannounce"
            .to_vec(),
        b"magnet:?xt=urn:btih:MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U".to_vec(),
    ];
    sweep("magnet", &seeds, 0x5EED_000B, |case| {
        let text = String::from_utf8_lossy(case);
        if let Ok(link) = magnet::Magnet::parse(&text) {
            assert!(link.trackers.len() <= metainfo::MAX_TRACKERS);
            for url in &link.trackers {
                assert!(
                    url.to_ascii_lowercase().contains(".i2p"),
                    "magnet parser kept a non-I2P tracker: {url}"
                );
            }
        }
    });
}
