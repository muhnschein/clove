#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clove_core::bencode::{self, Value as Ben};
use clove_core::bitfield::Bitfield;
use clove_core::metainfo::MetaInfo;
use clove_core::picker::Mode;
use clove_core::storage::Storage;
use clove_core::torrent::Torrent;
use clove_core::wire::{self, BLOCK_LEN, Handshake, Message};
use i2pnet::mock::{MockNet, MockStream};
use i2pnet::{DestHash, I2pDialer};
use sha1::{Digest, Sha1};

const DEADLINE: Duration = Duration::from_secs(20);

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static C: AtomicU32 = AtomicU32::new(0);
        let n = C.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("clove-evil-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).expect("temp dir");
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn content() -> Vec<u8> {
    (0..(4 * BLOCK_LEN + 500))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect()
}

fn meta_for(content: &[u8]) -> MetaInfo {
    meta_with(content, false)
}

fn private_meta_for(content: &[u8]) -> MetaInfo {
    meta_with(content, true)
}

fn meta_with(content: &[u8], private: bool) -> MetaInfo {
    meta_shaped(content, BLOCK_LEN, private)
}

fn meta_shaped(content: &[u8], piece_length: u32, private: bool) -> MetaInfo {
    let pieces: Vec<u8> = content
        .chunks(piece_length as usize)
        .flat_map(|c| <[u8; 20]>::from(Sha1::digest(c)))
        .collect();
    let mut info = BTreeMap::new();
    info.insert(b"name".to_vec(), Ben::Bytes(b"evil".to_vec()));
    info.insert(b"piece length".to_vec(), Ben::Int(i64::from(piece_length)));
    info.insert(b"pieces".to_vec(), Ben::Bytes(pieces));
    info.insert(
        b"length".to_vec(),
        Ben::Int(i64::try_from(content.len()).expect("fixture fits in i64")),
    );
    if private {
        info.insert(b"private".to_vec(), Ben::Int(1));
    }
    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), Ben::Dict(info));
    MetaInfo::parse(&bencode::encode(&Ben::Dict(root))).expect("fixture parses")
}

fn seeding_torrent(meta: &MetaInfo, content: &[u8], dir: &TempDir) -> Arc<Torrent> {
    let storage = Arc::new(Storage::create(meta, &dir.0, false).expect("storage"));
    for p in 0..storage.num_pieces() {
        let start = p as usize * BLOCK_LEN as usize;
        let end = (start + storage.piece_len(p) as usize).min(content.len());
        storage
            .write_block(p, 0, &content[start..end])
            .expect("seed write");
    }
    let have = storage.verify_all().expect("verify seed");
    assert_eq!(have.count(), have.len(), "fixture seeder must be complete");
    Torrent::new(
        meta,
        storage,
        &have,
        Mode::RarestFirst,
        *b"-CV0001-seedseedseed",
    )
}

fn partly_seeded_torrent(
    meta: &MetaInfo,
    content: &[u8],
    dir: &TempDir,
    pieces: u32,
) -> Arc<Torrent> {
    let storage = Arc::new(Storage::create(meta, &dir.0, false).expect("storage"));
    for p in 0..pieces {
        let start = p as usize * BLOCK_LEN as usize;
        let end = (start + storage.piece_len(p) as usize).min(content.len());
        storage
            .write_block(p, 0, &content[start..end])
            .expect("partial write");
    }
    let have = storage.verify_all().expect("verify partial");
    assert_eq!(have.count(), pieces, "fixture should hold {pieces} pieces");
    Torrent::new(
        meta,
        storage,
        &have,
        Mode::RarestFirst,
        *b"-CV0001-halfhalfhalf",
    )
}

fn leeching_torrent(meta: &MetaInfo, dir: &TempDir) -> Arc<Torrent> {
    let storage = Arc::new(Storage::create(meta, &dir.0, false).expect("storage"));
    let empty = Bitfield::empty(u32::try_from(meta.pieces.len()).expect("piece count"));
    Torrent::new(
        meta,
        storage,
        &empty,
        Mode::RarestFirst,
        *b"-CV0001-leechleeches",
    )
}

fn handshake(stream: &mut MockStream, info_hash: [u8; 20]) -> std::io::Result<Handshake> {
    let ours = Handshake {
        info_hash,
        peer_id: *b"-XX0000-evilevilevil",
        extensions: wire::Extensions {
            extended: true,
            fast: false,
        },
    };
    stream.write_all(&ours.encode())?;
    let mut buf = [0u8; wire::HANDSHAKE_LEN];
    stream.read_exact(&mut buf)?;
    Handshake::parse(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn attack<F>(net: &MockNet, dest: DestHash, info_hash: [u8; 20], attack: F)
where
    F: FnOnce(&mut MockStream) -> std::io::Result<()>,
{
    let ep = net.endpoint();
    let Ok(mut stream) = ep.dial(dest, Duration::from_secs(5)) else {
        return;
    };
    if handshake(&mut stream, info_hash).is_err() {
        return;
    }
    let _ = attack(&mut stream);
}

const FRAME_WAIT: Duration = Duration::from_secs(2);

fn next_message(stream: &mut MockStream) -> Option<Message> {
    match wire::read_frame(stream, wire::MAX_MESSAGE_LEN) {
        Ok(frame) => Message::parse(&frame).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
        Err(_) => None,
    }
}

fn raw_peer(net: &MockNet, dest: DestHash, info_hash: [u8; 20]) -> MockStream {
    let ep = net.endpoint();
    let mut stream = ep.dial(dest, Duration::from_secs(5)).expect("peer dial");
    handshake(&mut stream, info_hash).expect("peer handshake");
    stream.set_timeouts(Some(FRAME_WAIT));
    stream
}

fn read_requests(stream: &mut MockStream, want: usize) -> Vec<wire::BlockRequest> {
    let deadline = Instant::now() + DEADLINE;
    let mut out = Vec::with_capacity(want);
    while out.len() < want {
        assert!(
            Instant::now() < deadline,
            "only {} of {want} requests arrived",
            out.len()
        );
        if let Some(Message::Request(req)) = next_message(stream) {
            out.push(req);
        }
    }
    out
}

fn claim_everything(stream: &mut MockStream, num_pieces: u32) -> std::io::Result<()> {
    let mut full = vec![0u8; (num_pieces as usize).div_ceil(8)];
    for p in 0..num_pieces as usize {
        full[p / 8] |= 0x80 >> (p % 8);
    }
    wire::write_message(stream, &Message::Bitfield(full))?;
    wire::write_message(stream, &Message::Unchoke)
}

fn spawn_acceptor(
    torrent: &Arc<Torrent>,
    ep: i2pnet::mock::Endpoint,
) -> std::thread::JoinHandle<()> {
    let torrent = Arc::clone(torrent);
    std::thread::spawn(move || {
        while let Ok((stream, from)) = ep.accept() {
            let torrent = Arc::clone(&torrent);
            std::thread::spawn(move || {
                let _ = torrent.attach(stream, from);
            });
        }
    })
}

fn honest_download_completes(net: &MockNet, meta: &MetaInfo, seeder_dest: DestHash, tag: &str) {
    let dir = TempDir::new(tag);
    let leecher = leeching_torrent(meta, &dir);
    let ep = net.endpoint();
    let stream = ep
        .dial(seeder_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher
        .attach(stream, seeder_dest)
        .expect("attach to seeder");

    let deadline = Instant::now() + DEADLINE;
    while leecher.have().count() < leecher.have().len() {
        assert!(
            Instant::now() < deadline,
            "{tag}: honest download stalled at {}/{} pieces",
            leecher.have().count(),
            leecher.have().len()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    leecher.disconnect_all();
}

#[test]
fn a_seeder_survives_hostile_peers_and_still_serves() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let dir = TempDir::new("seeder");
    let seeder = seeding_torrent(&meta, &content, &dir);

    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    attack(&net, dest, [0xAB; 20], |_| Ok(()));

    attack(&net, dest, info_hash, |s| s.write_all(&[0xFF; 512]));

    attack(&net, dest, info_hash, |s| {
        s.write_all(&u32::MAX.to_be_bytes())
    });

    attack(&net, dest, info_hash, |s| {
        wire::write_message(s, &Message::Have(u32::MAX))
    });

    attack(&net, dest, info_hash, |s| {
        wire::write_message(s, &Message::Bitfield(vec![0xFF; 4096]))
    });
    attack(&net, dest, info_hash, |s| {
        wire::write_message(s, &Message::Bitfield(Vec::new()))
    });

    attack(&net, dest, info_hash, |s| {
        wire::write_message(
            s,
            &Message::Piece {
                index: 9999,
                begin: 0,
                block: vec![0u8; 64],
            },
        )
    });

    attack(&net, dest, info_hash, |s| {
        wire::write_message(
            s,
            &Message::Request(wire::BlockRequest {
                index: u32::MAX,
                begin: u32::MAX,
                length: u32::MAX,
            }),
        )
    });

    attack(&net, dest, info_hash, |s| {
        let mut handshake = BTreeMap::new();
        let mut m = BTreeMap::new();
        m.insert(b"i2p_pex".to_vec(), Ben::Int(1));
        handshake.insert(b"m".to_vec(), Ben::Dict(m));
        wire::write_message(
            s,
            &Message::Extended {
                id: 0,
                payload: bencode::encode(&Ben::Dict(handshake)),
            },
        )?;
        let mut pex = BTreeMap::new();
        pex.insert(b"added".to_vec(), Ben::Bytes(vec![0x5A; 32 * 5000]));
        wire::write_message(
            s,
            &Message::Extended {
                id: 1,
                payload: bencode::encode(&Ben::Dict(pex)),
            },
        )
    });

    attack(&net, dest, info_hash, |s| {
        wire::write_message(
            s,
            &Message::Extended {
                id: 0,
                payload: vec![0xFF; 200],
            },
        )
    });

    let loris_ep = net.endpoint();
    let mut loris = loris_ep
        .dial(dest, Duration::from_secs(5))
        .expect("loris dial");
    handshake(&mut loris, info_hash).expect("loris handshake");

    honest_download_completes(&net, &meta, dest, "honest-after-attacks");

    drop(loris);
    assert_eq!(
        seeder.have().count(),
        seeder.have().len(),
        "the seeder's own piece set changed under attack"
    );
}

#[test]
fn corrupt_blocks_never_become_verified_pieces() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let liar_ep = net.endpoint();
    let liar_dest = liar_ep.dest();
    let liar = std::thread::spawn(move || {
        let Ok((mut stream, _from)) = liar_ep.accept() else {
            return;
        };
        let mut buf = [0u8; wire::HANDSHAKE_LEN];
        if stream.read_exact(&mut buf).is_err() {
            return;
        }
        let ours = Handshake {
            info_hash,
            peer_id: *b"-XX0000-liarliarliar",
            extensions: wire::Extensions::default(),
        };
        if stream.write_all(&ours.encode()).is_err() {
            return;
        }
        let mut full = vec![0u8; (num_pieces as usize).div_ceil(8)];
        for p in 0..num_pieces as usize {
            full[p / 8] |= 0x80 >> (p % 8);
        }
        if wire::write_message(&mut stream, &Message::Bitfield(full)).is_err() {
            return;
        }
        if wire::write_message(&mut stream, &Message::Unchoke).is_err() {
            return;
        }
        while let Ok(frame) = wire::read_frame(&mut stream, wire::MAX_MESSAGE_LEN) {
            let Ok(msg) = Message::parse(&frame) else {
                continue;
            };
            if let Message::Request(req) = msg {
                let reply = Message::Piece {
                    index: req.index,
                    begin: req.begin,
                    block: vec![0x2A; req.length as usize],
                };
                if wire::write_message(&mut stream, &reply).is_err() {
                    return;
                }
            }
        }
    });

    let dir = TempDir::new("lied-to");
    let leecher = leeching_torrent(&meta, &dir);
    let ep = net.endpoint();
    let stream = ep
        .dial(liar_dest, Duration::from_secs(5))
        .expect("dial liar");
    leecher.attach(stream, liar_dest).expect("attach to liar");

    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        assert_eq!(
            leecher.have().count(),
            0,
            "a piece that failed SHA-1 was counted as had"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    leecher.disconnect_all();
    drop(liar);

    let seed_dir = TempDir::new("honest-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _acceptor = spawn_acceptor(&seeder, seed_ep);
    honest_download_completes(&net, &meta, seed_dest, "after-liar");
}

fn spawn_liar(net: &MockNet, info_hash: [u8; 20], num_pieces: u32) -> DestHash {
    let liar_ep = net.endpoint();
    let liar_dest = liar_ep.dest();
    std::thread::spawn(move || {
        let Ok((mut stream, _from)) = liar_ep.accept() else {
            return;
        };
        let mut buf = [0u8; wire::HANDSHAKE_LEN];
        if stream.read_exact(&mut buf).is_err() {
            return;
        }
        let ours = Handshake {
            info_hash,
            peer_id: *b"-XX0000-liarliarliar",
            extensions: wire::Extensions::default(),
        };
        if stream.write_all(&ours.encode()).is_err() {
            return;
        }
        if claim_everything(&mut stream, num_pieces).is_err() {
            return;
        }
        while let Ok(frame) = wire::read_frame(&mut stream, wire::MAX_MESSAGE_LEN) {
            if let Ok(Message::Request(req)) = Message::parse(&frame) {
                let reply = Message::Piece {
                    index: req.index,
                    begin: req.begin,
                    block: vec![0x2A; req.length as usize],
                };
                if wire::write_message(&mut stream, &reply).is_err() {
                    return;
                }
            }
        }
    });
    liar_dest
}

#[test]
fn a_lying_peer_is_banned_and_the_download_still_completes() {
    const PIECES: u32 = 64;

    let net = MockNet::new();
    let content: Vec<u8> = (0..(PIECES * BLOCK_LEN))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");
    assert_eq!(num_pieces, PIECES);

    let liar_dest = spawn_liar(&net, info_hash, num_pieces);
    let seed_dir = TempDir::new("ban-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _acceptor = spawn_acceptor(&seeder, seed_ep);

    let dir = TempDir::new("ban-leech");
    let leecher = leeching_torrent(&meta, &dir);
    for dest in [liar_dest, seed_dest] {
        let stream = net
            .endpoint()
            .dialer()
            .dial(dest, Duration::from_secs(5))
            .expect("dial");
        leecher.attach(stream, dest).expect("attach");
    }

    assert!(
        leecher.wait_complete(DEADLINE),
        "the download stalled at {}/{num_pieces} pieces with a liar attached",
        leecher.have().count()
    );
    let (_, downloaded) = leecher.stats();
    let total = content.len() as u64;
    assert!(
        downloaded < 3 * total,
        "{downloaded} bytes were written to finish a {total}-byte torrent; the liar \
         was never caught"
    );
    assert_eq!(leecher.banned_count(), 1, "the liar was not banned");
    assert!(
        leecher.is_banned(liar_dest),
        "the wrong destination was banned"
    );
    assert!(
        !leecher.connected_peers().contains(&liar_dest),
        "a banned peer is still attached"
    );
    leecher.add_peers(&[liar_dest]);
    assert!(
        !leecher.dial_candidates().contains(&liar_dest),
        "a banned destination was offered to the dial sweep again"
    );
}

#[test]
fn unsolicited_blocks_do_not_excuse_a_peer_that_never_answers() {
    const PIECES: u32 = 32;

    let net = MockNet::new();
    let content: Vec<u8> = (0..(PIECES * BLOCK_LEN))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("unsolicited");
    let leecher = leeching_torrent(&meta, &dir);
    leecher.set_request_timeout(Duration::from_millis(200));
    leecher.set_idle_timeout(Duration::from_secs(600));
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&leecher, ep);
    let _tick = leecher.spawn_maintenance(Duration::from_millis(50));

    let mut peer = raw_peer(&net, dest, info_hash);
    claim_everything(&mut peer, PIECES).expect("claim");
    let asked = read_requests(&mut peer, clove_core::torrent::PIPELINE_DEPTH);
    let unasked = (0..PIECES)
        .find(|p| !asked.iter().any(|r| r.index == *p))
        .expect("a piece nobody asked for");

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood_stop = Arc::clone(&stop);
    let mut writer = peer.try_clone();
    let flood = std::thread::spawn(move || {
        while !flood_stop.load(std::sync::atomic::Ordering::Relaxed) {
            let msg = Message::Piece {
                index: unasked,
                begin: 0,
                block: vec![0x5A; BLOCK_LEN as usize],
            };
            if wire::write_message(&mut writer, &msg).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    });

    let deadline = Instant::now() + DEADLINE;
    while !leecher.connected_peers().is_empty() {
        assert!(
            Instant::now() < deadline,
            "a peer answering nothing kept its slot on the strength of unsolicited blocks"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = flood.join();
    drop(peer);
}

#[test]
fn a_late_duplicate_block_cannot_corrupt_a_verified_piece() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let dir = TempDir::new("late-dup");
    let leecher = leeching_torrent(&meta, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&leecher, ep);

    let honest_ep = net.endpoint();
    let mut honest = honest_ep
        .dial(dest, Duration::from_secs(5))
        .expect("honest dial");
    handshake(&mut honest, info_hash).expect("honest handshake");
    claim_everything(&mut honest, num_pieces).expect("honest claim");
    let first = read_requests(&mut honest, num_pieces as usize);

    let late_ep = net.endpoint();
    let mut late = late_ep
        .dial(dest, Duration::from_secs(5))
        .expect("late dial");
    handshake(&mut late, info_hash).expect("late handshake");
    claim_everything(&mut late, num_pieces).expect("late claim");
    let second = read_requests(&mut late, num_pieces as usize);
    assert_eq!(
        first, second,
        "the endgame should have offered both peers the same blocks"
    );

    for req in &first {
        let start = req.index as usize * BLOCK_LEN as usize + req.begin as usize;
        let block = content[start..start + req.length as usize].to_vec();
        wire::write_message(
            &mut honest,
            &Message::Piece {
                index: req.index,
                begin: req.begin,
                block,
            },
        )
        .expect("honest block");
    }
    let deadline = Instant::now() + DEADLINE;
    while leecher.have().count() < num_pieces {
        assert!(
            Instant::now() < deadline,
            "honest peer did not complete the download: {}/{num_pieces}",
            leecher.have().count()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    for req in &second {
        wire::write_message(
            &mut late,
            &Message::Piece {
                index: req.index,
                begin: req.begin,
                block: vec![0xEE; req.length as usize],
            },
        )
        .expect("late block");
    }

    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        leecher.have().count(),
        num_pieces,
        "the leecher gave up pieces it had verified"
    );
    let storage = Storage::create(&meta, &dir.0, false).expect("re-open storage");
    let on_disk = storage.verify_all().expect("verify");
    assert_eq!(
        on_disk.count(),
        num_pieces,
        "a late duplicate block overwrote verified data on disk"
    );
    let mut fetched = Vec::new();
    for p in 0..num_pieces {
        fetched.extend(
            storage
                .read_block(p, 0, storage.piece_len(p))
                .expect("read back"),
        );
    }
    assert_eq!(
        fetched, content,
        "the file on disk is not the file we wanted"
    );
}

#[test]
fn the_first_copy_of_a_block_cancels_the_others_and_is_not_overwritten() {
    let content = content();
    let meta = meta_shaped(&content, 2 * BLOCK_LEN, false);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");
    let blocks = u32::try_from(content.len())
        .expect("len")
        .div_ceil(BLOCK_LEN);

    let net = MockNet::new();
    let dir = TempDir::new("cancel");
    let leecher = leeching_torrent(&meta, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&leecher, ep);

    let mut honest = raw_peer(&net, dest, info_hash);
    claim_everything(&mut honest, num_pieces).expect("honest claim");
    let first = read_requests(&mut honest, blocks as usize);
    let mut late = raw_peer(&net, dest, info_hash);
    claim_everything(&mut late, num_pieces).expect("late claim");
    let second = read_requests(&mut late, blocks as usize);
    assert_eq!(
        first, second,
        "both peers should have been offered everything"
    );

    let target = first
        .iter()
        .find(|r| r.index == 0 && r.begin == 0)
        .copied()
        .expect("piece 0 block 0 was offered");
    let good = |req: &wire::BlockRequest| {
        let start = req.index as usize * 2 * BLOCK_LEN as usize + req.begin as usize;
        content[start..start + req.length as usize].to_vec()
    };
    wire::write_message(
        &mut honest,
        &Message::Piece {
            index: target.index,
            begin: target.begin,
            block: good(&target),
        },
    )
    .expect("honest block");

    let deadline = Instant::now() + DEADLINE;
    loop {
        assert!(
            Instant::now() < deadline,
            "no cancel reached the other peer"
        );
        if let Some(Message::Cancel(req)) = next_message(&mut late) {
            assert_eq!(req, target, "cancelled the wrong block");
            break;
        }
    }

    wire::write_message(
        &mut late,
        &Message::Piece {
            index: target.index,
            begin: target.begin,
            block: vec![0xEE; target.length as usize],
        },
    )
    .expect("late block");
    std::thread::sleep(Duration::from_millis(200));
    let rest = first
        .iter()
        .find(|r| r.index == 0 && r.begin == BLOCK_LEN)
        .copied()
        .expect("piece 0 block 1 was offered");
    wire::write_message(
        &mut honest,
        &Message::Piece {
            index: rest.index,
            begin: rest.begin,
            block: good(&rest),
        },
    )
    .expect("honest second block");
    let deadline = Instant::now() + DEADLINE;
    while !leecher.have().has(0) {
        assert!(
            Instant::now() < deadline,
            "piece 0 never verified: the late copy went over the first"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        leecher.banned_count(),
        0,
        "an honest peer was blamed for a duplicate that should have been dropped"
    );
}

#[test]
fn a_peer_that_stops_reading_cannot_stall_an_honest_one() {
    let net = MockNet::with_capacity(32 * 1024);
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");
    let held_at_start = num_pieces / 2;

    let dir = TempDir::new("no-read");
    let leecher = partly_seeded_torrent(&meta, &content, &dir, held_at_start);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&leecher, ep);

    let evil_ep = net.endpoint();
    let mut evil = evil_ep
        .dial(dest, Duration::from_secs(5))
        .expect("evil dial");
    handshake(&mut evil, info_hash).expect("evil handshake");
    wire::write_message(&mut evil, &Message::Interested).expect("evil interest");
    let flood = std::thread::spawn(move || {
        for _ in 0..2000 {
            let req = Message::Request(wire::BlockRequest {
                index: 0,
                begin: 0,
                length: BLOCK_LEN,
            });
            if wire::write_message(&mut evil, &req).is_err() {
                break;
            }
        }
        std::thread::sleep(DEADLINE * 3);
    });
    std::thread::sleep(Duration::from_millis(500));

    let seed_dir = TempDir::new("no-read-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _seed_acceptor = spawn_acceptor(&seeder, seed_ep);
    let dial_ep = net.endpoint();
    let stream = dial_ep
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher.attach(stream, seed_dest).expect("attach seeder");

    let deadline = Instant::now() + DEADLINE;
    while leecher.have().count() < num_pieces {
        assert!(
            Instant::now() < deadline,
            "honest download stalled at {}/{num_pieces} pieces behind a peer that \
             stopped reading (it held {held_at_start} before the hostile peer attached)",
            leecher.have().count()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(flood);
}

#[test]
fn a_peer_that_stops_reading_is_reclaimed_not_merely_dropped() {
    const ROUNDS: usize = 4;

    let net = MockNet::with_capacity(32 * 1024);
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("reclaim");
    let server = seeding_torrent(&meta, &content, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&server, ep);

    let mut wedged: Vec<MockStream> = Vec::new();
    for round in 0..ROUNDS {
        let evil_ep = net.endpoint();
        let mut evil = evil_ep
            .dial(dest, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("evil dial {round}: {e}"));
        handshake(&mut evil, info_hash).unwrap_or_else(|e| panic!("evil handshake {round}: {e}"));
        wire::write_message(&mut evil, &Message::Interested)
            .unwrap_or_else(|e| panic!("evil interest {round}: {e}"));
        for _ in 0..2000 {
            let req = Message::Request(wire::BlockRequest {
                index: 0,
                begin: 0,
                length: BLOCK_LEN,
            });
            if wire::write_message(&mut evil, &req).is_err() {
                break;
            }
        }
        wedged.push(evil);
    }

    let deadline = Instant::now() + DEADLINE;
    loop {
        let (peers, threads) = (server.connected_peers().len(), server.live_threads());
        if peers == 0 && threads == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{ROUNDS} peers that stopped reading left {peers} in the table and \
             {threads} live thread(s) behind; every connection is still open, so \
             nothing but clove closing them can reclaim these"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    drop(wedged);
}

#[test]
fn re_announcing_a_piece_set_does_not_distort_availability() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let dir = TempDir::new("have-spam");
    let leecher = leeching_torrent(&meta, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&leecher, ep);

    let mut peer = raw_peer(&net, dest, info_hash);

    claim_everything(&mut peer, num_pieces).expect("claim");
    for _ in 0..200 {
        wire::write_message(&mut peer, &Message::Have(0)).expect("have spam");
    }

    let deadline = Instant::now() + DEADLINE;
    while leecher.connected_peers().len() != 1 {
        assert!(Instant::now() < deadline, "the peer never attached");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    for piece in 0..num_pieces {
        assert!(
            leecher.availability(piece) <= 1,
            "piece {piece}: one peer inflated availability to {}",
            leecher.availability(piece)
        );
    }

    let spam = |s: &mut MockStream| -> std::io::Result<()> {
        claim_everything(s, num_pieces)?;
        wire::write_message(s, &Message::HaveAll)?;
        wire::write_message(s, &Message::HaveNone)?;
        wire::write_message(s, &Message::HaveAll)?;
        for piece in 0..num_pieces {
            wire::write_message(s, &Message::Have(piece))?;
            wire::write_message(s, &Message::Have(piece))?;
        }
        wire::write_message(s, &Message::HaveNone)
    };
    let _ = spam(&mut peer);

    let deadline = Instant::now() + DEADLINE;
    while !leecher.connected_peers().is_empty() {
        assert!(
            Instant::now() < deadline,
            "a peer repeating its bitfield was kept"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(peer);
    for piece in 0..num_pieces {
        assert_eq!(
            leecher.availability(piece),
            0,
            "piece {piece}: availability outlived the only peer that claimed it"
        );
    }

    let seed_dir = TempDir::new("have-spam-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _seed_acceptor = spawn_acceptor(&seeder, seed_ep);
    let dial_ep = net.endpoint();
    let stream = dial_ep
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher.attach(stream, seed_dest).expect("attach seeder");
    let deadline = Instant::now() + DEADLINE;
    while leecher.have().count() < num_pieces {
        assert!(
            Instant::now() < deadline,
            "download stalled at {}/{num_pieces} after the have-spam",
            leecher.have().count()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_repeated_or_invalid_piece_set_message_drops_the_peer() {
    type Offence = Box<dyn Fn(&mut MockStream) -> std::io::Result<()>>;

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let dir = TempDir::new("strict");
    let seeder = seeding_torrent(&meta, &content, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let offences: Vec<(&str, Offence)> = vec![
        (
            "a repeated bitfield",
            Box::new(move |s| {
                claim_everything(s, num_pieces)?;
                claim_everything(s, num_pieces)
            }),
        ),
        (
            "a bitfield of the wrong length",
            Box::new(|s| wire::write_message(s, &Message::Bitfield(vec![0xFF; 64]))),
        ),
        (
            "have-all without fast negotiated",
            Box::new(|s| wire::write_message(s, &Message::HaveAll)),
        ),
        (
            "a bitfield after another message",
            Box::new(move |s| {
                wire::write_message(s, &Message::Interested)?;
                claim_everything(s, num_pieces)
            }),
        ),
        (
            "allowed-fast without fast negotiated",
            Box::new(|s| wire::write_message(s, &Message::AllowedFast(0))),
        ),
    ];
    for (what, offend) in offences {
        let mut peer = raw_peer(&net, dest, info_hash);
        let deadline = Instant::now() + DEADLINE;
        while seeder.connected_peers().is_empty() {
            assert!(Instant::now() < deadline, "{what}: the peer never attached");
            std::thread::sleep(Duration::from_millis(10));
        }
        offend(&mut peer).unwrap_or_else(|e| panic!("{what}: {e}"));
        let deadline = Instant::now() + DEADLINE;
        while !seeder.connected_peers().is_empty() {
            assert!(Instant::now() < deadline, "{what}: the peer was kept");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(peer);
    }

    let mut polite = raw_peer(&net, dest, info_hash);
    let mut hs = BTreeMap::new();
    hs.insert(b"m".to_vec(), Ben::Dict(BTreeMap::new()));
    wire::write_message(&mut polite, &Message::KeepAlive).expect("keep-alive");
    wire::write_message(
        &mut polite,
        &Message::Extended {
            id: 0,
            payload: bencode::encode(&Ben::Dict(hs)),
        },
    )
    .expect("ext handshake");
    claim_everything(&mut polite, num_pieces).expect("late but legal bitfield");
    let deadline = Instant::now() + DEADLINE;
    while seeder.connected_peers().is_empty() {
        assert!(Instant::now() < deadline, "the polite peer never attached");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        seeder.connected_peers().len(),
        1,
        "a bitfield after the extension handshake was treated as a violation"
    );
    drop(polite);
}

#[test]
fn misbehaving_peers_are_held_off_the_dial_sweep_with_an_escalating_backoff() {
    use clove_core::torrent::MISBEHAVIOUR_BACKOFF;

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("backoff");
    let seeder = seeding_torrent(&meta, &content, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let offender = net.endpoint();
    let offender_dest = offender.dest();
    let offend = |garbage: bool| {
        let mut stream = offender
            .dial(dest, Duration::from_secs(5))
            .expect("offender dial");
        handshake(&mut stream, info_hash).expect("offender handshake");
        let deadline = Instant::now() + DEADLINE;
        while seeder.connected_peers().is_empty() {
            assert!(Instant::now() < deadline, "the offender never attached");
            std::thread::sleep(Duration::from_millis(10));
        }
        if garbage {
            let _ = stream.write_all(&[0xFF; 512]);
        }
        drop(stream);
        let deadline = Instant::now() + DEADLINE;
        while !seeder.connected_peers().is_empty() {
            assert!(Instant::now() < deadline, "the offender was never dropped");
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    offend(false);
    assert_eq!(
        seeder.dial_hold(offender_dest),
        None,
        "a peer that merely hung up was penalised"
    );
    assert!(seeder.dial_candidates().contains(&offender_dest));

    offend(true);
    let first = seeder
        .dial_hold(offender_dest)
        .expect("a protocol violation earns a hold");
    assert!(first <= MISBEHAVIOUR_BACKOFF, "first hold {first:?}");
    assert!(
        seeder.known_peers().contains(&offender_dest)
            && !seeder.dial_candidates().contains(&offender_dest),
        "a held destination was offered to the dial sweep"
    );
    offend(true);
    let second = seeder
        .dial_hold(offender_dest)
        .expect("a second violation earns a hold");
    assert!(
        second > MISBEHAVIOUR_BACKOFF && second <= 2 * MISBEHAVIOUR_BACKOFF,
        "second hold {second:?} did not escalate from {first:?}"
    );
}

#[test]
fn our_bitfield_is_the_first_message_a_peer_hears() {
    const PIECES: u32 = 128;

    let net = MockNet::new();
    let content: Vec<u8> = (0..(PIECES * BLOCK_LEN))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let seed_dir = TempDir::new("first-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _seed_acceptor = spawn_acceptor(&seeder, seed_ep);
    let leech_dir = TempDir::new("first-leech");
    let leecher = leeching_torrent(&meta, &leech_dir);
    let leech_ep = net.endpoint();
    let leech_dest = leech_ep.dest();
    let _leech_acceptor = spawn_acceptor(&leecher, leech_ep);
    let stream = net
        .endpoint()
        .dialer()
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher.attach(stream, seed_dest).expect("attach seeder");

    let mut held = Vec::new();
    for _ in 0..24 {
        let mut peer = raw_peer(&net, leech_dest, info_hash);
        let first = loop {
            if let Some(msg) = next_message(&mut peer) {
                break msg;
            }
            assert!(
                !leecher.is_complete(),
                "the download finished before the peers attached"
            );
        };
        assert!(
            matches!(first, Message::Bitfield(_)),
            "the first message was {first:?}, not our bitfield"
        );
        held.push(peer);
    }
    drop(held);
}

#[test]
fn a_request_may_not_reach_past_its_piece() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("straddle");
    let server = partly_seeded_torrent(&meta, &content, &dir, 2);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&server, ep);

    let mut peer = raw_peer(&net, dest, info_hash);
    wire::write_message(&mut peer, &Message::Interested).expect("interest");

    let deadline = Instant::now() + DEADLINE;
    loop {
        assert!(Instant::now() < deadline, "never unchoked");
        if matches!(next_message(&mut peer), Some(Message::Unchoke)) {
            break;
        }
    }

    let piece_len = BLOCK_LEN;
    wire::write_message(
        &mut peer,
        &Message::Request(wire::BlockRequest {
            index: 0,
            begin: piece_len - 1,
            length: BLOCK_LEN,
        }),
    )
    .expect("straddling request");
    wire::write_message(
        &mut peer,
        &Message::Request(wire::BlockRequest {
            index: 1,
            begin: 0,
            length: 16,
        }),
    )
    .expect("legal request");

    let deadline = Instant::now() + DEADLINE;
    loop {
        assert!(
            Instant::now() < deadline,
            "the legal request went unanswered"
        );
        if let Some(Message::Piece {
            index,
            begin,
            block,
        }) = next_message(&mut peer)
        {
            assert_eq!(
                (index, begin, block.len()),
                (1, 0, 16),
                "the straddling request was served"
            );
            assert_eq!(block, &content[BLOCK_LEN as usize..BLOCK_LEN as usize + 16]);
            break;
        }
    }
}

#[test]
fn peer_exchange_stays_within_the_limit_it_enforces() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("pex-cap");
    let seeder = seeding_torrent(&meta, &content, &dir);

    let many: Vec<DestHash> = (0..4000u32)
        .map(|i| {
            let mut hash = [0u8; 32];
            hash[..4].copy_from_slice(&i.to_be_bytes());
            hash[4] = 0xA5;
            DestHash(hash)
        })
        .collect();
    seeder.add_peers(&many);
    assert!(
        seeder.known_peers().len() <= clove_core::torrent::MAX_KNOWN_PEERS,
        "the known-peer set is unbounded: {} entries",
        seeder.known_peers().len()
    );

    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let mut peer = raw_peer(&net, dest, info_hash);
    let mut m = BTreeMap::new();
    m.insert(b"i2p_pex".to_vec(), Ben::Int(1));
    let mut hs = BTreeMap::new();
    hs.insert(b"m".to_vec(), Ben::Dict(m));
    wire::write_message(
        &mut peer,
        &Message::Extended {
            id: 0,
            payload: bencode::encode(&Ben::Dict(hs)),
        },
    )
    .expect("ext handshake");

    let deadline = Instant::now() + DEADLINE;
    loop {
        assert!(Instant::now() < deadline, "no PEX message arrived");
        if let Some(Message::Extended { id: 1, payload }) = next_message(&mut peer) {
            let parsed = clove_core::pex::PexMessage::parse(&payload)
                .expect("our own PEX message must parse under our own parser");
            assert!(parsed.added.len() <= clove_core::pex::MAX_PEX_PEERS);
            assert!(
                !parsed.added.is_empty(),
                "an empty PEX message is pointless"
            );
            break;
        }
    }
}

#[test]
fn a_private_torrent_neither_offers_nor_accepts_peer_exchange() {
    use clove_core::extension::{Handshake as ExtHandshake, I2P_PEX};
    use clove_core::pex::PexMessage;

    let net = MockNet::new();
    let content = content();
    let meta = private_meta_for(&content);
    assert!(meta.private, "the fixture must be a private torrent");
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("private");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.add_peers(&[DestHash([0xAB; 32]), DestHash([0xAC; 32])]);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let mut peer = raw_peer(&net, dest, info_hash);
    let mut m = BTreeMap::new();
    m.insert(b"i2p_pex".to_vec(), Ben::Int(1));
    let mut hs = BTreeMap::new();
    hs.insert(b"m".to_vec(), Ben::Dict(m));
    wire::write_message(
        &mut peer,
        &Message::Extended {
            id: 0,
            payload: bencode::encode(&Ben::Dict(hs)),
        },
    )
    .expect("ext handshake");
    wire::write_message(
        &mut peer,
        &Message::Extended {
            id: 1,
            payload: PexMessage {
                added: vec![DestHash([0xEE; 32])],
                dropped: Vec::new(),
            }
            .encode(),
        },
    )
    .expect("pex");

    let mut saw_handshake = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        match next_message(&mut peer) {
            Some(Message::Extended { id: 0, payload }) => {
                let hs = ExtHandshake::parse(&payload).expect("clove's own handshake parses");
                assert_eq!(
                    hs.id_for(I2P_PEX),
                    None,
                    "a private torrent advertised peer exchange"
                );
                saw_handshake = true;
            }
            Some(Message::Extended { id: 1, .. }) => {
                panic!("a private torrent sent a peer-exchange message");
            }
            _ => {}
        }
    }
    assert!(saw_handshake, "no extension handshake arrived at all");
    assert_eq!(
        seeder.pex_learned(),
        0,
        "a private torrent believed an inbound PEX message"
    );
    assert!(
        !seeder.known_peers().contains(&DestHash([0xEE; 32])),
        "a PEX-supplied destination reached a private torrent's peer set"
    );
}

#[test]
fn one_destination_cannot_monopolise_the_peer_table() {
    use clove_core::torrent::MAX_CONNECTIONS_PER_DEST;

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("one-dest");
    let seeder = seeding_torrent(&meta, &content, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let attacker = net.endpoint();
    let attacker_dest = attacker.dest();
    let attempts = MAX_CONNECTIONS_PER_DEST + 6;
    let mut held = Vec::new();
    for _ in 0..attempts {
        let Ok(mut stream) = attacker.dial(dest, Duration::from_secs(5)) else {
            continue;
        };
        if handshake(&mut stream, info_hash).is_err() {
            continue;
        }
        stream.set_timeouts(Some(FRAME_WAIT));
        held.push(stream);
    }

    let deadline = Instant::now() + DEADLINE;
    loop {
        let peers = seeder.connected_peers();
        let mine = peers.iter().filter(|&&d| d == attacker_dest).count();
        assert!(
            mine <= MAX_CONNECTIONS_PER_DEST,
            "one destination holds {mine} connections, cap is {MAX_CONNECTIONS_PER_DEST}"
        );
        if mine == MAX_CONNECTIONS_PER_DEST {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the attacker never reached the cap ({mine} connections); \
             the test is not exercising it"
        );
    }
    std::thread::sleep(Duration::from_millis(200));
    let settled = seeder
        .connected_peers()
        .iter()
        .filter(|&&d| d == attacker_dest)
        .count();
    assert_eq!(
        settled, MAX_CONNECTIONS_PER_DEST,
        "the cap did not hold once the burst finished"
    );

    honest_download_completes(&net, &meta, dest, "one-dest-honest");
    drop(held);
}

#[test]
fn a_pex_flood_cannot_shut_out_the_trackers_peers() {
    use clove_core::pex::{MAX_PEX_PEERS, PexMessage};
    use clove_core::torrent::MAX_KNOWN_PEERS;

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("pex-flood");
    let seeder = seeding_torrent(&meta, &content, &dir);
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let mut peer = raw_peer(&net, dest, info_hash);
    let mut m = BTreeMap::new();
    m.insert(b"i2p_pex".to_vec(), Ben::Int(1));
    let mut hs = BTreeMap::new();
    hs.insert(b"m".to_vec(), Ben::Dict(m));
    wire::write_message(
        &mut peer,
        &Message::Extended {
            id: 0,
            payload: bencode::encode(&Ben::Dict(hs)),
        },
    )
    .expect("ext handshake");

    let mut sent = 0usize;
    let mut tag = 0u32;
    while sent < MAX_KNOWN_PEERS * 2 {
        let added: Vec<DestHash> = (0..MAX_PEX_PEERS)
            .map(|_| {
                tag += 1;
                let mut hash = [0xEEu8; 32];
                hash[..4].copy_from_slice(&tag.to_be_bytes());
                DestHash(hash)
            })
            .collect();
        wire::write_message(
            &mut peer,
            &Message::Extended {
                id: 1,
                payload: PexMessage {
                    added,
                    dropped: Vec::new(),
                }
                .encode(),
            },
        )
        .expect("pex flood");
        sent += MAX_PEX_PEERS;
    }

    let deadline = Instant::now() + DEADLINE;
    while seeder.known_peers().len() < MAX_KNOWN_PEERS {
        assert!(
            Instant::now() < deadline,
            "the flood never filled the set ({} entries); the test proves nothing",
            seeder.known_peers().len()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        seeder.known_peers().len() <= MAX_KNOWN_PEERS,
        "the flood pushed the set past its cap"
    );

    let from_tracker: Vec<DestHash> = (0..64u32)
        .map(|i| {
            let mut hash = [0x11u8; 32];
            hash[..4].copy_from_slice(&i.to_be_bytes());
            DestHash(hash)
        })
        .collect();
    seeder.add_peers(&from_tracker);

    let known = seeder.known_peers();
    let kept = from_tracker.iter().filter(|d| known.contains(d)).count();
    assert_eq!(
        kept,
        from_tracker.len(),
        "{} of {} tracker peers were shut out by the flood",
        from_tracker.len() - kept,
        from_tracker.len()
    );
    assert!(
        known.len() <= MAX_KNOWN_PEERS,
        "making room for the tracker's peers broke the cap"
    );
}

#[test]
fn every_interested_peer_eventually_gets_a_turn() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("choke-rotation");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.set_choke_interval(Duration::from_millis(50));
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let count = 6;
    let seen: Vec<Arc<AtomicBool>> = (0..count)
        .map(|_| Arc::new(AtomicBool::new(false)))
        .collect();
    let mut writers = Vec::new();
    for flag in &seen {
        let peer_ep = net.endpoint();
        let mut peer = peer_ep
            .dial(dest, Duration::from_secs(5))
            .expect("peer dial");
        handshake(&mut peer, info_hash).expect("peer handshake");
        wire::write_message(&mut peer, &Message::Interested).expect("interest");
        let mut reader = peer.try_clone();
        let flag = Arc::clone(flag);
        std::thread::spawn(move || {
            while let Ok(frame) = wire::read_frame(&mut reader, wire::MAX_MESSAGE_LEN) {
                if matches!(Message::parse(&frame), Ok(Message::Unchoke)) {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        });
        writers.push(peer);
    }

    let deadline = Instant::now() + DEADLINE;
    loop {
        if seen.iter().all(|f| f.load(Ordering::Relaxed)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "only {} of {count} peers were ever unchoked",
            seen.iter().filter(|f| f.load(Ordering::Relaxed)).count()
        );
        for peer in &mut writers {
            let _ = wire::write_message(peer, &Message::KeepAlive);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn choke_rounds_run_without_any_traffic_at_all() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("choke-tick");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.set_choke_interval(Duration::from_millis(50));
    seeder.set_idle_timeout(Duration::from_secs(600));
    seeder.set_keepalive_interval(Duration::from_secs(600));
    let _tick = seeder.spawn_maintenance(Duration::from_millis(20));

    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let count = 6;
    let seen: Vec<Arc<AtomicBool>> = (0..count)
        .map(|_| Arc::new(AtomicBool::new(false)))
        .collect();
    let mut held = Vec::new();
    for flag in &seen {
        let peer_ep = net.endpoint();
        let mut peer = peer_ep
            .dial(dest, Duration::from_secs(5))
            .expect("peer dial");
        handshake(&mut peer, info_hash).expect("peer handshake");
        wire::write_message(&mut peer, &Message::Interested).expect("interest");
        let mut reader = peer.try_clone();
        let flag = Arc::clone(flag);
        std::thread::spawn(move || {
            while let Ok(frame) = wire::read_frame(&mut reader, wire::MAX_MESSAGE_LEN) {
                if matches!(Message::parse(&frame), Ok(Message::Unchoke)) {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        });
        held.push(peer);
    }

    let deadline = Instant::now() + DEADLINE;
    while !seen.iter().all(|f| f.load(Ordering::Relaxed)) {
        assert!(
            Instant::now() < deadline,
            "only {} of {count} peers were ever unchoked with no traffic to drive rounds",
            seen.iter().filter(|f| f.load(Ordering::Relaxed)).count()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(held);
}

#[test]
fn a_block_the_disk_refuses_is_re_offered_and_the_error_is_reported() {
    use rustix::fs::{CWD, FileType, Mode, mknodat};

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let seed_dir = TempDir::new("espipe-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _acceptor = spawn_acceptor(&seeder, seed_ep);

    let dir = TempDir::new("espipe-leech");
    mknodat(
        CWD,
        dir.0.join("evil"),
        FileType::Fifo,
        Mode::from_bits_truncate(0o644),
        0,
    )
    .expect("mkfifo");
    let leecher = leeching_torrent(&meta, &dir);
    assert!(leecher.storage_error().is_none(), "nothing has failed yet");
    let stream = net
        .endpoint()
        .dialer()
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher.attach(stream, seed_dest).expect("attach");

    let deadline = Instant::now() + DEADLINE;
    while leecher.storage_error().is_none() {
        assert!(
            Instant::now() < deadline,
            "blocks arrived, could not be written, and nobody was told"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(leecher.have().count(), 0, "a piece verified on a FIFO");
    assert_eq!(
        leecher.connected_peers().len(),
        1,
        "the seeder was dropped over a local storage failure"
    );
    let _ = num_pieces;
}

#[test]
fn interest_flapping_does_not_disturb_the_peers_holding_slots() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("flap");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.set_choke_interval(Duration::from_secs(3600));
    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let mut holders = Vec::new();
    let mut flags: Vec<(Arc<AtomicBool>, Arc<AtomicBool>)> = Vec::new();
    for _ in 0..4 {
        let mut peer = raw_peer(&net, dest, info_hash);
        wire::write_message(&mut peer, &Message::Interested).expect("interest");
        let unchoked = Arc::new(AtomicBool::new(false));
        let choked = Arc::new(AtomicBool::new(false));
        let mut reader = peer.try_clone();
        reader.set_timeouts(None);
        let (u, c) = (Arc::clone(&unchoked), Arc::clone(&choked));
        std::thread::spawn(move || {
            while let Ok(frame) = wire::read_frame(&mut reader, wire::MAX_MESSAGE_LEN) {
                match Message::parse(&frame) {
                    Ok(Message::Unchoke) => u.store(true, Ordering::Relaxed),
                    Ok(Message::Choke) => c.store(true, Ordering::Relaxed),
                    _ => {}
                }
            }
        });
        holders.push(peer);
        flags.push((unchoked, choked));
    }
    let deadline = Instant::now() + DEADLINE;
    while !flags.iter().all(|(u, _)| u.load(Ordering::Relaxed)) {
        assert!(
            Instant::now() < deadline,
            "the four holders were never unchoked"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut waiting = raw_peer(&net, dest, info_hash);
    wire::write_message(&mut waiting, &Message::Interested).expect("interest");

    let mut flapper = raw_peer(&net, dest, info_hash);
    for i in 0..30 {
        let msg = if i % 2 == 0 {
            Message::Interested
        } else {
            Message::NotInterested
        };
        wire::write_message(&mut flapper, &msg).expect("flip");
    }
    std::thread::sleep(Duration::from_millis(500));
    for (i, (_, choked)) in flags.iter().enumerate() {
        assert!(
            !choked.load(Ordering::Relaxed),
            "holder {i} was choked by another peer flapping its interest"
        );
    }
    drop((holders, waiting, flapper));
}

#[test]
fn a_quiet_connection_still_gets_keep_alives() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("keepalive");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.set_keepalive_interval(Duration::from_millis(50));
    seeder.set_idle_timeout(Duration::from_secs(600));
    let _tick = seeder.spawn_maintenance(Duration::from_millis(20));

    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let mut peer = raw_peer(&net, dest, info_hash);

    let deadline = Instant::now() + DEADLINE;
    let mut got = 0;
    while got < 2 {
        assert!(
            Instant::now() < deadline,
            "only {got} keep-alives arrived on an otherwise silent connection"
        );
        if matches!(next_message(&mut peer), Some(Message::KeepAlive)) {
            got += 1;
        }
    }
}

#[test]
fn a_peer_that_says_nothing_is_eventually_dropped() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let info_hash = meta.info_hash.0;

    let dir = TempDir::new("idle-drop");
    let seeder = seeding_torrent(&meta, &content, &dir);
    seeder.set_idle_timeout(Duration::from_millis(200));
    seeder.set_keepalive_interval(Duration::from_secs(600));
    let _tick = seeder.spawn_maintenance(Duration::from_millis(20));

    let ep = net.endpoint();
    let dest = ep.dest();
    let _acceptor = spawn_acceptor(&seeder, ep);

    let peer = raw_peer(&net, dest, info_hash);
    let deadline = Instant::now() + DEADLINE;
    while seeder.connected_peers().is_empty() {
        assert!(Instant::now() < deadline, "the peer never attached");
        std::thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + DEADLINE;
    while !seeder.connected_peers().is_empty() {
        assert!(
            Instant::now() < deadline,
            "a peer that said nothing for well past the idle timeout was kept"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(peer);
}

#[test]
fn maintenance_does_not_disturb_a_live_download() {
    let net = MockNet::new();
    let content = content();
    let meta = meta_for(&content);
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");

    let seed_dir = TempDir::new("tick-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    seeder.set_keepalive_interval(Duration::from_millis(30));
    seeder.set_idle_timeout(Duration::from_millis(400));
    let _seed_tick = seeder.spawn_maintenance(Duration::from_millis(10));
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _acceptor = spawn_acceptor(&seeder, seed_ep);

    let leech_dir = TempDir::new("tick-leech");
    let leecher = leeching_torrent(&meta, &leech_dir);
    leecher.set_keepalive_interval(Duration::from_millis(30));
    leecher.set_idle_timeout(Duration::from_millis(400));
    let _leech_tick = leecher.spawn_maintenance(Duration::from_millis(10));

    let ep = net.endpoint();
    let stream = ep
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial seeder");
    leecher.attach(stream, seed_dest).expect("attach");

    let deadline = Instant::now() + DEADLINE;
    while leecher.have().count() < num_pieces {
        assert!(
            Instant::now() < deadline,
            "download stalled at {}/{num_pieces} with maintenance running",
            leecher.have().count()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_maintenance_tick_outlives_neither_its_handle_nor_its_torrent() {
    let content = content();
    let meta = meta_for(&content);

    let dir = TempDir::new("tick-life");
    let seeder = seeding_torrent(&meta, &content, &dir);
    let weak = Arc::downgrade(&seeder);

    let tick = seeder.spawn_maintenance(Duration::from_millis(10));
    std::thread::sleep(Duration::from_millis(50));
    drop(tick);
    drop(seeder);
    let deadline = Instant::now() + DEADLINE;
    while weak.upgrade().is_some() {
        assert!(
            Instant::now() < deadline,
            "something is still holding the torrent after its handle and its Arc went"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let seeder = seeding_torrent(&meta, &content, &dir);
    let weak = Arc::downgrade(&seeder);
    let forgotten = seeder.spawn_maintenance(Duration::from_millis(10));
    drop(seeder);
    let deadline = Instant::now() + DEADLINE;
    while weak.upgrade().is_some() {
        assert!(
            Instant::now() < deadline,
            "a forgotten maintenance handle kept the torrent alive"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(forgotten);
}

#[test]
fn peers_that_take_blocks_and_never_answer_cannot_stall_the_download() {
    const DROPPERS: usize = 4;
    const PIECES: u32 = 128;

    let net = MockNet::new();
    let content: Vec<u8> = (0..(PIECES * BLOCK_LEN))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let meta = meta_for(&content);
    let num_pieces = u32::try_from(meta.pieces.len()).expect("piece count");
    assert_eq!(num_pieces, PIECES, "one block per piece");

    let seed_dir = TempDir::new("drop-seed");
    let seeder = seeding_torrent(&meta, &content, &seed_dir);
    let seed_ep = net.endpoint();
    let seed_dest = seed_ep.dest();
    let _seed_accept = spawn_acceptor(&seeder, seed_ep);

    let leech_dir = TempDir::new("drop-leech");
    let leecher = leeching_torrent(&meta, &leech_dir);
    leecher.set_request_timeout(Duration::from_millis(400));
    let leech_ep = net.endpoint();
    let leech_dest = leech_ep.dest();
    let _leech_accept = spawn_acceptor(&leecher, leech_ep);
    let _tick = leecher.spawn_maintenance(Duration::from_millis(50));

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut threads = Vec::new();
    for _ in 0..DROPPERS {
        let mut stream = raw_peer(&net, leech_dest, meta.info_hash.0);
        claim_everything(&mut stream, num_pieces).expect("claim");
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            let mut taken = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(Message::Request(_)) = next_message(&mut stream) {
                    taken += 1;
                }
                let _ = wire::write_message(&mut stream, &Message::KeepAlive);
            }
            taken
        }));
    }

    std::thread::sleep(Duration::from_millis(200));

    leecher.add_peers(&[seed_dest]);
    let stream = net
        .endpoint()
        .dialer()
        .dial(seed_dest, Duration::from_secs(5))
        .expect("dial the seeder");
    leecher
        .attach(stream, seed_dest)
        .expect("attach to the seeder");

    assert!(
        leecher.wait_complete(DEADLINE),
        "peers that never answered a request stalled the whole download at {}/{num_pieces} pieces",
        leecher.have().count()
    );

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let taken: u64 = threads.into_iter().map(|t| t.join().unwrap_or(0)).sum();
    assert!(
        taken > u64::from(clove_core::picker::DEFAULT_ENDGAME_BLOCKS),
        "only {taken} block(s) were ever held, which the endgame alone would \
         have rescued — this test proved nothing"
    );
}
