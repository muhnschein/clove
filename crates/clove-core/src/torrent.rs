use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use i2pnet::{DestHash, I2pClose, I2pStream};

use crate::bitfield::{self, Bitfield};
use crate::budget::{PeerBudget, PeerSlot};
use crate::choker::{Choker, PeerSnapshot};
use crate::extension::{self, I2P_PEX, UT_METADATA};
use crate::metadata::{self, METADATA_PIECE_LEN, MetadataMessage};
use crate::metainfo::MetaInfo;
use crate::pex::PexMessage;
use crate::picker::{Mode, Picker};
use crate::storage::Storage;
use crate::wire::{self, BLOCK_LEN, BlockRequest, Extensions, Handshake, Message};

pub const PIPELINE_DEPTH: usize = 16;

const OUR_PEX_ID: u8 = 1;
const OUR_METADATA_ID: u8 = 2;

pub const DEFAULT_CHOKE_INTERVAL: Duration = Duration::from_secs(10);

pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(100);

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

pub const REQUEST_STRIKES: u32 = 3;

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

pub const HANDSHAKE_POLL: Duration = Duration::from_secs(1);

pub const DEFAULT_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5);

pub const MAX_KNOWN_PEERS: usize = 1024;

pub const MAX_CONNECTIONS_PER_DEST: usize = 2;

pub const SUSPICION_LIMIT: u32 = 3;

pub const MAX_METADATA_REQUESTS_PER_TICK: u32 = 64;

pub const MISBEHAVIOUR_BACKOFF: Duration = Duration::from_secs(30);

pub const MAX_MISBEHAVIOUR_BACKOFF: Duration = Duration::from_secs(3600);

const OUTGOING_QUEUE: usize = 256;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(debug_assertions)]
fn debug_check_state(state: &State) {
    state.picker.check_invariants();

    let peer_in_flight: u64 = state.peers.iter().map(|p| p.in_flight.len() as u64).sum();
    let picker_in_flight = state.picker.in_flight_total();
    assert!(
        picker_in_flight <= peer_in_flight,
        "picker believes {picker_in_flight} blocks are in flight but peers owe only \
         {peer_in_flight}: a request was leaked and will never be re-offered"
    );

    let num_pieces = state.picker.have_field().len();
    for index in 0..num_pieces {
        let holders = state.peers.iter().filter(|p| p.has.has(index)).count();
        assert_eq!(
            state.picker.availability(index) as usize,
            holders,
            "piece {index}: availability disagrees with the peer table"
        );
    }

    for (i, peer) in state.peers.iter().enumerate() {
        let useful = peer
            .has
            .iter_present()
            .any(|p| state.picker.wants(p) && !state.picker.has(p));
        assert_eq!(
            peer.we_interested, useful,
            "peer id {}: interest disagrees with what it has that we want",
            peer.id
        );
        assert!(
            peer.id < state.next_id,
            "peer id {} was never issued",
            peer.id
        );
        assert!(
            !state.peers[i + 1..].iter().any(|other| other.id == peer.id),
            "duplicate peer id {}",
            peer.id
        );
    }
}

#[cfg(not(debug_assertions))]
#[inline]
fn debug_check_state(_state: &State) {}

pub struct Torrent {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

struct Shared {
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    budget: Arc<PeerBudget>,
    uploaded: std::sync::atomic::AtomicU64,
    downloaded: std::sync::atomic::AtomicU64,
    inbound: std::sync::atomic::AtomicU64,
    storage: Arc<Storage>,
    num_pieces: u32,
    max_frame: u32,
    raw_info: Arc<[u8]>,
    private: bool,
    state: Mutex<State>,
    progress: Condvar,
}

struct State {
    picker: Picker,
    choker: Choker,
    last_choke_round: Instant,
    choke_interval: Duration,
    keepalive_interval: Duration,
    idle_timeout: Duration,
    request_timeout: Duration,
    peers: Vec<Peer>,
    next_id: u64,
    known_peers: HashMap<DestHash, Source>,
    pex_learned: u64,
    announces_ok: u32,
    announces_failed: u32,
    last_announce_error: Option<String>,
    suppliers: HashMap<(u32, u32), DestHash>,
    banned: HashSet<DestHash>,
    suspicion: HashMap<DestHash, u32>,
    storage_error: Option<String>,
    local_dest: Option<DestHash>,
    to_drop: Vec<(u64, bool)>,
    offences: HashMap<DestHash, (u32, Instant)>,
    max_peers: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Source {
    Pex,
    Trusted,
}

impl State {
    fn remember_peer_from(&mut self, dest: DestHash, source: Source) -> bool {
        if self.banned.contains(&dest) || self.local_dest == Some(dest) {
            return false;
        }
        if let Some(existing) = self.known_peers.get_mut(&dest) {
            if source == Source::Trusted {
                *existing = Source::Trusted;
            }
            return false;
        }
        if self.known_peers.len() >= MAX_KNOWN_PEERS {
            if source == Source::Pex {
                return false;
            }
            let victim = self
                .known_peers
                .iter()
                .find(|(_, held)| **held == Source::Pex)
                .map(|(dest, _)| *dest);
            let Some(victim) = victim else {
                return false;
            };
            self.known_peers.remove(&victim);
        }
        self.known_peers.insert(dest, source);
        true
    }

    fn ban(&mut self, dest: DestHash) {
        self.banned.insert(dest);
        self.known_peers.remove(&dest);
        self.suspicion.remove(&dest);
        let held = self
            .peers
            .iter()
            .filter(|p| p.dest == dest)
            .map(|p| (p.id, true));
        self.to_drop.extend(held);
    }

    fn penalise(&mut self, dest: DestHash, now: Instant) {
        if self.offences.len() >= MAX_KNOWN_PEERS && !self.offences.contains_key(&dest) {
            self.offences.retain(|_, (_, until)| *until > now);
            if self.offences.len() >= MAX_KNOWN_PEERS {
                return;
            }
        }
        let (count, until) = self.offences.entry(dest).or_insert((0, now));
        *count = count.saturating_add(1);
        let hold = MISBEHAVIOUR_BACKOFF
            .saturating_mul(1u32 << (*count - 1).min(16))
            .min(MAX_MISBEHAVIOUR_BACKOFF);
        *until = now + hold;
    }

    fn held_for(&self, dest: DestHash, now: Instant) -> Option<Duration> {
        self.offences
            .get(&dest)
            .map(|(_, until)| until.saturating_duration_since(now))
            .filter(|left| !left.is_zero())
    }

    fn credit_suppliers(&mut self, index: u32) {
        let blocks = self.picker.blocks_in_piece(index);
        for block in 0..blocks {
            if let Some(dest) = self.suppliers.remove(&(index, block))
                && let Some(count) = self.suspicion.get_mut(&dest)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.suspicion.remove(&dest);
                }
            }
        }
    }

    fn blame_suppliers(&mut self, index: u32) {
        let blocks = self.picker.blocks_in_piece(index);
        let mut contributors: Vec<DestHash> = Vec::new();
        for block in 0..blocks {
            if let Some(dest) = self.suppliers.remove(&(index, block))
                && !contributors.contains(&dest)
            {
                contributors.push(dest);
            }
        }
        let culprits: Vec<DestHash> = match contributors.as_slice() {
            [] => Vec::new(),
            [only] => vec![*only],
            many => many
                .iter()
                .copied()
                .filter(|dest| {
                    let count = self.suspicion.entry(*dest).or_insert(0);
                    *count = count.saturating_add(1);
                    *count >= SUSPICION_LIMIT
                })
                .collect(),
        };
        for dest in culprits {
            self.ban(dest);
        }
    }
}

#[allow(clippy::struct_excessive_bools, clippy::struct_field_names)]
struct Peer {
    id: u64,
    _slot: PeerSlot,
    dest: DestHash,
    out: SyncSender<Message>,
    closer: Arc<dyn I2pClose + Send + Sync>,
    has: Bitfield,
    opened: bool,
    fast: bool,
    peer_choking: bool,
    we_choke: bool,
    they_interested: bool,
    we_interested: bool,
    in_flight: HashMap<(u32, u32), Instant>,
    strikes: u32,
    last_sent: Instant,
    last_seen: Instant,
    uploaded: u64,
    downloaded: u64,
    uploaded_at_round: u64,
    downloaded_at_round: u64,
    pex_id: Option<u8>,
    metadata_id: Option<u8>,
    metadata_requests: u32,
}

pub struct Maintenance {
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

type Outgoing = (u64, SyncSender<Message>, Message);

impl Torrent {
    #[must_use]
    pub fn new(
        meta: &MetaInfo,
        storage: Arc<Storage>,
        initial_have: &Bitfield,
        mode: Mode,
        peer_id: [u8; 20],
    ) -> Arc<Torrent> {
        Torrent::with_budget(
            meta,
            storage,
            initial_have,
            mode,
            peer_id,
            PeerBudget::unlimited(),
        )
    }

    #[must_use]
    pub fn with_budget(
        meta: &MetaInfo,
        storage: Arc<Storage>,
        initial_have: &Bitfield,
        mode: Mode,
        peer_id: [u8; 20],
        budget: Arc<PeerBudget>,
    ) -> Arc<Torrent> {
        let num_pieces = meta.pieces.len().try_into().unwrap_or(u32::MAX);
        let mut picker = Picker::new(num_pieces, meta.piece_length, meta.total_length, mode);
        for index in initial_have.iter_present() {
            picker.set_have(index);
        }
        let max_frame = u32::try_from(bitfield::byte_len(num_pieces))
            .unwrap_or(u32::MAX)
            .max(BLOCK_LEN)
            .max(u32::try_from(METADATA_PIECE_LEN).unwrap_or(u32::MAX))
            .saturating_add(256);
        let shared = Arc::new(Shared {
            info_hash: meta.info_hash.0,
            peer_id,
            budget,
            uploaded: std::sync::atomic::AtomicU64::new(0),
            downloaded: std::sync::atomic::AtomicU64::new(0),
            inbound: std::sync::atomic::AtomicU64::new(0),
            storage,
            num_pieces,
            max_frame,
            raw_info: Arc::clone(&meta.raw_info),
            private: meta.private,
            state: Mutex::new(State {
                picker,
                choker: Choker::default(),
                last_choke_round: Instant::now(),
                choke_interval: DEFAULT_CHOKE_INTERVAL,
                keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
                idle_timeout: DEFAULT_IDLE_TIMEOUT,
                request_timeout: DEFAULT_REQUEST_TIMEOUT,
                peers: Vec::new(),
                next_id: 0,
                known_peers: HashMap::new(),
                pex_learned: 0,
                announces_ok: 0,
                announces_failed: 0,
                last_announce_error: None,
                suppliers: HashMap::new(),
                banned: HashSet::new(),
                suspicion: HashMap::new(),
                storage_error: None,
                local_dest: None,
                to_drop: Vec::new(),
                offences: HashMap::new(),
                max_peers: usize::MAX,
            }),
            progress: Condvar::new(),
        });
        Arc::new(Torrent {
            shared,
            threads: Mutex::new(Vec::new()),
        })
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        lock(&self.shared.state).picker.is_complete()
    }

    pub fn wait_complete(&self, timeout: Duration) -> bool {
        let st = lock(&self.shared.state);
        let (st, _) = self
            .shared
            .progress
            .wait_timeout_while(st, timeout, |st| !st.picker.is_complete())
            .unwrap_or_else(PoisonError::into_inner);
        st.picker.is_complete()
    }

    pub fn add_peers(&self, peers: &[DestHash]) {
        let mut st = lock(&self.shared.state);
        for &p in peers {
            st.remember_peer_from(p, Source::Trusted);
        }
    }

    pub fn set_choke_interval(&self, interval: Duration) {
        lock(&self.shared.state).choke_interval = interval;
    }

    pub fn set_keepalive_interval(&self, interval: Duration) {
        lock(&self.shared.state).keepalive_interval = interval;
    }

    pub fn set_idle_timeout(&self, timeout: Duration) {
        lock(&self.shared.state).idle_timeout = timeout;
    }

    pub fn set_request_timeout(&self, timeout: Duration) {
        lock(&self.shared.state).request_timeout = timeout;
    }

    pub fn set_piece_priorities(&self, per_piece: &[u8]) {
        let mut out: Vec<Outgoing> = Vec::new();
        {
            let mut st = lock(&self.shared.state);
            st.picker.set_piece_priorities(per_piece);
            for idx in 0..st.peers.len() {
                update_interest(&mut st, idx, &mut out);
            }
            record_sent(&mut st, &out, Instant::now());
            self.shared.wake_if_complete(&st);
            debug_check_state(&st);
        }
        self.shared.send_all(out);
    }

    #[must_use]
    pub fn bytes_left(&self) -> u64 {
        lock(&self.shared.state).picker.bytes_left()
    }

    #[must_use]
    pub fn is_seed(&self) -> bool {
        lock(&self.shared.state).picker.has_all()
    }

    #[must_use]
    pub fn bytes_missing(&self) -> u64 {
        lock(&self.shared.state).picker.bytes_missing()
    }

    pub fn sync_storage(&self) -> std::io::Result<Bitfield> {
        let before = self.have();
        self.shared.storage.sync_all()?;
        Ok(before)
    }

    #[must_use]
    pub fn spawn_maintenance(&self, period: Duration) -> Maintenance {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let shared = Arc::downgrade(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("clove-maint".into())
            .spawn(move || {
                while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(period);
                    if flag.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    let Some(shared) = shared.upgrade() else {
                        return;
                    };
                    shared.maintain();
                }
            });
        if let Err(e) = spawned {
            eprintln!("clove: cannot start the maintenance thread: {e}");
        }
        Maintenance { stop }
    }

    #[must_use]
    pub fn known_peers(&self) -> Vec<DestHash> {
        lock(&self.shared.state)
            .known_peers
            .keys()
            .copied()
            .collect()
    }

    #[must_use]
    pub fn dial_candidates(&self) -> Vec<DestHash> {
        let st = lock(&self.shared.state);
        let now = Instant::now();
        st.known_peers
            .keys()
            .copied()
            .filter(|dest| {
                !st.banned.contains(dest)
                    && st.local_dest != Some(*dest)
                    && st.held_for(*dest, now).is_none()
            })
            .collect()
    }

    #[must_use]
    pub fn dial_hold(&self, dest: DestHash) -> Option<Duration> {
        lock(&self.shared.state).held_for(dest, Instant::now())
    }

    pub fn set_max_peers(&self, max_peers: usize) {
        lock(&self.shared.state).max_peers = max_peers;
    }

    pub fn set_local_dest(&self, dest: DestHash) {
        let mut st = lock(&self.shared.state);
        st.local_dest = Some(dest);
        st.known_peers.remove(&dest);
    }

    #[must_use]
    pub fn is_banned(&self, dest: DestHash) -> bool {
        lock(&self.shared.state).banned.contains(&dest)
    }

    #[must_use]
    pub fn storage_error(&self) -> Option<String> {
        lock(&self.shared.state).storage_error.clone()
    }

    #[must_use]
    pub fn banned_count(&self) -> usize {
        lock(&self.shared.state).banned.len()
    }

    pub fn note_announce(&self, outcome: Result<(), String>) {
        let mut st = lock(&self.shared.state);
        match outcome {
            Ok(()) => {
                st.announces_ok = st.announces_ok.saturating_add(1);
                st.last_announce_error = None;
            }
            Err(e) => {
                st.announces_failed = st.announces_failed.saturating_add(1);
                st.last_announce_error = Some(e);
            }
        }
    }

    #[must_use]
    pub fn announce_status(&self) -> (u32, u32, Option<String>) {
        let st = lock(&self.shared.state);
        (
            st.announces_ok,
            st.announces_failed,
            st.last_announce_error.clone(),
        )
    }

    #[must_use]
    pub fn inbound_peers(&self) -> u64 {
        self.shared
            .inbound
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[must_use]
    pub fn pex_learned(&self) -> u64 {
        lock(&self.shared.state).pex_learned
    }

    #[must_use]
    pub fn budget(&self) -> &Arc<PeerBudget> {
        &self.shared.budget
    }

    #[must_use]
    pub fn connected_peers(&self) -> Vec<DestHash> {
        lock(&self.shared.state)
            .peers
            .iter()
            .map(|p| p.dest)
            .collect()
    }

    #[must_use]
    pub fn have(&self) -> Bitfield {
        lock(&self.shared.state).picker.have_field().clone()
    }

    #[must_use]
    pub fn availability(&self, index: u32) -> u32 {
        lock(&self.shared.state).picker.availability(index)
    }

    pub fn set_mode(&self, mode: Mode) {
        lock(&self.shared.state).picker.set_mode(mode);
    }

    pub fn disconnect_all(&self) {
        let ids: Vec<u64> = lock(&self.shared.state)
            .peers
            .iter()
            .map(|p| p.id)
            .collect();
        for id in ids {
            self.shared.remove_peer(id);
        }
    }

    #[must_use]
    pub fn live_threads(&self) -> usize {
        lock(&self.threads)
            .iter()
            .filter(|handle| !handle.is_finished())
            .count()
    }

    #[must_use]
    pub fn info_hash(&self) -> [u8; 20] {
        self.shared.info_hash
    }

    #[must_use]
    pub fn peer_id(&self) -> [u8; 20] {
        self.shared.peer_id
    }

    #[must_use]
    pub fn stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering;
        (
            self.shared.uploaded.load(Ordering::Relaxed),
            self.shared.downloaded.load(Ordering::Relaxed),
        )
    }

    fn our_handshake(&self) -> Handshake {
        Handshake {
            info_hash: self.shared.info_hash,
            peer_id: self.shared.peer_id,
            extensions: Extensions {
                extended: true,
                fast: false,
            },
        }
    }

    pub fn attach<S: I2pStream + 'static>(
        &self,
        stream: S,
        remote: DestHash,
    ) -> std::io::Result<()> {
        self.attach_abortable(stream, remote, &|| false)
    }

    pub fn attach_abortable<S: I2pStream + 'static>(
        &self,
        mut stream: S,
        remote: DestHash,
        abort: &dyn Fn() -> bool,
    ) -> std::io::Result<()> {
        if self.is_banned(remote) {
            return Err(banned());
        }
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        write_handshake_until(&mut stream, &self.our_handshake().encode(), deadline, abort)?;
        let theirs = read_handshake_until(&mut stream, deadline, abort)?;
        if theirs.info_hash != self.shared.info_hash {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "peer handshaked a different torrent",
            ));
        }
        if theirs.peer_id == self.shared.peer_id {
            return Err(ourselves());
        }
        let _ = stream.set_timeouts(None);
        self.finish_attach(stream, remote, &theirs)
    }

    pub fn attach_accepted<S: I2pStream + 'static>(
        &self,
        mut stream: S,
        remote: DestHash,
        theirs: &Handshake,
    ) -> std::io::Result<()> {
        if theirs.info_hash != self.shared.info_hash {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "peer handshaked a different torrent",
            ));
        }
        if self.is_banned(remote) {
            return Err(banned());
        }
        if theirs.peer_id == self.shared.peer_id {
            return Err(ourselves());
        }
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        write_handshake_until(
            &mut stream,
            &self.our_handshake().encode(),
            deadline,
            &|| false,
        )?;
        let _ = stream.set_timeouts(None);
        self.shared
            .inbound
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.finish_attach(stream, remote, theirs)
    }

    fn finish_attach<S: I2pStream + 'static>(
        &self,
        stream: S,
        remote: DestHash,
        theirs: &Handshake,
    ) -> std::io::Result<()> {
        let Some(slot) = self.shared.budget.claim() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "no room in the client's peer budget",
            ));
        };
        let closer = Arc::new(stream.closer()?);
        let (reader, writer) = stream.split()?;
        let (tx, rx) = sync_channel::<Message>(OUTGOING_QUEUE);

        let bitfield = {
            let st = lock(&self.shared.state);
            Message::Bitfield(st.picker.have_field().as_bytes().to_vec())
        };
        let _ = tx.try_send(bitfield);
        if theirs.extensions.extended {
            let _ = tx.try_send(Message::Extended {
                id: 0,
                payload: self.shared.our_extension_handshake(),
            });
        }

        let fast = theirs.extensions.fast && self.our_handshake().extensions.fast;
        let id = self
            .shared
            .register_peer(tx, closer, remote, slot, fast)
            .map_err(|refusal| match refusal {
                Refusal::Banned => banned(),
                Refusal::DestFull => std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "this destination already holds its share of connections",
                ),
                Refusal::TorrentFull => std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "this torrent is at its peer limit",
                ),
            })?;

        let writer_handle = match spawn_writer(writer, rx) {
            Ok(handle) => handle,
            Err(e) => {
                self.shared.remove_peer(id);
                return Err(e);
            }
        };
        let reader_handle = match spawn_reader(Arc::clone(&self.shared), id, reader) {
            Ok(handle) => handle,
            Err(e) => {
                self.shared.remove_peer(id);
                return Err(e);
            }
        };
        let mut threads = lock(&self.threads);
        threads.retain(|handle| !handle.is_finished());
        threads.push(writer_handle);
        threads.push(reader_handle);
        Ok(())
    }
}

fn spawn_writer<W: std::io::Write + I2pClose + Send + 'static>(
    mut writer: W,
    rx: Receiver<Message>,
) -> std::io::Result<JoinHandle<()>> {
    peer_thread("clove-peer-wr").spawn(move || {
        while let Ok(msg) = rx.recv() {
            if wire::write_message(&mut writer, &msg).is_err() {
                break;
            }
        }
        writer.close();
    })
}

struct ReaderGuard {
    shared: Arc<Shared>,
    id: u64,
    for_cause: bool,
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        if self.for_cause {
            self.shared.remove_peer_for_cause(self.id);
        } else {
            self.shared.remove_peer(self.id);
        }
    }
}

fn spawn_reader<R: std::io::Read + Send + 'static>(
    shared: Arc<Shared>,
    id: u64,
    mut reader: R,
) -> std::io::Result<JoinHandle<()>> {
    let guard = ReaderGuard {
        shared: Arc::clone(&shared),
        id,
        for_cause: false,
    };
    peer_thread("clove-peer-rd").spawn(move || {
        let mut guard = guard;
        let mut body = Vec::new();
        loop {
            match wire::read_frame_into(&mut reader, shared.max_frame, &mut body) {
                Ok(()) => {
                    let Ok(msg) = Message::parse(&body) else {
                        guard.for_cause = true;
                        break;
                    };
                    shared.on_message(id, &msg);
                }
                Err(e) => {
                    guard.for_cause = e.kind() == std::io::ErrorKind::InvalidData;
                    break;
                }
            }
        }
    })
}

fn handshake_slice(deadline: Instant, abort: &dyn Fn() -> bool) -> std::io::Result<Duration> {
    if abort() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "handshake abandoned: the swarm is stopping",
        ));
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "peer did not complete the handshake in time",
        ));
    }
    Ok(left.min(HANDSHAKE_POLL))
}

fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

pub(crate) fn read_handshake_until<S: I2pStream>(
    stream: &mut S,
    deadline: Instant,
    abort: &dyn Fn() -> bool,
) -> std::io::Result<Handshake> {
    let mut buf = [0u8; wire::HANDSHAKE_LEN];
    let mut filled = 0;
    while filled < buf.len() {
        let slice = handshake_slice(deadline, abort)?;
        let _ = stream.set_timeouts(Some(slice));
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer hung up during the handshake",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Handshake::parse(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn write_handshake_until<S: I2pStream>(
    stream: &mut S,
    bytes: &[u8],
    deadline: Instant,
    abort: &dyn Fn() -> bool,
) -> std::io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let slice = handshake_slice(deadline, abort)?;
        let _ = stream.set_timeouts(Some(slice));
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => written += n,
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

const PEER_STACK_BYTES: usize = 256 * 1024;

fn peer_thread(name: &str) -> std::thread::Builder {
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(PEER_STACK_BYTES)
}

fn banned() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "this destination is banned for the rest of the run",
    )
}

fn ourselves() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "the peer is this client: same peer id",
    )
}

enum Refusal {
    DestFull,
    Banned,
    TorrentFull,
}

impl Shared {
    fn register_peer(
        &self,
        out: SyncSender<Message>,
        closer: Arc<dyn I2pClose + Send + Sync>,
        dest: DestHash,
        slot: PeerSlot,
        fast: bool,
    ) -> Result<u64, Refusal> {
        let mut st = lock(&self.state);
        if st.banned.contains(&dest) {
            return Err(Refusal::Banned);
        }
        if st.peers.iter().filter(|p| p.dest == dest).count() >= MAX_CONNECTIONS_PER_DEST {
            return Err(Refusal::DestFull);
        }
        if st.peers.len() >= st.max_peers {
            return Err(Refusal::TorrentFull);
        }
        let id = st.next_id;
        st.next_id += 1;
        st.remember_peer_from(dest, Source::Trusted);
        st.peers.push(Peer {
            id,
            _slot: slot,
            dest,
            out,
            closer,
            has: Bitfield::empty(self.num_pieces),
            opened: false,
            fast,
            peer_choking: true,
            we_choke: true,
            they_interested: false,
            we_interested: false,
            in_flight: HashMap::new(),
            strikes: 0,
            last_sent: Instant::now(),
            last_seen: Instant::now(),
            uploaded: 0,
            downloaded: 0,
            uploaded_at_round: 0,
            downloaded_at_round: 0,
            pex_id: None,
            metadata_id: None,
            metadata_requests: 0,
        });
        Ok(id)
    }

    fn our_extension_handshake(&self) -> Vec<u8> {
        let mut ids = std::collections::BTreeMap::new();
        if !self.private {
            ids.insert(I2P_PEX.to_owned(), OUR_PEX_ID);
        }
        ids.insert(UT_METADATA.to_owned(), OUR_METADATA_ID);
        let metadata_size = (!self.raw_info.is_empty()).then_some(self.raw_info.len());
        extension::Handshake {
            ids,
            metadata_size,
            client: Some(crate::tracker::USER_AGENT.to_owned()),
        }
        .encode()
    }

    fn remove_peer(&self, id: u64) {
        self.drop_peer(id, false);
    }

    fn remove_peer_for_cause(&self, id: u64) {
        self.drop_peer(id, true);
    }

    fn drop_peer(&self, id: u64, for_cause: bool) {
        let mut closer = None;
        {
            let mut st = lock(&self.state);
            if let Some(pos) = st.peers.iter().position(|p| p.id == id) {
                let peer = st.peers.swap_remove(pos);
                st.picker.remove_bitfield(&peer.has);
                for (piece, block) in peer.in_flight.into_keys() {
                    st.picker.block_failed(piece, block);
                }
                if for_cause {
                    st.penalise(peer.dest, Instant::now());
                }
                closer = Some(peer.closer);
            }
            debug_check_state(&st);
        }
        if let Some(closer) = closer {
            closer.close();
        }
    }

    fn on_message(&self, id: u64, msg: &Message) {
        let mut out: Vec<Outgoing> = Vec::new();
        let evict: Vec<(u64, bool)>;
        {
            let mut st = lock(&self.state);
            let now = Instant::now();
            if let Some(peer) = st.peers.iter_mut().find(|p| p.id == id) {
                peer.last_seen = now;
            }
            self.handle(&mut st, id, msg, &mut out);
            if st.last_choke_round.elapsed() >= st.choke_interval {
                st.last_choke_round = now;
                run_choker(&mut st, &mut out);
            }
            record_sent(&mut st, &out, now);
            evict = std::mem::take(&mut st.to_drop);
            self.wake_if_complete(&st);
            debug_check_state(&st);
        }
        for (id, for_cause) in evict {
            self.drop_peer(id, for_cause);
        }
        self.send_all(out);
    }

    fn maintain(&self) {
        let mut out: Vec<Outgoing> = Vec::new();
        let mut drops: Vec<(u64, bool)> = Vec::new();
        {
            let mut st = lock(&self.state);
            let now = Instant::now();
            let (keepalive, timeout) = (st.keepalive_interval, st.idle_timeout);
            for peer in &mut st.peers {
                peer.metadata_requests = 0;
            }
            for peer in &st.peers {
                if now.duration_since(peer.last_seen) >= timeout {
                    drops.push((peer.id, false));
                } else if now.duration_since(peer.last_sent) >= keepalive {
                    out.push((peer.id, peer.out.clone(), Message::KeepAlive));
                }
            }
            maintain_requests(&mut st, now, &mut drops, &mut out);
            if st.last_choke_round.elapsed() >= st.choke_interval {
                st.last_choke_round = now;
                run_choker(&mut st, &mut out);
            }
            record_sent(&mut st, &out, now);
            drops.append(&mut st.to_drop);
            debug_check_state(&st);
        }
        for (id, for_cause) in drops {
            self.drop_peer(id, for_cause);
        }
        self.send_all(out);
    }

    fn send_all(&self, out: Vec<Outgoing>) {
        for (id, tx, msg) in out {
            if tx.try_send(msg).is_err() {
                self.remove_peer_for_cause(id);
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&self, st: &mut State, id: u64, msg: &Message, out: &mut Vec<Outgoing>) {
        let Some(idx) = st.peers.iter().position(|p| p.id == id) else {
            return;
        };
        let first = !st.peers[idx].opened;
        if !matches!(msg, Message::KeepAlive | Message::Extended { id: 0, .. }) {
            st.peers[idx].opened = true;
        }
        let violation = |st: &mut State| st.to_drop.push((id, true));
        match msg {
            Message::KeepAlive | Message::Cancel(_) => {}
            Message::RejectRequest(_) | Message::SuggestPiece(_) | Message::AllowedFast(_) => {
                if !st.peers[idx].fast {
                    violation(st);
                }
            }
            Message::Extended {
                id: ext_id,
                payload,
            } => {
                self.on_extended(st, idx, *ext_id, payload, out);
            }
            Message::Choke => {
                let peer = &mut st.peers[idx];
                peer.peer_choking = true;
                let dropped: Vec<(u32, u32)> =
                    peer.in_flight.drain().map(|(block, _at)| block).collect();
                for (piece, block) in dropped {
                    st.picker.block_failed(piece, block);
                }
            }
            Message::Unchoke => {
                st.peers[idx].peer_choking = false;
                fill_requests(st, idx, out);
            }
            Message::Interested => {
                st.peers[idx].they_interested = true;
                let unchoked = st.peers.iter().filter(|p| !p.we_choke).count();
                if unchoked < st.choker.max_unchoked {
                    run_choker(st, out);
                }
            }
            Message::NotInterested => {
                let peer = &mut st.peers[idx];
                peer.they_interested = false;
                if !peer.we_choke {
                    peer.we_choke = true;
                    out.push((peer.id, peer.out.clone(), Message::Choke));
                }
            }
            Message::Have(piece) => {
                if *piece < self.num_pieces && !st.peers[idx].has.has(*piece) {
                    st.peers[idx].has.set(*piece);
                    st.picker.add_single(*piece);
                    update_interest(st, idx, out);
                }
            }
            Message::Bitfield(bytes) => match Bitfield::from_bytes(bytes, self.num_pieces) {
                Ok(field) if first => {
                    Self::replace_piece_set(st, idx, field);
                    update_interest(st, idx, out);
                }
                _ => violation(st),
            },
            Message::HaveAll | Message::HaveNone => {
                if first && st.peers[idx].fast {
                    let field = if matches!(msg, Message::HaveAll) {
                        Bitfield::full(self.num_pieces)
                    } else {
                        Bitfield::empty(self.num_pieces)
                    };
                    Self::replace_piece_set(st, idx, field);
                    update_interest(st, idx, out);
                } else {
                    violation(st);
                }
            }
            Message::Request(req) => self.serve_request(st, idx, *req, out),
            Message::Piece {
                index,
                begin,
                block,
            } => {
                self.on_block(st, idx, *index, *begin, block, out);
            }
        }
    }

    fn replace_piece_set(st: &mut State, idx: usize, field: Bitfield) {
        let old = std::mem::replace(&mut st.peers[idx].has, field);
        st.picker.remove_bitfield(&old);
        st.picker.add_bitfield(&st.peers[idx].has);
    }

    fn on_extended(
        &self,
        st: &mut State,
        idx: usize,
        ext_id: u8,
        payload: &[u8],
        out: &mut Vec<Outgoing>,
    ) {
        match ext_id {
            0 => {
                let Ok(hs) = extension::Handshake::parse(payload) else {
                    return;
                };
                st.peers[idx].pex_id = hs.id_for(I2P_PEX);
                st.peers[idx].metadata_id = hs.id_for(UT_METADATA);
                if !self.private {
                    Self::send_pex(st, idx, out);
                }
            }
            OUR_PEX_ID if self.private => {}
            OUR_PEX_ID => {
                if let Ok(pex) = PexMessage::parse(payload) {
                    for dest in pex.added {
                        if st.remember_peer_from(dest, Source::Pex) {
                            st.pex_learned = st.pex_learned.saturating_add(1);
                        }
                    }
                }
            }
            OUR_METADATA_ID => {
                if let Ok(MetadataMessage::Request { piece }) = MetadataMessage::parse(payload) {
                    self.serve_metadata(st, idx, piece, out);
                }
            }
            _ => {}
        }
    }

    fn send_pex(st: &mut State, idx: usize, out: &mut Vec<Outgoing>) {
        let Some(pex_id) = st.peers[idx].pex_id else {
            return;
        };
        let peer_dest = st.peers[idx].dest;
        let added: Vec<DestHash> = st
            .known_peers
            .keys()
            .copied()
            .filter(|&d| d != peer_dest)
            .take(crate::pex::MAX_PEX_PEERS)
            .collect();
        let msg = PexMessage {
            added,
            dropped: Vec::new(),
        };
        if msg.is_empty() {
            return;
        }
        out.push((
            st.peers[idx].id,
            st.peers[idx].out.clone(),
            Message::Extended {
                id: pex_id,
                payload: msg.encode(),
            },
        ));
    }

    fn serve_metadata(&self, st: &mut State, idx: usize, piece: u32, out: &mut Vec<Outgoing>) {
        let Some(metadata_id) = st.peers[idx].metadata_id else {
            return;
        };
        let peer = &mut st.peers[idx];
        let allowed = peer.metadata_requests < MAX_METADATA_REQUESTS_PER_TICK;
        peer.metadata_requests = peer.metadata_requests.saturating_add(1);
        let total = self.raw_info.len();
        let start = usize::try_from(piece)
            .ok()
            .and_then(|p| p.checked_mul(METADATA_PIECE_LEN))
            .filter(|&start| allowed && start < total);
        let reply = match start {
            Some(start) => {
                let end = start.saturating_add(METADATA_PIECE_LEN).min(total);
                MetadataMessage::Data {
                    piece,
                    total_size: u32::try_from(total).unwrap_or(u32::MAX),
                    data: self.raw_info[start..end].to_vec(),
                }
            }
            None => MetadataMessage::Reject { piece },
        };
        out.push((
            st.peers[idx].id,
            st.peers[idx].out.clone(),
            Message::Extended {
                id: metadata_id,
                payload: reply.encode(),
            },
        ));
    }

    fn on_block(
        &self,
        st: &mut State,
        idx: usize,
        index: u32,
        begin: u32,
        block: &[u8],
        out: &mut Vec<Outgoing>,
    ) {
        if !begin.is_multiple_of(BLOCK_LEN) || index >= self.num_pieces {
            return;
        }
        let block_no = begin / BLOCK_LEN;
        if block.len() as u64 != u64::from(st.picker.block_len(index, block_no)) {
            return;
        }
        let was_requested = st.peers[idx].in_flight.remove(&(index, block_no)).is_some();
        if was_requested {
            st.peers[idx].strikes = 0;
        }
        if !was_requested || st.picker.has(index) {
        } else if st.picker.is_received(index, block_no) {
            st.picker.block_failed(index, block_no);
        } else if let Err(e) = self.storage.write_block(index, begin, block) {
            st.picker.block_failed(index, block_no);
            st.storage_error = Some(e.to_string());
        } else {
            self.downloaded
                .fetch_add(block.len() as u64, std::sync::atomic::Ordering::Relaxed);
            st.peers[idx].downloaded += block.len() as u64;
            let dest = st.peers[idx].dest;
            st.suppliers.insert((index, block_no), dest);
            cancel_elsewhere(st, idx, index, begin, block_no, out);
            if !st.picker.block_received(index, block_no) {
                return;
            }
            match self.storage.verify_piece(index) {
                Ok(true) => {
                    st.picker.set_have(index);
                    st.credit_suppliers(index);
                    for peer in &st.peers {
                        out.push((peer.id, peer.out.clone(), Message::Have(index)));
                    }
                    refresh_interest_in(st, index, out);
                }
                Ok(false) => {
                    st.picker.reset_piece(index);
                    st.blame_suppliers(index);
                }
                Err(e) => st.storage_error = Some(e.to_string()),
            }
        }
        fill_requests(st, idx, out);
    }

    fn serve_request(
        &self,
        st: &mut State,
        idx: usize,
        req: BlockRequest,
        out: &mut Vec<Outgoing>,
    ) {
        let piece_end = u64::from(req.begin) + u64::from(req.length);
        if st.peers[idx].we_choke
            || req.length == 0
            || req.length > BLOCK_LEN
            || piece_end > u64::from(st.picker.piece_len(req.index))
            || !st.picker.has(req.index)
        {
            return;
        }
        if let Ok(data) = self.storage.read_block(req.index, req.begin, req.length) {
            self.uploaded
                .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
            let peer = &mut st.peers[idx];
            peer.uploaded += data.len() as u64;
            out.push((
                peer.id,
                peer.out.clone(),
                Message::Piece {
                    index: req.index,
                    begin: req.begin,
                    block: data,
                },
            ));
        }
    }

    fn wake_if_complete(&self, st: &State) {
        if st.picker.is_complete() {
            self.progress.notify_all();
        }
    }
}

fn cancel_elsewhere(
    st: &mut State,
    idx: usize,
    index: u32,
    begin: u32,
    block_no: u32,
    out: &mut Vec<Outgoing>,
) {
    let length = st.picker.block_len(index, block_no);
    for other in 0..st.peers.len() {
        if other == idx
            || st.peers[other]
                .in_flight
                .remove(&(index, block_no))
                .is_none()
        {
            continue;
        }
        st.picker.block_failed(index, block_no);
        let peer = &st.peers[other];
        out.push((
            peer.id,
            peer.out.clone(),
            Message::Cancel(BlockRequest {
                index,
                begin,
                length,
            }),
        ));
    }
}

fn record_sent(st: &mut State, out: &[Outgoing], now: Instant) {
    for (id, _, _) in out {
        if let Some(peer) = st.peers.iter_mut().find(|p| p.id == *id) {
            peer.last_sent = now;
        }
    }
}

fn update_interest(st: &mut State, idx: usize, out: &mut Vec<Outgoing>) {
    let peer = &st.peers[idx];
    let want = peer
        .has
        .iter_present()
        .any(|p| st.picker.wants(p) && !st.picker.has(p));
    if want && !peer.we_interested {
        st.peers[idx].we_interested = true;
        out.push((
            st.peers[idx].id,
            st.peers[idx].out.clone(),
            Message::Interested,
        ));
        if !st.peers[idx].peer_choking {
            fill_requests(st, idx, out);
        }
    } else if !want && peer.we_interested {
        st.peers[idx].we_interested = false;
        out.push((
            st.peers[idx].id,
            st.peers[idx].out.clone(),
            Message::NotInterested,
        ));
    }
}

fn refresh_interest_in(st: &mut State, index: u32, out: &mut Vec<Outgoing>) {
    for idx in 0..st.peers.len() {
        if st.peers[idx].has.has(index) {
            update_interest(st, idx, out);
        }
    }
}

fn maintain_requests(
    st: &mut State,
    now: Instant,
    drops: &mut Vec<(u64, bool)>,
    out: &mut Vec<Outgoing>,
) {
    let deadline = st.request_timeout;
    for idx in 0..st.peers.len() {
        let expired: Vec<(u32, u32)> = st.peers[idx]
            .in_flight
            .iter()
            .filter(|(_, requested_at)| now.duration_since(**requested_at) >= deadline)
            .map(|(block, _)| *block)
            .collect();
        if !expired.is_empty() {
            for block in &expired {
                st.peers[idx].in_flight.remove(block);
                st.picker.block_failed(block.0, block.1);
            }
            let peer = &mut st.peers[idx];
            peer.strikes = peer.strikes.saturating_add(1);
            if peer.strikes >= REQUEST_STRIKES {
                drops.push((peer.id, true));
                continue;
            }
        }
        fill_requests(st, idx, out);
    }
}

fn fill_requests(st: &mut State, idx: usize, out: &mut Vec<Outgoing>) {
    if st.peers[idx].peer_choking || !st.peers[idx].we_interested {
        return;
    }
    let space = PIPELINE_DEPTH.saturating_sub(st.peers[idx].in_flight.len());
    if space == 0 {
        return;
    }
    let peer = &mut st.peers[idx];
    let in_flight = &peer.in_flight;
    let requests = st.picker.pick(&peer.has, space, |index, block| {
        in_flight.contains_key(&(index, block))
    });
    let now = Instant::now();
    for req in requests {
        peer.in_flight
            .insert((req.index, req.begin / BLOCK_LEN), now);
        out.push((peer.id, peer.out.clone(), Message::Request(req)));
    }
}

fn run_choker(st: &mut State, out: &mut Vec<Outgoing>) {
    let seeding = st.picker.is_complete();
    let snapshots: Vec<PeerSnapshot> = st
        .peers
        .iter()
        .map(|p| PeerSnapshot {
            id: p.id,
            interested: p.they_interested,
            rate: if seeding {
                p.uploaded.saturating_sub(p.uploaded_at_round)
            } else {
                p.downloaded.saturating_sub(p.downloaded_at_round)
            },
            unchoked: !p.we_choke,
        })
        .collect();
    for p in &mut st.peers {
        p.uploaded_at_round = p.uploaded;
        p.downloaded_at_round = p.downloaded;
    }
    let decision = st.choker.plan(&snapshots);
    for id in decision.unchoke {
        if let Some(peer) = st.peers.iter_mut().find(|p| p.id == id) {
            peer.we_choke = false;
            out.push((peer.id, peer.out.clone(), Message::Unchoke));
        }
    }
    for id in decision.choke {
        if let Some(peer) = st.peers.iter_mut().find(|p| p.id == id) {
            peer.we_choke = true;
            out.push((peer.id, peer.out.clone(), Message::Choke));
        }
    }
}

const METADATA_FRAME: u32 = 64 * 1024;

const METADATA_DEADLINE: Duration = Duration::from_secs(120);

const METADATA_IO_TIMEOUT: Duration = Duration::from_secs(30);

const METADATA_GREETING_FRAMES: u32 = 64;

const METADATA_FRAME_SLACK: u32 = 8;

const METADATA_PIPELINE: usize = 16;

struct MetadataRetry {
    backoff: Duration,
    max_backoff: Duration,
    rounds: u32,
}

const METADATA_RETRY: MetadataRetry = MetadataRetry {
    backoff: Duration::from_secs(1),
    max_backoff: Duration::from_secs(8),
    rounds: 4,
};

fn await_extension_handshake<S: std::io::Read>(
    stream: &mut S,
    deadline: std::time::Instant,
) -> std::io::Result<(u8, usize)> {
    let invalid = |m: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
    let mut frames = METADATA_GREETING_FRAMES;
    loop {
        if frames == 0 {
            return Err(invalid("peer sent frame after frame without handshaking"));
        }
        frames -= 1;
        if std::time::Instant::now() >= deadline {
            return Err(invalid("peer did not finish its handshake in time"));
        }
        let body = wire::read_frame(stream, METADATA_FRAME)?;
        if let Ok(Message::Extended { id: 0, payload }) = Message::parse(&body) {
            let hs =
                extension::Handshake::parse(&payload).map_err(|_| invalid("bad ext handshake"))?;
            return match (hs.id_for(UT_METADATA), hs.metadata_size) {
                (Some(mid), Some(size)) => Ok((mid, size)),
                _ => Err(invalid("peer does not serve metadata")),
            };
        }
    }
}

fn fetch_metadata_pieces<S: I2pStream>(
    stream: &mut S,
    asm: &mut metadata::MetadataAssembler,
    their_meta_id: u8,
    deadline: Instant,
    retry: &MetadataRetry,
) -> std::io::Result<()> {
    let invalid = |m: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, m);
    let mut pending: std::collections::VecDeque<u32> = asm.missing().collect();
    let mut outstanding: HashSet<u32> = HashSet::new();
    let mut paused_until: Option<Instant> = None;
    let mut backoff = retry.backoff;
    let mut reject_rounds = 0u32;
    let mut frames = METADATA_FRAME_SLACK;
    while !asm.is_complete() {
        let now = Instant::now();
        if now >= deadline {
            return Err(invalid("peer did not finish serving the metadata in time"));
        }
        if paused_until.is_some_and(|until| now >= until) {
            paused_until = None;
        }
        while paused_until.is_none() && outstanding.len() < METADATA_PIPELINE {
            let Some(piece) = pending.pop_front() else {
                break;
            };
            wire::write_message(
                stream,
                &Message::Extended {
                    id: their_meta_id,
                    payload: MetadataMessage::Request { piece }.encode(),
                },
            )?;
            outstanding.insert(piece);
            frames = frames.saturating_add(METADATA_FRAME_SLACK);
        }
        if outstanding.is_empty() {
            let until = paused_until.unwrap_or(deadline).min(deadline);
            std::thread::sleep(until.saturating_duration_since(now));
            continue;
        }
        if frames == 0 {
            return Err(invalid(
                "peer sent frame after frame without completing the metadata",
            ));
        }
        frames -= 1;
        let body = wire::read_frame(stream, METADATA_FRAME)?;
        let Ok(Message::Extended { id, payload }) = Message::parse(&body) else {
            continue;
        };
        if id != OUR_METADATA_ID {
            continue;
        }
        match MetadataMessage::parse(&payload) {
            Ok(MetadataMessage::Data { piece, data, .. }) if outstanding.remove(&piece) => {
                asm.add_piece(piece, &data)
                    .map_err(|_| invalid("peer sent a malformed metadata piece"))?;
                reject_rounds = 0;
                backoff = retry.backoff;
            }
            Ok(MetadataMessage::Reject { piece }) if outstanding.remove(&piece) => {
                pending.push_front(piece);
                if paused_until.is_none() {
                    reject_rounds += 1;
                    if reject_rounds > retry.rounds {
                        return Err(invalid("peer kept rejecting metadata pieces"));
                    }
                    paused_until = Some(Instant::now() + backoff);
                    backoff = backoff.saturating_mul(2).min(retry.max_backoff);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn fetch_metadata<S: I2pStream>(
    mut stream: S,
    info_hash: [u8; 20],
    peer_id: [u8; 20],
) -> std::io::Result<MetaInfo> {
    let invalid = |m: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, m);

    let deadline = std::time::Instant::now() + METADATA_DEADLINE;
    let _ = stream.set_timeouts(Some(METADATA_IO_TIMEOUT));

    let ours = Handshake {
        info_hash,
        peer_id,
        extensions: Extensions {
            extended: true,
            fast: false,
        },
    };
    stream.write_all(&ours.encode())?;
    let mut buf = [0u8; wire::HANDSHAKE_LEN];
    stream.read_exact(&mut buf)?;
    let theirs = Handshake::parse(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if theirs.info_hash != info_hash {
        return Err(invalid("peer handshaked a different torrent"));
    }
    if !theirs.extensions.extended {
        return Err(invalid("peer does not speak the extension protocol"));
    }

    let mut ids = std::collections::BTreeMap::new();
    ids.insert(UT_METADATA.to_owned(), OUR_METADATA_ID);
    let our_ext = extension::Handshake {
        ids,
        metadata_size: None,
        client: Some(crate::tracker::USER_AGENT.to_owned()),
    };
    wire::write_message(
        &mut stream,
        &Message::Extended {
            id: 0,
            payload: our_ext.encode(),
        },
    )?;

    let (their_meta_id, total_size) = await_extension_handshake(&mut stream, deadline)?;

    let mut asm =
        metadata::MetadataAssembler::new(total_size).map_err(|_| invalid("bad metadata size"))?;
    fetch_metadata_pieces(
        &mut stream,
        &mut asm,
        their_meta_id,
        deadline,
        &METADATA_RETRY,
    )?;
    let bytes = asm
        .finish(info_hash)
        .ok_or_else(|| invalid("metadata failed info-hash verification"))?;
    MetaInfo::from_info_dict(&bytes)
        .map_err(|_| invalid("fetched metadata is not a valid info dict"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metainfo::{FileEntry, InfoHash};
    use i2pnet::mock::{MockNet, MockStream};
    use i2pnet::{I2pDialer, I2pListener};
    use sha1::{Digest, Sha1};
    use std::io::{Read as _, Write as _};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static C: AtomicU32 = AtomicU32::new(0);
            let n = C.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("clove-torrent-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn meta_for(files: Vec<FileEntry>, piece_length: u32, content: &[u8]) -> MetaInfo {
        let total: u64 = files.iter().map(|f| f.length).sum();
        assert_eq!(total, content.len() as u64);
        let pieces: Vec<[u8; 20]> = content
            .chunks(piece_length as usize)
            .map(|c| Sha1::digest(c).into())
            .collect();
        MetaInfo {
            info_hash: InfoHash([0x33; 20]),
            name: "demo".into(),
            piece_length,
            pieces: pieces.into(),
            files,
            total_length: total,
            private: true,
            trackers: vec![],
            skipped_trackers: 0,
            raw_info: Arc::from([].as_slice()),
        }
    }

    fn real_meta(content: &[u8]) -> MetaInfo {
        use crate::bencode::{Value, encode};
        use std::collections::BTreeMap;
        let pieces: Vec<u8> = content
            .chunks(BLOCK_LEN as usize)
            .flat_map(|c| <[u8; 20]>::from(Sha1::digest(c)))
            .collect();
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), Value::Bytes(b"demo".to_vec()));
        info.insert(b"piece length".to_vec(), Value::Int(i64::from(BLOCK_LEN)));
        info.insert(b"pieces".to_vec(), Value::Bytes(pieces));
        info.insert(
            b"length".to_vec(),
            Value::Int(i64::try_from(content.len()).unwrap()),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), Value::Dict(info));
        MetaInfo::parse(&encode(&Value::Dict(root))).unwrap()
    }

    struct Quiet;

    impl I2pClose for Quiet {
        fn close(&self) {}
    }

    fn seat_peer(torrent: &Torrent, dest: DestHash) -> (u64, Receiver<Message>) {
        let (tx, rx) = sync_channel::<Message>(OUTGOING_QUEUE);
        let slot = torrent.shared.budget.claim().unwrap();
        let id = torrent
            .shared
            .register_peer(tx, Arc::new(Quiet), dest, slot, false)
            .ok()
            .unwrap();
        (id, rx)
    }

    fn three_file_meta(content: &[u8]) -> MetaInfo {
        let each = u64::from(BLOCK_LEN);
        let files = ["a.bin", "b.bin", "c.bin"]
            .iter()
            .map(|name| FileEntry {
                path: vec!["demo".into(), (*name).into()],
                length: each,
            })
            .collect();
        meta_for(files, BLOCK_LEN, content)
    }

    fn indices_requested(
        net: &MockNet,
        torrent: &Arc<Torrent>,
        dest: DestHash,
        num_pieces: u32,
        window: Duration,
    ) -> Vec<u32> {
        let ep = net.endpoint();
        let mut peer = ep.dial(dest, Duration::from_secs(5)).unwrap();
        let ours = Handshake {
            info_hash: torrent.info_hash(),
            peer_id: *b"-XX0000-priopriopr00",
            extensions: Extensions {
                extended: false,
                fast: false,
            },
        };
        peer.write_all(&ours.encode()).unwrap();
        let mut buf = [0u8; wire::HANDSHAKE_LEN];
        peer.read_exact(&mut buf).unwrap();

        let mut full = vec![0u8; (num_pieces as usize).div_ceil(8)];
        for p in 0..num_pieces as usize {
            full[p / 8] |= 0x80 >> (p % 8);
        }
        wire::write_message(&mut peer, &Message::Bitfield(full)).unwrap();
        wire::write_message(&mut peer, &Message::Unchoke).unwrap();

        peer.set_timeouts(Some(Duration::from_millis(200)));
        let deadline = std::time::Instant::now() + window;
        let mut seen = Vec::new();
        while std::time::Instant::now() < deadline {
            let Ok(body) = wire::read_frame(&mut peer, 1 << 20) else {
                continue;
            };
            if let Ok(Message::Request(req)) = Message::parse(&body)
                && !seen.contains(&req.index)
            {
                seen.push(req.index);
            }
        }
        seen
    }

    #[test]
    fn priorities_decide_what_the_engine_asks_for() {
        let net = MockNet::new();
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);

        let dir = TempDir::new("prio-skip");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(3),
            Mode::Sequential,
            *b"-CV0001-prioprioprio",
        );
        torrent.set_piece_priorities(&meta.piece_priorities(&[1, 0, 2]));

        let ep = net.endpoint();
        let dest = ep.dest();
        let torrent_for_accept = Arc::clone(&torrent);
        let accept = std::thread::spawn(move || {
            if let Ok((stream, from)) = ep.accept() {
                let mut buf = [0u8; wire::HANDSHAKE_LEN];
                let mut stream = stream;
                if stream.read_exact(&mut buf).is_ok()
                    && let Ok(hs) = Handshake::parse(&buf)
                {
                    let _ = torrent_for_accept.attach_accepted(stream, from, &hs);
                }
            }
        });

        let asked = indices_requested(&net, &torrent, dest, 3, Duration::from_secs(2));
        accept.join().unwrap();

        assert!(
            !asked.contains(&1),
            "the skipped file's piece was requested anyway: {asked:?}"
        );
        assert_eq!(
            asked.first(),
            Some(&2),
            "the high-priority file should be asked for first: {asked:?}"
        );
        assert!(
            asked.contains(&0),
            "the normal file must still be downloaded: {asked:?}"
        );
        assert_eq!(torrent.bytes_left(), 2 * u64::from(BLOCK_LEN));
    }

    #[test]
    fn a_live_torrent_picks_up_a_priority_change() {
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);
        let dir = TempDir::new("prio-live");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(3),
            Mode::Sequential,
            *b"-CV0001-priolivepri0",
        );

        assert_eq!(torrent.bytes_left(), 3 * u64::from(BLOCK_LEN));
        assert!(!torrent.is_complete());

        torrent.set_piece_priorities(&meta.piece_priorities(&[0, 0, 1]));
        assert_eq!(torrent.bytes_left(), u64::from(BLOCK_LEN));

        torrent.set_piece_priorities(&meta.piece_priorities(&[0, 0, 0]));
        assert_eq!(torrent.bytes_left(), 0);
        assert!(torrent.is_complete());
    }

    fn one_byte_torrent(tag: &str) -> (Arc<Torrent>, TempDir) {
        let meta = real_meta(b"x");
        let dir = TempDir::new(tag);
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::Sequential,
            *b"-CV0001-onebyteonebt",
        );
        (torrent, dir)
    }

    fn interest_sent(rx: &Receiver<Message>) -> Vec<bool> {
        rx.try_iter()
            .filter_map(|m| match m {
                Message::Interested => Some(true),
                Message::NotInterested => Some(false),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn wait_complete_follows_a_widened_selection() {
        let (torrent, _dir) = one_byte_torrent("wait-widen");
        torrent.set_piece_priorities(&[0]);
        assert!(torrent.wait_complete(Duration::ZERO));

        torrent.set_piece_priorities(&[1]);
        assert_eq!(torrent.bytes_left(), 1);
        assert!(!torrent.is_complete());
        assert!(
            !torrent.wait_complete(Duration::ZERO),
            "a wait reported success while a wanted piece is missing"
        );
    }

    fn parked_waiter(torrent: &Arc<Torrent>) -> Receiver<bool> {
        let (ready_tx, ready_rx) = sync_channel(1);
        let (done_tx, done_rx) = sync_channel(1);
        let waiter = Arc::clone(torrent);
        std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let _ = done_tx.send(waiter.wait_complete(Duration::from_secs(60)));
        });
        ready_rx.recv().unwrap();
        done_rx
    }

    #[test]
    fn a_waiter_wakes_when_skipping_completes_the_selection() {
        let (torrent, _dir) = one_byte_torrent("wait-skip");
        let woken = parked_waiter(&torrent);
        torrent.set_piece_priorities(&[0]);
        assert_eq!(
            woken.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "the waiter was not woken by the priority change"
        );
    }

    #[test]
    fn a_waiter_wakes_when_the_last_piece_arrives() {
        let (torrent, _dir) = one_byte_torrent("wait-piece");
        let woken = parked_waiter(&torrent);
        let (id, _rx) = seat_peer(&torrent, DestHash([1; 32]));
        torrent.shared.on_message(id, &Message::Have(0));
        torrent.shared.on_message(id, &Message::Unchoke);
        torrent.shared.on_message(
            id,
            &Message::Piece {
                index: 0,
                begin: 0,
                block: b"x".to_vec(),
            },
        );
        assert_eq!(
            woken.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "the waiter was not woken by the completing piece"
        );
    }

    #[test]
    fn no_interest_in_a_peer_that_only_has_skipped_pieces() {
        let (torrent, _dir) = one_byte_torrent("interest-skipped");
        let (id, rx) = seat_peer(&torrent, DestHash([1; 32]));
        torrent.set_piece_priorities(&[0]);
        torrent.shared.on_message(id, &Message::Have(0));
        assert!(!lock(&torrent.shared.state).peers[0].we_interested);
        assert_eq!(interest_sent(&rx), Vec::<bool>::new());
    }

    #[test]
    fn skipping_the_last_useful_piece_withdraws_interest_and_wanting_it_restores_it() {
        let (torrent, _dir) = one_byte_torrent("interest-toggle");
        let (id, rx) = seat_peer(&torrent, DestHash([1; 32]));
        torrent.shared.on_message(id, &Message::Have(0));
        assert_eq!(interest_sent(&rx), [true]);

        torrent.set_piece_priorities(&[0]);
        assert!(!lock(&torrent.shared.state).peers[0].we_interested);
        assert_eq!(interest_sent(&rx), [false]);

        torrent.set_piece_priorities(&[1]);
        assert!(lock(&torrent.shared.state).peers[0].we_interested);
        assert_eq!(interest_sent(&rx), [true]);
    }

    #[test]
    fn completing_the_last_useful_piece_withdraws_interest() {
        let (torrent, _dir) = one_byte_torrent("interest-done");
        let (id, rx) = seat_peer(&torrent, DestHash([1; 32]));
        torrent.shared.on_message(id, &Message::Have(0));
        torrent.shared.on_message(id, &Message::Unchoke);
        assert!(
            rx.try_iter().any(|m| matches!(
                m,
                Message::Request(BlockRequest {
                    index: 0,
                    begin: 0,
                    ..
                })
            )),
            "the only piece was never requested"
        );
        torrent.shared.on_message(
            id,
            &Message::Piece {
                index: 0,
                begin: 0,
                block: b"x".to_vec(),
            },
        );
        assert!(torrent.have().has(0), "the piece did not verify");
        assert!(!lock(&torrent.shared.state).peers[0].we_interested);
        assert_eq!(interest_sent(&rx), [false]);
    }

    #[test]
    fn choke_rounds_rank_by_role_and_by_recent_traffic() {
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);

        let dir = TempDir::new("rank-leech");
        let leecher = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(3),
            Mode::RarestFirst,
            *b"-CV0001-rankrankrank",
        );
        let (taker, _taker_rx) = seat_peer(&leecher, DestHash([1; 32]));
        let (giver, _giver_rx) = seat_peer(&leecher, DestHash([2; 32]));
        let mut out = Vec::new();
        {
            let mut st = lock(&leecher.shared.state);
            st.choker = Choker::new(1);
            for p in &mut st.peers {
                p.they_interested = true;
                if p.id == taker {
                    p.uploaded = 1 << 20;
                } else {
                    p.downloaded = u64::from(BLOCK_LEN);
                }
            }
            run_choker(&mut st, &mut out);
            assert!(
                st.peers.iter().any(|p| p.id == giver && !p.we_choke),
                "leeching, the peer that sent us bytes should hold the slot"
            );
            assert!(
                st.peers.iter().any(|p| p.id == taker && p.we_choke),
                "leeching, the peer we merely uploaded to should not"
            );

            out.clear();
            run_choker(&mut st, &mut out);
            assert!(
                st.peers.iter().any(|p| p.id == taker && !p.we_choke),
                "a round must rank by traffic since the last one, not lifetime"
            );
        }

        let seed_dir = TempDir::new("rank-seed");
        let seeder = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &seed_dir.0, false).unwrap()),
            &Bitfield::full(3),
            Mode::RarestFirst,
            *b"-CV0001-rankrankrank",
        );
        let (served, _served_rx) = seat_peer(&seeder, DestHash([1; 32]));
        let (_other, _other_rx) = seat_peer(&seeder, DestHash([2; 32]));
        let mut st = lock(&seeder.shared.state);
        st.choker = Choker::new(1);
        for p in &mut st.peers {
            p.they_interested = true;
            if p.id == served {
                p.uploaded = u64::from(BLOCK_LEN);
            } else {
                p.downloaded = 1 << 20;
            }
        }
        run_choker(&mut st, &mut out);
        assert!(
            st.peers.iter().any(|p| p.id == served && !p.we_choke),
            "seeding, the peer we are serving fastest should hold the slot"
        );
    }

    #[test]
    fn a_panicking_reader_still_frees_its_peer_and_budget_slot() {
        struct Explodes;
        impl std::io::Read for Explodes {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("reader thread blew up");
            }
        }

        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);
        let dir = TempDir::new("reader-panic");
        let budget = PeerBudget::new(1);
        let torrent = Torrent::with_budget(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(3),
            Mode::RarestFirst,
            *b"-CV0001-panicpanicpa",
            Arc::clone(&budget),
        );
        let (id, _rx) = seat_peer(&torrent, DestHash([9; 32]));
        assert_eq!(budget.in_use(), 1);

        let handle = spawn_reader(Arc::clone(&torrent.shared), id, Explodes).unwrap();
        assert!(handle.join().is_err(), "the reader was meant to panic");
        assert!(
            torrent.connected_peers().is_empty(),
            "a panicking reader left its peer in the table"
        );
        assert_eq!(
            budget.in_use(),
            0,
            "a panicking reader kept its budget slot"
        );
    }

    #[test]
    fn max_peers_binds_at_registration_under_a_concurrent_burst() {
        let net = MockNet::new();
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);
        let dir = TempDir::new("max-peers");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::full(3),
            Mode::RarestFirst,
            *b"-CV0001-maxpeersmaxp",
        );
        torrent.set_max_peers(2);
        let ep = net.endpoint();
        let dest = ep.dest();
        let accepting = Arc::clone(&torrent);
        std::thread::spawn(move || {
            while let Ok((stream, from)) = ep.accept() {
                let torrent = Arc::clone(&accepting);
                std::thread::spawn(move || {
                    let _ = torrent.attach(stream, from);
                });
            }
        });

        let outcomes: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..6u8)
                .map(|i| {
                    let net = net.clone();
                    scope.spawn(move || {
                        let ep = net.endpoint();
                        let mut stream = ep.dial(dest, Duration::from_secs(5)).unwrap();
                        let ours = Handshake {
                            info_hash: meta.info_hash.0,
                            peer_id: [i; 20],
                            extensions: Extensions::default(),
                        };
                        stream.write_all(&ours.encode()).unwrap();
                        let mut buf = [0u8; wire::HANDSHAKE_LEN];
                        let attached = stream.read_exact(&mut buf).is_ok();
                        std::thread::sleep(Duration::from_millis(400));
                        attached
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(outcomes.iter().any(|&a| a), "nobody attached at all");
        let _ = outcomes;
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            torrent.connected_peers().len() <= 2,
            "{} peers seated past a limit of 2",
            torrent.connected_peers().len()
        );
    }

    #[test]
    fn a_torrent_refuses_to_attach_to_itself() {
        let net = MockNet::new();
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = three_file_meta(&content);
        let dir = TempDir::new("self");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(3),
            Mode::RarestFirst,
            *b"-CV0001-selfselfself",
        );
        let ep = net.endpoint();
        let dest = ep.dest();
        let accepting = Arc::clone(&torrent);
        let accept = std::thread::spawn(move || {
            let (stream, from) = ep.accept().unwrap();
            accepting.attach(stream, from)
        });
        let stream = net
            .endpoint()
            .dialer()
            .dial(dest, Duration::from_secs(5))
            .unwrap();
        let dialed = torrent.attach(stream, dest);
        let accepted = accept.join().unwrap();
        assert!(dialed.is_err(), "the dialing side attached to itself");
        assert!(accepted.is_err(), "the accepting side attached to itself");
        assert!(torrent.connected_peers().is_empty());

        torrent.add_peers(&[dest]);
        torrent.set_local_dest(dest);
        torrent.add_peers(&[dest]);
        assert!(
            !torrent.dial_candidates().contains(&dest),
            "our own destination was offered to the dial sweep"
        );
    }

    #[test]
    fn peers_exchange_via_i2p_pex() {
        let net = MockNet::new();
        let content = vec![7u8; 100];
        let meta = real_meta(&content);

        let dir_a = TempDir::new("pex-a");
        let dir_b = TempDir::new("pex-b");
        let a = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir_a.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::RarestFirst,
            *b"-CV0001-pexpexpexpxa",
        );
        let b = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir_b.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::RarestFirst,
            *b"-CV0001-pexpexpexpxb",
        );

        let x = DestHash([0xAB; 32]);
        a.add_peers(&[x]);

        let ep_a = net.endpoint();
        let ep_b = net.endpoint();
        let a_dest = ep_a.dest();
        let b_dest = ep_b.dest();

        let a_bg = Arc::clone(&a);
        let accept = std::thread::spawn(move || {
            let (stream, from) = ep_a.accept().unwrap();
            a_bg.attach(stream, from).unwrap();
        });
        let stream = ep_b.dial(a_dest, Duration::from_secs(5)).unwrap();
        b.attach(stream, a_dest).unwrap();
        accept.join().unwrap();
        let _ = b_dest;

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if b.known_peers().contains(&x) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            b.known_peers().contains(&x),
            "B never learned peer X via i2p_pex"
        );

        assert_eq!(b.pex_learned(), 1, "B learned exactly one peer over PEX");
        assert_eq!(
            a.pex_learned(),
            0,
            "A learned nothing over PEX; its peers came from add_peers and \
             from the connection"
        );
    }

    fn metadata_peer(net: &MockNet, server: &Arc<Torrent>) -> (MockStream, extension::Handshake) {
        let ep = net.endpoint();
        let dest = ep.dest();
        let accepting = Arc::clone(server);
        std::thread::spawn(move || {
            if let Ok((stream, from)) = ep.accept() {
                let _ = accepting.attach(stream, from);
            }
        });
        let mut peer = net
            .endpoint()
            .dialer()
            .dial(dest, Duration::from_secs(5))
            .unwrap();
        let ours = Handshake {
            info_hash: server.info_hash(),
            peer_id: *b"-XX0000-metametameta",
            extensions: Extensions {
                extended: true,
                fast: false,
            },
        };
        peer.write_all(&ours.encode()).unwrap();
        let mut buf = [0u8; wire::HANDSHAKE_LEN];
        peer.read_exact(&mut buf).unwrap();
        let mut ids = std::collections::BTreeMap::new();
        ids.insert(UT_METADATA.to_owned(), 3u8);
        let hs = extension::Handshake {
            ids,
            metadata_size: None,
            client: None,
        };
        wire::write_message(
            &mut peer,
            &Message::Extended {
                id: 0,
                payload: hs.encode(),
            },
        )
        .unwrap();
        peer.set_timeouts(Some(Duration::from_secs(2)));
        let deadline = Instant::now() + Duration::from_secs(10);
        let theirs = loop {
            assert!(Instant::now() < deadline, "no extension handshake arrived");
            let Ok(body) = wire::read_frame(&mut peer, 1 << 20) else {
                continue;
            };
            if let Ok(Message::Extended { id: 0, payload }) = Message::parse(&body) {
                break extension::Handshake::parse(&payload).unwrap();
            }
        };
        (peer, theirs)
    }

    fn metadata_replies(peer: &mut MockStream, want: usize) -> Vec<MetadataMessage> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut replies = Vec::new();
        while replies.len() < want {
            assert!(
                Instant::now() < deadline,
                "only {} of {want} metadata replies arrived",
                replies.len()
            );
            let Ok(body) = wire::read_frame(peer, 1 << 20) else {
                continue;
            };
            if let Ok(Message::Extended { id: 3, payload }) = Message::parse(&body) {
                replies.push(MetadataMessage::parse(&payload).unwrap());
            }
        }
        replies
    }

    #[test]
    fn metadata_requests_past_the_allowance_are_rejected() {
        let net = MockNet::new();
        let meta = real_meta(&[7u8; 100]);
        let dir = TempDir::new("meta-budget");
        let server = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::RarestFirst,
            *b"-CV0001-budgetbudget",
        );
        let (mut peer, _hs) = metadata_peer(&net, &server);
        let asks = MAX_METADATA_REQUESTS_PER_TICK as usize + 20;
        for _ in 0..asks {
            wire::write_message(
                &mut peer,
                &Message::Extended {
                    id: OUR_METADATA_ID,
                    payload: MetadataMessage::Request { piece: 0 }.encode(),
                },
            )
            .unwrap();
        }
        let replies = metadata_replies(&mut peer, asks);
        let pieces_served = replies
            .iter()
            .filter(|r| matches!(r, MetadataMessage::Data { .. }))
            .count();
        assert_eq!(
            pieces_served, MAX_METADATA_REQUESTS_PER_TICK as usize,
            "served {pieces_served} pieces to one peer in one tick"
        );
        assert!(
            replies[pieces_served..]
                .iter()
                .all(|r| matches!(r, MetadataMessage::Reject { .. })),
            "requests past the allowance were not rejected"
        );
    }

    #[test]
    fn an_absurd_metadata_piece_index_is_rejected() {
        let net = MockNet::new();
        let meta = real_meta(&[7u8; 100]);
        let dir = TempDir::new("meta-absurd");
        let server = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::RarestFirst,
            *b"-CV0001-absurdabsurd",
        );
        let (mut peer, _hs) = metadata_peer(&net, &server);
        wire::write_message(
            &mut peer,
            &Message::Extended {
                id: OUR_METADATA_ID,
                payload: MetadataMessage::Request { piece: u32::MAX }.encode(),
            },
        )
        .unwrap();
        assert_eq!(
            metadata_replies(&mut peer, 1),
            vec![MetadataMessage::Reject { piece: u32::MAX }]
        );
    }

    #[test]
    fn the_extension_handshake_names_the_release() {
        let net = MockNet::new();
        let meta = real_meta(&[7u8; 100]);
        let dir = TempDir::new("meta-client");
        let server = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::RarestFirst,
            *b"-CV0001-clientclient",
        );
        let (_peer, hs) = metadata_peer(&net, &server);
        assert_eq!(hs.client.as_deref(), Some(crate::tracker::USER_AGENT));
        assert_eq!(
            hs.client.as_deref(),
            Some(format!("clove/{}", crate::VERSION).as_str())
        );
    }

    fn meta_with_info_len(len: usize) -> MetaInfo {
        let base = real_meta(b"x");
        let mut info = base.raw_info[..base.raw_info.len() - 1].to_vec();
        let mut pad = len - info.len() - b"7:padding:e".len();
        while info.len() + b"7:padding:e".len() + pad.to_string().len() + pad > len {
            pad -= 1;
        }
        info.extend_from_slice(format!("7:padding{pad}:").as_bytes());
        info.extend(std::iter::repeat_n(b'x', pad));
        info.push(b'e');
        assert_eq!(info.len(), len);
        MetaInfo::from_info_dict(&info).unwrap()
    }

    fn fetch_from_a_clove_peer(
        meta: &MetaInfo,
        maintenance: Option<Duration>,
    ) -> std::io::Result<MetaInfo> {
        let net = MockNet::new();
        let dir = TempDir::new("meta-big");
        let server = Torrent::new(
            meta,
            Arc::new(Storage::create(meta, &dir.0, false).unwrap()),
            &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
            Mode::RarestFirst,
            *b"-CV0001-bigmetaserve",
        );
        let _ticks = maintenance.map(|period| server.spawn_maintenance(period));
        let ep_s = net.endpoint();
        let s_dest = ep_s.dest();
        let server_bg = Arc::clone(&server);
        std::thread::spawn(move || {
            if let Ok((stream, from)) = ep_s.accept() {
                let _ = server_bg.attach(stream, from);
            }
        });
        let stream = net
            .endpoint()
            .dialer()
            .dial(s_dest, Duration::from_secs(5))
            .unwrap();
        fetch_metadata(stream, meta.info_hash.0, *b"-CV0001-clientclient")
    }

    fn meta_with_piece_count(count: u32) -> MetaInfo {
        use crate::bencode::{Value, encode};
        use std::collections::BTreeMap;
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), Value::Bytes(b"wide".to_vec()));
        info.insert(b"piece length".to_vec(), Value::Int(i64::from(BLOCK_LEN)));
        info.insert(
            b"pieces".to_vec(),
            Value::Bytes(vec![0; 20 * count as usize]),
        );
        info.insert(
            b"length".to_vec(),
            Value::Int(i64::from(count) * i64::from(BLOCK_LEN)),
        );
        MetaInfo::from_info_dict(&encode(&Value::Dict(info))).unwrap()
    }

    #[test]
    fn metadata_arrives_after_a_bitfield_larger_than_a_metadata_piece() {
        let meta = meta_with_piece_count(140_000);
        let fetched = fetch_from_a_clove_peer(&meta, Some(Duration::from_millis(50))).unwrap();
        assert_eq!(fetched.info_hash, meta.info_hash);
    }

    #[test]
    fn a_metadata_fetch_reads_the_bitfield_of_any_torrent_its_size_cap_allows() {
        let most_pieces = metadata::MAX_METADATA_SIZE / 20;
        let bitfield_frame = bitfield::byte_len(u32::try_from(most_pieces).unwrap()) + 1;
        assert!(METADATA_FRAME as usize >= bitfield_frame);
        assert!(METADATA_FRAME as usize >= METADATA_PIECE_LEN + 256);
    }

    #[test]
    fn metadata_filling_the_per_tick_allowance_arrives_without_a_reset() {
        let pieces = MAX_METADATA_REQUESTS_PER_TICK as usize;
        let meta = meta_with_info_len(pieces * METADATA_PIECE_LEN);
        let fetched = fetch_from_a_clove_peer(&meta, None).unwrap();
        assert_eq!(fetched.info_hash, meta.info_hash);
    }

    #[test]
    fn metadata_past_the_per_tick_allowance_arrives_once_the_allowance_resets() {
        let pieces = MAX_METADATA_REQUESTS_PER_TICK as usize;
        let meta = meta_with_info_len(pieces * METADATA_PIECE_LEN + 1);
        let fetched = fetch_from_a_clove_peer(&meta, Some(Duration::from_millis(50))).unwrap();
        assert_eq!(fetched.info_hash, meta.info_hash);
    }

    const QUICK_RETRY: MetadataRetry = MetadataRetry {
        backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(4),
        rounds: 3,
    };

    fn scripted_metadata_peer(
        net: &MockNet,
        mut answer: impl FnMut(&mut MockStream, u32) -> bool + Send + 'static,
    ) -> (MockStream, std::thread::JoinHandle<()>) {
        let ep_s = net.endpoint();
        let s_dest = ep_s.dest();
        let handle = std::thread::spawn(move || {
            let Ok((mut peer, _from)) = ep_s.accept() else {
                return;
            };
            while let Ok(body) = wire::read_frame(&mut peer, 1 << 20) {
                let Ok(Message::Extended { id: 5, payload }) = Message::parse(&body) else {
                    continue;
                };
                if let Ok(MetadataMessage::Request { piece }) = MetadataMessage::parse(&payload)
                    && !answer(&mut peer, piece)
                {
                    return;
                }
            }
        });
        let stream = net
            .endpoint()
            .dialer()
            .dial(s_dest, Duration::from_secs(5))
            .unwrap();
        stream.set_timeouts(Some(Duration::from_secs(10)));
        (stream, handle)
    }

    fn send_metadata(peer: &mut MockStream, msg: &MetadataMessage) -> bool {
        let frame = Message::Extended {
            id: OUR_METADATA_ID,
            payload: msg.encode(),
        };
        wire::write_message(peer, &frame).is_ok()
    }

    fn zero_piece(piece: u32, total: usize) -> MetadataMessage {
        let start = piece as usize * METADATA_PIECE_LEN;
        MetadataMessage::Data {
            piece,
            total_size: u32::try_from(total).unwrap(),
            data: vec![0; (total - start).min(METADATA_PIECE_LEN)],
        }
    }

    #[test]
    fn a_peer_that_keeps_rejecting_metadata_is_retried_then_given_up_on() {
        let net = MockNet::new();
        let requests = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&requests);
        let (mut stream, peer) = scripted_metadata_peer(&net, move |peer, piece| {
            counted.fetch_add(1, Ordering::SeqCst);
            send_metadata(peer, &MetadataMessage::Reject { piece })
        });
        let mut asm = metadata::MetadataAssembler::new(METADATA_PIECE_LEN + 1).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let err =
            fetch_metadata_pieces(&mut stream, &mut asm, 5, deadline, &QUICK_RETRY).unwrap_err();
        assert_eq!(err.to_string(), "peer kept rejecting metadata pieces");
        drop(stream);
        peer.join().unwrap();
        assert_eq!(
            requests.load(Ordering::SeqCst),
            2 * (QUICK_RETRY.rounds + 1),
            "each round asks again for both pieces"
        );
    }

    #[test]
    fn a_peer_that_rejects_now_and_then_is_still_fetched_from() {
        let net = MockNet::new();
        let total = 8 * METADATA_PIECE_LEN;
        let mut seen = 0u32;
        let (mut stream, _peer) = scripted_metadata_peer(&net, move |peer, piece| {
            seen += 1;
            if seen.is_multiple_of(2) {
                send_metadata(peer, &MetadataMessage::Reject { piece })
            } else {
                send_metadata(peer, &zero_piece(piece, total))
            }
        });
        let mut asm = metadata::MetadataAssembler::new(total).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let lone_round = MetadataRetry {
            rounds: 1,
            ..QUICK_RETRY
        };
        fetch_metadata_pieces(&mut stream, &mut asm, 5, deadline, &lone_round).unwrap();
        assert!(asm.is_complete());
    }

    #[test]
    fn metadata_requests_stay_within_16_outstanding_for_a_quiet_200ms() {
        let net = MockNet::new();
        let total = 32 * METADATA_PIECE_LEN;
        let (report, held) = sync_channel::<u32>(4);
        let mut waiting: Vec<u32> = Vec::new();
        let (mut stream, _peer) = scripted_metadata_peer(&net, move |peer, piece| {
            waiting.push(piece);
            if waiting.len() < 16 {
                return true;
            }
            peer.set_timeouts(Some(Duration::from_millis(200)));
            let extra = wire::read_frame(peer, 1 << 20).is_ok();
            peer.set_timeouts(None);
            let _ = report.send(u32::from(extra));
            waiting
                .drain(..)
                .all(|p| send_metadata(peer, &zero_piece(p, total)))
        });
        let mut asm = metadata::MetadataAssembler::new(total).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        fetch_metadata_pieces(&mut stream, &mut asm, 5, deadline, &QUICK_RETRY).unwrap();
        assert!(asm.is_complete());
        let overflows: u32 = held.try_iter().sum();
        assert_eq!(
            overflows, 0,
            "more requests arrived than the pipeline allows"
        );
    }

    #[test]
    fn fetches_metadata_over_bep9() {
        let net = MockNet::new();
        let content: Vec<u8> = (0..(3 * BLOCK_LEN))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let meta = real_meta(&content);
        let info_hash = meta.info_hash.0;
        assert!(!meta.raw_info.is_empty());

        let dir = TempDir::new("meta-server");
        let server = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
            Mode::RarestFirst,
            *b"-CV0001-serverserver",
        );

        let ep_s = net.endpoint();
        let ep_c = net.endpoint();
        let s_dest = ep_s.dest();

        let server_bg = Arc::clone(&server);
        let accept = std::thread::spawn(move || {
            let (stream, from) = ep_s.accept().unwrap();
            server_bg.attach(stream, from).unwrap();
        });

        let stream = ep_c.dial(s_dest, Duration::from_secs(5)).unwrap();
        let fetched = fetch_metadata(stream, info_hash, *b"-CV0001-clientclient").unwrap();
        accept.join().unwrap();

        assert_eq!(fetched.info_hash.0, info_hash);
        assert_eq!(fetched.name, "demo");
        assert_eq!(fetched.pieces, meta.pieces);
        assert_eq!(fetched.total_length, content.len() as u64);
    }

    #[test]
    fn metadata_fetch_gives_up_on_a_peer_that_never_finishes() {
        let net = MockNet::new();
        let info_hash = [0x77u8; 20];
        let server_ep = net.endpoint();
        let server_dest = server_ep.dest();

        std::thread::spawn(move || {
            let Ok((mut stream, _from)) = server_ep.accept() else {
                return;
            };
            let mut buf = [0u8; wire::HANDSHAKE_LEN];
            if stream.read_exact(&mut buf).is_err() {
                return;
            }
            let ours = Handshake {
                info_hash,
                peer_id: *b"-XX0000-liarliarliar",
                extensions: Extensions {
                    extended: true,
                    fast: false,
                },
            };
            if stream.write_all(&ours.encode()).is_err() {
                return;
            }
            let mut ids = std::collections::BTreeMap::new();
            ids.insert(UT_METADATA.to_owned(), 3u8);
            let hs = extension::Handshake {
                ids,
                metadata_size: Some(40_000),
                client: Some("liar/1.0".to_owned()),
            };
            if wire::write_message(
                &mut stream,
                &Message::Extended {
                    id: 0,
                    payload: hs.encode(),
                },
            )
            .is_err()
            {
                return;
            }
            loop {
                let reply = MetadataMessage::Data {
                    piece: 0,
                    total_size: 40_000,
                    data: vec![0xAA; 100],
                };
                let msg = Message::Extended {
                    id: OUR_METADATA_ID,
                    payload: reply.encode(),
                };
                if wire::write_message(&mut stream, &msg).is_err() {
                    return;
                }
            }
        });

        let client_ep = net.endpoint();
        let stream = client_ep.dial(server_dest, Duration::from_secs(5)).unwrap();
        let started = std::time::Instant::now();
        let err = fetch_metadata(stream, info_hash, *b"-CV0001-clientclient")
            .expect_err("a peer that never finishes must not be waited on forever");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "took {:?} to give up",
            started.elapsed()
        );
    }

    #[test]
    fn metadata_fetch_gives_up_on_a_peer_that_never_handshakes() {
        let net = MockNet::new();
        let info_hash = [0x55u8; 20];
        let server_ep = net.endpoint();
        let server_dest = server_ep.dest();

        std::thread::spawn(move || {
            let Ok((mut stream, _from)) = server_ep.accept() else {
                return;
            };
            let mut buf = [0u8; wire::HANDSHAKE_LEN];
            if stream.read_exact(&mut buf).is_err() {
                return;
            }
            let ours = Handshake {
                info_hash,
                peer_id: *b"-XX0000-quietquietqu",
                extensions: Extensions {
                    extended: true,
                    fast: false,
                },
            };
            if stream.write_all(&ours.encode()).is_err() {
                return;
            }
            let mut piece = 0u32;
            loop {
                if wire::write_message(&mut stream, &Message::Have(piece)).is_err() {
                    return;
                }
                piece = piece.wrapping_add(1);
            }
        });

        let client_ep = net.endpoint();
        let stream = client_ep.dial(server_dest, Duration::from_secs(5)).unwrap();
        let started = std::time::Instant::now();
        let err = fetch_metadata(stream, info_hash, *b"-CV0001-clientclient")
            .expect_err("a peer that never handshakes must not be waited on forever");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("handshak"),
            "the error should name the stage that gave up: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "took {:?} to give up",
            started.elapsed()
        );
    }

    #[test]
    fn two_instances_download_over_mock() {
        let net = MockNet::new();
        let content: Vec<u8> = (0..(4 * BLOCK_LEN + 500))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let split = 3 * BLOCK_LEN as usize;
        let files = vec![
            FileEntry {
                path: vec!["demo".into(), "a.bin".into()],
                length: split as u64,
            },
            FileEntry {
                path: vec!["demo".into(), "b.bin".into()],
                length: content.len() as u64 - split as u64,
            },
        ];
        let meta = meta_for(files, BLOCK_LEN, &content);

        let seed_dir = TempDir::new("seed");
        let seed_storage = Arc::new(Storage::create(&meta, &seed_dir.0, false).unwrap());
        for p in 0..seed_storage.num_pieces() {
            let start = p as usize * BLOCK_LEN as usize;
            let end = (start + seed_storage.piece_len(p) as usize).min(content.len());
            seed_storage
                .write_block(p, 0, &content[start..end])
                .unwrap();
        }
        let seed_have = seed_storage.verify_all().unwrap();
        assert!(seed_have.is_full(), "seed must start complete");
        let seeder = Torrent::new(
            &meta,
            seed_storage,
            &seed_have,
            Mode::RarestFirst,
            *b"-CV0001-seedseedseed",
        );

        let leech_dir = TempDir::new("leech");
        let leech_storage = Arc::new(Storage::create(&meta, &leech_dir.0, false).unwrap());
        let leecher = Torrent::new(
            &meta,
            Arc::clone(&leech_storage),
            &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
            Mode::RarestFirst,
            *b"-CV0001-leechleechle",
        );

        let seed_ep = net.endpoint();
        let leech_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let leech_dest = leech_ep.dest();

        let seeder_bg = Arc::clone(&seeder);
        let accept_thread = std::thread::spawn(move || {
            let (stream, from) = seed_ep.accept().unwrap();
            seeder_bg.attach(stream, from).unwrap();
        });

        let stream = leech_ep.dial(seed_dest, Duration::from_secs(5)).unwrap();
        leecher.attach(stream, seed_dest).unwrap();
        accept_thread.join().unwrap();
        let _ = leech_dest;

        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "leecher did not complete the download"
        );

        assert!(leech_storage.verify_all().unwrap().is_full());
        for p in 0..leech_storage.num_pieces() {
            let len = leech_storage.piece_len(p);
            let start = p as usize * BLOCK_LEN as usize;
            assert_eq!(
                leech_storage.read_block(p, 0, len).unwrap(),
                &content[start..start + len as usize],
                "piece {p} mismatch"
            );
        }
    }

    #[test]
    #[ignore = "needs a live I2P router; set CLOVE_SAM_PORT and run with --ignored"]
    fn two_instances_download_over_sam() {
        use i2pnet::sam::{SamConfig, SamListener, SamSession};

        let port: u16 = std::env::var("CLOVE_SAM_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .expect("set CLOVE_SAM_PORT (e.g. 7656) and run with --ignored");

        let content: Vec<u8> = (0..(4 * BLOCK_LEN + 500))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let files = vec![FileEntry {
            path: vec!["demo".into(), "a.bin".into()],
            length: content.len() as u64,
        }];
        let meta = meta_for(files, BLOCK_LEN, &content);

        let seed_dir = TempDir::new("sam-seed");
        let seed_storage = Arc::new(Storage::create(&meta, &seed_dir.0, false).unwrap());
        for p in 0..seed_storage.num_pieces() {
            let start = p as usize * BLOCK_LEN as usize;
            let end = (start + seed_storage.piece_len(p) as usize).min(content.len());
            seed_storage
                .write_block(p, 0, &content[start..end])
                .unwrap();
        }
        let seed_have = seed_storage.verify_all().unwrap();
        assert!(seed_have.is_full(), "seed must start complete");
        let seeder = Torrent::new(
            &meta,
            seed_storage,
            &seed_have,
            Mode::RarestFirst,
            *b"-CV0001-seedseedseed",
        );

        let leech_dir = TempDir::new("sam-leech");
        let leech_storage = Arc::new(Storage::create(&meta, &leech_dir.0, false).unwrap());
        let leecher = Torrent::new(
            &meta,
            Arc::clone(&leech_storage),
            &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
            Mode::RarestFirst,
            *b"-CV0001-leechleechle",
        );

        let seed_session = Arc::new(
            SamSession::connect(&SamConfig {
                samv3_tcp_port: port,
                nickname: i2pnet::sam::unique_nickname("clove-it-seed"),
                ..Default::default()
            })
            .expect("seeder SAM session (is the router up with tunnels built?)"),
        );
        let seed_listener =
            SamListener::forward(Arc::clone(&seed_session)).expect("seeder STREAM FORWARD");
        let seed_dest = seed_listener.local_dest();
        let leech_session = SamSession::connect(&SamConfig {
            samv3_tcp_port: port,
            nickname: i2pnet::sam::unique_nickname("clove-it-leech"),
            ..Default::default()
        })
        .expect("leecher SAM session");

        let seeder_bg = Arc::clone(&seeder);
        let accept = std::thread::spawn(move || {
            let (stream, from) = loop {
                if let Some(pair) = seed_listener.accept().expect("seeder accept") {
                    break pair;
                }
            };
            seeder_bg.attach(stream, from).expect("seeder attach");
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(240);
        let stream = loop {
            match leech_session.dial(seed_dest, Duration::from_secs(60)) {
                Ok(stream) => break stream,
                Err(e) if std::time::Instant::now() < deadline => {
                    eprintln!("leecher dial not ready yet ({e}); retrying in 5s…");
                    std::thread::sleep(Duration::from_secs(5));
                }
                Err(e) => panic!("leecher dial to seeder destination: {e}"),
            }
        };
        leecher.attach(stream, seed_dest).expect("leecher attach");
        assert!(
            leecher.wait_complete(Duration::from_secs(180)),
            "leecher did not complete the download over SAM within 180s"
        );
        accept.join().unwrap();

        assert!(leech_storage.verify_all().unwrap().is_full());
        for p in 0..leech_storage.num_pieces() {
            let len = leech_storage.piece_len(p);
            let start = p as usize * BLOCK_LEN as usize;
            assert_eq!(
                leech_storage.read_block(p, 0, len).unwrap(),
                &content[start..start + len as usize],
                "piece {p} mismatch"
            );
        }
    }

    #[test]
    fn refill_without_send_keeps_request_deadline() {
        let meta = real_meta(b"x");
        let dir = TempDir::new("deadline");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::Sequential,
            [9; 20],
        );
        let (id, _rx) = seat_peer(&torrent, DestHash([1; 32]));
        torrent.shared.on_message(id, &Message::Have(0));
        torrent.shared.on_message(id, &Message::Unchoke);
        let mut st = lock(&torrent.shared.state);
        let sent = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        *st.peers[0].in_flight.get_mut(&(0, 0)).unwrap() = sent;
        let mut out = Vec::new();
        fill_requests(&mut st, 0, &mut out);
        assert!(out.is_empty());
        assert_eq!(st.peers[0].in_flight[&(0, 0)], sent);
    }

    #[test]
    fn endgame_block_in_flight_on_one_peer_is_still_requested_from_another() {
        let meta = real_meta(b"x");
        let dir = TempDir::new("race");
        let torrent = Torrent::new(
            &meta,
            Arc::new(Storage::create(&meta, &dir.0, false).unwrap()),
            &Bitfield::empty(1),
            Mode::Sequential,
            [9; 20],
        );
        let (a, _rx_a) = seat_peer(&torrent, DestHash([1; 32]));
        let (b, _rx_b) = seat_peer(&torrent, DestHash([2; 32]));
        for id in [a, b] {
            torrent.shared.on_message(id, &Message::Have(0));
            torrent.shared.on_message(id, &Message::Unchoke);
        }
        let st = lock(&torrent.shared.state);
        assert_eq!(st.peers.len(), 2);
        assert!(st.peers.iter().all(|p| p.in_flight.contains_key(&(0, 0))));
    }
}
