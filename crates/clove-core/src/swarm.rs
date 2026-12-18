use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use i2pnet::{DestHash, I2pDialer, I2pListener, I2pNamingLookup, I2pStream};

use crate::torrent::{self, MAX_CONNECTIONS_PER_DEST, Torrent};
use crate::tracker;

#[derive(Clone, Copy, Debug)]
pub struct SwarmConfig {
    pub dial_timeout: Duration,
    pub sweep_interval: Duration,
    pub retry_backoff: Duration,
    pub max_peers: usize,
    pub dial_concurrency: usize,
}

impl Default for SwarmConfig {
    fn default() -> Self {
        SwarmConfig {
            dial_timeout: Duration::from_secs(120),
            sweep_interval: Duration::from_secs(10),
            retry_backoff: Duration::from_secs(30),
            max_peers: 50,
            dial_concurrency: 8,
        }
    }
}

pub struct Swarm {
    stop: Arc<StopFlag>,
    dial_thread: Option<JoinHandle<()>>,
}

impl Swarm {
    pub fn spawn<D, L>(
        torrent: Arc<Torrent>,
        dialer: D,
        listener: Option<L>,
        config: SwarmConfig,
    ) -> Swarm
    where
        D: I2pDialer + Send + Sync + 'static,
        D::Stream: 'static,
        L: I2pListener + Send + 'static,
        L::Stream: 'static,
    {
        let stop = Arc::new(StopFlag::default());
        torrent.set_max_peers(config.max_peers);
        if let Some(listener) = listener {
            torrent.set_local_dest(listener.local_dest());
            let torrent = Arc::clone(&torrent);
            let spawned = std::thread::Builder::new()
                .name("clove-accept".into())
                .spawn(move || accept_loop(&torrent, &listener, config.max_peers));
            if let Err(e) = spawned {
                eprintln!("clove: cannot start the accept thread: {e}");
            }
        }
        let dial_stop = Arc::clone(&stop);
        let dial_thread = std::thread::Builder::new()
            .name("clove-dial".into())
            .spawn(move || dial_loop(&torrent, &dialer, &dial_stop, config))
            .map_err(|e| eprintln!("clove: cannot start the dial thread: {e}"))
            .ok();
        Swarm { stop, dial_thread }
    }

    pub fn dial_only<D>(torrent: Arc<Torrent>, dialer: D, config: SwarmConfig) -> Swarm
    where
        D: I2pDialer + Send + Sync + 'static,
        D::Stream: 'static,
    {
        Swarm::spawn::<D, NoListener>(torrent, dialer, None, config)
    }

    pub fn request_stop(&self) {
        self.stop.raise();
    }

    pub fn shutdown(mut self) {
        self.stop.raise();
        if let Some(handle) = self.dial_thread.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Clone, Debug)]
pub struct AnnouncerConfig {
    pub poll_interval: Duration,
    pub dial_timeout: Duration,
    pub numwant: u32,
}

impl Default for AnnouncerConfig {
    fn default() -> Self {
        AnnouncerConfig {
            poll_interval: Duration::from_secs(5),
            dial_timeout: Duration::from_secs(120),
            numwant: 50,
        }
    }
}

pub struct Announcer {
    stop: Arc<StopFlag>,
    thread: Option<JoinHandle<()>>,
}

pub struct AnnounceTarget {
    pub urls: Vec<String>,
    pub our_dest_b64: String,
    pub piece_length: u64,
    pub total_length: u64,
}

impl Announcer {
    pub fn spawn<D, N>(
        torrent: Arc<Torrent>,
        target: AnnounceTarget,
        dialer: D,
        naming: N,
        config: AnnouncerConfig,
    ) -> Announcer
    where
        D: I2pDialer + Send + 'static,
        N: I2pNamingLookup + Send + 'static,
    {
        let stop = Arc::new(StopFlag::default());
        let loop_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("clove-announce".into())
            .spawn(move || {
                announce_loop(&torrent, &target, &dialer, &naming, &config, &loop_stop);
            })
            .map_err(|e| eprintln!("clove: cannot start the announce thread: {e}"))
            .ok();
        Announcer { stop, thread }
    }

    pub fn request_stop(&self) {
        self.stop.raise();
    }

    pub fn shutdown(mut self) {
        self.stop.raise();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

pub fn announce_stopped<D, N>(
    torrent: &Torrent,
    target: AnnounceTarget,
    dialer: D,
    naming: N,
    dial_timeout: Duration,
) where
    D: I2pDialer + Send + 'static,
    N: I2pNamingLookup + Send + 'static,
{
    let snapshot = AnnounceSnapshot::of(torrent);
    let spawned = std::thread::Builder::new()
        .name("clove-goodbye".into())
        .spawn(move || {
            for url in &target.urls {
                let params = snapshot.params(tracker::Event::Stopped, 0, &target.our_dest_b64);
                let Ok((host, request)) = tracker::build_announce(url, &params) else {
                    continue;
                };
                let Ok(dest) = naming.lookup(&host) else {
                    continue;
                };
                let Ok(mut stream) = dialer.dial(dest, dial_timeout) else {
                    continue;
                };
                let _ = stream.set_timeouts(Some(tracker::ANNOUNCE_IO_TIMEOUT));
                let _ = tracker::announce_over(&mut stream, &request);
            }
        });
    if let Err(e) = spawned {
        eprintln!("clove: cannot start the goodbye-announce thread: {e}");
    }
}

struct AnnounceSnapshot {
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    uploaded: u64,
    downloaded: u64,
    left: u64,
}

impl AnnounceSnapshot {
    fn of(torrent: &Torrent) -> Self {
        let (uploaded, downloaded) = torrent.stats();
        AnnounceSnapshot {
            info_hash: torrent.info_hash(),
            peer_id: torrent.peer_id(),
            uploaded,
            downloaded,
            left: torrent.bytes_missing(),
        }
    }

    fn params<'a>(
        &self,
        event: tracker::Event,
        numwant: u32,
        our_dest_b64: &'a str,
    ) -> tracker::AnnounceParams<'a> {
        tracker::AnnounceParams {
            info_hash: self.info_hash,
            peer_id: self.peer_id,
            uploaded: self.uploaded,
            downloaded: self.downloaded,
            left: self.left,
            event,
            numwant,
            our_dest_b64,
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn announce_loop<D, N>(
    torrent: &Arc<Torrent>,
    target: &AnnounceTarget,
    dialer: &D,
    naming: &N,
    config: &AnnouncerConfig,
    stop: &StopFlag,
) where
    D: I2pDialer,
    N: I2pNamingLookup,
{
    let mut was_complete = torrent.is_seed();
    let mut states: Vec<tracker::AnnounceState> = target
        .urls
        .iter()
        .map(|_| {
            if was_complete {
                tracker::AnnounceState::already_complete()
            } else {
                tracker::AnnounceState::new()
            }
        })
        .collect();
    loop {
        let complete = torrent.is_seed();
        if complete && !was_complete {
            for state in &mut states {
                state.completion_due();
            }
        }
        was_complete = complete;

        for (url, state) in target.urls.iter().zip(states.iter_mut()) {
            if stop.is_raised() {
                return;
            }
            if !state.due(unix_now()) {
                continue;
            }
            match announce_once(torrent, url, state, target, dialer, naming, config) {
                Ok((interval, min_interval, sent)) => {
                    state.on_success_with_min(unix_now(), interval, min_interval, sent);
                    torrent.note_announce(Ok(()));
                }
                Err(e) => {
                    let url = crate::text::scrub(url);
                    eprintln!("clove: announce to {url} failed: {e}");
                    state.on_failure(unix_now());
                    torrent.note_announce(Err(format!("{url}: {e}")));
                }
            }
        }
        if stop.wait(config.poll_interval) {
            return;
        }
    }
}

fn announce_once<D, N>(
    torrent: &Arc<Torrent>,
    url: &str,
    state: &tracker::AnnounceState,
    target: &AnnounceTarget,
    dialer: &D,
    naming: &N,
    config: &AnnouncerConfig,
) -> Result<(u32, Option<u32>, tracker::Event), tracker::Error>
where
    D: I2pDialer,
    N: I2pNamingLookup,
{
    let event = state.next_event(torrent.is_seed());
    let params = AnnounceSnapshot::of(torrent).params(event, config.numwant, &target.our_dest_b64);
    let response = contact_tracker(url, &params, dialer, naming, config.dial_timeout)?;
    torrent.add_peers(&response.peers);
    Ok((response.interval, response.min_interval, event))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    Url,
    Resolving,
    Dialing,
    Announcing,
}

impl Stage {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Url => "tracker URL",
            Stage::Resolving => "resolving tracker",
            Stage::Dialing => "dialing tracker",
            Stage::Announcing => "announcing to",
        }
    }
}

#[derive(Debug)]
pub struct Failed {
    pub stage: Stage,
    pub error: tracker::Error,
}

impl From<Failed> for tracker::Error {
    fn from(failed: Failed) -> tracker::Error {
        failed.error
    }
}

pub fn contact_tracker<D, N>(
    url: &str,
    params: &tracker::AnnounceParams,
    dialer: &D,
    naming: &N,
    dial_timeout: Duration,
) -> Result<tracker::AnnounceResponse, Failed>
where
    D: I2pDialer,
    N: I2pNamingLookup,
{
    let at = |stage: Stage| move |error: tracker::Error| Failed { stage, error };

    let (host, request) = tracker::build_announce(url, params).map_err(at(Stage::Url))?;
    let dest = naming.lookup(&host).map_err(|e| Failed {
        stage: Stage::Resolving,
        error: tracker::Error::Io(e),
    })?;
    let mut stream = dialer.dial(dest, dial_timeout).map_err(|e| Failed {
        stage: Stage::Dialing,
        error: tracker::Error::Io(e),
    })?;
    let _ = stream.set_timeouts(Some(tracker::ANNOUNCE_IO_TIMEOUT));
    tracker::announce_over(&mut stream, &request)
        .inspect_err(|_| {
            eprintln!(
                "clove: {} resolved to {}",
                crate::text::scrub(&host),
                dest.to_b32()
            );
            eprintln!(
                "clove: the announce that failed was {}",
                crate::text::scrub(&tracker::announced_url(&host, &request))
            );
        })
        .map_err(at(Stage::Announcing))
}

fn dial_loop<D>(torrent: &Arc<Torrent>, dialer: &D, stop: &StopFlag, config: SwarmConfig)
where
    D: I2pDialer + Sync,
    D::Stream: 'static,
{
    let mut retry_after: HashMap<DestHash, Instant> = HashMap::new();
    loop {
        sweep(torrent, dialer, stop, &config, &mut retry_after);
        if stop.wait(config.sweep_interval) {
            return;
        }
    }
}

fn sweep<D>(
    torrent: &Arc<Torrent>,
    dialer: &D,
    stop: &StopFlag,
    config: &SwarmConfig,
    retry_after: &mut HashMap<DestHash, Instant>,
) where
    D: I2pDialer + Sync,
    D::Stream: 'static,
{
    let connected: Vec<DestHash> = torrent.connected_peers();
    let budget = config
        .max_peers
        .saturating_sub(connected.len())
        .min(torrent.budget().available());
    if budget == 0 {
        return;
    }
    let now = Instant::now();
    retry_after.retain(|_, at| *at > now);

    let candidates: Vec<DestHash> = torrent
        .dial_candidates()
        .into_iter()
        .filter(|peer| !connected.contains(peer) && !retry_after.contains_key(peer))
        .take(budget)
        .collect();
    if candidates.is_empty() {
        return;
    }

    let next = AtomicUsize::new(0);
    let failed: Mutex<Vec<DestHash>> = Mutex::new(Vec::new());
    let workers = config.dial_concurrency.clamp(1, candidates.len());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let worker = std::thread::Builder::new().name("clove-sweep".into());
            let spawned = worker.spawn_scoped(scope, || {
                loop {
                    if stop.is_raised() {
                        return;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&peer) = candidates.get(index) else {
                        return;
                    };
                    let attached = dialer.dial(peer, config.dial_timeout).and_then(|stream| {
                        torrent.attach_abortable(stream, peer, &|| stop.is_raised())
                    });
                    if attached.is_err() {
                        lock_vec(&failed).push(peer);
                    }
                }
            });
            if let Err(e) = spawned {
                eprintln!("clove: cannot start a dial worker: {e}");
                break;
            }
        }
    });

    let now = Instant::now();
    for peer in failed.into_inner().unwrap_or_else(PoisonError::into_inner) {
        retry_after.insert(peer, now + config.retry_backoff);
    }
}

fn lock_vec<T>(m: &Mutex<Vec<T>>) -> std::sync::MutexGuard<'_, Vec<T>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn accept_loop<L>(torrent: &Arc<Torrent>, listener: &L, max_peers: usize)
where
    L: I2pListener,
    L::Stream: 'static,
{
    loop {
        match listener.accept() {
            Ok(Some((stream, from))) => {
                if torrent.connected_peers().len() >= max_peers || torrent.budget().available() == 0
                {
                    drop(stream);
                    continue;
                }
                let _ = torrent.attach(stream, from);
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
}

pub struct InboundDemux {
    torrents: Mutex<HashMap<[u8; 20], Arc<Torrent>>>,
    max_peers: usize,
    stopped: std::sync::atomic::AtomicBool,
    local_dest: Mutex<Option<DestHash>>,
    pending: std::sync::atomic::AtomicUsize,
    pending_by_dest: Mutex<HashMap<DestHash, usize>>,
}

const MAX_PENDING_HANDSHAKES: usize = 64;

const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

struct PendingGuard {
    demux: Arc<InboundDemux>,
    from: DestHash,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.demux
            .pending
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        let mut by_dest = lock_map(&self.demux.pending_by_dest);
        if let Some(count) = by_dest.get_mut(&self.from) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                by_dest.remove(&self.from);
            }
        }
    }
}

impl InboundDemux {
    #[must_use]
    pub fn new(max_peers: usize) -> Arc<InboundDemux> {
        Arc::new(InboundDemux {
            torrents: Mutex::new(HashMap::new()),
            max_peers,
            stopped: std::sync::atomic::AtomicBool::new(false),
            local_dest: Mutex::new(None),
            pending: std::sync::atomic::AtomicUsize::new(0),
            pending_by_dest: Mutex::new(HashMap::new()),
        })
    }

    fn admit_pending(&self, from: DestHash) -> bool {
        use std::sync::atomic::Ordering;
        if self.pending.load(Ordering::Relaxed) >= MAX_PENDING_HANDSHAKES {
            return false;
        }
        let mut by_dest = lock_map(&self.pending_by_dest);
        let count = by_dest.entry(from).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_DEST {
            if *count == 0 {
                by_dest.remove(&from);
            }
            return false;
        }
        *count += 1;
        self.pending.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn register(&self, torrent: &Arc<Torrent>) {
        if let Some(dest) = *self
            .local_dest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            torrent.set_local_dest(dest);
        }
        torrent.set_max_peers(self.max_peers);
        lock_map(&self.torrents).insert(torrent.info_hash(), Arc::clone(torrent));
    }

    pub fn unregister(&self, info_hash: &[u8; 20]) {
        lock_map(&self.torrents).remove(info_hash);
    }

    pub fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn run<L>(self: &Arc<Self>, listener: L) -> JoinHandle<()>
    where
        L: I2pListener + Send + 'static,
        L::Stream: 'static,
    {
        self.try_run(listener)
            .unwrap_or_else(|e| panic!("clove: cannot start the inbound accept loop: {e}"))
    }

    pub fn try_run<L>(self: &Arc<Self>, listener: L) -> io::Result<JoinHandle<()>>
    where
        L: I2pListener + Send + 'static,
        L::Stream: 'static,
    {
        let local = listener.local_dest();
        *self
            .local_dest
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(local);
        for torrent in lock_map(&self.torrents).values() {
            torrent.set_local_dest(local);
        }
        let demux = Arc::clone(self);
        std::thread::Builder::new()
            .name("clove-demux".into())
            .spawn(move || {
                loop {
                    let accepted = listener.accept();
                    if demux.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    match accepted {
                        Ok(Some((stream, from))) => {
                            if !demux.admit_pending(from) {
                                drop(stream);
                                continue;
                            }
                            let guard = PendingGuard {
                                demux: Arc::clone(&demux),
                                from,
                            };
                            let demux = Arc::clone(&demux);
                            let spawned = std::thread::Builder::new()
                                .name("clove-route".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    demux.route(stream, from);
                                });
                            if let Err(e) = spawned {
                                eprintln!("clove: cannot start a handshake thread: {e}");
                            }
                        }
                        Ok(None) => {}
                        Err(_) => return,
                    }
                }
            })
    }

    fn route<S: I2pStream + 'static>(&self, mut stream: S, from: DestHash) {
        let deadline = Instant::now() + INBOUND_HANDSHAKE_TIMEOUT;
        let Ok(theirs) = torrent::read_handshake_until(&mut stream, deadline, &|| false) else {
            return;
        };
        let _ = stream.set_timeouts(None);
        let torrent = lock_map(&self.torrents).get(&theirs.info_hash).cloned();
        let Some(torrent) = torrent else {
            return;
        };
        if torrent.is_banned(from) {
            return;
        }
        let connected = torrent.connected_peers();
        if connected.len() >= self.max_peers || torrent.budget().available() == 0 {
            return;
        }
        if connected.iter().filter(|&&d| d == from).count() >= MAX_CONNECTIONS_PER_DEST {
            return;
        }
        let _ = torrent.attach_accepted(stream, from, &theirs);
    }
}

fn lock_map<K, V>(m: &Mutex<HashMap<K, V>>) -> std::sync::MutexGuard<'_, HashMap<K, V>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct StopFlag {
    state: Mutex<Flags>,
    cv: Condvar,
}

#[derive(Default)]
struct Flags {
    stopped: bool,
}

impl StopFlag {
    fn raise(&self) {
        self.lock().stopped = true;
        self.cv.notify_all();
    }

    fn is_raised(&self) -> bool {
        self.lock().stopped
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Flags> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait(&self, timeout: Duration) -> bool {
        let guard = self.lock();
        let (guard, result) = self
            .cv
            .wait_timeout_while(guard, timeout, |f| !f.stopped)
            .unwrap_or_else(PoisonError::into_inner);
        debug_assert!(guard.stopped || result.timed_out());
        guard.stopped
    }
}

pub enum NoListener {}

pub enum NoStream {}

impl Read for NoStream {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }
}

impl Write for NoStream {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        match *self {}
    }

    fn flush(&mut self) -> io::Result<()> {
        match *self {}
    }
}

impl i2pnet::I2pClose for NoStream {
    fn close(&self) {
        match *self {}
    }
}

impl I2pStream for NoStream {
    type Reader = NoStream;
    type Writer = NoStream;
    type Closer = NoStream;

    fn split(self) -> io::Result<(NoStream, NoStream)> {
        match self {}
    }

    fn closer(&self) -> io::Result<NoStream> {
        match *self {}
    }
}

impl I2pListener for NoListener {
    type Stream = NoStream;

    fn local_dest(&self) -> DestHash {
        match *self {}
    }

    fn accept(&self) -> io::Result<Option<(NoStream, DestHash)>> {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitfield::Bitfield;
    use crate::budget::PeerBudget;
    use crate::metainfo::{FileEntry, InfoHash, MetaInfo};
    use crate::picker::Mode;
    use crate::storage::Storage;
    use crate::wire::BLOCK_LEN;
    use i2pnet::mock::MockNet;
    use sha1::{Digest, Sha1};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static C: AtomicU32 = AtomicU32::new(0);
            let n = C.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("clove-swarm-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn quick_config() -> SwarmConfig {
        SwarmConfig {
            dial_timeout: Duration::from_millis(100),
            sweep_interval: Duration::from_millis(50),
            retry_backoff: Duration::from_millis(100),
            max_peers: 8,
            dial_concurrency: 4,
        }
    }

    fn seed_and_leech() -> (Arc<Torrent>, Arc<Torrent>, TempDir, TempDir) {
        seed_and_leech_tagged(0x44)
    }

    fn seed_and_leech_tagged(tag: u8) -> (Arc<Torrent>, Arc<Torrent>, TempDir, TempDir) {
        let content: Vec<u8> = (0..(3 * BLOCK_LEN + 100))
            .map(|i| u8::try_from((i + u32::from(tag)) % 251).unwrap_or(0))
            .collect();
        let pieces: Vec<[u8; 20]> = content
            .chunks(BLOCK_LEN as usize)
            .map(|c| Sha1::digest(c).into())
            .collect();
        let meta = MetaInfo {
            info_hash: InfoHash([tag; 20]),
            name: format!("swarm-demo-{tag}"),
            piece_length: BLOCK_LEN,
            pieces: pieces.into(),
            files: vec![FileEntry {
                path: vec!["swarm-demo".into()],
                length: content.len() as u64,
            }],
            total_length: content.len() as u64,
            private: true,
            trackers: vec![],
            skipped_trackers: 0,
            raw_info: Arc::from([].as_slice()),
        };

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
        assert!(seed_have.is_full());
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
            leech_storage,
            &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
            Mode::RarestFirst,
            *b"-CV0001-leechleechle",
        );
        (seeder, leecher, seed_dir, leech_dir)
    }

    fn fixture_meta(tag: u8) -> (MetaInfo, Vec<u8>) {
        let content: Vec<u8> = (0..(3 * BLOCK_LEN + 100))
            .map(|i| u8::try_from((i + u32::from(tag)) % 251).unwrap_or(0))
            .collect();
        let pieces: Vec<[u8; 20]> = content
            .chunks(BLOCK_LEN as usize)
            .map(|c| Sha1::digest(c).into())
            .collect();
        let meta = MetaInfo {
            info_hash: InfoHash([tag; 20]),
            name: format!("budget-demo-{tag}"),
            piece_length: BLOCK_LEN,
            pieces: pieces.into(),
            files: vec![FileEntry {
                path: vec!["budget-demo".into()],
                length: content.len() as u64,
            }],
            total_length: content.len() as u64,
            private: true,
            trackers: vec![],
            skipped_trackers: 0,
            raw_info: Arc::from([].as_slice()),
        };
        (meta, content)
    }

    fn spawn_budget_seeder(net: &MockNet, meta: &MetaInfo, content: &[u8]) -> (DestHash, TempDir) {
        let dir = TempDir::new("budget-seed");
        let storage = Arc::new(Storage::create(meta, &dir.0, false).unwrap());
        for p in 0..storage.num_pieces() {
            let start = p as usize * BLOCK_LEN as usize;
            let end = (start + storage.piece_len(p) as usize).min(content.len());
            storage.write_block(p, 0, &content[start..end]).unwrap();
        }
        let have = storage.verify_all().unwrap();
        assert!(have.is_full());
        let seeder = Torrent::new(
            meta,
            storage,
            &have,
            Mode::RarestFirst,
            *b"-CV0001-seedseedseed",
        );
        let ep = net.endpoint();
        let dest = ep.dest();
        let demux = InboundDemux::new(64);
        demux.register(&seeder);
        let _accept = demux.run(ep);
        std::mem::forget(seeder);
        (dest, dir)
    }

    #[test]
    fn swarm_completes_a_download() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let leech_ep = net.endpoint();
        let seed_dest = seed_ep.dest();

        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );
        leecher.add_peers(&[seed_dest]);
        let leech_swarm = Swarm::dial_only(Arc::clone(&leecher), leech_ep.dialer(), quick_config());

        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "leecher did not complete via the swarm runner"
        );
        leech_swarm.shutdown();
        seed_swarm.shutdown();
    }

    #[test]
    fn failed_dials_retry_after_backoff() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let leech_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let seed_faults = seed_ep.fault_handle();

        seed_faults.set_black_hole(true);

        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );
        leecher.add_peers(&[seed_dest]);
        let leech_swarm = Swarm::dial_only(Arc::clone(&leecher), leech_ep.dialer(), quick_config());

        std::thread::sleep(Duration::from_millis(400));
        assert!(
            !leecher.is_complete(),
            "must not complete while black-holed"
        );
        seed_faults.set_black_hole(false);

        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "leecher did not recover once the peer became reachable"
        );
        leech_swarm.shutdown();
        seed_swarm.shutdown();
    }

    #[test]
    fn demux_routes_two_torrents_on_one_destination() {
        let net = MockNet::new();
        let (seeder_a, leecher_a, _sa, _la) = seed_and_leech_tagged(0x21);
        let (seeder_b, leecher_b, _sb, _lb) = seed_and_leech_tagged(0x22);

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&seeder_a);
        demux.register(&seeder_b);
        let _accept = demux.run(seed_ep);

        let ep_a = net.endpoint();
        let ep_b = net.endpoint();
        leecher_a.add_peers(&[seed_dest]);
        leecher_b.add_peers(&[seed_dest]);
        let swarm_a = Swarm::dial_only(Arc::clone(&leecher_a), ep_a.dialer(), quick_config());
        let swarm_b = Swarm::dial_only(Arc::clone(&leecher_b), ep_b.dialer(), quick_config());

        assert!(
            leecher_a.wait_complete(Duration::from_secs(20)),
            "torrent A did not complete through the demux"
        );
        assert!(
            leecher_b.wait_complete(Duration::from_secs(20)),
            "torrent B did not complete through the demux"
        );

        assert_eq!(seeder_a.inbound_peers(), 1, "seeder A accepted one peer");
        assert_eq!(seeder_b.inbound_peers(), 1, "seeder B accepted one peer");
        assert_eq!(
            (leecher_a.inbound_peers(), leecher_b.inbound_peers()),
            (0, 0),
            "a peer we dialed is not an inbound peer"
        );

        swarm_a.shutdown();
        swarm_b.shutdown();
    }

    struct FlakyListener {
        inner: Mutex<Option<i2pnet::mock::Endpoint>>,
        bad_left: std::sync::atomic::AtomicUsize,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl I2pListener for FlakyListener {
        type Stream = i2pnet::mock::MockStream;

        fn local_dest(&self) -> DestHash {
            DestHash([0; 32])
        }

        fn accept(&self) -> io::Result<Option<(Self::Stream, DestHash)>> {
            use std::sync::atomic::Ordering;
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.bad_left.load(Ordering::Relaxed) > 0 {
                self.bad_left.fetch_sub(1, Ordering::Relaxed);
                return Ok(None);
            }
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(ep) => ep.accept().map(Some),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "gone")),
            }
        }
    }

    #[test]
    fn one_unusable_connection_does_not_end_the_accept_loop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = FlakyListener {
            inner: Mutex::new(Some(seed_ep)),
            bad_left: AtomicUsize::new(3),
            calls: Arc::clone(&calls),
        };

        let demux = InboundDemux::new(8);
        demux.register(&seeder);
        let _accept = demux.run(listener);

        let ep = net.endpoint();
        leecher.add_peers(&[seed_dest]);
        let swarm = Swarm::dial_only(Arc::clone(&leecher), ep.dialer(), quick_config());
        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "the accept loop gave up after an unusable connection"
        );
        assert!(
            calls.load(Ordering::Relaxed) > 3,
            "the loop stopped accepting after the duds"
        );
        swarm.shutdown();
    }

    #[test]
    fn a_flood_of_silent_connections_does_not_wedge_the_demux() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&seeder);
        let _accept = demux.run(seed_ep);

        let flood_ep = net.endpoint();
        let mut silent = Vec::new();
        for _ in 0..(MAX_PENDING_HANDSHAKES * 2) {
            match flood_ep.dialer().dial(seed_dest, Duration::from_secs(5)) {
                Ok(stream) => silent.push(stream),
                Err(_) => break,
            }
        }
        assert!(!silent.is_empty(), "no connection was accepted at all");

        drop(silent);
        let ep = net.endpoint();
        leecher.add_peers(&[seed_dest]);
        let swarm = Swarm::dial_only(Arc::clone(&leecher), ep.dialer(), quick_config());
        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "the demux never recovered from the flood"
        );
        swarm.shutdown();
    }

    #[test]
    fn one_destination_cannot_hold_the_pending_handshake_cap_against_an_honest_peer() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&seeder);
        let _accept = demux.run(seed_ep);

        let flood_ep = net.endpoint();
        let mut silent = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while silent.len() < MAX_PENDING_HANDSHAKES {
            assert!(Instant::now() < deadline, "could not open the flood");
            match flood_ep.dialer().dial(seed_dest, Duration::from_secs(5)) {
                Ok(stream) => silent.push(stream),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }

        let ep = net.endpoint();
        leecher.add_peers(&[seed_dest]);
        let swarm = Swarm::dial_only(Arc::clone(&leecher), ep.dialer(), quick_config());
        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "one destination's silent connections shut the honest peer out"
        );
        swarm.shutdown();
        drop(silent);
    }

    #[test]
    fn demux_drops_unknown_info_hash() {
        let net = MockNet::new();
        let (seeder_a, _leecher_a, _sa, _la) = seed_and_leech_tagged(0x31);
        let (_seeder_c, leecher_c, _sc, _lc) = seed_and_leech_tagged(0x33);

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&seeder_a);
        let _accept = demux.run(seed_ep);

        let ep_c = net.endpoint();
        let stream = ep_c
            .dialer()
            .dial(seed_dest, Duration::from_secs(5))
            .unwrap();
        assert!(leecher_c.attach(stream, seed_dest).is_err());
    }

    #[test]
    fn announcer_bootstraps_a_download_from_a_tracker() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );

        let tracker_ep = net.endpoint();
        net.register_name("tracker.i2p", tracker_ep.dest());
        std::thread::spawn(move || {
            while let Ok((mut stream, _from)) = tracker_ep.accept() {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).map(|n| n == 0).unwrap_or(true) {
                        break;
                    }
                    head.push(byte[0]);
                }
                let mut body = b"d8:intervali60e5:peers32:".to_vec();
                body.extend_from_slice(&seed_dest.0);
                body.push(b'e');
                let response = crate::http::Response::new(200, "text/plain", body);
                let _ = stream.write_all(&response.encode());
            }
        });

        let leech_ep = net.endpoint();
        let leech_swarm = Swarm::dial_only(Arc::clone(&leecher), leech_ep.dialer(), quick_config());
        let announcer = Announcer::spawn(
            Arc::clone(&leecher),
            AnnounceTarget {
                urls: vec!["http://tracker.i2p/announce".to_owned()],
                our_dest_b64: "leecher-b64-dest".to_owned(),
                piece_length: u64::from(BLOCK_LEN),
                total_length: u64::from(3 * BLOCK_LEN + 100),
            },
            leech_ep.dialer(),
            leech_ep.dialer(),
            AnnouncerConfig {
                poll_interval: Duration::from_millis(50),
                dial_timeout: Duration::from_secs(5),
                numwant: 8,
            },
        );

        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "tracker-bootstrapped download did not complete"
        );
        announcer.shutdown();
        leech_swarm.shutdown();
        seed_swarm.shutdown();
    }

    #[test]
    fn finishing_a_download_announces_it_without_waiting_for_the_interval() {
        use std::sync::mpsc;

        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );

        let (report, seen) = mpsc::sync_channel::<String>(8);
        let tracker_ep = net.endpoint();
        net.register_name("tracker.i2p", tracker_ep.dest());
        std::thread::spawn(move || {
            while let Ok((mut stream, _from)) = tracker_ep.accept() {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).map(|n| n == 0).unwrap_or(true) {
                        break;
                    }
                    head.push(byte[0]);
                }
                let _ = report.send(String::from_utf8_lossy(&head).into_owned());
                let mut body = b"d8:intervali3600e5:peers32:".to_vec();
                body.extend_from_slice(&seed_dest.0);
                body.push(b'e');
                let response = crate::http::Response::new(200, "text/plain", body);
                let _ = stream.write_all(&response.encode());
            }
        });

        let leech_ep = net.endpoint();
        let leech_swarm = Swarm::dial_only(Arc::clone(&leecher), leech_ep.dialer(), quick_config());
        let announcer = Announcer::spawn(
            Arc::clone(&leecher),
            AnnounceTarget {
                urls: vec!["http://tracker.i2p/announce".to_owned()],
                our_dest_b64: "leecher-b64-dest".to_owned(),
                piece_length: u64::from(BLOCK_LEN),
                total_length: u64::from(3 * BLOCK_LEN + 100),
            },
            leech_ep.dialer(),
            leech_ep.dialer(),
            AnnouncerConfig {
                poll_interval: Duration::from_millis(50),
                dial_timeout: Duration::from_secs(5),
                numwant: 8,
            },
        );

        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "the download did not complete"
        );

        let first = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("a first announce");
        assert!(first.contains("event=started"), "{first}");

        let second = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("finishing did not announce; the swarm never learns there is a new seed");
        assert!(
            second.contains("event=completed"),
            "the announce after completing was not a completion: {second}"
        );
        assert!(
            second.contains("left=0"),
            "a completion announce must report nothing left: {second}"
        );

        announcer.shutdown();
        leech_swarm.shutdown();
        seed_swarm.shutdown();
    }

    fn recording_tracker(net: &MockNet) -> std::sync::mpsc::Receiver<String> {
        let (report, seen) = std::sync::mpsc::sync_channel::<String>(8);
        let tracker_ep = net.endpoint();
        net.register_name("tracker.i2p", tracker_ep.dest());
        std::thread::spawn(move || {
            while let Ok((mut stream, _from)) = tracker_ep.accept() {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).map(|n| n == 0).unwrap_or(true) {
                        break;
                    }
                    head.push(byte[0]);
                }
                let _ = report.send(String::from_utf8_lossy(&head).into_owned());
                let body = b"d8:intervali3600e5:peers0:e".to_vec();
                let response = crate::http::Response::new(200, "text/plain", body);
                let _ = stream.write_all(&response.encode());
            }
        });
        seen
    }

    fn tracker_target() -> AnnounceTarget {
        AnnounceTarget {
            urls: vec!["http://tracker.i2p/announce".to_owned()],
            our_dest_b64: "leecher-b64-dest".to_owned(),
            piece_length: u64::from(BLOCK_LEN),
            total_length: u64::from(3 * BLOCK_LEN + 100),
        }
    }

    #[test]
    fn skipping_every_missing_piece_sends_no_announce_within_a_second_and_stops_with_all_left() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();
        let seen = recording_tracker(&net);
        let ep = net.endpoint();
        let announcer = Announcer::spawn(
            Arc::clone(&leecher),
            tracker_target(),
            ep.dialer(),
            ep.dialer(),
            AnnouncerConfig {
                poll_interval: Duration::from_millis(50),
                dial_timeout: Duration::from_secs(5),
                numwant: 8,
            },
        );
        let total = 3 * BLOCK_LEN + 100;
        let first = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("a first announce");
        assert!(first.contains("event=started"), "{first}");
        assert!(first.contains(&format!("&left={total}&")), "{first}");

        leecher.set_piece_priorities(&[0; 4]);
        if let Ok(early) = seen.recv_timeout(Duration::from_secs(1)) {
            panic!("skipping pieces announced as if they were downloaded: {early}");
        }
        announcer.shutdown();

        announce_stopped(
            &leecher,
            tracker_target(),
            ep.dialer(),
            ep.dialer(),
            Duration::from_secs(5),
        );
        let stopped = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("a stopped announce");
        assert!(stopped.contains("event=stopped"), "{stopped}");
        assert!(
            stopped.contains(&format!("&left={total}&")),
            "a stop must report what is still missing: {stopped}"
        );
    }

    #[test]
    fn a_regular_announce_after_skipping_everything_is_no_completion() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();
        let seen = recording_tracker(&net);
        let ep = net.endpoint();
        let mut state = tracker::AnnounceState::new();
        state.on_success(unix_now(), 3600, tracker::Event::Started);
        leecher.set_piece_priorities(&[0; 4]);

        let (_, _, sent) = announce_once(
            &leecher,
            "http://tracker.i2p/announce",
            &state,
            &tracker_target(),
            &ep.dialer(),
            &ep.dialer(),
            &AnnouncerConfig::default(),
        )
        .unwrap();
        assert_eq!(sent, tracker::Event::Periodic);
        let request = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("the announce request");
        assert!(!request.contains("event="), "{request}");
        assert!(
            request.contains(&format!("&left={}&", 3 * BLOCK_LEN + 100)),
            "{request}"
        );
    }

    #[test]
    fn a_stopped_announce_reports_the_session_traffic() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();
        let seen = recording_tracker(&net);
        let seed_ep = net.endpoint();
        let leech_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );
        leecher.add_peers(&[seed_dest]);
        let leech_swarm = Swarm::dial_only(Arc::clone(&leecher), leech_ep.dialer(), quick_config());
        assert!(
            leecher.wait_complete(Duration::from_secs(20)),
            "the download did not complete"
        );
        leech_swarm.shutdown();
        seed_swarm.shutdown();

        let (uploaded, downloaded) = leecher.stats();
        assert_eq!(downloaded, u64::from(3 * BLOCK_LEN + 100));
        announce_stopped(
            &leecher,
            tracker_target(),
            leech_ep.dialer(),
            leech_ep.dialer(),
            Duration::from_secs(5),
        );
        let stopped = seen
            .recv_timeout(Duration::from_secs(20))
            .expect("a stopped announce");
        assert!(stopped.contains("event=stopped"), "{stopped}");
        assert!(
            stopped.contains(&format!(
                "&uploaded={uploaded}&downloaded={downloaded}&left=0&numwant=0&"
            )),
            "the stop lost the session's traffic: {stopped}"
        );
    }

    #[test]
    fn disconnect_all_empties_the_peer_table() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();

        let seed_ep = net.endpoint();
        let leech_ep = net.endpoint();
        let seed_dest = seed_ep.dest();

        let seeder_bg = Arc::clone(&seeder);
        let accept = std::thread::spawn(move || {
            let (stream, from) = seed_ep.accept().unwrap();
            seeder_bg.attach(stream, from).unwrap();
        });
        let stream = leech_ep
            .dialer()
            .dial(seed_dest, Duration::from_secs(5))
            .unwrap();
        leecher.attach(stream, seed_dest).unwrap();
        accept.join().unwrap();
        assert_eq!(leecher.connected_peers().len(), 1);

        assert_eq!(seeder.connected_peers().len(), 1);
        assert_eq!(leecher.live_threads(), 2, "a reader and a writer per peer");

        leecher.disconnect_all();
        assert!(
            leecher.connected_peers().is_empty(),
            "peer table must be empty after disconnect_all"
        );

        assert!(
            settles(|| leecher.live_threads() == 0),
            "{} peer thread(s) survived disconnect_all",
            leecher.live_threads()
        );

        assert!(
            settles(|| seeder.connected_peers().is_empty()),
            "the remote never saw the disconnect"
        );
        assert!(
            settles(|| seeder.live_threads() == 0),
            "the remote's peer threads were never reclaimed"
        );
    }

    fn settles(done: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        done()
    }

    struct CountingDialer {
        inner: i2pnet::mock::MockDialer,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        total: AtomicUsize,
        hold: Duration,
    }

    impl CountingDialer {
        fn new(inner: i2pnet::mock::MockDialer, hold: Duration) -> CountingDialer {
            CountingDialer {
                inner,
                in_flight: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                total: AtomicUsize::new(0),
                hold,
            }
        }
    }

    impl I2pDialer for CountingDialer {
        type Stream = i2pnet::mock::MockStream;

        fn dial(&self, peer: DestHash, timeout: Duration) -> io::Result<Self::Stream> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            self.total.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.hold);
            let dialed = self.inner.dial(peer, timeout);
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            dialed
        }
    }

    #[test]
    fn a_sweep_dials_in_parallel_and_stays_inside_its_budget() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();

        let peers: Vec<DestHash> = (1..=20u8).map(|i| DestHash([i; 32])).collect();
        leecher.add_peers(&peers);

        let dialer = CountingDialer::new(net.endpoint().dialer(), Duration::from_millis(50));
        let config = SwarmConfig {
            max_peers: 8,
            dial_concurrency: 4,
            ..quick_config()
        };
        let stop = StopFlag::default();
        let mut retry_after = HashMap::new();
        sweep(&leecher, &dialer, &stop, &config, &mut retry_after);

        let peak = dialer.peak.load(Ordering::SeqCst);
        assert!(
            peak > 1,
            "the sweep dialled one peer at a time; peak in flight was {peak}"
        );
        assert!(
            peak <= config.dial_concurrency,
            "the sweep ran {peak} dials at once, past its concurrency of {}",
            config.dial_concurrency
        );
        assert_eq!(
            dialer.total.load(Ordering::SeqCst),
            8,
            "a sweep must attempt at most the number of free slots"
        );
        assert_eq!(
            retry_after.len(),
            8,
            "failed dials must be scheduled for retry, not forgotten"
        );
    }

    #[test]
    fn torrents_sharing_a_budget_cannot_add_up_past_it() {
        const LIMIT: usize = 5;
        let net = MockNet::new();
        let budget = PeerBudget::new(LIMIT);

        let mut leechers = Vec::new();
        let mut dirs = Vec::new();
        for tag in 0..4u8 {
            let (meta, content) = fixture_meta(tag);
            let leech_dir = TempDir::new("budget-leech");
            let storage = Arc::new(Storage::create(&meta, &leech_dir.0, false).unwrap());
            let leecher = Torrent::with_budget(
                &meta,
                storage,
                &Bitfield::empty(meta.pieces.len().try_into().unwrap()),
                Mode::RarestFirst,
                *b"-CV0001-leechleechle",
                Arc::clone(&budget),
            );
            let mut seed_dests = Vec::new();
            for _ in 0..8 {
                let (dest, dir) = spawn_budget_seeder(&net, &meta, &content);
                seed_dests.push(dest);
                dirs.push(dir);
            }
            leecher.add_peers(&seed_dests);
            leechers.push(leecher);
            dirs.push(leech_dir);
        }

        let config = SwarmConfig {
            max_peers: 4,
            dial_concurrency: 4,
            ..quick_config()
        };
        std::thread::scope(|scope| {
            for leecher in &leechers {
                let dialer = net.endpoint().dialer();
                scope.spawn(move || {
                    let stop = StopFlag::default();
                    let mut retry_after = HashMap::new();
                    for _ in 0..3 {
                        sweep(leecher, &dialer, &stop, &config, &mut retry_after);
                    }
                });
            }
        });

        let attached: usize = leechers.iter().map(|t| t.connected_peers().len()).sum();
        assert!(
            attached <= LIMIT,
            "{attached} peers attached across four torrents, budget was {LIMIT}"
        );
        assert_eq!(
            budget.in_use(),
            attached,
            "the budget's count and the peer tables disagree"
        );
        assert_eq!(
            attached, LIMIT,
            "the budget should be the binding constraint here, not the supply of peers"
        );

        for leecher in &leechers {
            leecher.disconnect_all();
        }
        assert_eq!(
            budget.in_use(),
            0,
            "slots outlived the connections that claimed them"
        );
        assert_eq!(budget.available(), LIMIT);
    }

    #[test]
    fn a_stopped_sweep_starts_no_further_dials() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();
        leecher.add_peers(&(1..=20u8).map(|i| DestHash([i; 32])).collect::<Vec<_>>());

        let dialer = CountingDialer::new(net.endpoint().dialer(), Duration::from_millis(10));
        let config = SwarmConfig {
            max_peers: 20,
            dial_concurrency: 2,
            ..quick_config()
        };
        let stop = StopFlag::default();
        stop.raise();
        let mut retry_after = HashMap::new();
        sweep(&leecher, &dialer, &stop, &config, &mut retry_after);
        assert_eq!(
            dialer.total.load(Ordering::SeqCst),
            0,
            "a raised stop flag must be checked before the first dial, not after"
        );
    }

    #[test]
    fn shutdown_is_not_held_by_a_dribbling_handshake() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();

        let dribbler_ep = net.endpoint();
        let dribbler_dest = dribbler_ep.dest();
        let done = Arc::new(AtomicBool::new(false));
        let dribbler_done = Arc::clone(&done);
        std::thread::spawn(move || {
            let Ok((mut stream, _from)) = dribbler_ep.accept() else {
                return;
            };
            while !dribbler_done.load(Ordering::Relaxed) {
                if stream.write_all(&[19]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });

        leecher.add_peers(&[dribbler_dest]);
        let swarm = Swarm::dial_only(
            Arc::clone(&leecher),
            net.endpoint().dialer(),
            quick_config(),
        );
        std::thread::sleep(Duration::from_millis(300));

        let (report, finished) = std::sync::mpsc::sync_channel::<Duration>(1);
        std::thread::spawn(move || {
            let start = Instant::now();
            swarm.shutdown();
            let _ = report.send(start.elapsed());
        });
        let took = finished
            .recv_timeout(Duration::from_secs(10))
            .expect("shutdown was held by a peer dribbling its handshake");
        assert!(
            took < Duration::from_secs(5),
            "shutdown took {took:?} behind a dribbling handshake"
        );
        done.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_swarm_never_dials_its_own_destination() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();
        let ep = net.endpoint();
        let own = ep.dest();
        let dialer = Arc::new(CountingDialer::new(ep.dialer(), Duration::from_millis(1)));

        let swarm = Swarm::spawn(
            Arc::clone(&leecher),
            Arc::clone(&dialer),
            Some(ep),
            quick_config(),
        );
        leecher.add_peers(&[own]);
        std::thread::sleep(Duration::from_millis(400));
        swarm.shutdown();
        assert_eq!(
            dialer.total.load(Ordering::SeqCst),
            0,
            "the sweep dialled our own destination"
        );
        assert!(!leecher.known_peers().contains(&own));

        let (_seeder2, early, _sd2, _ld2) = seed_and_leech_tagged(0x51);
        let (_seeder3, late, _sd3, _ld3) = seed_and_leech_tagged(0x52);
        let ep = net.endpoint();
        let own = ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&early);
        let _accept = demux.run(ep);
        demux.register(&late);
        early.add_peers(&[own]);
        late.add_peers(&[own]);
        assert!(!early.dial_candidates().contains(&own));
        assert!(!late.dial_candidates().contains(&own));
    }

    #[test]
    fn swarm_threads_are_named() {
        let net = MockNet::new();
        let (seeder, leecher, _sd, _ld) = seed_and_leech();
        let seed_ep = net.endpoint();
        let seed_dest = seed_ep.dest();
        let seed_swarm = Swarm::spawn(
            Arc::clone(&seeder),
            seed_ep.dialer(),
            Some(seed_ep),
            quick_config(),
        );
        leecher.add_peers(&[seed_dest]);
        let leech_swarm = Swarm::dial_only(
            Arc::clone(&leecher),
            net.endpoint().dialer(),
            quick_config(),
        );
        let _tick = leecher.spawn_maintenance(Duration::from_secs(1));
        assert!(leecher.wait_complete(Duration::from_secs(20)));

        let names = thread_names();
        for expected in ["clove-dial", "clove-accept", "clove-maint"] {
            assert!(
                names.iter().any(|n| n == expected),
                "no thread named {expected}; found {names:?}"
            );
        }
        assert!(
            names.iter().any(|n| n.starts_with("clove-peer")),
            "no peer thread names; found {names:?}"
        );
        leech_swarm.shutdown();
        seed_swarm.shutdown();
    }

    fn thread_names() -> Vec<String> {
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return Vec::new();
        };
        tasks
            .flatten()
            .filter_map(|task| std::fs::read_to_string(task.path().join("comm")).ok())
            .map(|name| name.trim_end().to_owned())
            .collect()
    }

    #[test]
    fn shutdown_interrupts_a_long_sweep_pause() {
        let net = MockNet::new();
        let (_seeder, leecher, _sd, _ld) = seed_and_leech();
        let ep = net.endpoint();

        let config = SwarmConfig {
            sweep_interval: Duration::from_secs(3600),
            ..quick_config()
        };
        let swarm = Swarm::dial_only(leecher, ep.dialer(), config);

        let start = Instant::now();
        swarm.shutdown();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "shutdown had to wait out the sweep pause"
        );
    }
}
