use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clove_core::bencode::{self, Value as Ben};
use clove_core::bitfield::Bitfield;
use clove_core::budget::PeerBudget;
use clove_core::config;
use clove_core::json::Value;
use clove_core::magnet::{self, Magnet};
use clove_core::metainfo::{self, MetaInfo};
use clove_core::picker::Mode;
use clove_core::resume::Resume;
use clove_core::storage::Storage;
use clove_core::swarm::{
    AnnounceTarget, Announcer, AnnouncerConfig, InboundDemux, Swarm, SwarmConfig,
};
use clove_core::torrent::{DEFAULT_MAINTENANCE_INTERVAL, Maintenance, Torrent};
#[cfg(test)]
use i2pnet::DestHash;
use i2pnet::naming::NamingCache;
use i2pnet::{I2pDialer, I2pNamingLookup};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) preallocate: bool,
    pub(crate) peer_limit: usize,
    pub(crate) seed_ratio_milli: u64,
    pub(crate) seed_idle_minutes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            preallocate: false,
            peer_limit: config::DEFAULT_PEER_LIMIT,
            seed_ratio_milli: 0,
            seed_idle_minutes: 0,
        }
    }
}

impl From<&config::Config> for Limits {
    fn from(config: &config::Config) -> Self {
        Limits {
            preallocate: config.preallocate,
            peer_limit: config.peer_limit,
            seed_ratio_milli: config.seed_ratio_milli,
            seed_idle_minutes: config.seed_idle_minutes,
        }
    }
}

pub(crate) struct Registry<D: I2pDialer + I2pNamingLookup + Clone + Send + Sync + 'static>
where
    D::Stream: 'static,
{
    state_dir: PathBuf,
    downloads_dir: PathBuf,
    limits: Limits,
    budget: Arc<PeerBudget>,
    torrents: BTreeMap<[u8; 20], Hosted>,
    pending: BTreeMap<[u8; 20], PendingMagnet>,
    next_generation: u64,
    network: Option<Network<D>>,
    rechecks: Vec<ScanJob>,
}

struct PendingMagnet {
    magnet: Magnet,
    options: AddOptions,
    added: u64,
    generation: u64,
    claimed: bool,
    metadata: Option<Vec<u8>>,
    progress: FetchProgress,
}

impl PendingMagnet {
    fn fetchable(&self) -> bool {
        !self.claimed && !self.magnet.trackers.is_empty()
    }
}

const NO_TRACKER: &str = "magnet has no usable I2P tracker (tr=http://<host>.i2p/...), so no peer \
                          can be found; remove it and add a magnet that names one";

#[derive(Default)]
struct FetchProgress {
    rounds: u32,
    peers_known: usize,
    peers_tried: usize,
    trackers_ok: usize,
    trackers_failed: usize,
    last_error: Option<String>,
}

pub(crate) struct FetchContext<D> {
    pub(crate) trackers: Vec<String>,
    pub(crate) dialer: D,
    pub(crate) naming: NamingCache<D>,
    pub(crate) peer_id: [u8; 20],
    pub(crate) dest_b64: String,
}

struct Network<D> {
    dialer: D,
    demux: Arc<InboundDemux>,
    peer_id: [u8; 20],
    swarm_config: SwarmConfig,
    dest_b64: String,
    naming: NamingCache<D>,
}

impl<D: I2pDialer> Network<D> {
    fn usable(&self) -> bool {
        self.dialer.usable()
    }
}

#[must_use = "a scan that is never run and published leaves its torrent marked \
              as verifying, and it will never start"]
pub(crate) struct ScanJob {
    info_hash: [u8; 20],
    meta: MetaInfo,
    downloads_dir: PathBuf,
    preallocate: bool,
}

impl ScanJob {
    pub(crate) fn info_hash(&self) -> &[u8; 20] {
        &self.info_hash
    }

    pub(crate) fn run(&self) -> io::Result<Bitfield> {
        let storage = Storage::create(&self.meta, &self.downloads_dir, self.preallocate)?;
        storage.verify_all()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wanted {
    Running,
    Paused(Why),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Operator,
    SeedRatio,
    SeedIdle,
}

impl Why {
    fn code(self) -> i64 {
        match self {
            Why::Operator => 0,
            Why::SeedRatio => 1,
            Why::SeedIdle => 2,
        }
    }

    fn from_code(code: i64) -> Why {
        match code {
            1 => Why::SeedRatio,
            2 => Why::SeedIdle,
            _ => Why::Operator,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Why::Operator => "paused by the operator",
            Why::SeedRatio => "stopped: seed ratio reached",
            Why::SeedIdle => "stopped: no peers for the idle limit",
        }
    }
}

struct Hosted {
    meta: MetaInfo,
    have: Bitfield,
    verified: Bitfield,
    priorities: Vec<u8>,
    uploaded: u64,
    downloaded: u64,
    peers: usize,
    known_peers: usize,
    pex_peers: u64,
    banned_peers: usize,
    storage_error: Option<String>,
    start_error: Option<String>,
    held: Held,
    inbound_peers: u64,
    announces_ok: u32,
    announces_failed: u32,
    last_announce_error: Option<String>,
    wanted: Wanted,
    sequential: bool,
    added: u64,
    up_rate: f64,
    down_rate: f64,
    rate_mark: Option<(Instant, u64, u64)>,
    seed_ratio_milli: u64,
    idle_since: Option<Instant>,
    scanning: bool,
    unsaved_stop: bool,
    unpublished: Option<Vec<u8>>,
    live: Option<Live>,
}

struct Live {
    torrent: Arc<Torrent>,
    swarm: Swarm,
    announcer: Option<Announcer>,
    _maintenance: Maintenance,
    stats_base: (u64, u64),
}

impl Hosted {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a byte delta over one refresh tick is nowhere near 2^53, and \
                  the result is a displayed rate"
    )]
    fn update_rates(&mut self) {
        let now = Instant::now();
        let Some((then, up_then, down_then)) = self.rate_mark else {
            self.rate_mark = Some((now, self.uploaded, self.downloaded));
            return;
        };
        let elapsed = now.duration_since(then).as_secs_f64();
        if elapsed < 0.05 {
            return;
        }
        let up = self.uploaded.saturating_sub(up_then) as f64 / elapsed;
        let down = self.downloaded.saturating_sub(down_then) as f64 / elapsed;
        self.up_rate = self
            .up_rate
            .mul_add(RATE_SMOOTHING, up * (1.0 - RATE_SMOOTHING));
        self.down_rate = self
            .down_rate
            .mul_add(RATE_SMOOTHING, down * (1.0 - RATE_SMOOTHING));
        self.rate_mark = Some((now, self.uploaded, self.downloaded));
    }

    fn checkpoint(&mut self, state_dir: &Path, info_hash: &[u8; 20]) -> io::Result<()> {
        write_resume_file(state_dir, info_hash, &self.resume(*info_hash))?;
        self.unsaved_stop = false;
        Ok(())
    }

    fn unconfirm(&mut self, state_dir: &Path, info_hash: &[u8; 20]) {
        self.held = Held::Unconfirmed;
        if self.verified.count() > 0 {
            self.verified = Bitfield::empty(self.verified.len());
            self.unsaved_stop = true;
            self.checkpoint_logged(state_dir, info_hash);
        }
    }

    fn checkpoint_logged(&mut self, state_dir: &Path, info_hash: &[u8; 20]) {
        if let Err(e) = self.checkpoint(state_dir, info_hash) {
            eprintln!("cloved: persisting {}: {e}", hex(info_hash));
        }
    }

    fn confirm_durable(&mut self, durable: &Bitfield) {
        let mut verified = Bitfield::empty(self.have.len());
        for piece in durable.iter_present().filter(|&piece| self.have.has(piece)) {
            verified.set(piece);
        }
        self.verified = verified;
    }

    fn resume(&self, info_hash: [u8; 20]) -> Resume {
        Resume {
            info_hash,
            num_pieces: self.have.len(),
            have: self.have.as_bytes().to_vec(),
            verified: self.verified.as_bytes().to_vec(),
            priorities: self.priorities.clone(),
            uploaded: self.uploaded,
            downloaded: self.downloaded,
            paused: matches!(self.wanted, Wanted::Paused(_)),
            pause_reason: match self.wanted {
                Wanted::Paused(why) => why.code(),
                Wanted::Running => 0,
            },
            seed_ratio_milli: self.seed_ratio_milli,
            sequential: self.sequential,
            added: self.added,
        }
    }
}

fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

const RATE_SMOOTHING: f64 = 0.6;

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "guarded finite, positive and below the clamp before the cast; \
              the result is a displayed rate"
)]
fn rounded(rate: f64) -> u64 {
    const CLAMP: f64 = 1e18;
    if !rate.is_finite() || rate <= 0.0 {
        return 0;
    }
    rate.min(CLAMP) as u64
}

#[derive(Debug)]
pub(crate) enum ActionError {
    NotFound,
    BadInput(&'static str),
    Io(io::Error),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActionError::NotFound => write!(f, "no such torrent"),
            ActionError::BadInput(what) => write!(f, "{what}"),
            ActionError::Io(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Publish {
    Now,
    AfterScan,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AddOptions {
    pub(crate) paused: bool,
    pub(crate) sequential: bool,
}

#[derive(Debug)]
pub(crate) enum AddError {
    Parse(metainfo::Error),
    Magnet(magnet::Error),
    NoTracker,
    Duplicate,
    UnloadedState(PathBuf),
    NameClash(String),
    Io(io::Error),
}

impl fmt::Display for AddError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddError::Parse(e) => write!(f, "{e}"),
            AddError::Magnet(e) => write!(f, "{e}"),
            AddError::NoTracker => f.write_str(NO_TRACKER),
            AddError::Duplicate => write!(f, "torrent already added"),
            AddError::UnloadedState(path) => write!(
                f,
                "{} is already saved for this torrent but did not load (the daemon log says \
                 why); upgrade clove or move it and its .resume aside before adding again",
                path.display()
            ),
            AddError::NameClash(name) => write!(
                f,
                "a hosted torrent is already named {name:?}; two torrents with one name would \
                 share files on disk"
            ),
            AddError::Io(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Debug)]
pub(crate) enum RemoveError {
    NotFound,
    Scanning,
    Io(io::Error),
}

impl fmt::Display for RemoveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoveError::NotFound => write!(f, "no such torrent"),
            RemoveError::Scanning => write!(
                f,
                "this torrent's data is being verified; wait for that to finish before \
                 removing it"
            ),
            RemoveError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl<D: I2pDialer + I2pNamingLookup + Clone + Send + Sync + 'static> Registry<D>
where
    D::Stream: 'static,
{
    pub(crate) fn open(data_dir: &Path, limits: Limits) -> io::Result<Registry<D>> {
        let state_dir = data_dir.join("state");
        let downloads_dir = data_dir.join("downloads");
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&downloads_dir)?;
        let mut registry = Registry {
            state_dir,
            downloads_dir,
            limits,
            budget: PeerBudget::new(limits.peer_limit),
            torrents: BTreeMap::new(),
            pending: BTreeMap::new(),
            next_generation: 0,
            network: None,
            rechecks: Vec::new(),
        };
        registry.load_all()?;
        Ok(registry)
    }

    pub(crate) fn attach_network(
        &mut self,
        dialer: D,
        demux: Arc<InboundDemux>,
        peer_id: [u8; 20],
        swarm_config: SwarmConfig,
        dest_b64: String,
    ) {
        let naming = NamingCache::new(dialer.clone());
        self.network = Some(Network {
            dialer,
            demux,
            peer_id,
            swarm_config,
            dest_b64,
            naming,
        });
        self.reconcile();
    }

    pub(crate) fn reconcile(&mut self) {
        if self.network.is_none() {
            return;
        }

        let mut start = Vec::new();
        let mut stop = Vec::new();
        for (info_hash, hosted) in &mut self.torrents {
            if matches!(hosted.wanted, Wanted::Paused(_)) || hosted.scanning {
                hosted.start_error = None;
                stop.push(*info_hash);
            } else {
                start.push(*info_hash);
            }
        }

        for info_hash in stop {
            self.stop_live(&info_hash);
        }
        for info_hash in start {
            if let Err(e) = self.start_live(&info_hash) {
                eprintln!("cloved: starting {}: {e}", hex(&info_hash));
                if let Some(hosted) = self.torrents.get_mut(&info_hash) {
                    hosted.start_error = Some(format!("opening the download files: {e}"));
                    hosted.unconfirm(&self.state_dir, &info_hash);
                }
            }
        }
    }

    fn enforce_seed_limits(&mut self) {
        let idle_limit = (self.seed_idle_minutes() > 0)
            .then(|| Duration::from_secs(self.seed_idle_minutes().saturating_mul(60)));
        let default_ratio = self.limits.seed_ratio_milli;
        let now = Instant::now();
        let mut stop: Vec<([u8; 20], Why)> = Vec::new();

        for (info_hash, hosted) in &mut self.torrents {
            if hosted.live.is_none() || !hosted.is_complete() {
                hosted.idle_since = None;
                continue;
            }
            let ratio = hosted.effective_seed_ratio(default_ratio);
            if ratio > 0 && hosted.ratio_milli() >= ratio {
                stop.push((*info_hash, Why::SeedRatio));
                continue;
            }
            if hosted.peers > 0 {
                hosted.idle_since = None;
                continue;
            }
            let since = *hosted.idle_since.get_or_insert(now);
            if let Some(limit) = idle_limit
                && now.duration_since(since) >= limit
            {
                stop.push((*info_hash, Why::SeedIdle));
            }
        }

        for (info_hash, why) in stop {
            let Some(hosted) = self.torrents.get_mut(&info_hash) else {
                continue;
            };
            hosted.wanted = Wanted::Paused(why);
            hosted.idle_since = None;
            eprintln!("cloved: {}: {}", hex(&info_hash), why.describe());
            self.stop_live(&info_hash);
            if let Some(hosted) = self.torrents.get_mut(&info_hash) {
                hosted.checkpoint_logged(&self.state_dir, &info_hash);
            }
        }
    }

    fn seed_idle_minutes(&self) -> u64 {
        self.limits.seed_idle_minutes
    }

    pub(crate) fn set_seed_ratio(
        &mut self,
        info_hash: &[u8; 20],
        milli: u64,
    ) -> Result<(), ActionError> {
        let default_ratio = self.limits.seed_ratio_milli;
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(ActionError::NotFound)?;
        let previous = (hosted.seed_ratio_milli, hosted.wanted);
        hosted.seed_ratio_milli = milli;
        if hosted.wanted == Wanted::Paused(Why::SeedRatio) {
            let ratio = hosted.effective_seed_ratio(default_ratio);
            if ratio == 0 || hosted.ratio_milli() < ratio {
                hosted.wanted = Wanted::Running;
            }
        }
        if let Err(e) = write_resume_file(&self.state_dir, info_hash, &hosted.resume(*info_hash)) {
            (hosted.seed_ratio_milli, hosted.wanted) = previous;
            return Err(ActionError::Io(e));
        }
        self.reconcile();
        Ok(())
    }

    pub(crate) fn detach_network(&mut self) {
        let hashes: Vec<[u8; 20]> = self.torrents.keys().copied().collect();
        for info_hash in hashes {
            self.stop_live(&info_hash);
        }
        for hosted in self.torrents.values_mut() {
            hosted.start_error = None;
        }
        self.network = None;
        self.persist_progress();
    }

    fn start_live(&mut self, info_hash: &[u8; 20]) -> io::Result<()> {
        let Some(network) = &self.network else {
            return Ok(());
        };
        let Some(hosted) = self.torrents.get_mut(info_hash) else {
            return Ok(());
        };
        if hosted.wanted != Wanted::Running || hosted.live.is_some() || hosted.scanning {
            return Ok(());
        }
        let storage = Arc::new(Storage::create(
            &hosted.meta,
            &self.downloads_dir,
            self.limits.preallocate,
        )?);
        if hosted.held == Held::Unconfirmed {
            hosted.scanning = true;
            hosted.start_error = None;
            self.rechecks.push(ScanJob {
                info_hash: *info_hash,
                meta: hosted.meta.clone(),
                downloads_dir: self.downloads_dir.clone(),
                preallocate: self.limits.preallocate,
            });
            return Ok(());
        }
        let torrent = Torrent::with_budget(
            &hosted.meta,
            storage,
            &hosted.have,
            hosted.mode(),
            network.peer_id,
            Arc::clone(&self.budget),
        );
        torrent.set_piece_priorities(&hosted.meta.piece_priorities(&hosted.priorities));
        network.demux.register(&torrent);
        let swarm = Swarm::dial_only(
            Arc::clone(&torrent),
            network.dialer.clone(),
            network.swarm_config,
        );
        let urls: Vec<String> = hosted.meta.trackers.iter().flatten().cloned().collect();
        let announcer = if urls.is_empty() {
            None
        } else {
            Some(Announcer::spawn(
                Arc::clone(&torrent),
                AnnounceTarget {
                    urls,
                    our_dest_b64: network.dest_b64.clone(),
                    piece_length: u64::from(hosted.meta.piece_length),
                    total_length: hosted.meta.total_length,
                },
                network.dialer.clone(),
                network.naming.clone(),
                AnnouncerConfig::default(),
            ))
        };
        let maintenance = torrent.spawn_maintenance(DEFAULT_MAINTENANCE_INTERVAL);
        hosted.live = Some(Live {
            torrent,
            swarm,
            announcer,
            _maintenance: maintenance,
            stats_base: (hosted.uploaded, hosted.downloaded),
        });
        hosted.start_error = None;
        Ok(())
    }

    fn stop_live(&mut self, info_hash: &[u8; 20]) {
        let Some(hosted) = self.torrents.get_mut(info_hash) else {
            return;
        };
        let Some(live) = hosted.live.take() else {
            return;
        };
        if let Some(network) = &self.network {
            network.demux.unregister(info_hash);
        }
        match live.torrent.sync_storage() {
            Ok(durable) => hosted.verified = durable,
            Err(e) => eprintln!("cloved: syncing {}: {e}", hex(info_hash)),
        }
        hosted.have = live.torrent.have();
        let (up, down) = live.torrent.stats();
        hosted.uploaded = live.stats_base.0.saturating_add(up);
        hosted.downloaded = live.stats_base.1.saturating_add(down);
        hosted.unsaved_stop = true;
        live.swarm.request_stop();
        if let Some(announcer) = &live.announcer {
            announcer.request_stop();
        }
        live.torrent.disconnect_all();
        if let Some(network) = &self.network
            && network.usable()
        {
            let urls: Vec<String> = hosted.meta.trackers.iter().flatten().cloned().collect();
            if !urls.is_empty() {
                clove_core::swarm::announce_stopped(
                    &live.torrent,
                    AnnounceTarget {
                        urls,
                        our_dest_b64: network.dest_b64.clone(),
                        piece_length: u64::from(hosted.meta.piece_length),
                        total_length: hosted.meta.total_length,
                    },
                    network.dialer.clone(),
                    network.naming.clone(),
                    network.swarm_config.dial_timeout,
                );
            }
        }
    }

    fn refresh(&mut self) {
        for hosted in self.torrents.values_mut() {
            if let Some(live) = &hosted.live {
                hosted.have = live.torrent.have();
                let (up, down) = live.torrent.stats();
                hosted.uploaded = live.stats_base.0.saturating_add(up);
                hosted.downloaded = live.stats_base.1.saturating_add(down);
                hosted.peers = live.torrent.connected_peers().len();
                hosted.known_peers = live.torrent.known_peers().len();
                hosted.pex_peers = live.torrent.pex_learned();
                hosted.inbound_peers = live.torrent.inbound_peers();
                hosted.banned_peers = live.torrent.banned_count();
                hosted.storage_error = live.torrent.storage_error();
                let (ok, failed, why) = live.torrent.announce_status();
                hosted.announces_ok = ok;
                hosted.announces_failed = failed;
                hosted.last_announce_error = why;
            } else {
                hosted.peers = 0;
                hosted.known_peers = 0;
                hosted.up_rate = 0.0;
                hosted.down_rate = 0.0;
                hosted.rate_mark = None;
            }
            hosted.update_rates();
        }
    }

    pub(crate) fn persist_progress(&mut self) {
        self.refresh();
        self.enforce_seed_limits();
        self.reconcile();
        self.write_checkpoints();
    }

    fn write_checkpoints(&mut self) {
        for (info_hash, hosted) in &mut self.torrents {
            if let Some(live) = &hosted.live {
                match live.torrent.sync_storage() {
                    Ok(durable) => hosted.confirm_durable(&durable),
                    Err(e) => eprintln!("cloved: syncing {}: {e}", hex(info_hash)),
                }
            } else if !hosted.unsaved_stop {
                continue;
            }
            hosted.checkpoint_logged(&self.state_dir, info_hash);
        }
    }

    #[cfg(test)]
    pub(crate) fn add_peer(
        &mut self,
        info_hash: &[u8; 20],
        peer: DestHash,
    ) -> Result<(), ActionError> {
        let hosted = self.torrents.get(info_hash).ok_or(ActionError::NotFound)?;
        let Some(live) = &hosted.live else {
            return Err(ActionError::BadInput(
                "torrent is not running (paused, or the router is not connected)",
            ));
        };
        live.torrent.add_peers(&[peer]);
        Ok(())
    }

    pub(crate) fn count(&self) -> usize {
        self.torrents.len()
    }

    pub(crate) fn listed(&self) -> usize {
        self.torrents.len() + self.pending.len()
    }

    pub(crate) fn add_torrent(
        &mut self,
        bytes: &[u8],
        options: AddOptions,
    ) -> Result<([u8; 20], ScanJob), AddError> {
        let meta = MetaInfo::parse(bytes).map_err(AddError::Parse)?;
        if self.pending.contains_key(&meta.info_hash.0) {
            return Err(AddError::Duplicate);
        }
        self.host(meta, bytes, options, now_unix_millis(), Publish::AfterScan)
    }

    fn host(
        &mut self,
        meta: MetaInfo,
        bytes: &[u8],
        options: AddOptions,
        added: u64,
        publish: Publish,
    ) -> Result<([u8; 20], ScanJob), AddError> {
        let info_hash = meta.info_hash.0;
        if self.torrents.contains_key(&info_hash) {
            return Err(AddError::Duplicate);
        }
        self.refuse_unloaded_state(&info_hash)?;
        if self
            .torrents
            .values()
            .any(|hosted| hosted.meta.name == meta.name)
        {
            return Err(AddError::NameClash(clove_core::text::scrub(&meta.name)));
        }
        let num_pieces = u32::try_from(meta.pieces.len()).unwrap_or(u32::MAX);
        let priorities = vec![1u8; meta.files.len()];

        let hosted = Hosted {
            meta: meta.clone(),
            have: Bitfield::empty(num_pieces),
            verified: Bitfield::empty(num_pieces),
            priorities,
            uploaded: 0,
            downloaded: 0,
            peers: 0,
            known_peers: 0,
            pex_peers: 0,
            banned_peers: 0,
            storage_error: None,
            start_error: None,
            held: Held::Confirmed,
            inbound_peers: 0,
            announces_ok: 0,
            announces_failed: 0,
            last_announce_error: None,
            wanted: if options.paused {
                Wanted::Paused(Why::Operator)
            } else {
                Wanted::Running
            },
            sequential: options.sequential,
            added,
            up_rate: 0.0,
            down_rate: 0.0,
            rate_mark: None,
            seed_ratio_milli: 0,
            idle_since: None,
            scanning: true,
            unsaved_stop: false,
            unpublished: None,
            live: None,
        };
        let mut hosted = hosted;
        match publish {
            Publish::Now => {
                let torrent_path = self.state_dir.join(format!("{}.torrent", hex(&info_hash)));
                atomic_write(&torrent_path, bytes).map_err(AddError::Io)?;
                if let Err(e) = self.write_resume(&info_hash, &hosted) {
                    let _ = fs::remove_file(&torrent_path);
                    return Err(AddError::Io(e));
                }
            }
            Publish::AfterScan => hosted.unpublished = Some(bytes.to_vec()),
        }
        self.torrents.insert(info_hash, hosted);
        Ok((
            info_hash,
            ScanJob {
                info_hash,
                meta,
                downloads_dir: self.downloads_dir.clone(),
                preallocate: self.limits.preallocate,
            },
        ))
    }

    pub(crate) fn add_magnet(
        &mut self,
        uri: &str,
        options: AddOptions,
    ) -> Result<[u8; 20], AddError> {
        let magnet = Magnet::parse(uri).map_err(AddError::Magnet)?;
        if magnet.trackers.is_empty() {
            return Err(AddError::NoTracker);
        }
        let info_hash = magnet.info_hash;
        if self.torrents.contains_key(&info_hash) || self.pending.contains_key(&info_hash) {
            return Err(AddError::Duplicate);
        }
        self.refuse_unloaded_state(&info_hash)?;
        let options_path = self.magnet_options_path(&info_hash);
        atomic_write(&options_path, &encode_magnet_options(options)).map_err(AddError::Io)?;
        if let Err(e) = atomic_write(&self.magnet_path(&info_hash), uri.as_bytes()) {
            let _ = fs::remove_file(&options_path);
            return Err(AddError::Io(e));
        }
        self.insert_pending(magnet, options, now_unix_millis());
        Ok(info_hash)
    }

    fn refuse_unloaded_state(&self, info_hash: &[u8; 20]) -> Result<(), AddError> {
        let torrent_path = self.state_dir.join(format!("{}.torrent", hex(info_hash)));
        if torrent_path.symlink_metadata().is_ok() {
            return Err(AddError::UnloadedState(torrent_path));
        }
        Ok(())
    }

    fn magnet_path(&self, info_hash: &[u8; 20]) -> PathBuf {
        self.state_dir.join(format!("{}.magnet", hex(info_hash)))
    }

    fn magnet_options_path(&self, info_hash: &[u8; 20]) -> PathBuf {
        self.state_dir
            .join(format!("{}.magnet-options", hex(info_hash)))
    }

    fn insert_pending(&mut self, magnet: Magnet, options: AddOptions, added: u64) {
        let generation = self.next_generation;
        self.next_generation += 1;
        let progress = FetchProgress {
            last_error: magnet.trackers.is_empty().then(|| NO_TRACKER.to_owned()),
            ..FetchProgress::default()
        };
        self.pending.insert(
            magnet.info_hash,
            PendingMagnet {
                magnet,
                options,
                added,
                generation,
                claimed: false,
                metadata: None,
                progress,
            },
        );
    }

    pub(crate) fn claim_fetch(&mut self, info_hash: &[u8; 20]) -> Option<u64> {
        match self.pending.get_mut(info_hash) {
            Some(pending) if pending.fetchable() => {
                pending.claimed = true;
                Some(pending.generation)
            }
            _ => None,
        }
    }

    pub(crate) fn release_fetch(&mut self, info_hash: &[u8; 20], generation: u64) {
        if let Some(pending) = self
            .pending
            .get_mut(info_hash)
            .filter(|pending| pending.generation == generation)
        {
            pending.claimed = false;
        }
    }

    pub(crate) fn unclaimed_fetches(&self) -> Vec<[u8; 20]> {
        self.pending
            .iter()
            .filter(|(_, pending)| pending.fetchable())
            .map(|(info_hash, _)| *info_hash)
            .collect()
    }

    fn owned_pending(&self, info_hash: &[u8; 20], generation: u64) -> Option<&PendingMagnet> {
        self.pending
            .get(info_hash)
            .filter(|pending| pending.generation == generation)
    }

    pub(crate) fn pending_hashes(&self) -> Vec<[u8; 20]> {
        self.pending.keys().copied().collect()
    }

    pub(crate) fn take_rechecks(&mut self) -> Vec<ScanJob> {
        std::mem::take(&mut self.rechecks)
    }

    pub(crate) fn pending_scans(&self) -> Vec<ScanJob> {
        self.torrents
            .iter()
            .filter(|(_, hosted)| hosted.scanning)
            .map(|(info_hash, hosted)| ScanJob {
                info_hash: *info_hash,
                meta: hosted.meta.clone(),
                downloads_dir: self.downloads_dir.clone(),
                preallocate: self.limits.preallocate,
            })
            .collect()
    }

    pub(crate) fn note_fetch_round(
        &mut self,
        info_hash: &[u8; 20],
        generation: u64,
        rounds: u32,
        round: &crate::FetchRound,
    ) {
        if let Some(pending) = self
            .pending
            .get_mut(info_hash)
            .filter(|pending| pending.generation == generation)
        {
            pending.progress = FetchProgress {
                rounds,
                peers_known: round.peers_returned,
                peers_tried: round.peers_tried,
                trackers_ok: round.trackers_ok,
                trackers_failed: round.trackers_failed,
                last_error: round.last_error.clone(),
            };
        }
    }

    #[allow(
        clippy::option_option,
        reason = "the two Nones mean different things: gone vs. not-yet"
    )]
    pub(crate) fn fetch_context(
        &self,
        info_hash: &[u8; 20],
        generation: u64,
    ) -> Option<Option<FetchContext<D>>> {
        let pending = self.owned_pending(info_hash, generation)?;
        Some(self.network.as_ref().map(|network| FetchContext {
            trackers: pending.magnet.trackers.clone(),
            dialer: network.dialer.clone(),
            naming: network.naming.clone(),
            peer_id: network.peer_id,
            dest_b64: network.dest_b64.clone(),
        }))
    }

    pub(crate) fn complete_magnet(
        &mut self,
        info_hash: &[u8; 20],
        generation: u64,
        torrent_bytes: &[u8],
    ) -> Result<Option<ScanJob>, AddError> {
        if self.owned_pending(info_hash, generation).is_none() {
            return Ok(None);
        }
        self.promote(info_hash, torrent_bytes).map(Some)
    }

    pub(crate) fn retry_promotions(&mut self) -> Vec<ScanJob> {
        let waiting: Vec<([u8; 20], Vec<u8>)> = self
            .pending
            .iter()
            .filter_map(|(info_hash, pending)| {
                pending
                    .metadata
                    .clone()
                    .map(|metadata| (*info_hash, metadata))
            })
            .collect();
        waiting
            .into_iter()
            .filter_map(|(info_hash, metadata)| self.promote(&info_hash, &metadata).ok())
            .collect()
    }

    fn promote(&mut self, info_hash: &[u8; 20], torrent_bytes: &[u8]) -> Result<ScanJob, AddError> {
        let Some(pending) = self.pending.get(info_hash) else {
            return Err(AddError::Duplicate);
        };
        let (options, added) = (pending.options, pending.added);
        let hosted = MetaInfo::parse(torrent_bytes)
            .map_err(AddError::Parse)
            .and_then(|meta| self.host(meta, torrent_bytes, options, added, Publish::Now));
        match hosted {
            Ok((_, job)) => {
                self.pending.remove(info_hash);
                let _ = fs::remove_file(self.magnet_path(info_hash));
                let _ = fs::remove_file(self.magnet_options_path(info_hash));
                Ok(job)
            }
            Err(e) => {
                if let Some(pending) = self.pending.get_mut(info_hash) {
                    let retry = matches!(
                        e,
                        AddError::NameClash(_) | AddError::Io(_) | AddError::UnloadedState(_)
                    );
                    pending.metadata = retry.then(|| torrent_bytes.to_vec());
                    pending.progress.last_error = Some(if retry {
                        format!(
                            "metadata arrived but the torrent could not be added: {e}; retrying"
                        )
                    } else {
                        format!(
                            "metadata arrived but is not a usable torrent: {e}; remove this magnet"
                        )
                    });
                }
                Err(e)
            }
        }
    }

    pub(crate) fn set_paused(
        &mut self,
        info_hash: &[u8; 20],
        paused: bool,
    ) -> Result<(), ActionError> {
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(ActionError::NotFound)?;
        if !paused && hosted.scanning {
            return Err(ActionError::BadInput(
                "a verification is running for this torrent; it will start on its own when that finishes",
            ));
        }
        let previous = hosted.wanted;
        let was_live = hosted.live.is_some();
        hosted.wanted = if paused {
            Wanted::Paused(Why::Operator)
        } else {
            Wanted::Running
        };
        if let Err(e) = write_resume_file(&self.state_dir, info_hash, &hosted.resume(*info_hash)) {
            hosted.wanted = previous;
            return Err(ActionError::Io(e));
        }
        self.reconcile();
        if was_live
            && let Some(hosted) = self.torrents.get_mut(info_hash)
            && hosted.live.is_none()
        {
            hosted.checkpoint_logged(&self.state_dir, info_hash);
        }
        Ok(())
    }

    pub(crate) fn set_priorities(
        &mut self,
        info_hash: &[u8; 20],
        priorities: Vec<u8>,
    ) -> Result<usize, ActionError> {
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(ActionError::NotFound)?;
        if priorities.len() != hosted.meta.files.len() {
            return Err(ActionError::BadInput(
                "priority count must equal the file count",
            ));
        }
        if priorities.iter().any(|&p| p > 2) {
            return Err(ActionError::BadInput("priorities must be 0, 1, or 2"));
        }
        let count = priorities.len();
        let previous = std::mem::replace(&mut hosted.priorities, priorities);
        if let Err(e) = write_resume_file(&self.state_dir, info_hash, &hosted.resume(*info_hash)) {
            hosted.priorities = previous;
            return Err(ActionError::Io(e));
        }
        if let Some(live) = &hosted.live {
            live.torrent
                .set_piece_priorities(&hosted.meta.piece_priorities(&hosted.priorities));
        }
        Ok(count)
    }

    pub(crate) fn set_sequential(
        &mut self,
        info_hash: &[u8; 20],
        sequential: bool,
    ) -> Result<(), ActionError> {
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(ActionError::NotFound)?;
        let previous = std::mem::replace(&mut hosted.sequential, sequential);
        if let Err(e) = write_resume_file(&self.state_dir, info_hash, &hosted.resume(*info_hash)) {
            hosted.sequential = previous;
            return Err(ActionError::Io(e));
        }
        if let Some(live) = &hosted.live {
            live.torrent.set_mode(hosted.mode());
        }
        Ok(())
    }

    pub(crate) fn begin_verify(&mut self, info_hash: &[u8; 20]) -> Result<ScanJob, ActionError> {
        let downloads_dir = self.downloads_dir.clone();
        let preallocate = self.limits.preallocate;
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(ActionError::NotFound)?;
        if hosted.wanted == Wanted::Running || hosted.live.is_some() {
            return Err(ActionError::BadInput("pause the torrent before verifying"));
        }
        if hosted.scanning {
            return Err(ActionError::BadInput(
                "this torrent is already being verified",
            ));
        }
        hosted.scanning = true;
        Ok(ScanJob {
            info_hash: *info_hash,
            meta: hosted.meta.clone(),
            downloads_dir,
            preallocate,
        })
    }

    pub(crate) fn finish_scan(
        &mut self,
        job: &ScanJob,
        scanned: io::Result<Bitfield>,
    ) -> Result<u32, ActionError> {
        let count = self.record_scan(job, scanned)?;
        self.reconcile();
        Ok(count)
    }

    fn record_scan(
        &mut self,
        job: &ScanJob,
        scanned: io::Result<Bitfield>,
    ) -> Result<u32, ActionError> {
        let info_hash = job.info_hash;
        let Some(hosted) = self.torrents.get_mut(&info_hash) else {
            return Err(ActionError::NotFound);
        };
        hosted.scanning = false;
        let have = match scanned {
            Ok(have) => have,
            Err(e) => {
                let why = format!("checking the data on disk: {e}");
                hosted.unconfirm(&self.state_dir, &info_hash);
                hosted.start_error = Some(why.clone());
                hosted.storage_error = Some(why);
                return Err(ActionError::Io(e));
            }
        };
        hosted.storage_error = None;
        hosted.start_error = None;
        hosted.held = Held::Confirmed;
        hosted.verified = have.clone();
        hosted.have = have;
        let count = hosted.have.count();
        let resume = hosted.resume(info_hash);
        write_resume_file(&self.state_dir, &info_hash, &resume).map_err(ActionError::Io)?;
        Ok(count)
    }

    pub(crate) fn finish_add_scan(
        &mut self,
        job: &ScanJob,
        scanned: io::Result<Bitfield>,
    ) -> Result<u32, ActionError> {
        let info_hash = job.info_hash;
        let outcome = match self.record_scan(job, scanned) {
            Ok(count) => {
                let published = self.publish(&info_hash).map(|()| count);
                if published.is_err() {
                    let resume_path = self.state_dir.join(format!("{}.resume", hex(&info_hash)));
                    if let Err(e) = remove_file_ok(&resume_path) {
                        eprintln!("cloved: undoing the add of {}: {e}", hex(&info_hash));
                    }
                }
                published
            }
            Err(e) => Err(e),
        };
        if outcome.is_err() {
            self.torrents.remove(&info_hash);
        }
        self.reconcile();
        outcome
    }

    fn publish(&mut self, info_hash: &[u8; 20]) -> Result<(), ActionError> {
        let Some(hosted) = self.torrents.get_mut(info_hash) else {
            return Err(ActionError::NotFound);
        };
        let Some(bytes) = hosted.unpublished.take() else {
            return Ok(());
        };
        atomic_write(
            &self.state_dir.join(format!("{}.torrent", hex(info_hash))),
            &bytes,
        )
        .map_err(ActionError::Io)
    }

    pub(crate) fn detail(&mut self, info_hash: &[u8; 20]) -> Option<Value> {
        self.refresh();
        self.torrents.get(info_hash).map(Hosted::to_detail_json)
    }

    fn write_resume(&self, info_hash: &[u8; 20], hosted: &Hosted) -> io::Result<()> {
        write_resume_file(&self.state_dir, info_hash, &hosted.resume(*info_hash))
    }

    pub(crate) fn remove(
        &mut self,
        info_hash: &[u8; 20],
        delete_data: bool,
    ) -> Result<(), RemoveError> {
        if self.pending.contains_key(info_hash) {
            remove_file_ok(&self.magnet_path(info_hash))?;
            self.pending.remove(info_hash);
            let _ = fs::remove_file(self.magnet_options_path(info_hash));
            return Ok(());
        }
        let hosted = self.torrents.get(info_hash).ok_or(RemoveError::NotFound)?;
        if hosted.scanning {
            return Err(RemoveError::Scanning);
        }
        self.stop_live(info_hash);
        let outcome = self.remove_stopped(info_hash, delete_data);
        self.reconcile();
        outcome
    }

    fn remove_stopped(
        &mut self,
        info_hash: &[u8; 20],
        delete_data: bool,
    ) -> Result<(), RemoveError> {
        if delete_data {
            self.hold_for_retry(info_hash)?;
        }
        let hosted = self.torrents.get(info_hash).ok_or(RemoveError::NotFound)?;
        self.remove_files(info_hash, &hosted.meta, delete_data)?;
        self.torrents.remove(info_hash);
        Ok(())
    }

    fn remove_files(
        &self,
        info_hash: &[u8; 20],
        meta: &MetaInfo,
        delete_data: bool,
    ) -> Result<(), RemoveError> {
        if delete_data {
            delete_downloads(&self.downloads_dir, meta).map_err(RemoveError::Io)?;
        }
        let hex = hex(info_hash);
        remove_file_ok(&self.state_dir.join(format!("{hex}.torrent")))?;
        remove_file_ok(&self.state_dir.join(format!("{hex}.resume")))
    }

    fn hold_for_retry(&mut self, info_hash: &[u8; 20]) -> Result<(), RemoveError> {
        let hosted = self
            .torrents
            .get_mut(info_hash)
            .ok_or(RemoveError::NotFound)?;
        let empty = Bitfield::empty(hosted.have.len());
        let mut resume = hosted.resume(*info_hash);
        resume.have = empty.as_bytes().to_vec();
        resume.verified = resume.have.clone();
        resume.paused = true;
        resume.pause_reason = Why::Operator.code();
        write_resume_file(&self.state_dir, info_hash, &resume).map_err(|e| {
            RemoveError::Io(io::Error::new(
                e.kind(),
                format!("saving the paused state before deleting data: {e}"),
            ))
        })?;
        hosted.wanted = Wanted::Paused(Why::Operator);
        hosted.verified = empty.clone();
        hosted.have = empty;
        Ok(())
    }

    pub(crate) fn list(&mut self) -> Value {
        self.refresh();
        let mut ordered: Vec<(u64, [u8; 20], Value)> = self
            .torrents
            .iter()
            .map(|(info_hash, hosted)| (hosted.added, *info_hash, hosted.to_json()))
            .collect();
        for (info_hash, pending) in &self.pending {
            let name = pending
                .magnet
                .display_name
                .clone()
                .unwrap_or_else(|| hex(info_hash));
            let p = &pending.progress;
            let mut entry = vec![
                ("info_hash".to_owned(), Value::from(hex(info_hash))),
                ("name".to_owned(), Value::from(name)),
                ("state".to_owned(), Value::from("fetching-metadata")),
                ("progress".to_owned(), Value::Float(0.0)),
                ("added".to_owned(), Value::UInt(pending.added)),
                ("fetch_rounds".to_owned(), Value::UInt(u64::from(p.rounds))),
                (
                    "trackers_ok".to_owned(),
                    Value::UInt(u64::try_from(p.trackers_ok).unwrap_or(u64::MAX)),
                ),
                (
                    "trackers_failed".to_owned(),
                    Value::UInt(u64::try_from(p.trackers_failed).unwrap_or(u64::MAX)),
                ),
                (
                    "known_peers".to_owned(),
                    Value::UInt(u64::try_from(p.peers_known).unwrap_or(u64::MAX)),
                ),
                (
                    "peers_tried".to_owned(),
                    Value::UInt(u64::try_from(p.peers_tried).unwrap_or(u64::MAX)),
                ),
            ];
            if let Some(err) = &p.last_error {
                entry.push(("last_error".to_owned(), Value::from(err.clone())));
            }
            ordered.push((pending.added, *info_hash, Value::Object(entry)));
        }
        ordered.sort_by_key(|(added, info_hash, _)| (*added, *info_hash));
        Value::Array(ordered.into_iter().map(|(_, _, item)| item).collect())
    }

    fn load_all(&mut self) -> io::Result<()> {
        let (torrents, magnets) = fs::read_dir(&self.state_dir)
            .and_then(|entries| state_files(entries.map(|entry| entry.map(|e| e.path()))))
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("listing {}: {e}", self.state_dir.display()),
                )
            })?;
        for path in torrents {
            if let Err(e) = self.load_one(&path) {
                eprintln!("cloved: skipping {}: {e}", path.display());
            }
        }
        for path in magnets {
            if let Err(e) = self.load_magnet(&path) {
                eprintln!("cloved: skipping {}: {e}", path.display());
            }
        }
        Ok(())
    }

    fn load_magnet(&mut self, path: &Path) -> Result<(), String> {
        let uri = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let magnet = Magnet::parse(uri.trim()).map_err(|e| e.to_string())?;
        if self.torrents.contains_key(&magnet.info_hash) {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(self.magnet_options_path(&magnet.info_hash));
            return Ok(());
        }
        let options = match fs::read(self.magnet_options_path(&magnet.info_hash)) {
            Ok(bytes) => decode_magnet_options(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => AddOptions::default(),
            Err(e) => return Err(format!("reading its options: {e}")),
        };
        let added = fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        self.insert_pending(magnet, options, added);
        Ok(())
    }

    fn load_one(&mut self, torrent_path: &Path) -> Result<(), String> {
        let bytes = fs::read(torrent_path).map_err(|e| e.to_string())?;
        let meta = MetaInfo::parse(&bytes).map_err(|e| e.to_string())?;
        let info_hash = meta.info_hash.0;
        let hex = hex(&info_hash);
        let resume_bytes =
            fs::read(self.state_dir.join(format!("{hex}.resume"))).map_err(|e| e.to_string())?;
        let resume = Resume::decode(&resume_bytes).map_err(|e| e.to_string())?;
        if resume.info_hash != info_hash {
            return Err("resume file does not match the .torrent".to_owned());
        }
        if usize::try_from(resume.num_pieces).unwrap_or(usize::MAX) != meta.pieces.len() {
            return Err(format!(
                "resume file says {} pieces, the .torrent has {}",
                resume.num_pieces,
                meta.pieces.len()
            ));
        }
        if resume.priorities.len() != meta.files.len() {
            return Err(format!(
                "resume file has {} priorities, the .torrent has {} file(s)",
                resume.priorities.len(),
                meta.files.len()
            ));
        }
        let have = Bitfield::from_bytes(&resume.have, resume.num_pieces)
            .map_err(|_| "resume have-bitfield is inconsistent".to_owned())?;
        let verified = Bitfield::from_bytes(&resume.verified, resume.num_pieces)
            .map_err(|_| "resume verified-bitfield is inconsistent".to_owned())?;
        let unconfirmed = have != verified;
        if unconfirmed {
            eprintln!(
                "cloved: {hex}: {} piece(s) were held but not confirmed on disk; verifying",
                have.count().saturating_sub(verified.count())
            );
        }
        let uncovered = !clove_core::storage::files_cover(&meta, &self.downloads_dir, &verified);
        if uncovered {
            eprintln!(
                "cloved: {hex}: a file is missing or shorter than the pieces it held; verifying"
            );
        }
        let rescan = unconfirmed || uncovered;
        self.torrents.insert(
            info_hash,
            Hosted {
                have: verified.clone(),
                verified,
                priorities: resume.priorities,
                uploaded: resume.uploaded,
                downloaded: resume.downloaded,
                peers: 0,
                known_peers: 0,
                pex_peers: 0,
                banned_peers: 0,
                storage_error: None,
                start_error: None,
                held: Held::Confirmed,
                inbound_peers: 0,
                announces_ok: 0,
                announces_failed: 0,
                last_announce_error: None,
                wanted: if resume.paused {
                    Wanted::Paused(Why::from_code(resume.pause_reason))
                } else {
                    Wanted::Running
                },
                sequential: resume.sequential,
                added: resume.added,
                up_rate: 0.0,
                down_rate: 0.0,
                rate_mark: None,
                seed_ratio_milli: resume.seed_ratio_milli,
                idle_since: None,
                scanning: rescan,
                meta,
                unsaved_stop: false,
                unpublished: None,
                live: None,
            },
        );
        Ok(())
    }
}

impl Hosted {
    fn mode(&self) -> Mode {
        if self.sequential {
            Mode::Sequential
        } else {
            Mode::RarestFirst
        }
    }

    fn effective_seed_ratio(&self, default_milli: u64) -> u64 {
        if self.seed_ratio_milli > 0 {
            self.seed_ratio_milli
        } else {
            default_milli
        }
    }

    fn ratio_milli(&self) -> u64 {
        if self.downloaded == 0 {
            return 0;
        }
        self.uploaded
            .saturating_mul(1000)
            .checked_div(self.downloaded)
            .unwrap_or(0)
    }

    fn is_complete(&self) -> bool {
        let (wanted, held) = self.wanted_and_held();
        held == wanted
    }

    fn wanted_and_held(&self) -> (u32, u32) {
        let priorities = self.meta.piece_priorities(&self.priorities);
        let mut wanted = 0;
        let mut held = 0;
        for index in 0..self.have.len() {
            if priorities.get(index as usize).copied().unwrap_or(1) == 0 {
                continue;
            }
            wanted += 1;
            if self.have.has(index) {
                held += 1;
            }
        }
        (wanted, held)
    }

    fn state(&self) -> &'static str {
        let complete = self.is_complete();
        if self.scanning {
            "verifying"
        } else if matches!(self.wanted, Wanted::Paused(_)) {
            "paused"
        } else if self.live.is_some() {
            if complete { "seeding" } else { "downloading" }
        } else if self.start_error.is_some() {
            "storage-error"
        } else if complete {
            "complete"
        } else {
            "waiting-for-router"
        }
    }

    fn progress(&self) -> f64 {
        let (wanted, held) = self.wanted_and_held();
        if wanted == 0 {
            1.0
        } else {
            f64::from(held) / f64::from(wanted)
        }
    }

    fn to_json(&self) -> Value {
        let priorities = self
            .priorities
            .iter()
            .map(|&p| Value::UInt(u64::from(p)))
            .collect();
        Value::Object(vec![
            (
                "info_hash".to_owned(),
                Value::from(hex(&self.meta.info_hash.0)),
            ),
            ("name".to_owned(), Value::from(self.meta.name.clone())),
            ("size".to_owned(), Value::UInt(self.meta.total_length)),
            ("pieces".to_owned(), Value::UInt(u64::from(self.have.len()))),
            ("have".to_owned(), Value::UInt(u64::from(self.have.count()))),
            ("progress".to_owned(), Value::Float(self.progress())),
            ("uploaded".to_owned(), Value::UInt(self.uploaded)),
            ("downloaded".to_owned(), Value::UInt(self.downloaded)),
            ("up_rate".to_owned(), Value::UInt(rounded(self.up_rate))),
            ("down_rate".to_owned(), Value::UInt(rounded(self.down_rate))),
            ("added".to_owned(), Value::UInt(self.added)),
            (
                "peers".to_owned(),
                Value::UInt(u64::try_from(self.peers).unwrap_or(u64::MAX)),
            ),
            (
                "known_peers".to_owned(),
                Value::UInt(u64::try_from(self.known_peers).unwrap_or(u64::MAX)),
            ),
            ("state".to_owned(), Value::from(self.state())),
            ("priorities".to_owned(), Value::Array(priorities)),
        ])
    }

    fn to_detail_json(&self) -> Value {
        let files = self
            .meta
            .files
            .iter()
            .enumerate()
            .map(|(i, file)| {
                let priority = self.priorities.get(i).copied().unwrap_or(1);
                Value::Object(vec![
                    ("path".to_owned(), Value::from(file.path.join("/"))),
                    ("length".to_owned(), Value::UInt(file.length)),
                    ("priority".to_owned(), Value::UInt(u64::from(priority))),
                ])
            })
            .collect();
        let trackers = self
            .meta
            .trackers
            .iter()
            .flatten()
            .map(|url| Value::from(url.clone()))
            .collect();
        let mut fields = vec![
            (
                "info_hash".to_owned(),
                Value::from(hex(&self.meta.info_hash.0)),
            ),
            ("name".to_owned(), Value::from(self.meta.name.clone())),
            ("size".to_owned(), Value::UInt(self.meta.total_length)),
            ("pieces".to_owned(), Value::UInt(u64::from(self.have.len()))),
            ("have".to_owned(), Value::UInt(u64::from(self.have.count()))),
            ("progress".to_owned(), Value::Float(self.progress())),
            ("uploaded".to_owned(), Value::UInt(self.uploaded)),
            ("downloaded".to_owned(), Value::UInt(self.downloaded)),
            ("up_rate".to_owned(), Value::UInt(rounded(self.up_rate))),
            ("down_rate".to_owned(), Value::UInt(rounded(self.down_rate))),
            ("added".to_owned(), Value::UInt(self.added)),
            (
                "peers".to_owned(),
                Value::UInt(u64::try_from(self.peers).unwrap_or(u64::MAX)),
            ),
            (
                "known_peers".to_owned(),
                Value::UInt(u64::try_from(self.known_peers).unwrap_or(u64::MAX)),
            ),
            ("ratio".to_owned(), Value::UInt(self.ratio_milli())),
            ("seed_ratio".to_owned(), Value::UInt(self.seed_ratio_milli)),
            ("pex_peers".to_owned(), Value::UInt(self.pex_peers)),
            ("inbound_peers".to_owned(), Value::UInt(self.inbound_peers)),
            (
                "banned_peers".to_owned(),
                Value::UInt(u64::try_from(self.banned_peers).unwrap_or(u64::MAX)),
            ),
            (
                "announces_ok".to_owned(),
                Value::UInt(u64::from(self.announces_ok)),
            ),
            (
                "announces_failed".to_owned(),
                Value::UInt(u64::from(self.announces_failed)),
            ),
            ("state".to_owned(), Value::from(self.state())),
            ("sequential".to_owned(), Value::Bool(self.sequential)),
            ("private".to_owned(), Value::Bool(self.meta.private)),
            ("files".to_owned(), Value::Array(files)),
            ("trackers".to_owned(), Value::Array(trackers)),
        ];
        if let Wanted::Paused(why) = self.wanted {
            fields.push(("paused_because".to_owned(), Value::from(why.describe())));
        }
        if let Some(why) = &self.last_announce_error {
            fields.push(("last_announce_error".to_owned(), Value::from(why.clone())));
        }
        if let Some(why) = self.start_error.as_ref().or(self.storage_error.as_ref()) {
            fields.push(("storage_error".to_owned(), Value::from(why.clone())));
        }
        Value::Object(fields)
    }
}

fn delete_downloads(downloads_dir: &Path, meta: &MetaInfo) -> io::Result<()> {
    let mut first_failure = None;
    for file in &meta.files {
        if let Err(e) = clove_core::storage::remove_beneath(downloads_dir, &file.path) {
            let name = clove_core::text::scrub(&file.path.join("/"));
            eprintln!("cloved: not deleting {name}: {e}");
            first_failure
                .get_or_insert_with(|| io::Error::new(e.kind(), format!("deleting {name}: {e}")));
        }
    }
    if let Some(e) = first_failure {
        return Err(e);
    }
    let _ = fs::remove_dir(downloads_dir.join(&meta.name));
    Ok(())
}

type StateFiles = (Vec<PathBuf>, Vec<PathBuf>);

fn state_files(entries: impl IntoIterator<Item = io::Result<PathBuf>>) -> io::Result<StateFiles> {
    let mut torrents = Vec::new();
    let mut magnets = Vec::new();
    for entry in entries {
        let path = entry?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("torrent") => torrents.push(path),
            Some("magnet") => magnets.push(path),
            _ => {}
        }
    }
    Ok((torrents, magnets))
}

fn remove_file_ok(path: &Path) -> Result<(), RemoveError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RemoveError::Io(e)),
    }
}

const MAGNET_OPTIONS_VERSION: i64 = 1;

fn encode_magnet_options(options: AddOptions) -> Vec<u8> {
    let mut dict = BTreeMap::new();
    dict.insert(b"version".to_vec(), Ben::Int(MAGNET_OPTIONS_VERSION));
    dict.insert(b"paused".to_vec(), Ben::Int(i64::from(options.paused)));
    dict.insert(
        b"sequential".to_vec(),
        Ben::Int(i64::from(options.sequential)),
    );
    bencode::encode(&Ben::Dict(dict))
}

fn decode_magnet_options(bytes: &[u8]) -> Result<AddOptions, String> {
    let value = bencode::decode(bytes).map_err(|e| format!("magnet options: {e}"))?;
    let dict = value.as_dict().ok_or("magnet options: not a dictionary")?;
    if let Some(key) = dict
        .keys()
        .find(|key| !matches!(key.as_slice(), b"version" | b"paused" | b"sequential"))
    {
        return Err(format!(
            "magnet options: unknown key {:?}",
            String::from_utf8_lossy(key)
        ));
    }
    let flag = |key: &[u8]| match dict.get(key).map(Ben::as_int) {
        None => Ok(false),
        Some(Some(flag @ (0 | 1))) => Ok(flag == 1),
        Some(_) => Err(format!(
            "magnet options: {} must be 0 or 1",
            String::from_utf8_lossy(key)
        )),
    };
    if dict.get(b"version".as_slice()).and_then(Ben::as_int) != Some(MAGNET_OPTIONS_VERSION) {
        return Err(format!(
            "magnet options: not format version {MAGNET_OPTIONS_VERSION}; refusing to touch it \
             (a newer clove wrote it, or it is damaged)"
        ));
    }
    Ok(AddOptions {
        paused: flag(b"paused")?,
        sequential: flag(b"sequential")?,
    })
}

fn write_resume_file(state_dir: &Path, info_hash: &[u8; 20], resume: &Resume) -> io::Result<()> {
    atomic_write(
        &state_dir.join(format!("{}.resume", hex(info_hash))),
        &resume.encode(),
    )
}

pub(crate) const MIN_PREFIX: usize = 4;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Totals {
    pub(crate) up_rate: u64,
    pub(crate) down_rate: u64,
    pub(crate) peers: usize,
    pub(crate) peer_limit: usize,
}

#[derive(Debug)]
pub(crate) struct Candidate {
    pub(crate) info_hash: String,
    pub(crate) name: String,
}

#[derive(Debug)]
pub(crate) enum ResolveError {
    Malformed,
    NotFound,
    Ambiguous(Vec<Candidate>),
}

impl<D: I2pDialer + I2pNamingLookup + Clone + Send + Sync + 'static> Registry<D>
where
    D::Stream: 'static,
{
    pub(crate) fn resolve(&self, text: &str) -> Result<[u8; 20], ResolveError> {
        if let Some(exact) = parse_info_hash(text) {
            return Ok(exact);
        }
        if text.len() < MIN_PREFIX
            || text.len() > 40
            || !text.bytes().all(|b| hex_digit(b).is_some())
        {
            return Err(ResolveError::Malformed);
        }
        let found: Vec<[u8; 20]> = self
            .torrents
            .keys()
            .chain(self.pending.keys())
            .filter(|info_hash| hex(*info_hash).starts_with(text))
            .copied()
            .collect();
        match found.as_slice() {
            [] => Err(ResolveError::NotFound),
            [one] => Ok(*one),
            many => Err(ResolveError::Ambiguous(
                many.iter().map(|ih| self.candidate(ih)).collect(),
            )),
        }
    }

    pub(crate) fn totals(&mut self) -> Totals {
        self.refresh();
        let mut totals = Totals {
            up_rate: 0,
            down_rate: 0,
            peers: 0,
            peer_limit: self.budget.limit(),
        };
        let (mut up, mut down) = (0.0, 0.0);
        for hosted in self.torrents.values() {
            up += hosted.up_rate;
            down += hosted.down_rate;
            totals.peers += hosted.peers;
        }
        totals.up_rate = rounded(up);
        totals.down_rate = rounded(down);
        totals
    }

    pub(crate) fn is_pending(&self, info_hash: &[u8; 20]) -> bool {
        self.pending.contains_key(info_hash)
    }

    fn candidate(&self, info_hash: &[u8; 20]) -> Candidate {
        let full = hex(info_hash);
        let name = self.torrents.get(info_hash).map_or_else(
            || {
                self.pending
                    .get(info_hash)
                    .and_then(|p| p.magnet.display_name.clone())
                    .unwrap_or_else(|| full.clone())
            },
            |hosted| hosted.meta.name.clone(),
        );
        Candidate {
            info_hash: full,
            name,
        }
    }
}

pub(crate) fn parse_info_hash(text: &str) -> Option<[u8; 20]> {
    if text.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    let bytes = text.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_digit(bytes[i * 2])?;
        let lo = hex_digit(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = PathBuf::from(format!("{}.{}.tmp", path.display(), std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        let _ = fs::File::open(dir).and_then(|handle| handle.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACKER: &str = "&tr=http://tracker.i2p/announce";
    use clove_core::wire::BLOCK_LEN;
    use i2pnet::mock::{MockDialer, MockNet};
    use sha1::{Digest, Sha1};
    use std::collections::BTreeMap as Map;
    use std::io::Read as _;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static C: AtomicU32 = AtomicU32::new(0);
            let n = C.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("clove-registry-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(name: &str) -> (Vec<u8>, Vec<u8>) {
        fixture_sized(name, 3 * BLOCK_LEN + 100)
    }

    fn fixture_sized(name: &str, len: u32) -> (Vec<u8>, Vec<u8>) {
        let content: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let pieces: Vec<u8> = content
            .chunks(BLOCK_LEN as usize)
            .flat_map(|c| <[u8; 20]>::from(Sha1::digest(c)))
            .collect();
        let mut info = Map::new();
        info.insert(b"name".to_vec(), Ben::Bytes(name.as_bytes().to_vec()));
        info.insert(b"piece length".to_vec(), Ben::Int(i64::from(BLOCK_LEN)));
        info.insert(b"pieces".to_vec(), Ben::Bytes(pieces));
        info.insert(
            b"length".to_vec(),
            Ben::Int(i64::try_from(content.len()).unwrap()),
        );
        let mut root = Map::new();
        root.insert(b"info".to_vec(), Ben::Dict(info));
        (content, bencode::encode(&Ben::Dict(root)))
    }

    fn quick_swarm() -> SwarmConfig {
        SwarmConfig {
            dial_timeout: Duration::from_millis(200),
            sweep_interval: Duration::from_millis(50),
            retry_backoff: Duration::from_millis(100),
            max_peers: 8,
            dial_concurrency: 4,
        }
    }

    fn spawn_seeder(net: &MockNet, content: &[u8], bytes: &[u8]) -> (DestHash, TempDir) {
        let meta = MetaInfo::parse(bytes).unwrap();
        let dir = TempDir::new("seed");
        let storage = Arc::new(Storage::create(&meta, &dir.0, false).unwrap());
        for p in 0..storage.num_pieces() {
            let start = p as usize * BLOCK_LEN as usize;
            let end = (start + storage.piece_len(p) as usize).min(content.len());
            storage.write_block(p, 0, &content[start..end]).unwrap();
        }
        let have = storage.verify_all().unwrap();
        assert!(have.is_full());
        let torrent = Torrent::new(
            &meta,
            storage,
            &have,
            Mode::RarestFirst,
            *b"-CV0001-seedseedseed",
        );
        let ep = net.endpoint();
        let dest = ep.dest();
        let demux = InboundDemux::new(8);
        demux.register(&torrent);
        let _accept = demux.run(ep);
        std::mem::forget(torrent);
        (dest, dir)
    }

    fn add_and_scan(registry: &mut Registry<MockDialer>, bytes: &[u8]) -> [u8; 20] {
        let (info_hash, job) = registry
            .add_torrent(bytes, AddOptions::default())
            .expect("add");
        let scanned = job.run();
        registry
            .finish_add_scan(&job, scanned)
            .expect("publish the scan");
        info_hash
    }

    fn first_progress(registry: &mut Registry<MockDialer>) -> f64 {
        registry
            .list()
            .as_array()
            .and_then(|items| items.first().cloned())
            .and_then(|item| item.get("progress").and_then(Value::as_f64))
            .unwrap_or(0.0)
    }

    fn download_over_the_mock(data: &TempDir) -> (Registry<MockDialer>, [u8; 20], MockNet) {
        let net = MockNet::new();
        let (content, bytes) = fixture("engine-demo");
        let (seed_dest, _seed_dir) = spawn_seeder(&net, &content, &bytes);

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let leech_ep = net.endpoint();
        registry.attach_network(
            leech_ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-leechleechle",
            quick_swarm(),
            "leecher-b64".to_owned(),
        );

        let info_hash = add_and_scan(&mut registry, &bytes);
        registry.add_peer(&info_hash, seed_dest).unwrap();

        let deadline = Instant::now() + Duration::from_secs(20);
        while first_progress(&mut registry) < 1.0 {
            assert!(Instant::now() < deadline, "download did not complete");
            std::thread::sleep(Duration::from_millis(50));
        }
        (registry, info_hash, net)
    }

    fn reopened_progress_and_downloaded(data: &TempDir, info_hash: &[u8; 20]) -> (f64, u64) {
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.count(), 1);
        (
            first_progress(&mut reopened),
            reopened.torrents[info_hash].downloaded,
        )
    }

    #[test]
    fn engine_downloads_and_persists_over_the_mock() {
        let data = TempDir::new("data");
        let (mut registry, info_hash, _net) = download_over_the_mock(&data);
        registry.persist_progress();
        drop(registry);

        let (progress, _) = reopened_progress_and_downloaded(&data, &info_hash);
        assert!((progress - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn losing_the_router_saves_the_final_progress_and_byte_counts() {
        let data = TempDir::new("data");
        let (mut registry, info_hash, _net) = download_over_the_mock(&data);
        registry.detach_network();
        let downloaded = registry.torrents[&info_hash].downloaded;
        assert!(downloaded > 0, "the download moved no bytes");
        drop(registry);

        let (progress, reopened_downloaded) = reopened_progress_and_downloaded(&data, &info_hash);
        assert!(
            (progress - 1.0).abs() < f64::EPSILON,
            "a finished download came back at {progress}"
        );
        assert_eq!(reopened_downloaded, downloaded);
    }

    #[test]
    fn a_failed_stop_checkpoint_is_retried_while_offline() {
        let data = TempDir::new("data");
        let (mut registry, info_hash, _net) = download_over_the_mock(&data);
        let resume_path = registry
            .state_dir
            .join(format!("{}.resume", hex(&info_hash)));
        fs::remove_file(&resume_path).unwrap();
        fs::create_dir(&resume_path).unwrap();
        fs::write(resume_path.join("blocker"), b"x").unwrap();

        registry.detach_network();

        fs::remove_dir_all(&resume_path).unwrap();
        registry.persist_progress();
        assert!(resume_path.is_file(), "the offline pass did not retry");
        let downloaded = registry.torrents[&info_hash].downloaded;
        drop(registry);

        let (progress, reopened_downloaded) = reopened_progress_and_downloaded(&data, &info_hash);
        assert!(
            (progress - 1.0).abs() < f64::EPSILON,
            "the retried checkpoint held {progress}"
        );
        assert_eq!(reopened_downloaded, downloaded);
    }

    #[test]
    fn a_checkpoint_taken_while_pieces_complete_still_loads() {
        let net = MockNet::new();
        let (content, bytes) = fixture("checkpoint-race-demo");
        let (seed_dest, _seed_dir) = spawn_seeder(&net, &content, &bytes);

        let data = TempDir::new("checkpoint-race");
        let held = [0u32, 1];
        {
            let meta = MetaInfo::parse(&bytes).unwrap();
            let storage = Storage::create(&meta, &data.0.join("downloads"), false).unwrap();
            for &p in &held {
                let start = p as usize * BLOCK_LEN as usize;
                let end = start + storage.piece_len(p) as usize;
                storage.write_block(p, 0, &content[start..end]).unwrap();
            }
            storage.sync_all().unwrap();
        }
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let leech_ep = net.endpoint();
        registry.attach_network(
            leech_ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-racerracerra",
            quick_swarm(),
            "racer-b64".to_owned(),
        );
        let info_hash = add_and_scan(&mut registry, &bytes);
        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));

        registry.refresh();
        let snapshot: Vec<u32> = registry.torrents[&info_hash].have.iter_present().collect();
        assert_eq!(
            snapshot, held,
            "the progress snapshot must hold only the pre-seeded pieces"
        );
        assert!(!registry.torrents[&info_hash].have.is_full());

        registry.add_peer(&info_hash, seed_dest).unwrap();
        let torrent = Arc::clone(
            &registry.torrents[&info_hash]
                .live
                .as_ref()
                .expect("the torrent is running")
                .torrent,
        );
        assert!(
            torrent.wait_complete(Duration::from_secs(20)),
            "download did not complete"
        );
        assert!(torrent.have().is_full());
        drop(torrent);

        fs::remove_file(&resume_path).unwrap();
        registry.write_checkpoints();
        let raced = Resume::decode(&fs::read(&resume_path).expect("the checkpoint was written"))
            .expect("a checkpoint taken while pieces complete must decode");
        assert_eq!(raced.info_hash, info_hash);
        let raced_have = Bitfield::from_bytes(&raced.have, raced.num_pieces).unwrap();
        let raced_verified = Bitfield::from_bytes(&raced.verified, raced.num_pieces).unwrap();
        assert_eq!(raced_have.iter_present().collect::<Vec<_>>(), held);
        assert_eq!(
            raced_verified.iter_present().collect::<Vec<_>>(),
            held,
            "the checkpoint must confirm exactly the synced pieces its progress holds"
        );
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(
            reopened.count(),
            1,
            "a checkpoint taken while pieces complete dropped the torrent"
        );
        drop(reopened);

        registry.persist_progress();
        let settled = Resume::decode(&fs::read(&resume_path).unwrap())
            .expect("the next checkpoint must decode");
        assert_eq!(
            settled.verified, settled.have,
            "the next checkpoint must confirm every piece it holds"
        );
        drop(registry);

        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.count(), 1);
        assert!((first_progress(&mut reopened) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn pause_takes_the_engine_offline_and_resume_restores_it() {
        let net = MockNet::new();
        let (_content, bytes) = fixture("pause-demo");

        let data = TempDir::new("data");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-pausepausepa",
            quick_swarm(),
            "pause-b64".to_owned(),
        );
        let info_hash = add_and_scan(&mut registry, &bytes);

        registry.add_peer(&info_hash, DestHash([0xEE; 32])).unwrap();

        registry.set_paused(&info_hash, true).unwrap();
        assert!(
            registry.add_peer(&info_hash, DestHash([0xEE; 32])).is_err(),
            "paused torrent must not accept peers"
        );

        registry.set_paused(&info_hash, false).unwrap();
        registry.add_peer(&info_hash, DestHash([0xEE; 32])).unwrap();
    }

    #[test]
    fn pausing_saves_the_progress_the_engine_made() {
        let net = MockNet::new();
        let (content, bytes) = fixture("pause-progress");
        let (seed_dest, _seed_dir) = spawn_seeder(&net, &content, &bytes);

        let data = TempDir::new("pause-progress");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        attach_mock_network(&mut registry, &net);
        let info_hash = add_and_scan(&mut registry, &bytes);
        registry.add_peer(&info_hash, seed_dest).unwrap();
        let torrent = Arc::clone(
            &registry.torrents[&info_hash]
                .live
                .as_ref()
                .expect("running")
                .torrent,
        );
        assert!(
            torrent.wait_complete(Duration::from_secs(20)),
            "download did not complete"
        );

        registry.set_paused(&info_hash, true).expect("pause");
        drop(registry);

        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert!((first_progress(&mut reopened) - 1.0).abs() < f64::EPSILON);
        assert_eq!(states(&mut reopened), ["paused"]);
    }

    #[test]
    fn without_a_network_torrents_wait_for_the_router() {
        let (_content, bytes) = fixture("waiting-demo");
        let data = TempDir::new("data");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = add_and_scan(&mut registry, &bytes);
        let state = registry
            .list()
            .as_array()
            .and_then(|items| items.first().cloned())
            .and_then(|item| item.get("state").and_then(|s| s.as_str().map(String::from)));
        assert_eq!(state.as_deref(), Some("waiting-for-router"));
        assert!(registry.add_peer(&info_hash, DestHash([0xEE; 32])).is_err());
    }

    fn state_and_storage_error(
        registry: &mut Registry<MockDialer>,
        info_hash: &[u8; 20],
    ) -> (String, Option<String>) {
        let detail = registry.detail(info_hash).expect("still hosted");
        (
            detail
                .get("state")
                .and_then(Value::as_str)
                .expect("a state")
                .to_owned(),
            detail
                .get("storage_error")
                .and_then(Value::as_str)
                .map(str::to_owned),
        )
    }

    fn unopenable(registry: &mut Registry<MockDialer>, info_hash: &[u8; 20]) {
        let (state, why) = state_and_storage_error(registry, info_hash);
        assert_eq!(state, "storage-error");
        let why = why.expect("the detail names the storage error");
        assert!(
            why.starts_with("opening the download files: "),
            "storage_error {why:?}"
        );
        assert!(registry.torrents[info_hash].live.is_none());
    }

    #[test]
    fn a_torrent_whose_files_cannot_be_opened_says_so_and_starts_once_they_can() {
        let net = MockNet::new();
        let (_content, bytes) = fixture("unopenable-demo");
        let data = TempDir::new("unopenable");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = add_and_scan(&mut registry, &bytes);
        let blocker = data.0.join("downloads").join("unopenable-demo");
        fs::remove_file(&blocker).unwrap();
        fs::create_dir_all(blocker.join("inside")).unwrap();

        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
        registry.persist_progress();
        unopenable(&mut registry, &info_hash);

        fs::remove_dir_all(&blocker).unwrap();
        registry.persist_progress();
        assert_eq!(
            state_and_storage_error(&mut registry, &info_hash),
            ("verifying".to_owned(), None)
        );
        run_the_one_recheck(&mut registry, &info_hash);
        assert_eq!(
            state_and_storage_error(&mut registry, &info_hash),
            ("downloading".to_owned(), None)
        );
        assert!(registry.torrents[&info_hash].live.is_some());
    }

    fn run_the_one_recheck(registry: &mut Registry<MockDialer>, info_hash: &[u8; 20]) {
        let jobs = registry.take_rechecks();
        assert_eq!(jobs.len(), 1, "one recheck queued");
        for job in jobs {
            assert_eq!(job.info_hash(), info_hash);
            let scanned = job.run();
            registry
                .finish_scan(&job, scanned)
                .expect("the recheck publishes");
        }
        assert!(registry.take_rechecks().is_empty());
    }

    fn block_the_file(data: &TempDir, name: &str) -> PathBuf {
        let blocker = data.0.join("downloads").join(name);
        fs::remove_file(&blocker).unwrap();
        fs::create_dir_all(blocker.join("inside")).unwrap();
        blocker
    }

    #[test]
    fn a_complete_torrent_whose_files_cannot_be_opened_is_not_called_complete() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-complete");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-complete");
        block_the_file(&data, "unopenable-complete");

        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
    }

    #[test]
    fn held_pieces_whose_file_comes_back_empty_are_rechecked_not_seeded() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-emptied");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-emptied");
        let blocker = block_the_file(&data, "unopenable-emptied");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);

        registry.detach_network();
        fs::remove_dir_all(&blocker).unwrap();
        attach_mock_network(&mut registry, &net);
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("verifying".to_owned(), 4)
        );
        assert!(registry.torrents[&info_hash].live.is_none());

        run_the_one_recheck(&mut registry, &info_hash);
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("downloading".to_owned(), 0)
        );
        assert!(registry.torrents[&info_hash].live.is_some());
    }

    #[test]
    fn held_pieces_whose_original_bytes_return_are_rechecked_and_seeded() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-restored");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-restored");
        let blocker = block_the_file(&data, "unopenable-restored");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);

        registry.set_paused(&info_hash, true).unwrap();
        fs::remove_dir_all(&blocker).unwrap();
        fs::write(&blocker, fixture("unopenable-restored").0).unwrap();
        registry.set_paused(&info_hash, false).unwrap();
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("verifying".to_owned(), 4)
        );

        run_the_one_recheck(&mut registry, &info_hash);
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("seeding".to_owned(), 4)
        );
        assert!(registry.torrents[&info_hash].live.is_some());
    }

    #[test]
    fn a_same_length_file_altered_while_unopenable_loses_only_the_bad_piece() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-altered");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-altered");
        let blocker = block_the_file(&data, "unopenable-altered");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);

        fs::remove_dir_all(&blocker).unwrap();
        let mut altered = fixture("unopenable-altered").0;
        altered[0] ^= 0xFF;
        fs::write(&blocker, altered).unwrap();
        registry.persist_progress();
        run_the_one_recheck(&mut registry, &info_hash);
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("downloading".to_owned(), 3)
        );
        assert!(!registry.torrents[&info_hash].have.has(0));

        registry.detach_network();
        drop(registry);
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(state_and_have(&mut reopened, &info_hash).1, 3);
    }

    #[test]
    fn the_need_to_reverify_survives_a_restart_before_the_recheck() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-restart");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-restart");
        let blocker = block_the_file(&data, "unopenable-restart");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
        drop(registry);

        fs::remove_dir_all(&blocker).unwrap();
        let mut altered = fixture("unopenable-restart").0;
        altered[0] ^= 0xFF;
        fs::write(&blocker, altered).unwrap();

        let (mut reopened, scanned) = reopen_and_scan(&data, &info_hash);
        assert!(
            scanned,
            "the restart must verify what the failed start left unconfirmed"
        );
        assert_eq!(state_and_have(&mut reopened, &info_hash).1, 3);
    }

    #[test]
    fn an_unconfirmed_mark_that_could_not_be_saved_is_saved_on_a_later_tick() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-unsaved");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-unsaved");
        block_the_file(&data, "unopenable-unsaved");
        let blocked = BlockedResume::new(&data, &info_hash);
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
        blocked.lift();

        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));
        let saved = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        assert!(
            saved.verified.iter().any(|&b| b != 0),
            "the old resume is back"
        );
        registry.persist_progress();
        let saved = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        assert!(
            saved.verified.iter().all(|&b| b == 0),
            "verified {:?}",
            saved.verified
        );
        assert!(
            saved.have.iter().any(|&b| b != 0),
            "have kept for the rescan"
        );
    }

    #[test]
    fn a_failed_startup_scan_keeps_the_swarm_stopped_until_a_recheck_succeeds() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-startup");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-startup");
        let blocker = block_the_file(&data, "unopenable-startup");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
        drop(registry);

        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let jobs = reopened.pending_scans();
        assert_eq!(jobs.len(), 1);
        for job in jobs {
            let scanned = job.run();
            assert!(reopened.finish_scan(&job, scanned).is_err());
        }
        attach_mock_network(&mut reopened, &net);
        unopenable(&mut reopened, &info_hash);
        drop(reopened);

        fs::remove_dir_all(&blocker).unwrap();
        fs::write(&blocker, fixture("unopenable-startup").0).unwrap();
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let jobs = reopened.pending_scans();
        assert_eq!(jobs.len(), 1);
        for job in jobs {
            assert!(
                reopened
                    .finish_scan(&job, Err(io::Error::other("disk on fire")))
                    .is_err()
            );
        }
        attach_mock_network(&mut reopened, &net);
        assert_eq!(state_and_have(&mut reopened, &info_hash).0, "verifying");
        assert!(reopened.torrents[&info_hash].live.is_none());

        run_the_one_recheck(&mut reopened, &info_hash);
        assert_eq!(
            state_and_have(&mut reopened, &info_hash),
            ("seeding".to_owned(), 4)
        );
    }

    #[test]
    fn a_recheck_that_cannot_read_the_files_keeps_the_torrent_stopped() {
        let net = MockNet::new();
        let data = TempDir::new("unopenable-again");
        let (mut registry, info_hash) = hosted_with_data(&data, "unopenable-again");
        let blocker = block_the_file(&data, "unopenable-again");
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);

        fs::remove_dir_all(&blocker).unwrap();
        registry.persist_progress();
        let jobs = registry.take_rechecks();
        assert_eq!(jobs.len(), 1);
        fs::remove_file(&blocker).unwrap();
        fs::create_dir_all(blocker.join("inside")).unwrap();
        for job in jobs {
            let scanned = job.run();
            assert!(registry.finish_scan(&job, scanned).is_err());
        }
        let (state, why) = state_and_storage_error(&mut registry, &info_hash);
        assert_eq!(state, "storage-error");
        assert!(
            why.as_deref()
                .is_some_and(|w| w.starts_with("checking the data on disk: ")),
            "storage_error {why:?}"
        );
        registry.persist_progress();
        unopenable(&mut registry, &info_hash);
        assert!(registry.take_rechecks().is_empty());
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("storage-error".to_owned(), 4)
        );
    }

    #[test]
    fn an_unopenable_torrent_that_is_paused_or_offline_drops_the_storage_error() {
        let net = MockNet::new();
        let (_content, bytes) = fixture("unopenable-paused");
        let data = TempDir::new("unopenable-paused");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = add_and_scan(&mut registry, &bytes);
        let blocker = data.0.join("downloads").join("unopenable-paused");
        fs::remove_file(&blocker).unwrap();
        fs::create_dir_all(blocker.join("inside")).unwrap();

        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
        registry.set_paused(&info_hash, true).unwrap();
        assert_eq!(
            state_and_storage_error(&mut registry, &info_hash),
            ("paused".to_owned(), None)
        );
        registry.set_paused(&info_hash, false).unwrap();
        unopenable(&mut registry, &info_hash);

        registry.detach_network();
        assert_eq!(
            state_and_storage_error(&mut registry, &info_hash),
            ("waiting-for-router".to_owned(), None)
        );
        attach_mock_network(&mut registry, &net);
        unopenable(&mut registry, &info_hash);
    }

    #[test]
    fn sequential_mode_persists_across_a_restart() {
        let (_content, bytes) = fixture("sequential-demo");
        let data = TempDir::new("data");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            let info_hash = add_and_scan(&mut registry, &bytes);
            assert_eq!(sequential_flag(&mut registry, &info_hash), Some(false));
            registry.set_sequential(&info_hash, true).unwrap();
            assert_eq!(sequential_flag(&mut registry, &info_hash), Some(true));
            info_hash
        };
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(sequential_flag(&mut reopened, &info_hash), Some(true));
        reopened.set_sequential(&info_hash, false).unwrap();
        assert_eq!(sequential_flag(&mut reopened, &info_hash), Some(false));
    }

    fn sequential_flag(registry: &mut Registry<MockDialer>, info_hash: &[u8; 20]) -> Option<bool> {
        registry
            .detail(info_hash)?
            .get("sequential")
            .and_then(Value::as_bool)
    }

    #[test]
    fn a_metadata_fetch_that_fails_says_which_stage_and_why() {
        let net = MockNet::new();
        let (_content, bytes) = fixture("unresolvable-demo");
        let meta = MetaInfo::parse(&bytes).unwrap();
        let info_hash = meta.info_hash.0;

        let data = TempDir::new("magnet-unresolvable");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-magnetmagnet",
            quick_swarm(),
            "magnet-b64".to_owned(),
        );

        let uri = format!(
            "magnet:?xt=urn:btih:{}&dn=nope&tr=http%3A%2F%2Fnobody.i2p%2Fannounce",
            hex(&info_hash)
        );
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        let ctx = registry
            .fetch_context(&info_hash, generation)
            .unwrap()
            .unwrap();
        let (found, round) = crate::try_fetch_round(
            &ctx,
            info_hash,
            &mut crate::MagnetTrackers::default(),
            &crate::unix_now,
        );
        assert!(
            found.is_none(),
            "an unresolvable tracker yields no metadata"
        );
        registry.note_fetch_round(&info_hash, generation, 1, &round);

        let error = round.last_error.expect("a failed round records its reason");
        assert!(
            error.contains("resolving tracker") && error.contains("nobody.i2p"),
            "the reason must name the stage and the host, got: {error}"
        );

        let listed = registry.list();
        let entry = listed
            .as_array()
            .and_then(|items| items.first().cloned())
            .expect("the pending magnet is listed");
        assert_eq!(
            entry.get("state").and_then(Value::as_str),
            Some("fetching-metadata")
        );
        assert_eq!(entry.get("fetch_rounds").and_then(Value::as_u64), Some(1));
        assert_eq!(
            entry.get("trackers_failed").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(entry.get("known_peers").and_then(Value::as_u64), Some(0));
        assert!(
            entry
                .get("last_error")
                .and_then(Value::as_str)
                .is_some_and(|e| e.contains("nobody.i2p")),
            "clove list carries the reason: {entry:?}"
        );
    }

    #[test]
    fn magnet_fetches_metadata_and_becomes_a_live_torrent() {
        let net = MockNet::new();
        let (content, bytes) = fixture("magnet-demo");
        let meta = MetaInfo::parse(&bytes).unwrap();
        let info_hash = meta.info_hash.0;
        let (seed_dest, _seed_dir) = spawn_seeder(&net, &content, &bytes);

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
                let response = clove_core::http::Response::new(200, "text/plain", body);
                let _ = std::io::Write::write_all(&mut stream, &response.encode());
            }
        });

        let data = TempDir::new("magnet-data");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-magnetmagnet",
            quick_swarm(),
            "magnet-b64".to_owned(),
        );

        let uri = format!(
            "magnet:?xt=urn:btih:{}&dn=magnet-demo&tr=http%3A%2F%2Ftracker.i2p%2Fannounce",
            hex(&info_hash)
        );
        assert_eq!(
            registry.add_magnet(&uri, AddOptions::default()).unwrap(),
            info_hash
        );
        let generation = registry.claim_fetch(&info_hash).unwrap();
        assert!(
            registry.claim_fetch(&info_hash).is_none(),
            "claim is once-only"
        );

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut rounds = 0;
        let mut trackers = crate::MagnetTrackers::default();
        loop {
            assert!(Instant::now() < deadline, "metadata fetch did not finish");
            let ctx = registry
                .fetch_context(&info_hash, generation)
                .unwrap()
                .unwrap();
            rounds += 1;
            let (found, round) =
                crate::try_fetch_round(&ctx, info_hash, &mut trackers, &crate::unix_now);
            registry.note_fetch_round(&info_hash, generation, rounds, &round);
            let listed = registry.list();
            let pending = listed
                .as_array()
                .and_then(|items| items.iter().find(|i| i.get("state").is_some()))
                .expect("the pending magnet is listed");
            if found.is_none() {
                assert_eq!(
                    pending.get("state").and_then(Value::as_str),
                    Some("fetching-metadata")
                );
                assert!(
                    pending.get("fetch_rounds").is_some(),
                    "a pending magnet reports how many rounds have run"
                );
            }
            if let Some(bytes) = found {
                let job = registry
                    .complete_magnet(&info_hash, generation, &bytes)
                    .unwrap()
                    .expect("the fetch still owns the magnet");
                let scanned = job.run();
                registry.finish_scan(&job, scanned).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(registry.fetch_context(&info_hash, generation).is_none());

        let deadline = Instant::now() + Duration::from_secs(20);
        while first_progress(&mut registry) < 1.0 {
            assert!(
                Instant::now() < deadline,
                "promoted torrent did not download"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_resume_file_for_a_different_torrent_is_skipped() {
        let (_content, bytes) = fixture("mismatch-demo");
        let data = TempDir::new("mismatch");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };
        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));

        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            1
        );

        let good = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        let mut bad = good.clone();
        bad.num_pieces = good.num_pieces + 1;
        bad.have = vec![0u8; clove_core::resume::bitfield_len(bad.num_pieces)];
        bad.verified = bad.have.clone();
        fs::write(&resume_path, bad.encode()).unwrap();
        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            0,
            "a resume file describing a different torrent was loaded anyway"
        );

        fs::write(&resume_path, good.encode()).unwrap();
        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            1
        );
    }

    fn reopen_and_scan(data: &TempDir, info_hash: &[u8; 20]) -> (Registry<MockDialer>, bool) {
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let jobs = reopened.pending_scans();
        let scanned = !jobs.is_empty();
        if scanned {
            assert_eq!(state_and_have(&mut reopened, info_hash).0, "verifying");
        }
        for job in jobs {
            let result = job.run();
            reopened
                .finish_scan(&job, result)
                .expect("the scan publishes");
        }
        (reopened, scanned)
    }

    #[test]
    fn a_file_deleted_while_stopped_is_verified_not_seeded() {
        let data = TempDir::new("deleted-while-stopped");
        let (registry, info_hash) = hosted_with_data(&data, "deleted-while-stopped");
        drop(registry);
        fs::remove_file(data.0.join("downloads").join("deleted-while-stopped")).unwrap();

        let (mut reopened, scanned) = reopen_and_scan(&data, &info_hash);
        assert!(scanned, "a missing file must be verified at load");
        assert_eq!(
            state_and_have(&mut reopened, &info_hash),
            ("waiting-for-router".to_owned(), 0)
        );
    }

    #[test]
    fn a_file_truncated_while_stopped_keeps_only_the_pieces_it_still_holds() {
        let data = TempDir::new("truncated-while-stopped");
        let (registry, info_hash) = hosted_with_data(&data, "truncated-while-stopped");
        drop(registry);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(data.0.join("downloads").join("truncated-while-stopped"))
            .unwrap();
        file.set_len(u64::from(2 * BLOCK_LEN) + 1).unwrap();
        drop(file);

        let (mut reopened, scanned) = reopen_and_scan(&data, &info_hash);
        assert!(scanned, "a short file must be verified at load");
        assert_eq!(state_and_have(&mut reopened, &info_hash).1, 2);
    }

    #[test]
    fn a_partial_download_whose_file_backs_its_pieces_is_not_rescanned() {
        let data = TempDir::new("partial-backed");
        let (content, bytes) = fixture("partial-backed");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            fs::write(
                data.0.join("downloads").join("partial-backed"),
                &content[..BLOCK_LEN as usize],
            )
            .unwrap();
            let info_hash = add_and_scan(&mut registry, &bytes);
            assert_eq!(state_and_have(&mut registry, &info_hash).1, 1);
            info_hash
        };

        let (mut reopened, scanned) = reopen_and_scan(&data, &info_hash);
        assert!(
            !scanned,
            "a file long enough for its held pieces is trusted"
        );
        assert_eq!(state_and_have(&mut reopened, &info_hash).1, 1);
    }

    #[test]
    fn a_resume_file_cannot_claim_pieces_the_disk_does_not_back() {
        let (_content, bytes) = fixture("forged-demo");
        let data = TempDir::new("forged");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };
        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));

        let honest = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        assert_eq!(
            honest.have.iter().copied().max(),
            Some(0),
            "fixture holds nothing"
        );

        let mut forged = honest.clone();
        let full = {
            let mut bits = vec![0u8; clove_core::resume::bitfield_len(honest.num_pieces)];
            for piece in 0..honest.num_pieces as usize {
                bits[piece / 8] |= 0x80 >> (piece % 8);
            }
            bits
        };
        forged.have = full;
        fs::write(&resume_path, forged.encode()).unwrap();

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(registry.count(), 1, "the torrent still loads");
        assert!(
            first_progress(&mut registry).abs() < f64::EPSILON,
            "unverified pieces were published to the engine"
        );

        assert_eq!(
            registry.pending_scans().len(),
            1,
            "the gap between have and verified must schedule a re-verify"
        );
    }

    #[test]
    fn a_resume_file_whose_verified_exceeds_have_is_refused() {
        let (_content, bytes) = fixture("subset-demo");
        let data = TempDir::new("subset");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };
        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));

        let good = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        let mut bad = good.clone();
        bad.verified = vec![0u8; clove_core::resume::bitfield_len(good.num_pieces)];
        bad.verified[0] = 0x80;
        fs::write(&resume_path, bad.encode()).unwrap();
        assert!(
            Resume::decode(&fs::read(&resume_path).unwrap()).is_err(),
            "verified must not be able to exceed have"
        );
        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            0,
            "an impossible resume file was loaded anyway"
        );
    }

    #[test]
    fn a_resume_file_with_the_wrong_priority_count_is_skipped() {
        let (_content, bytes) = fixture("prio-count-demo");
        let data = TempDir::new("prio-count");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };
        let resume_path = data.0.join(format!("state/{}.resume", hex(&info_hash)));

        let good = Resume::decode(&fs::read(&resume_path).unwrap()).unwrap();
        let mut bad = good.clone();
        bad.priorities = vec![1u8; good.priorities.len() + 1];
        fs::write(&resume_path, bad.encode()).unwrap();
        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            0,
            "a priorities vector for a different file list was loaded anyway"
        );

        fs::write(&resume_path, good.encode()).unwrap();
        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn a_peer_that_fails_is_not_named_in_the_recorded_error() {
        let net = MockNet::new();
        let (_content, bytes) = fixture("peer-name-demo");
        let meta = MetaInfo::parse(&bytes).unwrap();
        let info_hash = meta.info_hash.0;

        let dead_peer = DestHash([0x5A; 32]);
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
                body.extend_from_slice(&dead_peer.0);
                body.push(b'e');
                let response = clove_core::http::Response::new(200, "text/plain", body);
                let _ = std::io::Write::write_all(&mut stream, &response.encode());
            }
        });

        let data = TempDir::new("peer-name");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-magnetmagnet",
            quick_swarm(),
            "magnet-b64".to_owned(),
        );
        let uri = format!(
            "magnet:?xt=urn:btih:{}&dn=nope&tr=http%3A%2F%2Ftracker.i2p%2Fannounce",
            hex(&info_hash)
        );
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        let ctx = registry
            .fetch_context(&info_hash, generation)
            .unwrap()
            .unwrap();
        let (found, round) = crate::try_fetch_round(
            &ctx,
            info_hash,
            &mut crate::MagnetTrackers::default(),
            &crate::unix_now,
        );
        assert!(found.is_none(), "there was nobody to fetch from");
        assert_eq!(round.peers_tried, 1, "the peer was dialed");
        registry.note_fetch_round(&info_hash, generation, 1, &round);

        let error = round
            .last_error
            .clone()
            .expect("the round records a reason");
        let b32 = dead_peer.to_b32();
        let label = b32.trim_end_matches(".b32.i2p");
        assert!(!error.contains(&b32), "the peer's address is in: {error}");
        assert!(
            !error.contains(label),
            "the peer's b32 label is in: {error}"
        );
        assert!(error.contains("peer"), "the stage is missing from: {error}");

        let listed = registry.list().encode();
        assert!(!listed.contains(label), "a peer address reached the API");
    }

    #[test]
    fn a_magnet_removed_during_its_fetch_stays_removed() {
        let data = TempDir::new("remove-mid-fetch");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("removed-mid-fetch");
        let info_hash = MetaInfo::parse(&bytes).unwrap().info_hash.0;
        registry
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{}{TRACKER}", hex(&info_hash)),
                AddOptions::default(),
            )
            .unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        registry.remove(&info_hash, false).unwrap();

        assert!(
            registry
                .complete_magnet(&info_hash, generation, &bytes)
                .unwrap()
                .is_none(),
            "a late fetch result was accepted after removal"
        );
        assert_eq!(registry.count(), 0, "the removed torrent came back");
        assert!(registry.pending_hashes().is_empty());
        assert!(
            !data
                .0
                .join(format!("state/{}.torrent", hex(&info_hash)))
                .exists(),
            "the removed torrent's metainfo was persisted"
        );
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.count(), 0, "the removed torrent loads on restart");
        assert!(reopened.pending_hashes().is_empty());
    }

    #[test]
    fn a_stale_fetch_cannot_touch_a_readded_magnet() {
        let data = TempDir::new("readd-mid-fetch");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("readded-mid-fetch");
        let info_hash = MetaInfo::parse(&bytes).unwrap().info_hash.0;
        let uri = format!("magnet:?xt=urn:btih:{}{TRACKER}", hex(&info_hash));
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let stale = registry.claim_fetch(&info_hash).unwrap();
        registry.remove(&info_hash, false).unwrap();
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let current = registry
            .claim_fetch(&info_hash)
            .expect("the re-added magnet is claimable");
        assert_ne!(stale, current);

        assert!(
            registry.fetch_context(&info_hash, stale).is_none(),
            "the stale fetch was told to keep going"
        );
        assert!(registry.fetch_context(&info_hash, current).is_some());

        let round = crate::FetchRound {
            last_error: Some("stale round".to_owned()),
            ..crate::FetchRound::default()
        };
        registry.note_fetch_round(&info_hash, stale, 7, &round);
        let listed = registry.list();
        let entry = listed
            .as_array()
            .and_then(|items| items.first().cloned())
            .expect("the re-added magnet is listed");
        assert_eq!(entry.get("fetch_rounds").and_then(Value::as_u64), Some(0));
        assert!(
            entry.get("last_error").is_none(),
            "the stale fetch wrote the re-added magnet's progress"
        );

        assert!(
            registry
                .complete_magnet(&info_hash, stale, &bytes)
                .unwrap()
                .is_none(),
            "the stale fetch completed the re-added magnet"
        );
        assert_eq!(registry.count(), 0);
        assert_eq!(registry.pending_hashes(), vec![info_hash]);

        let job = registry
            .complete_magnet(&info_hash, current, &bytes)
            .unwrap()
            .expect("the current fetch owns the magnet");
        let scanned = job.run();
        registry.finish_scan(&job, scanned).unwrap();
        assert_eq!(registry.count(), 1);
        assert!(registry.pending_hashes().is_empty());
    }

    #[test]
    fn a_failed_promotion_leaves_the_magnet_recoverable() {
        let data = TempDir::new("promote-fail");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = registry
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{}{TRACKER}", "ab".repeat(20)),
                AddOptions::default(),
            )
            .expect("add magnet");
        let magnet_path = data.0.join(format!("state/{}.magnet", hex(&info_hash)));
        assert!(magnet_path.is_file(), "the magnet was persisted");
        let generation = registry.claim_fetch(&info_hash).unwrap();

        assert!(
            registry
                .complete_magnet(&info_hash, generation, b"not a torrent")
                .is_err(),
            "rubbish must not promote"
        );
        assert_eq!(registry.pending_hashes(), vec![info_hash], "still pending");
        assert!(magnet_path.is_file(), "the magnet file was deleted anyway");
        assert_eq!(registry.count(), 0, "nothing was registered");

        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.pending_hashes(), vec![info_hash]);
    }

    #[test]
    fn a_leftover_magnet_beside_its_torrent_is_dropped() {
        let (_content, bytes) = fixture("leftover-demo");
        let data = TempDir::new("leftover");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };

        let magnet_path = data.0.join(format!("state/{}.magnet", hex(&info_hash)));
        fs::write(
            &magnet_path,
            format!("magnet:?xt=urn:btih:{}{TRACKER}", hex(&info_hash)),
        )
        .unwrap();

        let registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(registry.count(), 1, "the torrent loads");
        assert!(
            registry.pending_hashes().is_empty(),
            "the same torrent was also listed as a pending magnet"
        );
        assert!(
            !magnet_path.exists(),
            "the stale magnet file was left behind"
        );
    }

    #[test]
    fn a_torrent_whose_name_is_already_hosted_is_refused() {
        let data = TempDir::new("name-clash");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, first) = fixture_sized("shared-name", 3 * BLOCK_LEN + 100);
        let (_, second) = fixture_sized("shared-name", 3 * BLOCK_LEN + 200);
        let second_hash = MetaInfo::parse(&second).unwrap().info_hash.0;
        add_and_scan(&mut registry, &first);

        let Err(err) = registry.add_torrent(&second, AddOptions::default()) else {
            panic!("a second torrent with the same name was added");
        };
        assert!(
            matches!(&err, AddError::NameClash(name) if name == "shared-name"),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("shared-name"),
            "the refusal does not name the clash: {err}"
        );
        assert_eq!(registry.count(), 1);
        assert!(
            !data
                .0
                .join(format!("state/{}.torrent", hex(&second_hash)))
                .exists(),
            "the refused torrent's metainfo was persisted"
        );

        registry
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{}{TRACKER}", hex(&second_hash)),
                AddOptions::default(),
            )
            .expect("add magnet");
        let generation = registry.claim_fetch(&second_hash).unwrap();
        assert!(matches!(
            registry.complete_magnet(&second_hash, generation, &second),
            Err(AddError::NameClash(_))
        ));
        assert_eq!(registry.pending_hashes(), vec![second_hash]);

        let (_, other) = fixture_sized("other-name", 3 * BLOCK_LEN + 200);
        add_and_scan(&mut registry, &other);
        assert_eq!(registry.count(), 2);
    }

    #[test]
    fn a_torrent_being_verified_is_not_removable_until_the_scan_publishes() {
        let data = TempDir::new("remove-scanning");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("scanning-remove");
        let info_hash = add_and_scan(&mut registry, &bytes);
        registry.set_paused(&info_hash, true).unwrap();
        let job = registry.begin_verify(&info_hash).expect("verify");
        assert!(
            matches!(
                registry.remove(&info_hash, true),
                Err(RemoveError::Scanning)
            ),
            "a torrent being verified was removed"
        );
        assert_eq!(registry.count(), 1, "the refusal removed it anyway");
        assert!(
            data.0
                .join(format!("state/{}.torrent", hex(&info_hash)))
                .is_file(),
            "the refusal deleted the state file"
        );

        let scanned = job.run();
        registry.finish_scan(&job, scanned).expect("publish");
        registry
            .remove(&info_hash, true)
            .expect("remove after the scan");
        assert_eq!(registry.count(), 0);
        assert!(
            !data.0.join("downloads/scanning-remove").exists(),
            "the data was not deleted"
        );
    }

    #[test]
    fn an_unlistable_state_directory_fails_the_open_and_keeps_its_torrents() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipping: running as root, directory permissions are not enforced");
            return;
        }
        let (_content, bytes) = fixture("unlistable-demo");
        let data = TempDir::new("unlistable");
        {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes);
        }
        let state = data.0.join("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o300)).unwrap();

        let outcome = Registry::<MockDialer>::open(&data.0, Limits::default()).map(|r| r.count());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let err = outcome.expect_err("an unlistable state directory opened as a registry");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains(&state.display().to_string()),
            "the error does not name the state directory: {err}"
        );

        assert_eq!(
            Registry::<MockDialer>::open(&data.0, Limits::default())
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn a_failed_directory_entry_fails_the_listing() {
        let entries = vec![
            Ok(PathBuf::from("a.torrent")),
            Err(io::Error::other("entry unreadable")),
            Ok(PathBuf::from("b.magnet")),
        ];
        let err = state_files(entries).expect_err("a failed entry was skipped");
        assert_eq!(err.to_string(), "entry unreadable");
    }

    #[test]
    fn a_pending_magnet_whose_file_cannot_be_removed_stays_pending() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipping: running as root, directory permissions are not enforced");
            return;
        }
        let data = TempDir::new("remove-magnet-order");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = registry
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{}{TRACKER}", "cd".repeat(20)),
                AddOptions::default(),
            )
            .expect("add magnet");
        let state = data.0.join("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();

        let outcome = registry.remove(&info_hash, false);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(outcome, Err(RemoveError::Io(_))), "{outcome:?}");
        assert_eq!(
            registry.pending_hashes(),
            vec![info_hash],
            "the magnet was dropped from memory although its file survived"
        );

        registry.remove(&info_hash, false).expect("remove");
        assert!(registry.pending_hashes().is_empty());
        assert!(!state.join(format!("{}.magnet", hex(&info_hash))).exists());
    }

    fn state_and_have(registry: &mut Registry<MockDialer>, info_hash: &[u8; 20]) -> (String, u64) {
        let detail = registry.detail(info_hash).expect("still hosted");
        (
            detail
                .get("state")
                .and_then(Value::as_str)
                .expect("a state")
                .to_owned(),
            detail.get("have").and_then(Value::as_u64).expect("a count"),
        )
    }

    fn hosted_with_data(data: &TempDir, name: &str) -> (Registry<MockDialer>, [u8; 20]) {
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (content, bytes) = fixture(name);
        fs::write(data.0.join("downloads").join(name), &content).unwrap();
        let info_hash = add_and_scan(&mut registry, &bytes);
        assert_eq!(state_and_have(&mut registry, &info_hash).1, 4);
        (registry, info_hash)
    }

    #[test]
    fn data_that_cannot_be_deleted_fails_the_removal_and_keeps_the_torrent_paused() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipping: running as root, directory permissions are not enforced");
            return;
        }
        let data = TempDir::new("remove-data-denied");
        let (mut registry, info_hash) = hosted_with_data(&data, "undeletable");
        let downloads = data.0.join("downloads");
        fs::set_permissions(&downloads, fs::Permissions::from_mode(0o500)).unwrap();

        let outcome = registry.remove(&info_hash, true);
        fs::set_permissions(&downloads, fs::Permissions::from_mode(0o700)).unwrap();
        let Err(RemoveError::Io(e)) = outcome else {
            panic!("removal reported {outcome:?}");
        };
        assert!(e.to_string().contains("undeletable"), "{e}");
        assert!(downloads.join("undeletable").is_file());
        assert!(
            data.0
                .join(format!("state/{}.torrent", hex(&info_hash)))
                .is_file(),
            "the file list needed for a retry was deleted"
        );
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("paused".to_owned(), 0)
        );
        let mut restarted = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(
            state_and_have(&mut restarted, &info_hash),
            ("paused".to_owned(), 0),
            "the hold did not survive a restart"
        );

        registry
            .set_paused(&info_hash, true)
            .expect("rewrite the resume file from memory");
        drop(registry);
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("paused".to_owned(), 0),
            "a later save brought back pieces whose files were deleted"
        );
        registry.remove(&info_hash, true).expect("retry");
        assert_eq!(registry.count(), 0);
        assert!(!downloads.join("undeletable").exists());
    }

    #[test]
    fn a_data_removal_that_cannot_save_its_pause_deletes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipping: running as root, directory permissions are not enforced");
            return;
        }
        let net = MockNet::new();
        let data = TempDir::new("remove-state-denied");
        let (mut registry, info_hash) = hosted_with_data(&data, "kept-whole");
        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-keptkeptkept",
            quick_swarm(),
            "kept-b64".to_owned(),
        );
        assert_eq!(state_and_have(&mut registry, &info_hash).0, "seeding");
        let state = data.0.join("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();

        let outcome = registry.remove(&info_hash, true);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let Err(RemoveError::Io(e)) = outcome else {
            panic!("removal reported {outcome:?}");
        };
        assert!(e.to_string().contains("paused state"), "{e}");
        assert!(data.0.join("downloads/kept-whole").is_file());
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("seeding".to_owned(), 4),
            "a refused removal left the torrent offline"
        );
        drop(registry);

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(
            state_and_have(&mut registry, &info_hash),
            ("complete".to_owned(), 4),
            "a restart disagrees with the data left on disk"
        );
        registry.remove(&info_hash, true).expect("retry");
        assert_eq!(registry.count(), 0);
        assert!(!data.0.join("downloads/kept-whole").exists());
        assert!(!state.join(format!("{}.torrent", hex(&info_hash))).exists());
    }

    #[test]
    fn atomic_write_uses_a_private_temp_name() {
        let data = TempDir::new("atomic-tmp");
        let target = data.0.join("state.resume");
        let fixed = data.0.join("state.resume.tmp");
        fs::write(&fixed, b"another writer's half-written temp").unwrap();
        let ours = data
            .0
            .join(format!("state.resume.{}.tmp", std::process::id()));
        fs::write(&ours, b"stale").unwrap();

        atomic_write(&target, b"the real state").unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"the real state");
        assert_eq!(
            fs::read(&fixed).unwrap(),
            b"another writer's half-written temp",
            "the fixed-name temp was touched"
        );
        assert!(
            !ours.exists(),
            "the pid temp was left behind after the rename"
        );
    }

    #[test]
    fn hex_round_trips() {
        let ih = [0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(hex(&ih), "deadbeef");
        let full = [0x11u8; 20];
        assert_eq!(parse_info_hash(&hex(&full)), Some(full));
    }

    #[test]
    fn parse_info_hash_rejects_bad() {
        assert!(parse_info_hash("short").is_none());
        assert!(parse_info_hash(&"g".repeat(40)).is_none());
        assert!(parse_info_hash(&"A".repeat(40)).is_none());
    }

    fn add_magnet_named(registry: &mut Registry<MockDialer>, hash_hex: &str, name: &str) {
        registry
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{hash_hex}&dn={name}{TRACKER}"),
                AddOptions::default(),
            )
            .expect("add magnet");
    }

    #[test]
    fn a_prefix_names_a_torrent_and_an_ambiguous_one_never_guesses() {
        let data = TempDir::new("resolve");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();

        let a = format!("aaaa{}", "1".repeat(36));
        let b = format!("aaaa{}", "2".repeat(36));
        let c = format!("bbbb{}", "3".repeat(36));
        add_magnet_named(&mut registry, &a, "first");
        add_magnet_named(&mut registry, &b, "second");
        add_magnet_named(&mut registry, &c, "third");

        assert_eq!(hex(&registry.resolve(&a).expect("exact")), a);

        assert_eq!(hex(&registry.resolve("bbbb").expect("unique")), c);
        assert_eq!(hex(&registry.resolve("bbbb3333").expect("longer")), c);
        assert_eq!(
            hex(&registry.resolve("aaaa1").expect("one past the fork")),
            a
        );

        match registry.resolve("aaaa") {
            Err(ResolveError::Ambiguous(candidates)) => {
                assert_eq!(candidates.len(), 2);
                let mut names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
                names.sort_unstable();
                assert_eq!(names, ["first", "second"]);
                for candidate in &candidates {
                    assert_eq!(candidate.info_hash.len(), 40);
                }
            }
            _ => panic!("an ambiguous prefix must not resolve"),
        }

        assert!(matches!(
            registry.resolve("cccc"),
            Err(ResolveError::NotFound)
        ));
        let unknown = "9".repeat(40);
        assert_eq!(hex(&registry.resolve(&unknown).expect("exact")), unknown);

        for bad in [
            "",
            "a",
            "aaa",
            "zzzz",
            "aaaa!",
            &"a".repeat(41),
            &"A".repeat(40),
        ] {
            assert!(
                matches!(registry.resolve(bad), Err(ResolveError::Malformed)),
                "{bad:?} should be malformed"
            );
        }
        assert_eq!(MIN_PREFIX, 4);
        assert!(!matches!(
            registry.resolve("aaaa"),
            Err(ResolveError::Malformed)
        ));
    }

    #[test]
    fn the_listing_is_in_add_order_not_hash_order() {
        let data = TempDir::new("order");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();

        let names = ["third", "first", "second"];
        let mut added = Vec::new();
        for name in names {
            let (_, bytes) = fixture(name);
            added.push(add_and_scan(&mut registry, &bytes));
        }

        let listed = registry.list();
        let order: Vec<&str> = listed
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|item| item.get("name").and_then(clove_core::json::Value::as_str))
            .collect();
        assert_eq!(
            order, names,
            "the listing must be in the order torrents were added"
        );

        let again = registry.list();
        assert_eq!(listed.encode(), again.encode());

        let (_, bytes) = fixture("fourth");
        add_and_scan(&mut registry, &bytes);
        let listed = registry.list();
        let order: Vec<&str> = listed
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|item| item.get("name").and_then(clove_core::json::Value::as_str))
            .collect();
        assert_eq!(order, ["third", "first", "second", "fourth"]);

        assert_eq!(added.len(), 3);
    }

    fn states(registry: &mut Registry<MockDialer>) -> Vec<String> {
        registry
            .list()
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|item| item.get("state").and_then(clove_core::json::Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn every_wanted_torrent_runs_and_pausing_stops_only_that_one() {
        let net = MockNet::new();
        let data = TempDir::new("running");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();

        let mut hashes = Vec::new();
        for name in ["a", "b", "c", "d", "e"] {
            let (_, bytes) = fixture(name);
            hashes.push(add_and_scan(&mut registry, &bytes));
        }

        assert_eq!(states(&mut registry), ["waiting-for-router"; 5]);

        let ep = net.endpoint();
        registry.attach_network(
            ep.dialer(),
            InboundDemux::new(8),
            *b"-CV0001-leechleechle",
            quick_swarm(),
            "leecher-b64".to_owned(),
        );

        assert_eq!(states(&mut registry), ["downloading"; 5]);

        registry.set_paused(&hashes[0], true).expect("pause");
        assert_eq!(
            states(&mut registry),
            [
                "paused",
                "downloading",
                "downloading",
                "downloading",
                "downloading"
            ]
        );

        registry.set_paused(&hashes[0], false).expect("resume");
        assert_eq!(states(&mut registry), ["downloading"; 5]);

        registry.remove(&hashes[3], false).expect("remove");
        assert_eq!(states(&mut registry), ["downloading"; 4]);

        registry.detach_network();
        assert_eq!(states(&mut registry), ["waiting-for-router"; 4]);
    }

    #[test]
    fn a_seeding_torrent_stops_at_its_ratio_and_says_why() {
        let data = TempDir::new("ratio");
        let limits = Limits {
            seed_ratio_milli: 2000,
            ..Limits::default()
        };
        let mut registry = Registry::<MockDialer>::open(&data.0, limits).unwrap();
        let (_, bytes) = fixture("seeded");
        let info_hash = add_and_scan(&mut registry, &bytes);

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.downloaded = 1000;
            hosted.uploaded = 5000;
        }
        registry.enforce_seed_limits();
        assert!(
            !matches!(
                registry.torrents[&info_hash].wanted,
                Wanted::Paused(Why::SeedRatio)
            ),
            "an offline torrent must not be stopped for its ratio"
        );

        {
            let hosted = &registry.torrents[&info_hash];
            assert_eq!(hosted.ratio_milli(), 5000);
            assert_eq!(hosted.effective_seed_ratio(2000), 2000);
        }

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.downloaded = 0;
            assert_eq!(hosted.ratio_milli(), 0);
        }

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.seed_ratio_milli = 500;
            assert_eq!(hosted.effective_seed_ratio(2000), 500);
            hosted.seed_ratio_milli = 0;
            assert_eq!(hosted.effective_seed_ratio(2000), 2000);
        }

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.downloaded = 1000;
            hosted.uploaded = 5000;
            hosted.wanted = Wanted::Paused(Why::SeedRatio);
        }
        registry.set_seed_ratio(&info_hash, 9000).expect("raise");
        assert_eq!(registry.torrents[&info_hash].wanted, Wanted::Running);

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.wanted = Wanted::Paused(Why::Operator);
        }
        registry.set_seed_ratio(&info_hash, 0).expect("clear");
        assert_eq!(
            registry.torrents[&info_hash].wanted,
            Wanted::Paused(Why::Operator)
        );

        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.wanted = Wanted::Paused(Why::SeedIdle);
        }
        let detail = registry.detail(&info_hash).expect("detail");
        assert_eq!(
            detail
                .get("paused_because")
                .and_then(clove_core::json::Value::as_str),
            Some("stopped: no peers for the idle limit")
        );

        let hosted = &registry.torrents[&info_hash];
        registry
            .write_resume(&info_hash, hosted)
            .expect("persist the stop");
        let mut reopened =
            Registry::<MockDialer>::open(&data.0, Limits::default()).expect("reopen");
        let detail = reopened.detail(&info_hash).expect("detail after reopen");
        assert_eq!(
            detail
                .get("paused_because")
                .and_then(clove_core::json::Value::as_str),
            Some("stopped: no peers for the idle limit")
        );
    }

    #[test]
    fn rates_start_at_zero_and_need_two_readings() {
        let data = TempDir::new("rates");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("rated");
        add_and_scan(&mut registry, &bytes);

        let listed = registry.list();
        let first = &listed.as_array().expect("an array")[0];
        assert_eq!(
            first
                .get("up_rate")
                .and_then(clove_core::json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            first
                .get("down_rate")
                .and_then(clove_core::json::Value::as_u64),
            Some(0)
        );

        let totals = registry.totals();
        assert_eq!((totals.up_rate, totals.down_rate), (0, 0));
        assert_eq!(totals.peers, 0);
        assert_eq!(totals.peer_limit, Limits::default().peer_limit);
    }

    #[test]
    fn a_prefix_reaches_a_hosted_torrent_too() {
        let data = TempDir::new("resolve-hosted");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("resolvable");
        let info_hash = add_and_scan(&mut registry, &bytes);
        let full = hex(&info_hash);

        assert_eq!(registry.resolve(&full).expect("exact"), info_hash);
        let prefix = &full[..6];
        assert_eq!(registry.resolve(prefix).expect("prefix"), info_hash);

        registry.remove(&info_hash, false).expect("remove");
        assert!(matches!(
            registry.resolve(prefix),
            Err(ResolveError::NotFound)
        ));
    }

    struct BlockedResume {
        path: PathBuf,
        aside: PathBuf,
    }

    impl BlockedResume {
        fn new(data: &TempDir, info_hash: &[u8; 20]) -> Self {
            let path = data
                .0
                .join("state")
                .join(format!("{}.resume", hex(info_hash)));
            let aside = data.0.join("saved.resume");
            fs::rename(&path, &aside).expect("move the resume file aside");
            fs::create_dir(&path).expect("put a directory in its place");
            fs::write(path.join("occupied"), b"").expect("keep that directory non-empty");
            BlockedResume { path, aside }
        }

        fn lift(self) {
            fs::remove_dir_all(&self.path).expect("remove the blocking directory");
            fs::rename(&self.aside, &self.path).expect("restore the resume file");
        }
    }

    fn attach_mock_network(registry: &mut Registry<MockDialer>, net: &MockNet) {
        registry.attach_network(
            net.endpoint().dialer(),
            InboundDemux::new(8),
            *b"-CV0001-unsavedunsav",
            quick_swarm(),
            "unsaved-b64".to_owned(),
        );
    }

    #[test]
    fn a_resume_that_cannot_be_saved_leaves_the_torrent_paused() {
        let net = MockNet::new();
        let data = TempDir::new("resume-unsaved");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("resume-unsaved");
        let info_hash = add_and_scan(&mut registry, &bytes);
        attach_mock_network(&mut registry, &net);
        registry.set_paused(&info_hash, true).expect("pause");

        let blocked = BlockedResume::new(&data, &info_hash);
        let refused = registry.set_paused(&info_hash, false);
        blocked.lift();

        assert!(matches!(refused, Err(ActionError::Io(_))), "{refused:?}");
        assert_eq!(states(&mut registry), ["paused"]);
        assert!(registry.torrents[&info_hash].live.is_none());
        drop(registry);
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(states(&mut reopened), ["paused"]);
    }

    #[test]
    fn a_pause_that_cannot_be_saved_leaves_the_torrent_running() {
        let net = MockNet::new();
        let data = TempDir::new("pause-unsaved");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("pause-unsaved");
        let info_hash = add_and_scan(&mut registry, &bytes);
        attach_mock_network(&mut registry, &net);
        assert_eq!(states(&mut registry), ["downloading"]);

        let blocked = BlockedResume::new(&data, &info_hash);
        let refused = registry.set_paused(&info_hash, true);
        blocked.lift();

        assert!(matches!(refused, Err(ActionError::Io(_))), "{refused:?}");
        assert_eq!(states(&mut registry), ["downloading"]);
        assert!(registry.torrents[&info_hash].live.is_some());
        registry.detach_network();
        drop(registry);
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(states(&mut reopened), ["waiting-for-router"]);
    }

    #[test]
    fn a_seed_ratio_that_cannot_be_saved_changes_neither_ratio_nor_pause() {
        let data = TempDir::new("ratio-unsaved");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("ratio-unsaved");
        let info_hash = add_and_scan(&mut registry, &bytes);
        {
            let hosted = registry.torrents.get_mut(&info_hash).expect("hosted");
            hosted.downloaded = 1000;
            hosted.uploaded = 5000;
            hosted.wanted = Wanted::Paused(Why::SeedRatio);
        }
        registry.set_seed_ratio(&info_hash, 2000).expect("lower");
        let ratio_and_wanted = |registry: &Registry<MockDialer>| {
            let hosted = &registry.torrents[&info_hash];
            (hosted.seed_ratio_milli, hosted.wanted)
        };
        assert_eq!(
            ratio_and_wanted(&registry),
            (2000, Wanted::Paused(Why::SeedRatio))
        );

        let blocked = BlockedResume::new(&data, &info_hash);
        let refused = registry.set_seed_ratio(&info_hash, 9000);
        blocked.lift();

        assert!(matches!(refused, Err(ActionError::Io(_))), "{refused:?}");
        assert_eq!(
            ratio_and_wanted(&registry),
            (2000, Wanted::Paused(Why::SeedRatio))
        );
        drop(registry);
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(
            ratio_and_wanted(&reopened),
            (2000, Wanted::Paused(Why::SeedRatio))
        );
    }

    #[test]
    fn priorities_that_cannot_be_saved_reach_neither_registry_nor_engine() {
        let net = MockNet::new();
        let data = TempDir::new("priorities-unsaved");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (content, bytes) = fixture("priorities-unsaved");
        let info_hash = add_and_scan(&mut registry, &bytes);
        attach_mock_network(&mut registry, &net);
        let engine_left = |registry: &Registry<MockDialer>| {
            registry.torrents[&info_hash]
                .live
                .as_ref()
                .expect("running")
                .torrent
                .bytes_left()
        };
        let total = u64::try_from(content.len()).unwrap();
        assert_eq!(engine_left(&registry), total);

        let blocked = BlockedResume::new(&data, &info_hash);
        let refused = registry.set_priorities(&info_hash, vec![0]);
        blocked.lift();

        assert!(matches!(refused, Err(ActionError::Io(_))), "{refused:?}");
        assert_eq!(registry.torrents[&info_hash].priorities, [1]);
        assert_eq!(engine_left(&registry), total);
        drop(registry);
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.torrents[&info_hash].priorities, [1]);
    }

    #[test]
    fn sequential_mode_that_cannot_be_saved_stays_off() {
        let data = TempDir::new("sequential-unsaved");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("sequential-unsaved");
        let info_hash = add_and_scan(&mut registry, &bytes);

        let blocked = BlockedResume::new(&data, &info_hash);
        let refused = registry.set_sequential(&info_hash, true);
        blocked.lift();

        assert!(matches!(refused, Err(ActionError::Io(_))), "{refused:?}");
        assert_eq!(sequential_flag(&mut registry, &info_hash), Some(false));
        drop(registry);
        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(sequential_flag(&mut reopened, &info_hash), Some(false));
    }

    fn pending_error(registry: &mut Registry<MockDialer>, info_hash: &[u8; 20]) -> Option<String> {
        registry
            .list()
            .as_array()
            .expect("an array")
            .iter()
            .find(|item| {
                item.get("info_hash")
                    .and_then(clove_core::json::Value::as_str)
                    == Some(hex(info_hash).as_str())
            })
            .and_then(|item| item.get("last_error"))
            .and_then(clove_core::json::Value::as_str)
            .map(str::to_owned)
    }

    fn magnet_for(bytes: &[u8]) -> ([u8; 20], String) {
        let info_hash = MetaInfo::parse(bytes).unwrap().info_hash.0;
        (
            info_hash,
            format!("magnet:?xt=urn:btih:{}{TRACKER}", hex(&info_hash)),
        )
    }

    #[test]
    fn a_torrent_file_for_a_pending_magnet_is_a_duplicate() {
        let data = TempDir::new("pending-dup");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("pending-dup");
        let (info_hash, uri) = magnet_for(&bytes);
        registry.add_magnet(&uri, AddOptions::default()).unwrap();

        assert!(matches!(
            registry.add_torrent(&bytes, AddOptions::default()),
            Err(AddError::Duplicate)
        ));
        assert_eq!(registry.listed(), 1, "one entry per info-hash");
        assert_eq!(registry.count(), 0);
        assert!(
            !data
                .0
                .join(format!("state/{}.torrent", hex(&info_hash)))
                .exists()
        );

        let generation = registry.claim_fetch(&info_hash).unwrap();
        let job = registry
            .complete_magnet(&info_hash, generation, &bytes)
            .expect("the magnet's own promotion")
            .expect("still pending");
        let _ = registry.finish_scan(&job, job.run());
        assert_eq!((registry.count(), registry.listed()), (1, 1));
    }

    #[test]
    fn a_promotion_blocked_by_a_name_clash_retries_once_the_clash_is_gone() {
        let data = TempDir::new("promote-clash");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("clash");
        let (info_hash, uri) = magnet_for(&bytes);
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        let (_, other) = fixture_sized("clash", 1);
        let conflict = add_and_scan(&mut registry, &other);

        assert!(matches!(
            registry.complete_magnet(&info_hash, generation, &bytes),
            Err(AddError::NameClash(_))
        ));
        let why = pending_error(&mut registry, &info_hash).expect("the failure is shown");
        assert!(why.contains("already named"), "{why}");
        assert!(
            registry.retry_promotions().is_empty(),
            "the clash still stands"
        );
        assert!(
            registry.unclaimed_fetches().is_empty(),
            "the metadata is in hand; no second fetch"
        );

        registry.remove(&conflict, false).unwrap();
        let jobs = registry.retry_promotions();
        assert_eq!(jobs.len(), 1, "the retry promotes the magnet");
        let _ = registry.finish_scan(&jobs[0], jobs[0].run());
        assert!(registry.pending_hashes().is_empty());
        assert!(registry.torrents.contains_key(&info_hash));
        assert!(
            !data
                .0
                .join(format!("state/{}.magnet", hex(&info_hash)))
                .exists()
        );
        assert!(
            !data
                .0
                .join(format!("state/{}.magnet-options", hex(&info_hash)))
                .exists()
        );
    }

    #[test]
    fn unusable_metadata_says_to_remove_the_magnet_and_is_not_retried() {
        let data = TempDir::new("promote-rubbish");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (info_hash, uri) = magnet_for(&fixture("rubbish").1);
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();

        assert!(matches!(
            registry.complete_magnet(&info_hash, generation, b"not a torrent"),
            Err(AddError::Parse(_))
        ));
        let why = pending_error(&mut registry, &info_hash).expect("the failure is shown");
        assert!(why.contains("remove this magnet"), "{why}");
        assert!(registry.retry_promotions().is_empty());
        assert_eq!(registry.pending_hashes(), vec![info_hash]);
    }

    #[test]
    fn a_fetch_whose_thread_never_started_can_be_claimed_again() {
        let data = TempDir::new("fetch-release");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (info_hash, uri) = magnet_for(&fixture("release").1);
        registry.add_magnet(&uri, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        assert!(registry.unclaimed_fetches().is_empty());

        registry.release_fetch(&info_hash, generation.wrapping_add(1));
        assert!(
            registry.unclaimed_fetches().is_empty(),
            "a stale generation releases nothing"
        );
        registry.release_fetch(&info_hash, generation);
        assert_eq!(registry.unclaimed_fetches(), vec![info_hash]);
        assert_eq!(registry.claim_fetch(&info_hash), Some(generation));
    }

    #[test]
    fn verify_needs_a_paused_torrent_even_while_offline() {
        let data = TempDir::new("verify-offline");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("verify-offline");
        let info_hash = add_and_scan(&mut registry, &bytes);
        assert_eq!(states(&mut registry), ["waiting-for-router"]);

        assert!(matches!(
            registry.begin_verify(&info_hash),
            Err(ActionError::BadInput(_))
        ));
        assert_eq!(states(&mut registry), ["waiting-for-router"]);

        registry.set_paused(&info_hash, true).unwrap();
        let job = registry.begin_verify(&info_hash).expect("paused verifies");
        let _ = registry.finish_scan(&job, job.run());
    }

    #[test]
    fn an_add_whose_first_scan_fails_is_undone() {
        let data = TempDir::new("add-scan-fails");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("add-scan-fails");
        let (info_hash, job) = registry.add_torrent(&bytes, AddOptions::default()).unwrap();

        let failed = registry.finish_add_scan(&job, Err(io::Error::other("disk on fire")));
        assert!(matches!(failed, Err(ActionError::Io(_))), "{failed:?}");
        assert_eq!(registry.listed(), 0);
        let hex = hex(&info_hash);
        assert!(!data.0.join(format!("state/{hex}.torrent")).exists());
        assert!(!data.0.join(format!("state/{hex}.resume")).exists());

        let (_, job) = registry
            .add_torrent(&bytes, AddOptions::default())
            .expect("the same add works once the cause is fixed");
        let scanned = job.run();
        registry.finish_add_scan(&job, scanned).expect("scan");
        assert_eq!(registry.count(), 1);
    }

    fn state_file(data: &TempDir, info_hash: &[u8; 20], ext: &str) -> PathBuf {
        data.0.join(format!("state/{}.{ext}", hex(info_hash)))
    }

    fn block_atomic_write(target: &Path) -> PathBuf {
        let tmp = PathBuf::from(format!("{}.{}.tmp", target.display(), std::process::id()));
        fs::create_dir(&tmp).expect("put a directory where the temporary file goes");
        fs::write(tmp.join("occupied"), b"").expect("keep that directory non-empty");
        tmp
    }

    #[test]
    fn an_add_is_not_loadable_until_its_first_scan_is_saved() {
        let data = TempDir::new("add-unpublished");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("add-unpublished");
        let (info_hash, job) = registry.add_torrent(&bytes, AddOptions::default()).unwrap();
        assert!(!state_file(&data, &info_hash, "torrent").exists());
        assert!(matches!(
            registry.add_torrent(&bytes, AddOptions::default()),
            Err(AddError::Duplicate)
        ));

        let scanned = job.run();
        registry.finish_add_scan(&job, scanned).expect("scan");
        drop(registry);
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.listed(), 1);
    }

    #[test]
    fn an_add_whose_final_save_fails_stays_gone_after_a_restart() {
        for blocked in ["resume", "torrent"] {
            let data = TempDir::new("add-final-save");
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            let (_, bytes) = fixture("add-final-save");
            let (info_hash, job) = registry.add_torrent(&bytes, AddOptions::default()).unwrap();
            let block = block_atomic_write(&state_file(&data, &info_hash, blocked));

            let scanned = job.run();
            let failed = registry.finish_add_scan(&job, scanned);
            assert!(
                matches!(failed, Err(ActionError::Io(_))),
                "{blocked}: {failed:?}"
            );
            assert_eq!(registry.listed(), 0, "{blocked}");
            drop(registry);
            let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            assert_eq!(reopened.listed(), 0, "{blocked}: the failed add came back");
            fs::remove_dir_all(block).unwrap();
        }
    }

    fn refuse_newer_resume(data: &TempDir, info_hash: &[u8; 20]) -> (Vec<u8>, Vec<u8>) {
        let resume_path = state_file(data, info_hash, "resume");
        let saved = fs::read(&resume_path).unwrap();
        let current = format!("7:versioni{}e", clove_core::resume::VERSION);
        let newer = format!("7:versioni{}e", clove_core::resume::VERSION + 1);
        let text = String::from_utf8_lossy(&saved).into_owned();
        assert!(text.contains(&current), "the resume file names its version");
        let newer_resume = text.replacen(&current, &newer, 1).into_bytes();
        fs::write(&resume_path, &newer_resume).unwrap();
        (
            fs::read(state_file(data, info_hash, "torrent")).unwrap(),
            newer_resume,
        )
    }

    #[test]
    fn state_this_clove_refused_to_load_survives_a_re_add() {
        let data = TempDir::new("refused-state");
        let (_, bytes) = fixture("refused-state");
        let info_hash = {
            let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            add_and_scan(&mut registry, &bytes)
        };
        let (torrent, resume) = refuse_newer_resume(&data, &info_hash);

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(registry.listed(), 0, "a newer resume file is refused");
        assert!(matches!(
            registry.add_torrent(&bytes, AddOptions::default()),
            Err(AddError::UnloadedState(_))
        ));
        let magnet = magnet_for(&bytes).1;
        assert!(matches!(
            registry.add_magnet(&magnet, AddOptions::default()),
            Err(AddError::UnloadedState(_))
        ));
        assert_eq!(registry.listed(), 0);
        drop(registry);
        let reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.listed(), 0);
        assert_eq!(
            fs::read(state_file(&data, &info_hash, "torrent")).unwrap(),
            torrent
        );
        assert_eq!(
            fs::read(state_file(&data, &info_hash, "resume")).unwrap(),
            resume
        );
        assert!(!state_file(&data, &info_hash, "magnet").exists());
    }

    #[test]
    fn a_promotion_onto_refused_state_leaves_it_alone() {
        let data = TempDir::new("refused-promotion");
        let (_, bytes) = fixture("refused-promotion");
        let (info_hash, magnet) = magnet_for(&bytes);
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        registry.add_magnet(&magnet, AddOptions::default()).unwrap();
        let generation = registry.claim_fetch(&info_hash).unwrap();
        fs::write(state_file(&data, &info_hash, "torrent"), &bytes).unwrap();
        fs::write(
            state_file(&data, &info_hash, "resume"),
            b"from a newer clove",
        )
        .unwrap();

        assert!(matches!(
            registry.complete_magnet(&info_hash, generation, &bytes),
            Err(AddError::UnloadedState(_))
        ));
        assert_eq!(registry.pending_hashes(), vec![info_hash]);
        assert_eq!(
            fs::read(state_file(&data, &info_hash, "resume")).unwrap(),
            b"from a newer clove"
        );
        assert!(registry.retry_promotions().is_empty());

        fs::remove_file(state_file(&data, &info_hash, "torrent")).unwrap();
        fs::remove_file(state_file(&data, &info_hash, "resume")).unwrap();
        assert_eq!(
            registry.retry_promotions().len(),
            1,
            "moving the state aside lets the promotion through"
        );
    }

    #[test]
    fn a_failed_add_leaves_a_resume_file_it_did_not_write() {
        let data = TempDir::new("foreign-resume");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("foreign-resume");
        let (info_hash, job) = registry.add_torrent(&bytes, AddOptions::default()).unwrap();
        fs::write(state_file(&data, &info_hash, "resume"), b"not ours").unwrap();

        let failed = registry.finish_add_scan(&job, Err(io::Error::other("disk on fire")));
        assert!(failed.is_err());
        assert_eq!(registry.listed(), 0);
        assert_eq!(
            fs::read(state_file(&data, &info_hash, "resume")).unwrap(),
            b"not ours"
        );
    }

    #[test]
    fn a_failed_scan_is_shown_until_a_scan_succeeds() {
        let data = TempDir::new("scan-error");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("scan-error");
        let (info_hash, job) = registry
            .add_torrent(
                &bytes,
                AddOptions {
                    paused: true,
                    sequential: false,
                },
            )
            .unwrap();
        assert!(
            registry
                .finish_scan(&job, Err(io::Error::other("disk on fire")))
                .is_err()
        );
        let detail = registry.detail(&info_hash).unwrap();
        let why = detail
            .get("storage_error")
            .and_then(clove_core::json::Value::as_str)
            .expect("the failure is shown");
        assert!(why.contains("disk on fire"), "{why}");

        let job = registry.begin_verify(&info_hash).unwrap();
        registry.finish_scan(&job, job.run()).expect("scan");
        let detail = registry.detail(&info_hash).unwrap();
        assert!(detail.get("storage_error").is_none());
    }

    #[test]
    fn a_magnet_without_a_usable_tracker_is_refused() {
        let data = TempDir::new("no-tracker");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let hash = "ab".repeat(20);
        for uri in [
            format!("magnet:?xt=urn:btih:{hash}"),
            format!("magnet:?xt=urn:btih:{hash}&tr=http://tracker.example.org/announce"),
        ] {
            assert!(
                matches!(
                    registry.add_magnet(&uri, AddOptions::default()),
                    Err(AddError::NoTracker)
                ),
                "{uri}"
            );
        }
        assert_eq!(registry.listed(), 0);
        assert_eq!(fs::read_dir(&registry.state_dir).unwrap().count(), 0);
    }

    #[test]
    fn a_saved_magnet_without_a_tracker_says_why_and_is_not_fetched() {
        let data = TempDir::new("saved-no-tracker");
        let hash = "cd".repeat(20);
        fs::create_dir_all(data.0.join("state")).unwrap();
        fs::write(
            data.0.join(format!("state/{hash}.magnet")),
            format!("magnet:?xt=urn:btih:{hash}"),
        )
        .unwrap();

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let info_hash = parse_info_hash(&hash).unwrap();
        let why = pending_error(&mut registry, &info_hash).expect("a reason is shown");
        assert!(why.contains("no usable I2P tracker"), "{why}");
        assert_eq!(registry.claim_fetch(&info_hash), None);
        assert!(registry.unclaimed_fetches().is_empty());
    }

    #[test]
    fn magnet_add_options_survive_a_restart_and_the_promotion() {
        let data = TempDir::new("magnet-options");
        let (_, bytes) = fixture("magnet-options");
        let (info_hash, uri) = magnet_for(&bytes);
        let options = AddOptions {
            paused: true,
            sequential: true,
        };
        Registry::<MockDialer>::open(&data.0, Limits::default())
            .unwrap()
            .add_magnet(&uri, options)
            .unwrap();

        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(registry.pending[&info_hash].options, options);
        let generation = registry.claim_fetch(&info_hash).unwrap();
        let job = registry
            .complete_magnet(&info_hash, generation, &bytes)
            .unwrap()
            .unwrap();
        let _ = registry.finish_scan(&job, job.run());
        assert_eq!(states(&mut registry), ["paused"]);
        assert_eq!(sequential_flag(&mut registry, &info_hash), Some(true));
    }

    #[test]
    fn a_saved_magnet_from_before_options_were_kept_loads_with_defaults() {
        let data = TempDir::new("magnet-no-options");
        let (_, bytes) = fixture("magnet-no-options");
        let (info_hash, uri) = magnet_for(&bytes);
        fs::create_dir_all(data.0.join("state")).unwrap();
        fs::write(
            data.0.join(format!("state/{}.magnet", hex(&info_hash))),
            uri,
        )
        .unwrap();

        let registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(registry.pending[&info_hash].options, AddOptions::default());
    }

    #[test]
    fn unreadable_magnet_options_skip_the_magnet_and_are_left_alone() {
        let data = TempDir::new("magnet-bad-options");
        let (info_hash, uri) = magnet_for(&fixture("bad-options").1);
        let hex = hex(&info_hash);
        fs::create_dir_all(data.0.join("state")).unwrap();
        fs::write(data.0.join(format!("state/{hex}.magnet")), &uri).unwrap();
        let options_path = data.0.join(format!("state/{hex}.magnet-options"));
        for bad in [
            b"d6:pausedi1e7:versioni2ee".as_slice(),
            b"d6:pausedi1e5:extrai1e7:versioni1ee",
            b"d6:pausedi7e7:versioni1ee",
            b"d6:pausedi1ee",
            b"li1ee",
            b"d6:pausedi1e7:versioni1e",
        ] {
            fs::write(&options_path, bad).unwrap();
            let registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
            assert!(
                registry.pending_hashes().is_empty(),
                "{}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(fs::read(&options_path).unwrap(), bad);
            assert_eq!(
                fs::read_to_string(data.0.join(format!("state/{hex}.magnet"))).unwrap(),
                uri
            );
        }
        assert_eq!(
            decode_magnet_options(&encode_magnet_options(AddOptions {
                paused: false,
                sequential: true
            })),
            Ok(AddOptions {
                paused: false,
                sequential: true
            })
        );
    }

    fn names(registry: &mut Registry<MockDialer>) -> Vec<String> {
        registry
            .list()
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|item| item.get("name").and_then(clove_core::json::Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn pending_magnets_keep_their_place_in_the_listing() {
        let data = TempDir::new("pending-order");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let before = now_unix_millis();
        let mut magnets: Vec<(Vec<u8>, [u8; 20])> = ["one", "two"]
            .into_iter()
            .map(|name| {
                let (_, bytes) = fixture(name);
                let (info_hash, uri) = magnet_for(&bytes);
                registry
                    .add_magnet(&format!("{uri}&dn={name}"), AddOptions::default())
                    .unwrap();
                (bytes, info_hash)
            })
            .collect();
        magnets.sort_by_key(|(_, info_hash)| std::cmp::Reverse(*info_hash));
        let (_, third) = fixture("third");
        let third_hash = add_and_scan(&mut registry, &third);
        assert!(registry.pending[&magnets[0].1].added >= before);
        registry.pending.get_mut(&magnets[0].1).unwrap().added = 1;
        registry.pending.get_mut(&magnets[1].1).unwrap().added = 2;
        registry.torrents.get_mut(&third_hash).unwrap().added = 3;
        let listed = names(&mut registry);
        let (first, second) = (listed[0].clone(), listed[1].clone());
        assert_eq!(
            registry.list().as_array().unwrap()[0]
                .get("info_hash")
                .and_then(clove_core::json::Value::as_str),
            Some(hex(&magnets[0].1).as_str()),
            "earliest add first, whatever its hash"
        );
        assert_eq!(
            listed[2], "third",
            "a later torrent sorts after earlier magnets"
        );

        let (bytes, info_hash) = &magnets[0];
        let generation = registry.claim_fetch(info_hash).unwrap();
        let job = registry
            .complete_magnet(info_hash, generation, bytes)
            .unwrap()
            .unwrap();
        let _ = registry.finish_scan(&job, job.run());
        assert_eq!(
            registry.torrents[info_hash].added, 1,
            "promotion keeps the add time"
        );
        assert_eq!(names(&mut registry), [first, second, "third".to_owned()]);
    }

    #[test]
    fn a_reloaded_magnet_is_placed_by_when_it_was_saved() {
        let data = TempDir::new("pending-order-reload");
        let mut registry = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        let (_, bytes) = fixture("older");
        let (info_hash, uri) = magnet_for(&bytes);
        registry
            .add_magnet(&format!("{uri}&dn=older"), AddOptions::default())
            .unwrap();
        let (_, newer) = fixture("newer");
        let newer_hash = add_and_scan(&mut registry, &newer);
        let saved = std::time::UNIX_EPOCH + Duration::from_millis(5_000);
        fs::File::options()
            .write(true)
            .open(data.0.join(format!("state/{}.magnet", hex(&info_hash))))
            .unwrap()
            .set_modified(saved)
            .unwrap();
        registry.torrents.get_mut(&newer_hash).unwrap().added = 6_000;
        registry.set_paused(&newer_hash, true).unwrap();
        drop(registry);

        let mut reopened = Registry::<MockDialer>::open(&data.0, Limits::default()).unwrap();
        assert_eq!(reopened.pending[&info_hash].added, 5_000);
        assert_eq!(names(&mut reopened), ["older", "newer"]);
    }
}
