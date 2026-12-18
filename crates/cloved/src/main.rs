mod registry;
mod sandbox;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use clove_core::config::{Config, Defaults, SandboxPolicy, read_config_file};
use clove_core::http::{self, Response};
use clove_core::json::Value;
use clove_core::swarm::{InboundDemux, SwarmConfig};
use i2pnet::DestHash;
use i2pnet::api::{ApiListener, ApiStream};
use i2pnet::sam::{SamConfig, SamListener, SamSession};
use i2pnet::supervisor::ReconnectPolicy;

use crate::registry::{ActionError, AddError, Registry, RemoveError};

const PERSIST_INTERVAL: Duration = Duration::from_secs(30);

const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn random_bytes(buf: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match rustix::rand::getrandom(&mut buf[filled..], rustix::rand::GetRandomFlags::empty()) {
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "getrandom(2) returned no bytes",
                ));
            }
            Ok(n) => filled += n,
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloved: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    check: bool,
    config_path: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I: Iterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut check = false;
    let mut config_path = None;
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-C" | "--check" => check = true,
            "-c" | "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| format!("{arg} needs a path argument"))?;
                config_path = Some(PathBuf::from(path));
            }
            "-h" | "--help" => {
                println!("usage: cloved [-C|--check] [-c <config>]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(Args { check, config_path })
}

fn confine(config: &Config) -> Result<sandbox::Verdict, String> {
    let paths: Vec<(&Path, sandbox::Role)> =
        vec![(config.data_dir.as_path(), sandbox::Role::State)];
    let verdict = sandbox::enter_post_init(&sandbox::Limits {
        paths: &paths,
        connect_tcp: sam_tcp_port(&config.sam_address),
    });
    eprintln!("cloved: sandbox: {}", verdict.line);
    honour_sandbox_policy(config.sandbox, &verdict)?;

    Ok(verdict)
}

fn honour_sandbox_policy(policy: SandboxPolicy, verdict: &sandbox::Verdict) -> Result<(), String> {
    if policy == SandboxPolicy::Require && !verdict.is_complete() {
        return Err(format!(
            "sandbox require is set and the confinement is incomplete — {}. Fix the kernel or \
             the container runtime, or set `sandbox best-effort` in clove.conf to run anyway",
            verdict.line
        ));
    }
    Ok(())
}

fn prepare_data_dir(data_dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("creating data dir {}: {e}", data_dir.display()))?;
    std::fs::set_permissions(data_dir, PermissionsExt::from_mode(0o700)).map_err(|e| {
        format!(
            "could not restrict {} to 0700: {e}; refusing to keep the destination key and API \
             token in a directory this daemon cannot make private",
            data_dir.display()
        )
    })
}

fn lock_instance(data_dir: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;

    let path = data_dir.join("lock");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("opening {}: {e}", path.display()))?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(format!(
            "another cloved is running on this data directory (it holds {}); refusing to \
             start a second one — two daemons over one set of state files corrupt it",
            path.display()
        )),
        Err(e) => Err(format!("locking {}: {e}", path.display())),
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let defaults = Defaults::from_env().map_err(|e| e.to_string())?;
    let from = args
        .config_path
        .clone()
        .unwrap_or_else(|| defaults.config_path());
    let text = read_config_file(&from, args.config_path.is_some())?;
    let config =
        Config::parse(text.as_deref().unwrap_or(""), &defaults).map_err(|e| e.to_string())?;

    if args.check {
        println!("cloved: configuration OK");
        println!(
            "  config     {} {}",
            from.display(),
            if text.is_some() {
                ""
            } else {
                "(absent; using defaults)"
            }
        );
        println!("  data_dir   {}", config.data_dir.display());
        println!("  api_socket {}", config.api_socket.display());
        println!("  sam_address {}", config.sam_address);
        return Ok(());
    }

    prepare_data_dir(&config.data_dir)?;
    let _instance = lock_instance(&config.data_dir)?;
    if let Some(parent) = config.api_socket.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating socket dir {}: {e}", parent.display()))?;
    }
    let token = load_or_create_token(&config.data_dir).map_err(|e| e.to_string())?;
    let identity = Identity::new(&config.data_dir, config.ephemeral);
    identity.check()?;

    let registry = Registry::open(&config.data_dir, registry::Limits::from(&config))
        .map_err(|e| format!("opening registry in {}: {e}", config.data_dir.display()))?;
    eprintln!("cloved: {} torrent(s) loaded", registry.count());

    let listener = ApiListener::bind_unix(&config.api_socket)
        .map_err(|e| format!("binding {}: {e}", config.api_socket.display()))?;
    eprintln!("cloved: listening on {}", config.api_socket.display());

    let verdict = confine(&config)?;

    let daemon = Arc::new(Daemon {
        start: Instant::now(),
        sam_address: config.sam_address.clone(),
        sandbox: verdict.line.clone(),
        token,
        peer_id: build_peer_id().map_err(|e| e.to_string())?,
        registry: Mutex::new(registry),
        torrent_peer_limit: config.torrent_peer_limit,
        router: Mutex::new("connecting"),
    });

    spawn_persist_loop(&daemon)?;

    let pending = lock(&daemon.registry).pending_hashes();
    for info_hash in pending {
        spawn_metadata_fetch(&daemon, info_hash);
    }

    let scans = lock(&daemon.registry).pending_scans();
    for job in scans {
        let job = Arc::new(job);
        let shared = Arc::clone(&daemon);
        let work = Arc::clone(&job);
        let spawned = spawn_named("scan", move || {
            if let Err(e) = run_scan(&shared, &work) {
                eprintln!("cloved: re-verifying after an unclean stop: {e}");
            }
        });
        if let Err(e) = spawned {
            eprintln!(
                "cloved: could not start a verification thread for {}: {e}",
                registry::hex(job.info_hash())
            );
            let _ = lock(&daemon.registry).finish_scan(&job, Err(e));
        }
    }

    spawn_sam_supervisor(&daemon, &config.sam_address, identity);
    serve(&listener, &daemon)
}

fn spawn_named<F, T>(name: &str, f: F) -> std::io::Result<std::thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::Builder::new().name(name.to_owned()).spawn(f)
}

struct Daemon {
    start: Instant,
    sam_address: String,
    sandbox: String,
    token: String,
    peer_id: [u8; 20],
    registry: Mutex<Registry<Arc<SamSession>>>,
    torrent_peer_limit: usize,
    router: Mutex<&'static str>,
}

fn sam_tcp_port(sam_address: &str) -> Option<u16> {
    sam_address
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

struct Identity {
    path: Option<PathBuf>,
}

impl Identity {
    fn new(data_dir: &Path, ephemeral: bool) -> Identity {
        Identity {
            path: (!ephemeral).then(|| data_dir.join("destination.key")),
        }
    }

    fn check(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        match read_private_file(path) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!(
                "{}: {e}. The file has been left as it is; restore its mode to 0600 to keep \
                 this identity, or delete it to start with a new one",
                path.display()
            )),
        }
    }

    fn load(&self) -> Option<String> {
        let path = self.path.as_ref()?;
        let text = match read_private_file(path) {
            Ok(Some(text)) => text,
            Ok(None) => return None,
            Err(e) => {
                eprintln!(
                    "cloved: not using the destination key in {}: {e}; starting with \
                     a new identity",
                    path.display()
                );
                return None;
            }
        };
        let key = text.trim();
        if is_private_key_blob(key) {
            return Some(key.to_owned());
        }
        eprintln!(
            "cloved: {} is not a usable destination key (truncated or corrupt?); \
             starting with a new identity",
            path.display()
        );
        None
    }

    fn remember(&self, key: &str) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        match read_private_file(path) {
            Ok(Some(stored)) if stored.trim() == key => return,
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "cloved: not overwriting the destination key in {}: {e}; this run's \
                     identity will not survive a restart",
                    path.display()
                );
                return;
            }
        }
        match write_private_file(path, key.as_bytes()) {
            Ok(()) => eprintln!("cloved: identity saved to {}", path.display()),
            Err(e) => eprintln!(
                "cloved: could not save the destination key to {}: {e}; this run's \
                 identity will not survive a restart",
                path.display()
            ),
        }
    }
}

const MIN_PRIVATE_KEY_BYTES: usize = 256 + 20;

fn is_private_key_blob(text: &str) -> bool {
    let Some(bytes) = i2pnet::addr::i2p_base64_decode(text) else {
        return false;
    };
    i2pnet::addr::destination_len(&bytes)
        .and_then(|dest| bytes.len().checked_sub(dest))
        .is_some_and(|private| private >= MIN_PRIVATE_KEY_BYTES)
}

fn spawn_sam_supervisor(daemon: &Arc<Daemon>, sam_address: &str, identity: Identity) {
    let Some(port) = sam_tcp_port(sam_address) else {
        eprintln!("cloved: sam_address {sam_address:?} is not host:port; running without a router");
        *lock(&daemon.router) = "unsupported-sam-address";
        return;
    };
    let shared = Arc::clone(daemon);
    let spawned = spawn_named("sam-supervisor", move || {
        let daemon = shared;
        let policy = ReconnectPolicy::default();
        loop {
            let mut failures = 0u32;
            let (session, listener) = loop {
                match connect_session(port, identity.load()) {
                    Ok(pair) => break pair,
                    Err(e) => {
                        if failures == 0 {
                            eprintln!("cloved: waiting for router (SAM at 127.0.0.1:{port}): {e}");
                        }
                        failures = failures.saturating_add(1);
                        *lock(&daemon.router) = "waiting-for-router";
                        let base = policy.base_delay(failures);
                        std::thread::sleep(policy.jittered(base, random_roll()));
                    }
                }
            };
            let dest = session.local_dest();
            let forward_port = listener.local_port();
            eprintln!("cloved: router connected; we are {}", dest.to_b32());
            identity.remember(session.private_key_b64());
            let swarm_config = SwarmConfig {
                max_peers: daemon.torrent_peer_limit,
                ..SwarmConfig::default()
            };
            let demux = InboundDemux::new(swarm_config.max_peers);
            let _accept = match demux.try_run(listener) {
                Ok(handle) => handle,
                Err(e) => {
                    eprintln!("cloved: could not start the inbound accept thread: {e}; retrying");
                    *lock(&daemon.router) = "waiting-for-router";
                    drop(session);
                    std::thread::sleep(policy.jittered(policy.base_delay(1), random_roll()));
                    continue;
                }
            };
            lock(&daemon.registry).attach_network(
                Arc::clone(&session),
                Arc::clone(&demux),
                daemon.peer_id,
                swarm_config,
                session.local_dest_b64().to_owned(),
            );
            *lock(&daemon.router) = "connected";

            let reason = session.wait_until_lost();

            eprintln!("cloved: router lost: {reason}");
            eprintln!("cloved: torrents wait while the session tree rebuilds");
            *lock(&daemon.router) = "waiting-for-router";
            demux.stop();
            let _ = i2pnet::sam::poke_listener(forward_port);
            lock(&daemon.registry).detach_network();
        }
    });
    if let Err(e) = spawned {
        eprintln!(
            "cloved: could not start the router supervisor thread: {e}; running without a router"
        );
        *lock(&daemon.router) = "supervisor-failed";
    }
}

fn connect_session(
    port: u16,
    key: Option<String>,
) -> std::io::Result<(Arc<SamSession>, SamListener)> {
    let session = Arc::new(SamSession::connect(&SamConfig {
        samv3_tcp_port: port,
        nickname: i2pnet::sam::unique_nickname("clove"),
        persistent_key: key,
        ..Default::default()
    })?);
    let listener = SamListener::forward(Arc::clone(&session))?;
    Ok((session, listener))
}

fn spawn_persist_loop(daemon: &Arc<Daemon>) -> Result<(), String> {
    let daemon = Arc::clone(daemon);
    spawn_named("persist", move || {
        loop {
            std::thread::sleep(PERSIST_INTERVAL);
            lock(&daemon.registry).persist_progress();
            recheck_reopened(&daemon);
            retry_magnets(&daemon);
        }
    })
    .map(|_| ())
    .map_err(|e| format!("could not start the persistence thread: {e}"))
}

const FETCH_ROUND_WAIT: Duration = Duration::from_secs(30);

fn spawn_metadata_fetch(daemon: &Arc<Daemon>, info_hash: [u8; 20]) {
    let Some(generation) = lock(&daemon.registry).claim_fetch(&info_hash) else {
        return;
    };
    let shared = Arc::clone(daemon);
    let spawned = spawn_named("metadata-fetch", move || {
        let daemon = shared;
        let mut trackers = MagnetTrackers::default();
        let mut rounds = 0u32;
        loop {
            let Some(context) = lock(&daemon.registry).fetch_context(&info_hash, generation) else {
                return;
            };
            if let Some(ctx) = context {
                rounds += 1;
                let (bytes, round) = try_fetch_round(&ctx, info_hash, &mut trackers, &unix_now);
                eprintln!(
                    "cloved: magnet {} round {rounds}: {}",
                    registry::hex(&info_hash),
                    round.summary()
                );
                lock(&daemon.registry).note_fetch_round(&info_hash, generation, rounds, &round);
                if let Some(bytes) = bytes {
                    let completed =
                        lock(&daemon.registry).complete_magnet(&info_hash, generation, &bytes);
                    match completed {
                        Ok(Some(job)) => scan_promoted(&daemon, &job),
                        Ok(None) => eprintln!(
                            "cloved: magnet {} was removed during the fetch; metadata discarded",
                            registry::hex(&info_hash)
                        ),
                        Err(e) => eprintln!(
                            "cloved: magnet {} fetched but add failed: {e}",
                            registry::hex(&info_hash)
                        ),
                    }
                    return;
                }
            }
            std::thread::sleep(FETCH_ROUND_WAIT);
        }
    });
    if let Err(e) = spawned {
        eprintln!(
            "cloved: could not start the metadata-fetch thread for {}: {e}",
            registry::hex(&info_hash)
        );
        let round = FetchRound {
            last_error: Some(format!("could not start the fetch thread: {e}")),
            ..FetchRound::default()
        };
        let mut registry = lock(&daemon.registry);
        registry.note_fetch_round(&info_hash, generation, 0, &round);
        registry.release_fetch(&info_hash, generation);
    }
}

fn scan_promoted(daemon: &Daemon, job: &registry::ScanJob) {
    let hash = registry::hex(job.info_hash());
    match run_scan(daemon, job) {
        Ok(_) => eprintln!("cloved: magnet {hash} resolved; torrent added"),
        Err(e) => eprintln!("cloved: magnet {hash} resolved, but checking its data failed: {e}"),
    }
}

fn recheck_reopened(daemon: &Daemon) {
    let jobs = lock(&daemon.registry).take_rechecks();
    for job in jobs {
        if let Err(e) = run_scan(daemon, &job) {
            eprintln!(
                "cloved: re-verifying {} once its files opened: {e}",
                registry::hex(job.info_hash())
            );
        }
    }
}

fn retry_magnets(daemon: &Arc<Daemon>) {
    let (jobs, fetches) = {
        let mut registry = lock(&daemon.registry);
        (registry.retry_promotions(), registry.unclaimed_fetches())
    };
    for job in jobs {
        scan_promoted(daemon, &job);
    }
    for info_hash in fetches {
        spawn_metadata_fetch(daemon, info_hash);
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Default)]
pub(crate) struct FetchRound {
    pub(crate) trackers_ok: usize,
    pub(crate) trackers_failed: usize,
    pub(crate) peers_returned: usize,
    pub(crate) peers_tried: usize,
    pub(crate) last_error: Option<String>,
}

impl FetchRound {
    fn fail(&mut self, stage: &str, what: &str, e: &dyn std::fmt::Display) {
        let text = format!("{stage} {}: {e}", clove_core::text::scrub(what));
        eprintln!("cloved: metadata fetch: {text}");
        self.last_error = Some(text);
    }

    fn fail_peer(&mut self, stage: &str, e: &dyn std::fmt::Display) {
        let text = format!("{stage}: {e}");
        eprintln!("cloved: metadata fetch: {text}");
        self.last_error = Some(text);
    }

    fn summary(&self) -> String {
        format!(
            "{} tracker(s) answered, {} failed; {} peer(s) known, {} dialed for metadata",
            self.trackers_ok, self.trackers_failed, self.peers_returned, self.peers_tried
        )
    }
}

#[derive(Default)]
struct MagnetTrackers {
    by_url: std::collections::HashMap<String, MagnetTracker>,
}

#[derive(Default)]
struct MagnetTracker {
    schedule: clove_core::tracker::AnnounceState,
    peers: Vec<DestHash>,
    outcome: Option<Result<(), String>>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn try_fetch_round<D>(
    ctx: &registry::FetchContext<D>,
    info_hash: [u8; 20],
    trackers: &mut MagnetTrackers,
    now: &dyn Fn() -> u64,
) -> (Option<Vec<u8>>, FetchRound)
where
    D: i2pnet::I2pDialer + i2pnet::I2pNamingLookup + Clone + Send + Sync + 'static,
{
    use clove_core::{swarm, tracker};

    let mut round = FetchRound::default();
    let mut peers: Vec<DestHash> = Vec::new();
    let mut standing_error = None;
    for url in &ctx.trackers {
        let state = trackers.by_url.entry(url.clone()).or_default();
        if state.schedule.due(now()) {
            let event = state.schedule.next_event(false);
            let params = tracker::AnnounceParams {
                info_hash,
                peer_id: ctx.peer_id,
                uploaded: 0,
                downloaded: 0,
                left: 1,
                event,
                numwant: swarm::AnnouncerConfig::default().numwant,
                our_dest_b64: &ctx.dest_b64,
            };
            match swarm::contact_tracker(url, &params, &ctx.dialer, &ctx.naming, DIAL_TIMEOUT) {
                Ok(response) => {
                    state.schedule.on_success_with_min(
                        now(),
                        response.interval,
                        response.min_interval,
                        event,
                    );
                    state.peers = distinct(response.peers);
                    state.outcome = Some(Ok(()));
                }
                Err(failed) => {
                    state.schedule.on_failure(now());
                    round.fail(failed.stage.as_str(), url, &failed.error);
                    state.outcome = round.last_error.clone().map(Err);
                }
            }
        }
        match &state.outcome {
            Some(Ok(())) => round.trackers_ok += 1,
            Some(Err(error)) => {
                round.trackers_failed += 1;
                standing_error = standing_error.or_else(|| Some(error.clone()));
            }
            None => {}
        }
        peers.extend_from_slice(&state.peers);
    }
    if round.last_error.is_none() {
        round.last_error = standing_error;
    }

    let peers = distinct(peers);
    round.peers_returned = peers.len();
    if round.trackers_ok > 0 && peers.is_empty() {
        round.last_error =
            Some("trackers answered but returned no peers for this info-hash".to_owned());
    }
    for peer in peers {
        round.peers_tried += 1;
        let stream = match i2pnet::I2pDialer::dial(&ctx.dialer, peer, Duration::from_secs(120)) {
            Ok(stream) => stream,
            Err(e) => {
                round.fail_peer("dialing a peer", &e);
                continue;
            }
        };
        match clove_core::torrent::fetch_metadata(stream, info_hash, ctx.peer_id) {
            Ok(meta) => {
                let bytes = clove_core::magnet::torrent_bytes(&meta.raw_info, &ctx.trackers);
                return (Some(bytes), round);
            }
            Err(e) => round.fail_peer("fetching metadata from a peer", &e),
        }
    }
    (None, round)
}

#[allow(
    clippy::cast_precision_loss,
    reason = "53 bits into an f64 mantissa is exact"
)]
fn random_roll() -> f64 {
    let mut bytes = [0u8; 8];
    if random_bytes(&mut bytes).is_err() {
        return 0.0;
    }
    let mantissa = u64::from_le_bytes(bytes) >> 11;
    mantissa as f64 / (1u64 << 53) as f64
}

fn distinct(mut peers: Vec<DestHash>) -> Vec<DestHash> {
    peers.sort_unstable_by_key(|d| d.0);
    peers.dedup();
    peers
}

fn build_peer_id() -> std::io::Result<[u8; 20]> {
    let mut id = *b"-CV0001-............";
    let mut tail = [0u8; 12];
    random_bytes(&mut tail)
        .map_err(|e| std::io::Error::other(format!("getrandom for the peer id: {e}")))?;
    id[8..].copy_from_slice(&tail);
    Ok(id)
}

const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

const ACCEPT_LOG_INTERVAL: Duration = Duration::from_secs(10);

const API_IO_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_API_HANDLERS: usize = 32;

struct HandlerSlot(Arc<AtomicUsize>);

impl HandlerSlot {
    fn claim(active: &Arc<AtomicUsize>, cap: usize) -> Option<HandlerSlot> {
        let mut now = active.load(Ordering::Relaxed);
        loop {
            if now >= cap {
                return None;
            }
            match active.compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(HandlerSlot(Arc::clone(active))),
                Err(seen) => now = seen,
            }
        }
    }
}

impl Drop for HandlerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve(listener: &ApiListener, daemon: &Arc<Daemon>) -> Result<(), String> {
    let mut last_complaint: Option<Instant> = None;
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        match listener.accept() {
            Ok(stream) => dispatch(stream, daemon, &active, API_IO_TIMEOUT),
            Err(e) if accept_error_is_transient(&e) => {
                if last_complaint.is_none_or(|at| at.elapsed() >= ACCEPT_LOG_INTERVAL) {
                    eprintln!("cloved: accept on the control socket failed: {e}; retrying");
                    last_complaint = Some(Instant::now());
                }
                std::thread::sleep(ACCEPT_RETRY_DELAY);
            }
            Err(e) => return Err(format!("accept failed: {e}")),
        }
    }
}

fn dispatch(
    mut stream: ApiStream,
    daemon: &Arc<Daemon>,
    active: &Arc<AtomicUsize>,
    timeout: Duration,
) {
    if let Err(e) = stream.set_timeouts(Some(timeout)) {
        eprintln!("cloved: could not set a timeout on a control connection: {e}; dropping it");
        return;
    }
    let Some(slot) = HandlerSlot::claim(active, MAX_API_HANDLERS) else {
        let _ = write_response(
            &mut stream,
            &error(
                503,
                "too many API connections open at once; try again in a moment",
            ),
        );
        return;
    };
    let daemon = Arc::clone(daemon);
    let spawned = spawn_named("api-handler", move || {
        let _slot = slot;
        if let Err(e) = handle(stream, &daemon) {
            eprintln!("cloved: connection error: {e}");
        }
    });
    if let Err(e) = spawned {
        eprintln!("cloved: could not start a thread for a control connection: {e}; dropping it");
    }
}

fn accept_error_is_transient(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    match e.kind() {
        std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::WouldBlock => true,
        _ => e.raw_os_error().is_some_and(|code| {
            [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM]
                .iter()
                .any(|errno| errno.raw_os_error() == code)
        }),
    }
}

fn handle(mut stream: ApiStream, daemon: &Arc<Daemon>) -> std::io::Result<()> {
    let request = match http::read_request(&mut stream, MAX_REQUEST_BODY) {
        Ok(request) => request,
        Err(http::Error::BodyTooLarge) => {
            return write_response(
                &mut stream,
                &error(400, "request body exceeds the allowed size"),
            );
        }
        Err(_) => return write_response(&mut stream, &error(400, "malformed request")),
    };

    let ok = is_well_formed_token(&daemon.token)
        && request
            .header("x-clove-token")
            .is_some_and(|got| constant_time_eq(got.as_bytes(), daemon.token.as_bytes()));
    if !ok {
        return write_response(&mut stream, &error(401, "missing or invalid API token"));
    }

    let response = route(&request, daemon);
    write_response(&mut stream, &response)
}

fn route(request: &http::ServerRequest, daemon: &Arc<Daemon>) -> Response {
    let method = request.method.as_str();
    let path = request.path();
    match (method, path) {
        ("GET", "/v1/status") => Response::new(200, "application/json", status_json(daemon)),
        ("GET", "/v1/torrents") => {
            let body = lock(&daemon.registry).list().encode().into_bytes();
            Response::new(200, "application/json", body)
        }
        ("POST", "/v1/torrents") => add_torrent(request, daemon),
        (_, p) if p.starts_with("/v1/torrents/") => {
            torrent_action(method, request, daemon, &p["/v1/torrents/".len()..])
        }
        ("GET", _) => error(404, "no such resource"),
        _ => error(405, "method not allowed"),
    }
}

fn add_torrent(request: &http::ServerRequest, daemon: &Arc<Daemon>) -> Response {
    let query = request.query().unwrap_or("");
    let options = registry::AddOptions {
        paused: query_flag(query, "paused"),
        sequential: query_flag(query, "sequential"),
    };
    if request.body.starts_with(b"magnet:") {
        let uri = String::from_utf8_lossy(&request.body).into_owned();
        let added = lock(&daemon.registry).add_magnet(uri.trim(), options);
        return match added {
            Ok(info_hash) => {
                spawn_metadata_fetch(daemon, info_hash);
                let body = Value::Object(vec![
                    (
                        "info_hash".to_owned(),
                        Value::from(registry::hex(&info_hash)),
                    ),
                    ("state".to_owned(), Value::from("fetching-metadata")),
                ])
                .encode()
                .into_bytes();
                Response::new(201, "application/json", body)
            }
            Err(e @ (AddError::Magnet(_) | AddError::NoTracker)) => error(400, &e.to_string()),
            Err(AddError::Duplicate) => error(409, "torrent already added"),
            Err(e @ AddError::UnloadedState(_)) => error(409, &e.to_string()),
            Err(e) => error(500, &format!("adding magnet: {e}")),
        };
    }
    let added = lock(&daemon.registry).add_torrent(&request.body, options);
    match added {
        Ok((info_hash, job)) => {
            let scanned = job.run();
            if let Err(e) = lock(&daemon.registry).finish_add_scan(&job, scanned) {
                return error(
                    500,
                    &format!("adding torrent: checking its data on disk: {e}"),
                );
            }
            let body = Value::Object(vec![(
                "info_hash".to_owned(),
                Value::from(registry::hex(&info_hash)),
            )])
            .encode()
            .into_bytes();
            Response::new(201, "application/json", body)
        }
        Err(e @ (AddError::Parse(_) | AddError::Magnet(_) | AddError::NoTracker)) => {
            error(400, &e.to_string())
        }
        Err(AddError::Duplicate) => error(409, "torrent already added"),
        Err(e @ (AddError::NameClash(_) | AddError::UnloadedState(_))) => {
            error(409, &e.to_string())
        }
        Err(AddError::Io(e)) => error(500, &format!("adding torrent: {e}")),
    }
}

fn run_scan(daemon: &Daemon, job: &registry::ScanJob) -> Result<u32, ActionError> {
    let scanned = job.run();
    lock(&daemon.registry).finish_scan(job, scanned)
}

fn torrent_action(
    method: &str,
    request: &http::ServerRequest,
    daemon: &Daemon,
    rest: &str,
) -> Response {
    let (reference, action) = match rest.split_once('/') {
        Some((reference, action)) => (reference, Some(action)),
        None => (rest, None),
    };
    let info_hash = match lock(&daemon.registry).resolve(reference) {
        Ok(info_hash) => info_hash,
        Err(e) => return resolve_error(&e),
    };

    if lock(&daemon.registry).is_pending(&info_hash) && !(method == "DELETE" && action.is_none()) {
        return error(
            400,
            "this magnet is still fetching its metadata; until it arrives there is \
             nothing to act on but removing it",
        );
    }

    match (method, action) {
        ("GET", None) => match lock(&daemon.registry).detail(&info_hash) {
            Some(value) => Response::new(200, "application/json", value.encode().into_bytes()),
            None => error(404, "no such torrent"),
        },
        ("DELETE", None) => {
            let delete_data = request.query().is_some_and(query_has_data);
            match lock(&daemon.registry).remove(&info_hash, delete_data) {
                Ok(()) => ok_json(),
                Err(RemoveError::NotFound) => error(404, "no such torrent"),
                Err(e @ RemoveError::Scanning) => error(400, &e.to_string()),
                Err(RemoveError::Io(e)) => error(500, &format!("removing torrent: {e}")),
            }
        }
        ("POST", Some("pause")) => {
            action_result(lock(&daemon.registry).set_paused(&info_hash, true))
        }
        ("POST", Some("resume")) => {
            action_result(lock(&daemon.registry).set_paused(&info_hash, false))
        }
        ("PUT", Some("seed-ratio")) => match parse_ratio_body(&request.body) {
            Some(milli) => action_result(lock(&daemon.registry).set_seed_ratio(&info_hash, milli)),
            None => error(
                400,
                "body must be a ratio like 2 or 1.75, or 0 to follow the daemon's seed_ratio",
            ),
        },
        ("PUT", Some("sequential")) => match parse_bool_body(&request.body) {
            Some(on) => action_result(lock(&daemon.registry).set_sequential(&info_hash, on)),
            None => error(400, "body must be \"true\" or \"false\""),
        },
        ("POST", Some("verify")) => {
            let job = match lock(&daemon.registry).begin_verify(&info_hash) {
                Ok(job) => job,
                Err(e) => return action_error(&e),
            };
            match run_scan(daemon, &job) {
                Ok(verified) => {
                    let body = Value::Object(vec![(
                        "verified".to_owned(),
                        Value::UInt(u64::from(verified)),
                    )])
                    .encode()
                    .into_bytes();
                    Response::new(200, "application/json", body)
                }
                Err(e) => action_error(&e),
            }
        }
        ("PUT", Some("priorities")) => match parse_priorities(&request.body) {
            Some(priorities) => action_result(
                lock(&daemon.registry)
                    .set_priorities(&info_hash, priorities)
                    .map(|_| ()),
            ),
            None => error(
                400,
                "priorities body must be comma-separated values of 0, 1, or 2",
            ),
        },
        _ => error(405, "method not allowed"),
    }
}

fn ok_json() -> Response {
    Response::new(200, "application/json", b"{\"ok\":true}".to_vec())
}

fn action_result(result: Result<(), ActionError>) -> Response {
    match result {
        Ok(()) => ok_json(),
        Err(e) => action_error(&e),
    }
}

fn resolve_error(e: &registry::ResolveError) -> Response {
    match e {
        registry::ResolveError::Malformed => error(
            400,
            &format!(
                "torrent reference must be a full 40-character lowercase-hex info-hash, \
                 or a prefix of at least {} of its characters",
                registry::MIN_PREFIX
            ),
        ),
        registry::ResolveError::NotFound => error(404, "no such torrent"),
        registry::ResolveError::Ambiguous(candidates) => {
            let listed: Vec<Value> = candidates
                .iter()
                .map(|c| {
                    Value::Object(vec![
                        ("info_hash".to_owned(), Value::from(c.info_hash.clone())),
                        ("name".to_owned(), Value::from(c.name.clone())),
                    ])
                })
                .collect();
            let body = Value::Object(vec![
                (
                    "error".to_owned(),
                    Value::from(format!(
                        "that prefix matches {} torrents; use more characters",
                        candidates.len()
                    )),
                ),
                ("candidates".to_owned(), Value::Array(listed)),
            ])
            .encode()
            .into_bytes();
            Response::new(409, "application/json", body)
        }
    }
}

fn action_error(e: &ActionError) -> Response {
    match e {
        ActionError::NotFound => error(404, "no such torrent"),
        ActionError::BadInput(what) => error(400, what),
        ActionError::Io(io) => error(500, &io.to_string()),
    }
}

fn parse_priorities(body: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut out = Vec::new();
    for part in text.trim().split(',') {
        let value: u8 = part.trim().parse().ok()?;
        if value > 2 {
            return None;
        }
        out.push(value);
    }
    Some(out)
}

fn parse_ratio_body(body: &[u8]) -> Option<u64> {
    clove_core::config::parse_seed_ratio(std::str::from_utf8(body).ok()?.trim())
}

fn parse_bool_body(body: &[u8]) -> Option<bool> {
    match std::str::from_utf8(body).ok()?.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn query_flag(query: &str, name: &str) -> bool {
    query.split('&').any(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, "1"));
        key == name && matches!(value, "1" | "true" | "yes")
    })
}

fn query_has_data(query: &str) -> bool {
    query.split('&').any(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, "1"));
        key == "data" && matches!(value, "1" | "true" | "yes")
    })
}

fn status_json(daemon: &Daemon) -> Vec<u8> {
    let (count, totals) = {
        let mut registry = lock(&daemon.registry);
        let count = registry.listed();
        (count, registry.totals())
    };
    Value::Object(vec![
        ("version".to_owned(), Value::from(clove_core::VERSION)),
        (
            "uptime_secs".to_owned(),
            Value::UInt(daemon.start.elapsed().as_secs()),
        ),
        (
            "sam_address".to_owned(),
            Value::from(daemon.sam_address.clone()),
        ),
        (
            "torrents".to_owned(),
            Value::UInt(u64::try_from(count).unwrap_or(u64::MAX)),
        ),
        ("up_rate".to_owned(), Value::UInt(totals.up_rate)),
        ("down_rate".to_owned(), Value::UInt(totals.down_rate)),
        (
            "peers".to_owned(),
            Value::UInt(u64::try_from(totals.peers).unwrap_or(u64::MAX)),
        ),
        (
            "peer_limit".to_owned(),
            Value::UInt(u64::try_from(totals.peer_limit).unwrap_or(u64::MAX)),
        ),
        (
            "router".to_owned(),
            Value::from(lock(&daemon.router).clone()),
        ),
        ("sandbox".to_owned(), Value::from(daemon.sandbox.clone())),
    ])
    .encode()
    .into_bytes()
}

fn error(status: u16, message: &str) -> Response {
    let body = Value::Object(vec![("error".to_owned(), Value::from(message))])
        .encode()
        .into_bytes();
    Response::new(status, "application/json", body)
}

fn write_response(stream: &mut ApiStream, response: &Response) -> std::io::Result<()> {
    stream.write_all(&response.encode())?;
    stream.flush()
}

const TOKEN_HEX_LEN: usize = 64;

fn is_well_formed_token(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_or_create_token(data_dir: &Path) -> std::io::Result<String> {
    let path = data_dir.join("token");
    match read_private_file(&path) {
        Ok(Some(existing)) if is_well_formed_token(existing.trim()) => {
            Ok(existing.trim().to_owned())
        }
        Ok(Some(_)) => {
            eprintln!(
                "cloved: {} is not a well-formed API token (empty or truncated?); \
                 generating a new one",
                path.display()
            );
            write_new_token(&path)
        }
        Ok(None) => write_new_token(&path),
        Err(e) => Err(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", path.display()),
        )),
    }
}

fn write_new_token(path: &Path) -> std::io::Result<String> {
    let mut raw = [0u8; 32];
    random_bytes(&mut raw).map_err(|e| std::io::Error::other(format!("getrandom: {e}")))?;
    let token = registry::hex(&raw);
    write_private_file(path, token.as_bytes())?;
    Ok(token)
}

fn read_private_file(path: &Path) -> std::io::Result<Option<String>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let refused = |what: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, what);

    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(refused("it is a symbolic link".to_owned()));
        }
        Err(e) => return Err(e),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused("it is not a regular file".to_owned()));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(refused(format!(
            "it is owned by uid {}, not by this daemon",
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(refused(format!(
            "its mode is {mode:04o}; a secret must not be readable by anyone else \
             (delete it and a new one will be generated)"
        )));
    }

    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(Some(text))
}

fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let name = path.file_name().map_or_else(
        || std::ffi::OsString::from("clove"),
        std::ffi::OsStr::to_os_string,
    );
    let tmp = path.with_file_name(format!(
        "{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU32, Ordering};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static C: AtomicU32 = AtomicU32::new(0);
            let n = C.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("clove-api-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&p).expect("temp dir");
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn daemon(dir: &TempDir) -> Arc<Daemon> {
        Arc::new(Daemon {
            start: Instant::now(),
            sam_address: "127.0.0.1:7656".to_owned(),
            sandbox: "not applied (test daemon)".to_owned(),
            token: TOKEN.to_owned(),
            peer_id: *b"-CV0001-testtesttes\0",
            registry: Mutex::new(
                Registry::open(&dir.0, registry::Limits::default()).expect("registry"),
            ),
            torrent_peer_limit: clove_core::config::DEFAULT_TORRENT_PEER_LIMIT,
            router: Mutex::new("connecting"),
        })
    }

    fn speak(daemon: &Arc<Daemon>, raw: &[u8]) -> String {
        let (client, server) = UnixStream::pair().expect("socketpair");
        let mut client_w = client.try_clone().expect("clone");
        let body = raw.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = client_w.write_all(&body);
            let _ = client_w.shutdown(std::net::Shutdown::Write);
        });
        handle(ApiStream::from_unix(server), daemon).expect("handle");
        let mut reply = Vec::new();
        let mut client_r = client;
        client_r.read_to_end(&mut reply).expect("read response");
        let _ = writer.join();
        String::from_utf8_lossy(&reply).into_owned()
    }

    fn status_of(reply: &str) -> u16 {
        reply
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("no status line in {reply:?}"))
    }

    fn get(path: &str, token: Option<&str>) -> Vec<u8> {
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(t) = token {
            let _ = write!(req, "x-clove-token: {t}\r\n");
        }
        req.push_str("\r\n");
        req.into_bytes()
    }

    #[test]
    fn every_request_needs_the_token() {
        let dir = TempDir::new("auth");
        let d = daemon(&dir);

        assert_eq!(status_of(&speak(&d, &get("/v1/status", None))), 401);
        let same_len = "f".repeat(TOKEN.len());
        assert_eq!(
            status_of(&speak(&d, &get("/v1/status", Some(&same_len)))),
            401
        );
        assert_eq!(status_of(&speak(&d, &get("/v1/status", Some("x")))), 401);
        assert_eq!(
            status_of(&speak(&d, &get("/v1/status", Some(&TOKEN[..16])))),
            401
        );
        assert_eq!(status_of(&speak(&d, &get("/v1/status", Some(TOKEN)))), 200);
    }

    #[test]
    fn authentication_precedes_routing() {
        let dir = TempDir::new("order");
        let d = daemon(&dir);
        assert_eq!(status_of(&speak(&d, &get("/v1/nope", None))), 401);
        assert_eq!(status_of(&speak(&d, &get("/v1/status", None))), 401);
    }

    #[test]
    fn unknown_paths_and_methods_are_refused_cleanly() {
        let dir = TempDir::new("routes");
        let d = daemon(&dir);
        assert_eq!(status_of(&speak(&d, &get("/", Some(TOKEN)))), 404);
        assert_eq!(status_of(&speak(&d, &get("/v2/status", Some(TOKEN)))), 404);
        let delete_status =
            format!("DELETE /v1/status HTTP/1.1\r\nx-clove-token: {TOKEN}\r\n\r\n").into_bytes();
        assert_eq!(status_of(&speak(&d, &delete_status)), 405);
    }

    #[test]
    fn the_removed_endpoints_are_gone() {
        let dir = TempDir::new("retired");
        let d = daemon(&dir);
        let hash = "a".repeat(40);
        for path in [
            format!("/v1/torrents/{hash}/peers"),
            format!("/v1/torrents/{hash}/announce"),
        ] {
            let raw = format!(
                "POST {path} HTTP/1.1\r\nx-clove-token: {TOKEN}\r\ncontent-length: 0\r\n\r\n"
            )
            .into_bytes();
            let code = status_of(&speak(&d, &raw));
            assert!(code == 404 || code == 405, "{path} answered {code}");
        }
    }

    #[test]
    fn a_traversal_in_the_info_hash_is_not_a_path() {
        let dir = TempDir::new("traversal");
        let d = daemon(&dir);
        for evil in [
            "/v1/torrents/../../../etc/passwd",
            "/v1/torrents/..%2f..%2fetc%2fpasswd",
            "/v1/torrents/....//....//etc/passwd",
            "/v1/torrents/%00",
            "/v1/torrents/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../../verify",
        ] {
            let code = status_of(&speak(&d, &get(evil, Some(TOKEN))));
            assert!(
                code == 404 || code == 400 || code == 405,
                "{evil} answered {code}"
            );
        }
        let leaked: Vec<_> = std::fs::read_dir(dir.0.join("state"))
            .expect("state dir")
            .filter_map(Result::ok)
            .collect();
        assert!(leaked.is_empty(), "a traversal created state files");
    }

    #[test]
    fn a_non_hex_info_hash_is_rejected_not_guessed() {
        let dir = TempDir::new("hex");
        let d = daemon(&dir);
        for bad in [
            "/v1/torrents/zzz",
            "/v1/torrents/zzzz",
            "/v1/torrents/0123456789abcdef0123456789abcdef0123456789",
            "/v1/torrents/0123456789ABCDEF0123456789ABCDEF01234567",
            "/v1/torrents/0123456789abcdef0123456789abcdef0123456 ",
        ] {
            assert_eq!(status_of(&speak(&d, &get(bad, Some(TOKEN)))), 400, "{bad}");
        }
        for absent in [
            "/v1/torrents/0123456789abcdef0123456789abcdef01234567",
            "/v1/torrents/0123456789abcdef0123456789abcdef012345",
            "/v1/torrents/0123",
        ] {
            assert_eq!(
                status_of(&speak(&d, &get(absent, Some(TOKEN)))),
                404,
                "{absent}"
            );
        }
    }

    #[test]
    fn malformed_requests_get_400_not_a_panic() {
        let dir = TempDir::new("malformed");
        let d = daemon(&dir);
        let cases: Vec<Vec<u8>> = vec![
            b"\r\n\r\n".to_vec(),
            b"GET\r\n\r\n".to_vec(),
            b"GET /v1/status\r\n\r\n".to_vec(),
            b"GET /v1/status HTTP/9.9\r\n\r\n".to_vec(),
            b"GET /v1/status FTP/1.1\r\n\r\n".to_vec(),
            b"\x00\x01\x02\x03\r\n\r\n".to_vec(),
            b"GET /v1/status HTTP/1.1\r\nnonsense\r\n\r\n".to_vec(),
            b"GET /v1/\xff\xfe HTTP/1.1\r\n\r\n".to_vec(),
            b"GET /v1/status HTTP/1.1\r\n".to_vec(),
        ];
        for raw in cases {
            let code = status_of(&speak(&d, &raw));
            assert!(
                code == 400 || code == 401,
                "{:?} answered {code}",
                String::from_utf8_lossy(&raw)
            );
        }
    }

    #[test]
    fn an_oversized_body_is_refused_on_the_declared_length() {
        let dir = TempDir::new("oversize");
        let d = daemon(&dir);
        let raw = format!(
            "POST /v1/torrents HTTP/1.1\r\nx-clove-token: {TOKEN}\r\nContent-Length: 1073741824\r\n\r\n"
        );
        let reply = speak(&d, raw.as_bytes());
        assert_eq!(status_of(&reply), 400);
        assert!(
            reply.contains("exceeds the allowed size"),
            "an oversized body was refused for some other reason: {reply}"
        );
    }

    #[test]
    fn a_body_at_exactly_the_limit_is_read_and_judged_on_its_merits() {
        let dir = TempDir::new("limit");
        let d = daemon(&dir);
        let mut raw = format!(
            "POST /v1/torrents HTTP/1.1\r\nx-clove-token: {TOKEN}\r\nContent-Length: {MAX_REQUEST_BODY}\r\n\r\n"
        )
        .into_bytes();
        raw.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BODY));
        let reply = speak(&d, &raw);
        assert_eq!(status_of(&reply), 400);
        assert!(
            !reply.contains("exceeds the allowed size"),
            "a body at the limit was refused for its size: {reply}"
        );
    }

    #[test]
    fn a_body_shorter_than_declared_ends_at_eof() {
        let dir = TempDir::new("short-body");
        let d = daemon(&dir);
        let raw = format!(
            "POST /v1/torrents HTTP/1.1\r\nx-clove-token: {TOKEN}\r\nContent-Length: 4096\r\n\r\nabc"
        );
        let code = status_of(&speak(&d, raw.as_bytes()));
        assert!(code == 400, "truncated body answered {code}");
    }

    fn post(d: &Arc<Daemon>, target: &str, body: &[u8]) -> String {
        let mut raw = format!(
            "POST {target} HTTP/1.1\r\nx-clove-token: {TOKEN}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        speak(d, &raw)
    }

    fn small_torrent(name: &str) -> Vec<u8> {
        use clove_core::bencode::{self, Value as Ben};
        use sha1::{Digest, Sha1};
        use std::collections::BTreeMap;

        let content = b"clove api test content";
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), Ben::Bytes(name.as_bytes().to_vec()));
        info.insert(b"piece length".to_vec(), Ben::Int(16 * 1024));
        info.insert(
            b"pieces".to_vec(),
            Ben::Bytes(Sha1::digest(content).to_vec()),
        );
        info.insert(
            b"length".to_vec(),
            Ben::Int(i64::try_from(content.len()).expect("fits")),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), Ben::Dict(info));
        bencode::encode(&Ben::Dict(root))
    }

    #[test]
    fn status_counts_every_listed_entry_including_pending_magnets() {
        let dir = TempDir::new("status-count");
        let d = daemon(&dir);
        let magnet = format!(
            "magnet:?xt=urn:btih:{}&tr=http://tracker.i2p/announce",
            "ab".repeat(20)
        );
        assert_eq!(status_of(&post(&d, "/v1/torrents", magnet.as_bytes())), 201);
        let status = speak(&d, &get("/v1/status", Some(TOKEN)));
        assert!(status.contains("\"torrents\":1,"), "{status}");
    }

    #[test]
    fn a_magnet_without_a_usable_tracker_is_a_bad_request() {
        let dir = TempDir::new("magnet-no-tracker");
        let d = daemon(&dir);
        let magnet = format!("magnet:?xt=urn:btih:{}", "ab".repeat(20));
        let reply = post(&d, "/v1/torrents", magnet.as_bytes());
        assert_eq!(status_of(&reply), 400, "{reply}");
        assert!(reply.contains("no usable I2P tracker"), "{reply}");
        assert_eq!(lock(&d.registry).listed(), 0);
    }

    #[test]
    fn a_magnet_keeps_the_add_options_it_was_given() {
        let dir = TempDir::new("magnet-options");
        let d = daemon(&dir);
        let magnet = format!(
            "magnet:?xt=urn:btih:{}&tr=http://tracker.i2p/announce",
            "ab".repeat(20)
        );
        let reply = post(&d, "/v1/torrents?paused=1&sequential=1", magnet.as_bytes());
        assert_eq!(status_of(&reply), 201, "{reply}");
        let saved = std::fs::read(
            dir.0
                .join(format!("state/{}.magnet-options", "ab".repeat(20))),
        )
        .expect("options saved");
        assert_eq!(saved, b"d6:pausedi1e10:sequentiali1e7:versioni1ee");
    }

    #[test]
    fn an_add_whose_data_cannot_be_checked_fails_and_lists_nothing() {
        let dir = TempDir::new("add-unscannable");
        let d = daemon(&dir);
        let blocked = dir.0.join("downloads/unscannable/inside");
        std::fs::create_dir_all(&blocked).expect("block the file path");
        let reply = post(&d, "/v1/torrents", &small_torrent("unscannable"));
        assert_eq!(status_of(&reply), 500, "{reply}");
        assert!(reply.contains("checking its data on disk"), "{reply}");
        assert_eq!(lock(&d.registry).listed(), 0);

        std::fs::remove_dir_all(dir.0.join("downloads/unscannable")).expect("unblock");
        let reply = post(&d, "/v1/torrents", &small_torrent("unscannable"));
        assert_eq!(
            status_of(&reply),
            201,
            "the same add works once fixed: {reply}"
        );
    }

    #[test]
    fn garbage_bodies_do_not_become_torrents() {
        let dir = TempDir::new("garbage-add");
        let d = daemon(&dir);
        for body in [
            b"not a torrent".as_slice(),
            b"d".as_slice(),
            b"magnet:?xt=urn:btih:nothex".as_slice(),
            b"magnet:".as_slice(),
            &[0xFF; 64],
        ] {
            let mut raw = format!(
                "POST /v1/torrents HTTP/1.1\r\nx-clove-token: {TOKEN}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(body);
            assert_eq!(status_of(&speak(&d, &raw)), 400);
        }
        assert_eq!(lock(&d.registry).count(), 0, "garbage was accepted");
    }

    #[test]
    fn constant_time_eq_is_an_equality() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abc", b""));
        assert!(!constant_time_eq(b"xbc", b"abc"));
        assert!(!constant_time_eq(b"abx", b"abc"));
    }

    #[test]
    fn argument_parsing() {
        let args = |v: &[&str]| parse_args_from(v.iter().map(|s| (*s).to_owned()));
        assert!(args(&[]).expect("empty").config_path.is_none());
        assert!(args(&["-C"]).expect("-C").check);
        assert!(args(&["--check"]).expect("--check").check);
        assert_eq!(
            args(&["-c", "/etc/clove.conf"])
                .expect("-c")
                .config_path
                .as_deref(),
            Some(Path::new("/etc/clove.conf"))
        );
        assert!(args(&["-c"]).is_err());
        assert!(args(&["--config"]).is_err());
        assert!(args(&["--nope"]).is_err());
        assert!(args(&["-C", "--nope"]).is_err());
        assert_eq!(
            args(&["-c", "-C"]).expect("-c -C").config_path.as_deref(),
            Some(Path::new("-C"))
        );
    }

    #[test]
    fn priority_bodies() {
        assert_eq!(parse_priorities(b"1,0,2"), Some(vec![1, 0, 2]));
        assert_eq!(parse_priorities(b" 1 , 0 "), Some(vec![1, 0]));
        assert_eq!(parse_priorities(b"1"), Some(vec![1]));
        assert_eq!(parse_priorities(b"3"), None);
        assert_eq!(parse_priorities(b"-1"), None);
        assert_eq!(parse_priorities(b"1,,2"), None);
        assert_eq!(parse_priorities(b""), None);
        assert_eq!(parse_priorities(b"1,2,x"), None);
        assert_eq!(parse_priorities(&[0xFF, 0xFE]), None);
        assert_eq!(parse_priorities(b"256"), None);
    }

    #[test]
    fn the_api_answers_while_a_torrent_is_being_scanned() {
        use clove_core::bencode::{self, Value as Ben};
        use sha1::{Digest, Sha1};
        use std::collections::BTreeMap;

        let dir = TempDir::new("scan-lock");
        let d = daemon(&dir);

        let content: Vec<u8> = (0..(64 * 16 * 1024u32))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let pieces: Vec<u8> = content
            .chunks(16 * 1024)
            .flat_map(|c| <[u8; 20]>::from(Sha1::digest(c)))
            .collect();
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), Ben::Bytes(b"scan-lock".to_vec()));
        info.insert(b"piece length".to_vec(), Ben::Int(16 * 1024));
        info.insert(b"pieces".to_vec(), Ben::Bytes(pieces));
        info.insert(
            b"length".to_vec(),
            Ben::Int(i64::try_from(content.len()).expect("fits")),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), Ben::Dict(info));
        let bytes = bencode::encode(&Ben::Dict(root));

        let paused = registry::AddOptions {
            paused: true,
            sequential: false,
        };
        let (info_hash, job) = lock(&d.registry).add_torrent(&bytes, paused).expect("add");
        let downloads = dir.0.join("downloads/scan-lock");
        std::fs::write(&downloads, &content).expect("write the data");
        let published = run_scan(&d, &job).expect("first scan");
        assert_eq!(published, 64, "the data on disk should have verified");

        let job = lock(&d.registry)
            .begin_verify(&info_hash)
            .expect("begin verify");
        let watcher = {
            let d = Arc::clone(&d);
            std::thread::spawn(move || {
                let mut answered = 0;
                for _ in 0..20 {
                    let _ = lock(&d.registry).count();
                    answered += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
                answered
            })
        };
        let scanned = job.run();
        assert_eq!(watcher.join().expect("watcher"), 20);
        let verified = lock(&d.registry)
            .finish_scan(&job, scanned)
            .expect("finish");
        assert_eq!(verified, 64);

        let job = lock(&d.registry).begin_verify(&info_hash).expect("begin");
        let listing = lock(&d.registry).list().encode();
        assert!(
            listing.contains("verifying"),
            "a torrent being scanned should say so: {listing}"
        );
        assert!(matches!(
            lock(&d.registry).begin_verify(&info_hash),
            Err(ActionError::BadInput(_))
        ));
        let scanned = job.run();
        let _ = lock(&d.registry).finish_scan(&job, scanned);
    }

    struct FakeTracker {
        requests: std::sync::mpsc::Receiver<String>,
        failing: Arc<std::sync::atomic::AtomicBool>,
    }

    impl FakeTracker {
        fn spawn(net: &i2pnet::mock::MockNet, body: Vec<u8>) -> FakeTracker {
            let endpoint = net.endpoint();
            net.register_name("tracker.i2p", endpoint.dest());
            let (report, requests) = std::sync::mpsc::sync_channel(16);
            let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fail = Arc::clone(&failing);
            std::thread::spawn(move || {
                while let Ok((mut stream, _from)) = endpoint.accept() {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).map(|n| n == 0).unwrap_or(true) {
                            break;
                        }
                        head.push(byte[0]);
                    }
                    let line = String::from_utf8_lossy(&head)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let _ = report.send(line);
                    let response = if fail.load(Ordering::SeqCst) {
                        Response::new(503, "text/plain", b"busy".to_vec())
                    } else {
                        Response::new(200, "text/plain", body.clone())
                    };
                    let _ = std::io::Write::write_all(&mut stream, &response.encode());
                }
            });
            FakeTracker { requests, failing }
        }

        fn announces_since_last_look(&self) -> Vec<String> {
            self.requests.try_iter().collect()
        }
    }

    fn tracker_body(interval: &str, peer: DestHash) -> Vec<u8> {
        let mut body = format!("d{interval}5:peers32:").into_bytes();
        body.extend_from_slice(&peer.0);
        body.push(b'e');
        body
    }

    fn magnet_context(
        net: &i2pnet::mock::MockNet,
    ) -> registry::FetchContext<i2pnet::mock::MockDialer> {
        let dialer = net.endpoint().dialer();
        registry::FetchContext {
            trackers: vec!["http://tracker.i2p/announce".to_owned()],
            naming: i2pnet::naming::NamingCache::new(dialer.clone()),
            dialer,
            peer_id: *b"-CV0001-magnetmagnet",
            dest_b64: "magnet-b64".to_owned(),
        }
    }

    const INFO_HASH: [u8; 20] = [0x5a; 20];
    const START: u64 = 1_000_000;

    #[test]
    fn a_magnet_tracker_is_not_asked_again_before_its_interval_but_its_peers_are() {
        let net = i2pnet::mock::MockNet::new();
        let tracker = FakeTracker::spawn(&net, tracker_body("8:intervali1800e", DestHash([7; 32])));
        let ctx = magnet_context(&net);
        let mut trackers = MagnetTrackers::default();
        let clock = std::cell::Cell::new(START);
        let now = || clock.get();

        let (_, first) = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        let sent = tracker.announces_since_last_look();
        assert_eq!(sent.len(), 1, "first round announces: {sent:?}");
        assert!(sent[0].contains("&event=started"), "{}", sent[0]);
        assert_eq!((first.trackers_ok, first.peers_tried), (1, 1));

        clock.set(START + 31);
        let (_, second) = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look(), Vec::<String>::new());
        assert_eq!(second.trackers_ok, 1, "the last answer still stands");
        assert_eq!(second.peers_returned, 1, "the peer stays known");
        assert_eq!(second.peers_tried, 1, "the known peer is dialed again");

        clock.set(START + 1799);
        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look(), Vec::<String>::new());

        clock.set(START + 1800);
        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        let sent = tracker.announces_since_last_look();
        assert_eq!(
            sent.len(),
            1,
            "due again once the interval has passed: {sent:?}"
        );
        assert!(!sent[0].contains("event="), "{}", sent[0]);
    }

    #[test]
    fn a_magnet_tracker_min_interval_outweighs_a_shorter_interval() {
        let net = i2pnet::mock::MockNet::new();
        let tracker = FakeTracker::spawn(
            &net,
            tracker_body("8:intervali60e12:min intervali900e", DestHash([7; 32])),
        );
        let ctx = magnet_context(&net);
        let mut trackers = MagnetTrackers::default();
        let clock = std::cell::Cell::new(START);
        let now = || clock.get();

        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look().len(), 1);
        clock.set(START + 899);
        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look(), Vec::<String>::new());
        clock.set(START + 900);
        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look().len(), 1);
    }

    #[test]
    fn a_failed_magnet_announce_backs_off_and_keeps_started_pending() {
        let net = i2pnet::mock::MockNet::new();
        let tracker = FakeTracker::spawn(&net, tracker_body("8:intervali1800e", DestHash([7; 32])));
        tracker.failing.store(true, Ordering::SeqCst);
        let ctx = magnet_context(&net);
        let mut trackers = MagnetTrackers::default();
        let clock = std::cell::Cell::new(START);
        let now = || clock.get();

        let (_, failed) = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        let sent = tracker.announces_since_last_look();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("&event=started"), "{}", sent[0]);
        assert_eq!((failed.trackers_ok, failed.trackers_failed), (0, 1));

        clock.set(START + 29);
        let (_, waiting) = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        assert_eq!(tracker.announces_since_last_look(), Vec::<String>::new());
        assert_eq!(waiting.trackers_failed, 1, "the failure still stands");
        assert!(
            waiting
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("tracker.i2p")),
            "a round in backoff still says why: {:?}",
            waiting.last_error
        );

        tracker.failing.store(false, Ordering::SeqCst);
        clock.set(START + 30);
        let (_, answered) = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        let sent = tracker.announces_since_last_look();
        assert_eq!(sent.len(), 1, "retried once the backoff ran out: {sent:?}");
        assert!(
            sent[0].contains("&event=started"),
            "the tracker has not yet heard started: {}",
            sent[0]
        );
        assert_eq!((answered.trackers_ok, answered.trackers_failed), (1, 0));

        clock.set(START + 1830);
        let _ = try_fetch_round(&ctx, INFO_HASH, &mut trackers, &now);
        let sent = tracker.announces_since_last_look();
        assert_eq!(sent.len(), 1);
        assert!(
            !sent[0].contains("event="),
            "started is sent once: {}",
            sent[0]
        );
    }

    #[test]
    fn peer_lists_are_deduplicated_however_they_arrive() {
        let a = DestHash([1; 32]);
        let b = DestHash([2; 32]);
        let c = DestHash([3; 32]);
        let got = distinct(vec![a, b, a, c, b, a]);
        assert_eq!(got.len(), 3);
        for want in [a, b, c] {
            assert!(got.contains(&want));
        }
        assert!(distinct(Vec::new()).is_empty());
        assert_eq!(distinct(vec![a, a, a]).len(), 1);
    }

    #[test]
    fn the_jitter_roll_is_in_range_and_moves() {
        let rolls: Vec<f64> = (0..64).map(|_| random_roll()).collect();
        for roll in &rolls {
            assert!(
                (0.0..1.0).contains(roll),
                "{roll} is outside the [0,1) a jitter roll must be in"
            );
        }
        assert!(
            rolls
                .windows(2)
                .any(|pair| pair[0].to_bits() != pair[1].to_bits()),
            "every roll was identical"
        );
        let policy = ReconnectPolicy::default();
        let base = policy.base_delay(5);
        assert!(policy.jittered(base, 1.0) < base);
    }

    #[test]
    fn random_bytes_fills_the_whole_buffer() {
        let mut a = [0u8; 1024];
        random_bytes(&mut a).expect("randomness");
        let mut b = [0u8; 1024];
        random_bytes(&mut b).expect("randomness");
        assert_ne!(a, b, "two draws were identical");
        assert!(
            a[a.len() - 64..].iter().any(|&x| x != 0),
            "the tail of the buffer was never written"
        );
        random_bytes(&mut []).expect("an empty request");
    }

    #[test]
    fn the_peer_id_is_random_and_labelled() {
        let a = build_peer_id().expect("peer id");
        let b = build_peer_id().expect("peer id");
        assert!(a.starts_with(b"-CV0001-"), "Q7 prefix missing");
        assert_ne!(
            a, b,
            "two peer ids were identical: the random tail is not random"
        );
        assert_ne!(a, *b"-CV0001-............");
    }

    #[test]
    fn boolean_bodies_are_strict() {
        assert_eq!(parse_bool_body(b"true"), Some(true));
        assert_eq!(parse_bool_body(b"false"), Some(false));
        assert_eq!(parse_bool_body(b" true\n"), Some(true));
        assert_eq!(parse_bool_body(b"True"), None);
        assert_eq!(parse_bool_body(b"1"), None);
        assert_eq!(parse_bool_body(b"yes"), None);
        assert_eq!(parse_bool_body(b""), None);
        assert_eq!(parse_bool_body(&[0xFF]), None);
    }

    #[test]
    fn data_query_flag() {
        assert!(query_has_data("data=1"));
        assert!(query_has_data("data"));
        assert!(query_has_data("data=true"));
        assert!(query_has_data("foo=1&data=yes"));
        assert!(!query_has_data(""));
        assert!(!query_has_data("data=0"));
        assert!(!query_has_data("data=maybe"));
        assert!(!query_has_data("metadata=1"));
        assert!(!query_has_data("data_files=1"));
    }

    #[test]
    fn sam_port_extraction() {
        assert_eq!(sam_tcp_port("127.0.0.1:7656"), Some(7656));
        assert_eq!(sam_tcp_port("localhost:7656"), Some(7656));
        assert_eq!(sam_tcp_port("/run/i2pd/sam.sock"), None);
        assert_eq!(sam_tcp_port("127.0.0.1"), None);
        assert_eq!(sam_tcp_port("127.0.0.1:notaport"), None);
        assert_eq!(sam_tcp_port("127.0.0.1:99999"), None);
    }

    #[test]
    fn an_empty_token_authenticates_nobody() {
        let dir = TempDir::new("empty-token");
        let d = Arc::new(Daemon {
            start: Instant::now(),
            sam_address: "127.0.0.1:7656".to_owned(),
            sandbox: "not applied (test daemon)".to_owned(),
            token: String::new(),
            peer_id: *b"-CV0001-testtesttes\0",
            registry: Mutex::new(
                Registry::open(&dir.0, registry::Limits::default()).expect("registry"),
            ),
            torrent_peer_limit: clove_core::config::DEFAULT_TORRENT_PEER_LIMIT,
            router: Mutex::new("connecting"),
        });
        for header in [Some(""), Some(" "), None, Some(TOKEN)] {
            assert_eq!(
                status_of(&speak(&d, &get("/v1/status", header))),
                401,
                "token {header:?} was accepted against an empty expected token"
            );
        }
    }

    fn write_secret_fixture(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, contents).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    #[test]
    fn a_malformed_token_file_is_replaced_not_trusted() {
        use std::os::unix::fs::PermissionsExt;
        for (what, contents) in [
            ("empty", ""),
            ("whitespace", "\n\n  \t"),
            ("truncated", "0123456789abcdef"),
            ("not hex", &"z".repeat(TOKEN_HEX_LEN)),
            ("too long", &"a".repeat(TOKEN_HEX_LEN + 1)),
        ] {
            let dir = TempDir::new(&format!("bad-token-{what}"));
            let path = dir.0.join("token");
            write_secret_fixture(&path, contents);
            let token = load_or_create_token(&dir.0).expect("load");
            assert!(
                is_well_formed_token(&token),
                "{what}: got {token:?} back as a token"
            );
            assert_eq!(
                std::fs::read_to_string(&path).expect("re-read").trim(),
                token,
                "{what}: the new token was not persisted"
            );
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{what}: replacement token is not private");
            let strays: Vec<_> = std::fs::read_dir(&dir.0)
                .expect("read dir")
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
                .collect();
            assert!(strays.is_empty(), "{what}: left a temp file behind");
        }
    }

    #[test]
    fn a_well_formed_token_file_is_left_alone() {
        let dir = TempDir::new("good-token");
        let path = dir.0.join("token");
        write_secret_fixture(&path, &format!("{TOKEN}\n"));
        assert_eq!(
            load_or_create_token(&dir.0).expect("load"),
            TOKEN,
            "a valid token was rotated"
        );
    }

    #[test]
    fn token_shape_check() {
        assert!(is_well_formed_token(&"a".repeat(TOKEN_HEX_LEN)));
        assert!(is_well_formed_token(&"F".repeat(TOKEN_HEX_LEN)));
        assert!(!is_well_formed_token(""));
        assert!(!is_well_formed_token(&"a".repeat(TOKEN_HEX_LEN - 1)));
        assert!(!is_well_formed_token(&"a".repeat(TOKEN_HEX_LEN + 1)));
        assert!(!is_well_formed_token(&"g".repeat(TOKEN_HEX_LEN)));
        let mut nearly = "a".repeat(TOKEN_HEX_LEN - 1);
        nearly.push('-');
        assert!(!is_well_formed_token(&nearly));
    }

    #[test]
    fn sandbox_require_refuses_an_incomplete_confinement() {
        let verdict = |landlock, seccomp| sandbox::Verdict {
            line: "sandbox: whatever happened".to_owned(),
            landlock,
            seccomp,
        };

        assert!(honour_sandbox_policy(SandboxPolicy::Require, &verdict(true, true)).is_ok());

        for (landlock, seccomp) in [(false, true), (true, false), (false, false)] {
            let e = honour_sandbox_policy(SandboxPolicy::Require, &verdict(landlock, seccomp))
                .expect_err("require accepted an incomplete sandbox");
            assert!(
                e.contains("sandbox require"),
                "the error does not name the setting that caused it: {e}"
            );
            assert!(
                e.contains("best-effort"),
                "the error does not say how to run anyway: {e}"
            );
        }

        for (landlock, seccomp) in [(true, true), (false, true), (true, false), (false, false)] {
            assert!(
                honour_sandbox_policy(SandboxPolicy::BestEffort, &verdict(landlock, seccomp))
                    .is_ok(),
                "best-effort refused to start"
            );
        }
    }

    #[test]
    fn the_status_reports_the_sandbox_verdict() {
        let dir = TempDir::new("sandbox-status");
        let d = daemon(&dir);
        let body = String::from_utf8(status_json(&d)).expect("utf-8");
        assert!(
            body.contains("\"sandbox\""),
            "status does not carry the sandbox verdict: {body}"
        );
        assert!(
            body.contains("test daemon"),
            "status does not carry this daemon's own verdict: {body}"
        );
    }

    fn key_blob_b64() -> String {
        let mut blob = vec![0x42u8; 384];
        blob.push(0x05);
        blob.extend_from_slice(&4u16.to_be_bytes());
        blob.extend_from_slice(&[0x00, 0x07, 0x00, 0x00]);
        blob.extend(std::iter::repeat_n(0xAAu8, 288));
        i2pnet::addr::i2p_base64_encode(&blob)
    }

    #[test]
    fn an_identity_survives_a_restart() {
        let dir = TempDir::new("identity");
        let key = key_blob_b64();

        let identity = Identity::new(&dir.0, false);
        assert_eq!(identity.load(), None);
        identity.remember(&key);

        assert_eq!(Identity::new(&dir.0, false).load().as_deref(), Some(&*key));
    }

    #[test]
    fn the_destination_key_is_private_and_written_atomically() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("identity-mode");
        Identity::new(&dir.0, false).remember(&key_blob_b64());

        let path = dir.0.join("destination.key");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the destination key is readable by other users"
        );
        let strays: Vec<_> = std::fs::read_dir(&dir.0)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(strays.is_empty(), "left a temp file behind");
    }

    #[test]
    fn ephemeral_neither_reads_nor_writes_a_key() {
        let dir = TempDir::new("identity-ephemeral");
        std::fs::write(dir.0.join("destination.key"), key_blob_b64()).expect("write");

        let identity = Identity::new(&dir.0, true);
        assert_eq!(
            identity.load(),
            None,
            "ephemeral must not reuse an identity"
        );
        identity.remember(&key_blob_b64());
        assert_eq!(
            std::fs::read_dir(&dir.0).expect("read dir").count(),
            1,
            "ephemeral wrote something"
        );
    }

    #[test]
    fn a_corrupt_key_file_is_refused_rather_than_sent_to_the_router() {
        let full = key_blob_b64();
        for (what, contents) in [
            ("empty", String::new()),
            ("whitespace", "\n \t".to_owned()),
            ("not base64", "!!!not a key!!!".to_owned()),
            ("truncated mid-blob", full[..40].to_owned()),
            (
                "the public destination only",
                i2pnet::addr::i2p_base64_encode(
                    &i2pnet::addr::i2p_base64_decode(&full).expect("decode")[..391],
                ),
            ),
        ] {
            let dir = TempDir::new(&format!("identity-bad-{}", what.replace(' ', "-")));
            write_secret_fixture(&dir.0.join("destination.key"), &contents);
            assert_eq!(
                Identity::new(&dir.0, false).load(),
                None,
                "{what}: a key that cannot work was handed to the router"
            );
        }
        let dir = TempDir::new("identity-good");
        write_secret_fixture(&dir.0.join("destination.key"), &full);
        assert_eq!(Identity::new(&dir.0, false).load().as_deref(), Some(&*full));
    }

    #[test]
    fn a_world_readable_secret_is_refused_rather_than_used() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o644, 0o640, 0o604, 0o666] {
            let dir = TempDir::new(&format!("loose-token-{mode:o}"));
            let path = dir.0.join("token");
            std::fs::write(&path, TOKEN).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let err =
                load_or_create_token(&dir.0).expect_err(&format!("a {mode:o} token was accepted"));
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            assert_eq!(
                std::fs::read_to_string(&path).expect("re-read").trim(),
                TOKEN,
                "the exposed token was replaced instead of reported"
            );

            let dir = TempDir::new(&format!("loose-key-{mode:o}"));
            let key = dir.0.join("destination.key");
            std::fs::write(&key, key_blob_b64()).expect("write");
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(
                Identity::new(&dir.0, false).load(),
                None,
                "a {mode:o} destination key was sent to the router"
            );
        }
    }

    #[test]
    fn a_symlinked_secret_is_refused() {
        let dir = TempDir::new("linked-token");
        let elsewhere = dir.0.join("elsewhere");
        std::fs::write(&elsewhere, TOKEN).expect("write");
        std::os::unix::fs::symlink(&elsewhere, dir.0.join("token")).expect("symlink");
        let err = load_or_create_token(&dir.0).expect_err("a symlinked token was followed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn a_refused_destination_key_survives_load_and_remember() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("identity-refused");
        let path = dir.0.join("destination.key");
        let original = key_blob_b64();
        std::fs::write(&path, &original).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        let identity = Identity::new(&dir.0, false);
        let err = identity
            .check()
            .expect_err("a world-readable key passed the startup check");
        assert!(
            err.contains("destination.key") && err.contains("0600"),
            "the refusal does not say which file or what to do: {err}"
        );

        assert_eq!(identity.load(), None, "a 0644 key was used");
        let mut other = i2pnet::addr::i2p_base64_decode(&original).expect("decode");
        other[0] ^= 0xFF;
        identity.remember(&i2pnet::addr::i2p_base64_encode(&other));

        assert_eq!(
            std::fs::read_to_string(&path).expect("re-read"),
            original,
            "the refused key was overwritten"
        );
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the refused key's mode was changed");
        assert_eq!(
            std::fs::read_dir(&dir.0).expect("read dir").count(),
            1,
            "something else was written beside the refused key"
        );

        Identity::new(&dir.0, true)
            .check()
            .expect("ephemeral looked at a key it will never use");
    }

    #[test]
    fn a_destination_with_a_stray_byte_is_not_a_key() {
        let full = key_blob_b64();
        let bytes = i2pnet::addr::i2p_base64_decode(&full).expect("decode");
        let dest = i2pnet::addr::destination_len(&bytes).expect("destination");

        for extra in [1usize, 8, MIN_PRIVATE_KEY_BYTES - 1] {
            let mut truncated = bytes[..dest].to_vec();
            truncated.extend(std::iter::repeat_n(0x41, extra));
            assert!(
                !is_private_key_blob(&i2pnet::addr::i2p_base64_encode(&truncated)),
                "a destination plus {extra} byte(s) was accepted as a key"
            );
        }
        let mut just_enough = bytes[..dest].to_vec();
        just_enough.extend(std::iter::repeat_n(0x41, MIN_PRIVATE_KEY_BYTES));
        assert!(is_private_key_blob(&i2pnet::addr::i2p_base64_encode(
            &just_enough
        )));
        assert!(is_private_key_blob(&full));
    }

    #[test]
    fn a_stored_identity_is_not_rewritten_on_every_reconnect() {
        let dir = TempDir::new("identity-idempotent");
        let identity = Identity::new(&dir.0, false);
        identity.remember(&key_blob_b64());
        let path = dir.0.join("destination.key");
        let first = std::fs::metadata(&path).expect("stat");
        let before = first.modified().expect("mtime");

        identity.remember(&key_blob_b64());
        let after = std::fs::metadata(&path)
            .expect("stat")
            .modified()
            .expect("mtime");
        assert_eq!(before, after, "the key was rewritten with the same value");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read").trim(),
            key_blob_b64()
        );
    }

    #[test]
    fn the_token_file_is_created_once_and_kept_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("token");
        let first = load_or_create_token(&dir.0).expect("create");
        assert_eq!(first.len(), 64, "32 random bytes, hex");
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));

        let mode = std::fs::metadata(dir.0.join("token"))
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "token readable by another local user");

        assert_eq!(load_or_create_token(&dir.0).expect("reuse"), first);
    }

    #[test]
    fn a_silent_client_does_not_hold_a_handler_thread_for_ever() {
        let dir = TempDir::new("silent-client");
        let d = daemon(&dir);
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        let active = Arc::new(AtomicUsize::new(0));

        let started = Instant::now();
        dispatch(
            ApiStream::from_unix(server),
            &d,
            &active,
            Duration::from_millis(200),
        );
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("client timeout");
        let mut reply = Vec::new();
        client
            .read_to_end(&mut reply)
            .expect("the handler never gave up");
        assert_eq!(status_of(&String::from_utf8_lossy(&reply)), 400);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the timeout did not bound the read"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while active.load(Ordering::Acquire) != 0 {
            assert!(
                Instant::now() < deadline,
                "the handler slot was never released"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_connection_past_the_handler_cap_gets_a_503() {
        let dir = TempDir::new("handler-cap");
        let d = daemon(&dir);
        let (mut client, server) = UnixStream::pair().expect("socketpair");
        let active = Arc::new(AtomicUsize::new(MAX_API_HANDLERS));

        dispatch(
            ApiStream::from_unix(server),
            &d,
            &active,
            Duration::from_secs(1),
        );
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).expect("read the refusal");
        let reply = String::from_utf8_lossy(&reply);
        assert_eq!(status_of(&reply), 503, "{reply}");
        assert!(reply.contains("too many"), "{reply}");
        assert_eq!(active.load(Ordering::Acquire), MAX_API_HANDLERS);

        let active = Arc::new(AtomicUsize::new(0));
        let held: Vec<HandlerSlot> = (0..MAX_API_HANDLERS)
            .map(|_| HandlerSlot::claim(&active, MAX_API_HANDLERS).expect("under the cap"))
            .collect();
        assert!(HandlerSlot::claim(&active, MAX_API_HANDLERS).is_none());
        drop(held);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(HandlerSlot::claim(&active, MAX_API_HANDLERS).is_some());
    }

    #[test]
    fn spawn_failures_are_values_not_panics() {
        let handle: std::io::Result<std::thread::JoinHandle<u32>> = spawn_named("shape", || 7);
        assert_eq!(handle.expect("spawn").join().expect("join"), 7);
    }

    #[test]
    fn accept_errors_that_describe_the_moment_are_retried() {
        use rustix::io::Errno;
        for errno in [
            Errno::MFILE,
            Errno::NFILE,
            Errno::CONNABORTED,
            Errno::AGAIN,
            Errno::INTR,
            Errno::NOBUFS,
            Errno::NOMEM,
        ] {
            let e = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(accept_error_is_transient(&e), "{e} should be waited out");
        }
        for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK, Errno::OPNOTSUPP] {
            let e = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(!accept_error_is_transient(&e), "{e} should end the daemon");
        }
        assert!(!accept_error_is_transient(&std::io::Error::other(
            "not from the kernel"
        )));
    }

    #[test]
    fn the_data_directory_is_private_from_creation_at_every_level() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("data-dir-mode");
        let data = dir.0.join("a").join("b").join("clove");
        prepare_data_dir(&data).expect("create");
        for level in [&data, &dir.0.join("a").join("b"), &dir.0.join("a")] {
            let mode = std::fs::metadata(level).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} was created {mode:04o}", level.display());
        }

        let loose = dir.0.join("loose");
        std::fs::create_dir(&loose).expect("mkdir");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        prepare_data_dir(&loose).expect("prepare an existing directory");
        let mode = std::fs::metadata(&loose)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn the_data_directory_admits_one_daemon_at_a_time() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("instance-lock");
        let first = lock_instance(&dir.0).expect("the first daemon takes the lock");

        let err = lock_instance(&dir.0).expect_err("a second daemon got the same lock");
        assert!(
            err.contains("another cloved is running") && err.contains("lock"),
            "the refusal does not say what is going on: {err}"
        );
        let mode = std::fs::metadata(dir.0.join("lock"))
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the lock file is not private to the daemon");

        drop(first);
        lock_instance(&dir.0).expect("the lock outlived the process that held it");
    }
}
