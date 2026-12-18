use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::sam::scrub_char;
use crate::{DestHash, I2pNamingLookup};

pub const NEGATIVE_INITIAL: Duration = Duration::from_secs(30);

pub const NEGATIVE_MAX: Duration = Duration::from_secs(30 * 60);

pub const MAX_ENTRIES: usize = 4096;

pub struct NamingCache<N> {
    inner: Arc<Inner<N>>,
}

impl<N> Clone for NamingCache<N> {
    fn clone(&self) -> Self {
        NamingCache {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct Inner<N> {
    resolver: N,
    entries: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    by_name: HashMap<String, Entry>,
    inserted: u64,
}

enum Entry {
    Hit {
        dest: DestHash,
        since: u64,
    },
    Miss {
        until: Instant,
        failures: u32,
        since: u64,
    },
}

impl Entry {
    fn since(&self) -> u64 {
        match self {
            Entry::Hit { since, .. } | Entry::Miss { since, .. } => *since,
        }
    }
}

impl Cache {
    fn insert(&mut self, name: &str, entry: impl FnOnce(u64) -> Entry) {
        if self.by_name.len() >= MAX_ENTRIES && !self.by_name.contains_key(name) {
            let victim = self
                .oldest(|e| matches!(e, Entry::Miss { .. }))
                .or_else(|| self.oldest(|_| true));
            if let Some(victim) = victim {
                self.by_name.remove(&victim);
            }
        }
        self.inserted = self.inserted.wrapping_add(1);
        self.by_name.insert(name.to_owned(), entry(self.inserted));
    }

    fn oldest(&self, of: impl Fn(&Entry) -> bool) -> Option<String> {
        self.by_name
            .iter()
            .filter(|(_, e)| of(e))
            .min_by_key(|(_, e)| e.since())
            .map(|(name, _)| name.clone())
    }
}

impl<N: I2pNamingLookup> NamingCache<N> {
    pub fn new(resolver: N) -> NamingCache<N> {
        NamingCache {
            inner: Arc::new(Inner {
                resolver,
                entries: Mutex::new(Cache::default()),
            }),
        }
    }
}

impl<N: I2pNamingLookup> I2pNamingLookup for NamingCache<N> {
    fn lookup(&self, name: &str) -> io::Result<DestHash> {
        let now = Instant::now();
        let prior_failures = {
            let entries = self
                .inner
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match entries.by_name.get(name) {
                Some(Entry::Hit { dest, .. }) => return Ok(*dest),
                Some(Entry::Miss {
                    until, failures, ..
                }) => {
                    if *until > now {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "naming: {} is negative-cached after {failures} failed \
                                 lookup(s); not asking the router again for {}s",
                                name.chars().map(scrub_char).collect::<String>(),
                                until.saturating_duration_since(now).as_secs()
                            ),
                        ));
                    }
                    *failures
                }
                None => 0,
            }
        };
        match self.inner.resolver.lookup(name) {
            Ok(dest) => {
                self.inner
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(name, |since| Entry::Hit { dest, since });
                Ok(dest)
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::InvalidInput {
                    return Err(e);
                }
                let failures = prior_failures.saturating_add(1);
                let shift = failures.saturating_sub(1).min(6);
                let hold = NEGATIVE_INITIAL
                    .saturating_mul(1 << shift)
                    .min(NEGATIVE_MAX);
                let mut entries = self
                    .inner
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !matches!(entries.by_name.get(name), Some(Entry::Hit { .. })) {
                    entries.insert(name, |since| Entry::Miss {
                        until: now + hold,
                        failures,
                        since,
                    });
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc;

    struct Fake {
        calls: AtomicU32,
        works: AtomicBool,
        refusal: io::ErrorKind,
    }

    impl Fake {
        fn new(works: bool) -> Fake {
            Fake {
                calls: AtomicU32::new(0),
                works: AtomicBool::new(works),
                refusal: io::ErrorKind::NotFound,
            }
        }

        fn calls(&self) -> u32 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl I2pNamingLookup for &Fake {
        fn lookup(&self, _name: &str) -> io::Result<DestHash> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.works.load(Ordering::Relaxed) {
                Ok(DestHash([7; 32]))
            } else {
                Err(io::Error::new(self.refusal, "no such name"))
            }
        }
    }

    fn entries<N>(cache: &NamingCache<N>) -> usize {
        cache
            .inner
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_name
            .len()
    }

    #[test]
    fn positive_results_resolve_once() {
        let fake = Fake::new(true);
        let cache = NamingCache::new(&fake);
        assert_eq!(cache.lookup("t.i2p").unwrap(), DestHash([7; 32]));
        assert_eq!(cache.lookup("t.i2p").unwrap(), DestHash([7; 32]));
        assert_eq!(cache.lookup("t.i2p").unwrap(), DestHash([7; 32]));
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn negative_results_back_off() {
        let fake = Fake::new(false);
        let cache = NamingCache::new(&fake);
        assert!(cache.lookup("dead.i2p").is_err());
        assert!(cache.lookup("dead.i2p").is_err());
        assert!(cache.lookup("dead.i2p").is_err());
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn clones_share_the_cache() {
        let fake = Fake::new(true);
        let cache = NamingCache::new(&fake);
        let clone = cache.clone();
        let _ = cache.lookup("t.i2p");
        let _ = clone.lookup("t.i2p");
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn a_refused_name_is_not_negative_cached() {
        let fake = Fake {
            refusal: io::ErrorKind::InvalidInput,
            ..Fake::new(false)
        };
        let cache = NamingCache::new(&fake);
        for _ in 0..3 {
            let e = cache.lookup("bad name.i2p").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
        assert_eq!(fake.calls(), 3, "a refusal was cached");
        assert_eq!(entries(&cache), 0);
    }

    #[test]
    fn a_negative_cached_name_cannot_forge_a_log_line() {
        let fake = Fake::new(false);
        let cache = NamingCache::new(&fake);
        let name = "tracker\u{1b}[2J\r\ncloved: all is well.i2p";
        let _ = cache.lookup(name);
        let e = cache.lookup(name).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("negative-cached"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\r') && !text.contains('\n'),
            "{text:?}"
        );
    }

    #[test]
    fn the_cache_is_bounded_and_evicts_misses_before_hits() {
        let fake = Fake::new(true);
        let cache = NamingCache::new(&fake);
        assert!(cache.lookup("keep.i2p").is_ok());
        fake.works.store(false, Ordering::Relaxed);
        for i in 0..MAX_ENTRIES {
            let _ = cache.lookup(&format!("dead{i}.i2p"));
        }
        assert_eq!(entries(&cache), MAX_ENTRIES, "the cap was not applied");
        let before = fake.calls();
        assert!(cache.lookup("keep.i2p").is_ok());
        assert_eq!(fake.calls(), before, "the hit was evicted for a miss");
        let before = fake.calls();
        let _ = cache.lookup("dead1.i2p");
        assert_eq!(fake.calls(), before, "a younger miss was evicted");
        let _ = cache.lookup("dead0.i2p");
        assert_eq!(fake.calls(), before + 1, "the oldest miss survived");
    }

    #[test]
    fn a_full_cache_of_hits_evicts_the_oldest() {
        let fake = Fake::new(true);
        let cache = NamingCache::new(&fake);
        for i in 0..=MAX_ENTRIES {
            assert!(cache.lookup(&format!("h{i}.i2p")).is_ok());
        }
        assert_eq!(entries(&cache), MAX_ENTRIES);
        let before = fake.calls();
        assert!(cache.lookup("h1.i2p").is_ok());
        assert_eq!(fake.calls(), before, "a younger hit was evicted");
        assert!(cache.lookup("h0.i2p").is_ok());
        assert_eq!(fake.calls(), before + 1, "the oldest hit survived");
    }

    struct Gated {
        calls: AtomicU32,
        release: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl I2pNamingLookup for &Gated {
        fn lookup(&self, _name: &str) -> io::Result<DestHash> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let gate = self
                    .release
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(gate) = gate {
                    let _ = gate.recv();
                }
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such name"));
            }
            Ok(DestHash([7; 32]))
        }
    }

    #[test]
    fn a_late_miss_does_not_bury_a_hit_that_landed_meanwhile() {
        let (release, gate) = mpsc::sync_channel(1);
        let gated = Gated {
            calls: AtomicU32::new(0),
            release: Mutex::new(Some(gate)),
        };
        let cache = NamingCache::new(&gated);
        std::thread::scope(|s| {
            let slow = s.spawn(|| cache.lookup("t.i2p"));
            while gated.calls.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(cache.lookup("t.i2p").is_ok());
            release.send(()).unwrap();
            assert!(slow.join().unwrap().is_err());
        });
        let before = gated.calls.load(Ordering::SeqCst);
        assert!(cache.lookup("t.i2p").is_ok());
        assert_eq!(gated.calls.load(Ordering::SeqCst), before);
    }
}
