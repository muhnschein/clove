use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
pub struct PeerBudget {
    limit: usize,
    taken: AtomicUsize,
}

impl PeerBudget {
    #[must_use]
    pub fn new(limit: usize) -> Arc<PeerBudget> {
        Arc::new(PeerBudget {
            limit,
            taken: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn unlimited() -> Arc<PeerBudget> {
        PeerBudget::new(usize::MAX)
    }

    #[must_use]
    pub fn claim(self: &Arc<Self>) -> Option<PeerSlot> {
        let mut taken = self.taken.load(Ordering::Relaxed);
        loop {
            if taken >= self.limit {
                return None;
            }
            match self.taken.compare_exchange_weak(
                taken,
                taken + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(PeerSlot {
                        budget: Arc::clone(self),
                    });
                }
                Err(actual) => taken = actual,
            }
        }
    }

    #[must_use]
    pub fn in_use(&self) -> usize {
        self.taken.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    #[must_use]
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.in_use())
    }
}

#[derive(Debug)]
pub struct PeerSlot {
    budget: Arc<PeerBudget>,
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        self.budget.taken.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_hands_out_exactly_its_limit() {
        let budget = PeerBudget::new(3);
        assert_eq!(budget.limit(), 3);
        assert_eq!(budget.available(), 3);

        let mut slots: Vec<PeerSlot> = (0..3).filter_map(|_| budget.claim()).collect();
        assert_eq!(slots.len(), 3);
        assert_eq!(budget.in_use(), 3);
        assert_eq!(budget.available(), 0);
        assert!(budget.claim().is_none(), "the fourth must be refused");

        slots.pop();
        assert_eq!(budget.available(), 1);
        let one = budget.claim();
        assert!(one.is_some());
        assert!(budget.claim().is_none(), "still only the one slot");
        drop(one);
        assert_eq!(budget.in_use(), 2, "the other two are still held");
        drop(slots);
        assert_eq!(budget.in_use(), 0);
    }

    #[test]
    fn an_unlimited_budget_never_refuses() {
        let budget = PeerBudget::unlimited();
        let slots: Vec<PeerSlot> = (0..1000).filter_map(|_| budget.claim()).collect();
        assert_eq!(slots.len(), 1000);
        assert!(budget.claim().is_some());
        assert_eq!(budget.available(), usize::MAX - 1000);
        assert_eq!(budget.in_use(), 1000);
    }

    #[test]
    fn a_zero_budget_refuses_everything() {
        let budget = PeerBudget::new(0);
        assert!(budget.claim().is_none());
        assert_eq!(budget.available(), 0);
    }

    #[test]
    fn concurrent_claims_never_exceed_the_limit() {
        const LIMIT: usize = 64;
        const THREADS: usize = 16;
        const EACH: usize = 32;
        let budget = PeerBudget::new(LIMIT);
        let peak = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                let budget = Arc::clone(&budget);
                let peak = Arc::clone(&peak);
                scope.spawn(move || {
                    let mut held: Vec<PeerSlot> = Vec::new();
                    for _ in 0..EACH {
                        if let Some(slot) = budget.claim() {
                            let now = budget.in_use();
                            peak.fetch_max(now, Ordering::Relaxed);
                            assert!(now <= LIMIT, "{now} slots in use, limit {LIMIT}");
                            held.push(slot);
                        }
                    }
                });
            }
        });

        assert_eq!(budget.in_use(), 0, "every slot came back");
        let peak = peak.load(Ordering::Relaxed);
        assert!(peak >= EACH, "peak {peak} never reached one thread's worth");
        assert!(peak <= LIMIT, "peak {peak} exceeded the limit {LIMIT}");
    }
}
