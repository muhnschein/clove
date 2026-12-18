use std::collections::HashSet;

pub const DEFAULT_MAX_UNCHOKED: usize = 4;

#[derive(Clone, Copy, Debug)]
pub struct PeerSnapshot {
    pub id: u64,
    pub interested: bool,
    pub rate: u64,
    pub unchoked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    pub unchoke: Vec<u64>,
    pub choke: Vec<u64>,
}

pub struct Choker {
    pub max_unchoked: usize,
    round: u64,
}

impl Default for Choker {
    fn default() -> Self {
        Choker::new(DEFAULT_MAX_UNCHOKED)
    }
}

impl Choker {
    #[cfg(debug_assertions)]
    fn check_decision(decision: &Decision, peers: &[PeerSnapshot], max_unchoked: usize) {
        for id in &decision.unchoke {
            assert!(
                !decision.choke.contains(id),
                "peer {id} was told to choke and unchoke in one round"
            );
            assert!(
                peers.iter().any(|p| p.id == *id),
                "plan names peer {id}, which is not connected"
            );
        }
        for id in &decision.choke {
            assert!(
                peers.iter().any(|p| p.id == *id),
                "plan names peer {id}, which is not connected"
            );
        }
        let after = peers
            .iter()
            .filter(|p| {
                decision.unchoke.contains(&p.id) || (p.unchoked && !decision.choke.contains(&p.id))
            })
            .count();
        assert!(
            after <= max_unchoked,
            "plan leaves {after} peers unchoked, over the {max_unchoked} slots"
        );
    }

    #[must_use]
    pub fn new(max_unchoked: usize) -> Self {
        Choker {
            max_unchoked: max_unchoked.max(1),
            round: 0,
        }
    }

    pub fn plan(&mut self, peers: &[PeerSnapshot]) -> Decision {
        self.round += 1;
        let optimistic_round = self.round.is_multiple_of(3);

        let mut interested: Vec<&PeerSnapshot> = peers.iter().filter(|p| p.interested).collect();
        interested.sort_by(|a, b| b.rate.cmp(&a.rate).then(a.id.cmp(&b.id)));

        let mut chosen: Vec<u64> = interested
            .iter()
            .take(self.max_unchoked)
            .map(|p| p.id)
            .collect();

        if optimistic_round {
            let candidates: Vec<u64> = interested
                .iter()
                .map(|p| p.id)
                .filter(|id| !chosen.contains(id))
                .collect();
            if !candidates.is_empty() {
                let idx = usize::try_from(self.round / 3).unwrap_or(0) % candidates.len();
                let pick = candidates[idx];
                if chosen.len() >= self.max_unchoked {
                    chosen.pop();
                }
                chosen.push(pick);
            }
        }

        let chosen: HashSet<u64> = chosen.into_iter().collect();
        let mut decision = Decision::default();
        for peer in peers {
            let want = chosen.contains(&peer.id);
            if want && !peer.unchoked {
                decision.unchoke.push(peer.id);
            } else if !want && peer.unchoked {
                decision.choke.push(peer.id);
            }
        }
        #[cfg(debug_assertions)]
        Self::check_decision(&decision, peers, self.max_unchoked);
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u64, interested: bool, rate: u64, unchoked: bool) -> PeerSnapshot {
        PeerSnapshot {
            id,
            interested,
            rate,
            unchoked,
        }
    }

    #[test]
    fn seeder_unchokes_its_one_interested_peer() {
        let mut choker = Choker::default();
        let d = choker.plan(&[peer(1, true, 0, false)]);
        assert_eq!(d.unchoke, vec![1]);
        assert!(d.choke.is_empty());
    }

    #[test]
    fn uninterested_peers_stay_choked() {
        let mut choker = Choker::default();
        let d = choker.plan(&[peer(1, false, 999, false), peer(2, false, 5, true)]);
        assert!(d.unchoke.is_empty());
        assert_eq!(d.choke, vec![2]);
    }

    #[test]
    fn top_rated_peers_win_the_slots() {
        let mut choker = Choker::new(2);
        let peers = [
            peer(1, true, 10, false),
            peer(2, true, 40, false),
            peer(3, true, 30, false),
            peer(4, true, 20, false),
        ];
        let d = choker.plan(&peers);
        let mut got = d.unchoke.clone();
        got.sort_unstable();
        assert_eq!(got, vec![2, 3]);
    }

    #[test]
    fn only_reports_changes() {
        let mut choker = Choker::new(2);
        let peers = [peer(2, true, 40, true), peer(3, true, 30, false)];
        let d = choker.plan(&peers);
        assert_eq!(d.unchoke, vec![3]);
        assert!(d.choke.is_empty());
    }

    #[test]
    fn optimistic_round_gives_a_choked_peer_a_slot() {
        let mut choker = Choker::new(1);
        let peers = [peer(1, true, 100, false), peer(2, true, 1, false)];
        let mut unchoked_two = false;
        for _ in 0..3 {
            let d = choker.plan(&[peer(1, true, 100, true), peer(2, true, 1, unchoked_two)]);
            if d.unchoke.contains(&2) {
                unchoked_two = true;
            }
        }
        assert!(unchoked_two, "slow peer never got an optimistic unchoke");
        let _ = peers;
    }

    #[test]
    fn the_optimistic_slot_visits_every_candidate() {
        for candidates in 1..=12u64 {
            let mut choker = Choker::new(1);
            let mut ever = HashSet::new();
            for _ in 0..(candidates * 6) {
                let peers: Vec<PeerSnapshot> = (0..=candidates)
                    .map(|id| peer(id, true, u64::from(id == 0), id == 0))
                    .collect();
                ever.extend(choker.plan(&peers).unchoke);
            }
            assert_eq!(
                ever.len() as u64,
                candidates,
                "{candidates} candidates: only {} were ever unchoked",
                ever.len()
            );
        }
    }
}
