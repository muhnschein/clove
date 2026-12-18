use std::collections::BTreeMap;

use crate::bitfield::Bitfield;
use crate::wire::{BLOCK_LEN, BlockRequest};

pub const DEFAULT_ENDGAME_BLOCKS: u32 = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    RarestFirst,
    Sequential,
}

struct Progress {
    received: Vec<bool>,
    in_flight: Vec<u32>,
}

impl Progress {
    fn new(blocks: u32) -> Self {
        let n = blocks as usize;
        Progress {
            received: vec![false; n],
            in_flight: vec![0u32; n],
        }
    }

    fn received_count(&self) -> u32 {
        u32::try_from(self.received.iter().filter(|&&r| r).count()).unwrap_or(u32::MAX)
    }
}

pub struct Picker {
    num_pieces: u32,
    piece_length: u64,
    total_length: u64,
    mode: Mode,
    endgame_blocks: u32,
    availability: Vec<u32>,
    have: Bitfield,
    progress: BTreeMap<u32, Progress>,
    priority: Vec<u8>,
    missing_wanted: u32,
}

impl Picker {
    pub fn check_invariants(&self) {
        assert_eq!(
            self.availability.len(),
            self.num_pieces as usize,
            "availability table does not span the torrent"
        );
        assert_eq!(self.have.len(), self.num_pieces, "have field is missized");

        for (&index, progress) in &self.progress {
            assert!(
                index < self.num_pieces,
                "piece {index}: block progress for a piece outside the torrent"
            );
            let blocks = self.blocks_in_piece(index) as usize;
            assert_eq!(
                progress.received.len(),
                blocks,
                "piece {index}: received vector disagrees with its block count"
            );
            assert_eq!(
                progress.in_flight.len(),
                blocks,
                "piece {index}: in-flight vector disagrees with its block count"
            );
            assert!(
                !self.have.has(index),
                "piece {index}: held complete yet still has block progress"
            );
        }

        assert_eq!(
            self.priority.len(),
            self.num_pieces as usize,
            "priority table does not span the torrent"
        );

        let missing = (0..self.num_pieces)
            .filter(|&i| self.wants(i) && !self.have.has(i))
            .count();
        assert_eq!(
            self.missing_wanted as usize, missing,
            "the wanted-and-missing count disagrees with the tables"
        );
        assert_eq!(
            self.is_complete(),
            (0..self.num_pieces).all(|i| !self.wants(i) || self.have.has(i)),
            "completion flag disagrees with the have field"
        );
        if self.have.count() == self.num_pieces {
            assert!(
                self.is_complete(),
                "every piece held, yet the torrent is not complete"
            );
        }
    }

    #[must_use]
    pub fn started_pieces(&self) -> usize {
        self.progress.len()
    }

    #[must_use]
    pub fn in_flight_total(&self) -> u64 {
        self.progress
            .values()
            .flat_map(|p| p.in_flight.iter())
            .map(|&n| u64::from(n))
            .sum()
    }

    #[inline]
    fn debug_check(&self) {
        #[cfg(debug_assertions)]
        self.check_invariants();
    }

    #[must_use]
    pub fn new(num_pieces: u32, piece_length: u32, total_length: u64, mode: Mode) -> Self {
        Picker {
            num_pieces,
            piece_length: u64::from(piece_length),
            total_length,
            mode,
            endgame_blocks: DEFAULT_ENDGAME_BLOCKS,
            availability: vec![0u32; num_pieces as usize],
            have: Bitfield::empty(num_pieces),
            progress: BTreeMap::new(),
            priority: vec![1u8; num_pieces as usize],
            missing_wanted: num_pieces,
        }
    }

    fn recount_missing(&mut self) {
        self.missing_wanted = u32::try_from(
            (0..self.num_pieces)
                .filter(|&i| self.wants(i) && !self.have.has(i))
                .count(),
        )
        .unwrap_or(u32::MAX);
    }

    pub fn set_piece_priorities(&mut self, per_piece: &[u8]) {
        for index in 0..self.num_pieces as usize {
            self.priority[index] = per_piece.get(index).copied().unwrap_or(1);
        }
        self.recount_missing();
        self.debug_check();
    }

    #[must_use]
    pub fn wants(&self, index: u32) -> bool {
        self.priority.get(index as usize).is_some_and(|&p| p > 0)
    }

    #[must_use]
    pub fn wanted_count(&self) -> u32 {
        u32::try_from(self.priority.iter().filter(|&&p| p > 0).count()).unwrap_or(self.num_pieces)
    }

    #[must_use]
    pub fn bytes_left(&self) -> u64 {
        (0..self.num_pieces)
            .filter(|&i| self.wants(i) && !self.have.has(i))
            .map(|i| u64::from(self.piece_len(i)))
            .sum()
    }

    #[must_use]
    pub fn bytes_missing(&self) -> u64 {
        (0..self.num_pieces)
            .filter(|&i| !self.have.has(i))
            .map(|i| u64::from(self.piece_len(i)))
            .sum()
    }

    #[must_use]
    pub fn has_all(&self) -> bool {
        self.have.count() == self.num_pieces
    }

    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    pub fn set_endgame_blocks(&mut self, blocks: u32) {
        self.endgame_blocks = blocks;
    }

    #[must_use]
    pub fn piece_len(&self, index: u32) -> u32 {
        let start = u64::from(index) * self.piece_length;
        if start >= self.total_length {
            return 0;
        }
        u32::try_from((self.total_length - start).min(self.piece_length)).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn blocks_in_piece(&self, index: u32) -> u32 {
        self.piece_len(index).div_ceil(BLOCK_LEN)
    }

    #[must_use]
    pub fn block_len(&self, index: u32, block: u32) -> u32 {
        let plen = self.piece_len(index);
        let begin = block.saturating_mul(BLOCK_LEN);
        if begin >= plen {
            return 0;
        }
        (plen - begin).min(BLOCK_LEN)
    }

    #[must_use]
    pub fn has(&self, index: u32) -> bool {
        self.have.has(index)
    }

    #[must_use]
    pub fn have_field(&self) -> &Bitfield {
        &self.have
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.missing_wanted == 0
    }

    pub fn add_bitfield(&mut self, field: &Bitfield) {
        for index in 0..self.num_pieces {
            if field.has(index) {
                self.availability[index as usize] += 1;
            }
        }
        self.debug_check();
    }

    pub fn remove_bitfield(&mut self, field: &Bitfield) {
        for index in 0..self.num_pieces {
            if field.has(index) {
                let a = &mut self.availability[index as usize];
                *a = a.saturating_sub(1);
            }
        }
        self.debug_check();
    }

    pub fn add_single(&mut self, index: u32) {
        if index < self.num_pieces {
            self.availability[index as usize] += 1;
        }
        self.debug_check();
    }

    #[must_use]
    pub fn availability(&self, index: u32) -> u32 {
        self.availability.get(index as usize).copied().unwrap_or(0)
    }

    pub fn set_have(&mut self, index: u32) {
        if index < self.num_pieces {
            if !self.have.has(index) && self.wants(index) {
                self.missing_wanted = self.missing_wanted.saturating_sub(1);
            }
            self.have.set(index);
            self.progress.remove(&index);
        }
        self.debug_check();
    }

    pub fn reset_piece(&mut self, index: u32) {
        if index < self.num_pieces {
            if self.have.has(index) && self.wants(index) {
                self.missing_wanted = self.missing_wanted.saturating_add(1);
            }
            self.progress.remove(&index);
            self.have.clear(index);
        }
        self.debug_check();
    }

    pub fn block_received(&mut self, index: u32, block: u32) -> bool {
        let blocks = self.blocks_in_piece(index);
        let Some(prog) = self.progress_mut(index, blocks) else {
            return false;
        };
        let Some(slot) = prog.received.get_mut(block as usize) else {
            return false;
        };
        let inflight = &mut prog.in_flight[block as usize];
        *inflight = inflight.saturating_sub(1);
        *slot = true;
        let complete = prog.received_count() == blocks;
        self.debug_check();
        complete
    }

    #[must_use]
    pub fn is_received(&self, index: u32, block: u32) -> bool {
        self.progress
            .get(&index)
            .and_then(|p| p.received.get(block as usize))
            .is_some_and(|&r| r)
    }

    pub fn block_failed(&mut self, index: u32, block: u32) {
        if let Some(prog) = self.progress.get_mut(&index)
            && let Some(inflight) = prog.in_flight.get_mut(block as usize)
        {
            *inflight = inflight.saturating_sub(1);
        }
        self.debug_check();
    }

    pub fn pick(
        &mut self,
        peer_has: &Bitfield,
        want: usize,
        skip: impl Fn(u32, u32) -> bool,
    ) -> Vec<BlockRequest> {
        let mut out = Vec::new();
        if want == 0 {
            return out;
        }
        let endgame = self.in_endgame();
        for index in self.candidate_order(peer_has) {
            if out.len() >= want {
                break;
            }
            let blocks = self.blocks_in_piece(index);
            let plen = self.piece_len(index);
            let Some(prog) = self.progress_mut(index, blocks) else {
                continue;
            };
            for block in 0..blocks {
                if out.len() >= want {
                    break;
                }
                let b = block as usize;
                if prog.received[b] || (!endgame && prog.in_flight[b] > 0) || skip(index, block) {
                    continue;
                }
                prog.in_flight[b] += 1;
                let begin = block * BLOCK_LEN;
                out.push(BlockRequest {
                    index,
                    begin,
                    length: (plen - begin).min(BLOCK_LEN),
                });
            }
        }
        self.debug_check();
        out
    }

    fn in_endgame(&self) -> bool {
        if self.endgame_blocks == 0 {
            return false;
        }
        let mut remaining = 0u32;
        for index in 0..self.num_pieces {
            if self.have.has(index) || !self.wants(index) {
                continue;
            }
            let received = match self.progress.get(&index) {
                Some(p) => p.received_count(),
                None => 0,
            };
            remaining = remaining.saturating_add(self.blocks_in_piece(index) - received);
            if remaining > self.endgame_blocks {
                return false;
            }
        }
        true
    }

    fn candidate_order(&self, peer_has: &Bitfield) -> Vec<u32> {
        let mut candidates: Vec<u32> = (0..self.num_pieces)
            .filter(|&i| peer_has.has(i) && !self.have.has(i) && self.wants(i))
            .collect();
        candidates.sort_by_key(|&i| {
            let started = self.progress.contains_key(&i);
            let group = u8::from(!started);
            let urgency = u8::MAX - self.priority[i as usize];
            let rarity = match self.mode {
                Mode::RarestFirst => self.availability[i as usize],
                Mode::Sequential => 0,
            };
            (group, urgency, rarity, i)
        });
        candidates
    }

    fn progress_mut(&mut self, index: u32, blocks: u32) -> Option<&mut Progress> {
        if index >= self.num_pieces || self.have.has(index) {
            return None;
        }
        Some(
            self.progress
                .entry(index)
                .or_insert_with(|| Progress::new(blocks)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_block_pieces(n: u32) -> Picker {
        Picker::new(
            n,
            BLOCK_LEN,
            u64::from(n) * u64::from(BLOCK_LEN),
            Mode::RarestFirst,
        )
    }

    fn field(len: u32, present: &[u32]) -> Bitfield {
        let mut bf = Bitfield::empty(len);
        for &p in present {
            bf.set(p);
        }
        bf
    }

    #[test]
    fn block_geometry_last_piece_short() {
        let total = 2 * u64::from(BLOCK_LEN) * 3 + 100;
        let p = Picker::new(3, 3 * BLOCK_LEN, total, Mode::RarestFirst);
        assert_eq!(p.blocks_in_piece(0), 3);
        assert_eq!(p.piece_len(2), 100);
        assert_eq!(p.blocks_in_piece(2), 1);
        assert_eq!(p.block_len(2, 0), 100);
        assert_eq!(p.block_len(0, 2), BLOCK_LEN);
    }

    #[test]
    fn rarest_first_orders_by_availability() {
        let mut p = one_block_pieces(4);
        p.add_bitfield(&field(4, &[0, 1, 2, 3]));
        p.add_bitfield(&field(4, &[0, 1, 3]));
        p.add_bitfield(&field(4, &[0, 3]));
        let peer = field(4, &[0, 1, 2, 3]);
        let picks = p.pick(&peer, 4, |_, _| false);
        let order: Vec<u32> = picks.iter().map(|b| b.index).collect();
        assert_eq!(order, vec![2, 1, 0, 3]);
    }

    #[test]
    fn sequential_orders_by_index() {
        let mut p = Picker::new(4, BLOCK_LEN, 4 * u64::from(BLOCK_LEN), Mode::Sequential);
        p.add_bitfield(&field(4, &[0, 1, 2, 3]));
        p.add_bitfield(&field(4, &[3]));
        let picks = p.pick(&field(4, &[0, 1, 2, 3]), 4, |_, _| false);
        let order: Vec<u32> = picks.iter().map(|b| b.index).collect();
        assert_eq!(order, vec![0, 1, 2, 3]);
    }

    #[test]
    fn switching_mode_changes_the_next_pick_only() {
        let mut p = Picker::new(4, BLOCK_LEN, 4 * u64::from(BLOCK_LEN), Mode::RarestFirst);
        p.set_endgame_blocks(0);
        let peer = field(4, &[0, 1, 2, 3]);
        p.add_bitfield(&peer);
        p.add_bitfield(&field(4, &[0, 1, 2]));
        assert_eq!(p.pick(&peer, 1, |_, _| false)[0].index, 3);
        assert_eq!(p.mode(), Mode::RarestFirst);

        p.set_mode(Mode::Sequential);
        assert_eq!(p.mode(), Mode::Sequential);
        assert_eq!(p.pick(&peer, 1, |_, _| false)[0].index, 0);
    }

    #[test]
    fn does_not_double_request_outside_endgame() {
        let mut p = one_block_pieces(3);
        p.set_endgame_blocks(0);
        let peer = field(3, &[0, 1, 2]);
        let first = p.pick(&peer, 3, |_, _| false);
        assert_eq!(first.len(), 3);
        assert!(p.pick(&peer, 3, |_, _| false).is_empty());
        p.block_failed(1, 0);
        let again = p.pick(&peer, 3, |_, _| false);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].index, 1);
    }

    #[test]
    fn endgame_allows_duplicate_requests() {
        let mut p = one_block_pieces(2);
        assert!(p.in_endgame());
        let peer = field(2, &[0, 1]);
        let a = p.pick(&peer, 2, |_, _| false);
        assert_eq!(a.len(), 2);
        let b = p.pick(&peer, 2, |_, _| false);
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn skipped_blocks_reserve_nothing_and_leave_their_slot_to_other_blocks() {
        let mut p = one_block_pieces(3);
        assert!(p.in_endgame());
        let peer = field(3, &[0, 1, 2]);
        assert_eq!(p.pick(&peer, 1, |_, _| false)[0].index, 0);
        let picks = p.pick(&peer, 2, |index, block| (index, block) == (0, 0));
        let indices: Vec<u32> = picks.iter().map(|b| b.index).collect();
        assert_eq!(indices, [1, 2]);
        assert_eq!(p.in_flight_total(), 3);
    }

    #[test]
    fn prefers_finishing_started_pieces() {
        let total = 2 * 2 * u64::from(BLOCK_LEN);
        let mut p = Picker::new(2, 2 * BLOCK_LEN, total, Mode::RarestFirst);
        p.set_endgame_blocks(0);
        p.add_bitfield(&field(2, &[0, 1]));
        let _ = p.pick(&field(2, &[1]), 1, |_, _| false);
        let picks = p.pick(&field(2, &[0, 1]), 1, |_, _| false);
        assert_eq!(picks[0].index, 1, "should finish started piece 1 first");
    }

    #[test]
    fn full_download_lifecycle() {
        let mut p = one_block_pieces(3);
        let peer = field(3, &[0, 1, 2]);
        let picks = p.pick(&peer, 10, |_, _| false);
        assert_eq!(picks.len(), 3);
        for (i, b) in picks.iter().enumerate() {
            let complete = p.block_received(b.index, b.begin / BLOCK_LEN);
            assert!(complete, "one-block piece completes on its block");
            p.set_have(b.index);
            assert!(p.has(b.index), "piece {i}");
        }
        assert!(p.is_complete());
        assert!(p.pick(&peer, 10, |_, _| false).is_empty());
    }

    #[test]
    fn block_accounting_is_kept_only_for_pieces_in_progress() {
        let mut p = one_block_pieces(4096);
        assert_eq!(p.started_pieces(), 0, "a fresh picker has started nothing");

        let peer = field(4096, &(0..4096).collect::<Vec<_>>());
        let picks = p.pick(&peer, 3, |_, _| false);
        assert_eq!(picks.len(), 3);
        assert_eq!(
            p.started_pieces(),
            3,
            "three requested pieces, three entries — not one per piece of the torrent"
        );

        assert!(p.block_received(picks[0].index, 0));
        p.set_have(picks[0].index);
        assert_eq!(p.started_pieces(), 2);

        p.reset_piece(picks[1].index);
        assert_eq!(p.started_pieces(), 1);
    }

    #[test]
    fn a_piece_index_past_the_end_starts_nothing() {
        let mut p = one_block_pieces(4);
        assert!(!p.block_received(9999, 0));
        p.block_failed(9999, 0);
        assert_eq!(p.started_pieces(), 0);
        p.check_invariants();
    }

    #[test]
    fn failed_verification_redownloads() {
        let mut p = one_block_pieces(1);
        let peer = field(1, &[0]);
        let b = p.pick(&peer, 1, |_, _| false);
        assert!(p.block_received(0, 0));
        p.reset_piece(0);
        assert!(!p.has(0));
        let again = p.pick(&peer, 1, |_, _| false);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0], b[0]);
    }

    #[test]
    fn a_late_endgame_block_does_not_reopen_a_held_piece() {
        let mut p = one_block_pieces(1);
        let peer = field(1, &[0]);
        assert_eq!(p.pick(&peer, 1, |_, _| false).len(), 1);
        assert!(p.block_received(0, 0), "the first copy completes the piece");
        p.set_have(0);

        assert!(
            !p.block_received(0, 0),
            "a late duplicate must not report the piece complete again"
        );
        assert!(p.has(0), "and must not disturb the piece we hold");
        assert_eq!(p.in_flight_total(), 0);
        p.check_invariants();
        assert!(p.pick(&peer, 1, |_, _| false).is_empty());
    }

    #[test]
    fn resetting_a_held_piece_gives_up_the_have_bit() {
        let mut p = one_block_pieces(2);
        let peer = field(2, &[0, 1]);
        let _ = p.pick(&peer, 2, |_, _| false);
        assert!(p.block_received(0, 0));
        p.set_have(0);
        assert!(p.has(0));

        p.reset_piece(0);
        assert!(!p.has(0));
        assert!(!p.is_complete());
        p.check_invariants();
        assert!(p.pick(&peer, 2, |_, _| false).iter().any(|b| b.index == 0));
    }

    #[test]
    fn availability_removed_on_peer_leave() {
        let mut p = one_block_pieces(2);
        let f = field(2, &[0, 1]);
        p.add_bitfield(&f);
        assert_eq!(p.availability(0), 1);
        p.remove_bitfield(&f);
        assert_eq!(p.availability(0), 0);
        p.remove_bitfield(&f);
        assert_eq!(p.availability(0), 0);
    }

    #[test]
    fn bytes_left_counts_a_short_last_piece_short_and_a_skipped_one_not_at_all() {
        let piece = u64::from(BLOCK_LEN);
        let total = 3 * piece + 100;
        let fresh = || Picker::new(4, BLOCK_LEN, total, Mode::RarestFirst);

        let mut p = fresh();
        assert_eq!(p.bytes_left(), total, "nothing held yet");
        p.set_have(0);
        assert_eq!(p.bytes_left(), total - piece);
        let mut p = fresh();
        p.set_have(3);
        assert_eq!(p.bytes_left(), 3 * piece);
        let mut p = fresh();
        for i in [0, 1, 3] {
            p.set_have(i);
        }
        assert_eq!(
            p.bytes_left(),
            piece,
            "a missing whole piece went unreported"
        );
        let mut p = fresh();
        for i in 0..4 {
            p.set_have(i);
        }
        assert_eq!(p.bytes_left(), 0);
        assert!(p.is_complete());

        let mut p = fresh();
        p.set_piece_priorities(&[1, 1, 0, 0]);
        assert_eq!(p.bytes_left(), 2 * piece);
        assert_eq!(p.wanted_count(), 2);
        p.set_have(0);
        p.set_have(1);
        assert_eq!(p.bytes_left(), 0);
        assert!(p.is_complete(), "the wanted pieces are all held");
        p.check_invariants();
    }

    #[test]
    fn tracker_accounting_counts_every_piece_not_held_whatever_is_selected() {
        let piece = u64::from(BLOCK_LEN);
        let total = 3 * piece + 100;
        let mut p = Picker::new(4, BLOCK_LEN, total, Mode::RarestFirst);
        p.set_piece_priorities(&[0, 0, 0, 0]);
        assert_eq!(p.bytes_missing(), total);
        assert!(!p.has_all());

        p.set_have(3);
        assert_eq!(p.bytes_missing(), 3 * piece);
        p.set_have(0);
        p.set_have(1);
        assert_eq!(p.bytes_missing(), piece);
        assert!(!p.has_all());
        p.set_have(2);
        assert_eq!(p.bytes_missing(), 0);
        assert!(p.has_all());
    }

    #[test]
    fn priorities_decide_what_is_offered_and_in_what_order() {
        let mut p = one_block_pieces(4);
        let peer = field(4, &[0, 1, 2, 3]);
        p.add_bitfield(&field(4, &[0, 1, 2]));
        p.set_piece_priorities(&[1, 0, 2, 1]);

        let picked = p.pick(&peer, 4, |_, _| false);
        let indices: Vec<u32> = picked.iter().map(|b| b.index).collect();
        assert!(
            !indices.contains(&1),
            "a skipped piece was offered: {indices:?}"
        );
        assert_eq!(
            indices.first(),
            Some(&2),
            "the high-priority piece should lead: {indices:?}"
        );
        assert_eq!(indices.len(), 3, "the other wanted pieces still count");
        p.check_invariants();
    }

    #[test]
    fn skipping_the_last_missing_piece_completes_the_torrent() {
        let mut p = one_block_pieces(3);
        p.set_have(0);
        p.set_have(1);
        assert!(!p.is_complete());
        p.set_piece_priorities(&[1, 1, 0]);
        assert!(p.is_complete(), "nothing wanted is missing");
        assert_eq!(p.bytes_left(), 0);
        p.check_invariants();

        p.set_piece_priorities(&[1, 1, 1]);
        assert!(!p.is_complete());
        assert!(
            p.pick(&field(3, &[2]), 1, |_, _| false)
                .iter()
                .any(|b| b.index == 2)
        );
        p.check_invariants();
    }

    #[test]
    fn a_mismatched_priority_list_degrades_to_wanting_everything() {
        let mut p = one_block_pieces(3);
        p.set_piece_priorities(&[0]);
        assert!(!p.wants(0));
        assert!(p.wants(1) && p.wants(2), "unlisted pieces stay normal");
        p.set_piece_priorities(&[1, 1, 1, 1, 1, 1]);
        assert_eq!(p.wanted_count(), 3);
        p.check_invariants();
    }
}
