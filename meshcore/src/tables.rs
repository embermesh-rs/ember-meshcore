//! Duplicate-packet table (`SimpleMeshTables.h`).

use crate::consts::MAX_HASH_SIZE;
use crate::packet::Packet;

/// Default table size (`MAX_PACKET_HASHES`, `SimpleMeshTables.h:9`).
pub const MAX_PACKET_HASHES: usize = 128 + 32;

/// Ring of recently seen packet hashes with duplicate counters.
///
/// Empty slots are all-zero, so a packet hashing to all zeros reads as seen, as upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenTable<const N: usize = MAX_PACKET_HASHES> {
    hashes: [[u8; MAX_HASH_SIZE]; N],
    next_idx: usize,
    direct_dups: u32,
    flood_dups: u32,
}

impl<const N: usize> Default for SeenTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SeenTable<N> {
    /// An empty table. `N` must be non-zero.
    pub const fn new() -> Self {
        const { assert!(N > 0, "SeenTable needs at least one slot") };
        Self {
            hashes: [[0; MAX_HASH_SIZE]; N],
            next_idx: 0,
            direct_dups: 0,
            flood_dups: 0,
        }
    }

    /// True if the packet's hash is in the table; counts a direct or flood duplicate
    /// (`wasSeen`, `SimpleMeshTables.h:36-52`).
    pub fn was_seen(&mut self, packet: &Packet) -> bool {
        let hash = packet.packet_hash();
        if self.hashes.contains(&hash) {
            if packet.is_route_direct() {
                self.direct_dups = self.direct_dups.wrapping_add(1);
            } else {
                self.flood_dups = self.flood_dups.wrapping_add(1);
            }
            true
        } else {
            false
        }
    }

    /// True if the packet's hash is in the table, without counting a duplicate or changing
    /// anything (a read-only [`was_seen`](Self::was_seen)).
    pub fn contains(&self, packet: &Packet) -> bool {
        self.hashes.contains(&packet.packet_hash())
    }

    /// Records the packet's hash, overwriting the oldest entry (`markSeen`, `:54-59`).
    pub fn mark_seen(&mut self, packet: &Packet) {
        self.hashes[self.next_idx] = packet.packet_hash();
        self.next_idx = (self.next_idx + 1) % N;
    }

    /// Forgets every matching entry: a hash is recorded again each time the same packet is
    /// sent (`clear`, `:61-72`; all matches as ZephCore 1.19.2, upstream stops at the first).
    pub fn clear(&mut self, packet: &Packet) {
        let hash = packet.packet_hash();
        for slot in self.hashes.iter_mut().filter(|s| **s == hash) {
            *slot = [0; MAX_HASH_SIZE];
        }
    }

    /// Duplicate direct packets seen (`getNumDirectDups`).
    pub fn num_direct_dups(&self) -> u32 {
        self.direct_dups
    }

    /// Duplicate flood packets seen (`getNumFloodDups`).
    pub fn num_flood_dups(&self) -> u32 {
        self.flood_dups
    }

    /// Zeroes both duplicate counters (`resetStats`).
    pub fn reset_stats(&mut self) {
        self.direct_dups = 0;
        self.flood_dups = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;

    fn pkt(route: u8, tag: u8) -> Packet {
        let mut p = Packet::new();
        p.header = route | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
        p.payload_len = 1;
        p.payload[0] = tag;
        p
    }

    #[test]
    fn seen_mark_clear_and_counters() {
        let mut t = SeenTable::<4>::new();
        let f = pkt(ROUTE_TYPE_FLOOD, 1);
        let d = pkt(ROUTE_TYPE_DIRECT, 2);
        assert!(!t.was_seen(&f));
        t.mark_seen(&f);
        t.mark_seen(&d);
        assert!(t.was_seen(&f));
        assert!(t.was_seen(&d));
        assert!(t.was_seen(&d));
        assert_eq!((t.num_flood_dups(), t.num_direct_dups()), (1, 2));
        t.clear(&f);
        assert!(!t.was_seen(&f));
        t.reset_stats();
        assert_eq!((t.num_flood_dups(), t.num_direct_dups()), (0, 0));
    }

    #[test]
    fn clear_forgets_every_copy_and_nothing_else() {
        let mut t = SeenTable::<4>::new();
        let (a, b) = (pkt(ROUTE_TYPE_FLOOD, 1), pkt(ROUTE_TYPE_FLOOD, 2));
        t.mark_seen(&a);
        t.mark_seen(&b);
        t.mark_seen(&a);
        t.clear(&a);
        assert!(!t.contains(&a));
        assert!(t.contains(&b));
    }

    #[test]
    fn contains_reads_without_counting_or_marking() {
        let mut t = SeenTable::<4>::new();
        let f = pkt(ROUTE_TYPE_FLOOD, 1);
        assert!(!t.contains(&f));
        assert!(!t.contains(&f), "a lookup does not mark the packet");
        t.mark_seen(&f);
        let before = t.clone();
        assert!(t.contains(&f));
        assert!(!t.contains(&pkt(ROUTE_TYPE_FLOOD, 2)));
        assert_eq!(t, before, "no counter or slot changed");
    }

    #[test]
    fn ring_overwrites_oldest() {
        let mut t = SeenTable::<2>::new();
        let (a, b, c) = (
            pkt(ROUTE_TYPE_FLOOD, 1),
            pkt(ROUTE_TYPE_FLOOD, 2),
            pkt(ROUTE_TYPE_FLOOD, 3),
        );
        t.mark_seen(&a);
        t.mark_seen(&b);
        t.mark_seen(&c);
        assert!(!t.was_seen(&a));
        assert!(t.was_seen(&b));
        assert!(t.was_seen(&c));
    }

    #[test]
    fn default_has_160_slots() {
        let t = SeenTable::<MAX_PACKET_HASHES>::default();
        assert_eq!(t.hashes.len(), 160);
    }
}
