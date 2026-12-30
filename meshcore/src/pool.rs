//! Fixed-capacity packet pool and outbound queue (`StaticPoolPacketManager`).
//!
//! Packets live in the pool; callers hold a linear [`PacketHandle`] that must be queued,
//! freed, or handed on. Times are wrapping `u32` ms compared with `wrapping_sub`
//! (ZephCore `StaticPoolPacketManager.cpp`, `(int32_t)(sched - now) > 0`).
//!
//! A refused transmit goes back to the front of the queue with [`PacketPool::requeue_front`], so
//! it keeps its place ahead of equal-priority packets (ZephCore `requeueOutbound`). Each slot also
//! keeps the time of its packet's first listen-before-talk refusal, the clock for the dispatcher's
//! LBT ceiling (ZephCore `Packet::_zc_lbt_since`), and whether the packet has already been sent
//! back to the queue after a transmit that failed (ZephCore `Packet::_zc_tx_retried`).
//!
//! The pool knows whose packet a slot holds. [`PacketPool::queue_outbound`] queues a packet this
//! node originated, [`PacketPool::queue_forward`] one it repeats for others. The mark is set when
//! the packet is queued and stays through every re-queue. It lets forwards be kept out of some
//! slots and be dropped once they have waited too long ([`crate::dispatcher::ForwardLimits`]).
//!
//! Not ported: the inbound queue (ZephCore has no RX delay) and eviction on a full send
//! queue (ZephCore `queueOutbound`): the queue holds as many entries as the pool has
//! packets and handles are unique, so it cannot overflow.

use heapless::Vec;

use crate::packet::Packet;

/// Owning reference to one packet slot in a [`PacketPool`].
///
/// Not `Clone` or `Copy`: every handle must be queued or freed.
#[must_use = "a PacketHandle must be sent or released, or its pool slot leaks"]
#[derive(Debug, PartialEq, Eq)]
pub struct PacketHandle(u8);

impl PacketHandle {
    /// Slot index, for logging and tests.
    pub fn index(&self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    slot: u8,
    priority: u8,
    scheduled_for: u32,
}

/// `N` packets (at most 255) plus a priority queue of outbound handles.
#[derive(Debug)]
pub struct PacketPool<const N: usize = 32> {
    packets: [Packet; N],
    free: Vec<u8, N>,
    outbound: Vec<Entry, N>,
    /// Per slot: when the packet was first refused by listen-before-talk. Cleared when the packet
    /// is first queued, kept across [`PacketPool::requeue_front`].
    lbt_since: [Option<u32>; N],
    /// Per slot: a transmit of the packet failed and it was queued once more. Cleared when the
    /// packet is first queued, kept when it is queued again.
    tx_retried: [bool; N],
    /// Per slot: it holds a packet received from another node that waits here, to be forwarded or
    /// (delayed inbound) to be looked at. Cleared when the slot is allocated or freed.
    foreign: [bool; N],
    /// Per slot: when a forward was first due, kept when it is queued again. Only read for a
    /// queued slot marked in `foreign`.
    first_due: [u32; N],
    /// Slots that [`PacketPool::queue_forward`] leaves to everything else.
    forward_reserve: u8,
}

impl<const N: usize> Default for PacketPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// True if `sched` is still in the future relative to `now` (wrapping).
fn is_future(sched: u32, now: u32) -> bool {
    (sched.wrapping_sub(now) as i32) > 0
}

impl<const N: usize> PacketPool<N> {
    /// A pool with every packet free. `N` must be 1..=255.
    pub fn new() -> Self {
        let mut pool = Self::blank();
        pool.init();
        pool
    }

    /// An all-zero pool with an empty free list, for a `const`/`.bss` blank . Not usable until [`init`](Self::init) has run. `N` must be 1..=255.
    pub const fn blank() -> Self {
        const { assert!(N >= 1 && N <= 255, "pool size must fit a u8 handle") };
        Self {
            packets: [const { Packet::new() }; N],
            free: Vec::new(),
            outbound: Vec::new(),
            lbt_since: [None; N],
            tx_retried: [false; N],
            foreign: [false; N],
            first_due: [0; N],
            forward_reserve: 0,
        }
    }

    /// Frees every packet and empties the outbound queue, in place. Slot 0 is allocated first.
    pub fn init(&mut self) {
        self.free.clear();
        self.outbound.clear();
        self.lbt_since = [None; N];
        self.tx_retried = [false; N];
        self.foreign = [false; N];
        // Push in reverse so slot 0 is allocated first.
        for i in (0..N).rev() {
            // Fits in u8 by the assertion in `blank`; capacity N holds all N slots.
            let _ = self.free.push(i as u8);
        }
    }

    /// Takes a free packet, reset to [`Packet::new`] (`allocNew`).
    pub fn alloc(&mut self) -> Option<PacketHandle> {
        let slot = self.free.pop()?;
        self.packets[usize::from(slot)] = Packet::new();
        self.lbt_since[usize::from(slot)] = None;
        self.tx_retried[usize::from(slot)] = false;
        self.foreign[usize::from(slot)] = false;
        Some(PacketHandle(slot))
    }

    /// Returns a packet to the pool (`free`).
    pub fn free(&mut self, h: PacketHandle) {
        debug_assert!(!self.free.contains(&h.0), "slot freed twice");
        debug_assert!(
            !self.outbound.iter().any(|e| e.slot == h.0),
            "freed a queued slot"
        );
        self.foreign[usize::from(h.0)] = false;
        let pushed = self.free.push(h.0);
        // Only fails for a handle from another pool.
        debug_assert!(pushed.is_ok(), "free list full: foreign handle");
    }

    /// Shared access to a packet.
    pub fn get(&self, h: &PacketHandle) -> &Packet {
        &self.packets[usize::from(h.0)]
    }

    /// Mutable access to a packet.
    pub fn get_mut(&mut self, h: &PacketHandle) -> &mut Packet {
        &mut self.packets[usize::from(h.0)]
    }

    /// Queues a packet this node originated for sending at `scheduled_for` (`queueOutbound`);
    /// lower `priority` numbers go first, and equal priorities in queue order. This is the
    /// packet's first queueing, so its LBT refusal time and its resend mark are cleared (ZephCore
    /// `stampQueued`).
    pub fn queue_outbound(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) {
        self.lbt_since[usize::from(h.0)] = None;
        self.tx_retried[usize::from(h.0)] = false;
        self.foreign[usize::from(h.0)] = false;
        self.requeue_back(h, priority, scheduled_for);
    }

    /// Queues a packet this node repeats for others, as [`queue_outbound`](Self::queue_outbound)
    /// does. If the packets of others already hold every slot outside the forward reserve
    /// ([`crate::dispatcher::ForwardLimits::reserve`]), the packet is freed instead and the
    /// result is false.
    pub fn queue_forward(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) -> bool {
        let slot = usize::from(h.0);
        // Its own slot does not count: it is the one being asked for.
        self.foreign[slot] = false;
        if self.forward_room() == 0 {
            self.free(h);
            return false;
        }
        self.lbt_since[slot] = None;
        self.tx_retried[slot] = false;
        self.foreign[slot] = true;
        self.first_due[slot] = scheduled_for;
        self.requeue_back(h, priority, scheduled_for);
        true
    }

    /// How many more slots the forward reserve lets [`queue_forward`](Self::queue_forward) take;
    /// `usize::MAX` without a reserve. The slots need not be free.
    pub(crate) fn forward_room(&self) -> usize {
        if self.forward_reserve == 0 {
            return usize::MAX;
        }
        let held = self.foreign.iter().filter(|&&f| f).count();
        N.saturating_sub(held + usize::from(self.forward_reserve))
    }

    /// Marks a slot that holds a received packet waiting to be looked at, so it counts against
    /// the slots forwards may take: it may become one.
    pub(crate) fn hold_inbound(&mut self, h: &PacketHandle) {
        self.foreign[usize::from(h.0)] = true;
    }

    /// Ends [`hold_inbound`](Self::hold_inbound): the packet is being looked at, and the slot no
    /// longer counts against the one it may ask for.
    pub(crate) fn release_inbound(&mut self, h: &PacketHandle) {
        self.foreign[usize::from(h.0)] = false;
    }

    /// Slots [`queue_forward`](Self::queue_forward) must leave free of forwards.
    pub(crate) fn set_forward_reserve(&mut self, slots: u8) {
        self.forward_reserve = slots;
    }

    /// Whether the `i`th queued packet is a forward; false if out of range.
    pub fn outbound_is_forward(&self, i: usize) -> bool {
        self.outbound
            .get(i)
            .is_some_and(|e| self.foreign[usize::from(e.slot)])
    }

    /// Whether the `i`th queued packet is a forward that was first due `max_wait_ms` ago or more.
    pub(crate) fn forward_overdue(&self, i: usize, now: u32, max_wait_ms: u32) -> bool {
        self.outbound.get(i).is_some_and(|e| {
            let slot = usize::from(e.slot);
            let due = self.first_due[slot];
            self.foreign[slot] && !is_future(due, now) && now.wrapping_sub(due) >= max_wait_ms
        })
    }

    /// When the `i`th queued packet will have waited `max_wait_ms` (wrapping ms) if it is a
    /// forward; see [`forward_overdue`](Self::forward_overdue).
    pub(crate) fn forward_expiry(&self, i: usize, max_wait_ms: u32) -> Option<u32> {
        let slot = usize::from(self.outbound.get(i)?.slot);
        self.foreign[slot].then(|| self.first_due[slot].wrapping_add(max_wait_ms))
    }

    /// Puts a packet that could not be sent at the back of the queue. Whose packet it is, and
    /// when it was first due and first refused, are kept.
    pub(crate) fn requeue_back(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) {
        debug_assert!(!self.free.contains(&h.0), "queued a free slot");
        let pushed = self.outbound.push(Entry {
            slot: h.0,
            priority,
            scheduled_for,
        });
        // Only fails for a handle from another pool.
        debug_assert!(pushed.is_ok(), "outbound queue full: foreign handle");
    }

    /// Puts a packet that could not be sent back at the front of the queue (ZephCore
    /// `requeueOutbound`), so [`next_outbound`](Self::next_outbound) picks it before any packet of
    /// the same priority. Its LBT refusal time is kept.
    pub fn requeue_front(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) {
        debug_assert!(!self.free.contains(&h.0), "queued a free slot");
        let pushed = self.outbound.insert(
            0,
            Entry {
                slot: h.0,
                priority,
                scheduled_for,
            },
        );
        // Only fails for a handle from another pool.
        debug_assert!(pushed.is_ok(), "outbound queue full: foreign handle");
    }

    /// When the packet was first refused by listen-before-talk since it was queued; `None` if
    /// never.
    pub(crate) fn lbt_since(&self, h: &PacketHandle) -> Option<u32> {
        self.lbt_since[usize::from(h.0)]
    }

    /// Records `now` as the packet's first LBT refusal, unless one is already recorded.
    pub(crate) fn stamp_lbt_since(&mut self, h: &PacketHandle, now: u32) {
        self.lbt_since[usize::from(h.0)].get_or_insert(now);
    }

    /// Claims the one resend a packet gets after a failed transmit: true the first time since it
    /// was queued, false after that. The resend checks the channel afresh, so the LBT refusal time
    /// is cleared with it.
    pub(crate) fn claim_tx_retry(&mut self, h: &PacketHandle) -> bool {
        let slot = usize::from(h.0);
        if self.tx_retried[slot] {
            return false;
        }
        self.tx_retried[slot] = true;
        self.lbt_since[slot] = None;
        true
    }

    /// Removes and returns the due packet with the lowest priority number, earliest queued
    /// first among ties (`PacketQueue::get`), together with its priority so the caller can
    /// requeue it unchanged (ZephCore `Dispatcher.cpp:344-465`).
    pub fn next_outbound(&mut self, now: u32) -> Option<(PacketHandle, u8)> {
        self.next_outbound_where(now, |_, _| true)
    }

    /// [`next_outbound`](Self::next_outbound) among the packets `want` accepts. It gets the packet
    /// and whether it is a forward.
    pub(crate) fn next_outbound_where(
        &mut self,
        now: u32,
        want: impl Fn(&Packet, bool) -> bool,
    ) -> Option<(PacketHandle, u8)> {
        let mut best: Option<(usize, u8)> = None;
        for (j, e) in self.outbound.iter().enumerate() {
            let slot = usize::from(e.slot);
            if is_future(e.scheduled_for, now) || !want(&self.packets[slot], self.foreign[slot]) {
                continue;
            }
            if best.is_none_or(|(_, p)| e.priority < p) {
                best = Some((j, e.priority));
            }
        }
        let (idx, priority) = best?;
        self.remove_outbound(idx).map(|h| (h, priority))
    }

    /// Priority [`next_outbound`](Self::next_outbound) would pick, or 0xFF if none is due.
    pub fn peek_next_outbound_priority(&self, now: u32) -> u8 {
        self.outbound
            .iter()
            .filter(|e| !is_future(e.scheduled_for, now))
            .map(|e| e.priority)
            .min()
            .unwrap_or(0xFF)
    }

    /// Queued packets due at `now` (`getOutboundCount`); see
    /// [`outbound_total`](Self::outbound_total) for all.
    pub fn outbound_count(&self, now: u32) -> usize {
        self.outbound
            .iter()
            .filter(|e| !is_future(e.scheduled_for, now))
            .count()
    }

    /// Total queued packets (`getOutboundTotal`).
    pub fn outbound_total(&self) -> usize {
        self.outbound.len()
    }

    /// Free pool slots (`getFreeCount`).
    pub fn free_count(&self) -> usize {
        self.free.len()
    }

    /// The `i`th queued packet in queue order (`getOutboundByIdx`).
    pub fn outbound_packet(&self, i: usize) -> Option<&Packet> {
        self.outbound
            .get(i)
            .map(|e| &self.packets[usize::from(e.slot)])
    }

    /// Removes the `i`th queued packet, keeping the order of the rest
    /// (`removeOutboundByIdx`).
    pub fn remove_outbound(&mut self, i: usize) -> Option<PacketHandle> {
        if i >= self.outbound.len() {
            return None;
        }
        Some(PacketHandle(self.outbound.remove(i).slot))
    }

    /// Schedule time of the `i`th queued packet (ZephCore `getOutboundSchedule`).
    pub fn outbound_schedule(&self, i: usize) -> Option<u32> {
        self.outbound.get(i).map(|e| e.scheduled_for)
    }

    /// Priority of the `i`th queued packet.
    pub fn outbound_priority(&self, i: usize) -> Option<u8> {
        self.outbound.get(i).map(|e| e.priority)
    }

    /// Changes the schedule time of the `i`th queued packet; false if out of range
    /// (ZephCore `rescheduleOutbound`).
    pub fn reschedule_outbound(&mut self, i: usize, new_scheduled_for: u32) -> bool {
        match self.outbound.get_mut(i) {
            Some(e) => {
                e.scheduled_for = new_scheduled_for;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec as StdVec;

    /// `blank` + `init` is `new`: slot 0 first, every packet free, nothing queued.
    #[test]
    fn blank_then_init_matches_new() {
        let mut blank = PacketPool::<4>::blank();
        assert_eq!(blank.free_count(), 0, "a blank pool owns no free slot yet");
        blank.init();
        let mut new = PacketPool::<4>::new();
        assert_eq!(blank.free_count(), new.free_count());
        assert_eq!(blank.outbound_total(), 0);
        let a = blank.alloc().unwrap();
        let b = new.alloc().unwrap();
        assert_eq!((a.index(), b.index()), (0, 0));
    }

    fn tagged(pool: &mut PacketPool<4>, tag: u8) -> PacketHandle {
        let h = pool.alloc().unwrap();
        pool.get_mut(&h).header = tag;
        h
    }

    /// UNIT-POOL-001.
    #[test]
    fn exhaust_and_reuse() {
        let mut pool = PacketPool::<4>::new();
        let hs: StdVec<_> = (0..4).map(|_| pool.alloc().unwrap()).collect();
        assert_eq!(pool.free_count(), 0);
        assert!(pool.alloc().is_none());
        let mut idx: StdVec<_> = hs.iter().map(PacketHandle::index).collect();
        idx.sort_unstable();
        assert_eq!(idx, [0, 1, 2, 3]);
        for h in hs {
            pool.free(h);
        }
        assert_eq!(pool.free_count(), 4);
        let h = pool.alloc().unwrap();
        assert_eq!(*pool.get(&h), Packet::new());
        pool.free(h);
    }

    #[test]
    fn alloc_resets_packet() {
        let mut pool = PacketPool::<1>::new();
        let h = pool.alloc().unwrap();
        pool.get_mut(&h).payload_len = 9;
        pool.free(h);
        let h = pool.alloc().unwrap();
        assert_eq!(pool.get(&h).payload_len, 0);
        pool.free(h);
    }

    /// UNIT-POOL-002.
    #[test]
    fn only_due_in_priority_then_fifo_order() {
        let mut pool = PacketPool::<4>::new();
        let a = tagged(&mut pool, 1);
        pool.queue_outbound(a, 5, 0);
        let b = tagged(&mut pool, 2);
        pool.queue_outbound(b, 1, 0);
        let c = tagged(&mut pool, 3);
        pool.queue_outbound(c, 1, 0);
        let d = tagged(&mut pool, 4);
        pool.queue_outbound(d, 0, 100);
        assert_eq!(pool.outbound_count(50), 3);
        assert_eq!(pool.outbound_total(), 4);
        assert_eq!(pool.peek_next_outbound_priority(50), 1);
        let mut order = StdVec::new();
        while let Some((h, pri)) = pool.next_outbound(50) {
            assert_eq!(pri, if pool.get(&h).header == 1 { 5 } else { 1 });
            order.push(pool.get(&h).header);
            pool.free(h);
        }
        assert_eq!(order, [2, 3, 1]);
        assert_eq!(pool.peek_next_outbound_priority(50), 0xFF);
        let (h, pri) = pool.next_outbound(100).unwrap();
        assert_eq!(pri, 0);
        assert_eq!(pool.get(&h).header, 4);
        pool.free(h);
        assert_eq!(pool.free_count(), 4);
    }

    /// UNIT-POOL-003.
    #[test]
    fn schedule_wraps_with_clock() {
        let mut pool = PacketPool::<4>::new();
        let a = tagged(&mut pool, 1);
        pool.queue_outbound(a, 0, 10); // just after the wrap
        let now = u32::MAX - 5;
        assert!(pool.next_outbound(now).is_none());
        assert_eq!(pool.outbound_schedule(0), Some(10));
        assert!(pool.reschedule_outbound(0, u32::MAX - 2));
        assert!(!pool.reschedule_outbound(1, 0));
        assert!(pool.next_outbound(now).is_none());
        let (h, _) = pool.next_outbound(2).unwrap();
        pool.free(h);
    }

    #[test]
    fn remove_by_index_keeps_order() {
        let mut pool = PacketPool::<4>::new();
        for t in 1..=3 {
            let h = tagged(&mut pool, t);
            pool.queue_outbound(h, 2, 0);
        }
        assert!(pool.remove_outbound(3).is_none());
        let h = pool.remove_outbound(1).unwrap();
        assert_eq!(pool.get(&h).header, 2);
        pool.free(h);
        assert_eq!(pool.outbound_packet(0).unwrap().header, 1);
        assert_eq!(pool.outbound_packet(1).unwrap().header, 3);
        assert!(pool.outbound_packet(2).is_none());
        assert_eq!(pool.outbound_priority(0), Some(2));
        while let Some((h, _)) = pool.next_outbound(0) {
            pool.free(h);
        }
    }

    /// UNIT-POOL-004: every slot is always either free or queued.
    #[test]
    fn ownership_conserved() {
        let mut pool = PacketPool::<4>::new();
        let mut seed = 12345u32;
        let mut held: StdVec<PacketHandle> = StdVec::new();
        for step in 0..500u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            match (seed >> 16) % 4 {
                0 => held.extend(pool.alloc()),
                1 => {
                    if let Some(h) = held.pop() {
                        pool.queue_outbound(h, (seed >> 8) as u8, step);
                    }
                }
                2 => held.extend(pool.next_outbound(step).map(|(h, _)| h)),
                _ => {
                    if let Some(h) = held.pop() {
                        pool.free(h);
                    }
                }
            }
            assert_eq!(pool.free_count() + pool.outbound_total() + held.len(), 4);
        }
    }

    #[test]
    fn peek_matches_next_when_some_not_due() {
        let mut pool = PacketPool::<4>::new();
        for (tag, pri, at) in [(1, 0, 100), (2, 3, 0), (3, 2, 0), (4, 1, 200)] {
            let h = tagged(&mut pool, tag);
            pool.queue_outbound(h, pri, at);
        }
        for now in [0, 99, 100, 150, 200] {
            let peek = pool.peek_next_outbound_priority(now);
            match pool.next_outbound(now) {
                Some((h, pri)) => {
                    assert_eq!(peek, pri);
                    pool.queue_outbound(h, pri, 0); // requeue unchanged
                }
                None => assert_eq!(peek, 0xFF),
            }
        }
        while let Some((h, _)) = pool.next_outbound(1000) {
            pool.free(h);
        }
    }

    /// A front re-queue goes ahead of equal priorities but not of a lower priority number, and
    /// only due entries compete.
    #[test]
    fn requeue_front_goes_first_among_equals() {
        let mut pool = PacketPool::<4>::new();
        for (tag, pri) in [(1, 2), (2, 2), (3, 1)] {
            let h = tagged(&mut pool, tag);
            pool.queue_outbound(h, pri, 0);
        }
        let h = tagged(&mut pool, 4);
        pool.requeue_front(h, 2, 0);
        assert_eq!(pool.outbound_packet(0).unwrap().header, 4);
        let mut order = StdVec::new();
        while let Some((h, _)) = pool.next_outbound(0) {
            order.push(pool.get(&h).header);
            pool.free(h);
        }
        assert_eq!(order, [3, 4, 1, 2]);

        // A front entry that is not due yet does not block the others.
        let a = tagged(&mut pool, 1);
        pool.queue_outbound(a, 2, 0);
        let b = tagged(&mut pool, 2);
        pool.requeue_front(b, 2, 50);
        let (h, _) = pool.next_outbound(10).unwrap();
        assert_eq!(pool.get(&h).header, 1);
        pool.free(h);
        let (h, _) = pool.next_outbound(50).unwrap();
        assert_eq!(pool.get(&h).header, 2);
        pool.free(h);
        assert_eq!(pool.free_count(), 4);
    }

    /// The LBT refusal time is set once, survives a front re-queue, and is cleared by a first
    /// queueing, a fresh allocation and `init`.
    #[test]
    fn lbt_since_survives_requeue_only() {
        let mut pool = PacketPool::<2>::new();
        let h = pool.alloc().unwrap();
        assert_eq!(pool.lbt_since(&h), None);
        pool.stamp_lbt_since(&h, 0);
        pool.stamp_lbt_since(&h, 70); // only the first refusal counts
        assert_eq!(pool.lbt_since(&h), Some(0));
        pool.requeue_front(h, 1, 5);
        let (h, _) = pool.next_outbound(5).unwrap();
        assert_eq!(pool.lbt_since(&h), Some(0));
        pool.queue_outbound(h, 1, 5);
        let (h, _) = pool.next_outbound(5).unwrap();
        assert_eq!(pool.lbt_since(&h), None);
        pool.stamp_lbt_since(&h, 9);
        let slot = h.index();
        pool.free(h);
        let h = pool.alloc().unwrap();
        assert_eq!(h.index(), slot);
        assert_eq!(pool.lbt_since(&h), None, "a fresh packet has no refusal");
        pool.stamp_lbt_since(&h, 9);
        pool.free(h);
        pool.init();
        let h = pool.alloc().unwrap();
        assert_eq!(pool.lbt_since(&h), None);
        pool.free(h);
    }

    /// The mark of a forward is set when it is queued, survives every re-queue, and goes with the
    /// packet.
    #[test]
    fn forward_mark_follows_the_packet() {
        let mut pool = PacketPool::<4>::new();
        let own = tagged(&mut pool, 1);
        pool.queue_outbound(own, 1, 10);
        let fwd = tagged(&mut pool, 2);
        assert!(pool.queue_forward(fwd, 0, 10));
        assert_eq!(
            [0, 1, 2].map(|i| pool.outbound_is_forward(i)),
            [false, true, false]
        );
        let (h, pri) = pool.next_outbound(10).unwrap();
        pool.requeue_front(h, pri, 500);
        assert!(pool.outbound_is_forward(0));
        assert!(!pool.forward_overdue(0, 109, 100));
        assert!(pool.forward_overdue(0, 110, 100), "from the first due time");
        assert!(!pool.forward_overdue(1, 110, 100), "never a local packet");
        let (h, pri) = pool.next_outbound(500).unwrap();
        pool.requeue_back(h, pri, 900);
        assert!(pool.outbound_is_forward(1));
        let h = pool.remove_outbound(1).unwrap();
        let slot = h.index();
        pool.free(h);
        let h = pool.alloc().unwrap();
        assert_eq!(h.index(), slot);
        pool.queue_outbound(h, 0, 0);
        assert!(!pool.outbound_is_forward(1), "the slot was reused");
    }

    /// A refused forward gives its slot back; one that was sent makes room for another.
    #[test]
    fn forwards_stop_at_the_reserve() {
        let mut pool = PacketPool::<4>::new();
        pool.set_forward_reserve(2);
        for tag in 0..2 {
            let h = tagged(&mut pool, tag);
            assert!(pool.queue_forward(h, 0, 0));
        }
        let h = tagged(&mut pool, 9);
        assert!(!pool.queue_forward(h, 0, 0));
        assert_eq!((pool.free_count(), pool.outbound_total()), (2, 2));
        // On the air it still holds its slot.
        let (sent, _) = pool.next_outbound(0).unwrap();
        let h = tagged(&mut pool, 9);
        assert!(!pool.queue_forward(h, 0, 0));
        pool.free(sent);
        let h = tagged(&mut pool, 9);
        assert!(pool.queue_forward(h, 0, 0));
        // A reserve of the whole pool or more forwards nothing, and does not overflow.
        pool.set_forward_reserve(u8::MAX);
        let h = tagged(&mut pool, 9);
        assert!(!pool.queue_forward(h, 0, 0));
    }

    #[test]
    fn fifo_ties_survive_middle_removal() {
        let mut pool = PacketPool::<4>::new();
        for t in 1..=4 {
            let h = tagged(&mut pool, t);
            pool.queue_outbound(h, 1, 0);
        }
        let h = pool.remove_outbound(1).unwrap();
        pool.free(h);
        let mut order = StdVec::new();
        while let Some((h, _)) = pool.next_outbound(0) {
            order.push(pool.get(&h).header);
            pool.free(h);
        }
        assert_eq!(order, [1, 3, 4]);
    }
}
