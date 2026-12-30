//! Dispatcher: receive drain, outbound scheduling, duty cycle, CAD/LBT retry (upstream
//! `Dispatcher.cpp`, with ZephCore's fences and policies selectable through
//! [`DispatchHandler`]).
//!
//! The [`Dispatcher`] owns the radio, the packet pool, the delayed-inbound queue and one
//! receive slot. [`crate::mesh::Mesh`] wraps it; it is public so dispatcher-level behaviour can
//! be driven and tested on its own (the ZephCore `UNIT-DISPATCH-*` cases).
//!
//! # Policies
//!
//! Every hook on [`DispatchHandler`] defaults to upstream behaviour. ZephCore's behaviour is
//! selected per hook:
//!
//! | ZephCore behaviour | Hook |
//! |---|---|
//! | no RX delay / inbound queue | [`DispatchHandler::rx_delay_ms`] returns 0 |
//! | front requeue on LBT refusal, hold until the retry, retry counted from the reception end, `recover_rx_state` when the radio looks stuck, final RX gate, 300 ms TX-timeout floor | [`DispatchHandler::lbt_refusal`] = [`LbtRefusal::Requeue`] |
//! | LBT slot draw for a retry | [`DispatchHandler::cad_fail_retry_delay_ms`] (given [`Radio::lbt_slot_ms`]) |
//! | a busy channel pauses the backoff instead of restarting it | [`LbtRefusal::Requeue`], [`Radio::last_rx_start_ms`], capped by [`DispatchHandler::lbt_window_ms`] |
//! | one resend after a failed transmit | [`LbtRefusal::Requeue`] |
//! | stuck-radio bound (`getRxStuckDuration`) | [`DispatchHandler::rx_stuck_duration_ms`] |
//! | send without LBT after a long refusal (`cad.ceiling`) | [`DispatchHandler::lbt_ceiling_ms`] |
//! | starvation escalation | [`DispatchHandler::tx_starvation_ms`] + [`DispatchHandler::on_tx_starvation`] |
//! | percentage duty cycle, admin exemption | [`DispatchHandler::duty_cycle`] = [`DutyCycle::Percent`] |
//! | charge modem airtime, not wall time | [`DispatchHandler::airtime_accounting`] = [`AirtimeAccounting::Reported`] |
//! | deadline-driven maintenance | [`DispatchHandler::deadline_maintenance`] = `true` |
//!
//! Neither upstream nor ZephCore limits what forwards may take of the pool. A firmware that wants
//! that sets [`DispatchHandler::forward_limits`].
//!
//! # Fences applied whatever the policy
//!
//! These change nothing on valid input, or only make a failure path safe:
//! - Received frames are parsed with ZephCore's bounds ([`try_parse_packet`], `Dispatcher.cpp:518,528`).
//! - The receive ring is drained completely on each [`Dispatcher::poll`], and every due delayed
//!   inbound packet is processed (upstream handles one of each per `loop()`). A scenario
//!   differential that needs upstream's interleaving should deliver one frame per poll.
//! - A TX that produced no outcome is timed out only once the radio reports it is no longer
//!   transmitting (ZephCore `Dispatcher.cpp:454`). This keeps a late outcome from being
//!   attributed to the next frame. The timeout itself is upstream's `est_airtime * 3 / 2`; the
//!   [`MIN_TX_TIMEOUT_MS`] floor applies only under [`LbtRefusal::Requeue`].
//! - Times are wrapping `u32` ms. The CAD and LBT busy-start markers are `Option`s, not the
//!   `0` sentinel upstream uses (which misfires when the clock reads exactly 0).
//! - A retransmit delay is a full `u32`. Upstream packs it into 24 bits of `DispatcherAction`,
//!   which corrupts the priority above about 4.6 hours.
//!
//! # Not ported
//!
//! `ACTION_MANUAL_HOLD`, `setCADEnabled`/`resetAGC` (not on the frozen
//! [`Radio`] trait; AGC hygiene belongs to [`Radio::maintenance`]), and ZephCore's CAD-offset
//! persistence (radio control, outside the [`Radio`] trait).

use heapless::Vec;

use crate::consts::{
    MAX_PACKET_PAYLOAD, MAX_PATH_SIZE, MAX_TRANS_UNIT, PATH_COUNT_MASK, PATH_SIZE_SHIFT,
    PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_CONTROL, PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE,
    PAYLOAD_VER_1, PH_ROUTE_MASK, PH_VER_MASK, PH_VER_SHIFT, ROUTE_TYPE_TRANSPORT_DIRECT,
    ROUTE_TYPE_TRANSPORT_FLOOD,
};
use crate::packet::Packet;
use crate::pool::{PacketHandle, PacketPool};
use crate::radio::{Radio, TxOutcome, TxStartError};
use crate::rng::Rng;
use crate::time::{MillisClock, RtcClock};

/// `_err_flags` bit: a packet could not be allocated (`ERR_EVENT_FULL`).
pub const ERR_EVENT_FULL: u16 = 1 << 0;
/// `_err_flags` bit: the channel stayed busy past the CAD limit (`ERR_EVENT_CAD_TIMEOUT`).
pub const ERR_EVENT_CAD_TIMEOUT: u16 = 1 << 1;
/// `_err_flags` bit: the radio left receive mode for too long (`ERR_EVENT_STARTRX_TIMEOUT`).
pub const ERR_EVENT_STARTRX_TIMEOUT: u16 = 1 << 2;
/// `_err_flags` bit for the role's own diagnostics (`ERR_EVENT_DIAG1`, MeshCore 1.19): the
/// servers set it when a known client sends a text that fails the text check. The dispatcher
/// never sets it; a role raises it with an `add_err_flags` method
/// ([`Dispatcher::add_err_flags`], [`crate::mesh::MeshCtx::add_err_flags`],
/// [`crate::mesh::Mesh::add_err_flags`]).
pub const ERR_EVENT_DIAG1: u16 = 1 << 8;

/// Upper bound on the score-based RX delay (`MAX_RX_DELAY_MILLIS`).
pub const MAX_RX_DELAY_MS: u32 = 32_000;
/// RX delays below this are processed immediately (`Dispatcher.cpp:278`).
pub const RX_DELAY_IMMEDIATE_BELOW_MS: u32 = 50;
/// Budget kept back after a TX under [`DutyCycle::AirtimeBudgetFactor`] (`MIN_TX_BUDGET_RESERVE_MS`).
pub const MIN_TX_BUDGET_RESERVE_MS: u32 = 100;
/// A TX needs `est_airtime(MAX_TRANS_UNIT) / 2` of budget (`MIN_TX_BUDGET_AIRTIME_DIV`).
const MIN_TX_BUDGET_AIRTIME_DIV: u32 = 2;
/// Noise-floor calibration period when maintenance is not deadline-driven
/// (`NOISE_FLOOR_CALIB_INTERVAL`).
pub const NOISE_FLOOR_CALIB_INTERVAL_MS: u32 = 2_000;
/// The radio counts as stalled after this long out of receive mode (`RADIO_STALL_THRESHOLD_MS`).
pub const RADIO_STALL_THRESHOLD_MS: u32 = 8_000;
/// A reception end stamp older than this is ignored: the retry counts from now instead
/// (ZephCore `msSinceRxEnd`).
pub const RX_END_LAG_MAX_MS: u32 = 2_000;
/// Slot width assumed when the radio does not know its own ([`Radio::lbt_slot_ms`] is 0) and a
/// stopped backoff is rounded to whole slots (ZephCore `LBT_BACKOFF_SLOT_FALLBACK_MS`).
pub const LBT_SLOT_FALLBACK_MS: u32 = 10;
/// Floor on the TX timeout under [`LbtRefusal::Requeue`] (ZephCore `Dispatcher.cpp:750`);
/// upstream has none.
pub const MIN_TX_TIMEOUT_MS: u32 = 300;

/// Clocks and randomness lent to the mesh for one call.
pub struct Env<'a> {
    /// Monotonic millisecond clock.
    pub ms: &'a dyn MillisClock,
    /// Wall clock, for advert timestamps.
    pub rtc: &'a mut dyn RtcClock,
    /// Random source, for jitter and path-return blobs.
    pub rng: &'a mut dyn Rng,
}

/// When the caller should next call [`Dispatcher::poll`] (or [`crate::mesh::Mesh::poll`]).
///
/// Radio events (a frame received, a TX concluded) always warrant a poll as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// Work is ready now.
    Now,
    /// Poll at this millisecond timestamp (wrapping).
    At(u32),
    /// Nothing scheduled; wait for a radio event or a new send.
    Idle,
}

/// How the transmit budget is computed (`getAirtimeBudgetFactor` / ZephCore `getDutyCyclePercent`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DutyCycle {
    /// Upstream: duty cycle is `1 / (1 + factor)`, computed in `f32`; after each TX the next TX
    /// waits until [`MIN_TX_BUDGET_RESERVE_MS`] of budget is back.
    AirtimeBudgetFactor(f32),
    /// ZephCore: duty cycle in percent, integer arithmetic; `0` disables the gate. Admin packets
    /// (REQ, RESPONSE, ANON_REQ, CONTROL) may bypass it, as `admin_exempt` says.
    Percent {
        /// Duty cycle in percent.
        pct: u8,
        /// Which admin packets bypass the gate.
        admin_exempt: AdminExempt,
    },
}

/// Which admin packets ([`is_admin_packet`]) may go out on a spent [`DutyCycle::Percent`] budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdminExempt {
    /// ZephCore (`txBudgetAllowsSend`): while any admin packet is due, one repeated for another
    /// node included, the gate is open to the whole queue. The packet sent is the one with the
    /// best priority, which need not be the admin packet, and the gate stays open until that has
    /// gone out as well.
    #[default]
    AnyDue,
    /// Only an admin packet this node originated goes out on a spent budget, and nothing else
    /// does because of it.
    Local,
    /// None: every packet waits for budget.
    Never,
}

impl Default for DutyCycle {
    /// Upstream's factor of 1.0: a 50 % duty cycle.
    fn default() -> Self {
        Self::AirtimeBudgetFactor(1.0)
    }
}

/// What to do when the channel is busy at transmit time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LbtRefusal {
    /// Upstream: a refused or failed start drops the packet. The busy check runs after the
    /// `next_tx_time` gate, and a CAD timeout forces the TX.
    #[default]
    Drop,
    /// ZephCore 1.18.3 and later (`Dispatcher.cpp:380-422,482-641`):
    /// - A refused packet goes back to the front of its queue, due at once, and every transmit
    ///   is held until the retry time drawn by [`DispatchHandler::cad_fail_retry_delay_ms`]. A
    ///   hold ends when its time is reached.
    /// - A busy channel or a refusal also waits for the reception to end
    ///   ([`Radio::rx_end_seq`]); the hold then restarts from the reception's end
    ///   ([`Radio::last_rx_end_ms`]). It lasts what was left of the backoff when that reception
    ///   began ([`Radio::last_rx_start_ms`]), so a busy channel pauses a backoff and does not
    ///   restart it (ZephCore 1.19.2). It is a fresh draw when that cannot be known.
    /// - The RX-busy wait calls [`Radio::recover_rx_state`] and sends once the channel has been
    ///   busy for [`DispatchHandler::rx_stuck_duration_ms`] with no reception ending.
    /// - The busy state is checked again just before the start (final gate).
    /// - A packet first refused [`DispatchHandler::lbt_ceiling_ms`] ago or more is sent with
    ///   [`Radio::start_send_raw_no_lbt`].
    /// - The TX timeout has a [`MIN_TX_TIMEOUT_MS`] floor.
    /// - A packet whose transmit started and then failed or timed out goes back to the front of
    ///   its queue once, due at once and with a normal channel check. A second failure drops it
    ///   (ZephCore 1.19.2). Neither failure is charged to the duty cycle.
    Requeue,
}

/// Which airtime a completed TX is charged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AirtimeAccounting {
    /// Upstream: wall time from start to the outcome being seen.
    #[default]
    WallClock,
    /// ZephCore: the modem's computed airtime for the frame, `est_airtime_ms(raw_len)`,
    /// which excludes LBT, ISR and SPI latency (ZephCore `Dispatcher.cpp:431-433`). The
    /// `airtime_ms` the radio puts in [`TxOutcome::Sent`] is measured from SetTx to TX_DONE and
    /// includes that latency, so it is not used.
    Reported,
}

/// Dispatcher counters (`getNumSentFlood` and friends).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DispatcherStats {
    /// Flood packets sent.
    pub sent_flood: u32,
    /// Direct packets sent.
    pub sent_direct: u32,
    /// Flood packets received.
    pub recv_flood: u32,
    /// Direct packets received.
    pub recv_direct: u32,
    /// Total airtime charged for sent packets, ms.
    pub total_air_ms: u32,
    /// Estimated airtime of received packets, ms.
    pub rx_air_ms: u32,
    /// Remaining TX budget, ms. Reads 0 until the first poll has initialised it.
    pub tx_budget_ms: u32,
    /// `ERR_EVENT_*` bits.
    pub err_flags: u16,
}

/// Listen-before-talk counters (ZephCore `get lbt.stats`, the dispatcher's part:
/// `streak:%ums max:%ums ref:%u ceil:%u`). See [`Dispatcher::lbt_stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LbtStats {
    /// How long the current run of refusals has lasted, ms; 0 when none is running.
    pub streak_ms: u32,
    /// Longest run of refusals since the last reset, including the current one, ms.
    pub max_ms: u32,
    /// Refusals since the last transmit that got out on a clear channel (saturates at 255).
    pub refusals: u8,
    /// Transmits started with [`Radio::start_send_raw_no_lbt`] because of the LBT ceiling and not
    /// refused by the radio, failed ones included. Whether the channel check was really skipped is
    /// up to the radio: the default of that method still does it.
    pub forced: u32,
}

/// What packets repeated for other nodes may take of the packet pool. The default is no limit, as
/// upstream and ZephCore: while the channel stays busy, forwards then pile up until no slot is
/// left, and every received frame is lost, requests to this node included.
///
/// Packets this node originated are never limited.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardLimits {
    /// A forward still queued this long after it was first due is dropped
    /// ([`DispatchHandler::log_tx_fail`]). 0 means never.
    pub max_wait_ms: u32,
    /// Pool slots forwards never take. A frame is received into a slot before anyone knows
    /// whether it is for this node, so the reserve must cover that slot as well as the replies.
    /// A forward that finds no slot outside the reserve is dropped and sets [`ERR_EVENT_FULL`].
    /// [`crate::mesh`] forwards a copy heard later, unless this node has read the packet itself.
    pub reserve: u8,
}

/// What to do with a received packet once [`DispatchHandler::on_recv`] has seen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvAction {
    /// Return its slot to the pool (`ACTION_RELEASE`).
    Release,
    /// Queue the (possibly modified) packet for retransmission (`ACTION_RETRANSMIT_DELAYED`).
    Retransmit {
        /// Queue priority; lower goes first.
        priority: u8,
        /// Delay before it becomes due, ms.
        delay_ms: u32,
    },
}

/// Upstream `calcRxDelay`: `(10^(0.85 - score) - 1) * airtime`, truncated, negatives as 0.
///
/// Evaluated in `f64` like the C++ (`pow` takes doubles; `0.85f - score` is `f32`). `pow` is
/// replaced by an in-crate `exp` accurate to a few ulp, so a result within about `1e-12` of an
/// integer could truncate differently from libm.
pub fn upstream_rx_delay_ms(score: f32, airtime_ms: u32) -> u32 {
    let x = f64::from(0.85f32 - score);
    let v = (pow10(x) - 1.0) * f64::from(airtime_ms);
    // `as` saturates (C's (int) is undefined out of range); negative means "no delay".
    let d = v as i32;
    if d < 0 { 0 } else { d as u32 }
}

// fdlibm's split of ln 2: `LN_2_HI` has its low 32 bits zero, so `k * LN_2_HI` is exact.
const LN_2_HI: f64 = f64::from_bits(0x3FE6_2E42_FEE0_0000);
const LN_2_LO: f64 = f64::from_bits(0x3DEA_39EF_3579_3C76);
const LN_10: f64 = core::f64::consts::LN_10;

fn pow10(x: f64) -> f64 {
    exp(x * LN_10)
}

/// `e^x` without libm: range reduction by `ln 2`, then a Taylor series on `|r| <= ln2 / 2`.
fn exp(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x > 709.0 {
        return f64::INFINITY;
    }
    if x < -745.0 {
        return 0.0;
    }
    let kf = x * core::f64::consts::LOG2_E;
    let k = (if kf < 0.0 { kf - 0.5 } else { kf + 0.5 }) as i32;
    let r = (x - f64::from(k) * LN_2_HI) - f64::from(k) * LN_2_LO;
    let mut term = 1.0;
    let mut sum = 1.0;
    for n in 1..=20 {
        term *= r / f64::from(n);
        sum += term;
    }
    scale_pow2(sum, k)
}

/// `v * 2^k` for `k` in `-1100..=1024`, in two steps so subnormal results are reached.
fn scale_pow2(v: f64, k: i32) -> f64 {
    let pow2 = |e: i32| f64::from_bits(((e + 1023) as u64) << 52);
    if k > 1023 {
        v * pow2(1023) * pow2(k - 1023)
    } else if k < -1022 {
        v * pow2(-1022) * pow2((k + 1022).max(-1022))
    } else {
        v * pow2(k)
    }
}

/// Parses a received frame as `Dispatcher::tryParsePacket` with ZephCore's bounds
/// (`Dispatcher.cpp:517-559`).
///
/// Rejects frames shorter than 2 or longer than [`MAX_TRANS_UNIT`] bytes, payload versions above
/// V1, transport routes shorter than 6 bytes, the reserved path hash size, and paths over
/// [`MAX_PATH_SIZE`] or past the frame. Unlike [`Packet::read_from`], an empty payload is
/// accepted (`{9, 0}` parses). `pkt` is only written on success, and `snr_q4` is left alone.
pub fn try_parse_packet(pkt: &mut Packet, raw: &[u8]) -> bool {
    let len = raw.len();
    if !(2..=MAX_TRANS_UNIT).contains(&len) {
        return false;
    }
    let header = raw[0];
    if (header >> PH_VER_SHIFT) & PH_VER_MASK > PAYLOAD_VER_1 {
        return false;
    }
    let mut i = 1;
    let mut codes = [0u16; 2];
    if matches!(
        header & PH_ROUTE_MASK,
        ROUTE_TYPE_TRANSPORT_FLOOD | ROUTE_TYPE_TRANSPORT_DIRECT
    ) {
        if len < 6 {
            return false;
        }
        codes[0] = u16::from_le_bytes([raw[1], raw[2]]);
        codes[1] = u16::from_le_bytes([raw[3], raw[4]]);
        i += 4;
    }
    let path_len = raw[i];
    i += 1;
    let mode = path_len >> PATH_SIZE_SHIFT;
    if mode == 3 {
        return false;
    }
    let path_bytes = usize::from(path_len & PATH_COUNT_MASK) * (usize::from(mode) + 1);
    if path_bytes > MAX_PATH_SIZE || i + path_bytes > len {
        return false;
    }
    let payload_len = len - i - path_bytes;
    if payload_len > MAX_PACKET_PAYLOAD {
        return false;
    }
    pkt.header = header;
    pkt.transport_codes = codes;
    pkt.path_len = path_len;
    pkt.path[..path_bytes].copy_from_slice(&raw[i..i + path_bytes]);
    i += path_bytes;
    // Fits in u8: at most MAX_PACKET_PAYLOAD (184).
    pkt.payload_len = payload_len as u8;
    pkt.payload[..payload_len].copy_from_slice(&raw[i..]);
    true
}

/// Whether ZephCore exempts a packet type from the duty-cycle gate (`isAdminPacket`).
pub fn is_admin_packet(pkt: &Packet) -> bool {
    matches!(
        pkt.payload_type(),
        PAYLOAD_TYPE_REQ | PAYLOAD_TYPE_RESPONSE | PAYLOAD_TYPE_ANON_REQ | PAYLOAD_TYPE_CONTROL
    )
}

/// True once `now` is strictly past `t` (`millisHasNowPassed`).
fn has_passed(now: u32, t: u32) -> bool {
    (now.wrapping_sub(t) as i32) > 0
}

/// True while `t` is not yet reached (`StaticPoolPacketManager`'s "scheduled for future").
fn is_future(t: u32, now: u32) -> bool {
    (t.wrapping_sub(now) as i32) > 0
}

/// Milliseconds from `now` to `deadline`, 0 if already passed (ZephCore `maintenanceUntil`).
pub(crate) fn ms_until(now: u32, deadline: u32) -> u32 {
    let r = deadline.wrapping_sub(now) as i32;
    if r <= 0 { 0 } else { r as u32 }
}

/// Earliest of several wrapping timestamps relative to `now`.
struct Soonest {
    now: u32,
    best: Option<u32>,
}

impl Soonest {
    fn new(now: u32) -> Self {
        Self { now, best: None }
    }

    fn at(&mut self, t: u32) {
        let d = ms_until(self.now, t);
        if self.best.is_none_or(|b| d < ms_until(self.now, b)) {
            self.best = Some(t);
        }
    }

    fn wake(self) -> Wake {
        match self.best {
            None => Wake::Idle,
            Some(t) if ms_until(self.now, t) == 0 => Wake::Now,
            Some(t) => Wake::At(t),
        }
    }
}

/// Pool operations without the pool's size parameter, so [`DispatchIo`] and
/// [`crate::mesh::MeshCtx`] need no const generic.
pub(crate) trait PoolOps {
    fn alloc(&mut self) -> Option<PacketHandle>;
    fn free(&mut self, h: PacketHandle);
    fn get(&self, h: &PacketHandle) -> &Packet;
    fn get_mut(&mut self, h: &PacketHandle) -> &mut Packet;
    fn queue_outbound(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32);
    fn queue_forward(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) -> bool;
    fn forward_room(&self) -> usize;
    fn free_count(&self) -> usize;
    fn outbound_total(&self) -> usize;
    fn outbound_packet(&self, i: usize) -> Option<&Packet>;
    fn outbound_schedule(&self, i: usize) -> Option<u32>;
    fn remove_outbound(&mut self, i: usize) -> Option<PacketHandle>;
}

impl<const N: usize> PoolOps for PacketPool<N> {
    fn alloc(&mut self) -> Option<PacketHandle> {
        PacketPool::alloc(self)
    }
    fn free(&mut self, h: PacketHandle) {
        PacketPool::free(self, h)
    }
    fn get(&self, h: &PacketHandle) -> &Packet {
        PacketPool::get(self, h)
    }
    fn get_mut(&mut self, h: &PacketHandle) -> &mut Packet {
        PacketPool::get_mut(self, h)
    }
    fn queue_outbound(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) {
        PacketPool::queue_outbound(self, h, priority, scheduled_for)
    }
    fn queue_forward(&mut self, h: PacketHandle, priority: u8, scheduled_for: u32) -> bool {
        PacketPool::queue_forward(self, h, priority, scheduled_for)
    }
    fn forward_room(&self) -> usize {
        PacketPool::forward_room(self)
    }
    fn free_count(&self) -> usize {
        PacketPool::free_count(self)
    }
    fn outbound_total(&self) -> usize {
        PacketPool::outbound_total(self)
    }
    fn outbound_packet(&self, i: usize) -> Option<&Packet> {
        PacketPool::outbound_packet(self, i)
    }
    fn outbound_schedule(&self, i: usize) -> Option<u32> {
        PacketPool::outbound_schedule(self, i)
    }
    fn remove_outbound(&mut self, i: usize) -> Option<PacketHandle> {
        PacketPool::remove_outbound(self, i)
    }
}

/// What the duty cycle lets [`Dispatcher::check_send`] do.
enum DutyGate {
    /// Send whatever is next.
    Open,
    /// The budget is spent: send only an admin packet of this node's own ([`AdminExempt::Local`]).
    LocalAdminOnly,
    /// Send nothing; look again at this time.
    Closed(u32),
}

/// Queue validation and insertion shared by [`Dispatcher::send_packet`], [`DispatchIo`] and
/// [`crate::mesh::MeshCtx`] (`Dispatcher::sendPacket`).
pub(crate) fn send_packet_into(
    pool: &mut dyn PoolOps,
    h: PacketHandle,
    priority: u8,
    delay_ms: u32,
    now: u32,
) {
    let p = pool.get(&h);
    if !Packet::is_valid_path_len(p.path_len) || usize::from(p.payload_len) > MAX_PACKET_PAYLOAD {
        pool.free(h);
    } else {
        pool.queue_outbound(h, priority, now.wrapping_add(delay_ms));
    }
}

/// Queues a packet repeated for another node. False, with the packet freed and
/// [`ERR_EVENT_FULL`] set, if forwards may not take another slot ([`ForwardLimits::reserve`]).
pub(crate) fn queue_forward_into(
    pool: &mut dyn PoolOps,
    err_flags: &mut u16,
    h: PacketHandle,
    priority: u8,
    scheduled_for: u32,
) -> bool {
    let queued = pool.queue_forward(h, priority, scheduled_for);
    if !queued {
        *err_flags |= ERR_EVENT_FULL;
    }
    queued
}

/// Milliseconds since the radio's last reception ended (ZephCore `msSinceRxEnd`): 0 when the
/// radio has no stamp or the stamp is over [`RX_END_LAG_MAX_MS`] old.
pub(crate) fn ms_since_rx_end(radio: &dyn Radio, now: u32) -> u32 {
    let end = radio.last_rx_end_ms();
    let lag = now.wrapping_sub(end);
    if end == 0 || lag > RX_END_LAG_MAX_MS {
        0
    } else {
        lag
    }
}

/// Allocation that records [`ERR_EVENT_FULL`] on exhaustion (`obtainNewPacket`).
pub(crate) fn obtain_into(pool: &mut dyn PoolOps, err_flags: &mut u16) -> Option<PacketHandle> {
    let h = pool.alloc();
    if h.is_none() {
        *err_flags |= ERR_EVENT_FULL;
    }
    h
}

/// What [`DispatchHandler::on_recv`] may touch: the pool, clocks, RNG and the radio's airtime
/// estimate. It does not include the packet being dispatched.
pub struct DispatchIo<'a> {
    pub(crate) pool: &'a mut dyn PoolOps,
    pub(crate) radio: &'a dyn Radio,
    pub(crate) ms: &'a dyn MillisClock,
    pub(crate) rtc: &'a mut dyn RtcClock,
    pub(crate) rng: &'a mut dyn Rng,
    pub(crate) err_flags: &'a mut u16,
}

impl DispatchIo<'_> {
    /// Current millisecond time.
    pub fn millis(&self) -> u32 {
        self.ms.millis()
    }

    /// The random source.
    pub fn rng(&mut self) -> &mut dyn Rng {
        &mut *self.rng
    }

    /// The wall clock.
    pub fn rtc(&mut self) -> &mut dyn RtcClock {
        &mut *self.rtc
    }

    /// Estimated airtime of a frame of `len` bytes.
    pub fn airtime_ms(&self, len: usize) -> u32 {
        self.radio.est_airtime_ms(len)
    }

    /// Free pool slots.
    pub fn free_slots(&self) -> usize {
        self.pool.free_count()
    }

    /// The radio's listen-before-talk slot width ([`Radio::lbt_slot_ms`]); 0 means unknown.
    pub fn lbt_slot_ms(&self) -> u32 {
        self.radio.lbt_slot_ms()
    }

    /// Milliseconds since the last reception ended; 0 when unknown or over
    /// [`RX_END_LAG_MAX_MS`] ago (ZephCore `msSinceRxEnd`).
    pub fn ms_since_rx_end(&self) -> u32 {
        ms_since_rx_end(self.radio, self.ms.millis())
    }

    /// Allocates an empty packet; sets [`ERR_EVENT_FULL`] if none is free.
    pub fn obtain_new_packet(&mut self) -> Option<PacketHandle> {
        obtain_into(self.pool, self.err_flags)
    }

    /// Sets `bits` in the dispatcher's `ERR_EVENT_*` flags (`_err_flags |= bits`), e.g.
    /// [`ERR_EVENT_DIAG1`]. They stay set until [`Dispatcher::reset_stats`].
    pub fn add_err_flags(&mut self, bits: u16) {
        *self.err_flags |= bits;
    }

    /// Returns a packet to the pool.
    pub fn release(&mut self, h: PacketHandle) {
        self.pool.free(h);
    }

    /// Shared access to an owned packet.
    pub fn packet(&self, h: &PacketHandle) -> &Packet {
        self.pool.get(h)
    }

    /// Mutable access to an owned packet.
    pub fn packet_mut(&mut self, h: &PacketHandle) -> &mut Packet {
        self.pool.get_mut(h)
    }

    /// Queues a packet this node originated (`sendPacket`); an invalid `path_len` or `payload_len` frees it instead.
    pub fn send_packet(&mut self, h: PacketHandle, priority: u8, delay_ms: u32) {
        let now = self.ms.millis();
        send_packet_into(self.pool, h, priority, delay_ms, now);
    }
}

/// The dispatcher's policy hooks and receive callback (upstream `Dispatcher` virtuals).
///
/// Defaults reproduce upstream `Dispatcher`. [`crate::mesh::Mesh`] implements this for you
/// from a [`crate::mesh::MeshHandler`]; implement it directly only to drive a bare
/// [`Dispatcher`].
pub trait DispatchHandler {
    /// A received flood packet is delayed this long before dispatch (`calcRxDelay`); below
    /// [`RX_DELAY_IMMEDIATE_BELOW_MS`] it is dispatched at once, and it is capped at
    /// [`MAX_RX_DELAY_MS`]. ZephCore: 0.
    fn rx_delay_ms(&self, score: f32, airtime_ms: u32) -> u32 {
        upstream_rx_delay_ms(score, airtime_ms)
    }
    /// Retry delay after a busy channel (`getCADFailRetryDelay`; `Dispatcher.cpp` returns 200).
    /// `lbt_slot_ms` is the radio's [`Radio::lbt_slot_ms`] (0 = unknown), for a policy that
    /// draws a whole number of LBT slots, as ZephCore's `Mesh` does.
    fn cad_fail_retry_delay_ms(&self, _rng: &mut dyn Rng, _lbt_slot_ms: u32) -> u32 {
        200
    }
    /// Upstream: how long the channel may stay busy before the TX is forced
    /// (`getCADFailMaxDuration`). Under [`LbtRefusal::Requeue`] it is the period of the LBT
    /// refusal warning ([`ERR_EVENT_CAD_TIMEOUT`]), and the stuck-radio bound when
    /// [`rx_stuck_duration_ms`](Self::rx_stuck_duration_ms) returns `None`.
    fn cad_fail_max_duration_ms(&self) -> u32 {
        4_000
    }
    /// Under [`LbtRefusal::Requeue`]: how long the radio may report a reception in progress, with
    /// no reception ending, before [`Radio::recover_rx_state`] runs and the TX goes ahead
    /// (ZephCore `getRxStuckDuration`, `max(3 * mtu_airtime_ms, 10_000)`). `mtu_airtime_ms` is
    /// the airtime of a [`MAX_TRANS_UNIT`] frame. `None` uses
    /// [`cad_fail_max_duration_ms`](Self::cad_fail_max_duration_ms).
    fn rx_stuck_duration_ms(&self, _mtu_airtime_ms: u32) -> Option<u32> {
        None
    }
    /// Under [`LbtRefusal::Requeue`]: a packet whose first LBT refusal is this old or older is
    /// sent with [`Radio::start_send_raw_no_lbt`] (ZephCore `getLbtCeilingMs`, `cad.ceiling`).
    /// 0 means no ceiling.
    fn lbt_ceiling_ms(&self) -> u32 {
        0
    }
    /// Under [`LbtRefusal::Requeue`]: the widest backoff
    /// [`cad_fail_retry_delay_ms`](Self::cad_fail_retry_delay_ms) can draw now, in ms (ZephCore
    /// `getLbtWindowMs`, the slot width times the slots in the window). It caps what is left of a
    /// backoff that a busy channel stopped. `lbt_slot_ms` is the radio's [`Radio::lbt_slot_ms`]
    /// (0 = unknown). 0 means no cap.
    fn lbt_window_ms(&self, _lbt_slot_ms: u32) -> u32 {
        0
    }
    /// Threshold passed to [`Radio::trigger_noise_floor_calibrate`] (`getInterferenceThreshold`).
    fn interference_threshold(&self) -> i16 {
        0
    }
    /// Budget policy.
    fn duty_cycle(&self) -> DutyCycle {
        DutyCycle::default()
    }
    /// Budget window (`getDutyCycleWindowMs`).
    fn duty_cycle_window_ms(&self) -> u32 {
        3_600_000
    }
    /// Busy-channel policy.
    fn lbt_refusal(&self) -> LbtRefusal {
        LbtRefusal::Drop
    }
    /// After this long of nothing but LBT refusals, [`on_tx_starvation`](Self::on_tx_starvation)
    /// is called (ZephCore `getTxStarvationDuration`, 60 000). `None` disables it. Only used
    /// with [`LbtRefusal::Requeue`].
    fn tx_starvation_ms(&self) -> Option<u32> {
        None
    }
    /// The LBT refusal streak exceeded [`tx_starvation_ms`](Self::tx_starvation_ms). ZephCore
    /// relaxes the CAD detector here (`cadRelaxOnTxStarvation`) through its radio control.
    fn on_tx_starvation(&mut self, _streak_ms: u32) {}
    /// Airtime charged per TX.
    fn airtime_accounting(&self) -> AirtimeAccounting {
        AirtimeAccounting::WallClock
    }
    /// `false` (upstream): noise-floor calibration every 2 s and the stall watchdog run inside
    /// [`Dispatcher::poll`]. `true` (ZephCore): they run in [`Dispatcher::maintenance`] only.
    fn deadline_maintenance(&self) -> bool {
        false
    }
    /// What forwards may take of a pool of `pool` packets. Default: no limit.
    fn forward_limits(&self, _pool: usize) -> ForwardLimits {
        ForwardLimits::default()
    }
    /// A packet was received and parsed (`onRecvPacket`). It may be modified in place; it is
    /// retransmitted as it stands if [`RecvAction::Retransmit`] is returned.
    fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction;
    /// Raw frame hook (`logRxRaw`).
    fn log_rx_raw(&mut self, _snr: f32, _rssi: f32, _raw: &[u8]) {}
    /// Parsed packet hook (`logRx`).
    fn log_rx(&mut self, _p: &Packet, _len: usize, _score: f32) {}
    /// A TX completed (`logTx`).
    fn log_tx(&mut self, _p: &Packet, _len: usize) {}
    /// A TX failed, timed out or was refused (`logTxFail`), or a forward was dropped unsent
    /// ([`ForwardLimits`]).
    fn log_tx_fail(&mut self, _p: &Packet, _len: usize) {}
    /// Under [`LbtRefusal::Requeue`]: LBT refused the TX, or the TX failed for the first time. The
    /// packet goes back on the outbound queue, so it may still be sent. The default reports it as
    /// [`log_tx_fail`](Self::log_tx_fail), as ZephCore does in both cases.
    fn log_tx_requeued(&mut self, p: &Packet, len: usize) {
        self.log_tx_fail(p, len);
    }
}

#[derive(Debug)]
struct InFlight {
    h: PacketHandle,
    priority: u8,
    start: u32,
    expiry: u32,
    /// [`Radio::rx_end_seq`] read before the start: a refusal waits for it to move.
    rx_seq: u32,
    /// [`Radio::last_rx_end_ms`] read before the start: a backoff that this TX ends ran from there,
    /// whatever reception ends before a refusal is collected.
    rx_end: u32,
    /// 1 if sent without the channel check (LBT ceiling), else 0. Not a `bool`: its unused bit
    /// patterns would encode the `None` of `Option<InFlight>` as a non-zero byte, and a blank
    /// dispatcher must be all zero to stay in `.bss`.
    forced: u8,
}

#[derive(Debug)]
struct Inbound {
    h: PacketHandle,
    at: u32,
}

/// [`Dispatcher::queue_inbound`] found no free packet in the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundFull;

impl core::fmt::Display for InboundFull {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no free packet to queue an inbound packet")
    }
}

impl core::error::Error for InboundFull {}

/// Upstream `Dispatcher` plus the `StaticPoolPacketManager` it drives.
///
/// Not `Clone`: it owns packet handles.
pub struct Dispatcher<R: Radio, const POOL: usize = 32> {
    radio: R,
    pool: PacketPool<POOL>,
    inbound: Vec<Inbound, POOL>,
    rx: Packet,
    outbound: Option<InFlight>,
    total_air_time: u32,
    rx_air_time: u32,
    next_tx_time: u32,
    /// `next_tx_time` is a live hold (ZephCore `tx_hold`): set with every write of the stamp,
    /// cleared once the time is passed. Both gates hold only while it is set, so a stamp left
    /// over from a deferral cannot hold again half a clock wrap (24.8 days) later.
    tx_hold: bool,
    /// When the hold was set: the hold is measured from here, so it ends even when no pass ran
    /// between its time and a clock half a wrap later.
    tx_hold_since: u32,
    cad_busy_start: Option<u32>,
    radio_nonrx_start: u32,
    prev_isrecv_mode: bool,
    next_floor_calib: Option<u32>,
    n_sent_flood: u32,
    n_sent_direct: u32,
    n_recv_flood: u32,
    n_recv_direct: u32,
    tx_budget_ms: Option<u32>,
    last_budget_update: u32,
    /// Hundredths of a ms of budget refill carried to the next update (ZephCore
    /// `tx_budget_frac`).
    tx_budget_frac: u8,
    lbt_busy_start: Option<u32>,
    lbt_next_warn: u32,
    /// Longest refusal streak since the last reset.
    lbt_streak_max: u32,
    /// Refusals since the last clear-channel transmit (saturating).
    lbt_refusals: u8,
    /// Transmits sent without LBT because of the ceiling.
    lbt_forced: u32,
    /// A deferral is waiting for a reception to end (ZephCore `wait_rx_end`).
    wait_rx_end: bool,
    /// [`Radio::rx_end_seq`] when that deferral began.
    rx_end_seq_seen: u32,
    /// When a busy channel stopped the backoff (ZephCore `bo_busy_at`); `None` when none is
    /// stopped.
    backoff_stopped: Option<u32>,
    /// The reception end the stopped backoff ran from (ZephCore `bo_count_start`); `None` when
    /// not known. Read only while `backoff_stopped` is set.
    backoff_from: Option<u32>,
    err_flags: u16,
    send_retry_at: Option<u32>,
}

impl<R: Radio, const POOL: usize> core::fmt::Debug for Dispatcher<R, POOL> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dispatcher")
            .field("stats", &self.stats())
            .field("outbound_total", &self.pool.outbound_total())
            .field("inbound", &self.inbound.len())
            .field("free", &self.pool.free_count())
            .field("in_flight", &self.outbound.is_some())
            .finish_non_exhaustive()
    }
}

impl<R: Radio, const POOL: usize> Dispatcher<R, POOL> {
    /// A dispatcher started at `now` (constructor plus `begin()`; the budget is filled on the
    /// first poll, when the policy is known).
    pub fn new(radio: R, now: u32) -> Self {
        let mut d = Self::blank(radio);
        d.start(now);
        d
    }

    /// An all-zero dispatcher around `radio`: every counter 0, every
    /// option `None`. Not usable until [`start`](Self::start) has run. Never touches the radio.
    pub const fn blank(radio: R) -> Self {
        Self {
            radio,
            pool: PacketPool::blank(),
            inbound: Vec::new(),
            rx: Packet::new(),
            outbound: None,
            total_air_time: 0,
            rx_air_time: 0,
            next_tx_time: 0,
            tx_hold: false,
            tx_hold_since: 0,
            cad_busy_start: None,
            radio_nonrx_start: 0,
            prev_isrecv_mode: false,
            next_floor_calib: None,
            n_sent_flood: 0,
            n_sent_direct: 0,
            n_recv_flood: 0,
            n_recv_direct: 0,
            tx_budget_ms: None,
            last_budget_update: 0,
            tx_budget_frac: 0,
            lbt_busy_start: None,
            lbt_next_warn: 0,
            lbt_streak_max: 0,
            lbt_refusals: 0,
            lbt_forced: 0,
            wait_rx_end: false,
            rx_end_seq_seen: 0,
            backoff_stopped: None,
            backoff_from: None,
            err_flags: 0,
            send_retry_at: None,
        }
    }

    /// Starts a blank dispatcher at `now` (`begin()`): fills the pool and reads the radio mode.
    pub fn start(&mut self, now: u32) {
        self.pool.init();
        self.hold_tx_until(now, now);
        self.radio_nonrx_start = now;
        self.last_budget_update = now;
        self.prev_isrecv_mode = self.radio.is_in_recv_mode();
    }

    /// The radio.
    pub fn radio(&self) -> &R {
        &self.radio
    }

    /// The radio, mutably.
    pub fn radio_mut(&mut self) -> &mut R {
        &mut self.radio
    }

    /// The packet pool and outbound queue, for inspection.
    pub fn pool(&self) -> &PacketPool<POOL> {
        &self.pool
    }

    /// Whether a TX is in flight.
    pub fn is_sending(&self) -> bool {
        self.outbound.is_some()
    }

    /// Packets waiting in the delayed-inbound queue.
    pub fn inbound_len(&self) -> usize {
        self.inbound.len()
    }

    /// Counters.
    pub fn stats(&self) -> DispatcherStats {
        DispatcherStats {
            sent_flood: self.n_sent_flood,
            sent_direct: self.n_sent_direct,
            recv_flood: self.n_recv_flood,
            recv_direct: self.n_recv_direct,
            total_air_ms: self.total_air_time,
            rx_air_ms: self.rx_air_time,
            tx_budget_ms: self.tx_budget_ms.unwrap_or(0),
            err_flags: self.err_flags,
        }
    }

    /// `ERR_EVENT_*` bits.
    pub fn err_flags(&self) -> u16 {
        self.err_flags
    }

    /// Sets `bits` in the `ERR_EVENT_*` flags (`_err_flags |= bits`), e.g. [`ERR_EVENT_DIAG1`].
    /// They stay set until [`reset_stats`](Self::reset_stats).
    pub fn add_err_flags(&mut self, bits: u16) {
        self.err_flags |= bits;
    }

    /// Zeroes the packet counters and error flags, not the airtime totals, and the LBT statistics
    /// as [`reset_lbt_stats`](Self::reset_lbt_stats) does (`resetStats`).
    pub fn reset_stats(&mut self) {
        self.n_sent_flood = 0;
        self.n_sent_direct = 0;
        self.n_recv_flood = 0;
        self.n_recv_direct = 0;
        self.err_flags = 0;
        self.reset_lbt_stats();
    }

    /// Listen-before-talk counters at `now` (ZephCore `formatLbtStatus`, the dispatcher's part).
    pub fn lbt_stats(&self, now: u32) -> LbtStats {
        let streak_ms = self.lbt_busy_start.map_or(0, |s| now.wrapping_sub(s));
        LbtStats {
            streak_ms,
            max_ms: streak_ms.max(self.lbt_streak_max),
            refusals: self.lbt_refusals,
            forced: self.lbt_forced,
        }
    }

    /// Zeroes the longest streak and the ceiling count (ZephCore `resetLbtStats`). The current
    /// streak and the refusal count go on: they describe the packet still waiting.
    pub fn reset_lbt_stats(&mut self) {
        self.lbt_streak_max = 0;
        self.lbt_forced = 0;
    }

    /// Copies `pkt` into the pool and queues it for processing at `at` (wrapping ms), as if it
    /// had been received then (`PacketManager::queueInbound`). Its SNR is 0. Nothing is logged
    /// and no receive counter moves, as upstream: the packet takes the path of a delayed
    /// flood. Fails, leaving `err_flags` alone, if the pool has no free packet.
    pub fn queue_inbound(&mut self, pkt: &Packet, at: u32) -> Result<(), InboundFull> {
        let slot = self.pool.alloc().ok_or(InboundFull)?;
        let p = self.pool.get_mut(&slot);
        p.clone_from(pkt);
        p.snr_q4 = 0;
        self.pool.hold_inbound(&slot);
        if let Err(e) = self.inbound.push(Inbound { h: slot, at }) {
            // Unreachable: one entry per pool slot.
            self.pool.free(e.h);
            return Err(InboundFull);
        }
        Ok(())
    }

    /// Allocates an empty packet; sets [`ERR_EVENT_FULL`] if none is free (`obtainNewPacket`).
    pub fn obtain_new_packet(&mut self) -> Option<PacketHandle> {
        obtain_into(&mut self.pool, &mut self.err_flags)
    }

    /// Returns a packet to the pool (`releasePacket`).
    pub fn release_packet(&mut self, h: PacketHandle) {
        self.pool.free(h);
    }

    /// Shared access to an owned packet.
    pub fn packet(&self, h: &PacketHandle) -> &Packet {
        self.pool.get(h)
    }

    /// Mutable access to an owned packet.
    pub fn packet_mut(&mut self, h: &PacketHandle) -> &mut Packet {
        self.pool.get_mut(h)
    }

    /// Queues a packet this node originated to become due `delay_ms` after `now` (`sendPacket`). An invalid
    /// `path_len` or a `payload_len` over [`MAX_PACKET_PAYLOAD`] frees it instead.
    pub fn send_packet(&mut self, h: PacketHandle, priority: u8, delay_ms: u32, now: u32) {
        send_packet_into(&mut self.pool, h, priority, delay_ms, now);
    }

    /// Sets [`ForwardLimits::reserve`] for forwards queued between polls.
    pub(crate) fn set_forward_reserve(&mut self, slots: u8) {
        self.pool.set_forward_reserve(slots);
    }

    /// Everything [`DispatchHandler::on_recv`] gets, for role-initiated work between polls.
    pub(crate) fn io<'a>(&'a mut self, env: &'a mut Env<'_>) -> DispatchIo<'a> {
        DispatchIo {
            pool: &mut self.pool,
            radio: &self.radio,
            ms: env.ms,
            rtc: &mut *env.rtc,
            rng: &mut *env.rng,
            err_flags: &mut self.err_flags,
        }
    }

    /// One pass of upstream `loop()`: TX completion, delayed inbound, RX drain, `checkSend`.
    pub fn poll<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) -> Wake {
        let now = env.ms.millis();
        self.ensure_budget(h);
        if !h.deadline_maintenance() {
            self.per_poll_upkeep(h, now);
        }
        let in_flight = self.outbound.is_some() && !self.check_outbound(h, env);
        // After a refusal has put its packet back, and before the receive drain, so that what it
        // frees is there for the frames. On every poll: `wake` counts on it.
        self.limit_forwards(h, now);
        if in_flight {
            return self.wake(h, env.ms.millis());
        }
        self.process_due_inbound(h, env);
        self.check_recv(h, env);
        self.check_send(h, env);
        if self.outbound.is_some() {
            // An outcome may already be available (an instant LBT refusal, a scripted radio).
            self.check_outbound(h, env);
        }
        self.wake(h, env.ms.millis())
    }

    /// ZephCore `maintenanceLoop`: noise-floor calibration and the stall watchdog (only with
    /// [`DispatchHandler::deadline_maintenance`]), then [`Radio::maintenance`]. Never takes a TX
    /// outcome.
    pub fn maintenance<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) {
        let now = env.ms.millis();
        self.ensure_budget(h);
        if h.deadline_maintenance() {
            self.radio
                .trigger_noise_floor_calibrate(h.interference_threshold());
            let active = self.radio.is_in_recv_mode() || self.radio.is_tx_active();
            self.watch_stall(active, now);
        }
        self.radio.maintenance(now);
    }

    /// Milliseconds until [`maintenance`](Self::maintenance) is next wanted: the radio's own
    /// deadline and, under deadline-driven maintenance, the stall watchdog's (until it latches).
    pub fn ms_until_maintenance(&self, deadline_driven: bool, now: u32) -> Option<u32> {
        let mut next = self.radio.ms_until_maintenance(now);
        if deadline_driven
            && !self.prev_isrecv_mode
            && self.err_flags & ERR_EVENT_STARTRX_TIMEOUT == 0
        {
            let stall = ms_until(
                now,
                self.radio_nonrx_start
                    .wrapping_add(RADIO_STALL_THRESHOLD_MS),
            );
            next = Some(next.map_or(stall, |n| n.min(stall)));
        }
        next
    }

    /// Applies [`DispatchHandler::forward_limits`]: sets the reserve and drops the queued forwards
    /// that have waited too long.
    fn limit_forwards<H: DispatchHandler>(&mut self, h: &mut H, now: u32) {
        let limits = h.forward_limits(POOL);
        self.pool.set_forward_reserve(limits.reserve);
        if limits.max_wait_ms == 0 {
            return;
        }
        let mut i = 0;
        while i < self.pool.outbound_total() {
            if !self.pool.forward_overdue(i, now, limits.max_wait_ms) {
                i += 1;
            } else if let Some(oh) = self.pool.remove_outbound(i) {
                let p = self.pool.get(&oh);
                h.log_tx_fail(p, p.raw_len());
                self.pool.free(oh);
            }
        }
    }

    fn per_poll_upkeep<H: DispatchHandler>(&mut self, h: &H, now: u32) {
        if self.next_floor_calib.is_none_or(|t| has_passed(now, t)) {
            self.radio
                .trigger_noise_floor_calibrate(h.interference_threshold());
            self.next_floor_calib = Some(now.wrapping_add(NOISE_FLOOR_CALIB_INTERVAL_MS));
        }
        let is_recv = self.radio.is_in_recv_mode();
        self.watch_stall(is_recv, now);
    }

    fn watch_stall(&mut self, active: bool, now: u32) {
        if active != self.prev_isrecv_mode {
            self.prev_isrecv_mode = active;
            if !active {
                self.radio_nonrx_start = now;
            }
        }
        if !active && now.wrapping_sub(self.radio_nonrx_start) > RADIO_STALL_THRESHOLD_MS {
            self.err_flags |= ERR_EVENT_STARTRX_TIMEOUT;
        }
    }

    fn wake<H: DispatchHandler>(&self, h: &H, now: u32) -> Wake {
        let mut s = Soonest::new(now);
        if !h.deadline_maintenance()
            && let Some(t) = self.next_floor_calib
        {
            s.at(t.wrapping_add(1));
        }
        let max_wait_ms = h.forward_limits(POOL).max_wait_ms;
        // 0 is no limit, and one over half the clock range is never reached.
        if (1..=i32::MAX as u32).contains(&max_wait_ms) {
            for i in 0..self.pool.outbound_total() {
                // `Now` only for what the next poll drops, so it cannot repeat for ever.
                if self.pool.forward_overdue(i, now, max_wait_ms) {
                    return Wake::Now;
                }
                if let Some(t) = self.pool.forward_expiry(i, max_wait_ms)
                    && is_future(t, now)
                {
                    s.at(t);
                }
            }
        }
        if let Some(of) = &self.outbound {
            // The radio's completion event is the normal wake; the timeout is a backstop.
            let timeout = of.expiry.wrapping_add(1);
            if is_future(timeout, now) {
                s.at(timeout);
            }
            return s.wake();
        }
        for e in &self.inbound {
            s.at(e.at);
        }
        if self.pool.outbound_count(now) > 0 {
            match self.send_retry_at {
                Some(t) => s.at(t),
                None => return Wake::Now,
            }
        } else {
            for i in 0..self.pool.outbound_total() {
                if let Some(t) = self.pool.outbound_schedule(i) {
                    s.at(t);
                }
            }
        }
        s.wake()
    }

    // ---- budget -------------------------------------------------------------------------

    fn max_budget<H: DispatchHandler>(h: &H) -> u32 {
        let window = h.duty_cycle_window_ms();
        match h.duty_cycle() {
            DutyCycle::AirtimeBudgetFactor(f) => {
                let duty = 1.0f32 / (1.0 + f);
                (window as f32 * duty) as u32
            }
            DutyCycle::Percent { pct, .. } => {
                // u64 so a window above ~42 M ms cannot overflow (ZephCore multiplies in u32).
                (u64::from(window) * u64::from(pct) / 100) as u32
            }
        }
    }

    fn ensure_budget<H: DispatchHandler>(&mut self, h: &H) {
        if self.tx_budget_ms.is_none() {
            self.tx_budget_ms = Some(Self::max_budget(h));
            self.tx_budget_frac = 0;
        }
    }

    fn budget(&self) -> u32 {
        self.tx_budget_ms.unwrap_or(0)
    }

    /// `updateTxBudget`, in upstream (`f32`) or ZephCore (integer percent) arithmetic.
    fn update_budget<H: DispatchHandler>(&mut self, h: &H, now: u32) {
        let elapsed = now.wrapping_sub(self.last_budget_update);
        match h.duty_cycle() {
            DutyCycle::AirtimeBudgetFactor(f) => {
                let duty = 1.0f32 / (1.0 + f);
                let refill = (elapsed as f32 * duty) as u32;
                if refill > 0 {
                    let max = Self::max_budget(h);
                    self.tx_budget_ms = Some(self.budget().saturating_add(refill).min(max));
                    self.last_budget_update = now;
                }
            }
            DutyCycle::Percent { pct, .. } => {
                let window = h.duty_cycle_window_ms();
                if pct == 0 || window == 0 || elapsed == 0 {
                    return;
                }
                // ZephCore `Dispatcher.cpp:87-115`: every elapsed ms counts, the hundredths the
                // division leaves are carried, and a whole window refills everything.
                self.last_budget_update = now;
                let max = Self::max_budget(h);
                if elapsed >= window {
                    self.tx_budget_ms = Some(max);
                    self.tx_budget_frac = 0;
                    return;
                }
                let credit = u64::from(elapsed) * u64::from(pct) + u64::from(self.tx_budget_frac);
                // Below `window * pct / 100 + 1`, so it fits in u32; the remainder fits in u8.
                let add = (credit / 100) as u32;
                self.tx_budget_frac = (credit % 100) as u8;
                let budget = self.budget().saturating_add(add);
                if budget >= max {
                    self.tx_budget_ms = Some(max);
                    self.tx_budget_frac = 0;
                } else {
                    self.tx_budget_ms = Some(budget);
                }
            }
        }
    }

    /// ZephCore `txBudgetAllowsSend`, with the exemption `exempt` asks for.
    fn percent_gate(&self, now: u32, pct: u8, exempt: AdminExempt) -> DutyGate {
        if pct == 0 {
            return DutyGate::Open;
        }
        let threshold = self.radio.est_airtime_ms(MAX_TRANS_UNIT) / MIN_TX_BUDGET_AIRTIME_DIV;
        let budget = self.budget();
        if budget >= threshold {
            return DutyGate::Open;
        }
        let needed = u64::from(threshold - budget);
        let delay = (needed * 100).div_ceil(u64::from(pct)) as u32;
        let mut at = now.wrapping_add(delay).wrapping_add(1);
        if exempt == AdminExempt::Never {
            return DutyGate::Closed(at);
        }
        let any = exempt == AdminExempt::AnyDue;
        for i in 0..self.pool.outbound_total() {
            let (Some(p), Some(t)) = (self.pool.outbound_packet(i), self.pool.outbound_schedule(i))
            else {
                break;
            };
            if !is_admin_packet(p) || (!any && self.pool.outbound_is_forward(i)) {
                continue;
            }
            if !is_future(t, now) {
                return if any {
                    DutyGate::Open
                } else {
                    DutyGate::LocalAdminOnly
                };
            }
            // It will be let through when it is due, which can be long before the budget is back.
            if ms_until(now, t) < ms_until(now, at) {
                at = t;
            }
        }
        DutyGate::Closed(at)
    }

    // ---- TX completion ------------------------------------------------------------------

    /// Collects the in-flight TX's outcome or timeout. Returns false while still in flight.
    fn check_outbound<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) -> bool {
        let now = env.ms.millis();
        let tx_active = self.radio.is_tx_active();
        let outcome = self.radio.take_send_outcome();
        let Some(of) = self.outbound.take() else {
            return true;
        };
        match outcome {
            Some(TxOutcome::Sent { .. }) => {
                let t = match h.airtime_accounting() {
                    AirtimeAccounting::WallClock => now.wrapping_sub(of.start),
                    AirtimeAccounting::Reported => {
                        self.radio.est_airtime_ms(self.pool.get(&of.h).raw_len())
                    }
                };
                self.total_air_time = self.total_air_time.wrapping_add(t);
                self.update_budget(h, now);
                let budget = self.budget().saturating_sub(t);
                self.tx_budget_ms = Some(budget);
                if let DutyCycle::AirtimeBudgetFactor(f) = h.duty_cycle() {
                    let until = if budget < MIN_TX_BUDGET_RESERVE_MS {
                        let duty = 1.0f32 / (1.0 + f);
                        let needed = MIN_TX_BUDGET_RESERVE_MS - budget;
                        now.wrapping_add((needed as f32 / duty) as u32)
                    } else {
                        now
                    };
                    self.hold_tx_until(now, until);
                }
                self.radio.on_send_finished();
                let p = self.pool.get(&of.h);
                h.log_tx(p, 2 + p.path_byte_len() + usize::from(p.payload_len));
                if p.is_route_flood() {
                    self.n_sent_flood = self.n_sent_flood.wrapping_add(1);
                } else {
                    self.n_sent_direct = self.n_sent_direct.wrapping_add(1);
                }
                self.got_out(&of);
                self.pool.free(of.h);
            }
            Some(refused @ (TxOutcome::LbtRefused | TxOutcome::Gated)) => {
                self.radio.on_send_finished();
                match h.lbt_refusal() {
                    LbtRefusal::Drop => {
                        let p = self.pool.get(&of.h);
                        h.log_tx_fail(p, p.raw_len());
                        self.pool.free(of.h);
                    }
                    // The backoff stopped when the TX was tried, not when the refusal was read.
                    LbtRefusal::Requeue if refused == TxOutcome::Gated => {
                        self.stop_backoff(of.start, of.rx_end);
                        self.on_tx_gated(h, env, of.h, of.priority, now, of.rx_seq);
                    }
                    LbtRefusal::Requeue => {
                        self.stop_backoff(of.start, of.rx_end);
                        self.on_lbt_refused(h, env, of.h, of.priority, now, of.rx_seq);
                    }
                }
            }
            Some(TxOutcome::Failed) => {
                // The channel let us transmit (lost after SetTx), so the TX got out.
                self.got_out(&of);
                self.radio.on_send_finished();
                self.fail_outbound(h, of, now);
            }
            None => {
                if !tx_active && has_passed(now, of.expiry) {
                    // ZephCore counts a started TX as out, whatever happens to it after.
                    self.got_out(&of);
                    self.radio.on_send_finished();
                    self.fail_outbound(h, of, now);
                } else {
                    self.outbound = Some(of);
                    return false;
                }
            }
        }
        true
    }

    /// A started TX was not refused by LBT (ZephCore `Dispatcher.cpp:623-638`, done there when the
    /// start succeeds, here when the radio concludes, because the radio reports a refusal
    /// afterwards). A clear-channel send ends the refusal streak; a send forced past the
    /// ceiling is counted and the streak goes on. Either way no backoff is left to resume.
    fn got_out(&mut self, of: &InFlight) {
        self.backoff_stopped = None;
        if of.forced != 0 {
            self.lbt_forced = self.lbt_forced.saturating_add(1);
            return;
        }
        if let Some(start) = self.lbt_busy_start.take() {
            self.lbt_streak_max = self.lbt_streak_max.max(of.start.wrapping_sub(start));
        }
        self.lbt_refusals = 0;
    }

    /// A TX started and the radio did not finish it. Under [`LbtRefusal::Requeue`] the packet goes
    /// back to the front of its queue, due at `now`, the first time (ZephCore `Dispatcher::loop`);
    /// otherwise it is dropped. The queue has room: it holds as many entries as the pool has slots.
    fn fail_outbound<H: DispatchHandler>(&mut self, h: &mut H, of: InFlight, now: u32) {
        let again = h.lbt_refusal() == LbtRefusal::Requeue && self.pool.claim_tx_retry(&of.h);
        let p = self.pool.get(&of.h);
        let len = 2 + p.path_byte_len() + usize::from(p.payload_len);
        if again {
            h.log_tx_requeued(p, len);
            self.pool.requeue_front(of.h, of.priority, now);
        } else {
            h.log_tx_fail(p, len);
            self.pool.free(of.h);
        }
    }

    /// The channel turned out busy at `at`, which stops the running backoff (ZephCore
    /// `noteBusyAt`): keeps that time and the reception end the backoff ran from. Only the first
    /// stop counts: later refusals within the same reception are not when it stopped. Call it
    /// before the hold is moved. `end` is [`Radio::last_rx_end_ms`] as of `at`.
    fn stop_backoff(&mut self, at: u32, end: u32) {
        if self.backoff_stopped.is_some() {
            return;
        }
        let known = end != 0 && at.wrapping_sub(end) <= RX_END_LAG_MAX_MS;
        // A hold that ran from that end was over when it was due, not when a late poll got to it.
        // Without this a late poll would lengthen what is left.
        let hold_ran =
            known && is_future(self.next_tx_time, end) && !is_future(self.next_tx_time, at);
        self.backoff_stopped = Some(if hold_ran { self.next_tx_time } else { at });
        self.backoff_from = known.then_some(end);
    }

    /// What is left of the backoff that [`stop_backoff`](Self::stop_backoff) stopped, now that a
    /// reception has ended (ZephCore `frozenRetry`): the time from the start of that reception, or
    /// from the start of the backoff if that is later, to the stop. It is capped by the window and
    /// rounded up to whole slots, at least one. The stop is used up.
    ///
    /// `None` asks for a fresh draw: nothing was stopped, the start of the reception or of the
    /// backoff is not known, or the reception began after the stop and so did not cause it.
    fn resume_backoff<H: DispatchHandler>(&mut self, h: &H) -> Option<u32> {
        let stopped = self.backoff_stopped.take()?;
        let count_start = self.backoff_from?;
        let rx_start = self.radio.last_rx_start_ms();
        if rx_start == 0 || is_future(rx_start, stopped) {
            return None;
        }
        let from = if is_future(rx_start, count_start) {
            rx_start
        } else {
            count_start
        };
        let mut left = ms_until(from, stopped);
        let slot = self.radio.lbt_slot_ms();
        let window = h.lbt_window_ms(slot);
        if window != 0 {
            left = left.min(window);
        }
        let slot = if slot == 0 {
            LBT_SLOT_FALLBACK_MS
        } else {
            slot
        };
        Some(left.div_ceil(slot).max(1).saturating_mul(slot))
    }

    /// ZephCore's final gate (`Dispatcher.cpp:601-611`): a frame is arriving or the radio is not
    /// ready, so there was no channel check. The packet keeps its place at the front, due now and
    /// held by the hold, and its ceiling clock starts. It is not counted as a refusal: the streak
    /// ends in [`DispatchHandler::on_tx_starvation`], which makes the channel check less
    /// sensitive, and this refusal is not the check's doing.
    ///
    /// Used for the gate in [`check_send`](Self::check_send) and for [`TxOutcome::Gated`], the
    /// same gate read by a radio that can only ask its chip after the start.
    fn on_tx_gated<H: DispatchHandler>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        oh: PacketHandle,
        priority: u8,
        now: u32,
        rx_seq: u32,
    ) {
        let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
        self.pool.stamp_lbt_since(&oh, now);
        self.pool.requeue_front(oh, priority, now);
        self.hold_tx_until(now, now.wrapping_add(retry));
        self.wait_for_rx_end(rx_seq);
        self.send_retry_at = Some(self.next_tx_time);
    }

    /// ZephCore `onLbtRefused` (`Dispatcher.cpp:380-422`): count the refusal, start the ceiling
    /// clock, hold every TX until one retry draw from now, wait for the reception the CAD heard
    /// to end, warn every CAD period, escalate after starvation, and put the packet back at the
    /// front of its queue, due now (the hold keeps it back). Used for every refusal under
    /// [`LbtRefusal::Requeue`]: an `LbtRefused` outcome and a `Busy`/`NotReady` start error alike.
    /// `rx_seq` is [`Radio::rx_end_seq`] as read before the start.
    fn on_lbt_refused<H: DispatchHandler>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        oh: PacketHandle,
        priority: u8,
        now: u32,
        rx_seq: u32,
    ) {
        let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
        self.lbt_refusals = self.lbt_refusals.saturating_add(1);
        self.pool.stamp_lbt_since(&oh, now);
        self.hold_tx_until(now, now.wrapping_add(retry));
        self.wait_for_rx_end(rx_seq);
        self.send_retry_at = Some(self.next_tx_time);
        let max = h.cad_fail_max_duration_ms();
        match self.lbt_busy_start {
            None => {
                self.lbt_busy_start = Some(now);
                self.lbt_next_warn = now.wrapping_add(max);
            }
            Some(start) => {
                let streak = now.wrapping_sub(start);
                self.lbt_streak_max = self.lbt_streak_max.max(streak);
                if now.wrapping_sub(self.lbt_next_warn) as i32 >= 0 {
                    self.err_flags |= ERR_EVENT_CAD_TIMEOUT;
                    self.lbt_next_warn = now.wrapping_add(max);
                }
                if h.tx_starvation_ms().is_some_and(|s| streak > s) {
                    h.on_tx_starvation(streak);
                    self.lbt_busy_start = Some(now);
                    self.lbt_next_warn = now.wrapping_add(max);
                }
            }
        }
        let p = self.pool.get(&oh);
        h.log_tx_requeued(p, p.raw_len());
        self.pool.requeue_front(oh, priority, now);
    }

    // ---- RX -------------------------------------------------------------------------------

    fn process_due_inbound<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) {
        loop {
            let now = env.ms.millis();
            let Some(i) = self.inbound.iter().position(|e| !is_future(e.at, now)) else {
                return;
            };
            let e = self.inbound.remove(i);
            self.rx.clone_from(self.pool.get(&e.h));
            self.pool.release_inbound(&e.h);
            self.dispatch_rx(h, env, e.h);
        }
    }

    /// Drains the receive ring (ZephCore `checkRecv`).
    fn check_recv<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) {
        let mut raw = [0u8; MAX_TRANS_UNIT];
        while let Some(meta) = self.radio.recv_raw(&mut raw) {
            let len = usize::from(meta.len);
            if len == 0 {
                break;
            }
            let snr = f32::from(meta.snr_q4) / 4.0;
            h.log_rx_raw(snr, f32::from(meta.rssi_dbm), &raw[..len]);
            let Some(slot) = self.pool.alloc() else {
                // The frame is lost, as upstream; the rest stay in the ring.
                break;
            };
            if !try_parse_packet(&mut self.rx, &raw[..len]) {
                self.pool.free(slot);
                continue;
            }
            self.rx.snr_q4 = meta.snr_q4;
            let score = self.radio.packet_score(snr, len);
            let air_time = self.radio.est_airtime_ms(len);
            self.rx_air_time = self.rx_air_time.wrapping_add(air_time);
            h.log_rx(&self.rx, self.rx.raw_len(), score);
            if self.rx.is_route_flood() {
                self.n_recv_flood = self.n_recv_flood.wrapping_add(1);
                let delay = h.rx_delay_ms(score, air_time);
                if delay >= RX_DELAY_IMMEDIATE_BELOW_MS {
                    let at = env.ms.millis().wrapping_add(delay.min(MAX_RX_DELAY_MS));
                    self.pool.get_mut(&slot).clone_from(&self.rx);
                    self.pool.hold_inbound(&slot);
                    if let Err(e) = self.inbound.push(Inbound { h: slot, at }) {
                        // Unreachable: one entry per pool slot.
                        self.pool.free(e.h);
                    }
                    continue;
                }
            } else {
                self.n_recv_direct = self.n_recv_direct.wrapping_add(1);
            }
            self.dispatch_rx(h, env, slot);
        }
    }

    /// `processRecvPacket` on the packet in `self.rx`, whose pool slot is `slot`.
    fn dispatch_rx<H: DispatchHandler>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        slot: PacketHandle,
    ) {
        let action = {
            let mut io = DispatchIo {
                pool: &mut self.pool,
                radio: &self.radio,
                ms: env.ms,
                rtc: &mut *env.rtc,
                rng: &mut *env.rng,
                err_flags: &mut self.err_flags,
            };
            h.on_recv(&mut io, &mut self.rx)
        };
        match action {
            RecvAction::Release => self.pool.free(slot),
            RecvAction::Retransmit { priority, delay_ms } => {
                self.pool.get_mut(&slot).clone_from(&self.rx);
                let at = env.ms.millis().wrapping_add(delay_ms);
                if !queue_forward_into(&mut self.pool, &mut self.err_flags, slot, priority, at) {
                    h.log_tx_fail(&self.rx, self.rx.raw_len());
                }
            }
        }
    }

    // ---- TX start ---------------------------------------------------------------------------

    /// `checkSend`, upstream or ZephCore ordering per [`DispatchHandler::lbt_refusal`].
    fn check_send<H: DispatchHandler>(&mut self, h: &mut H, env: &mut Env<'_>) {
        let now = env.ms.millis();
        self.send_retry_at = None;
        let requeue = h.lbt_refusal() == LbtRefusal::Requeue;
        // A hold ends when its time is passed (upstream) or reached (ZephCore), on any pass, so
        // the stamp never ages into the wrong half of the 32-bit clock.
        if !self.tx_held(now, requeue) {
            self.tx_hold = false;
        }
        if self.pool.outbound_count(now) == 0 {
            if requeue {
                self.cad_busy_start = None;
                // Only an empty queue ends a streak: a refused packet is still queued.
                if self.pool.outbound_total() == 0 {
                    self.lbt_busy_start = None;
                    self.lbt_refusals = 0;
                    self.wait_rx_end = false;
                    self.backoff_stopped = None;
                }
            }
            return;
        }

        self.update_budget(h, now);
        let mut local_admin_only = false;
        match h.duty_cycle() {
            DutyCycle::AirtimeBudgetFactor(f) => {
                let threshold =
                    self.radio.est_airtime_ms(MAX_TRANS_UNIT) / MIN_TX_BUDGET_AIRTIME_DIV;
                let budget = self.budget();
                if budget < threshold {
                    let duty = 1.0f32 / (1.0 + f);
                    let needed = threshold - budget;
                    self.hold_tx_until(now, now.wrapping_add((needed as f32 / duty) as u32));
                    self.send_retry_at = Some(self.next_tx_time.wrapping_add(1));
                    return;
                }
            }
            DutyCycle::Percent { pct, admin_exempt } => {
                match self.percent_gate(now, pct, admin_exempt) {
                    DutyGate::Open => {}
                    DutyGate::LocalAdminOnly => local_admin_only = true,
                    DutyGate::Closed(at) => {
                        self.send_retry_at = Some(at);
                        return;
                    }
                }
            }
        }

        let rx_seq = self.radio.rx_end_seq();
        let rx_end = self.radio.last_rx_end_ms();
        if requeue {
            if !self.zephcore_gates(h, env, now, rx_seq) {
                return;
            }
        } else {
            if self.tx_held(now, false) {
                self.send_retry_at = Some(self.next_tx_time.wrapping_add(1));
                return;
            }
            if self.radio.is_receiving() && !self.upstream_channel_busy(h, env, now) {
                return;
            }
        }
        self.cad_busy_start = None;

        // On a spent budget the exempt packet itself goes, not whatever has a better priority.
        let next = self.pool.next_outbound_where(now, |p, forward| {
            !local_admin_only || (!forward && is_admin_packet(p))
        });
        let Some((oh, priority)) = next else {
            return;
        };
        let p = self.pool.get(&oh);
        let head = 1 + if p.has_transport_codes() { 4 } else { 0 } + 1;
        let path_bytes = if p.path_byte_len() <= MAX_PATH_SIZE {
            p.path_byte_len()
        } else {
            0
        };
        let payload = usize::from(p.payload_len);
        if head + path_bytes + payload > MAX_TRANS_UNIT || payload > MAX_PACKET_PAYLOAD {
            // "FATAL: Invalid packet queued... too long" (`Dispatcher.cpp:342`).
            self.pool.free(oh);
            return;
        }
        let mut raw = [0u8; MAX_TRANS_UNIT];
        let len = p.write_to(&mut raw);
        let mut max_airtime = self.radio.est_airtime_ms(len).saturating_mul(3) / 2;
        if requeue {
            max_airtime = max_airtime.max(MIN_TX_TIMEOUT_MS); // ZephCore only
        }

        if requeue
            && (self.radio.is_receiving()
                || !self.radio.is_radio_ready()
                || self.radio.is_tx_active())
        {
            self.stop_backoff(now, rx_end);
            self.on_tx_gated(h, env, oh, priority, now, rx_seq);
            return;
        }
        if self.radio.is_tx_active() {
            // Upstream only (ZephCore's final gate covers it): a radio that has published the
            // previous outcome may still be re-arming RX. Upstream never sees this state, so
            // requeueing changes nothing on its traffic, and a back-to-back TX is not lost.
            let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
            self.pool
                .requeue_back(oh, priority, now.wrapping_add(retry));
            return;
        }

        // ZephCore `cad.ceiling` (`Dispatcher.cpp:613-618`): refused for that long since the
        // first refusal, so send without the channel check.
        let ceiling = if requeue { h.lbt_ceiling_ms() } else { 0 };
        let forced = ceiling != 0
            && self
                .pool
                .lbt_since(&oh)
                .is_some_and(|t| now.wrapping_sub(t) >= ceiling);
        let started = if forced {
            self.radio.start_send_raw_no_lbt(&raw[..len])
        } else {
            self.radio.start_send_raw(&raw[..len])
        };
        match started {
            Ok(()) => {
                self.outbound = Some(InFlight {
                    h: oh,
                    priority,
                    start: now,
                    expiry: now.wrapping_add(max_airtime),
                    rx_seq,
                    rx_end,
                    forced: u8::from(forced),
                });
                self.cad_busy_start = None;
                if requeue {
                    self.wait_rx_end = false;
                }
            }
            Err(TxStartError::Busy | TxStartError::NotReady) => {
                if requeue {
                    self.stop_backoff(now, rx_end);
                    self.on_lbt_refused(h, env, oh, priority, now, rx_seq);
                } else {
                    // Busy (re-arming after a TX) or NotReady (reconfiguring) is transient and
                    // never reaches upstream's driver, so requeue rather than drop.
                    let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
                    self.pool
                        .requeue_back(oh, priority, now.wrapping_add(retry));
                }
            }
            Err(_) => {
                let p = self.pool.get(&oh);
                h.log_tx_fail(p, p.raw_len());
                self.pool.free(oh);
            }
        }
    }

    /// ZephCore's gates between the duty cycle and the dequeue (`Dispatcher.cpp:504-578`).
    /// Returns true when the TX may go ahead.
    ///
    /// 1. A deferral waiting for a reception to end sees [`Radio::rx_end_seq`] move: the hold
    ///    restarts from the reception's end, for what was left of the stopped backoff or else for
    ///    one retry draw, and the stuck-radio count starts over (a reception ended, so the radio
    ///    is not stuck).
    /// 2. The hold keeps every TX back until its time is reached.
    /// 3. While the radio is receiving or not ready, hold for one retry draw and wait for the
    ///    reception to end. Once that has lasted the stuck-radio bound, recover the radio and go
    ///    ahead.
    fn zephcore_gates<H: DispatchHandler>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        now: u32,
        rx_seq: u32,
    ) -> bool {
        if self.wait_rx_end && rx_seq != self.rx_end_seq_seen {
            self.wait_rx_end = false;
            self.cad_busy_start = None;
            let retry = match self.resume_backoff(h) {
                Some(left) => left,
                None => h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms()),
            };
            let lag = ms_since_rx_end(&self.radio, now);
            self.hold_tx_until(now, now.wrapping_sub(lag).wrapping_add(retry));
        }
        if self.tx_held(now, true) {
            self.send_retry_at = Some(self.next_tx_time);
            return false;
        }
        self.tx_hold = false;

        let receiving = self.radio.is_receiving();
        let ready = self.radio.is_radio_ready();
        if receiving || !ready {
            let start = *self.cad_busy_start.get_or_insert(now);
            let mtu_airtime = self.radio.est_airtime_ms(MAX_TRANS_UNIT);
            let stuck = h
                .rx_stuck_duration_ms(mtu_airtime)
                .unwrap_or_else(|| h.cad_fail_max_duration_ms());
            if now.wrapping_sub(start) > stuck {
                self.err_flags |= ERR_EVENT_CAD_TIMEOUT;
                self.radio.recover_rx_state();
            } else {
                self.stop_backoff(now, self.radio.last_rx_end_ms());
                // The fallback if no reception ends.
                let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
                self.hold_tx_until(now, now.wrapping_add(retry));
                self.wait_for_rx_end(rx_seq);
                self.send_retry_at = Some(self.next_tx_time);
                return false;
            }
        }
        true
    }

    /// Holds every transmit until `until`, from `now`. The only writer of `next_tx_time` after
    /// [`start`](Self::start). A time already behind `now` holds nothing, as ZephCore's signed
    /// compare.
    fn hold_tx_until(&mut self, now: u32, until: u32) {
        self.next_tx_time = until;
        self.tx_hold = (until.wrapping_sub(now) as i32) >= 0;
        self.tx_hold_since = now;
    }

    /// Whether the hold is live at `now`. Upstream holds until `next_tx_time` is strictly
    /// passed; ZephCore (`reached_ends`) until it is reached. Counted from when the hold was set,
    /// so a stale stamp never holds again.
    fn tx_held(&self, now: u32, reached_ends: bool) -> bool {
        if !self.tx_hold {
            return false;
        }
        let elapsed = now.wrapping_sub(self.tx_hold_since);
        let span = self.next_tx_time.wrapping_sub(self.tx_hold_since);
        if reached_ends {
            elapsed < span
        } else {
            elapsed <= span
        }
    }

    /// Retry once a reception ends after `rx_seq` (ZephCore `waitForRxEnd`).
    fn wait_for_rx_end(&mut self, rx_seq: u32) {
        self.wait_rx_end = true;
        self.rx_end_seq_seen = rx_seq;
    }

    /// Upstream: the channel is busy. Returns true to force the TX after the CAD limit, false to
    /// retry.
    fn upstream_channel_busy<H: DispatchHandler>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        now: u32,
    ) -> bool {
        let start = *self.cad_busy_start.get_or_insert(now);
        if now.wrapping_sub(start) > h.cad_fail_max_duration_ms() {
            self.err_flags |= ERR_EVENT_CAD_TIMEOUT;
            true
        } else {
            let retry = h.cad_fail_retry_delay_ms(&mut *env.rng, self.radio.lbt_slot_ms());
            self.hold_tx_until(now, now.wrapping_add(retry));
            self.send_retry_at = Some(self.next_tx_time.wrapping_add(1));
            false
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Scripted radio, clock, RTC and RNG shared by the dispatcher and mesh tests.

    use core::cell::Cell;
    use std::collections::VecDeque;
    use std::vec::Vec;

    use super::*;
    use crate::radio::RxMeta;
    use crate::time::{ClockError, TimeSource};

    /// Mirrors ZephCore `tests/unit/dispatcher_fixture.h` `Radio`.
    pub struct FakeRadio {
        pub receiving: bool,
        pub ready: bool,
        pub recv_mode: bool,
        pub active: bool,
        /// false: the next start is refused by LBT (reported as an outcome).
        pub accept: bool,
        pub completion: bool,
        pub block_final_gate: bool,
        pub start_err: Option<TxStartError>,
        pub fail_next: bool,
        /// Every start fails after SetTx.
        pub fail_all: bool,
        /// Keeps the outcome of a start back while set.
        pub defer_outcome: bool,
        /// The next starts are refused by the radio's own receive gate, whatever `accept` says.
        pub gated: bool,
        /// Like RadioPort: `tx_active` stays set after the outcome until cleared by the test.
        pub sticky_active: bool,
        /// Airtime put in `TxOutcome::Sent` (measured SetTx -> TX_DONE); default `airtime`.
        pub measured_airtime: Option<u32>,
        pub receiving_queries: u32,
        pub attempts: u32,
        pub finished: u32,
        pub recoveries: u32,
        pub completion_queries: u32,
        pub calibrations: u32,
        pub maint_ticks: u32,
        pub airtime: u32,
        pub score: f32,
        pub maintenance: Option<u32>,
        pub incoming: VecDeque<(Vec<u8>, i8)>,
        pub sent: Vec<Vec<u8>>,
        /// Receptions ended; stays 0 unless a test ends one.
        pub rx_end_seq: u32,
        /// When the last reception ended; 0 = unknown.
        pub rx_end_ms: u32,
        /// When that reception began; 0 = unknown.
        pub rx_start_ms: u32,
        pub slot_ms: u32,
        /// `start_send_raw_no_lbt` calls: no CAD, so `accept` is ignored.
        pub no_lbt: u32,
        pending: Option<TxOutcome>,
    }

    impl Default for FakeRadio {
        fn default() -> Self {
            Self {
                receiving: false,
                ready: true,
                recv_mode: true,
                active: false,
                accept: true,
                completion: false,
                block_final_gate: false,
                start_err: None,
                fail_next: false,
                fail_all: false,
                defer_outcome: false,
                gated: false,
                sticky_active: false,
                measured_airtime: None,
                receiving_queries: 0,
                attempts: 0,
                finished: 0,
                recoveries: 0,
                completion_queries: 0,
                calibrations: 0,
                maint_ticks: 0,
                airtime: 100,
                score: 0.5,
                maintenance: None,
                incoming: VecDeque::new(),
                sent: Vec::new(),
                rx_end_seq: 0,
                rx_end_ms: 0,
                rx_start_ms: 0,
                slot_ms: 0,
                no_lbt: 0,
                pending: None,
            }
        }
    }

    impl FakeRadio {
        /// Queues a frame with SNR -2.25 dB, as the ZephCore fixture.
        pub fn push(&mut self, raw: &[u8]) {
            self.incoming.push_back((raw.to_vec(), -9));
        }
    }

    impl Radio for FakeRadio {
        fn recv_raw(&mut self, buf: &mut [u8; MAX_TRANS_UNIT]) -> Option<RxMeta> {
            let (raw, snr_q4) = self.incoming.pop_front()?;
            let n = raw.len().min(MAX_TRANS_UNIT);
            buf[..n].copy_from_slice(&raw[..n]);
            Some(RxMeta {
                len: n as u8,
                snr_q4,
                rssi_dbm: -90,
            })
        }
        fn est_airtime_ms(&self, _len: usize) -> u32 {
            self.airtime
        }
        fn packet_score(&self, _snr: f32, _len: usize) -> f32 {
            self.score
        }
        fn start_send_raw(&mut self, frame: &[u8]) -> Result<(), TxStartError> {
            self.attempts += 1;
            if let Some(e) = self.start_err {
                return Err(e);
            }
            if self.active {
                return Err(TxStartError::Busy); // RadioPort's CAS on tx_active
            }
            if self.gated {
                self.pending = Some(TxOutcome::Gated);
                return Ok(());
            }
            if !self.accept {
                self.pending = Some(TxOutcome::LbtRefused);
                return Ok(());
            }
            if self.fail_next || self.fail_all {
                self.fail_next = false;
                self.pending = Some(TxOutcome::Failed);
                return Ok(());
            }
            self.sent.push(frame.to_vec());
            self.active = true;
            self.recv_mode = false;
            Ok(())
        }
        fn take_send_outcome(&mut self) -> Option<TxOutcome> {
            self.completion_queries += 1;
            if self.defer_outcome {
                return None;
            }
            if let Some(o) = self.pending.take() {
                self.active = self.sticky_active && self.active;
                return Some(o);
            }
            if !self.completion {
                return None;
            }
            self.completion = false;
            self.active = self.sticky_active;
            Some(TxOutcome::Sent {
                airtime_ms: self.measured_airtime.unwrap_or(self.airtime),
            })
        }
        fn is_tx_active(&self) -> bool {
            self.active
        }
        fn on_send_finished(&mut self) {
            self.finished += 1;
            self.active = self.sticky_active && self.active;
            self.recv_mode = true;
        }
        fn is_in_recv_mode(&self) -> bool {
            self.recv_mode
        }
        fn is_receiving(&mut self) -> bool {
            self.receiving_queries += 1;
            self.receiving || (self.block_final_gate && self.receiving_queries == 2)
        }
        fn is_radio_ready(&self) -> bool {
            self.ready
        }
        fn recover_rx_state(&mut self) {
            self.recoveries += 1;
            self.receiving = false;
            self.ready = true;
            self.recv_mode = true;
        }
        fn trigger_noise_floor_calibrate(&mut self, _threshold: i16) {
            self.calibrations += 1;
        }
        fn last_snr(&self) -> f32 {
            -2.25
        }
        fn last_rssi(&self) -> f32 {
            -90.0
        }
        fn ms_until_maintenance(&self, _now: u32) -> Option<u32> {
            self.maintenance
        }
        fn maintenance(&mut self, _now: u32) {
            self.maint_ticks += 1;
        }
        fn lbt_slot_ms(&self) -> u32 {
            self.slot_ms
        }
        fn rx_end_seq(&self) -> u32 {
            self.rx_end_seq
        }
        fn last_rx_end_ms(&self) -> u32 {
            self.rx_end_ms
        }
        fn last_rx_start_ms(&self) -> u32 {
            self.rx_start_ms
        }
        fn start_send_raw_no_lbt(&mut self, frame: &[u8]) -> Result<(), TxStartError> {
            self.no_lbt += 1;
            let was = self.accept;
            self.accept = true;
            let r = self.start_send_raw(frame);
            self.accept = was;
            r
        }
    }

    /// Settable millisecond clock.
    pub struct TestClock(pub Cell<u32>);

    impl TestClock {
        pub fn new(now: u32) -> Self {
            Self(Cell::new(now))
        }
        pub fn set(&self, now: u32) {
            self.0.set(now);
        }
        pub fn get(&self) -> u32 {
            self.0.get()
        }
    }

    impl MillisClock for TestClock {
        fn millis(&self) -> u32 {
            self.0.get()
        }
    }

    /// Fixed wall clock.
    pub struct TestRtc(pub u32);

    impl RtcClock for TestRtc {
        fn now(&self) -> u32 {
            self.0
        }
        fn set(&mut self, t: u32, _src: TimeSource) -> Result<(), ClockError> {
            self.0 = t;
            Ok(())
        }
    }

    /// Byte source cycling through a script; all zeros by default, so `next_int` returns `min`.
    #[derive(Default)]
    pub struct ScriptRng {
        pub bytes: Vec<u8>,
        pub pos: usize,
    }

    impl Rng for ScriptRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest {
                *b = if self.bytes.is_empty() {
                    0
                } else {
                    let v = self.bytes[self.pos % self.bytes.len()];
                    self.pos += 1;
                    v
                };
            }
        }
    }

    /// Specified LCG from ZephCore `tests/unit/test.h` (`nextRandom`).
    pub fn next_random(state: &mut u32) -> u32 {
        *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *state
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::consts::*;
    use std::vec;
    use std::vec::Vec as StdVec;

    /// ZephCore fixture `Dispatcher`: ZephCore policies throughout.
    struct ZcHandler {
        duty: u8,
        exempt: AdminExempt,
        window: u32,
        /// `cad.ceiling`, ms; 0 = none.
        ceiling: u32,
        /// Cap on what is left of a paused backoff, ms; 0 = none.
        lbt_window: u32,
        limits: ForwardLimits,
        action: RecvAction,
        received: StdVec<Packet>,
        successes: u32,
        failures: u32,
        relaxations: u32,
    }

    impl Default for ZcHandler {
        fn default() -> Self {
            Self {
                duty: 0,
                exempt: AdminExempt::AnyDue,
                window: 1000,
                ceiling: 0,
                lbt_window: 0,
                limits: ForwardLimits::default(),
                action: RecvAction::Release,
                received: StdVec::new(),
                successes: 0,
                failures: 0,
                relaxations: 0,
            }
        }
    }

    impl DispatchHandler for ZcHandler {
        fn rx_delay_ms(&self, _score: f32, _airtime_ms: u32) -> u32 {
            0
        }
        fn cad_fail_retry_delay_ms(&self, _rng: &mut dyn Rng, _lbt_slot_ms: u32) -> u32 {
            100
        }
        /// ZephCore `Dispatcher::getRxStuckDuration`.
        fn rx_stuck_duration_ms(&self, mtu_airtime_ms: u32) -> Option<u32> {
            Some(mtu_airtime_ms.saturating_mul(3).max(10_000))
        }
        fn lbt_ceiling_ms(&self) -> u32 {
            self.ceiling
        }
        fn lbt_window_ms(&self, _lbt_slot_ms: u32) -> u32 {
            self.lbt_window
        }
        fn duty_cycle(&self) -> DutyCycle {
            DutyCycle::Percent {
                pct: self.duty,
                admin_exempt: self.exempt,
            }
        }
        fn duty_cycle_window_ms(&self) -> u32 {
            self.window
        }
        fn lbt_refusal(&self) -> LbtRefusal {
            LbtRefusal::Requeue
        }
        fn tx_starvation_ms(&self) -> Option<u32> {
            Some(60_000)
        }
        fn on_tx_starvation(&mut self, _streak_ms: u32) {
            self.relaxations += 1;
        }
        fn airtime_accounting(&self) -> AirtimeAccounting {
            AirtimeAccounting::Reported
        }
        fn deadline_maintenance(&self) -> bool {
            true
        }
        fn forward_limits(&self, _pool: usize) -> ForwardLimits {
            self.limits
        }
        fn on_recv(&mut self, _io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
            self.received.push(pkt.clone());
            self.action
        }
        fn log_tx(&mut self, _p: &Packet, _len: usize) {
            self.successes += 1;
        }
        fn log_tx_fail(&mut self, _p: &Packet, _len: usize) {
            self.failures += 1;
        }
    }

    /// Upstream defaults except the receive callback.
    #[derive(Default)]
    struct UpHandler {
        factor: Option<f32>,
        window: Option<u32>,
        received: StdVec<(u32, Packet)>,
        failures: u32,
        now: u32,
    }

    impl DispatchHandler for UpHandler {
        fn duty_cycle(&self) -> DutyCycle {
            DutyCycle::AirtimeBudgetFactor(self.factor.unwrap_or(1.0))
        }
        fn duty_cycle_window_ms(&self) -> u32 {
            self.window.unwrap_or(3_600_000)
        }
        fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
            self.now = io.millis();
            self.received.push((self.now, pkt.clone()));
            RecvAction::Release
        }
        fn log_tx_fail(&mut self, _p: &Packet, _len: usize) {
            self.failures += 1;
        }
    }

    struct Fx<H> {
        clock: TestClock,
        rtc: TestRtc,
        rng: ScriptRng,
        d: Dispatcher<FakeRadio, 32>,
        h: H,
        last_wake: Wake,
    }

    impl<H: DispatchHandler> Fx<H> {
        fn new(h: H) -> Self {
            Self::at(100, h)
        }
        fn at(now: u32, h: H) -> Self {
            Self {
                clock: TestClock::new(now),
                rtc: TestRtc(1_700_000_000),
                rng: ScriptRng::default(),
                d: Dispatcher::new(FakeRadio::default(), now),
                h,
                last_wake: Wake::Idle,
            }
        }
        fn set(&mut self, now: u32) {
            self.clock.set(now);
        }
        fn now(&self) -> u32 {
            self.clock.get()
        }
        fn poll(&mut self) -> Wake {
            let mut env = Env {
                ms: &self.clock,
                rtc: &mut self.rtc,
                rng: &mut self.rng,
            };
            self.last_wake = self.d.poll(&mut self.h, &mut env);
            self.last_wake
        }
        fn maintenance(&mut self) {
            let mut env = Env {
                ms: &self.clock,
                rtc: &mut self.rtc,
                rng: &mut self.rng,
            };
            self.d.maintenance(&mut self.h, &mut env);
        }
        fn radio(&mut self) -> &mut FakeRadio {
            self.d.radio_mut()
        }
        /// `Fixture::packet`.
        fn packet_of(&mut self, ty: u8, route: u8) -> PacketHandle {
            let h = self.d.obtain_new_packet().expect("pool has room");
            let p = self.d.packet_mut(&h);
            p.header = (ty << PH_TYPE_SHIFT) | route;
            p.transport_codes = [0; 2];
            p.payload_len = 1;
            p.payload[0] = 0xAA;
            h
        }
        fn packet(&mut self) -> PacketHandle {
            self.packet_of(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_FLOOD)
        }
        fn send(&mut self, h: PacketHandle, pri: u8, delay: u32) {
            let now = self.now();
            self.d.send_packet(h, pri, delay, now);
        }
        /// `Fixture::complete`.
        fn complete(&mut self) {
            self.radio().completion = true;
            self.poll();
        }
        fn free(&self) -> usize {
            self.d.pool().free_count()
        }
    }

    fn zc(duty: u8) -> Fx<ZcHandler> {
        Fx::new(ZcHandler {
            duty,
            ..ZcHandler::default()
        })
    }

    #[test]
    fn unit_dispatch_001_immediate_wake_delayed_dispatch_exactly_once_completion() {
        let mut f = zc(0);
        let p = f.packet();
        f.send(p, 2, 20);
        f.set(119);
        assert_eq!(f.poll(), Wake::At(120));
        assert_eq!(f.radio().attempts, 0);
        f.set(120);
        f.poll();
        assert_eq!(f.radio().sent, vec![vec![9u8, 0, 0xAA]]);
        assert_eq!(f.free(), 31);
        assert_eq!(f.d.stats().sent_flood, 0);
        f.complete();
        assert_eq!(f.radio().finished, 1);
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.stats().sent_flood, 1);
        assert_eq!(f.d.stats().total_air_ms, 100);
        let p = f.packet();
        f.send(p, 2, 0);
        assert_eq!(f.d.pool().outbound_count(f.now()), 1);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_002_tx_timeout_releases_ownership_and_next_send_recovers() {
        let mut f = zc(0);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.set(400);
        f.poll();
        assert_eq!(f.free(), 31);
        f.set(401);
        f.poll(); // expired, but the radio has not concluded: hold
        assert_eq!(f.h.failures, 0);
        assert_eq!(f.radio().finished, 0);
        assert_eq!(f.free(), 31);
        assert_eq!(f.last_wake, Wake::Idle);
        f.radio().accept = false; // keeps the resend in the queue
        f.radio().active = false;
        f.poll(); // the radio's own TX watchdog gave up
        assert_eq!(f.radio().sent.len(), 1);
        assert_eq!(f.free(), 31);
        f.radio().accept = true;
        f.set(601);
        f.poll(); // the one resend, lost too
        assert_eq!(f.radio().sent.len(), 2);
        f.set(902);
        f.radio().active = false;
        f.poll();
        assert_eq!(f.h.failures, 3); // two failures and the refusal between them
        assert_eq!(f.radio().finished, 3);
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.stats().sent_flood, 0);
        assert_eq!(f.d.stats().total_air_ms, 0);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        assert_eq!(f.d.stats().sent_flood, 1);
        assert_eq!(f.free(), 32);
    }

    /// Queues a packet at 100, due at `100 + 300`, whose backoff runs from a reception end at 100,
    /// and finds the channel busy when it is due (400).
    fn stopped_at_400(f: &mut Fx<ZcHandler>) {
        f.radio().rx_end_ms = 100;
        let p = f.packet();
        f.send(p, 0, 300);
        f.radio().receiving = true;
        f.set(400);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
    }

    /// A reception ends at `end` (began at `start`, 0 = unknown), and the mesh polls then.
    fn rx_ends(f: &mut Fx<ZcHandler>, start: u32, end: u32) -> Wake {
        let r = f.radio();
        r.receiving = false;
        r.rx_end_seq = r.rx_end_seq.wrapping_add(1);
        r.rx_start_ms = start;
        r.rx_end_ms = end;
        f.set(end);
        f.poll()
    }

    #[test]
    fn unit_dispatch_030_busy_channel_pauses_the_backoff() {
        let mut f = zc(0);
        stopped_at_400(&mut f);
        // It began 50 ms before the stop: 50 ms are left, from its end.
        assert_eq!(rx_ends(&mut f, 350, 480), Wake::At(530));
        f.set(529);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(530);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_031_backoff_left_is_whole_slots_within_the_window_or_a_fresh_draw() {
        // Time from the reception's end to the retry.
        let run = |start: u32, window: u32, count_end: u32, slot: u32| {
            let mut f = zc(0);
            f.h.lbt_window = window;
            f.radio().slot_ms = slot;
            f.radio().rx_end_ms = count_end;
            let p = f.packet();
            f.send(p, 0, 300);
            f.radio().receiving = true;
            f.set(400);
            f.poll();
            match rx_ends(&mut f, start, 480) {
                Wake::At(t) => t - 480,
                w => panic!("{w:?}"),
            }
        };
        assert_eq!(run(50, 0, 100, 0), 300, "began before the count");
        assert_eq!(run(50, 200, 100, 0), 200, "capped by the window");
        assert_eq!(run(355, 0, 100, 0), 50, "45 ms is five 10 ms slots");
        assert_eq!(run(355, 0, 100, 12), 48, "45 ms is four 12 ms slots");
        assert_eq!(run(400, 0, 100, 0), 10, "at least one slot");
        assert_eq!(run(0, 0, 100, 0), 100, "start unknown: fresh draw");
        assert_eq!(run(401, 0, 100, 0), 100, "began after the stop: fresh draw");
        assert_eq!(run(350, 0, 0, 0), 100, "count start unknown: fresh draw");
        // The slot of a broken radio must not overflow.
        assert_eq!(run(350, 0, 100, 1 << 30), 1 << 30);
    }

    #[test]
    fn unit_dispatch_032_refusal_pauses_the_backoff_and_a_transmit_clears_it() {
        let mut f = zc(0);
        f.radio().rx_end_ms = 100;
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 300);
        f.set(400);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.radio().accept = true;
        assert_eq!(rx_ends(&mut f, 380, 600), Wake::At(620));
        f.set(620);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        // The next deferral stops a count of its own, and here the start is not known.
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(700);
        f.poll();
        assert_eq!(rx_ends(&mut f, 0, 750), Wake::At(850));
    }

    /// The channel clears without a reception ending, so the packet goes out on the fallback
    /// timer. Its stop must not be taken for that of the next packet.
    #[test]
    fn transmit_after_the_fallback_clears_the_paused_backoff() {
        for forced in [false, true] {
            let mut f = zc(0);
            f.h.ceiling = u32::from(forced); // 1 ms: the refusal below is that old at the retry
            f.radio().rx_end_ms = 100;
            f.radio().accept = false;
            let p = f.packet();
            f.send(p, 0, 300);
            f.set(400);
            f.poll();
            f.radio().accept = true;
            f.set(500);
            f.poll();
            f.complete();
            assert_eq!(f.d.stats().sent_flood, 1);
            assert_eq!(f.radio().no_lbt, u32::from(forced));
            f.radio().rx_end_ms = 600;
            f.radio().receiving = true;
            let p = f.packet();
            f.send(p, 0, 200);
            f.set(700);
            f.poll();
            // Stopped at 700, not at 400, which would ask for a fresh draw.
            assert_eq!(rx_ends(&mut f, 660, 800), Wake::At(840));
        }
    }

    #[test]
    fn unit_dispatch_034_repeated_holds_keep_the_first_stop() {
        let mut f = zc(0);
        stopped_at_400(&mut f);
        for t in [500, 600] {
            f.set(t); // the fallback ends within the reception
            f.poll();
        }
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(rx_ends(&mut f, 350, 650), Wake::At(700));
    }

    #[test]
    fn unit_dispatch_035_late_poll_does_not_lengthen_what_is_left() {
        let mut f = zc(0);
        stopped_at_400(&mut f);
        assert_eq!(rx_ends(&mut f, 350, 480), Wake::At(530));
        f.radio().receiving = true;
        f.set(545); // 15 ms late
        f.poll();
        // Its start is estimated before the count's: 530 - 480 are left, not 545 - 480.
        assert_eq!(rx_ends(&mut f, 470, 800), Wake::At(850));
    }

    /// The radio reports a refusal after the start. The backoff stopped at the start, and a
    /// start that is then refused has not used up an earlier stop.
    #[test]
    fn refusal_reported_late_stops_the_backoff_at_the_start() {
        for gated in [false, true] {
            let mut f = zc(0);
            f.radio().rx_end_ms = 100;
            f.radio().accept = false;
            f.radio().gated = gated;
            f.radio().defer_outcome = true;
            let p = f.packet();
            f.send(p, 0, 300);
            f.set(400);
            f.poll();
            assert!(f.d.is_sending());
            f.radio().defer_outcome = false;
            f.set(460);
            f.poll();
            assert_eq!(f.d.backoff_stopped, Some(400));
            assert_eq!(rx_ends(&mut f, 380, 600), Wake::At(620), "gated {gated}");

            let mut f = zc(0);
            stopped_at_400(&mut f);
            f.radio().receiving = false;
            f.radio().accept = false;
            f.radio().gated = gated;
            f.set(500);
            f.poll();
            assert_eq!(f.radio().attempts, 1);
            assert_eq!(rx_ends(&mut f, 390, 700), Wake::At(710), "gated {gated}");
        }
    }

    /// The reception the channel check heard ends before the refusal is collected: what is left of
    /// the backoff is still counted from the reception that began it.
    #[test]
    fn a_reception_that_ends_before_a_late_refusal_keeps_what_is_left() {
        for gated in [false, true] {
            let mut f = zc(0);
            f.radio().rx_end_ms = 100;
            f.radio().accept = false;
            f.radio().gated = gated;
            f.radio().defer_outcome = true;
            let p = f.packet();
            f.send(p, 0, 300);
            f.set(400);
            f.poll();
            assert!(f.d.is_sending());
            // Began at 370, 30 ms before the start; a fresh draw would be 100 ms.
            rx_ends(&mut f, 370, 450);
            assert!(f.d.is_sending());
            f.radio().defer_outcome = false;
            f.set(455);
            assert_eq!(f.poll(), Wake::At(480), "gated {gated}");
            f.radio().accept = true;
            f.radio().gated = false;
            f.set(480);
            f.poll();
            assert_eq!(f.radio().attempts, 2, "gated {gated}");
        }
    }

    #[test]
    fn back_to_back_receptions_use_the_backoff_up() {
        let mut f = zc(0);
        stopped_at_400(&mut f);
        assert_eq!(rx_ends(&mut f, 350, 480), Wake::At(530));
        // The next begins 20 ms into the 50 that are left.
        f.radio().receiving = true;
        f.set(530);
        f.poll();
        assert_eq!(rx_ends(&mut f, 500, 700), Wake::At(730));
        // One with no gap uses none of it.
        f.radio().receiving = true;
        f.set(730);
        f.poll();
        assert_eq!(rx_ends(&mut f, 700, 900), Wake::At(930));
        f.set(930);
        f.poll();
        assert_eq!(f.radio().attempts, 1);

        // Two that end between polls: the last began after the stop, so a fresh draw.
        let mut f = zc(0);
        stopped_at_400(&mut f);
        f.radio().rx_end_seq += 1;
        assert_eq!(rx_ends(&mut f, 480, 600), Wake::At(700));
    }

    /// Every step of a paused backoff falls on each side of the clock's wrap, and on it.
    #[test]
    fn paused_backoff_crosses_the_clock_wrap() {
        // A radio reports a stamp of 0 as 1: 0 means unknown.
        let stamp = |t: u32| t.max(1);
        for before in 0..=450u32 {
            let base = 0u32.wrapping_sub(before);
            let at = |ms: u32| base.wrapping_add(ms);
            let mut f = Fx::at(base, ZcHandler::default());
            f.radio().rx_end_ms = stamp(base);
            let p = f.packet();
            f.send(p, 0, 300);
            f.radio().receiving = true;
            f.set(at(300));
            f.poll();
            f.radio().receiving = false;
            f.radio().rx_end_seq = 1;
            f.radio().rx_start_ms = stamp(at(250));
            f.radio().rx_end_ms = stamp(at(380));
            f.set(at(380));
            assert_eq!(f.poll(), Wake::At(at(430)), "wrap {before} ms in");
            f.set(at(429));
            f.poll();
            assert_eq!(f.radio().attempts, 0);
            f.set(at(430));
            f.poll();
            assert_eq!(f.radio().attempts, 1);
        }
    }

    #[test]
    fn empty_queue_forgets_the_paused_backoff() {
        let mut f = zc(0);
        f.h.limits.max_wait_ms = 50;
        f.radio().rx_end_ms = 100;
        f.h.action = RecvAction::Retransmit {
            priority: 0,
            delay_ms: 0,
        };
        f.radio().receiving = true;
        f.radio().push(&[9, 0, 0xAA]);
        f.poll();
        assert_eq!(f.d.backoff_stopped, Some(100));
        f.set(150); // the forward is dropped unsent
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 0);
        assert_eq!(f.d.backoff_stopped, None);
    }

    /// The radio stops transmitting without an outcome, past the TX timeout.
    fn give_up(f: &mut Fx<ZcHandler>) {
        let t = f.now().wrapping_add(5000);
        f.set(t);
        f.radio().active = false;
        f.poll();
    }

    #[test]
    fn unit_dispatch_036_unfinished_transmit_is_sent_once_more_first_in_line_and_with_lbt() {
        let mut f = zc(0);
        f.h.ceiling = 1000;
        f.radio().accept = false;
        let a = f.packet();
        f.send(a, 3, 0);
        f.poll();
        f.radio().accept = true;
        f.set(1200);
        f.poll(); // past the ceiling
        assert_eq!((f.radio().no_lbt, f.radio().sent.len()), (1, 1));
        let b = f.packet();
        f.d.packet_mut(&b).payload[0] = 0xBB;
        f.send(b, 3, 0);
        give_up(&mut f); // sent again at once, ahead of b
        assert_eq!((f.radio().no_lbt, f.radio().sent.len()), (1, 2));
        let sent = &f.radio().sent;
        assert_eq!(sent[1], sent[0]);
        assert_eq!(f.h.failures, 2);
        assert_eq!(f.d.stats().sent_flood, 0);
        assert_eq!(f.d.stats().total_air_ms, 0);
        give_up(&mut f); // fails again: dropped, b follows
        assert_eq!(f.radio().sent.len(), 3);
        assert_eq!(f.radio().sent[2].last(), Some(&0xBB));
        assert_eq!(f.free(), 31);
        f.complete();
        assert_eq!(f.d.stats().sent_flood, 1);
        assert_eq!(f.free(), 32);
        // A packet that reuses the slot has its own resend.
        let p = f.packet();
        f.send(p, 3, 0);
        f.poll();
        give_up(&mut f);
        assert_eq!(f.radio().sent.len(), 5);
        f.complete();
        assert_eq!(f.d.stats().sent_flood, 2);
        assert_eq!(f.free(), 32);
    }

    /// An LBT refusal of the resend is not a second failure, and does not grant a third try.
    #[test]
    fn refused_resend_keeps_its_mark() {
        let mut f = zc(0);
        f.radio().fail_next = true;
        let p = f.packet();
        f.send(p, 0, 0);
        assert_eq!(f.poll(), Wake::Now);
        f.radio().accept = false;
        assert_eq!(f.poll(), Wake::At(200));
        assert_eq!(f.free(), 31);
        f.radio().accept = true;
        f.radio().fail_next = true;
        f.set(200);
        assert_eq!(f.poll(), Wake::Idle);
        assert_eq!(f.radio().attempts, 3);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn failed_transmit_goes_back_into_a_full_pool() {
        let mut f = zc(0);
        for i in 0..32 {
            let p = f.packet();
            f.d.packet_mut(&p).payload[0] = i;
            f.send(p, 1, 0);
        }
        assert_eq!(f.free(), 0);
        f.radio().fail_next = true;
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 32);
        assert_eq!(f.free(), 0);
        for _ in 0..32 {
            f.poll();
            f.radio().completion = true;
        }
        f.poll();
        // The failed one went first, and the rest kept their order.
        let sent: StdVec<u8> = f.radio().sent.iter().map(|s| s[2]).collect();
        assert_eq!(sent, (0..32).collect::<StdVec<u8>>());
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.stats().sent_flood, 32);
    }

    /// A radio that fails every transmit gets two tries per packet, then the node is idle.
    #[test]
    fn dead_radio_drains_the_queue_and_charges_nothing() {
        let mut f = zc(10);
        f.radio().fail_all = true;
        for _ in 0..32 {
            let p = f.packet();
            f.send(p, 1, 0);
        }
        let mut polls = 0;
        while f.poll() == Wake::Now {
            polls += 1;
            assert!(polls <= 64, "endless resend");
        }
        assert_eq!(f.last_wake, Wake::Idle);
        assert_eq!(f.radio().attempts, 64);
        assert_eq!(f.h.failures, 64);
        assert_eq!(f.free(), 32);
        let s = f.d.stats();
        assert_eq!((s.sent_flood, s.total_air_ms, s.tx_budget_ms), (0, 0, 100));
        // One that then works is charged once, whatever failed before.
        f.radio().fail_all = false;
        f.radio().fail_next = true;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll();
        f.poll();
        f.complete();
        let s = f.d.stats();
        assert_eq!((s.sent_flood, s.total_air_ms, s.tx_budget_ms), (1, 100, 0));
    }

    /// The first failure is reported as a requeue, the drop as the failure.
    #[test]
    fn resend_is_reported_apart_from_the_drop() {
        let mut f = Fx::new(RequeueHandler::default());
        f.radio().fail_all = true;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll();
        assert_eq!((f.h.requeues, f.h.failures), (1, 0));
        f.poll();
        assert_eq!((f.h.requeues, f.h.failures), (1, 1));
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn upstream_failed_transmit_is_dropped_at_once() {
        let mut f = Fx::new(UpHandler::default());
        f.radio().fail_next = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(101);
        f.poll();
        assert_eq!((f.radio().attempts, f.h.failures), (1, 1));
        assert_eq!(f.free(), 32);
    }

    /// The resend of this node's own admin packet still goes out on a spent budget.
    #[test]
    fn resend_keeps_the_admin_exemption() {
        let mut f = spent(AdminExempt::Local);
        let before = f.radio().attempts;
        f.radio().fail_next = true;
        let p = f.packet_of(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        f.send(p, 0, 0);
        f.poll();
        f.poll();
        assert_eq!(f.radio().attempts, before + 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A forward that fails after its longest wait is not sent again.
    #[test]
    fn overdue_forward_is_not_resent() {
        let mut f = zc(0);
        f.h.limits.max_wait_ms = 1000;
        f.h.action = RecvAction::Retransmit {
            priority: 0,
            delay_ms: 0,
        };
        f.radio().push(&[9, 0, 0xAA]);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        give_up(&mut f);
        assert_eq!(f.radio().attempts, 1);
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-003. The refusal arrives as `TxOutcome::LbtRefused` and is collected in the
    /// same poll, so the timeline matches ZephCore's synchronous refusal. The packet is requeued
    /// due now; the retry (200) is a hold, so the wait for a reception end still sees a due
    /// packet.
    #[test]
    fn unit_dispatch_003_driver_refusal_preserves_priority_schedule_and_accounting() {
        let mut f = zc(0);
        f.radio().accept = false;
        let p = f.packet();
        f.d.packet_mut(&p).payload[0] = 0x5A;
        f.send(p, 3, 0);
        f.poll();
        assert_eq!(
            f.d.pool().outbound_packet(0).map(|p| p.payload[0]),
            Some(0x5A)
        );
        assert_eq!(f.d.pool().outbound_schedule(0), Some(100));
        assert_eq!(f.d.pool().peek_next_outbound_priority(200), 3);
        assert_eq!(f.d.stats().total_air_ms, 0);
        assert_eq!(f.d.stats().sent_flood, 0);
        assert_eq!(f.free(), 31);
        assert_eq!(f.last_wake, Wake::At(200));
        f.set(199);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.radio().accept = true;
        f.set(200);
        f.poll();
        f.complete();
        assert_eq!(f.radio().attempts, 2);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_004_lbt_starvation_survives_interleaved_retry_gap_wakes() {
        let mut f = zc(0);
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        let mut now = 100;
        while now <= 60_200 {
            f.set(now);
            f.poll();
            f.set(now + 50);
            f.poll(); // RX wake while nothing is due
            now += 100;
        }
        assert_ne!(f.d.err_flags() & ERR_EVENT_CAD_TIMEOUT, 0);
        assert_eq!(f.h.relaxations, 1);
        assert_eq!(f.radio().recoveries, 0);
        assert_eq!(f.d.stats().sent_flood, 0);
        assert_eq!(f.d.pool().outbound_total(), 1);
        f.radio().accept = true;
        f.set(60_300);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll();
        assert_eq!(f.h.relaxations, 1); // successful send ended the old streak
        f.radio().accept = true;
        let t = f.now() + 100;
        f.set(t);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_005_final_rx_gate_requeues_without_driver_call_or_lost_priority() {
        let mut f = zc(0);
        f.radio().block_final_gate = true;
        let p = f.packet();
        f.send(p, 3, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.d.pool().outbound_total(), 1);
        assert_eq!(f.d.pool().peek_next_outbound_priority(200), 3);
        assert_eq!(f.last_wake, Wake::At(100 + 100)); // wake in 100 ms
        f.radio().block_final_gate = false;
        f.set(200);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-006: the stuck-radio bound is 10 s (ZephCore `getRxStuckDuration`), no
    /// longer the 4 s CAD limit.
    #[test]
    fn unit_dispatch_006_persistent_rx_busy_recovers_and_resumes_sending() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(4102);
        f.poll();
        assert_eq!(f.radio().recoveries, 0);
        f.set(10_102);
        f.poll();
        assert_eq!(f.radio().recoveries, 1);
        assert_eq!(f.radio().attempts, 1);
        assert_ne!(f.d.err_flags() & ERR_EVENT_CAD_TIMEOUT, 0);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// Without `rx_stuck_duration_ms` the stuck-radio bound falls back to the CAD limit.
    #[test]
    fn rx_stuck_defaults_to_cad_fail_max_duration() {
        struct Short(ZcHandler);
        impl DispatchHandler for Short {
            fn rx_delay_ms(&self, _score: f32, _airtime_ms: u32) -> u32 {
                0
            }
            fn cad_fail_retry_delay_ms(&self, rng: &mut dyn Rng, slot: u32) -> u32 {
                self.0.cad_fail_retry_delay_ms(rng, slot)
            }
            fn lbt_refusal(&self) -> LbtRefusal {
                LbtRefusal::Requeue
            }
            fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
                self.0.on_recv(io, pkt)
            }
        }
        let mut f = Fx::new(Short(ZcHandler::default()));
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // busy since 100, held until 200
        f.set(4100);
        f.poll(); // 4000 ms: not over the limit, held until 4200
        assert_eq!(f.radio().recoveries, 0);
        f.set(4200);
        f.poll();
        assert_eq!(f.radio().recoveries, 1);
        assert_eq!(f.radio().attempts, 1);
        f.radio().completion = true;
        f.poll();
        assert_eq!(f.free(), 32);
    }

    /// The stuck-radio bound is given the airtime of a full frame, so a slow preset waits three
    /// of them.
    #[test]
    fn rx_stuck_bound_scales_with_mtu_airtime() {
        let mut f = zc(0);
        f.radio().airtime = 5_000; // 15 s for three frames
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // busy since 100
        f.set(15_100);
        f.poll(); // 15 000 ms: not over the bound, held until 15 200
        assert_eq!(f.radio().recoveries, 0);
        f.set(15_200);
        f.poll();
        assert_eq!(f.radio().recoveries, 1);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-024: a transmit hold ends at its time and does not come back half a clock
    /// wrap later.
    #[test]
    fn unit_dispatch_024_hold_does_not_return_after_24_8_days() {
        // Never deferred: 24.9 days of uptime sends at once.
        let mut f = zc(0);
        f.set(100u32.wrapping_add(0x8000_0001));
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();

        // A busy deferral holds until its time, which is reached exactly.
        let mut g = zc(0);
        g.radio().receiving = true;
        let p = g.packet();
        g.send(p, 0, 0);
        g.poll(); // hold until 200
        assert_eq!(g.last_wake, Wake::At(200));
        g.radio().receiving = false;
        g.set(200);
        g.poll();
        assert_eq!(g.radio().attempts, 1);
        g.complete();
        // 24.9 days after that hold, a send on a clear channel is not held by the old stamp.
        g.set(200u32.wrapping_add(0x8000_0001));
        let p = g.packet();
        g.send(p, 0, 0);
        g.poll();
        assert_eq!(g.radio().attempts, 2);
        g.complete();
        assert_eq!(g.free(), 32);
    }

    /// The upstream gate (`next_tx_time` before the busy check): after a send stamps the time,
    /// a plain send on a clear channel half a clock wrap later is not held by the old stamp.
    #[test]
    fn upstream_gate_does_not_hold_on_a_stale_stamp() {
        let mut f = Fx::new(UpHandler::default());
        f.set(101);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete(); // the send stamps next_tx_time at 101
        let later = 101u32.wrapping_add(0x8000_0001);
        f.set(later);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 2, "held by a 24.9-day-old stamp");
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_007_airtime_budget_gates_and_refills_at_the_exact_threshold() {
        let mut f = zc(10); // 100ms initial budget, 50ms admission threshold
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        assert_eq!(f.last_wake, Wake::At(100 + 501));
        f.set(599);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.set(609);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_008_due_admin_packet_can_transmit_after_budget_depletion() {
        let mut f = zc(10);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        let p = f.packet_of(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        f.send(p, 0, 10);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        let t = f.now() + 10;
        f.set(t);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A node at a 10 % limit that has just spent its budget: the next packet has to wait until 601.
    fn spent(exempt: AdminExempt) -> Fx<ZcHandler> {
        let mut f = zc(10);
        f.h.exempt = exempt;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        f.radio().sent.clear();
        f
    }

    const REQ_FRAME: [u8; 3] = [
        (PAYLOAD_TYPE_REQ << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD,
        0,
        0xAA,
    ];

    /// ZephCore's gate opens for any queued packet once an admin packet is due, a repeated one
    /// too. With [`AdminExempt::Local`] a repeated one waits for budget like the rest.
    #[test]
    fn forwarded_admin_packets_open_the_duty_gate_only_as_zephcore() {
        for (exempt, attempts) in [
            (AdminExempt::AnyDue, 1),
            (AdminExempt::Local, 0),
            (AdminExempt::Never, 0),
        ] {
            let mut f = spent(exempt);
            f.h.action = RecvAction::Retransmit {
                priority: 3,
                delay_ms: 0,
            };
            for ty in [
                PAYLOAD_TYPE_REQ,
                PAYLOAD_TYPE_RESPONSE,
                PAYLOAD_TYPE_ANON_REQ,
                PAYLOAD_TYPE_CONTROL,
            ] {
                f.radio()
                    .push(&[(ty << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD, 0, 0xBB]);
            }
            let p = f.packet();
            f.send(p, 0, 0);
            f.poll();
            assert_eq!(f.radio().sent.len(), attempts, "{exempt:?}");
            if attempts == 0 {
                assert_eq!(f.last_wake, Wake::At(601));
                f.set(601);
                f.poll();
                assert_eq!(f.radio().sent.len(), 1, "the budget is back");
            } else {
                // And it was not even the admin packet that went out.
                assert_eq!(f.radio().sent[0], [9, 0, 0xAA]);
            }
        }
    }

    /// Two of this node's admin packets due together both pass the spent budget, the better
    /// priority first though it was queued last, and nothing else goes with them.
    #[test]
    fn local_admin_packets_due_together_go_by_priority_on_a_spent_budget() {
        let mut f = spent(AdminExempt::Local);
        let other = f.packet();
        f.send(other, 0, 0);
        let req = f.packet_of(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        f.send(req, 5, 0);
        let resp = f.packet_of(PAYLOAD_TYPE_RESPONSE, ROUTE_TYPE_FLOOD);
        f.send(resp, 1, 0);
        for _ in 0..4 {
            f.poll();
            if f.radio().active {
                f.complete();
            }
        }
        let resp_frame = [
            (PAYLOAD_TYPE_RESPONSE << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD,
            0,
            0xAA,
        ];
        assert_eq!(f.radio().sent, [resp_frame, REQ_FRAME]);
        assert_eq!(f.d.pool().outbound_total(), 1, "the other packet waits");
    }

    /// The exempt packet goes out itself, past queued packets of a better priority, and the gate
    /// is shut again behind it.
    #[test]
    fn a_local_admin_packet_goes_out_alone_on_a_spent_budget() {
        let mut f = spent(AdminExempt::Local);
        let other = f.packet();
        f.send(other, 0, 0);
        let req = f.packet_of(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        f.send(req, 5, 30);
        // The admin packet is not due yet: wake for it, not for the budget.
        f.poll();
        assert_eq!(f.last_wake, Wake::At(130));
        assert!(f.radio().sent.is_empty());
        f.set(130);
        f.poll();
        assert_eq!(f.radio().sent, [REQ_FRAME]);
        f.complete();
        assert_eq!(f.radio().sent.len(), 1, "the other packet still waits");
        assert_eq!(f.d.pool().outbound_total(), 1);
        assert!(matches!(f.last_wake, Wake::At(t) if t > 601));
    }

    /// While the channel refuses the exempt packet, nothing else gets through the gate.
    #[test]
    fn a_refused_exempt_packet_does_not_hold_the_duty_gate_open() {
        let mut f = spent(AdminExempt::Local);
        f.radio().accept = false;
        for _ in 0..3 {
            let p = f.packet();
            f.send(p, 0, 0);
        }
        let req = f.packet_of(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        f.send(req, 5, 0);
        for i in 1..=4 {
            f.poll();
            assert_eq!(f.radio().attempts, 1 + i);
            // The packet tried last is the one put back at the front.
            assert!(f.d.pool().outbound_packet(0).is_some_and(is_admin_packet));
            let t = f.now() + 100;
            f.set(t);
        }
        f.radio().accept = true;
        f.poll();
        f.complete();
        f.poll();
        assert_eq!(f.radio().sent, [REQ_FRAME]);
        assert_eq!(f.d.pool().outbound_total(), 3);
    }

    /// A node on a channel that never clears, forwarding everything it hears.
    fn busy_forwarder(at: u32, limits: ForwardLimits) -> Fx<ZcHandler> {
        let mut f = Fx::at(
            at,
            ZcHandler {
                limits,
                action: RecvAction::Retransmit {
                    priority: 1,
                    delay_ms: 50,
                },
                ..ZcHandler::default()
            },
        );
        f.radio().accept = false;
        f
    }

    /// Without limits (ZephCore) forwards take every slot of the pool and frames are then lost
    /// unread. With a reserve they stop short of it, and frames are still read.
    #[test]
    fn forwards_leave_the_reserve_to_reception_and_local_sends() {
        for (reserve, held, heard) in [(0, 32, 32), (8, 24, 40)] {
            let mut f = busy_forwarder(
                100,
                ForwardLimits {
                    max_wait_ms: 0,
                    reserve,
                },
            );
            for i in 0..40 {
                f.radio().push(&[9, 0, i]);
                f.poll();
                let t = f.now() + 100;
                f.set(t);
            }
            assert_eq!(f.h.received.len(), heard);
            assert_eq!(f.d.pool().outbound_total(), held);
            assert_eq!(f.free(), 32 - held);
            // The pool ran short for someone in both cases; only the reserve reports it here.
            assert_eq!(f.d.err_flags() & ERR_EVENT_FULL != 0, reserve != 0);
        }
        // Local sends may use the reserve to the last slot.
        let mut f = busy_forwarder(
            100,
            ForwardLimits {
                max_wait_ms: 0,
                reserve: 8,
            },
        );
        for i in 0..30 {
            f.radio().push(&[9, 0, i]);
        }
        f.poll();
        for _ in 0..8 {
            let p = f.packet();
            f.send(p, 0, 0);
        }
        assert_eq!(f.free(), 0);
        assert_eq!(f.d.pool().outbound_total(), 32);
    }

    /// A frame held back by the RX delay may become a forward, so it counts as one.
    #[test]
    fn delayed_inbound_counts_against_the_forward_reserve() {
        let mut f = busy_forwarder(
            100,
            ForwardLimits {
                max_wait_ms: 0,
                reserve: 8,
            },
        );
        f.poll();
        let mut p = Packet::new();
        p.header = 9;
        p.payload_len = 1;
        for _ in 0..20 {
            assert!(f.d.queue_inbound(&p, 10_000).is_ok());
        }
        for i in 0..10 {
            f.radio().push(&[9, 0, i]);
        }
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 4);
        // Once they are looked at, they become forwards in their own slots.
        f.set(10_000);
        f.poll();
        assert_eq!(f.d.inbound_len(), 0);
        assert_eq!(f.d.pool().outbound_total(), 24);
    }

    /// A forward is dropped once it has waited its time from when it was due, however often it
    /// was refused in between; a packet of this node's own is not. Across the clock wrap.
    #[test]
    fn overdue_forwards_are_dropped_and_local_packets_are_kept() {
        let start = u32::MAX - 700;
        let mut f = busy_forwarder(
            start,
            ForwardLimits {
                max_wait_ms: 1000,
                reserve: 0,
            },
        );
        f.radio().push(&[9, 0, 0xCC]);
        f.radio().push(&[9, 0, 0xBB]);
        let own = f.packet();
        f.send(own, 1, 0);
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 3);
        // Due at +50, so the last millisecond is +1049.
        for ms in (100..=1000).step_by(100).chain([1049]) {
            f.set(start.wrapping_add(ms));
            f.poll();
            assert_eq!(f.d.pool().outbound_total(), 3, "at +{ms}");
        }
        assert!(f.radio().attempts > 5, "refused again and again");
        let failed = f.h.failures;
        f.radio().accept = true;
        f.set(start.wrapping_add(1050));
        f.poll();
        // Both forwards are gone, each reported once, and the local packet goes out.
        assert_eq!(f.h.failures, failed + 2);
        assert_eq!(f.free(), 31);
        // The hold of the last refusal is over.
        f.set(start.wrapping_add(1200));
        f.poll();
        assert_eq!(f.radio().sent, vec![vec![9u8, 0, 0xAA]]);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A forward that is not due yet has not started to wait, and no limit means no limit.
    #[test]
    fn forwards_wait_from_their_due_time_and_forever_by_default() {
        let mut f = busy_forwarder(
            100,
            ForwardLimits {
                max_wait_ms: 1000,
                reserve: 0,
            },
        );
        f.h.action = RecvAction::Retransmit {
            priority: 1,
            delay_ms: 5000,
        };
        f.radio().push(&[9, 0, 0xAA]);
        f.poll();
        f.set(6099);
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 1);
        f.set(6100);
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 0);

        let mut f = busy_forwarder(100, ForwardLimits::default());
        f.radio().push(&[9, 0, 0xAA]);
        f.poll();
        f.set(100 + 24 * 3_600_000);
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 1);
    }

    /// A forward this node may not send for lack of budget still leaves on time: the wake comes at
    /// its limit when that is sooner than the budget, and the poll then drops it.
    #[test]
    fn a_forward_waiting_for_budget_wakes_at_its_limit() {
        for (max_wait_ms, wake) in [(0, 601), (200, 300), (1000, 601)] {
            let mut f = spent(AdminExempt::Local);
            f.h.limits.max_wait_ms = max_wait_ms;
            f.h.action = RecvAction::Retransmit {
                priority: 1,
                delay_ms: 0,
            };
            f.radio().push(&[9, 0, 0xBB]);
            assert_eq!(f.poll(), Wake::At(wake), "limit {max_wait_ms}");
        }

        let mut f = spent(AdminExempt::Local);
        f.h.limits.max_wait_ms = 200;
        f.h.action = RecvAction::Retransmit {
            priority: 1,
            delay_ms: 0,
        };
        f.radio().push(&[9, 0, 0xBB]);
        f.poll();
        // The limit passes between the drop and the end of a slow poll: poll again at once.
        assert_eq!(f.d.wake(&f.h, 299), Wake::At(300));
        assert_eq!(f.d.wake(&f.h, 300), Wake::Now);
        f.set(300);
        assert_eq!(f.poll(), Wake::Idle);
        assert_eq!((f.free(), f.h.failures), (32, 1));
        assert!(f.radio().sent.is_empty());
    }

    /// The limit also holds while another packet is on the air, across the clock wrap.
    #[test]
    fn overdue_forwards_are_dropped_during_a_transmit() {
        let start = u32::MAX - 100;
        let mut f = busy_forwarder(
            start,
            ForwardLimits {
                max_wait_ms: 200,
                reserve: 0,
            },
        );
        f.radio().accept = true;
        let own = f.packet();
        f.send(own, 0, 0);
        f.radio().push(&[9, 0, 0xBB]); // due at +50
        assert_eq!(f.poll(), Wake::At(start.wrapping_add(250)));
        assert!(f.d.is_sending());
        f.set(start.wrapping_add(249));
        assert_eq!(f.poll(), Wake::At(start.wrapping_add(250)));
        assert_eq!(f.d.pool().outbound_total(), 1);
        f.set(start.wrapping_add(250));
        // Back to the timeout of the transmit.
        assert!(matches!(f.poll(), Wake::At(t) if is_future(t, start.wrapping_add(250))));
        assert!(f.d.is_sending());
        assert_eq!((f.d.pool().outbound_total(), f.h.failures), (0, 1));
        assert_eq!(f.free(), 31);
        f.complete();
        assert_eq!((f.free(), f.h.successes), (32, 1));
    }

    /// A limit over half the clock range is never reached, so it must not ask for a poll that has
    /// nothing to drop, again and again.
    #[test]
    fn an_unreachable_forward_limit_does_not_wake_for_ever() {
        for max_wait_ms in [1 << 31, u32::MAX] {
            let mut f = busy_forwarder(
                100,
                ForwardLimits {
                    max_wait_ms,
                    reserve: 0,
                },
            );
            f.radio().push(&[9, 0, 0xBB]);
            assert_eq!(f.poll(), Wake::At(150));
            for now in [150, 1000, 150 + (1 << 31) - 1] {
                f.set(now);
                assert_ne!(f.poll(), Wake::Now, "limit {max_wait_ms} at {now}");
                assert_eq!(f.d.pool().outbound_total(), 1);
            }
        }
    }

    #[test]
    fn unit_dispatch_009_one_wake_drains_rx_ring_rejects_invalid_packets_and_returns_slots() {
        let mut f = zc(0);
        for raw in [
            &[8u8][..],
            &[9, 0, 0xAA],
            &[0x49, 0, 0xAA],
            &[9, 0xC0, 0xAA],
            &[10, 0, 0xBB],
        ] {
            f.radio().push(raw);
        }
        f.poll();
        assert!(f.radio().incoming.is_empty());
        assert_eq!(f.h.received.len(), 2);
        assert_eq!(f.h.received[0].snr_q4, -9);
        assert_eq!(f.d.stats().recv_flood, 1);
        assert_eq!(f.d.stats().recv_direct, 1);
        assert_eq!(f.d.stats().rx_air_ms, 200);
        assert_eq!(f.free(), 32);
    }

    /// The `ACTION_MANUAL_HOLD` half is not ported.
    #[test]
    fn unit_dispatch_010_delayed_retransmit_retains_correct_ownership() {
        let mut f = zc(0);
        f.h.action = RecvAction::Retransmit {
            priority: 3,
            delay_ms: 200,
        };
        f.radio().push(&[9, 0, 0xBB]);
        f.poll();
        assert_eq!(f.d.pool().outbound_total(), 1);
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(100 + 200));
        assert_eq!(f.d.pool().peek_next_outbound_priority(300), 3);
        f.set(300);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// CAD-offset reporting is radio control outside the frozen `Radio` trait; not ported.
    #[test]
    fn unit_dispatch_011_maintenance_never_consumes_tx_completion() {
        let mut f = zc(0);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.radio().completion = true;
        let queries = f.radio().completion_queries;
        f.maintenance();
        assert_eq!(f.radio().completion_queries, queries);
        assert!(f.radio().completion);
        f.maintenance();
        f.maintenance();
        assert_eq!(f.radio().maint_ticks, 3);
        assert_eq!(f.radio().calibrations, 3);
        f.poll();
        assert_eq!(f.d.stats().sent_flood, 1);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_012_stall_watchdog_latches_without_perpetual_immediate_deadline() {
        let mut f = zc(0);
        f.radio().recv_mode = false;
        f.maintenance();
        assert_eq!(f.d.ms_until_maintenance(true, f.now()), Some(8000));
        let t = f.now() + 8001;
        f.set(t);
        f.maintenance();
        assert_ne!(f.d.err_flags() & ERR_EVENT_STARTRX_TIMEOUT, 0);
        assert_eq!(f.d.ms_until_maintenance(true, f.now()), None);
        f.radio().maintenance = Some(75);
        assert_eq!(f.d.ms_until_maintenance(true, f.now()), Some(75));
    }

    #[test]
    fn unit_dispatch_013_invalid_outbound_packet_releases_slot_without_queue_wake() {
        let mut f = zc(0);
        let p = f.packet();
        f.d.packet_mut(&p).path_len = 0xC0;
        f.send(p, 0, 0);
        let p = f.packet();
        f.d.packet_mut(&p).payload_len = 185;
        f.send(p, 0, 0);
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.pool().outbound_total(), 0);
        assert_eq!(f.poll(), Wake::Idle);
        let held: StdVec<_> = (0..32).map(|_| f.packet()).collect();
        assert!(f.d.obtain_new_packet().is_none());
        assert_ne!(f.d.err_flags() & ERR_EVENT_FULL, 0);
        for h in held {
            f.d.release_packet(h);
        }
        f.d.reset_stats();
        assert_eq!(f.d.err_flags(), 0);
    }

    #[test]
    fn unit_dispatch_014_parser_rejects_incomplete_route_headers_before_reading() {
        for header in [0x08u8, 0x09, 0x0A, 0x0B] {
            let required = if header == 0x08 || header == 0x0B {
                6
            } else {
                2
            };
            for len in 1..required {
                let mut input = vec![0u8; len];
                input[0] = header;
                let mut p = Packet::new();
                assert!(!try_parse_packet(&mut p, &input), "{header:#x} len {len}");
            }
        }
        let mut p = Packet::new();
        assert!(!try_parse_packet(&mut p, &[]));
        assert!(!try_parse_packet(&mut p, &[0u8; 256]));
    }

    #[test]
    fn unit_dispatch_015_tx_accounting_uses_modem_airtime_across_stats_reset_while_active() {
        let mut f = zc(0);
        let p = f.packet_of(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_DIRECT);
        f.send(p, 0, 0);
        f.poll();
        f.set(350);
        f.d.reset_stats();
        f.complete();
        assert_eq!(f.d.stats().sent_direct, 1);
        assert_eq!(f.d.stats().sent_flood, 0);
        assert_eq!(f.d.stats().total_air_ms, 100); // wall time was 250ms
        assert_eq!(f.radio().finished, 1);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_016_delayed_send_and_tx_expiry_operate_across_clock_wrap() {
        let mut f = Fx::at(0xFFFF_FFF0, ZcHandler::default());
        let p = f.packet();
        f.send(p, 1, 32);
        f.set(0x0F);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(0x10);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.set(0x10 + 301);
        f.poll();
        assert_eq!(f.h.failures, 0);
        f.radio().active = false;
        f.poll(); // expired: failed and sent again
        assert_eq!(f.h.failures, 1);
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn unit_dispatch_017_generated_inputs_obey_version_header_and_path_bounds() {
        let mut seed = 0xD15C_A7C4u32;
        for len in 0..=255usize {
            for _ in 0..16 {
                let input: StdVec<u8> = (0..len)
                    .map(|_| (next_random(&mut seed) >> 24) as u8)
                    .collect();
                let mut p = Packet::new();
                if try_parse_packet(&mut p, &input) {
                    assert_eq!(p.payload_ver(), 0);
                    assert!(p.path_hash_size() <= 3);
                    assert!(p.path_byte_len() <= 64);
                    assert!(usize::from(p.payload_len) <= 184);
                    assert_eq!(p.raw_len(), len);
                }
            }
        }
        // A complete, empty-payload frame parses (stricter `Packet::read_from` does not).
        let mut p = Packet::new();
        assert!(try_parse_packet(&mut p, &[9, 0]));
        assert_eq!(p.payload_len, 0);
    }

    // ---- upstream policy ------------------------------------------------------------------

    #[test]
    fn upstream_rx_delay_matches_pow() {
        for s in -40..=60 {
            let score = s as f32 / 40.0;
            for air in [0u32, 1, 37, 100, 500, 1234, 5000] {
                let x = f64::from(0.85f32 - score);
                let want = ((10f64.powf(x) - 1.0) * f64::from(air)) as i32;
                assert_eq!(
                    upstream_rx_delay_ms(score, air),
                    want.max(0) as u32,
                    "score {score} air {air}"
                );
            }
        }
        assert_eq!(upstream_rx_delay_ms(0.5, 100), 123);
        assert_eq!(upstream_rx_delay_ms(f32::NAN, 100), 0);
        assert_eq!(upstream_rx_delay_ms(-1000.0, 100), i32::MAX as u32);
        assert!(exp(-800.0) == 0.0 && exp(800.0).is_infinite());
        assert!((exp(-740.0) / 4.2e-322 - 1.0).abs() < 0.1);
    }

    #[test]
    fn upstream_flood_rx_is_delayed_by_score_and_direct_is_not() {
        let mut f = Fx::new(UpHandler::default());
        f.radio().push(&[9, 0, 0xAA]); // flood, score 0.5, airtime 100 -> 123 ms
        f.radio().push(&[10, 0, 0xBB]); // direct
        f.poll();
        assert_eq!(f.h.received.len(), 1);
        assert_eq!(f.h.received[0].1.payload[0], 0xBB);
        assert_eq!(f.d.inbound_len(), 1);
        assert_eq!(f.free(), 31);
        assert_eq!(f.last_wake, Wake::At(223));
        f.set(222);
        f.poll();
        assert_eq!(f.h.received.len(), 1);
        f.set(223);
        f.poll();
        assert_eq!(f.h.received.len(), 2);
        assert_eq!(f.h.received[1].1.payload[0], 0xAA);
        assert_eq!(f.h.received[1].1.snr_q4, -9);
        assert_eq!(f.free(), 32);
        // a large delay is capped
        f.radio().score = -10.0;
        f.radio().push(&[9, 0, 0xCC]);
        f.poll();
        assert_eq!(f.d.inbound[0].at, 223 + MAX_RX_DELAY_MS);
        assert_eq!(f.last_wake, Wake::At(2101)); // the calibration deadline is sooner
        f.set(223 + MAX_RX_DELAY_MS);
        f.poll();
        assert_eq!(f.h.received.last().unwrap().1.payload[0], 0xCC);
        // a good score (negative delay) is immediate
        f.radio().score = 1.0;
        f.radio().push(&[9, 0, 0xDD]);
        f.poll();
        assert_eq!(f.h.received.last().unwrap().1.payload[0], 0xDD);
    }

    /// Counts requeues apart from failures.
    #[derive(Default)]
    struct RequeueHandler {
        failures: u32,
        requeues: u32,
    }

    impl DispatchHandler for RequeueHandler {
        fn lbt_refusal(&self) -> LbtRefusal {
            LbtRefusal::Requeue
        }
        fn on_recv(&mut self, _io: &mut DispatchIo<'_>, _pkt: &mut Packet) -> RecvAction {
            RecvAction::Release
        }
        fn log_tx_fail(&mut self, _p: &Packet, _len: usize) {
            self.failures += 1;
        }
        fn log_tx_requeued(&mut self, _p: &Packet, _len: usize) {
            self.requeues += 1;
        }
    }

    #[test]
    fn lbt_requeue_is_reported_apart_from_a_failure_and_defaults_to_one() {
        let mut f = Fx::new(RequeueHandler::default());
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        assert_eq!((f.h.requeues, f.h.failures), (1, 0));
        assert_eq!(f.d.pool().outbound_total(), 1, "still queued");
        // A handler that does not override it sees a failure, as before.
        let mut z = zc(0);
        z.radio().accept = false;
        let p = z.packet();
        z.send(p, 1, 0);
        z.set(101);
        z.poll();
        assert_eq!(z.radio().attempts, 1);
        assert_eq!(z.h.failures, 1);
        assert_eq!(z.d.pool().outbound_total(), 1);
    }

    #[test]
    fn upstream_lbt_refusal_drops_and_start_error_drops() {
        let mut f = Fx::new(UpHandler::default());
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll();
        // upstream: next_tx_time (= start time) must be strictly passed
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(101));
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        assert_eq!(f.h.failures, 1);
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.pool().outbound_total(), 0);
        f.radio().accept = true;
        // A1: Busy/NotReady are transient; requeued at the same priority, not dropped
        for e in [TxStartError::Busy, TxStartError::NotReady] {
            f.radio().start_err = Some(e);
            let p = f.packet();
            f.send(p, 1, 0);
            let t = f.now() + 1; // upstream: strictly after next_tx_time
            f.set(t);
            f.poll();
            assert_eq!(
                f.radio().attempts,
                1 + 1 + u32::from(e == TxStartError::NotReady) * 2
            );
            assert_eq!(f.h.failures, 1);
            assert_eq!(f.d.pool().outbound_priority(0), Some(1));
            assert_eq!(f.d.pool().outbound_schedule(0), Some(f.now() + 200));
            f.radio().start_err = None;
            let t = f.now() + 201;
            f.set(t);
            f.poll();
            f.complete();
            assert_eq!(f.free(), 32);
        }
        // TooLong still drops
        f.radio().start_err = Some(TxStartError::TooLong);
        let p = f.packet();
        f.send(p, 1, 0);
        let t = f.now() + 1000;
        f.set(t);
        f.poll();
        assert_eq!(f.h.failures, 2);
        assert_eq!(f.free(), 32);
        assert_eq!(f.d.pool().outbound_total(), 0);
    }

    /// A1: RadioPort publishes the outcome before clearing `tx_active`. A back-to-back TX
    /// polled in that window must be requeued, under either policy, with no driver call.
    #[test]
    fn back_to_back_tx_survives_tx_active_after_outcome() {
        fn run<H: DispatchHandler>(mut f: Fx<H>, failures: impl Fn(&H) -> u32) {
            f.radio().sticky_active = true;
            let a = f.packet();
            f.send(a, 0, 0);
            let b = f.packet();
            f.send(b, 0, 0);
            f.set(101);
            f.poll();
            assert_eq!(f.radio().attempts, 1);
            f.complete(); // outcome taken, tx_active still set
            assert_eq!(f.d.stats().sent_flood, 1);
            assert_eq!(f.radio().attempts, 1, "no driver call while tx_active");
            assert_eq!(f.d.pool().outbound_total(), 1, "second packet kept");
            assert_eq!(failures(&f.h), 0);
            let t = f.now() + 1;
            f.set(t);
            f.poll(); // still re-arming: the is_tx_active gate holds it again
            assert_eq!(f.radio().attempts, 1);
            assert_eq!(f.d.pool().outbound_total(), 1);
            assert_eq!(failures(&f.h), 0);
            f.radio().active = false; // RX re-armed
            let t = f.now() + 1000;
            f.set(t);
            f.poll();
            assert_eq!(f.radio().attempts, 2);
            f.radio().sticky_active = false;
            f.complete();
            assert_eq!(f.d.stats().sent_flood, 2);
            assert_eq!(f.free(), 32);
        }
        run(Fx::new(UpHandler::default()), |h| h.failures);
        run(zc(0), |h| h.failures);
    }

    /// Upstream has no TX-timeout floor: expiry is `start + est_airtime * 3 / 2` (here 150 ms).
    #[test]
    fn upstream_tx_timeout_has_no_floor() {
        let mut f = Fx::new(UpHandler::default());
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.radio().active = false; // radio concluded without an outcome
        f.set(251);
        f.poll();
        assert_eq!(f.h.failures, 0, "expiry not yet strictly passed");
        f.set(252);
        f.poll();
        assert_eq!(f.h.failures, 1);
        assert_eq!(f.free(), 32);
    }

    /// A3: a Failed outcome proves the channel let us transmit; the LBT streak ends.
    #[test]
    fn failed_outcome_ends_lbt_streak() {
        let mut f = zc(0);
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.d.lbt_busy_start, Some(100));
        f.radio().accept = true;
        f.radio().fail_next = true;
        f.set(200);
        f.poll();
        assert_eq!(f.h.failures, 2);
        assert_eq!(f.d.lbt_busy_start, None);
        assert_eq!(f.free(), 31, "queued for its resend");
    }

    /// A4: `Reported` charges `est_airtime_ms(raw_len)`, not the radio's measured time.
    #[test]
    fn reported_accounting_charges_modem_estimate_not_measured_time() {
        let mut f = zc(0);
        f.radio().measured_airtime = Some(137);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        assert_eq!(f.d.stats().total_air_ms, 100);
    }

    #[test]
    fn requeue_policy_requeues_start_busy_but_drops_too_long() {
        let mut f = zc(0);
        f.radio().start_err = Some(TxStartError::NotReady);
        let p = f.packet();
        f.send(p, 4, 0);
        f.poll();
        // Due now, held until the retry.
        assert_eq!(f.d.pool().outbound_schedule(0), Some(100));
        assert_eq!(f.d.pool().outbound_priority(0), Some(4));
        assert_eq!(f.last_wake, Wake::At(200));
        // A2: routed through onLbtRefused: logged, and the streak is counted
        assert_eq!(f.h.failures, 1);
        assert_eq!(f.d.lbt_busy_start, Some(100));
        assert_eq!(f.d.lbt_stats(100).refusals, 1);
        f.radio().start_err = Some(TxStartError::TooLong);
        f.set(200);
        f.poll();
        assert_eq!(f.h.failures, 2);
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-018: a busy deferral holds every transmit until the retry, even once the
    /// channel clears.
    #[test]
    fn unit_dispatch_018_busy_deferral_holds_until_the_retry_after_the_channel_clears() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(200));
        f.radio().receiving = false;
        f.set(150); // RX ended, but the radio cannot say so (sequence constant)
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(200));
        f.set(200);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-019: LBT refusals are counted, RX busy is not, and a send resets the count.
    #[test]
    fn unit_dispatch_019_refusals_counted_rx_busy_not_send_resets() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // RX-busy deferral
        assert_eq!(f.d.lbt_stats(100).refusals, 0);
        f.radio().receiving = false;
        f.radio().accept = false;
        f.set(200);
        f.poll(); // LBT refusal 1
        assert_eq!(f.d.lbt_stats(200).refusals, 1);
        f.set(300);
        f.poll(); // LBT refusal 2
        assert_eq!(f.d.lbt_stats(300).refusals, 2);
        f.radio().accept = true;
        f.set(400);
        f.poll();
        assert_eq!(f.radio().sent.len(), 1);
        assert_eq!(f.d.lbt_stats(400).max_ms, 200);
        f.complete();
        assert_eq!(f.d.lbt_stats(400).refusals, 0, "the send reset it");
        assert_eq!(f.d.lbt_stats(400).max_ms, 200);
        let p = f.packet();
        f.send(p, 0, 0);
        f.radio().accept = false;
        f.set(500);
        f.poll();
        assert_eq!(f.d.lbt_stats(500).refusals, 1);
        f.radio().accept = true;
        f.set(600);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-020 (the dispatcher's numbers; the text is formatted by the firmware):
    /// streak, max and refusals; `reset_stats` clears max and the ceiling count only.
    #[test]
    fn unit_dispatch_020_lbt_stats_report_streaks_and_clear_with_stats() {
        let mut f = zc(0);
        assert_eq!(f.d.lbt_stats(100), LbtStats::default());
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.set(200);
        f.poll();
        assert_eq!(
            f.d.lbt_stats(250),
            LbtStats {
                streak_ms: 150,
                max_ms: 150,
                refusals: 2,
                forced: 0,
            }
        );
        f.radio().accept = true;
        f.set(300);
        f.poll();
        f.complete();
        assert_eq!(
            f.d.lbt_stats(300),
            LbtStats {
                streak_ms: 0,
                max_ms: 200,
                refusals: 0,
                forced: 0,
            }
        );
        f.d.reset_stats();
        assert_eq!(f.d.lbt_stats(300), LbtStats::default());
    }

    /// `reset_lbt_stats` keeps the running streak and the refusal count, as ZephCore.
    #[test]
    fn reset_lbt_stats_keeps_the_running_streak_and_refusals() {
        let mut f = zc(0);
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.set(200);
        f.poll();
        f.d.reset_lbt_stats();
        let s = f.d.lbt_stats(260);
        assert_eq!((s.streak_ms, s.max_ms, s.refusals), (160, 160, 2));
        // The streak max is kept while a refusal streak goes on.
        f.set(300);
        f.poll();
        f.d.reset_lbt_stats();
        assert_eq!(f.d.lbt_stats(300).max_ms, 200);
        f.d.lbt_streak_max = 7;
        f.d.reset_lbt_stats();
        assert_eq!(f.d.lbt_streak_max, 0);
    }

    /// UNIT-DISPATCH-021: a deferral retries one draw after the reception ends, not on its own
    /// timer; an LBT refusal waits for the packet it heard the same way.
    #[test]
    fn unit_dispatch_021_deferral_retries_one_draw_after_the_reception_ends() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // hold-rx, fallback 200
        f.radio().receiving = false;
        f.radio().rx_end_seq = 1;
        f.set(150);
        f.poll(); // reception ended
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(250));
        f.set(200);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(250);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        // The re-queued packet stays due so the end is noticed.
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(300);
        f.poll(); // refused, retry 400
        assert_eq!(f.radio().attempts, 2);
        assert_eq!(f.d.pool().outbound_count(300), 1);
        f.radio().accept = true;
        f.radio().rx_end_seq = 2;
        f.set(330);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.set(400);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.set(430);
        f.poll();
        assert_eq!(f.radio().attempts, 3);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A reception that ended before the refusal's start does not restart the hold: the sequence
    /// is read before the start, so only a later end counts.
    #[test]
    fn refusal_waits_for_an_end_after_its_own_start() {
        let mut f = zc(0);
        f.radio().rx_end_seq = 5;
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // refused at 100 with sequence 5: hold until 200
        f.set(150);
        f.poll();
        assert_eq!(f.last_wake, Wake::At(200), "no end since: hold unchanged");
        assert_eq!(f.radio().attempts, 1);
        f.radio().accept = true;
        f.set(200);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// The wait for a reception end is dropped once the queue is empty, so a later end does not
    /// hold a new packet.
    #[test]
    fn empty_queue_drops_the_rx_end_wait() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // wait for an end, hold until 200
        f.radio().receiving = false;
        f.set(200);
        f.poll();
        f.complete(); // queue empty from here
        f.poll();
        assert!(!f.d.wait_rx_end);
        f.radio().rx_end_seq = 1;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 2, "sent at once");
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-022: recovery needs 10 s of RX busy with no reception ending.
    #[test]
    fn unit_dispatch_022_recovery_needs_10_s_without_a_reception_ending() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // busy since 100
        f.set(6000);
        f.radio().rx_end_seq = 1;
        f.poll(); // one ended, the next began
        f.set(6100);
        f.poll(); // busy since 6100
        f.set(15_000);
        f.poll();
        assert_eq!(f.radio().recoveries, 0);
        assert_eq!(f.radio().attempts, 0);
        f.set(16_200);
        f.poll();
        assert_eq!(f.radio().recoveries, 1);
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// UNIT-DISPATCH-023: the retry counts from the stamped reception end; a stamp over 2 s old
    /// counts from now.
    #[test]
    fn unit_dispatch_023_retry_counts_from_the_stamped_reception_end() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // hold at 100
        f.radio().receiving = false;
        f.radio().rx_end_seq = 1;
        f.radio().rx_end_ms = 150;
        f.set(190);
        f.poll(); // noticed 40 ms late
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(250)); // due 150 + 100
        f.set(249);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(250);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(3000);
        f.poll(); // hold
        f.radio().receiving = false;
        f.radio().rx_end_seq = 2;
        f.radio().rx_end_ms = 500;
        f.set(3010);
        f.poll(); // stamp 2.5 s old: from now
        f.set(3109);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.set(3110);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A reception that ended longer ago than one draw leaves no hold: the TX goes at once.
    #[test]
    fn rx_end_longer_ago_than_the_draw_does_not_hold() {
        let mut f = zc(0);
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll(); // hold until 200
        f.radio().receiving = false;
        f.radio().rx_end_seq = 1;
        f.radio().rx_end_ms = 110;
        f.set(1_500); // lag 1390 > retry 100
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn ms_since_rx_end_edges() {
        let mut r = FakeRadio::default();
        assert_eq!(ms_since_rx_end(&r, 5_000), 0, "no stamp");
        r.rx_end_ms = 3_000;
        assert_eq!(ms_since_rx_end(&r, 3_000), 0);
        assert_eq!(ms_since_rx_end(&r, 4_999), 1_999);
        assert_eq!(ms_since_rx_end(&r, 5_000), 2_000);
        assert_eq!(ms_since_rx_end(&r, 5_001), 0, "stale");
        assert_eq!(ms_since_rx_end(&r, 2_999), 0, "stamp after now");
        r.rx_end_ms = u32::MAX - 9;
        assert_eq!(ms_since_rx_end(&r, 10), 20, "across the clock wrap");
    }

    /// UNIT-DISPATCH-025: the budget refill survives a long silence and keeps the division
    /// remainder.
    #[test]
    fn unit_dispatch_025_budget_refill_survives_long_idle_and_carries_remainder() {
        let mut f = Fx::new(ZcHandler {
            duty: 10,
            window: 3_600_000, // 360 s budget
            ..ZcHandler::default()
        });
        f.radio().airtime = 400_000; // one send drains it
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        f.complete();
        assert_eq!(f.d.stats().tx_budget_ms, 0);
        f.radio().airtime = 100;
        f.set(100 + 429_496_800); // 4.97 days: elapsed * 10 passes 2^32
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        assert_eq!(f.d.stats().tx_budget_ms, 360_000);
        f.complete();

        let mut g = zc(10); // 100 ms budget, 50 ms threshold
        let p = g.packet();
        g.send(p, 0, 0);
        g.poll();
        g.complete();
        let p = g.packet();
        g.send(p, 0, 0);
        g.poll(); // budget 0: held
        g.set(115);
        g.poll();
        assert_eq!(g.d.stats().tx_budget_ms, 1);
        g.set(130);
        g.poll();
        assert_eq!(g.d.stats().tx_budget_ms, 3, "5 ms carried");
        g.set(600);
        g.poll();
        assert_eq!(g.radio().attempts, 2);
        g.complete();
        assert_eq!(g.free(), 32);

        let mut h = zc(11); // 110 ms budget
        let p = h.packet();
        h.send(p, 0, 0);
        h.poll();
        h.complete();
        let p = h.packet();
        h.send(p, 0, 0);
        for t in (100..=200).step_by(10) {
            h.set(t);
            h.poll();
        }
        assert_eq!(h.radio().attempts, 1);
        assert_eq!(h.d.stats().tx_budget_ms, 21, "10 + 11 % of 100 ms");
        h.set(1000);
        h.poll();
        h.complete();
        assert_eq!(h.free(), 32);
    }

    /// A refill that reaches the maximum drops the carried remainder.
    #[test]
    fn budget_at_max_drops_the_remainder() {
        let mut f = zc(10);
        f.d.tx_budget_ms = Some(99);
        f.d.tx_budget_frac = 50;
        f.d.last_budget_update = 100;
        f.d.update_budget(&f.h, 115); // +1.5 -> 100.0 = max
        assert_eq!(f.d.stats().tx_budget_ms, 100);
        assert_eq!(f.d.tx_budget_frac, 0);
        // A whole window refills and clears the remainder too.
        f.d.tx_budget_ms = Some(0);
        f.d.tx_budget_frac = 99;
        f.d.update_budget(&f.h, 115 + 1000);
        assert_eq!(f.d.stats().tx_budget_ms, 100);
        assert_eq!(f.d.tx_budget_frac, 0);
        // No time elapsed: nothing changes.
        f.d.tx_budget_ms = Some(5);
        f.d.tx_budget_frac = 42;
        f.d.update_budget(&f.h, 1115);
        assert_eq!((f.d.stats().tx_budget_ms, f.d.tx_budget_frac), (5, 42));
    }

    /// UNIT-DISPATCH-026: a refused or gated packet keeps its place ahead of equal priorities.
    #[test]
    fn unit_dispatch_026_refused_or_gated_packet_keeps_its_place() {
        for gate in [false, true] {
            let mut f = zc(0);
            if gate {
                f.radio().block_final_gate = true;
            } else {
                f.radio().accept = false;
            }
            let a = f.packet();
            let b = f.packet();
            f.d.packet_mut(&b).payload[0] = 0xBB;
            f.send(a, 3, 0);
            f.send(b, 3, 0);
            f.poll(); // a picked, refused / gated
            assert_eq!(f.radio().attempts, u32::from(!gate));
            assert_eq!(
                f.d.pool().outbound_packet(0).map(|p| p.payload[0]),
                Some(0xAA)
            );
            f.radio().accept = true;
            f.radio().block_final_gate = false;
            f.set(200);
            f.poll();
            f.complete();
            f.poll();
            f.complete();
            assert_eq!(f.radio().sent, vec![vec![9u8, 0, 0xAA], vec![9u8, 0, 0xBB]]);
            assert_eq!(f.free(), 32);
        }
    }

    /// UNIT-DISPATCH-027: `cad.ceiling` sends without LBT once the first refusal is that old.
    #[test]
    fn unit_dispatch_027_ceiling_sends_without_lbt_once_the_first_refusal_is_that_old() {
        let mut f = Fx::new(ZcHandler {
            ceiling: 1000,
            ..ZcHandler::default()
        });
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll(); // first refusal at 100
        for t in (200..=1000).step_by(100) {
            f.set(t);
            f.poll();
        }
        assert_eq!(f.radio().attempts, 10);
        assert_eq!(f.radio().no_lbt, 0);
        assert!(f.radio().sent.is_empty());
        f.set(1100);
        f.poll(); // 1000 ms after it
        assert_eq!(f.radio().no_lbt, 1);
        assert_eq!(f.radio().sent.len(), 1);
        // The forced send does not end the streak. It is counted once the radio reports that it
        // got out (ZephCore counts it at the start, which is synchronous there).
        let s = f.d.lbt_stats(1100);
        assert_eq!((s.refusals, s.streak_ms), (10, 1000), "streak not ended");
        f.complete();
        let s = f.d.lbt_stats(1100);
        assert_eq!(s.forced, 1);
        // An emptied queue drops the streak without folding it into the max (as ZephCore): the
        // max is the last refusal, at 1000.
        assert_eq!(s.max_ms, 900);
        let p = f.packet();
        f.send(p, 1, 0); // a new packet: own clock
        f.set(1200);
        f.poll();
        f.set(1300);
        f.poll();
        assert_eq!(f.radio().no_lbt, 1);
        assert_eq!(f.radio().sent.len(), 1);
        f.radio().accept = true;
        f.set(1400);
        f.poll();
        f.complete();
        assert_eq!(f.radio().no_lbt, 1);
        assert_eq!(f.radio().sent.len(), 2);
        assert_eq!(f.free(), 32);
        let s = f.d.lbt_stats(1400);
        assert_eq!(
            (s.refusals, s.forced, s.streak_ms),
            (0, 1, 0),
            "a clear send ends it"
        );
        assert_eq!(s.max_ms, 900);

        let mut g = zc(0); // no ceiling: never forced
        g.radio().accept = false;
        let p = g.packet();
        g.send(p, 1, 0);
        for t in (100..=5000).step_by(100) {
            g.set(t);
            g.poll();
        }
        assert_eq!(g.radio().no_lbt, 0);
        assert!(g.radio().sent.is_empty());
        g.radio().accept = true;
        g.set(5100);
        g.poll();
        g.complete();
        assert_eq!(g.free(), 32);
    }

    /// The final gate starts the ceiling clock too (ZephCore stamps it there), without counting
    /// a refusal.
    #[test]
    fn final_gate_starts_the_ceiling_clock_without_a_refusal() {
        let mut f = Fx::new(ZcHandler {
            ceiling: 1000,
            ..ZcHandler::default()
        });
        f.radio().block_final_gate = true;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll(); // gated at 100
        assert_eq!(f.d.lbt_stats(100).refusals, 0);
        f.radio().accept = false;
        f.radio().block_final_gate = false;
        for t in (200..=1000).step_by(100) {
            f.set(t);
            f.poll();
        }
        assert_eq!(f.radio().no_lbt, 0);
        f.set(1100);
        f.poll();
        assert_eq!(f.radio().no_lbt, 1, "1000 ms after the gate");
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// A refusal by the radio's own receive gate is the final gate read later: the packet is
    /// held, keeps its place and its ceiling clock, and waits for the reception to end, but
    /// neither the refusal count nor the streak moves, so however long it goes on the channel
    /// check is not relaxed.
    #[test]
    fn gated_outcome_holds_like_the_final_gate_and_never_relaxes_the_check() {
        let mut f = Fx::new(ZcHandler {
            ceiling: 100_000,
            ..ZcHandler::default()
        });
        f.radio().gated = true;
        let (a, b) = (f.packet(), f.packet());
        f.send(a, 1, 0);
        f.send(b, 1, 0);
        for t in (100..=90_000).step_by(100) {
            f.set(t);
            f.poll();
        }
        assert!(f.radio().attempts > 100);
        let s = f.d.lbt_stats(90_000);
        assert_eq!((s.streak_ms, s.max_ms, s.refusals), (0, 0, 0));
        assert_eq!(f.h.relaxations, 0);
        assert_eq!(f.d.pool().outbound_total(), 2, "both still queued");

        // A busy verdict still starts the streak, and a gated start neither ends nor extends it.
        f.radio().gated = false;
        f.radio().accept = false;
        f.set(90_100);
        f.poll();
        assert_eq!(f.d.lbt_stats(90_100).refusals, 1);
        f.radio().gated = true;
        f.set(90_200);
        f.poll();
        let s = f.d.lbt_stats(90_200);
        assert_eq!((s.streak_ms, s.max_ms, s.refusals), (100, 100, 1));

        // The ceiling clock runs from the first gated start, at 100.
        f.radio().gated = false;
        f.set(100_000);
        f.poll();
        assert_eq!(f.radio().no_lbt, 0);
        f.set(100_100);
        f.poll();
        assert_eq!(f.radio().no_lbt, 1);
        f.complete();
        f.radio().accept = true;
        f.set(100_200);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// Upstream's policy drops a packet its radio refuses, whichever way it was refused.
    #[test]
    fn upstream_gated_outcome_drops() {
        let mut f = Fx::new(UpHandler::default());
        f.radio().gated = true;
        let p = f.packet();
        f.send(p, 1, 0);
        f.set(101); // strictly after next_tx_time
        f.poll();
        assert_eq!((f.radio().attempts, f.h.failures), (1, 1));
        assert_eq!(f.free(), 32);
    }

    /// A forced send that the radio still refuses (a reception started) is not counted and keeps
    /// its ceiling clock, so the next attempt is forced again.
    #[test]
    fn refused_forced_send_is_not_counted_and_stays_forced() {
        let mut f = Fx::new(ZcHandler {
            ceiling: 100,
            ..ZcHandler::default()
        });
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 1, 0);
        f.poll(); // first refusal at 100
        f.radio().start_err = Some(TxStartError::Busy);
        f.set(200);
        f.poll(); // forced, but the start fails
        assert_eq!(f.radio().no_lbt, 1);
        assert_eq!(f.d.lbt_stats(200).forced, 0);
        assert_eq!(f.d.lbt_stats(200).refusals, 2);
        f.radio().start_err = None;
        f.set(300);
        f.poll();
        assert_eq!(f.radio().no_lbt, 2);
        f.complete();
        assert_eq!(f.d.lbt_stats(300).forced, 1);
        assert_eq!(f.free(), 32);
    }

    /// The ceiling is a ZephCore behaviour: the upstream policy never sends without LBT.
    #[test]
    fn upstream_policy_ignores_the_ceiling() {
        #[derive(Default)]
        struct UpCeiling(UpHandler);
        impl DispatchHandler for UpCeiling {
            fn lbt_ceiling_ms(&self) -> u32 {
                1
            }
            fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
                self.0.on_recv(io, pkt)
            }
        }
        let mut f = Fx::new(UpCeiling::default());
        f.radio().start_err = Some(TxStartError::Busy);
        let p = f.packet();
        f.send(p, 0, 0);
        for t in (100..=2000).step_by(50) {
            f.set(t);
            f.poll();
        }
        assert!(f.radio().attempts > 1);
        assert_eq!(f.radio().no_lbt, 0);
        f.radio().start_err = None;
        f.set(3000);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// Every retry draw is handed the radio's LBT slot width.
    #[test]
    fn retry_draw_is_given_the_lbt_slot() {
        struct Slots(ZcHandler, core::cell::RefCell<StdVec<u32>>);
        impl DispatchHandler for Slots {
            fn rx_delay_ms(&self, _score: f32, _airtime_ms: u32) -> u32 {
                0
            }
            fn cad_fail_retry_delay_ms(&self, _rng: &mut dyn Rng, slot: u32) -> u32 {
                self.1.borrow_mut().push(slot);
                slot * 3
            }
            fn lbt_refusal(&self) -> LbtRefusal {
                LbtRefusal::Requeue
            }
            fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
                self.0.on_recv(io, pkt)
            }
        }
        let mut f = Fx::new(Slots(ZcHandler::default(), Default::default()));
        f.radio().slot_ms = 13;
        f.radio().accept = false;
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        assert_eq!(f.last_wake, Wake::At(139));
        assert_eq!(*f.h.1.borrow(), [13]);
        f.radio().accept = true;
        f.set(139);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    /// [`Dispatcher::blank`] must be all zero bytes, so a role static stays in `.bss`. Reading the
    /// bytes needs `unsafe`, which this crate forbids, so check the cause instead: a field with
    /// spare bit patterns (a `bool`, an enum, a reference) lets the compiler store `None` as one
    /// of those, which is not zero, and then the `Option` is no larger than its payload. With no
    /// such field the `Option` has its own tag, which is 0 for `None`.
    #[test]
    fn in_flight_has_no_niche_so_a_blank_dispatcher_is_all_zero() {
        assert!(
            size_of::<Option<InFlight>>() > size_of::<InFlight>(),
            "a field of InFlight has a niche: None is no longer all zero"
        );
    }

    /// The hold under ZephCore ends when its time is reached; upstream's only once passed.
    #[test]
    fn hold_ends_on_reaching_for_zephcore_and_after_passing_upstream() {
        let mut f = zc(0);
        f.d.hold_tx_until(100, 150);
        assert!(f.d.tx_held(149, true));
        assert!(!f.d.tx_held(150, true));
        assert!(f.d.tx_held(150, false));
        assert!(!f.d.tx_held(151, false));
        // A time already behind now holds nothing.
        f.d.hold_tx_until(100, 90);
        assert!(!f.d.tx_held(100, true));
        assert!(!f.d.tx_held(100, false));
        // Across the clock wrap.
        f.d.hold_tx_until(u32::MAX - 5, 4);
        assert!(f.d.tx_held(2, true));
        assert!(!f.d.tx_held(4, true));
    }

    /// A radio whose transmit guard is closed answers `Blocked`: the frame is dropped (logged as a
    /// failed TX) under both policies, never requeued for later.
    #[test]
    fn blocked_start_drops_the_frame_under_both_policies() {
        fn check<H: DispatchHandler>(name: &str, mut f: Fx<H>, failures: impl Fn(&H) -> u32) {
            f.radio().start_err = Some(TxStartError::Blocked);
            let p = f.packet();
            f.send(p, 4, 0);
            // The upstream policy waits out its receive delay first.
            for t in (0..10_000).step_by(100) {
                f.set(t);
                f.poll();
                if f.radio().attempts > 0 {
                    break;
                }
            }
            assert_eq!(f.radio().attempts, 1, "{name}: one attempt");
            assert_eq!(failures(&f.h), 1, "{name}");
            assert_eq!(f.free(), 32, "{name}: freed, not requeued");
            assert_eq!(f.d.pool().outbound_total(), 0, "{name}");
            // Opening the guard later does not resurrect it.
            f.radio().start_err = None;
            f.set(60_000);
            f.poll();
            assert_eq!(f.radio().attempts, 1, "{name}: not retried");
            assert_eq!(f.free(), 32);
            assert_eq!(f.d.pool().outbound_total(), 0);
        }
        check("zephcore", zc(0), |h| h.failures);
        check("upstream", Fx::new(UpHandler::default()), |h| h.failures);
    }

    /// A2: start errors feed the starvation escalation like LBT-refused outcomes.
    #[test]
    fn requeue_policy_start_busy_counts_toward_starvation() {
        let mut f = zc(0);
        f.radio().start_err = Some(TxStartError::Busy);
        let p = f.packet();
        f.send(p, 1, 0);
        let mut now = 100;
        while now <= 60_200 {
            f.set(now);
            f.poll();
            now += 100;
        }
        assert_eq!(f.h.relaxations, 1);
        assert_ne!(f.d.err_flags() & ERR_EVENT_CAD_TIMEOUT, 0);
        assert_eq!(f.d.pool().outbound_total(), 1);
        f.radio().start_err = None;
        f.set(60_300);
        f.poll();
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn second_failed_outcome_releases() {
        let mut f = zc(0);
        f.radio().fail_all = true;
        let p = f.packet();
        f.send(p, 0, 0);
        assert_eq!(f.poll(), Wake::Now);
        assert_eq!((f.h.failures, f.radio().finished), (1, 1));
        assert_eq!(f.free(), 31);
        assert_eq!(f.poll(), Wake::Idle);
        assert_eq!((f.h.failures, f.radio().finished), (2, 2));
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn upstream_cad_busy_retries_then_forces_after_max_duration() {
        let mut f = Fx::new(UpHandler::default());
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        assert_eq!(f.last_wake, Wake::At(101 + 200 + 1));
        // next_tx_time gate is checked before the busy check under upstream policy
        f.radio().receiving = false;
        f.set(300);
        f.poll();
        assert_eq!(f.radio().attempts, 0);
        f.set(302);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.complete();
        // persistent busy: forced after 4000 ms, no recovery call
        f.radio().receiving = true;
        let p = f.packet();
        f.send(p, 0, 0);
        let mut t = f.now();
        while f.radio().attempts == 1 {
            t += 201;
            f.set(t);
            f.poll();
            assert!(t < 10_000);
        }
        assert_ne!(f.d.err_flags() & ERR_EVENT_CAD_TIMEOUT, 0);
        assert_eq!(f.radio().recoveries, 0);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn upstream_budget_factor_gates_and_reserves() {
        let mut f = Fx::new(UpHandler {
            factor: Some(1.0),
            window: Some(1000),
            ..UpHandler::default()
        });
        // budget 500, threshold 50
        let p = f.packet();
        f.send(p, 0, 0);
        f.set(101);
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        f.set(581); // wall-clock charge 480; refill (481 * 0.5 = 240) is capped at 500
        f.complete();
        // 500 - 480 = 20 < 100 reserve: next_tx_time = 581 + 80 / 0.5 = 741
        assert_eq!(f.d.stats().tx_budget_ms, 20);
        assert_eq!(f.d.stats().total_air_ms, 480);
        assert_eq!(f.d.next_tx_time, 741);
        let p = f.packet();
        f.send(p, 0, 0);
        f.poll();
        // budget gate (no refill at the same ms): 20 < 50 -> next_tx_time = 581 + 30 / 0.5
        assert_eq!(f.radio().attempts, 1);
        assert_eq!(f.last_wake, Wake::At(642));
        f.set(641);
        f.poll(); // refill 30 -> 50 >= 50, but next_tx_time 641 not yet passed
        assert_eq!(f.radio().attempts, 1);
        f.set(642);
        f.poll();
        assert_eq!(f.radio().attempts, 2);
        f.complete();
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn upstream_stall_watchdog_and_calibration_run_per_poll() {
        let mut f = Fx::new(UpHandler::default());
        f.poll();
        assert_eq!(f.radio().calibrations, 1);
        f.set(2100);
        f.poll();
        assert_eq!(f.radio().calibrations, 1);
        f.set(2101);
        f.poll();
        assert_eq!(f.radio().calibrations, 2);
        f.radio().recv_mode = false;
        f.poll();
        f.set(2101 + 8000);
        f.poll();
        assert_eq!(f.d.err_flags() & ERR_EVENT_STARTRX_TIMEOUT, 0);
        f.set(2102 + 8000);
        f.poll();
        assert_ne!(f.d.err_flags() & ERR_EVENT_STARTRX_TIMEOUT, 0);
        // maintenance only forwards to the radio in this mode
        f.maintenance();
        assert_eq!(f.radio().maint_ticks, 1);
        assert_eq!(f.d.ms_until_maintenance(false, f.now()), None);
    }

    #[test]
    fn too_long_queued_packet_is_freed_without_driver_call() {
        let mut f = zc(0);
        let p = f.packet_of(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_TRANSPORT_FLOOD);
        {
            let pk = f.d.packet_mut(&p);
            pk.path_len = 63;
            pk.payload_len = 184;
        }
        f.send(p, 0, 0);
        assert_eq!(f.d.pool().outbound_total(), 1);
        f.poll();
        assert_eq!(f.radio().attempts, 1); // 1 + 4 + 1 + 63 + 184 = 253 fits
        f.complete();
        // Corrupted after queueing (bypassing send_packet's check): the send path frees it.
        let p = f.packet();
        f.d.packet_mut(&p).payload_len = 200;
        f.d.pool.queue_outbound(p, 0, f.now());
        f.poll();
        assert_eq!(f.radio().attempts, 1);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn pool_exhaustion_drops_frame_and_leaves_rest_in_ring() {
        let mut f = zc(0);
        let held: StdVec<_> = (0..32).map(|_| f.packet()).collect();
        f.radio().push(&[9, 0, 0xAA]);
        f.radio().push(&[9, 0, 0xBB]);
        f.poll();
        assert!(f.h.received.is_empty());
        assert_eq!(f.radio().incoming.len(), 1);
        for h in held {
            f.d.release_packet(h);
        }
        f.poll();
        assert_eq!(f.h.received.len(), 1);
        assert_eq!(f.h.received[0].payload[0], 0xBB);
        assert_eq!(f.free(), 32);
    }

    #[test]
    fn wake_reports_earliest_queued_packet_and_now_when_due() {
        let mut f = zc(0);
        assert_eq!(f.poll(), Wake::Idle);
        let a = f.packet();
        f.send(a, 0, 500);
        let b = f.packet();
        f.send(b, 0, 50);
        assert_eq!(f.poll(), Wake::At(150));
        f.set(150);
        f.poll();
        assert_eq!(f.last_wake, Wake::At(150 + 300 + 1)); // TX timeout backstop
        f.radio().completion = true;
        f.set(160);
        assert_eq!(f.poll(), Wake::At(600));
        // a due packet that nothing gates -> Now
        let c = f.packet();
        f.send(c, 0, 0);
        assert_eq!(f.d.wake(&f.h, 160), Wake::Now);
        while let Some((h, _)) = f.d.pool.next_outbound(1000) {
            f.d.release_packet(h);
        }
    }
}
