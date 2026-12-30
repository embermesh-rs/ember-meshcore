//! Mesh: payload-type routing, flood/direct forwarding and the [`MeshHandler`] hooks
//! (upstream `Mesh.cpp`, with ZephCore's fences).
//!
//! [`Mesh`] wraps a [`Dispatcher`] and adds the seen-packet table and the local identity. Roles
//! implement [`MeshHandler`]. Its defaults reproduce upstream `Mesh` and `Dispatcher`, and
//! ZephCore's behaviours are chosen per hook (see [`crate::dispatcher`] for the dispatcher
//! policies).
//!
//! # Ownership
//!
//! A received packet is dispatched from a receive slot that [`MeshCtx`] does not borrow, so
//! hooks get `&Packet` and `&mut MeshCtx` together. Its pool slot is still reserved while it
//! is dispatched, so pool accounting matches upstream. Every [`PacketHandle`] a hook creates
//! must be sent or released.
//!
//! # Intentional divergences from upstream and ZephCore
//!
//! - **Long adverts are dropped** (cryptographer finding F5). Upstream signs and verifies only
//!   the first [`MAX_ADVERT_DATA_SIZE`] bytes of `app_data`, but the packet hash covers the
//!   whole payload. An attacker could append bytes to a genuine advert and get each variant
//!   past dedup, then flooded again, with the signature still valid. Adverts with more than 32
//!   bytes of `app_data` are dropped before the seen table is consulted. [`MeshCtx::create_advert`]
//!   never produces one.
//! - **Off-curve ANON_REQ keys.** [`LocalIdentity::shared_secret`] returns `None` for them, so
//!   no decryption is attempted (upstream decrypts with a garbage key). The packet is still
//!   routed.
//! - **63-hop floods** are not forwarded. Upstream would increment the 6-bit hop count into
//!   the hash-size bits.
//! - **TRACE hash reads past `payload_len`** count as "no match" (upstream reads stale bytes,
//!   and past the payload array for 8-byte hashes).
//! - **Slices are bounded throughout.** An empty CONTROL payload is not treated as having a
//!   zero first byte; ZephCore's inner PATH-length fence is applied (`Mesh.cpp:235`); and
//!   [`MeshCtx::send_direct`] releases a packet whose path does not fit the given slice.
//! - **A consumed direct ACK is released.** When [`MeshHandler::on_ack_recv`] returns true for
//!   a direct ACK still carrying a path, upstream marks it do-not-retransmit but continues, and
//!   would retransmit the resulting `0xFF`-header packet if this node is the next hop.
//! - **Failed peer datagrams are budgeted per source hash** (ZephCore `MacFailThrottle`), for a
//!   handler that asks for it ([`MeshHandler::mac_fail_throttle`]; the firmware's server roles).
//!   A datagram addressed to this node that no peer with its source hash can decrypt counts
//!   against that hash; after [`MacFailThrottle::BUDGET`] failures in
//!   [`MacFailThrottle::WINDOW_MS`], that hash is not decrypted until the window ends, so a
//!   16-bit MAC cannot be searched quickly. A datagram whose MAC is good but whose content is
//!   refused (a bad PATH) is no MAC failure and does not count (ZephCore counts it). Upstream has
//!   no such budget. A good MAC whose envelope the handler refuses
//!   ([`MeshHandler::accept_envelope`]) does not count either.
//! - **A PATH return's extra type must be RESPONSE, ACK or the `0xFF` filler** (ZephCore
//!   `Mesh.cpp`). The header is not covered by the MAC, so a text or request relabelled as a
//!   PATH would otherwise inject a route. Upstream accepts any extra type.
//! - **Flood sends are queued when the hook or closure returns**, so that
//!   [`MeshHandler::initial_flood_jitter_ms`] can be added. Seen-marking and the priority are
//!   still decided at the call. With jitter, RNG draws made after a `send_flood` in the same
//!   hook come before the jitter draw (ZephCore draws the jitter inside `sendFlood`).

use heapless::{Vec, VecView};
use zeroize::Zeroizing;

use crate::consts::*;
pub use crate::dispatcher::InboundFull;
use crate::dispatcher::{
    AirtimeAccounting, DispatchHandler, DispatchIo, Dispatcher, DispatcherStats, DutyCycle,
    ERR_EVENT_FULL, Env, ForwardLimits, LbtRefusal, LbtStats, PoolOps, RecvAction, Wake,
    ms_since_rx_end, obtain_into, queue_forward_into, send_packet_into, upstream_rx_delay_ms,
};
use crate::envelope::{self, Envelope, KeyCtx, KeyRole};
use crate::identity::{GroupChannel, Identity, LocalIdentity};
use crate::packet::Packet;
use crate::pool::PacketHandle;
use crate::radio::Radio;
use crate::rng::Rng;
use crate::tables::SeenTable;
use crate::time::{MillisClock, RtcClock};

/// Most data a PATH packet's encrypted part can carry (`MAX_COMBINED_PATH`, `Mesh.cpp:357`).
pub const MAX_COMBINED_PATH: usize = MAX_PACKET_PAYLOAD - 2 - CIPHER_BLOCK_SIZE;
/// Most data bytes [`MeshCtx::create_datagram`] takes (ZephCore `MAX_DATAGRAM_DATA`), with the
/// V1 envelope. The `V2Siv` envelope takes two bytes less: see [`max_reply_len`].
pub const MAX_DATAGRAM_DATA: usize = MAX_PACKET_PAYLOAD - CIPHER_MAC_SIZE - (CIPHER_BLOCK_SIZE - 1);
/// Bytes of [`MAX_COMBINED_PATH`] a path return keeps besides the path and the extra data: the
/// path length, the extra type and the room of the random filler.
const PATH_RETURN_OVERHEAD: usize = 5;
/// Most data bytes of a direct reply under any envelope this build can seal.
#[cfg(not(feature = "crypto-v2"))]
const MAX_DIRECT_REPLY: usize = MAX_DATAGRAM_DATA;
/// Most data bytes of a direct reply under any envelope this build can seal: a `V2Siv` datagram
/// holds the two hashes, the data and up to [`envelope::V2_SIV_OVERHEAD_MAX`] bytes.
#[cfg(feature = "crypto-v2")]
const MAX_DIRECT_REPLY: usize = MAX_PACKET_PAYLOAD - 2 - envelope::V2_SIV_OVERHEAD_MAX;
/// Gap between successive (multi-)ACK retransmissions (`Mesh.cpp:186,224`).
pub const ACK_SPACING_MS: u32 = 300;
/// Upstream's delay before a reciprocal path return is sent (`Mesh.cpp:225`). Not used under
/// [`LbtRefusal::Requeue`]: there the channel access of the dispatcher spaces transmits, and
/// ZephCore 1.19.2 sends the return without a delay.
pub const PATH_RETURN_DELAY_MS: u32 = 500;
/// Most channels one hash lookup may return (`GroupChannel channels[4]`, `Mesh.cpp:236-237`).
pub const MAX_HASH_MATCHES: usize = 4;
/// Most peers one hash lookup may return (`MAX_SEARCH_RESULTS`, `BaseChatMesh.h:12`).
pub const MAX_SEARCH_RESULTS: usize = 24;

/// Signed-advert header: public key, timestamp, signature.
const ADVERT_HEADER_LEN: usize = PUB_KEY_SIZE + 4 + SIGNATURE_SIZE;

/// Budget of failed peer datagrams per source hash (ZephCore `MacFailThrottle`).
///
/// A datagram addressed to this node that no peer with its source hash accepts counts against
/// that hash. A hash that has spent its budget in the current window is not decrypted until the
/// window ends. 256 bytes of counters and the window start; all zero is a fresh state.
#[derive(Clone, Debug)]
pub struct MacFailThrottle {
    fails: [u8; 256],
    window_start: u32,
    throttled: u32,
}

impl Default for MacFailThrottle {
    fn default() -> Self {
        Self::new()
    }
}

impl MacFailThrottle {
    /// Failures a source hash may have per window.
    pub const BUDGET: u8 = 4;
    /// The window, in milliseconds (5 minutes).
    pub const WINDOW_MS: u32 = 5 * 60 * 1000;

    /// No failures counted.
    pub const fn new() -> Self {
        Self {
            fails: [0; 256],
            window_start: 0,
            throttled: 0,
        }
    }

    /// Datagrams not decrypted because their source hash was over its budget, since start.
    pub fn throttled(&self) -> u32 {
        self.throttled
    }

    /// Whether `src_hash` has spent its budget in the window that holds `now_ms`.
    pub fn blocked(&mut self, src_hash: u8, now_ms: u32) -> bool {
        self.roll(now_ms);
        self.fails[usize::from(src_hash)] >= Self::BUDGET
    }

    /// Counts one failure for `src_hash` at `now_ms`.
    pub fn fail(&mut self, src_hash: u8, now_ms: u32) {
        self.roll(now_ms);
        let f = &mut self.fails[usize::from(src_hash)];
        if *f < Self::BUDGET {
            *f += 1;
        }
    }

    /// Starts a new window once the current one has run out.
    fn roll(&mut self, now_ms: u32) {
        if now_ms.wrapping_sub(self.window_start) >= Self::WINDOW_MS {
            self.fails = [0; 256];
            self.window_start = now_ms;
        }
    }
}

#[derive(Debug)]
struct PendingFlood {
    h: PacketHandle,
    priority: u8,
    delay_ms: u32,
}

/// What hooks and role code may use: the pool and outbound queue, the seen table, the local
/// identity, clocks and the RNG. It never holds the packet being dispatched.
pub struct MeshCtx<'a> {
    pool: &'a mut dyn PoolOps,
    radio: &'a dyn Radio,
    ms: &'a dyn MillisClock,
    rtc: &'a mut dyn RtcClock,
    rng: &'a mut dyn Rng,
    err_flags: &'a mut u16,
    tables: &'a mut SeenTable,
    self_id: &'a LocalIdentity,
    pending: &'a mut VecView<PendingFlood>,
    mac_fails: &'a mut MacFailThrottle,
}

impl<'a> MeshCtx<'a> {
    fn new(
        io: &'a mut DispatchIo<'_>,
        tables: &'a mut SeenTable,
        self_id: &'a LocalIdentity,
        pending: &'a mut VecView<PendingFlood>,
        mac_fails: &'a mut MacFailThrottle,
    ) -> Self {
        Self {
            pool: &mut *io.pool,
            radio: io.radio,
            ms: io.ms,
            rtc: &mut *io.rtc,
            rng: &mut *io.rng,
            err_flags: &mut *io.err_flags,
            tables,
            self_id,
            pending,
            mac_fails,
        }
    }

    /// This node's identity.
    pub fn self_id(&self) -> &LocalIdentity {
        self.self_id
    }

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

    /// The radio's listen-before-talk slot width ([`Radio::lbt_slot_ms`]); 0 means unknown.
    pub fn lbt_slot_ms(&self) -> u32 {
        self.radio.lbt_slot_ms()
    }

    /// Milliseconds since the last reception ended; 0 when the radio has no stamp or it is over
    /// [`RX_END_LAG_MAX_MS`](crate::dispatcher::RX_END_LAG_MAX_MS) old (ZephCore
    /// `msSinceRxEnd`). A forward delay counted from the reception end subtracts it.
    pub fn ms_since_rx_end(&self) -> u32 {
        ms_since_rx_end(self.radio, self.ms.millis())
    }

    /// Free pool slots.
    pub fn free_slots(&self) -> usize {
        self.pool.free_count()
    }

    /// The seen-packet table.
    pub fn tables(&mut self) -> &mut SeenTable {
        self.tables
    }

    /// Shared access to an owned packet.
    pub fn packet(&self, h: &PacketHandle) -> &Packet {
        self.pool.get(h)
    }

    /// Mutable access to an owned packet.
    pub fn packet_mut(&mut self, h: &PacketHandle) -> &mut Packet {
        self.pool.get_mut(h)
    }

    /// Returns a packet to the pool (`releasePacket`).
    pub fn release(&mut self, h: PacketHandle) {
        self.pool.free(h);
    }

    /// Queued outbound packets, due or not (`getOutboundTotal`).
    pub fn outbound_total(&self) -> usize {
        self.pool.outbound_total()
    }

    /// The `i`th queued packet (`getOutboundByIdx`), e.g. to find a pending retransmit.
    pub fn outbound_packet(&self, i: usize) -> Option<&Packet> {
        self.pool.outbound_packet(i)
    }

    /// Schedule time of the `i`th queued packet (ZephCore `getOutboundSchedule`).
    pub fn outbound_schedule(&self, i: usize) -> Option<u32> {
        self.pool.outbound_schedule(i)
    }

    /// Removes the `i`th queued packet and frees its slot (`removeOutboundByIdx`); false if `i`
    /// is out of range.
    pub fn remove_outbound(&mut self, i: usize) -> bool {
        match self.pool.remove_outbound(i) {
            Some(h) => {
                self.pool.free(h);
                true
            }
            None => false,
        }
    }

    /// Allocates an empty packet; sets the dispatcher's `ERR_EVENT_FULL` if the pool is empty
    /// (`obtainNewPacket`).
    pub fn obtain_new_packet(&mut self) -> Option<PacketHandle> {
        obtain_into(self.pool, self.err_flags)
    }

    /// Sets `bits` in the dispatcher's `ERR_EVENT_*` flags (`_err_flags |= bits`), e.g.
    /// [`ERR_EVENT_DIAG1`](crate::dispatcher::ERR_EVENT_DIAG1) when a known client's text fails
    /// the text check. They are reported in [`Mesh::stats`] until [`Mesh::reset_stats`].
    pub fn add_err_flags(&mut self, bits: u16) {
        *self.err_flags |= bits;
    }

    fn new_packet(&mut self, ty: u8) -> Option<PacketHandle> {
        let h = self.obtain_new_packet()?;
        self.pool.get_mut(&h).header = ty << PH_TYPE_SHIFT;
        Some(h)
    }

    /// A signed advert of this node: `pub ‖ ts (LE) ‖ sig ‖ app_data`, with the timestamp from
    /// the RTC (`createAdvert`). `None` if `app_data` exceeds [`MAX_ADVERT_DATA_SIZE`] or the
    /// pool is empty. The route is set when it is sent.
    pub fn create_advert(&mut self, app_data: &[u8]) -> Option<PacketHandle> {
        if app_data.len() > MAX_ADVERT_DATA_SIZE {
            return None;
        }
        let ts = self.rtc.now().to_le_bytes();
        let id = self.self_id.identity().pub_key;
        let mut msg = [0u8; PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
        msg[..PUB_KEY_SIZE].copy_from_slice(&id);
        msg[PUB_KEY_SIZE..PUB_KEY_SIZE + 4].copy_from_slice(&ts);
        let msg_len = PUB_KEY_SIZE + 4 + app_data.len();
        msg[PUB_KEY_SIZE + 4..msg_len].copy_from_slice(app_data);
        let sig = self.self_id.sign(&msg[..msg_len]);

        let h = self.new_packet(PAYLOAD_TYPE_ADVERT)?;
        let p = self.pool.get_mut(&h);
        p.payload[..PUB_KEY_SIZE + 4].copy_from_slice(&msg[..PUB_KEY_SIZE + 4]);
        p.payload[PUB_KEY_SIZE + 4..ADVERT_HEADER_LEN].copy_from_slice(&sig);
        p.payload[ADVERT_HEADER_LEN..ADVERT_HEADER_LEN + app_data.len()].copy_from_slice(app_data);
        p.payload_len = (ADVERT_HEADER_LEN + app_data.len()) as u8;
        Some(h)
    }

    /// An encrypted TXT_MSG, REQ or RESPONSE: `dest_hash ‖ src_hash ‖ envelope`
    /// (`createDatagram`), sealed under `env`. `None` for another type, data too long, a failed
    /// seal, or an empty pool.
    pub fn create_datagram(
        &mut self,
        ty: u8,
        dest: &Identity,
        secret: &[u8; 32],
        data: &[u8],
        env: Envelope,
    ) -> Option<PacketHandle> {
        // Upstream's limit. A V1 envelope always fits within it; an envelope that does not fit
        // fails the seal, and the packet goes back to the pool.
        if !matches!(
            ty,
            PAYLOAD_TYPE_TXT_MSG | PAYLOAD_TYPE_REQ | PAYLOAD_TYPE_RESPONSE
        ) || data.len() > MAX_DATAGRAM_DATA
        {
            return None;
        }
        let h = self.new_packet(ty)?;
        let src = self.self_id.identity().pub_key[0];
        let p = self.pool.get_mut(&h);
        dest.copy_hash_to(&mut p.payload[..PATH_HASH_SIZE]);
        p.payload[1] = src;
        let mut key = KeyCtx::new(secret, KeyRole::Peer);
        self.seal_payload(h, env, &mut key, AdLayout::Peer, data)
    }

    /// An ANON_REQ carrying this node's public key: `dest_hash ‖ pub ‖ envelope`
    /// (`createAnonDatagram`), sealed under `env`. `None` for another type, data too long, a
    /// failed seal, or an empty pool.
    pub fn create_anon_datagram(
        &mut self,
        ty: u8,
        dest: &Identity,
        secret: &[u8; 32],
        data: &[u8],
        env: Envelope,
    ) -> Option<PacketHandle> {
        // Upstream's limit (it does not count the MAC); as in `create_datagram`, the seal
        // refuses an envelope that does not fit.
        if ty != PAYLOAD_TYPE_ANON_REQ
            || data.len() + 1 + PUB_KEY_SIZE + CIPHER_BLOCK_SIZE - 1 > MAX_PACKET_PAYLOAD
        {
            return None;
        }
        let h = self.new_packet(ty)?;
        let id = self.self_id.identity().pub_key;
        let p = self.pool.get_mut(&h);
        dest.copy_hash_to(&mut p.payload[..PATH_HASH_SIZE]);
        p.payload[1..1 + PUB_KEY_SIZE].copy_from_slice(&id);
        let mut key = KeyCtx::new(secret, KeyRole::Anon);
        self.seal_payload(h, env, &mut key, AdLayout::Anon, data)
    }

    /// A GRP_TXT or GRP_DATA: `channel_hash ‖ envelope` (`createGroupDatagram`), sealed under
    /// `env`. `None` for another type, data too long, a failed seal, or an empty pool.
    pub fn create_group_datagram(
        &mut self,
        ty: u8,
        ch: &GroupChannel,
        data: &[u8],
        env: Envelope,
    ) -> Option<PacketHandle> {
        // Upstream's limit (it does not count the MAC); as in `create_datagram`, the seal
        // refuses an envelope that does not fit.
        if !matches!(ty, PAYLOAD_TYPE_GRP_TXT | PAYLOAD_TYPE_GRP_DATA)
            || data.len() + 1 + CIPHER_BLOCK_SIZE - 1 > MAX_PACKET_PAYLOAD
        {
            return None;
        }
        let h = self.new_packet(ty)?;
        let p = self.pool.get_mut(&h);
        p.payload[0] = ch.hash[0];
        let mut key = KeyCtx::new(&ch.secret, KeyRole::Channel);
        self.seal_payload(h, env, &mut key, AdLayout::Group, data)
    }

    /// Seals `data` into packet `h` after its cleartext fields (`layout`) and sets the payload
    /// length. The associated data is the payload type and then each cleartext field (see
    /// [`payload_ad`]). On a failed seal the packet goes back to the pool and the result is
    /// `None`.
    fn seal_payload(
        &mut self,
        h: PacketHandle,
        env: Envelope,
        key: &mut KeyCtx<'_>,
        layout: AdLayout,
        data: &[u8],
    ) -> Option<PacketHandle> {
        let p = self.pool.get_mut(&h);
        let ty = [p.payload_type()];
        let hdr = layout.header_len();
        // FluxCore (`Mesh::fitsPayload`) sends v2 only when the header, the data and the most a v2
        // envelope can add fit the payload, even where this envelope would need no pad byte.
        #[cfg(feature = "crypto-v2")]
        if env == Envelope::V2Siv
            && hdr + data.len() + envelope::V2_SIV_OVERHEAD_MAX > MAX_PACKET_PAYLOAD
        {
            self.pool.free(h);
            return None;
        }
        // Every header fits in the payload; the checked split shares the failure path.
        let sealed = p
            .payload
            .split_at_mut_checked(hdr)
            .and_then(|(head, body)| {
                let mut parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
                let ad = payload_ad(layout, &ty, head, &mut parts);
                envelope::seal(env, key, ad, body, data).ok()
            });
        match sealed {
            Some(n) => {
                // The envelope fits in the rest of the payload, so `hdr + n` fits in a u8.
                p.payload_len = (hdr + n) as u8;
                Some(h)
            }
            None => {
                self.pool.free(h);
                None
            }
        }
    }

    /// An ACK carrying `ack` as 4 LE bytes (`createAck(uint32_t)`).
    pub fn create_ack(&mut self, ack: u32) -> Option<PacketHandle> {
        self.create_ack_bytes(&ack.to_le_bytes())
    }

    fn create_ack_bytes(&mut self, ack: &[u8]) -> Option<PacketHandle> {
        if ack.len() > MAX_PACKET_PAYLOAD {
            return None;
        }
        let h = self.new_packet(PAYLOAD_TYPE_ACK)?;
        let p = self.pool.get_mut(&h);
        p.payload[..ack.len()].copy_from_slice(ack);
        p.payload_len = ack.len() as u8;
        Some(h)
    }

    /// A MULTIPART ACK: `(remaining << 4 | ACK) ‖ ack (LE)` (`createMultiAck(uint32_t, ..)`).
    pub fn create_multi_ack(&mut self, ack: u32, remaining: u8) -> Option<PacketHandle> {
        self.create_multi_ack_bytes(&ack.to_le_bytes(), remaining)
    }

    fn create_multi_ack_bytes(&mut self, ack: &[u8], remaining: u8) -> Option<PacketHandle> {
        if 1 + ack.len() > MAX_PACKET_PAYLOAD {
            return None; // ZephCore Mesh.cpp:653
        }
        let h = self.new_packet(PAYLOAD_TYPE_MULTIPART)?;
        let p = self.pool.get_mut(&h);
        p.payload[0] = (remaining << 4) | PAYLOAD_TYPE_ACK;
        p.payload[1..1 + ack.len()].copy_from_slice(ack);
        p.payload_len = (1 + ack.len()) as u8;
        Some(h)
    }

    /// A PATH packet returning `path` (encoded length `path_len`) to the node whose hash is
    /// `dest_hash[0]`, with optional extra data (`createPathReturn`). Without `extra`, a 0xFF
    /// marker and 4 random bytes make the hash unique. `None` if the combined data exceeds
    /// [`MAX_COMBINED_PATH`], `path` is shorter than `path_len` says, `dest_hash` is empty, the
    /// seal under `env` fails, or the pool is empty.
    // The arity mirrors upstream's `createPathReturn`, plus the envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn create_path_return(
        &mut self,
        dest_hash: &[u8],
        secret: &[u8; 32],
        path: &[u8],
        path_len: u8,
        extra_type: u8,
        extra: &[u8],
        env: Envelope,
    ) -> Option<PacketHandle> {
        let hs = usize::from(path_len >> PATH_SIZE_SHIFT) + 1;
        let bl = usize::from(path_len & PATH_COUNT_MASK) * hs;
        let &dest = dest_hash.first()?;
        if bl + extra.len() + PATH_RETURN_OVERHEAD > MAX_COMBINED_PATH || path.len() < bl {
            return None;
        }
        let mut data = Zeroizing::new([0u8; MAX_PACKET_PAYLOAD]);
        data[0] = path_len;
        data[1..1 + bl].copy_from_slice(&path[..bl]);
        let mut n = 1 + bl;
        if extra.is_empty() {
            data[n] = 0xFF;
            self.rng.fill_bytes(&mut data[n + 1..n + 5]);
            n += 5;
        } else {
            data[n] = extra_type;
            data[n + 1..n + 1 + extra.len()].copy_from_slice(extra);
            n += 1 + extra.len();
        }
        let h = self.new_packet(PAYLOAD_TYPE_PATH)?;
        let src = self.self_id.identity().pub_key[0];
        let p = self.pool.get_mut(&h);
        p.payload[0] = dest;
        p.payload[1] = src;
        // MAX_COMBINED_PATH leaves room for any V1 envelope; a scheme that does not fit fails
        // the seal and the packet is freed.
        let mut key = KeyCtx::new(secret, KeyRole::Peer);
        self.seal_payload(h, env, &mut key, AdLayout::Peer, &data[..n])
    }

    /// A RAW_CUSTOM packet (`createRawData`); `None` over [`MAX_PACKET_PAYLOAD`].
    pub fn create_raw_data(&mut self, data: &[u8]) -> Option<PacketHandle> {
        self.create_plain(PAYLOAD_TYPE_RAW_CUSTOM, data)
    }

    /// A CONTROL packet (`createControlData`); `None` over [`MAX_PACKET_PAYLOAD`].
    pub fn create_control_data(&mut self, data: &[u8]) -> Option<PacketHandle> {
        self.create_plain(PAYLOAD_TYPE_CONTROL, data)
    }

    fn create_plain(&mut self, ty: u8, data: &[u8]) -> Option<PacketHandle> {
        if data.len() > MAX_PACKET_PAYLOAD {
            return None;
        }
        let h = self.new_packet(ty)?;
        let p = self.pool.get_mut(&h);
        p.payload[..data.len()].copy_from_slice(data);
        p.payload_len = data.len() as u8;
        Some(h)
    }

    /// A TRACE: `tag (LE) ‖ auth (LE) ‖ flags`; the path is appended by
    /// [`send_direct`](Self::send_direct) (`createTrace`).
    pub fn create_trace(&mut self, tag: u32, auth: u32, flags: u8) -> Option<PacketHandle> {
        let h = self.new_packet(PAYLOAD_TYPE_TRACE)?;
        let p = self.pool.get_mut(&h);
        p.payload[..4].copy_from_slice(&tag.to_le_bytes());
        p.payload[4..8].copy_from_slice(&auth.to_le_bytes());
        p.payload[8] = flags;
        p.payload_len = 9;
        Some(h)
    }

    /// Queues a packet this node originated with an explicit priority (`Dispatcher::sendPacket`).
    /// An invalid `path_len` or `payload_len` releases it. A packet repeated for another node goes
    /// through [`send_forward`](Self::send_forward) instead.
    pub fn send_packet(&mut self, h: PacketHandle, priority: u8, delay_ms: u32) {
        let now = self.ms.millis();
        send_packet_into(self.pool, h, priority, delay_ms, now);
    }

    /// Queues a packet repeated for another node: it is held to
    /// [`MeshHandler::forward_limits`]. False if it was released instead, because forwards may
    /// not take another slot (sets [`ERR_EVENT_FULL`](crate::dispatcher::ERR_EVENT_FULL)).
    /// [`RecvAction::Retransmit`] does the same for the packet being dispatched.
    pub fn send_forward(&mut self, h: PacketHandle, priority: u8, delay_ms: u32) -> bool {
        let at = self.ms.millis().wrapping_add(delay_ms);
        queue_forward_into(self.pool, self.err_flags, h, priority, at)
    }

    /// Floods a locally originated packet with `path_hash_size`-byte hashes, optionally with
    /// transport codes (`sendFlood`). Priority 2 for PATH, 3 for ADVERT, else 1. TRACE packets
    /// and hash sizes outside 1..=3 are released (ZephCore `Mesh.cpp:720,725`). The packet is
    /// queued when the current hook or [`Mesh::with_ctx`] closure returns, `delay_ms` plus
    /// [`MeshHandler::initial_flood_jitter_ms`] from then.
    pub fn send_flood(
        &mut self,
        h: PacketHandle,
        codes: Option<[u16; 2]>,
        delay_ms: u32,
        path_hash_size: u8,
    ) {
        let p = self.pool.get_mut(&h);
        if p.payload_type() == PAYLOAD_TYPE_TRACE || !(1..=3).contains(&path_hash_size) {
            self.pool.free(h);
            return;
        }
        p.header &= !PH_ROUTE_MASK;
        match codes {
            Some(c) => {
                p.header |= ROUTE_TYPE_TRANSPORT_FLOOD;
                p.transport_codes = c;
            }
            None => p.header |= ROUTE_TYPE_FLOOD,
        }
        p.path_len = (path_hash_size - 1) << PATH_SIZE_SHIFT;
        let priority = match p.payload_type() {
            PAYLOAD_TYPE_PATH => 2,
            PAYLOAD_TYPE_ADVERT => 3,
            _ => 1,
        };
        self.tables.mark_seen(p);
        if let Err(pf) = self.pending.push(PendingFlood {
            h,
            priority,
            delay_ms,
        }) {
            // Unreachable: at most one pending entry per pool slot.
            self.pool.free(pf.h);
        }
    }

    /// Sends along `path` (encoded length `path_len`) (`sendDirect`). For TRACE, `path_len`
    /// bytes of `path` are appended to the payload and the packet goes out zero-hop at
    /// priority 5. Otherwise priority 1 for PATH, else 0. The packet is released if `path` is
    /// shorter than `path_len` needs, if `path_len` is invalid, or if a TRACE would exceed
    /// [`MAX_PACKET_PAYLOAD`] (ZephCore `Mesh.cpp:785`).
    pub fn send_direct(&mut self, h: PacketHandle, path: &[u8], path_len: u8, delay_ms: u32) {
        let p = self.pool.get_mut(&h);
        p.header &= !PH_ROUTE_MASK;
        p.header |= ROUTE_TYPE_DIRECT;
        let priority = if p.payload_type() == PAYLOAD_TYPE_TRACE {
            let n = usize::from(path_len);
            let pl = usize::from(p.payload_len);
            if pl + n > MAX_PACKET_PAYLOAD || path.len() < n {
                self.pool.free(h);
                return;
            }
            p.payload[pl..pl + n].copy_from_slice(&path[..n]);
            p.payload_len = (pl + n) as u8;
            p.path_len = 0;
            5
        } else {
            if !set_path(p, path, path_len) {
                self.pool.free(h);
                return;
            }
            if p.payload_type() == PAYLOAD_TYPE_PATH {
                1
            } else {
                0
            }
        };
        self.tables.mark_seen(p);
        self.send_packet(h, priority, delay_ms);
    }

    /// Sends to neighbours only, optionally with transport codes (`sendZeroHop`), priority 0.
    pub fn send_zero_hop(&mut self, h: PacketHandle, codes: Option<[u16; 2]>, delay_ms: u32) {
        let p = self.pool.get_mut(&h);
        p.header &= !PH_ROUTE_MASK;
        match codes {
            Some(c) => {
                p.header |= ROUTE_TYPE_TRANSPORT_DIRECT;
                p.transport_codes = c;
            }
            None => p.header |= ROUTE_TYPE_DIRECT,
        }
        p.path_len = 0;
        self.tables.mark_seen(p);
        self.send_packet(h, 0, delay_ms);
    }

    fn take_pending(&mut self) -> Option<PendingFlood> {
        if self.pending.is_empty() {
            None
        } else {
            Some(self.pending.remove(0))
        }
    }
}

/// Copies `path` per `path_len` into the packet; false if invalid or `path` is too short.
fn set_path(p: &mut Packet, path: &[u8], path_len: u8) -> bool {
    if !Packet::is_valid_path_len(path_len) {
        return false;
    }
    let bl =
        usize::from(path_len & PATH_COUNT_MASK) * (usize::from(path_len >> PATH_SIZE_SHIFT) + 1);
    let Some(src) = path.get(..bl) else {
        return false;
    };
    p.path[..bl].copy_from_slice(src);
    p.path_len = path_len;
    true
}

fn read_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The cleartext fields in front of a sealed payload, which form its associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdLayout {
    /// TXT_MSG, REQ, RESPONSE, PATH: dest hash, src hash.
    Peer,
    /// ANON_REQ: dest hash, sender public key.
    Anon,
    /// GRP_TXT, GRP_DATA: channel hash.
    Group,
}

impl AdLayout {
    /// Bytes of cleartext before the envelope.
    const fn header_len(self) -> usize {
        match self {
            Self::Peer => 2,
            Self::Anon => 1 + PUB_KEY_SIZE,
            Self::Group => 1,
        }
    }
}

/// The payload type plus at most two cleartext fields.
const AD_MAX_PARTS: usize = 3;

/// Builds the associated data of a sealed payload in `out`: the payload type `ty`, then each
/// cleartext field of `head` (the first [`AdLayout::header_len`] payload bytes). Returns the
/// used part of `out`. V1 ignores associated data; a later scheme authenticates it.
///
/// The parts are not separate fields to the scheme: it concatenates them into ONE associated-data
/// string (FluxCore v2: S2V `AD[0]` = the label `"MeshCore AEAD v2"`, added inside the scheme;
/// `AD[1]` = this concatenation, type‖dest‖src, type‖dest‖pub32 or type‖chan).
///
/// It has no loop and never panics (a field out of range is empty; callers always pass a full
/// header), so the compiler drops the whole computation when the envelope does not read it.
#[inline(always)]
fn payload_ad<'a, 'o>(
    layout: AdLayout,
    ty: &'a [u8; 1],
    head: &'a [u8],
    out: &'o mut [&'a [u8]; AD_MAX_PARTS],
) -> &'o [&'a [u8]] {
    let field = |a: usize, b: usize| head.get(a..b).unwrap_or(&[]);
    let (parts, n) = match layout {
        AdLayout::Peer => ([&ty[..], field(0, 1), field(1, 2)], 3),
        AdLayout::Anon => ([&ty[..], field(0, 1), field(1, 1 + PUB_KEY_SIZE)], 3),
        AdLayout::Group => ([&ty[..], field(0, 1), &[][..]], 2),
    };
    *out = parts;
    &out[..n]
}

/// The peer a payload opened for, as given to [`MeshHandler::accept_envelope`].
#[derive(Clone, Copy, Debug)]
pub enum EnvelopePeer<'a> {
    /// A peer by the id [`MeshHandler::search_peers_by_hash`] returned.
    Contact(u16),
    /// A channel [`MeshHandler::search_channels_by_hash`] returned.
    Channel(&'a GroupChannel),
    /// The sender of an ANON_REQ.
    Anon(&'a Identity),
}

/// A role's view of the mesh (upstream `Mesh` and `Dispatcher` virtuals).
///
/// Every method has a default; the defaults reproduce upstream. The dispatcher-policy hooks
/// mirror [`DispatchHandler`]; the rest are `Mesh.h:51-167` plus ZephCore's hooks.
pub trait MeshHandler {
    // ---- dispatcher policy (Dispatcher.h:157-173) ----------------------------------------

    /// See [`DispatchHandler::rx_delay_ms`]. ZephCore: 0.
    fn rx_delay_ms(&self, score: f32, airtime_ms: u32) -> u32 {
        upstream_rx_delay_ms(score, airtime_ms)
    }
    /// Busy-channel retry delay; upstream `Mesh` overrides the dispatcher's 200 ms with
    /// `next_int(1, 4) * 120` (`Mesh.cpp:30-32`). ZephCore draws a whole number of
    /// `lbt_slot_ms` slots ([`DispatchHandler::cad_fail_retry_delay_ms`]).
    fn cad_fail_retry_delay_ms(&self, rng: &mut dyn Rng, _lbt_slot_ms: u32) -> u32 {
        rng.next_int(1, 4) * 120
    }
    /// See [`DispatchHandler::cad_fail_max_duration_ms`].
    fn cad_fail_max_duration_ms(&self) -> u32 {
        4_000
    }
    /// See [`DispatchHandler::rx_stuck_duration_ms`].
    fn rx_stuck_duration_ms(&self, _mtu_airtime_ms: u32) -> Option<u32> {
        None
    }
    /// See [`DispatchHandler::lbt_ceiling_ms`].
    fn lbt_ceiling_ms(&self) -> u32 {
        0
    }
    /// See [`DispatchHandler::lbt_window_ms`].
    fn lbt_window_ms(&self, _lbt_slot_ms: u32) -> u32 {
        0
    }
    /// See [`DispatchHandler::interference_threshold`].
    fn interference_threshold(&self) -> i16 {
        0
    }
    /// See [`DispatchHandler::duty_cycle`].
    fn duty_cycle(&self) -> DutyCycle {
        DutyCycle::default()
    }
    /// See [`DispatchHandler::duty_cycle_window_ms`].
    fn duty_cycle_window_ms(&self) -> u32 {
        3_600_000
    }
    /// See [`DispatchHandler::lbt_refusal`].
    fn lbt_refusal(&self) -> LbtRefusal {
        LbtRefusal::Drop
    }
    /// See [`DispatchHandler::tx_starvation_ms`].
    fn tx_starvation_ms(&self) -> Option<u32> {
        None
    }
    /// See [`DispatchHandler::on_tx_starvation`].
    fn on_tx_starvation(&mut self, _streak_ms: u32) {}
    /// See [`DispatchHandler::airtime_accounting`].
    fn airtime_accounting(&self) -> AirtimeAccounting {
        AirtimeAccounting::WallClock
    }
    /// See [`DispatchHandler::deadline_maintenance`].
    fn deadline_maintenance(&self) -> bool {
        false
    }
    /// See [`DispatchHandler::forward_limits`].
    fn forward_limits(&self, _pool: usize) -> ForwardLimits {
        ForwardLimits::default()
    }

    // ---- mesh policy (Mesh.h:51-72) and ZephCore hooks -----------------------------------

    /// Return true to drop a received flood packet before it is dispatched
    /// (`filterRecvFloodPacket`).
    fn filter_recv_flood(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) -> bool {
        false
    }
    /// Whether this node forwards `p` (`allowPacketForward`); upstream: never.
    fn allow_packet_forward(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) -> bool {
        false
    }
    /// Flood retransmit delay (`getRetransmitDelay`, `Mesh.cpp:17-21`):
    /// `next_int(0, 5) * (airtime(raw_len) * 52 / 50 / 2)`.
    fn retransmit_delay_ms(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> u32 {
        let t = ctx.airtime_ms(p.raw_len()) * 52 / 50 / 2;
        ctx.rng().next_int(0, 5) * t
    }
    /// Direct retransmit delay (`getDirectRetransmitDelay`); upstream 0.
    fn direct_retransmit_delay_ms(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) -> u32 {
        0
    }
    /// Added to the delay of every locally originated flood (ZephCore `getInitialFloodJitter`).
    fn initial_flood_jitter_ms(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) -> u32 {
        0
    }
    /// Extra multipart ACKs sent ahead of a forwarded direct ACK (`getExtraAckTransmitCount`).
    fn extra_ack_transmit_count(&self) -> u8 {
        0
    }

    /// Whether failed peer datagrams are budgeted per source hash ([`MacFailThrottle`]).
    /// Default false (upstream). A one-byte source hash is easy to collide with or to spend on
    /// purpose, so a role that must hear every peer (a companion) leaves it off.
    fn mac_fail_throttle(&self) -> bool {
        false
    }
    /// Every received flood packet that passed [`filter_recv_flood`](Self::filter_recv_flood),
    /// before payload dispatch. This is ZephCore's contention insertion point (`Mesh.cpp:169-178`:
    /// record the dupe if tracked, else track it passively).
    fn on_flood_heard(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) {}
    /// A flood packet was found in the seen table: a duplicate was heard.
    fn on_duplicate_heard(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) {}
    /// A flood packet is being forwarded: this node's hash was appended, and the retransmit
    /// delay is asked for next (ZephCore `trackRetransmit`, `Mesh.cpp:423-424`).
    fn on_forward_queued(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) {}
    /// Milliseconds until [`on_maintenance`](Self::on_maintenance) is wanted; `None` for never.
    fn ms_until_maintenance(&self, _now: u32) -> Option<u32> {
        None
    }
    /// Periodic role work, from [`Mesh::maintenance`] (ZephCore `_contention.tick`).
    fn on_maintenance(&mut self, _ctx: &mut MeshCtx<'_>) {}

    // ---- lookups (Mesh.h:78-85,153) --------------------------------------------------------

    /// Pushes ids of up to [`MAX_SEARCH_RESULTS`] peers whose hash is `hash`
    /// (`searchPeersByHash`). `self_id` is this node's identity, so a handler can check or
    /// compute shared secrets without holding its own copy of the private key.
    fn search_peers_by_hash(
        &mut self,
        _self_id: &LocalIdentity,
        _hash: u8,
        _out: &mut Vec<u16, MAX_SEARCH_RESULTS>,
    ) {
    }
    /// Writes the ECDH secret shared with peer `idx` into `out` (`getPeerSharedSecret`).
    ///
    /// `out` is a zeroed buffer the mesh wipes after use; write the secret straight into it
    /// (e.g. `out.copy_from_slice(secret.as_bytes())`) rather than building a temporary, so no
    /// un-wiped copy is left on the stack. Left untouched, it stays all zeros (upstream's
    /// default does nothing too).
    ///
    /// `self_id` is this node's identity, for computing the secret lazily
    /// (`LocalIdentity::shared_secret`).
    fn peer_shared_secret(&mut self, _self_id: &LocalIdentity, _idx: u16, _out: &mut [u8; 32]) {}
    /// Pushes up to [`MAX_HASH_MATCHES`] channels whose hash is `hash` (`searchChannelsByHash`).
    fn search_channels_by_hash(
        &mut self,
        _hash: u8,
        _out: &mut Vec<GroupChannel, MAX_HASH_MATCHES>,
    ) {
    }

    /// Whether a payload that opened for `from` under envelope `env` is accepted. Called after
    /// a successful open and before the matching `on_*_recv`.
    ///
    /// Returning false drops the payload for this candidate: the mesh tries the next matching
    /// peer or channel, if any, and does not count it as a MAC failure. The default accepts
    /// only [`Envelope::V1`].
    fn accept_envelope(&mut self, _from: EnvelopePeer<'_>, env: Envelope) -> bool {
        env == Envelope::V1
    }

    // ---- events (Mesh.h:95-167) --------------------------------------------------------------

    /// Decrypted TXT_MSG, REQ or RESPONSE from peer `sender` (`onPeerDataRecv`).
    ///
    /// Under [`Envelope::V1`] `data` includes the cipher's zero padding, so it is a multiple of
    /// 16 bytes long. Under a newer envelope (`V2Siv`, `crypto-v2` feature) it is exactly the
    /// sealed plaintext, which can be shorter than 16 bytes. A handler must check the length
    /// before it reads a field and must not rely on padding or a trailing NUL.
    fn on_peer_data_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _ty: u8,
        _sender: u16,
        _secret: &[u8; 32],
        _data: &[u8],
    ) {
    }
    /// A path to peer `sender` (`onPeerPathRecv`). Return true to accept it; for a flood, a
    /// reciprocal path is then sent back along `path`.
    // The arity mirrors upstream's virtual one to one; bundling would obscure the port.
    #[allow(clippy::too_many_arguments)]
    fn on_peer_path_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _sender: u16,
        _secret: &[u8; 32],
        _path: &[u8],
        _path_len: u8,
        _extra_type: u8,
        _extra: &[u8],
    ) -> bool {
        false
    }
    /// A correctly signed advert from another node (`onAdvertRecv`).
    fn on_advert_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _id: &Identity,
        _ts: u32,
        _app_data: &[u8],
    ) {
    }
    /// A decrypted ANON_REQ (`onAnonDataRecv`). `data` is padded under V1 and exact under a
    /// newer envelope, as for [`on_peer_data_recv`](Self::on_peer_data_recv).
    fn on_anon_data_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _secret: &[u8; 32],
        _sender: &Identity,
        _data: &[u8],
    ) {
    }
    /// A decrypted GRP_TXT or GRP_DATA (`onGroupDataRecv`). `data` is padded under V1 and exact
    /// under a newer envelope, as for [`on_peer_data_recv`](Self::on_peer_data_recv).
    fn on_group_data_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _ty: u8,
        _ch: &GroupChannel,
        _data: &[u8],
    ) {
    }
    /// An ACK, including the ACK inside a multipart ACK (`onAckRecv`).
    ///
    /// Return true if the ACK was for this node (upstream `BaseChatMesh` then calls
    /// `markDoNotRetransmit`): the mesh marks the packet do-not-retransmit, so a flood ACK is
    /// not forwarded and a direct ACK routed through this node is released.
    fn on_ack_recv(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet, _ack: u32) -> bool {
        false
    }
    /// A TRACE that reached the end of its path (`onTraceRecv`). `snrs` holds one SNR×4 byte
    /// per hop so far; `hashes` is the path appended to the payload.
    #[allow(clippy::too_many_arguments)] // mirrors upstream's virtual one to one
    fn on_trace_recv(
        &mut self,
        _ctx: &mut MeshCtx<'_>,
        _p: &Packet,
        _tag: u32,
        _auth: u32,
        _flags: u8,
        _snrs: &[u8],
        _hashes: &[u8],
    ) {
    }
    /// A zero-hop CONTROL packet with bit 7 of the first byte set (`onControlDataRecv`).
    fn on_control_data_recv(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) {}
    /// A zero-hop RAW_CUSTOM packet (`onRawDataRecv`).
    fn on_raw_data_recv(&mut self, _ctx: &mut MeshCtx<'_>, _p: &Packet) {}

    // ---- logging (Dispatcher.h:159-164) ------------------------------------------------------

    /// See [`DispatchHandler::log_rx_raw`].
    fn log_rx_raw(&mut self, _snr: f32, _rssi: f32, _raw: &[u8]) {}
    /// See [`DispatchHandler::log_rx`].
    fn log_rx(&mut self, _p: &Packet, _len: usize, _score: f32) {}
    /// See [`DispatchHandler::log_tx`].
    fn log_tx(&mut self, _p: &Packet, _len: usize) {}
    /// See [`DispatchHandler::log_tx_fail`].
    fn log_tx_fail(&mut self, _p: &Packet, _len: usize) {}
    /// See [`DispatchHandler::log_tx_requeued`]. The default reports it as
    /// [`log_tx_fail`](Self::log_tx_fail).
    fn log_tx_requeued(&mut self, p: &Packet, len: usize) {
        self.log_tx_fail(p, len);
    }
}

/// The engine (upstream `Mesh` on `Dispatcher`, `StaticPoolPacketManager` and
/// `SimpleMeshTables`).
pub struct Mesh<R: Radio, const POOL: usize = 32> {
    dispatcher: Dispatcher<R, POOL>,
    tables: SeenTable,
    self_id: LocalIdentity,
    pending: Vec<PendingFlood, POOL>,
    mac_fails: MacFailThrottle,
}

impl<R: Radio, const POOL: usize> core::fmt::Debug for Mesh<R, POOL> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mesh")
            .field("dispatcher", &self.dispatcher)
            .field("self_id", &self.self_id)
            .finish_non_exhaustive()
    }
}

impl<R: Radio, const POOL: usize> Mesh<R, POOL> {
    /// A mesh started at `now` (`Mesh::begin`).
    pub fn new(radio: R, self_id: LocalIdentity, now: u32) -> Self {
        let mut m = Self::blank(radio);
        m.start(self_id, now);
        m
    }

    /// An all-zero mesh around `radio`, const so a role can live in
    /// `.bss`. Not usable until [`start`](Self::start) has run. Never touches the radio.
    pub const fn blank(radio: R) -> Self {
        Self {
            dispatcher: Dispatcher::blank(radio),
            tables: SeenTable::new(),
            self_id: LocalIdentity::BLANK,
            pending: Vec::new(),
            mac_fails: MacFailThrottle::new(),
        }
    }

    /// Starts a blank mesh with identity `id` at `now` (`Mesh::begin`), in place.
    pub fn start(&mut self, id: LocalIdentity, now: u32) {
        self.dispatcher.start(now);
        self.self_id = id;
    }

    /// Handles a finished TX, drains received frames and starts the next due TX (`loop()`).
    /// Call it on every radio event and at the returned [`Wake`].
    pub fn poll<H: MeshHandler>(&mut self, h: &mut H, env: &mut Env<'_>) -> Wake {
        let mut a = Adapter {
            h,
            tables: &mut self.tables,
            self_id: &self.self_id,
            pending: self.pending.as_mut_view(),
            mac_fails: &mut self.mac_fails,
        };
        self.dispatcher.poll(&mut a, env)
    }

    /// Dispatcher and radio maintenance, then [`MeshHandler::on_maintenance`] (ZephCore
    /// `Mesh::maintenanceLoop`). Call it when [`ms_until_maintenance`](Self::ms_until_maintenance)
    /// says so.
    pub fn maintenance<H: MeshHandler>(&mut self, h: &mut H, env: &mut Env<'_>) {
        let mut a = Adapter {
            h,
            tables: &mut self.tables,
            self_id: &self.self_id,
            pending: self.pending.as_mut_view(),
            mac_fails: &mut self.mac_fails,
        };
        self.dispatcher.maintenance(&mut a, env);
        self.with_ctx(h, env, |h, ctx| h.on_maintenance(ctx));
    }

    /// Milliseconds until [`maintenance`](Self::maintenance) is next wanted: the soonest of the
    /// radio's, the stall watchdog's (deadline-driven mode only) and the handler's deadline.
    pub fn ms_until_maintenance<H: MeshHandler>(&self, h: &H, now: u32) -> Option<u32> {
        let d = self
            .dispatcher
            .ms_until_maintenance(h.deadline_maintenance(), now);
        match (d, h.ms_until_maintenance(now)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Runs role code with a [`MeshCtx`], then queues any floods it sent (applying
    /// [`MeshHandler::initial_flood_jitter_ms`]). Poll afterwards to start the TX.
    pub fn with_ctx<H: MeshHandler, T>(
        &mut self,
        h: &mut H,
        env: &mut Env<'_>,
        f: impl FnOnce(&mut H, &mut MeshCtx<'_>) -> T,
    ) -> T {
        // The poll sets it too, but this may come before the first one.
        self.dispatcher
            .set_forward_reserve(h.forward_limits(POOL).reserve);
        let mut io = self.dispatcher.io(env);
        let mut ctx = MeshCtx::new(
            &mut io,
            &mut self.tables,
            &self.self_id,
            self.pending.as_mut_view(),
            &mut self.mac_fails,
        );
        let out = f(h, &mut ctx);
        flush_floods(h, &mut ctx);
        out
    }

    /// This node's identity.
    pub fn self_id(&self) -> &LocalIdentity {
        &self.self_id
    }

    /// Replaces this node's identity.
    pub fn set_self_id(&mut self, id: LocalIdentity) {
        self.self_id = id;
    }

    /// Copies `pkt` into the pool (SNR 0) and queues it for processing at `at_ms`, as if it had
    /// been received then: the mesh routes it like any packet. No `log_rx` call and no receive
    /// counter, as upstream's `queueInbound`. [`InboundFull`] if the pool has no free packet.
    /// Poll at `at_ms` to process it.
    pub fn queue_inbound(&mut self, pkt: &Packet, at_ms: u32) -> Result<(), InboundFull> {
        self.dispatcher.queue_inbound(pkt, at_ms)
    }

    /// The radio.
    pub fn radio(&mut self) -> &mut R {
        self.dispatcher.radio_mut()
    }

    /// The dispatcher, for inspection (pool, queue, in-flight state).
    pub fn dispatcher(&self) -> &Dispatcher<R, POOL> {
        &self.dispatcher
    }

    /// The seen-packet table.
    pub fn tables(&self) -> &SeenTable {
        &self.tables
    }

    /// Datagrams not decrypted because their source hash was over its failure budget
    /// ([`MacFailThrottle`]), since start.
    pub fn mac_throttled(&self) -> u32 {
        self.mac_fails.throttled()
    }

    /// The seen-packet table, mutably (e.g. `reset_stats`).
    pub fn tables_mut(&mut self) -> &mut SeenTable {
        &mut self.tables
    }

    /// Dispatcher counters.
    pub fn stats(&self) -> DispatcherStats {
        self.dispatcher.stats()
    }

    /// Zeroes the dispatcher's packet counters, error flags and LBT statistics (`resetStats`).
    pub fn reset_stats(&mut self) {
        self.dispatcher.reset_stats();
    }

    /// Listen-before-talk counters at `now` ([`Dispatcher::lbt_stats`]).
    pub fn lbt_stats(&self, now: u32) -> LbtStats {
        self.dispatcher.lbt_stats(now)
    }

    /// Zeroes the longest LBT streak and the ceiling count ([`Dispatcher::reset_lbt_stats`]).
    pub fn reset_lbt_stats(&mut self) {
        self.dispatcher.reset_lbt_stats();
    }

    /// Sets `bits` in the dispatcher's `ERR_EVENT_*` flags (`_err_flags |= bits`), e.g.
    /// [`ERR_EVENT_DIAG1`](crate::dispatcher::ERR_EVENT_DIAG1), from outside a hook.
    pub fn add_err_flags(&mut self, bits: u16) {
        self.dispatcher.add_err_flags(bits);
    }
}

/// Queues the floods sent during a hook or closure, adding the handler's jitter.
fn flush_floods<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>) {
    while let Some(pf) = ctx.take_pending() {
        let snapshot = ctx.pool.get(&pf.h).clone();
        let jitter = h.initial_flood_jitter_ms(ctx, &snapshot);
        ctx.send_packet(pf.h, pf.priority, pf.delay_ms.wrapping_add(jitter));
    }
}

/// Presents a [`MeshHandler`] plus the mesh's own state as a [`DispatchHandler`].
struct Adapter<'h, H> {
    h: &'h mut H,
    tables: &'h mut SeenTable,
    self_id: &'h LocalIdentity,
    pending: &'h mut VecView<PendingFlood>,
    mac_fails: &'h mut MacFailThrottle,
}

impl<H: MeshHandler> DispatchHandler for Adapter<'_, H> {
    fn rx_delay_ms(&self, score: f32, airtime_ms: u32) -> u32 {
        self.h.rx_delay_ms(score, airtime_ms)
    }
    fn cad_fail_retry_delay_ms(&self, rng: &mut dyn Rng, lbt_slot_ms: u32) -> u32 {
        self.h.cad_fail_retry_delay_ms(rng, lbt_slot_ms)
    }
    fn cad_fail_max_duration_ms(&self) -> u32 {
        self.h.cad_fail_max_duration_ms()
    }
    fn rx_stuck_duration_ms(&self, mtu_airtime_ms: u32) -> Option<u32> {
        self.h.rx_stuck_duration_ms(mtu_airtime_ms)
    }
    fn lbt_ceiling_ms(&self) -> u32 {
        self.h.lbt_ceiling_ms()
    }
    fn lbt_window_ms(&self, lbt_slot_ms: u32) -> u32 {
        self.h.lbt_window_ms(lbt_slot_ms)
    }
    fn interference_threshold(&self) -> i16 {
        self.h.interference_threshold()
    }
    fn duty_cycle(&self) -> DutyCycle {
        self.h.duty_cycle()
    }
    fn duty_cycle_window_ms(&self) -> u32 {
        self.h.duty_cycle_window_ms()
    }
    fn lbt_refusal(&self) -> LbtRefusal {
        self.h.lbt_refusal()
    }
    fn tx_starvation_ms(&self) -> Option<u32> {
        self.h.tx_starvation_ms()
    }
    fn on_tx_starvation(&mut self, streak_ms: u32) {
        self.h.on_tx_starvation(streak_ms);
    }
    fn airtime_accounting(&self) -> AirtimeAccounting {
        self.h.airtime_accounting()
    }
    fn deadline_maintenance(&self) -> bool {
        self.h.deadline_maintenance()
    }
    fn forward_limits(&self, pool: usize) -> ForwardLimits {
        self.h.forward_limits(pool)
    }
    fn on_recv(&mut self, io: &mut DispatchIo<'_>, pkt: &mut Packet) -> RecvAction {
        let mut ctx = MeshCtx::new(io, self.tables, self.self_id, self.pending, self.mac_fails);
        let action = on_recv_packet(self.h, &mut ctx, pkt);
        flush_floods(self.h, &mut ctx);
        action
    }
    fn log_rx_raw(&mut self, snr: f32, rssi: f32, raw: &[u8]) {
        self.h.log_rx_raw(snr, rssi, raw);
    }
    fn log_rx(&mut self, p: &Packet, len: usize, score: f32) {
        self.h.log_rx(p, len, score);
    }
    fn log_tx(&mut self, p: &Packet, len: usize) {
        self.h.log_tx(p, len);
    }
    fn log_tx_fail(&mut self, p: &Packet, len: usize) {
        self.h.log_tx_fail(p, len);
    }
    fn log_tx_requeued(&mut self, p: &Packet, len: usize) {
        self.h.log_tx_requeued(p, len);
    }
}

/// Most bytes the reply to `request` may have (ZephCore `maxReplyLen`).
///
/// A flood request is answered with a path return ([`MeshCtx::create_path_return`]), which also
/// carries the path the request took, so a longer path leaves less room. A direct request is
/// answered with a datagram: [`MAX_DATAGRAM_DATA`], or two bytes less in a build with the
/// `crypto-v2` feature, so that the reply fits under every envelope the build can seal. Pass the
/// request as received.
#[must_use]
pub fn max_reply_len(request: &Packet) -> usize {
    if request.is_route_flood() {
        // Saturating: an invalid `path_len` can claim more path than a PATH packet holds.
        (MAX_COMBINED_PATH - PATH_RETURN_OVERHEAD).saturating_sub(request.path_byte_len())
    } else {
        MAX_DIRECT_REPLY
    }
}

/// `wasSeen` then `markSeen`: true the first time. Flood duplicates are reported to the handler.
fn first_sighting<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, p: &Packet) -> bool {
    if ctx.tables.was_seen(p) {
        if p.is_route_flood() {
            h.on_duplicate_heard(ctx, p);
        }
        false
    } else {
        ctx.tables.mark_seen(p);
        true
    }
}

/// `Mesh::onRecvPacket` (`Mesh.cpp:96-403` in ZephCore).
fn on_recv_packet<H: MeshHandler>(
    h: &mut H,
    ctx: &mut MeshCtx<'_>,
    pkt: &mut Packet,
) -> RecvAction {
    let ty = pkt.payload_type();
    let pl = usize::from(pkt.payload_len);

    if pkt.is_route_direct() && ty == PAYLOAD_TYPE_TRACE {
        return route_trace(h, ctx, pkt);
    }

    if pkt.is_route_direct() && ty == PAYLOAD_TYPE_CONTROL && pl > 0 && pkt.payload[0] & 0x80 != 0 {
        if pkt.path_hash_count() == 0 {
            h.on_control_data_recv(ctx, pkt);
        }
        return RecvAction::Release; // only zero-hop for this subset
    }

    if pkt.is_route_direct() && pkt.path_hash_count() > 0 {
        return route_direct(h, ctx, pkt);
    }

    if pkt.is_route_flood() {
        if h.filter_recv_flood(ctx, pkt) {
            return RecvAction::Release;
        }
        h.on_flood_heard(ctx, pkt);
    }

    match ty {
        PAYLOAD_TYPE_ACK => {
            if pl >= 4 && first_sighting(h, ctx, pkt) {
                if h.on_ack_recv(ctx, pkt, read_u32(&pkt.payload)) {
                    pkt.mark_do_not_retransmit();
                }
                return route_recv(h, ctx, pkt, false);
            }
        }
        PAYLOAD_TYPE_PATH | PAYLOAD_TYPE_REQ | PAYLOAD_TYPE_RESPONSE | PAYLOAD_TYPE_TXT_MSG => {
            if pl > 2 + CIPHER_MAC_SIZE && first_sighting(h, ctx, pkt) {
                recv_peer_datagram(h, ctx, pkt);
                return route_recv(h, ctx, pkt, false);
            }
        }
        PAYLOAD_TYPE_ANON_REQ => {
            if pl > 1 + PUB_KEY_SIZE + 2 && first_sighting(h, ctx, pkt) {
                recv_anon(h, ctx, pkt);
                return route_recv(h, ctx, pkt, false);
            }
        }
        PAYLOAD_TYPE_GRP_DATA | PAYLOAD_TYPE_GRP_TXT => {
            if pl > 1 + 2 && first_sighting(h, ctx, pkt) {
                let taken = recv_group(h, ctx, pkt);
                return route_recv(h, ctx, pkt, taken);
            }
        }
        PAYLOAD_TYPE_ADVERT => {
            if pl >= ADVERT_HEADER_LEN
                && pkt.payload[..PUB_KEY_SIZE] != ctx.self_id.identity().pub_key
                // F5: only 32 bytes are signed; longer adverts would defeat dedup.
                && pl - ADVERT_HEADER_LEN <= MAX_ADVERT_DATA_SIZE
                && first_sighting(h, ctx, pkt)
                && recv_advert(h, ctx, pkt)
            {
                return route_recv(h, ctx, pkt, true);
            }
        }
        PAYLOAD_TYPE_RAW_CUSTOM => {
            if pkt.is_route_direct() && !ctx.tables.was_seen(pkt) {
                ctx.tables.mark_seen(pkt);
                h.on_raw_data_recv(ctx, pkt);
            }
        }
        PAYLOAD_TYPE_MULTIPART if pl >= 5 && pkt.payload[0] & 0x0F == PAYLOAD_TYPE_ACK => {
            let tmp = multipart_inner(pkt);
            if first_sighting(h, ctx, &tmp) {
                // Multipart ACKs are not repeated by flood; a later plain copy counts as seen.
                let _ = h.on_ack_recv(ctx, &tmp, read_u32(&tmp.payload));
            }
        }
        _ => {} // unknown types are not flooded
    }
    RecvAction::Release
}

/// The packet inside a multipart ACK: the ACK it stands for, with the same path, route type and
/// version, and the payload minus the first byte. It hashes as the plain ACK does, so a node
/// handles and repeats only one of the two (ZephCore 1.19.2; upstream keeps the MULTIPART type).
fn multipart_inner(pkt: &Packet) -> Packet {
    let pl = usize::from(pkt.payload_len);
    let mut tmp = Packet::new();
    tmp.header =
        (pkt.header & !(PH_TYPE_MASK << PH_TYPE_SHIFT)) | (PAYLOAD_TYPE_ACK << PH_TYPE_SHIFT);
    tmp.path_len = pkt.path_len;
    let bl = pkt.path_byte_len();
    tmp.path[..bl].copy_from_slice(&pkt.path[..bl]);
    tmp.payload_len = (pl - 1) as u8;
    tmp.payload[..pl - 1].copy_from_slice(&pkt.payload[1..pl]);
    tmp
}

fn route_trace<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &mut Packet) -> RecvAction {
    let pl = usize::from(pkt.payload_len);
    if usize::from(pkt.path_len) >= MAX_PATH_SIZE || pl < 9 {
        return RecvAction::Release; // ZephCore Mesh.cpp:98: header must be present
    }
    let tag = read_u32(&pkt.payload[0..4]);
    let auth = read_u32(&pkt.payload[4..8]);
    let flags = pkt.payload[8];
    let path_sz = flags & 0x03;
    let len = pl - 9;
    let offset = usize::from(pkt.path_len) << path_sz;
    if offset >= len {
        let p: &Packet = pkt;
        let snrs = &p.path[..usize::from(p.path_len)];
        h.on_trace_recv(ctx, p, tag, auth, flags, snrs, &p.payload[9..pl]);
        return RecvAction::Release;
    }
    let start = 9 + offset;
    let end = start + (1usize << path_sz);
    let is_next = end <= pl
        && ctx
            .self_id
            .identity()
            .is_hash_match(&pkt.payload[start..end]);
    if is_next
        && h.allow_packet_forward(ctx, pkt)
        && trace_visits_ok(ctx, &pkt.payload[9..pl], 1usize << path_sz)
        && !ctx.tables.was_seen(pkt)
    {
        if ctx.pool.forward_room() == 0 {
            refuse_forward(h, ctx, pkt);
            return RecvAction::Release;
        }
        ctx.tables.mark_seen(pkt);
        pkt.path[usize::from(pkt.path_len)] = pkt.snr_q4 as u8; // SNR, not a hash
        pkt.path_len += 1;
        let delay_ms = h.direct_retransmit_delay_ms(ctx, pkt);
        return RecvAction::Retransmit {
            priority: 5,
            delay_ms,
        };
    }
    RecvAction::Release
}

/// ZephCore `TRACE_MAX_VISITS`: a TRACE naming this node more often than this is not forwarded.
const TRACE_MAX_VISITS: usize = 4;

/// ZephCore `traceVisitsOk`: counts every whole hash entry in the TRACE hash list (past and
/// future hops alike) that matches this node, and refuses once the count exceeds
/// [`TRACE_MAX_VISITS`].
fn trace_visits_ok(ctx: &MeshCtx<'_>, list: &[u8], entry: usize) -> bool {
    let id = ctx.self_id.identity();
    list.chunks_exact(entry)
        .filter(|e| id.is_hash_match(e))
        .count()
        <= TRACE_MAX_VISITS
}

fn route_direct<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &mut Packet) -> RecvAction {
    let ty = pkt.payload_type();
    if ty == PAYLOAD_TYPE_ACK
        && pkt.payload_len >= 4
        && h.on_ack_recv(ctx, pkt, read_u32(&pkt.payload))
    // "early received" ACK
    {
        // Upstream marks it and carries on, retransmitting the 0xFF-header packet as an
        // unknown type if this node is the next hop. It was for this node: release it.
        pkt.mark_do_not_retransmit();
        return RecvAction::Release;
    }
    let hs = usize::from(pkt.path_hash_size());
    if ctx.self_id.identity().is_hash_match(&pkt.path[..hs]) && h.allow_packet_forward(ctx, pkt) {
        let d = h.direct_retransmit_delay_ms(ctx, pkt);
        if ty == PAYLOAD_TYPE_MULTIPART {
            forward_multipart_direct(h, ctx, pkt, d);
            return RecvAction::Release;
        }
        if ty == PAYLOAD_TYPE_ACK {
            if !ctx.tables.was_seen(pkt) {
                ctx.tables.mark_seen(pkt);
                remove_self_from_path(pkt);
                route_direct_acks(h, ctx, pkt, d);
            }
            return RecvAction::Release;
        }
        if !ctx.tables.was_seen(pkt) {
            if ctx.pool.forward_room() == 0 {
                refuse_forward(h, ctx, pkt);
                return RecvAction::Release;
            }
            ctx.tables.mark_seen(pkt);
            remove_self_from_path(pkt);
            return RecvAction::Retransmit {
                priority: 0, // routed traffic is the highest priority
                delay_ms: d,
            };
        }
    }
    RecvAction::Release
}

fn remove_self_from_path(pkt: &mut Packet) {
    let sz = usize::from(pkt.path_hash_size());
    let n = pkt.path_hash_count();
    if n == 0 {
        return;
    }
    let old = usize::from(n) * sz;
    pkt.path_len = (pkt.path_len & !PATH_COUNT_MASK) | (n - 1);
    pkt.path.copy_within(sz..old, 0);
}

/// `routeRecvPacket`: append this node's hash and retransmit a flood if allowed.
///
/// `taken`: this node has handed the packet to its own application, so it must not see it again.
fn route_recv<H: MeshHandler>(
    h: &mut H,
    ctx: &mut MeshCtx<'_>,
    pkt: &mut Packet,
    taken: bool,
) -> RecvAction {
    let n = pkt.path_hash_count();
    let hs = usize::from(pkt.path_hash_size());
    let next = (usize::from(n) + 1) * hs;
    if pkt.is_route_flood()
        && !pkt.is_marked_do_not_retransmit()
        && next <= MAX_PATH_SIZE
        && n < PATH_COUNT_MASK
    {
        // Before the handler's rules: some of them count what they let through, and a copy heard
        // later is to meet them as the first one would have.
        if ctx.pool.forward_room() == 0 {
            refuse_forward(h, ctx, pkt);
            if !taken {
                // As if it had met a full pool and never been read: a later copy may still go.
                ctx.tables.clear(pkt);
            }
            return RecvAction::Release;
        }
        if !h.allow_packet_forward(ctx, pkt) {
            return RecvAction::Release;
        }
        ctx.self_id
            .identity()
            .copy_hash_to(&mut pkt.path[next - hs..next]);
        pkt.path_len = (pkt.path_len & !PATH_COUNT_MASK) | (n + 1);
        h.on_forward_queued(ctx, pkt);
        let delay_ms = h.retransmit_delay_ms(ctx, pkt);
        // ZephCore 1.19.0: a flooded ACK or PATH goes before other queued floods, as direct
        // traffic does. Everything else: closer sources first, so priority grows with hops.
        let ty = pkt.payload_type();
        let priority = if ty == PAYLOAD_TYPE_ACK || ty == PAYLOAD_TYPE_PATH {
            0
        } else {
            n + 1
        };
        return RecvAction::Retransmit { priority, delay_ms };
    }
    RecvAction::Release
}

/// Reports a packet that is not repeated because forwards may not take another slot.
fn refuse_forward<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &Packet) {
    *ctx.err_flags |= ERR_EVENT_FULL;
    h.log_tx_fail(pkt, pkt.raw_len());
}

fn forward_multipart_direct<H: MeshHandler>(
    h: &mut H,
    ctx: &mut MeshCtx<'_>,
    pkt: &Packet,
    delay_ms: u32,
) {
    let remaining = pkt.payload[0] >> 4;
    if pkt.payload[0] & 0x0F == PAYLOAD_TYPE_ACK && pkt.payload_len >= 5 {
        let mut tmp = multipart_inner(pkt);
        if !ctx.tables.was_seen(&tmp) {
            ctx.tables.mark_seen(&tmp);
            remove_self_from_path(&mut tmp);
            let d = delay_ms.wrapping_add((u32::from(remaining) + 1) * ACK_SPACING_MS);
            route_direct_acks(h, ctx, &tmp, d);
        }
    }
}

/// `routeDirectRecvAcks`: the extra multipart ACKs, then the ACK, along the remaining path.
///
/// Where forwards are limited and there are slots for only some of them, the ACK itself goes and
/// the extra ones are left out. Each one left out is reported as a failed transmission.
///
/// The caller has marked the ACK seen. If not one copy could be queued, for want of forward room
/// or of a free pool slot, the mark is cleared so that a later copy may still go. For a full pool
/// this goes further than ZephCore 1.19.2, which keeps the mark: there a multipart ACK that met a
/// full pool would also cost the plain ACK that follows it.
fn route_direct_acks<H: MeshHandler>(
    h: &mut H,
    ctx: &mut MeshCtx<'_>,
    pkt: &Packet,
    mut delay_ms: u32,
) {
    if pkt.is_marked_do_not_retransmit() {
        return;
    }
    let ack = &pkt.payload[..usize::from(pkt.payload_len)];
    let bl = pkt.path_byte_len();
    let direct = |ctx: &mut MeshCtx<'_>, a: &PacketHandle| {
        let p = ctx.pool.get_mut(a);
        p.path_len = pkt.path_len;
        p.path[..bl].copy_from_slice(&pkt.path[..bl]);
        p.header = (p.header & !PH_ROUTE_MASK) | ROUTE_TYPE_DIRECT;
    };
    let mut extra = h.extra_ack_transmit_count();
    let room = match ctx.pool.forward_room() {
        usize::MAX => usize::MAX, // not limited: as upstream, whatever the pool still gives
        n => n.min(ctx.pool.free_count()),
    };
    for _ in room..usize::from(extra) + 1 {
        refuse_forward(h, ctx, pkt);
    }
    let Some(room_for_extra) = room.checked_sub(1) else {
        ctx.tables.clear(pkt); // not one was sent: a later copy may still go
        return;
    };
    let mut queued = false;
    extra = extra.min(u8::try_from(room_for_extra).unwrap_or(u8::MAX));
    while extra > 0 {
        if let Some(a1) = ctx.create_multi_ack_bytes(ack, extra) {
            direct(ctx, &a1);
            queued |= ctx.send_forward(a1, 0, delay_ms);
            delay_ms = delay_ms.wrapping_add(ACK_SPACING_MS);
        }
        extra -= 1;
    }
    if let Some(a2) = ctx.create_ack_bytes(ack) {
        direct(ctx, &a2);
        queued |= ctx.send_forward(a2, 0, delay_ms);
    }
    if !queued {
        ctx.tables.clear(pkt);
    }
}

/// PATH / REQ / RESPONSE / TXT_MSG addressed to this node: try each matching peer's secret.
fn recv_peer_datagram<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &mut Packet) {
    let ty = pkt.payload_type();
    let pl = usize::from(pkt.payload_len);
    let dest_hash = pkt.payload[0];
    let src_hash = pkt.payload[1];
    if !ctx.self_id.identity().is_hash_match(&[dest_hash]) {
        return;
    }
    let mut peers = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    // A source hash over its failure budget is not decrypted (ZephCore `MacFailThrottle`).
    let throttle = h.mac_fail_throttle();
    let now = ctx.millis();
    if throttle && ctx.mac_fails.blocked(src_hash, now) {
        ctx.mac_fails.throttled = ctx.mac_fails.throttled.saturating_add(1);
        return;
    }
    h.search_peers_by_hash(ctx.self_id, src_hash, &mut peers);
    let mut found = false;
    // A good MAC whose content or envelope is refused (a bad PATH, a scheme the handler does
    // not accept): no MAC failure.
    let mut mac_ok = false;
    // Set by a failure that counts toward the budget (every V1 failure, not another scheme's).
    let mut counted = false;
    let ty_ad = [ty];
    let mut ad_parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
    // The dispatcher checked the length; a short payload is ignored, never a panic.
    let Some((head, ct)) = pkt.payload[..pl].split_at_checked(AdLayout::Peer.header_len()) else {
        return;
    };
    let ad = payload_ad(AdLayout::Peer, &ty_ad, head, &mut ad_parts);
    for &idx in &peers {
        let mut secret = Zeroizing::new([0u8; 32]);
        h.peer_shared_secret(ctx.self_id, idx, &mut secret);
        let mut data = Zeroizing::new([0u8; MAX_PACKET_PAYLOAD]);
        let mut key = KeyCtx::new(&secret, KeyRole::Peer);
        let opened = match envelope::open(&key, ad, &mut data[..], ct) {
            Ok(o) => o,
            Err(e) => {
                counted |= e.counts_as_mac_failure();
                continue;
            }
        };
        mac_ok = true;
        if !h.accept_envelope(EnvelopePeer::Contact(idx), opened.env) {
            continue;
        }
        envelope::commit(&mut key, &opened);
        // Only the opened bytes: a V2 plaintext is exactly as long as it was sealed, so it can
        // be shorter than 16 bytes, even empty in principle. Nothing past it is read.
        let d = &data[..opened.len];
        if ty == PAYLOAD_TYPE_PATH {
            let Some(&path_len) = d.first() else {
                break; // no path length byte
            };
            if !Packet::is_valid_path_len(path_len) {
                break; // reject bad encoding (upstream leaves `found` false)
            }
            let bl = usize::from(path_len & PATH_COUNT_MASK)
                * (usize::from(path_len >> PATH_SIZE_SHIFT) + 1);
            // ZephCore Mesh.cpp:235: the inner path and the extra type byte must fit.
            let Some((path, rest)) = d[1..].split_at_checked(bl) else {
                break;
            };
            let Some((&extra_byte, extra)) = rest.split_first() else {
                break;
            };
            // ZephCore: the extra is a RESPONSE, an ACK or the 0xFF filler. A text or request
            // relabelled as a path return (the header is not MAC'd) has another byte here.
            if !matches!(extra_byte, PAYLOAD_TYPE_RESPONSE | PAYLOAD_TYPE_ACK | 0xFF) {
                break;
            }
            let extra_type = extra_byte & 0x0F;
            let p: &Packet = pkt;
            if h.on_peer_path_recv(ctx, p, idx, &secret, path, path_len, extra_type, extra)
                && p.is_route_flood()
            {
                // Send a reciprocal path back to the sender, directly.
                let back = &p.path[..p.path_byte_len()];
                // Sealed under the received envelope on purpose: it echoes what this peer can
                // do, and `accept_envelope` already filtered that envelope against the policy.
                if let Some(rp) = ctx.create_path_return(
                    &[src_hash],
                    &secret,
                    back,
                    p.path_len,
                    0,
                    &[],
                    opened.env,
                ) {
                    let delay_ms = match h.lbt_refusal() {
                        LbtRefusal::Drop => PATH_RETURN_DELAY_MS,
                        LbtRefusal::Requeue => 0,
                    };
                    ctx.send_direct(rp, path, path_len, delay_ms);
                }
            }
        } else {
            h.on_peer_data_recv(ctx, pkt, ty, idx, &secret, d);
        }
        found = true;
        break;
    }
    if found {
        pkt.mark_do_not_retransmit(); // it was for this node
    } else if throttle && !mac_ok && counted {
        ctx.mac_fails.fail(src_hash, now);
    }
}

fn recv_anon<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &mut Packet) {
    let pl = usize::from(pkt.payload_len);
    if !ctx.self_id.identity().is_hash_match(&pkt.payload[..1]) {
        return;
    }
    let mut key = [0u8; PUB_KEY_SIZE];
    key.copy_from_slice(&pkt.payload[1..1 + PUB_KEY_SIZE]);
    let sender = Identity::new(key);
    let Some(secret) = ctx.self_id.shared_secret(&key) else {
        return; // off-curve or small-order key: never decrypt with a guessable secret
    };
    let mut data = Zeroizing::new([0u8; MAX_PACKET_PAYLOAD]);
    let ty_ad = [pkt.payload_type()];
    let mut ad_parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
    // The dispatcher checked the length; a short payload is ignored, never a panic.
    let Some((head, ct)) = pkt.payload[..pl].split_at_checked(AdLayout::Anon.header_len()) else {
        return;
    };
    let ad = payload_ad(AdLayout::Anon, &ty_ad, head, &mut ad_parts);
    let mut env_key = KeyCtx::new(secret.as_bytes(), KeyRole::Anon);
    let Ok(opened) = envelope::open(&env_key, ad, &mut data[..], ct) else {
        return;
    };
    // One candidate only, so a refusal just drops the request.
    if !h.accept_envelope(EnvelopePeer::Anon(&sender), opened.env) {
        return;
    }
    envelope::commit(&mut env_key, &opened);
    h.on_anon_data_recv(ctx, pkt, secret.as_bytes(), &sender, &data[..opened.len]);
    pkt.mark_do_not_retransmit();
}

/// Hands a channel packet to the handler; false if it is on no channel of this node.
fn recv_group<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &Packet) -> bool {
    let ty = pkt.payload_type();
    let pl = usize::from(pkt.payload_len);
    let mut channels = Vec::<GroupChannel, MAX_HASH_MATCHES>::new();
    h.search_channels_by_hash(pkt.payload[0], &mut channels);
    let ty_ad = [ty];
    let mut ad_parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
    // The dispatcher checked the length; a short payload is ignored, never a panic.
    let Some((head, ct)) = pkt.payload[..pl].split_at_checked(AdLayout::Group.header_len()) else {
        return false;
    };
    let ad = payload_ad(AdLayout::Group, &ty_ad, head, &mut ad_parts);
    for ch in &channels {
        let mut data = Zeroizing::new([0u8; MAX_PACKET_PAYLOAD]);
        let mut key = KeyCtx::new(&ch.secret, KeyRole::Channel);
        let Ok(opened) = envelope::open(&key, ad, &mut data[..], ct) else {
            continue;
        };
        if !h.accept_envelope(EnvelopePeer::Channel(ch), opened.env) {
            continue; // another channel with the same hash may still take it
        }
        envelope::commit(&mut key, &opened);
        h.on_group_data_recv(ctx, pkt, ty, ch, &data[..opened.len]);
        return true;
    }
    false
}

/// Verifies an advert's signature and reports it; false if forged.
fn recv_advert<H: MeshHandler>(h: &mut H, ctx: &mut MeshCtx<'_>, pkt: &Packet) -> bool {
    let pl = usize::from(pkt.payload_len);
    let mut key = [0u8; PUB_KEY_SIZE];
    key.copy_from_slice(&pkt.payload[..PUB_KEY_SIZE]);
    let id = Identity::new(key);
    let ts = read_u32(&pkt.payload[PUB_KEY_SIZE..]);
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig.copy_from_slice(&pkt.payload[PUB_KEY_SIZE + 4..ADVERT_HEADER_LEN]);
    let app_data = &pkt.payload[ADVERT_HEADER_LEN..pl];
    let mut msg = [0u8; PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
    let msg_len = PUB_KEY_SIZE + 4 + app_data.len();
    msg[..PUB_KEY_SIZE + 4].copy_from_slice(&pkt.payload[..PUB_KEY_SIZE + 4]);
    msg[PUB_KEY_SIZE + 4..msg_len].copy_from_slice(app_data);
    if !id.verify(&sig, &msg[..msg_len]) {
        return false;
    }
    h.on_advert_recv(ctx, pkt, &id, ts, app_data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_then_mac, mac_then_decrypt};
    use crate::dispatcher::test_support::*;
    use std::vec;
    use std::vec::Vec as StdVec;

    #[derive(Debug, Clone, PartialEq)]
    enum Ev {
        Ack(u32),
        Peer {
            ty: u8,
            sender: u16,
            data: StdVec<u8>,
        },
        Path {
            sender: u16,
            path: StdVec<u8>,
            path_len: u8,
            extra_type: u8,
        },
        Advert {
            id: [u8; 32],
            ts: u32,
            app: StdVec<u8>,
        },
        Anon {
            sender: [u8; 32],
            data: StdVec<u8>,
        },
        Group {
            ty: u8,
            data: StdVec<u8>,
        },
        Trace {
            tag: u32,
            auth: u32,
            flags: u8,
            snrs: StdVec<u8>,
            hashes: StdVec<u8>,
        },
        Control(StdVec<u8>),
        Raw(StdVec<u8>),
        Dup,
        FloodHeard,
        Forwarded,
        Maint,
    }

    #[derive(Default)]
    struct H {
        forward: bool,
        filter: bool,
        accept_path: bool,
        extra_acks: u8,
        /// ZephCore's busy-channel policy ([`LbtRefusal::Requeue`]).
        requeue: bool,
        limits: ForwardLimits,
        /// Every packet reported as a failed transmission.
        failed: StdVec<Packet>,
        throttle: bool,
        jitter: u32,
        maint_in: Option<u32>,
        peers: StdVec<(u8, u16, [u8; 32])>,
        /// Peers by public key; the secret is computed from `self_id` on demand.
        lazy_peers: StdVec<(u16, [u8; 32])>,
        consume_acks: StdVec<u32>,
        channels: StdVec<([u8; 1], [u8; 32])>,
        events: StdVec<Ev>,
        /// `accept_envelope` refuses this many calls, then applies the default.
        refuse_envelopes: usize,
        /// Every `accept_envelope` call: peer kind (`c`, `g`, `a`), contact id, envelope.
        envelope_calls: StdVec<(char, u16, Envelope)>,
        /// `accept_envelope` also takes envelopes other than V1.
        accept_v2: bool,
    }

    impl H {
        fn take(&mut self) -> StdVec<Ev> {
            core::mem::take(&mut self.events)
        }
        /// Events other than the per-flood bookkeeping ones.
        fn take_main(&mut self) -> StdVec<Ev> {
            self.take()
                .into_iter()
                .filter(|e| !matches!(e, Ev::FloodHeard | Ev::Forwarded | Ev::Dup))
                .collect()
        }
    }

    impl MeshHandler for H {
        fn filter_recv_flood(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> bool {
            self.filter
        }
        fn allow_packet_forward(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> bool {
            self.forward
        }
        fn initial_flood_jitter_ms(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> u32 {
            self.jitter
        }
        fn extra_ack_transmit_count(&self) -> u8 {
            self.extra_acks
        }
        fn lbt_refusal(&self) -> LbtRefusal {
            if self.requeue {
                LbtRefusal::Requeue
            } else {
                LbtRefusal::Drop
            }
        }
        fn forward_limits(&self, _pool: usize) -> ForwardLimits {
            self.limits
        }
        fn log_tx_fail(&mut self, p: &Packet, _len: usize) {
            self.failed.push(p.clone());
        }
        fn mac_fail_throttle(&self) -> bool {
            self.throttle
        }
        fn accept_envelope(&mut self, from: EnvelopePeer<'_>, env: Envelope) -> bool {
            let call = match from {
                EnvelopePeer::Contact(i) => ('c', i, env),
                EnvelopePeer::Channel(_) => ('g', 0, env),
                EnvelopePeer::Anon(_) => ('a', 0, env),
            };
            self.envelope_calls.push(call);
            if self.refuse_envelopes > 0 {
                self.refuse_envelopes -= 1;
                return false;
            }
            env == Envelope::V1 || self.accept_v2
        }
        fn on_flood_heard(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) {
            self.events.push(Ev::FloodHeard);
        }
        fn on_duplicate_heard(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) {
            self.events.push(Ev::Dup);
        }
        fn on_forward_queued(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) {
            self.events.push(Ev::Forwarded);
        }
        fn ms_until_maintenance(&self, _now: u32) -> Option<u32> {
            self.maint_in
        }
        fn on_maintenance(&mut self, _c: &mut MeshCtx<'_>) {
            self.events.push(Ev::Maint);
        }
        fn search_peers_by_hash(
            &mut self,
            _self_id: &LocalIdentity,
            hash: u8,
            out: &mut Vec<u16, MAX_SEARCH_RESULTS>,
        ) {
            for (hh, idx, _) in &self.peers {
                if *hh == hash {
                    let _ = out.push(*idx);
                }
            }
            for (idx, key) in &self.lazy_peers {
                if key[0] == hash {
                    let _ = out.push(*idx);
                }
            }
        }
        fn peer_shared_secret(&mut self, self_id: &LocalIdentity, idx: u16, out: &mut [u8; 32]) {
            if let Some(p) = self.peers.iter().find(|p| p.1 == idx) {
                out.copy_from_slice(&p.2);
            } else if let Some((_, key)) = self.lazy_peers.iter().find(|p| p.0 == idx)
                && let Some(ss) = self_id.shared_secret(key)
            {
                out.copy_from_slice(ss.as_bytes());
            }
        }
        fn search_channels_by_hash(
            &mut self,
            hash: u8,
            out: &mut Vec<GroupChannel, MAX_HASH_MATCHES>,
        ) {
            for (hh, secret) in &self.channels {
                if hh[0] == hash {
                    let _ = out.push(GroupChannel {
                        hash: *hh,
                        secret: *secret,
                    });
                }
            }
        }
        fn on_peer_data_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            ty: u8,
            sender: u16,
            _s: &[u8; 32],
            data: &[u8],
        ) {
            self.events.push(Ev::Peer {
                ty,
                sender,
                data: data.to_vec(),
            });
        }
        fn on_peer_path_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            sender: u16,
            _s: &[u8; 32],
            path: &[u8],
            path_len: u8,
            extra_type: u8,
            _extra: &[u8],
        ) -> bool {
            self.events.push(Ev::Path {
                sender,
                path: path.to_vec(),
                path_len,
                extra_type,
            });
            self.accept_path
        }
        fn on_advert_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            id: &Identity,
            ts: u32,
            app: &[u8],
        ) {
            self.events.push(Ev::Advert {
                id: id.pub_key,
                ts,
                app: app.to_vec(),
            });
        }
        fn on_anon_data_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            _s: &[u8; 32],
            sender: &Identity,
            data: &[u8],
        ) {
            self.events.push(Ev::Anon {
                sender: sender.pub_key,
                data: data.to_vec(),
            });
        }
        fn on_group_data_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            ty: u8,
            _ch: &GroupChannel,
            data: &[u8],
        ) {
            self.events.push(Ev::Group {
                ty,
                data: data.to_vec(),
            });
        }
        fn on_ack_recv(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet, ack: u32) -> bool {
            self.events.push(Ev::Ack(ack));
            self.consume_acks.contains(&ack)
        }
        fn on_trace_recv(
            &mut self,
            _c: &mut MeshCtx<'_>,
            _p: &Packet,
            tag: u32,
            auth: u32,
            flags: u8,
            snrs: &[u8],
            hashes: &[u8],
        ) {
            self.events.push(Ev::Trace {
                tag,
                auth,
                flags,
                snrs: snrs.to_vec(),
                hashes: hashes.to_vec(),
            });
        }
        fn on_control_data_recv(&mut self, _c: &mut MeshCtx<'_>, p: &Packet) {
            self.events.push(Ev::Control(
                p.payload[..usize::from(p.payload_len)].to_vec(),
            ));
        }
        fn on_raw_data_recv(&mut self, _c: &mut MeshCtx<'_>, p: &Packet) {
            self.events
                .push(Ev::Raw(p.payload[..usize::from(p.payload_len)].to_vec()));
        }
    }

    struct Node {
        clock: TestClock,
        rtc: TestRtc,
        rng: ScriptRng,
        mesh: Mesh<FakeRadio>,
        h: H,
    }

    impl Node {
        fn new(seed: u8) -> Self {
            let mut radio = FakeRadio::default();
            radio.score = 1.0; // no score-based RX delay
            Self {
                clock: TestClock::new(1000),
                rtc: TestRtc(1_700_000_000 + u32::from(seed)),
                rng: ScriptRng::default(),
                mesh: Mesh::new(radio, LocalIdentity::from_seed(&[seed; 32]), 1000),
                h: H::default(),
            }
        }
        fn id(&self) -> Identity {
            *self.mesh.self_id().identity()
        }
        fn hash(&self) -> u8 {
            self.id().pub_key[0]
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
            self.mesh.poll(&mut self.h, &mut env)
        }
        fn ctx<T>(&mut self, f: impl FnOnce(&mut H, &mut MeshCtx<'_>) -> T) -> T {
            let mut env = Env {
                ms: &self.clock,
                rtc: &mut self.rtc,
                rng: &mut self.rng,
            };
            self.mesh.with_ctx(&mut self.h, &mut env, f)
        }
        fn rx(&mut self, frame: &[u8]) {
            self.mesh.radio().push(frame);
            self.poll();
        }
        fn free(&mut self) -> usize {
            self.mesh.dispatcher().pool().free_count()
        }
        fn queued(&self) -> usize {
            self.mesh.dispatcher().pool().outbound_total()
        }
        /// Runs polls (completing each TX at once) until idle or `horizon_ms` passes.
        fn flush_tx(&mut self, horizon_ms: u32) -> StdVec<StdVec<u8>> {
            let end = self.now().wrapping_add(horizon_ms);
            for _ in 0..10_000 {
                let w = self.poll();
                if self.mesh.radio().active {
                    self.mesh.radio().completion = true;
                    continue;
                }
                match w {
                    Wake::Now => {}
                    Wake::At(t) if end.wrapping_sub(t) as i32 >= 0 => self.clock.set(t),
                    _ => return core::mem::take(&mut self.mesh.radio().sent),
                }
            }
            panic!("flush_tx did not settle");
        }
    }

    fn frame(header: u8, path_len: u8, path: &[u8], payload: &[u8]) -> StdVec<u8> {
        let mut f = vec![header, path_len];
        f.extend_from_slice(path);
        f.extend_from_slice(payload);
        f
    }

    fn hdr(ty: u8, route: u8) -> u8 {
        (ty << PH_TYPE_SHIFT) | route
    }

    /// Three nodes with distinct one-byte hashes.
    fn nodes() -> (Node, Node, Node) {
        let (a, b, c) = (Node::new(1), Node::new(2), Node::new(3));
        assert!(a.hash() != b.hash() && a.hash() != c.hash() && b.hash() != c.hash());
        (a, b, c)
    }

    /// A hop hash that is none of the given ones.
    fn other(not: &[u8]) -> u8 {
        (0u8..=255).find(|x| !not.contains(x)).unwrap()
    }

    fn secret(a: &Node, b: &Node) -> [u8; 32] {
        *a.mesh
            .self_id()
            .shared_secret(&b.id().pub_key)
            .unwrap()
            .as_bytes()
    }

    fn parse(f: &[u8]) -> Packet {
        let mut p = Packet::new();
        assert!(crate::dispatcher::try_parse_packet(&mut p, f));
        p
    }

    /// The reserve holds for role code that forwards before the first poll, and for one that
    /// changed since the last.
    #[test]
    fn send_forward_keeps_to_the_reserve_before_the_first_poll() {
        let (mut a, _, _) = nodes();
        a.h.limits.reserve = 31;
        let forward = |_: &mut H, ctx: &mut MeshCtx<'_>| {
            let h = ctx.create_raw_data(&[1]).unwrap();
            ctx.send_forward(h, 0, 0)
        };
        assert!(a.ctx(forward));
        assert!(!a.ctx(forward));
        assert_eq!((a.queued(), a.free()), (1, 31));
        assert_ne!(a.mesh.stats().err_flags & ERR_EVENT_FULL, 0);
        a.h.limits.reserve = 30;
        assert!(a.ctx(forward));
        assert!(!a.ctx(forward));
        // Without a limit, as before.
        a.h.limits.reserve = 0;
        assert!(a.ctx(forward));
    }

    #[test]
    fn flood_forward_appends_hash_and_dedups() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        let payload = [0x55, 0x66, 1, 2, 3, 4, 5];
        let f = frame(
            hdr(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_FLOOD),
            1,
            &[x],
            &payload,
        );
        a.rx(&f);
        assert_eq!(a.queued(), 1);
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(2));
        let sent = a.flush_tx(1000);
        assert_eq!(sent, vec![frame(0x09, 2, &[x, a.hash()], &payload)]);
        assert_eq!(a.h.take(), vec![Ev::FloodHeard, Ev::Forwarded]);
        // the same packet again, and our own retransmission heard back
        a.rx(&f);
        a.rx(&sent[0]);
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(
            a.h.take(),
            vec![Ev::FloodHeard, Ev::Dup, Ev::FloodHeard, Ev::Dup]
        );
        assert_eq!(a.mesh.tables().num_flood_dups(), 2);
        assert_eq!(a.free(), 32);
        assert_eq!(a.mesh.stats().sent_flood, 1);
        assert_eq!(a.mesh.stats().recv_flood, 3);
    }

    #[test]
    fn flood_not_forwarded_by_default_or_when_filtered() {
        let (mut a, _, _) = nodes();
        let f = frame(0x09, 0, &[], &[0x55, 0x66, 1, 2, 3]);
        a.rx(&f);
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.h.take(), vec![Ev::FloodHeard]);
        a.h.forward = true;
        a.h.filter = true;
        a.rx(&frame(0x09, 0, &[], &[0x55, 0x66, 9, 9, 9]));
        assert!(a.flush_tx(1000).is_empty());
        assert!(a.h.take().is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn flood_at_63_hops_is_not_forwarded() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let path = [other(&[a.hash()]); 63];
        a.rx(&frame(0x09, 63, &path, &[0x55, 0x66, 1, 2, 3]));
        assert!(a.flush_tx(1000).is_empty());
        // 62 hops still forwards, to 63
        a.rx(&frame(0x09, 62, &path[..62], &[0x55, 0x66, 1, 2, 4]));
        let sent = a.flush_tx(1000);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][1], 63);
    }

    #[test]
    fn direct_forward_strips_self_and_only_when_next_hop() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        let payload = [0x55, 0x66, 1, 2, 3];
        let h = hdr(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_DIRECT);
        a.rx(&frame(h, 2, &[a.hash(), x], &payload));
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(0));
        assert_eq!(a.flush_tx(1000), vec![frame(h, 1, &[x], &payload)]);
        a.rx(&frame(h, 2, &[a.hash(), x], &payload)); // duplicate
        a.rx(&frame(h, 2, &[x, a.hash()], &[0x55, 0x66, 7])); // not the next hop
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.mesh.tables().num_direct_dups(), 1);
        // two-byte hashes: 0x41 -> 0x40 keeps the width
        let id = a.id().pub_key;
        a.rx(&frame(h, 0x41, &id[..2], &[0x55, 0x66, 8]));
        assert_eq!(
            a.flush_tx(1000),
            vec![frame(h, 0x40, &[], &[0x55, 0x66, 8])]
        );
        // ... and a two-byte flood gains a two-byte hash
        let pl = [0x55, 0x66, 9, 9, 9];
        a.rx(&frame(0x09, 0x40, &[], &pl));
        assert_eq!(a.flush_tx(1000), vec![frame(0x09, 0x41, &id[..2], &pl)]);
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn flooded_ack_and_path_forward_at_priority_zero() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        // ZephCore 1.19.0: a re-flooded ACK or PATH jumps the queue whatever its hop count.
        let ack = [1, 2, 3, 4];
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD),
            2,
            &[x, x],
            &ack,
        ));
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(0));
        a.flush_tx(1000);
        let path = [0x55, 0x66, 1, 2, 3, 4, 5, 6];
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_PATH, ROUTE_TYPE_FLOOD),
            2,
            &[x, x],
            &path,
        ));
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(0));
        a.flush_tx(1000);
        // other flooded types keep priority hop count + 1
        let txt = [0x55, 0x66, 1, 2, 3, 4, 5];
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_FLOOD),
            2,
            &[x, x],
            &txt,
        ));
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(3));
        a.flush_tx(1000);
        assert_eq!(a.free(), 32);
    }

    /// A TRACE payload (hash size 1) whose hash list is `list`.
    fn trace_payload(list: &[u8]) -> StdVec<u8> {
        let mut payload = StdVec::new();
        payload.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        payload.extend_from_slice(&0x5566_7788u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(list);
        payload
    }

    #[test]
    fn trace_visit_cap_counts_whole_list() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        let me = a.hash();
        let h = hdr(PAYLOAD_TYPE_TRACE, ROUTE_TYPE_DIRECT);
        // four visits (one past, ours now, two ahead): still forwarded
        let ok = trace_payload(&[me, x, me, x, me, me, x]);
        a.rx(&frame(h, 0, &[], &ok));
        assert_eq!(a.queued(), 1);
        a.flush_tx(1000);
        // five visits anywhere in the list: not forwarded
        let bad = trace_payload(&[me, x, me, x, me, me, x, me]);
        a.rx(&frame(h, 0, &[], &bad));
        assert_eq!(a.queued(), 0);
        // the count includes entries already passed
        a.rx(&frame(h, 4, &[1, 2, 3, 4], &bad));
        assert_eq!(a.queued(), 0);
        // a trace that has ended is still reported, not capped
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn trace_forwards_with_snr_and_reports_at_end() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        let h = hdr(PAYLOAD_TYPE_TRACE, ROUTE_TYPE_DIRECT);
        let mut payload = StdVec::new();
        payload.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        payload.extend_from_slice(&0x5566_7788u32.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&[a.hash(), x]);
        a.rx(&frame(h, 0, &[], &payload));
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(5));
        assert_eq!(a.flush_tx(1000), vec![frame(h, 1, &[0xF7], &payload)]); // SNR -9
        // not our turn (offset 1 -> x)
        a.rx(&frame(h, 1, &[0x10], &payload));
        assert!(a.flush_tx(1000).is_empty());
        // end of path: reported, not forwarded
        a.rx(&frame(h, 2, &[0x10, 0x20], &payload));
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(
            a.h.take(),
            vec![Ev::Trace {
                tag: 0x1122_3344,
                auth: 0x5566_7788,
                flags: 0,
                snrs: vec![0x10, 0x20],
                hashes: vec![a.hash(), x],
            }]
        );
        // two-byte hashes (flags & 3 == 1)
        let id = a.id().pub_key;
        let mut p2 = payload[..8].to_vec();
        p2.push(1);
        p2.extend_from_slice(&[id[0], id[1], x, x]);
        a.rx(&frame(h, 0, &[], &p2));
        assert_eq!(a.flush_tx(1000).len(), 1);
        a.rx(&frame(h, 1, &[0x10], &p2));
        assert!(a.flush_tx(1000).is_empty());
        // malformed: header shorter than 9, and an 8-byte hash past the payload
        a.rx(&frame(h, 0, &[], &payload[..8]));
        let mut p3 = payload[..8].to_vec();
        p3.push(3);
        p3.extend_from_slice(&id[..3]);
        a.rx(&frame(h, 0, &[], &p3));
        assert!(a.flush_tx(1000).is_empty());
        assert!(a.h.take().is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn acks_flood_direct_extra_and_multipart() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let x = other(&[a.hash()]);
        let ack = 0xDEAD_BEEFu32.to_le_bytes();
        let fh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD);
        a.rx(&frame(fh, 0, &[], &ack));
        a.rx(&frame(fh, 0, &[], &ack));
        a.rx(&frame(fh, 0, &[], &ack[..3])); // incomplete
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0xDEAD_BEEF)]);
        assert_eq!(a.flush_tx(1000), vec![frame(fh, 1, &[a.hash()], &ack)]);

        // direct ACK through us with two extra multipart ACKs
        a.h.extra_acks = 2;
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        let ack2 = 0x0102_0304u32.to_le_bytes();
        let t0 = a.now();
        a.rx(&frame(dh, 2, &[a.hash(), x], &ack2));
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0x0102_0304)]); // "early received"
        let pool = a.mesh.dispatcher().pool();
        assert_eq!(pool.outbound_total(), 3);
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        let mut want = StdVec::new();
        for (i, rem) in [2u8, 1].into_iter().enumerate() {
            let p = pool.outbound_packet(i).unwrap();
            assert_eq!(p.header, mph);
            assert_eq!(p.payload[..5], [(rem << 4) | PAYLOAD_TYPE_ACK, 4, 3, 2, 1]);
            assert_eq!(pool.outbound_schedule(i), Some(t0 + 300 * i as u32));
            want.push(frame(mph, 1, &[x], &p.payload[..5]));
        }
        assert_eq!(pool.outbound_schedule(2), Some(t0 + 600));
        want.push(frame(dh, 1, &[x], &ack2));
        assert_eq!(a.flush_tx(1000), want);
        a.rx(&frame(dh, 2, &[a.hash(), x], &ack2)); // seen: not forwarded again
        assert!(a.flush_tx(1000).is_empty());
        a.h.take();

        // multipart ACK heard zero-hop
        a.h.extra_acks = 0;
        let mp = [(1 << 4) | PAYLOAD_TYPE_ACK, 9, 8, 7, 6];
        a.rx(&frame(mph, 0, &[], &mp));
        a.rx(&frame(mph, 0, &[], &mp));
        a.rx(&frame(mph, 0, &[], &mp[..4])); // too short
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0x0607_0809)]);
        // multipart ACK routed through us: becomes a plain ACK after (remaining + 1) * 300
        let t1 = a.now();
        let mp2 = [(1 << 4) | PAYLOAD_TYPE_ACK, 1, 1, 1, 1];
        a.rx(&frame(mph, 2, &[a.hash(), x], &mp2));
        assert_eq!(
            a.mesh.dispatcher().pool().outbound_schedule(0),
            Some(t1 + 600)
        );
        assert_eq!(a.flush_tx(1000), vec![frame(dh, 1, &[x], &[1, 1, 1, 1])]);
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn multipart_inner_is_an_ack_with_the_other_header_bits_kept() {
        let mut p = Packet::new();
        let ver = PAYLOAD_VER_2 << PH_VER_SHIFT;
        p.header = ver | hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_TRANSPORT_DIRECT);
        p.payload_len = 5;
        let inner = multipart_inner(&p);
        assert_eq!(
            inner.header,
            ver | hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_TRANSPORT_DIRECT)
        );
    }

    #[test]
    fn a_multipart_ack_and_its_plain_ack_are_one_packet() {
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        let ack = [4, 3, 2, 1];
        let mp = [PAYLOAD_TYPE_ACK, 4, 3, 2, 1];

        // Routed through this node: whichever comes first is repeated, the other is not.
        for multi_first in [true, false] {
            let (mut a, _, _) = nodes();
            a.h.forward = true;
            let x = other(&[a.hash()]);
            let path = [a.hash(), x];
            let mut frames = [frame(mph, 2, &path, &mp), frame(dh, 2, &path, &ack)];
            if !multi_first {
                frames.reverse();
            }
            a.rx(&frames[0]);
            assert_eq!(a.flush_tx(1000), vec![frame(dh, 1, &[x], &ack)]);
            a.rx(&frames[1]);
            assert!(
                a.flush_tx(1000).is_empty(),
                "multipart first: {multi_first}"
            );
            assert_eq!(a.free(), 32);
        }

        // Heard zero-hop: reported once.
        let (mut a, _, _) = nodes();
        a.rx(&frame(mph, 0, &[], &mp));
        a.rx(&frame(dh, 0, &[], &ack));
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0x0102_0304)]);

        // A multipart ACK refused for want of a slot does not count against the plain one.
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.h.limits.reserve = 32;
        let x = other(&[a.hash()]);
        a.rx(&frame(mph, 2, &[a.hash(), x], &mp));
        assert!(a.flush_tx(1000).is_empty());
        a.h.limits.reserve = 8;
        a.rx(&frame(dh, 2, &[a.hash(), x], &ack));
        assert_eq!(a.flush_tx(1000), vec![frame(dh, 1, &[x], &ack)]);
    }

    /// The relay sequence on air: the sender's multipart ACK, then the plain ACK 300 ms later,
    /// while this node's own copies are still queued. One set of copies goes out.
    #[test]
    fn a_plain_ack_after_its_multipart_adds_nothing_to_the_queued_copies() {
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        let ack = [4, 3, 2, 1];
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.h.extra_acks = 1;
        let x = other(&[a.hash()]);
        let path = [a.hash(), x];
        let start = a.now();
        a.rx(&frame(
            mph,
            2,
            &path,
            &[(1 << 4) | PAYLOAD_TYPE_ACK, 4, 3, 2, 1],
        ));
        assert_eq!(a.queued(), 2);
        a.clock.set(start + ACK_SPACING_MS);
        a.rx(&frame(dh, 2, &path, &ack));
        assert_eq!(a.queued(), 2);
        assert_eq!(
            a.flush_tx(2000),
            vec![
                frame(mph, 1, &[x], &[(1 << 4) | PAYLOAD_TYPE_ACK, 4, 3, 2, 1]),
                frame(dh, 1, &[x], &ack),
            ]
        );
        assert_eq!(a.free(), 32);
    }

    /// As ZephCore 1.19.2: a multipart ACK heard by flood marks the ACK seen, so the plain
    /// flood ACK that follows is neither reported again nor repeated.
    #[test]
    fn a_plain_flood_ack_after_a_flood_multipart_is_not_repeated() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &[PAYLOAD_TYPE_ACK, 4, 3, 2, 1],
        ));
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &[4, 3, 2, 1],
        ));
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0x0102_0304)]);
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.free(), 32);
    }

    /// A full pool under unlimited forward room: an ACK of which no copy could be queued is not
    /// left marked seen. One that got a copy out is.
    #[test]
    fn an_ack_that_met_a_full_pool_does_not_block_the_next_copy() {
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        let ack = [4, 3, 2, 1];
        let mp = [PAYLOAD_TYPE_ACK, 4, 3, 2, 1];
        // Own packets waiting (the received one takes one more slot), the first frame, whether
        // the plain ACK that follows it is forwarded.
        for (waiting, first, forwarded) in [
            (31, mph, true),
            (31, dh, true),
            (30, mph, false), // one extra copy got out
        ] {
            let (mut a, _, _) = nodes();
            a.h.forward = true;
            a.h.extra_acks = 1;
            a.poll();
            a.ctx(|_, c| {
                for i in 0..waiting {
                    let p = c.create_control_data(&[0x80, i]).unwrap();
                    c.send_zero_hop(p, None, 60_000);
                }
            });
            let x = other(&[a.hash()]);
            let path = [a.hash(), x];
            let body: &[u8] = if first == mph { &mp } else { &ack };
            a.rx(&frame(first, 2, &path, body));
            assert_eq!(
                a.flush_tx(1000).len(),
                usize::from(!forwarded),
                "{waiting} {first:#x}"
            );
            a.ctx(|_, c| assert!(c.remove_outbound(0)));
            a.h.extra_acks = 0;
            a.rx(&frame(dh, 2, &path, &ack));
            let want = if forwarded {
                vec![frame(dh, 1, &[x], &ack)]
            } else {
                vec![]
            };
            assert_eq!(a.flush_tx(1000), want, "{waiting} {first:#x}");
        }
    }

    /// Every envelope this build can seal.
    const ENVELOPES: &[Envelope] = &[
        Envelope::V1,
        #[cfg(feature = "crypto-v2")]
        Envelope::V2Siv,
    ];

    /// A reply at the limit can be sealed under every envelope, and the limit is the most: one
    /// byte more is refused by the envelope that takes the least. Every hash size and path length
    /// a request can have.
    #[test]
    fn max_reply_len_is_the_most_a_reply_can_carry() {
        // The V2 envelope takes two datagram bytes less.
        let direct = if ENVELOPES.len() > 1 {
            MAX_DATAGRAM_DATA - 2
        } else {
            MAX_DATAGRAM_DATA
        };
        let (mut a, b, _) = nodes();
        let s = secret(&a, &b);
        let b_id = b.id();
        let data = [0x5A; MAX_PACKET_PAYLOAD];
        let path = [0x11; MAX_PATH_SIZE];
        for hs in 1..=3u8 {
            for n in 0..=PATH_COUNT_MASK {
                let path_len = ((hs - 1) << PATH_SIZE_SHIFT) | n;
                if !Packet::is_valid_path_len(path_len) {
                    continue;
                }
                let mut req = Packet::new();
                req.path_len = path_len;
                for route in [ROUTE_TYPE_FLOOD, ROUTE_TYPE_TRANSPORT_FLOOD] {
                    req.header = hdr(PAYLOAD_TYPE_REQ, route);
                    let max = max_reply_len(&req);
                    assert_eq!(max, 161 - usize::from(n) * usize::from(hs));
                    for &env in ENVELOPES {
                        for (len, fits) in [(max, true), (max + 1, false)] {
                            let made = a.ctx(|_, c| {
                                c.create_path_return(
                                    &b_id.pub_key,
                                    &s,
                                    &path,
                                    path_len,
                                    PAYLOAD_TYPE_RESPONSE,
                                    &data[..len],
                                    env,
                                )
                                .map(|h| c.release(h))
                            });
                            assert_eq!(
                                made.is_some(),
                                fits,
                                "{env:?}, hash size {hs}, {n} hops, {len}"
                            );
                        }
                    }
                }
                for route in [ROUTE_TYPE_DIRECT, ROUTE_TYPE_TRANSPORT_DIRECT] {
                    req.header = hdr(PAYLOAD_TYPE_REQ, route);
                    assert_eq!(max_reply_len(&req), direct);
                }
            }
        }
        let mut seals = |len: usize, env| {
            a.ctx(|_, c| {
                c.create_datagram(PAYLOAD_TYPE_RESPONSE, &b_id, &s, &data[..len], env)
                    .map(|h| c.release(h))
            })
            .is_some()
        };
        for &env in ENVELOPES {
            assert!(seals(direct, env), "{env:?}");
        }
        // The last of the envelopes is the one that takes the least.
        assert!(!seals(direct + 1, ENVELOPES[ENVELOPES.len() - 1]));
        assert!(seals(MAX_DATAGRAM_DATA, Envelope::V1));
        assert!(!seals(MAX_DATAGRAM_DATA + 1, Envelope::V1));
        // A path length no packet can carry leaves no room instead of underflowing.
        let mut bad = Packet::new();
        bad.header = hdr(PAYLOAD_TYPE_REQ, ROUTE_TYPE_FLOOD);
        bad.path_len = u8::MAX;
        assert_eq!(max_reply_len(&bad), 0);
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn peer_datagram_decrypts_and_is_not_forwarded() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        assert_eq!(s, secret(&b, &a));
        let a_id = a.id();
        b.ctx(|_, c| {
            let h = c
                .create_datagram(PAYLOAD_TYPE_TXT_MSG, &a_id, &s, b"hello", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let sent = b.flush_tx(1000);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][2..4], [a.hash(), b.hash()]);

        a.h.forward = true;
        a.h.peers = vec![(b.hash(), 7, [0x99; 32]), (b.hash(), 9, s)];
        a.rx(&sent[0]);
        let ev = a.h.take_main();
        let Ev::Peer { ty, sender, data } = &ev[0] else {
            panic!("{ev:?}")
        };
        assert_eq!((*ty, *sender), (PAYLOAD_TYPE_TXT_MSG, 9));
        assert_eq!(&data[..5], b"hello");
        assert_eq!(data.len(), 16);
        assert!(a.flush_tx(1000).is_empty()); // for us: do not retransmit

        // undecryptable (no matching secret): forwarded as any other flood
        a.h.peers = vec![(b.hash(), 7, [0x99; 32])];
        let c_id = b.id();
        b.ctx(|_, c| {
            let h = c
                .create_datagram(PAYLOAD_TYPE_REQ, &a_id, &s, b"second", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let sent = b.flush_tx(1000);
        a.rx(&sent[0]);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.flush_tx(1000).len(), 1);
        // incomplete: dest + src + MAC only
        a.rx(&frame(0x09, 0, &[], &[a.hash(), c_id.pub_key[0], 1, 2]));
        assert!(a.h.take_main().is_empty());
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn peer_lookup_gets_self_id_and_up_to_24_matches() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        let a_id = a.id();
        b.ctx(|_, c| {
            let h = c
                .create_datagram(PAYLOAD_TYPE_TXT_MSG, &a_id, &s, b"lazy", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        // 23 wrong candidates first; the 24th is computed from self_id on demand
        a.h.peers = (0..23).map(|i| (b.hash(), i, [0x99; 32])).collect();
        a.h.lazy_peers = vec![(23, b.id().pub_key)];
        a.rx(&f);
        assert!(matches!(
            &a.h.take_main()[..],
            [Ev::Peer { sender: 23, .. }]
        ));
        // a 25th match is beyond MAX_SEARCH_RESULTS and never tried
        b.ctx(|_, c| {
            let h = c
                .create_datagram(PAYLOAD_TYPE_TXT_MSG, &a_id, &s, b"again", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        a.h.peers = (0..24).map(|i| (b.hash(), i, [0x99; 32])).collect();
        a.rx(&f);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.free(), 32);
    }

    /// Everything the mesh repeats for others is queued as a forward, the ACKs it rebuilds
    /// included; what this node sends is not.
    #[test]
    fn repeated_packets_are_queued_as_forwards_and_own_ones_are_not() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.h.extra_acks = 1;
        let x = other(&[a.hash()]);
        let ack = 0x0102_0304u32.to_le_bytes();
        // A direct ACK (two packets out), a multipart ACK (two more), and a flood.
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        a.rx(&frame(dh, 2, &[a.hash(), x], &ack));
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        a.rx(&frame(
            mph,
            2,
            &[a.hash(), x],
            &[PAYLOAD_TYPE_ACK, 9, 9, 9, 9],
        ));
        let fh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD);
        a.rx(&frame(fh, 0, &[], &[7, 7, 7, 7]));
        // The first packet is on the air: each of the others is still queued.
        let forwards = a.mesh.dispatcher().pool().outbound_total();
        assert!(forwards >= 4, "{forwards}");
        a.ctx(|_, c| {
            let p = c.create_control_data(&[0x80]).unwrap();
            c.send_zero_hop(p, None, 0);
            let p = c.create_ack(5).unwrap();
            c.send_flood(p, None, 0, 1);
        });
        let pool = a.mesh.dispatcher().pool();
        assert_eq!(pool.outbound_total(), forwards + 2);
        for i in 0..pool.outbound_total() {
            assert_eq!(pool.outbound_is_forward(i), i < forwards, "packet {i}");
        }
    }

    /// With too few slots for the ACK and its extra copies, the ACK itself is what goes out. What
    /// does not is reported, and sets the pool-full error bit.
    #[test]
    fn the_plain_ack_gets_the_last_forward_slot() {
        let dh = hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT);
        let mph = hdr(PAYLOAD_TYPE_MULTIPART, ROUTE_TYPE_DIRECT);
        for (reserve, sent, failed) in [
            (0, vec![mph, mph, dh], 0),
            (29, vec![mph, mph, dh], 0),
            (30, vec![mph, dh], 1),
            (31, vec![dh], 2),
            (32, vec![], 3),
        ] {
            let (mut a, _, _) = nodes();
            a.h.forward = true;
            a.h.extra_acks = 2;
            a.h.limits.reserve = reserve;
            let x = other(&[a.hash()]);
            a.rx(&frame(dh, 2, &[a.hash(), x], &[4, 3, 2, 1]));
            assert_eq!(a.h.failed.len(), failed, "reserve {reserve}");
            let full = a.mesh.dispatcher().err_flags() & ERR_EVENT_FULL != 0;
            assert_eq!(full, failed != 0, "reserve {reserve}");
            let out: StdVec<u8> = a.flush_tx(2000).iter().map(|f| f[0]).collect();
            assert_eq!(out, sent, "reserve {reserve}");
            assert_eq!(a.free(), 32);
        }

        // The same if this node's own packets have taken the slots the reserve leaves.
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.h.extra_acks = 1;
        a.h.limits.reserve = 8;
        a.poll();
        a.ctx(|_, c| {
            for i in 0..30 {
                let p = c.create_control_data(&[0x80, i]).unwrap();
                c.send_zero_hop(p, None, 60_000);
            }
        });
        let x = other(&[a.hash()]);
        a.rx(&frame(dh, 2, &[a.hash(), x], &[4, 3, 2, 1]));
        assert_eq!(a.h.failed.len(), 1);
        assert_eq!(a.flush_tx(1000), vec![frame(dh, 1, &[x], &[4, 3, 2, 1])]);
    }

    /// A packet not repeated for want of a slot is repeated when a copy is heard after there is
    /// one again, as after a full pool. One this node has read itself is not read twice.
    #[test]
    fn a_copy_of_a_refused_forward_is_forwarded_once_there_is_room() {
        let (mut a, _, _) = nodes();
        let x = other(&[a.hash()]);
        let body = [0x55, 0x66, 1, 2, 3, 4, 5];
        let mut ch = vec![0x77];
        let mut ct = [0u8; 64];
        let n = encrypt_then_mac(&[7; 32], &mut ct, b"hello");
        ch.extend_from_slice(&ct[..n]);
        let trace = [1, 0, 0, 0, 0, 0, 0, 0, 0, a.hash(), x];
        let flood = |ty, body: &[u8]| frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], body);
        let direct = |ty, body: &[u8]| frame(hdr(ty, ROUTE_TYPE_DIRECT), 2, &[a.hash(), x], body);
        // Frame, whether a later copy is repeated.
        let cases = [
            (flood(PAYLOAD_TYPE_TXT_MSG, &body), true),
            (flood(PAYLOAD_TYPE_GRP_TXT, &body), true),
            (flood(PAYLOAD_TYPE_GRP_TXT, &ch), false),
            (flood(PAYLOAD_TYPE_ACK, &[4, 3, 2, 1]), true),
            (direct(PAYLOAD_TYPE_TXT_MSG, &body[..6]), true),
            (direct(PAYLOAD_TYPE_ACK, &[4, 3, 2, 2]), true),
            (direct(PAYLOAD_TYPE_MULTIPART, &[3, 4, 3, 2, 3]), true),
            (
                frame(hdr(PAYLOAD_TYPE_TRACE, ROUTE_TYPE_DIRECT), 0, &[], &trace),
                true,
            ),
        ];
        a.h.forward = true;
        a.h.channels = vec![([0x77], [7; 32])];
        for (i, (f, again)) in cases.iter().enumerate() {
            a.h.take();
            a.h.failed.clear();
            a.h.limits.reserve = 32;
            a.rx(f);
            assert!(a.flush_tx(1000).is_empty(), "case {i}");
            assert_eq!(a.h.failed.len(), 1, "case {i}");
            assert!(!a.h.take().contains(&Ev::Forwarded), "case {i}");
            a.h.limits.reserve = 8;
            a.rx(f);
            assert_eq!(a.flush_tx(3000).len(), usize::from(*again), "case {i}");
            a.rx(f);
            assert!(a.flush_tx(3000).is_empty(), "case {i}: only once");
            if !again {
                assert!(
                    a.h.take_main().is_empty(),
                    "case {i}: read by this node once, the first time"
                );
            }
        }
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn consumed_ack_is_marked_and_not_forwarded() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        a.h.consume_acks = vec![0xC0FF_EE00];
        let x = other(&[a.hash()]);
        let mine = 0xC0FF_EE00u32.to_le_bytes();
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &mine,
        ));
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0xC0FF_EE00)]);
        assert!(
            a.flush_tx(1000).is_empty(),
            "flood ACK for us is not forwarded"
        );
        // direct ACK with us as next hop: consumed, released, no ACK retransmission
        a.h.extra_acks = 1;
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_DIRECT),
            2,
            &[a.hash(), x],
            &mine,
        ));
        assert_eq!(a.h.take_main(), vec![Ev::Ack(0xC0FF_EE00)]);
        assert!(a.flush_tx(1000).is_empty());
        // someone else's ACK still flows
        let theirs = 7u32.to_le_bytes();
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &theirs,
        ));
        assert_eq!(a.flush_tx(1000).len(), 1);
        assert_eq!(a.free(), 32);
    }

    /// The reciprocal path return is due at once under ZephCore's policy (upstream: 500 ms).
    #[test]
    fn path_return_has_no_delay_under_the_requeue_policy() {
        for (requeue, delay) in [(false, PATH_RETURN_DELAY_MS), (true, 0)] {
            let (mut a, mut b, _) = nodes();
            let s = secret(&a, &b);
            let a_hash = a.hash();
            b.ctx(|_, c| {
                let h = c
                    .create_path_return(&[a_hash], &s, &[0x11], 1, 0, &[], Envelope::V1)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            let f = b.flush_tx(1000).remove(0);
            a.h.peers = vec![(b.hash(), 3, s)];
            a.h.accept_path = true;
            a.h.requeue = requeue;
            a.mesh.radio().accept = false; // keeps it in the queue
            let due = a.now() + delay;
            a.rx(&f);
            let pool = a.mesh.dispatcher().pool();
            assert_eq!(pool.outbound_schedule(0), Some(due));
        }
    }

    /// An ACK and the reply queued after it, both without a delay, leave in that order: with a
    /// clear channel, when the ACK is refused, and when its transmit fails.
    #[test]
    fn ack_leaves_before_the_reply_queued_after_it() {
        for flood in [false, true] {
            for (refused, failed) in [(false, false), (true, false), (false, true), (true, true)] {
                let (mut a, _, _) = nodes();
                a.h.requeue = true;
                a.mesh.radio().accept = !refused;
                a.mesh.radio().fail_next = failed;
                a.ctx(|_, c| {
                    let ack = c.create_ack(7).unwrap();
                    let reply = c.obtain_new_packet().unwrap();
                    let p = c.packet_mut(&reply);
                    p.header = PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT;
                    p.payload_len = 20;
                    if flood {
                        c.send_flood(ack, None, crate::chat::TXT_ACK_DELAY_MS, 1);
                        c.send_flood(reply, None, crate::chat::CLI_REPLY_DELAY_MS, 1);
                    } else {
                        c.send_direct(ack, &[1], 1, crate::chat::TXT_ACK_DELAY_MS);
                        c.send_direct(reply, &[1], 1, crate::chat::CLI_REPLY_DELAY_MS);
                    }
                });
                a.poll();
                a.mesh.radio().accept = true;
                let types: StdVec<u8> = a
                    .flush_tx(2000)
                    .iter()
                    .map(|f| parse(f).payload_type())
                    .collect();
                assert_eq!(
                    types,
                    [PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_TXT_MSG],
                    "flood {flood}, refused {refused}, failed {failed}"
                );
                assert_eq!(a.free(), 32);
            }
        }
    }

    #[test]
    fn path_return_sends_reciprocal_path_directly() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        let (x, y) = (
            other(&[a.hash(), b.hash()]),
            other(&[a.hash(), b.hash(), 0]),
        );
        let a_hash = a.hash();
        b.ctx(|_, c| {
            let h = c
                .create_path_return(&[a_hash], &s, &[0x11, 0x22], 2, 0, &[], Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let mut f = b.flush_tx(1000).remove(0);
        // it travelled two hops: x, y
        f[1] = 2;
        f.splice(2..2, [x, y]);
        a.h.peers = vec![(b.hash(), 3, s)];
        a.h.accept_path = true;
        let t0 = a.now();
        a.rx(&f);
        assert_eq!(
            a.h.take_main(),
            vec![Ev::Path {
                sender: 3,
                path: vec![0x11, 0x22],
                path_len: 2,
                extra_type: 0x0F,
            }]
        );
        let pool = a.mesh.dispatcher().pool();
        assert_eq!(pool.outbound_total(), 1);
        assert_eq!(pool.outbound_priority(0), Some(1));
        assert_eq!(pool.outbound_schedule(0), Some(t0 + PATH_RETURN_DELAY_MS));
        let sent = a.flush_tx(1000);
        let p = parse(&sent[0]);
        assert_eq!(p.header, hdr(PAYLOAD_TYPE_PATH, ROUTE_TYPE_DIRECT));
        assert_eq!(&p.path[..2], &[0x11, 0x22]);
        assert_eq!(p.payload[..2], [b.hash(), a.hash()]);
        let mut data = [0u8; MAX_PACKET_PAYLOAD];
        let n = mac_then_decrypt(&s, &mut data, &p.payload[2..usize::from(p.payload_len)]).unwrap();
        assert_eq!(n, 16);
        assert_eq!(data[..4], [2, x, y, 0xFF]);

        // not accepted: no reply; the original is for us, so not forwarded either
        a.h.accept_path = false;
        a.h.forward = true;
        b.ctx(|_, c| {
            let h = c
                .create_path_return(
                    &[a_hash],
                    &s,
                    &[0x33],
                    1,
                    PAYLOAD_TYPE_ACK,
                    b"xy",
                    Envelope::V1,
                )
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        a.rx(&f);
        assert!(matches!(
            a.h.take_main()[..],
            [Ev::Path {
                extra_type: PAYLOAD_TYPE_ACK,
                ..
            }]
        ));
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn path_with_bad_or_truncated_inner_path_is_rejected_and_routed() {
        let (mut a, b, _) = nodes();
        let s = secret(&a, &b);
        a.h.peers = vec![(b.hash(), 3, s)];
        a.h.forward = true;
        for inner in [&[0xC0u8, 0xFF, 1, 2, 3][..], &[20, 1, 2, 3]] {
            let mut payload = vec![a.hash(), b.hash()];
            let mut enc = [0u8; 64];
            let n = encrypt_then_mac(&s, &mut enc, inner);
            payload.extend_from_slice(&enc[..n]);
            a.rx(&frame(
                hdr(PAYLOAD_TYPE_PATH, ROUTE_TYPE_FLOOD),
                0,
                &[],
                &payload,
            ));
            assert!(a.h.take_main().is_empty());
            assert_eq!(a.flush_tx(1000).len(), 1, "not ours after all: forwarded");
        }
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn path_extra_type_must_be_response_ack_or_filler() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        let a_hash = a.hash();
        a.h.peers = vec![(b.hash(), 3, s)];
        a.h.forward = true;
        for (extra, ok) in [
            (PAYLOAD_TYPE_RESPONSE, true),
            (PAYLOAD_TYPE_ACK, true),
            (PAYLOAD_TYPE_TXT_MSG, false),
            (PAYLOAD_TYPE_REQ, false),
            // The upper bits are not masked off: 0x13 is no RESPONSE.
            (0x10 | PAYLOAD_TYPE_RESPONSE, false),
        ] {
            b.ctx(|_, c| {
                let h = c
                    .create_path_return(&[a_hash], &s, &[0x33], 1, extra, b"xy", Envelope::V1)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            let f = b.flush_tx(1000).remove(0);
            a.rx(&f);
            let ev = a.h.take_main();
            if ok {
                assert!(matches!(ev[..], [Ev::Path { .. }]), "{extra:#x}: {ev:?}");
                assert!(a.flush_tx(1000).is_empty(), "ours: not forwarded");
            } else {
                assert!(ev.is_empty(), "{extra:#x}: {ev:?}");
                assert_eq!(a.flush_tx(1000).len(), 1, "not ours after all: forwarded");
            }
        }
        // The filler path return (no extra) is accepted: see the reciprocal path test.
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn failed_datagrams_spend_the_source_hash_budget() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        let a_id = a.id();
        let send = |b: &mut Node, text: &[u8]| {
            b.ctx(|_, c| {
                let h = c
                    .create_datagram(PAYLOAD_TYPE_TXT_MSG, &a_id, &s, text, Envelope::V1)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            b.flush_tx(1000).remove(0)
        };
        // A peer with that hash but the wrong secret: every datagram fails its MAC.
        a.h.peers = vec![(b.hash(), 7, [0x99; 32])];
        // Off by default (upstream, the companion): failures never block.
        for n in 0..2 * MacFailThrottle::BUDGET {
            let f = send(&mut b, &[b'k' + n]);
            a.rx(&f);
        }
        a.h.peers = vec![(b.hash(), 9, s)];
        let f = send(&mut b, b"open");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Peer { sender: 9, .. }]));
        assert_eq!(a.mesh.mac_throttled(), 0);
        a.h.throttle = true;
        // A good MAC on a PATH refused for its content is no MAC failure.
        let a_hash = a.hash();
        for _ in 0..2 * MacFailThrottle::BUDGET {
            b.ctx(|_, c| {
                let h = c
                    .create_path_return(
                        &[a_hash],
                        &s,
                        &[0x33],
                        1,
                        PAYLOAD_TYPE_TXT_MSG,
                        b"x",
                        Envelope::V1,
                    )
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            let f = b.flush_tx(1000).remove(0);
            a.rx(&f);
        }
        let f = send(&mut b, b"still open");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Peer { sender: 9, .. }]));
        a.h.peers = vec![(b.hash(), 7, [0x99; 32])];
        for n in 0..MacFailThrottle::BUDGET {
            let f = send(&mut b, &[b'a' + n]);
            a.rx(&f);
            assert!(a.h.take_main().is_empty());
        }
        // Budget spent: even the right secret is not tried until the window ends.
        a.h.peers = vec![(b.hash(), 9, s)];
        let f = send(&mut b, b"blocked");
        a.rx(&f);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.mesh.mac_throttled(), 1);
        let t = a.now() + MacFailThrottle::WINDOW_MS;
        a.clock.set(t);
        let f = send(&mut b, b"later");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Peer { sender: 9, .. }]));
    }

    #[test]
    fn mac_fail_throttle_counts_per_hash_and_window() {
        let mut t = MacFailThrottle::new();
        for _ in 0..10 {
            t.fail(0x42, 1_000);
        }
        assert!(t.blocked(0x42, 1_000));
        assert!(!t.blocked(0x43, 1_000));
        t.fail(0x43, 2_000);
        assert!(!t.blocked(0x43, 2_000));
        // The window is counted from its start, across the millisecond wrap.
        let mut w = MacFailThrottle::new();
        w.blocked(0, u32::MAX - 10); // opens a window just before the wrap
        for _ in 0..4 {
            w.fail(7, u32::MAX - 5);
        }
        assert!(w.blocked(7, 1_000));
        assert!(!w.blocked(7, MacFailThrottle::WINDOW_MS - 11));
    }

    #[test]
    fn default_accept_envelope_takes_only_v1() {
        struct Plain;
        impl MeshHandler for Plain {}
        let ch = GroupChannel {
            hash: [1],
            secret: [2; 32],
        };
        let id = Identity::new([3; 32]);
        for peer in [
            EnvelopePeer::Contact(0),
            EnvelopePeer::Channel(&ch),
            EnvelopePeer::Anon(&id),
        ] {
            assert!(Plain.accept_envelope(peer, Envelope::V1), "{peer:?}");
            assert!(!Plain.accept_envelope(peer, Envelope::TestOnly), "{peer:?}");
        }
    }

    #[test]
    fn payload_ad_splits_the_cleartext_fields() {
        let mut head = [0u8; 1 + PUB_KEY_SIZE];
        for (i, b) in head.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ty = [PAYLOAD_TYPE_ANON_REQ];
        let mut parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
        let ad = payload_ad(AdLayout::Anon, &ty, &head, &mut parts);
        assert_eq!(ad, [&ty[..], &head[..1], &head[1..]]);
        let ty = [PAYLOAD_TYPE_TXT_MSG];
        let ad = payload_ad(AdLayout::Peer, &ty, &head[..2], &mut parts);
        assert_eq!(ad, [&ty[..], &[0u8][..], &[1u8][..]]);
        let ty = [PAYLOAD_TYPE_GRP_TXT];
        let ad = payload_ad(AdLayout::Group, &ty, &head[..1], &mut parts);
        assert_eq!(ad, [&ty[..], &[0u8][..]]);
        // A short header gives empty fields instead of a panic.
        let ad = payload_ad(AdLayout::Anon, &ty, &head[..1], &mut parts);
        assert_eq!(ad, [&ty[..], &[0u8][..], &[][..]]);
        assert_eq!(AdLayout::Peer.header_len(), 2);
        assert_eq!(AdLayout::Anon.header_len(), 33);
        assert_eq!(AdLayout::Group.header_len(), 1);
    }

    #[test]
    fn refused_envelope_tries_the_next_peer_and_spends_no_budget() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&a, &b);
        let a_id = a.id();
        let send = |b: &mut Node, text: &[u8]| {
            b.ctx(|_, c| {
                let h = c
                    .create_datagram(PAYLOAD_TYPE_TXT_MSG, &a_id, &s, text, Envelope::V1)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            b.flush_tx(1000).remove(0)
        };
        a.h.throttle = true;
        a.h.peers = vec![(b.hash(), 7, s), (b.hash(), 9, s)];
        a.h.refuse_envelopes = 1;
        let f = send(&mut b, b"one");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Peer { sender: 9, .. }]));
        assert_eq!(
            a.h.envelope_calls,
            [('c', 7, Envelope::V1), ('c', 9, Envelope::V1)]
        );
        // Every candidate refused, many times over: dropped, but the hash is never blocked.
        for n in 0..2 * MacFailThrottle::BUDGET {
            a.h.refuse_envelopes = 2;
            let f = send(&mut b, &[b'a' + n]);
            a.rx(&f);
            assert!(a.h.take_main().is_empty());
        }
        let f = send(&mut b, b"open");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Peer { sender: 7, .. }]));
        assert_eq!(a.mesh.mac_throttled(), 0);
    }

    #[test]
    fn refused_anon_envelope_is_dropped_and_still_flooded() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&b, &a);
        let a_id = a.id();
        b.ctx(|_, c| {
            let h = c
                .create_anon_datagram(PAYLOAD_TYPE_ANON_REQ, &a_id, &s, b"login", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        a.h.forward = true;
        a.h.refuse_envelopes = 1;
        a.rx(&f);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.h.envelope_calls, [('a', 0, Envelope::V1)]);
        // Not marked as for this node, so it is forwarded like a packet for someone else.
        assert_eq!(a.flush_tx(1000).len(), 1);
    }

    #[test]
    fn refused_group_envelope_tries_the_next_channel() {
        let (mut a, mut b, _) = nodes();
        let ch = GroupChannel {
            hash: [0xAB],
            secret: [5; 32],
        };
        let ch2 = ch.clone();
        let send = |b: &mut Node, text: &[u8]| {
            b.ctx(|_, c| {
                let h = c
                    .create_group_datagram(PAYLOAD_TYPE_GRP_TXT, &ch2, text, Envelope::V1)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            b.flush_tx(1000).remove(0)
        };
        a.h.channels = vec![([0xAB], [5; 32]), ([0xAB], [5; 32])];
        a.h.refuse_envelopes = 1;
        let f = send(&mut b, b"one");
        a.rx(&f);
        assert!(matches!(a.h.take_main()[..], [Ev::Group { .. }]));
        assert_eq!(
            a.h.envelope_calls,
            [('g', 0, Envelope::V1), ('g', 0, Envelope::V1)]
        );
        a.h.refuse_envelopes = 2;
        let f = send(&mut b, b"two");
        a.rx(&f);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.h.envelope_calls.len(), 4); // both channels were tried again
    }

    #[test]
    fn anon_req_decrypts_and_off_curve_key_is_routed() {
        let (mut a, mut b, _) = nodes();
        let s = secret(&b, &a);
        let a_id = a.id();
        b.ctx(|_, c| {
            let h = c
                .create_anon_datagram(PAYLOAD_TYPE_ANON_REQ, &a_id, &s, b"login", Envelope::V1)
                .unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        a.h.forward = true;
        a.rx(&f);
        let ev = a.h.take_main();
        let Ev::Anon { sender, data } = &ev[0] else {
            panic!("{ev:?}")
        };
        assert_eq!(*sender, b.id().pub_key);
        assert_eq!(&data[..5], b"login");
        assert!(a.flush_tx(1000).is_empty());

        // a sender key that is not a curve point: no decrypt, still flooded
        let bad = (0u8..=255)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0] = i;
                k[1] = 0x5A;
                k
            })
            .find(|k| a.mesh.self_id().shared_secret(k).is_none())
            .unwrap();
        let mut payload = vec![a.hash()];
        payload.extend_from_slice(&bad);
        payload.extend_from_slice(&[0u8; 18]);
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ANON_REQ, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &payload,
        ));
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.flush_tx(1000).len(), 1);
        // incomplete
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ANON_REQ, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &payload[..35],
        ));
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn group_data_decrypts_and_is_still_flooded() {
        let (mut a, mut b, _) = nodes();
        let ch = GroupChannel {
            hash: [0xAB],
            secret: [5; 32],
        };
        let ch2 = ch.clone();
        b.ctx(|_, c| {
            let h = c
                .create_group_datagram(PAYLOAD_TYPE_GRP_TXT, &ch2, b"hi all", Envelope::V1)
                .unwrap();
            c.send_flood(h, Some([0x1234, 0xABCD]), 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        assert_eq!(
            f[..5],
            [hdr(PAYLOAD_TYPE_GRP_TXT, 0), 0x34, 0x12, 0xCD, 0xAB]
        );
        a.h.forward = true;
        a.h.channels = vec![([0xAB], [6; 32]), ([0xAB], [5; 32])];
        a.rx(&f);
        let ev = a.h.take_main();
        let Ev::Group { ty, data } = &ev[0] else {
            panic!("{ev:?}")
        };
        assert_eq!(*ty, PAYLOAD_TYPE_GRP_TXT);
        assert_eq!(&data[..6], b"hi all");
        let out = a.flush_tx(1000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][..7], [f[0], 0x34, 0x12, 0xCD, 0xAB, 1, a.hash()]);
    }

    #[test]
    fn advert_verified_self_and_forged_ignored() {
        let (mut a, mut b, _) = nodes();
        b.ctx(|_, c| {
            let h = c.create_advert(b"node-b").unwrap();
            c.send_flood(h, None, 0, 1);
            assert!(c.create_advert(&[0; 33]).is_none());
        });
        let f = b.flush_tx(1000).remove(0);
        a.h.forward = true;
        let mut forged = f.clone();
        forged[2 + 40] ^= 1;
        a.rx(&forged);
        assert!(a.h.take_main().is_empty());
        a.rx(&f);
        assert_eq!(
            a.h.take_main(),
            vec![Ev::Advert {
                id: b.id().pub_key,
                ts: b.rtc.0,
                app: b"node-b".to_vec(),
            }]
        );
        assert_eq!(a.flush_tx(1000).len(), 1);
        // our own advert heard back
        a.ctx(|_, c| {
            let h = c.create_advert(b"me").unwrap();
            c.send_zero_hop(h, None, 0);
        });
        let own = a.flush_tx(1000).remove(0);
        let mut own_flood = own.clone();
        own_flood[0] = hdr(PAYLOAD_TYPE_ADVERT, ROUTE_TYPE_FLOOD);
        a.rx(&own_flood);
        assert!(a.h.take_main().is_empty());
        assert!(a.flush_tx(1000).is_empty());
        // incomplete
        a.rx(&f[..f.len() - 7]);
        assert!(a.h.take_main().is_empty());
        assert_eq!(a.free(), 32);
    }

    /// F5: only 32 bytes of app_data are signed, so a longer advert could be varied freely.
    #[test]
    fn advert_with_app_data_over_32_bytes_is_dropped() {
        let (mut a, mut b, _) = nodes();
        b.ctx(|_, c| {
            let h = c.create_advert(&[b'n'; 32]).unwrap();
            c.send_flood(h, None, 0, 1);
        });
        let f = b.flush_tx(1000).remove(0);
        let mut long = f.clone();
        long.push(0x42);
        // Upstream truncation would verify: the signed message is unchanged.
        let p = parse(&long);
        let mut msg = p.payload[..36].to_vec();
        msg.extend_from_slice(&p.payload[100..132]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&p.payload[36..100]);
        assert!(b.id().verify(&sig, &msg));

        a.h.forward = true;
        a.rx(&long);
        assert!(a.h.take_main().is_empty());
        assert!(a.flush_tx(1000).is_empty());
        assert!(
            !a.mesh.tables_mut().was_seen(&p),
            "not entered in the seen table"
        );
        a.rx(&f);
        assert_eq!(a.h.take_main().len(), 1);
        assert_eq!(a.flush_tx(1000).len(), 1);
    }

    fn raw_pkt(payload: &[u8]) -> Packet {
        let mut p = Packet::new();
        p.header = hdr(PAYLOAD_TYPE_RAW_CUSTOM, ROUTE_TYPE_DIRECT);
        p.payload_len = payload.len() as u8;
        p.payload[..payload.len()].copy_from_slice(payload);
        p.snr_q4 = 33; // must not survive the copy
        p
    }

    #[test]
    fn queue_inbound_delivers_at_the_time_without_counting_a_receive() {
        let (mut a, _, _) = nodes();
        let at = a.now() + 500;
        assert_eq!(a.mesh.queue_inbound(&raw_pkt(&[1, 2, 3]), at), Ok(()));
        assert_eq!(a.free(), 31);
        assert_eq!(a.mesh.dispatcher().inbound_len(), 1);
        a.poll();
        assert!(a.h.take_main().is_empty(), "not before its time");
        a.clock.set(at - 1);
        a.poll();
        assert!(a.h.take_main().is_empty());
        a.clock.set(at);
        a.poll();
        assert_eq!(a.h.take_main(), vec![Ev::Raw(vec![1, 2, 3])]);
        assert_eq!(a.free(), 32);
        assert_eq!(a.mesh.dispatcher().inbound_len(), 0);
        // like upstream's queueInbound: no receive counters, no airtime
        let st = a.mesh.stats();
        assert_eq!((st.recv_flood, st.recv_direct, st.rx_air_ms), (0, 0, 0));
    }

    #[test]
    fn queue_inbound_clock_wraps_and_zero_snr() {
        let (mut a, _, _) = nodes();
        a.clock.set(u32::MAX - 10);
        let at = a.now().wrapping_add(500); // wraps to 489
        a.mesh.queue_inbound(&raw_pkt(&[9]), at).unwrap();
        a.poll();
        assert!(a.h.take_main().is_empty());
        a.clock.set(at);
        a.poll();
        assert_eq!(a.h.take_main(), vec![Ev::Raw(vec![9])]);
    }

    #[test]
    fn queue_inbound_full_pool_is_refused_and_recovers() {
        let (mut a, _, _) = nodes();
        let at = a.now() + 10;
        for i in 0..32u8 {
            a.mesh.queue_inbound(&raw_pkt(&[i]), at).unwrap();
        }
        assert_eq!(a.free(), 0);
        assert_eq!(a.mesh.queue_inbound(&raw_pkt(&[99]), at), Err(InboundFull));
        assert_eq!(a.mesh.stats().err_flags, 0);
        a.clock.set(at);
        a.poll();
        assert_eq!(a.h.take_main().len(), 32);
        assert_eq!(a.free(), 32);
        assert_eq!(a.mesh.queue_inbound(&raw_pkt(&[1]), at), Ok(()));
    }

    #[test]
    fn role_error_flag_is_reported_until_reset() {
        use crate::dispatcher::ERR_EVENT_DIAG1;
        let (mut a, _, _) = nodes();
        assert_eq!(ERR_EVENT_DIAG1, 0x0100);
        a.mesh.add_err_flags(ERR_EVENT_DIAG1);
        a.mesh.add_err_flags(ERR_EVENT_DIAG1);
        assert_eq!(a.mesh.stats().err_flags, ERR_EVENT_DIAG1);
        a.mesh.add_err_flags(ERR_EVENT_FULL);
        assert_eq!(a.mesh.stats().err_flags, ERR_EVENT_DIAG1 | ERR_EVENT_FULL);
        a.mesh.reset_stats();
        assert_eq!(a.mesh.stats().err_flags, 0);
    }

    #[test]
    fn queue_inbound_floods_are_forwarded_like_received_ones() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let mut p = Packet::new();
        p.header = hdr(PAYLOAD_TYPE_TXT_MSG, ROUTE_TYPE_FLOOD);
        p.payload_len = 6;
        p.payload[..6].copy_from_slice(&[0xEE, 0xEE, 0xEE, 5, 6, 7]);
        a.mesh.queue_inbound(&p, a.now()).unwrap();
        a.poll();
        // the bridge role queued it, so the mesh's seen table has not met it before: it forwards
        assert_eq!(a.flush_tx(2000).len(), 1);
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn raw_and_control_zero_hop_only() {
        let (mut a, _, _) = nodes();
        a.h.forward = true;
        let rh = hdr(PAYLOAD_TYPE_RAW_CUSTOM, ROUTE_TYPE_DIRECT);
        a.rx(&frame(rh, 0, &[], &[1, 2, 3]));
        a.rx(&frame(rh, 0, &[], &[1, 2, 3]));
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_RAW_CUSTOM, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &[4],
        ));
        let ch = hdr(PAYLOAD_TYPE_CONTROL, ROUTE_TYPE_DIRECT);
        a.rx(&frame(ch, 0, &[], &[0x81, 7]));
        a.rx(&frame(ch, 1, &[a.hash()], &[0x81, 8])); // not zero-hop: dropped
        a.rx(&frame(ch, 0, &[], &[0x01, 9])); // bit 7 clear: unknown, dropped
        a.rx(&frame(ch, 0, &[], &[])); // empty payload
        a.rx(&frame(hdr(0x0E, ROUTE_TYPE_FLOOD), 0, &[], &[1])); // unknown type
        assert_eq!(
            a.h.take_main(),
            vec![Ev::Raw(vec![1, 2, 3]), Ev::Control(vec![0x81, 7])]
        );
        assert!(a.flush_tx(1000).is_empty());
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn send_helpers_release_invalid_packets() {
        let (mut a, _, _) = nodes();
        a.ctx(|_, c| {
            let t = c.create_trace(1, 2, 0).unwrap();
            c.send_flood(t, None, 0, 1);
            for size in [0, 4] {
                let h = c.create_ack(1).unwrap();
                c.send_flood(h, None, 0, size);
            }
            let h = c.create_ack(2).unwrap();
            c.send_direct(h, &[1], 2, 0); // path shorter than path_len
            let h = c.create_ack(3).unwrap();
            c.send_direct(h, &[0; 64], 0xC1, 0); // reserved hash size
            let t = c.create_trace(1, 2, 0).unwrap();
            c.send_direct(t, &[0; 200], 176, 0); // 9 + 176 > 184
            let t = c.create_trace(1, 2, 0).unwrap();
            c.send_direct(t, &[0; 3], 4, 0); // slice too short
            assert_eq!(c.free_slots(), 32);
            assert_eq!(c.outbound_total(), 0);
        });
        assert_eq!(a.free(), 32);
        // valid trace: hashes appended, zero-hop, priority 5
        a.ctx(|_, c| {
            let t = c.create_trace(7, 8, 0).unwrap();
            c.send_direct(t, &[0xA, 0xB, 0xC], 3, 0);
        });
        assert_eq!(a.mesh.dispatcher().pool().outbound_priority(0), Some(5));
        let sent = a.flush_tx(1000);
        assert_eq!(
            sent,
            vec![frame(
                hdr(PAYLOAD_TYPE_TRACE, ROUTE_TYPE_DIRECT),
                0,
                &[],
                &[7, 0, 0, 0, 8, 0, 0, 0, 0, 0xA, 0xB, 0xC]
            )]
        );
    }

    #[test]
    fn create_limits_match_upstream() {
        let (mut a, b, _) = nodes();
        let d = b.id();
        let ch = GroupChannel::default();
        a.ctx(|_, c| {
            let s = [1u8; 32];
            let mut ok = StdVec::new();
            assert!(
                c.create_datagram(PAYLOAD_TYPE_TXT_MSG, &d, &s, &[0; 168], Envelope::V1)
                    .is_none()
            );
            ok.push(
                c.create_datagram(PAYLOAD_TYPE_TXT_MSG, &d, &s, &[0; 167], Envelope::V1)
                    .unwrap(),
            );
            assert!(
                c.create_datagram(PAYLOAD_TYPE_ACK, &d, &s, &[], Envelope::V1)
                    .is_none()
            );
            assert!(
                c.create_anon_datagram(PAYLOAD_TYPE_ANON_REQ, &d, &s, &[0; 137], Envelope::V1)
                    .is_none()
            );
            ok.push(
                c.create_anon_datagram(PAYLOAD_TYPE_ANON_REQ, &d, &s, &[0; 136], Envelope::V1)
                    .unwrap(),
            );
            assert!(
                c.create_anon_datagram(PAYLOAD_TYPE_REQ, &d, &s, &[], Envelope::V1)
                    .is_none()
            );
            assert!(
                c.create_group_datagram(PAYLOAD_TYPE_GRP_TXT, &ch, &[0; 169], Envelope::V1)
                    .is_none()
            );
            ok.push(
                c.create_group_datagram(PAYLOAD_TYPE_GRP_DATA, &ch, &[0; 168], Envelope::V1)
                    .unwrap(),
            );
            assert!(
                c.create_group_datagram(PAYLOAD_TYPE_TXT_MSG, &ch, &[], Envelope::V1)
                    .is_none()
            );
            assert!(c.create_raw_data(&[0; 185]).is_none());
            ok.push(c.create_raw_data(&[0; 184]).unwrap());
            assert!(c.create_control_data(&[0; 185]).is_none());
            assert!(
                c.create_path_return(&[1], &s, &[0; 64], 63, 1, &[0; 99], Envelope::V1)
                    .is_none()
            );
            ok.push(
                c.create_path_return(&[1], &s, &[0; 64], 63, 1, &[0; 98], Envelope::V1)
                    .unwrap(),
            );
            assert!(
                c.create_path_return(&[], &s, &[], 0, 0, &[], Envelope::V1)
                    .is_none()
            );
            assert!(
                c.create_path_return(&[1], &s, &[0; 2], 3, 0, &[], Envelope::V1)
                    .is_none()
            );
            for h in ok {
                let p = c.packet(&h);
                assert!(usize::from(p.payload_len) <= MAX_PACKET_PAYLOAD);
                c.release(h);
            }
            let m = c.create_multi_ack(0xA1B2_C3D4, 3).unwrap();
            assert_eq!(c.packet(&m).payload[..5], [0x33, 0xD4, 0xC3, 0xB2, 0xA1]);
            c.release(m);
        });
        assert_eq!(a.free(), 32);
    }

    #[test]
    fn pool_exhaustion_sets_err_full_and_drops_rx() {
        let (mut a, _, _) = nodes();
        let held = a.ctx(|_, c| {
            let v: StdVec<_> = core::iter::from_fn(|| c.obtain_new_packet()).collect();
            assert!(c.create_ack(1).is_none());
            assert!(c.create_advert(b"x").is_none());
            v
        });
        assert_eq!(held.len(), 32);
        assert_ne!(a.mesh.stats().err_flags & ERR_EVENT_FULL, 0);
        a.rx(&frame(
            hdr(PAYLOAD_TYPE_ACK, ROUTE_TYPE_FLOOD),
            0,
            &[],
            &[1, 2, 3, 4],
        ));
        assert!(a.h.take().is_empty());
        a.ctx(|_, c| held.into_iter().for_each(|h| c.release(h)));
        a.poll();
        assert_eq!(a.h.take_main(), vec![]); // the frame was lost, not queued
        assert_eq!(a.free(), 32);
        a.mesh.reset_stats();
        assert_eq!(a.mesh.stats().err_flags, 0);
    }

    #[test]
    fn flood_jitter_and_priorities_applied_when_closure_returns() {
        let (mut a, _, _) = nodes();
        a.h.jitter = 250;
        let t0 = a.now();
        a.ctx(|_, c| {
            let h = c.create_ack(1).unwrap();
            c.send_flood(h, None, 10, 1);
            assert_eq!(c.outbound_total(), 0, "queued when the closure returns");
            let h = c.create_advert(&[]).unwrap();
            c.send_flood(h, None, 0, 2);
            let h = c.create_ack(2).unwrap();
            c.send_zero_hop(h, Some([1, 2]), 5);
        });
        let pool = a.mesh.dispatcher().pool();
        assert_eq!(pool.outbound_total(), 3);
        // zero-hop is queued directly; floods follow in call order
        assert_eq!(
            (0..3)
                .map(|i| (
                    pool.outbound_priority(i).unwrap(),
                    pool.outbound_schedule(i).unwrap()
                ))
                .collect::<StdVec<_>>(),
            vec![(0, t0 + 5), (1, t0 + 260), (3, t0 + 250)]
        );
        assert_eq!(pool.outbound_packet(2).unwrap().path_len, 0x40);
        assert_eq!(a.flush_tx(1000).len(), 3);
    }

    #[test]
    fn mesh_default_cad_retry_is_mesh_override() {
        let (mut a, _, _) = nodes();
        a.ctx(|_, c| {
            let h = c.create_ack(1).unwrap();
            c.send_zero_hop(h, None, 0);
        });
        a.mesh.radio().receiving = true;
        a.clock.set(1001);
        assert_eq!(a.poll(), Wake::At(1001 + 120 + 1)); // next_int(1,4) = 1 with zero RNG
    }

    #[test]
    fn maintenance_runs_handler_and_folds_deadlines() {
        let (mut a, _, _) = nodes();
        assert_eq!(a.mesh.ms_until_maintenance(&a.h, a.now()), None);
        a.h.maint_in = Some(50);
        a.mesh.radio().maintenance = Some(80);
        assert_eq!(a.mesh.ms_until_maintenance(&a.h, a.now()), Some(50));
        a.mesh.radio().maintenance = Some(20);
        assert_eq!(a.mesh.ms_until_maintenance(&a.h, a.now()), Some(20));
        let mut env = Env {
            ms: &a.clock,
            rtc: &mut a.rtc,
            rng: &mut a.rng,
        };
        a.mesh.maintenance(&mut a.h, &mut env);
        assert_eq!(a.h.take(), vec![Ev::Maint]);
        assert_eq!(a.mesh.radio().maint_ticks, 1);
    }

    /// The cap on a paused backoff comes from the handler, which gets the radio's slot.
    #[test]
    fn lbt_window_caps_a_paused_backoff() {
        struct Win;
        impl MeshHandler for Win {
            fn lbt_refusal(&self) -> LbtRefusal {
                LbtRefusal::Requeue
            }
            fn lbt_window_ms(&self, lbt_slot_ms: u32) -> u32 {
                lbt_slot_ms * 3
            }
        }
        let (mut a, _, _) = nodes();
        a.mesh.radio().slot_ms = 30;
        a.mesh.radio().rx_end_ms = 1000;
        let mut env = Env {
            ms: &a.clock,
            rtc: &mut a.rtc,
            rng: &mut a.rng,
        };
        a.mesh.with_ctx(&mut Win, &mut env, |_, ctx| {
            let p = ctx.create_raw_data(&[1]).unwrap();
            ctx.send_zero_hop(p, None, 200);
        });
        a.clock.set(1200);
        a.mesh.radio().receiving = true;
        a.mesh.poll(&mut Win, &mut env);
        let r = a.mesh.radio();
        r.receiving = false;
        r.rx_end_seq = 1;
        r.rx_start_ms = 900;
        r.rx_end_ms = 1300;
        a.clock.set(1300);
        a.mesh.poll(&mut Win, &mut env);
        // 200 ms are left; the most is three slots of 30 ms.
        a.clock.set(1389);
        a.mesh.poll(&mut Win, &mut env);
        assert_eq!(a.mesh.radio().attempts, 0);
        a.clock.set(1390);
        a.mesh.poll(&mut Win, &mut env);
        assert_eq!(a.mesh.radio().attempts, 1);
    }

    /// The LBT hooks of a [`MeshHandler`] reach the dispatcher: the retry draw gets the slot,
    /// the ceiling sends without LBT, and `MeshCtx` and `Mesh` expose the slot, the reception lag
    /// and the statistics.
    #[test]
    fn lbt_hooks_reach_the_dispatcher() {
        struct Lbt;
        impl MeshHandler for Lbt {
            fn rx_delay_ms(&self, _score: f32, _airtime_ms: u32) -> u32 {
                0
            }
            fn cad_fail_retry_delay_ms(&self, _rng: &mut dyn Rng, lbt_slot_ms: u32) -> u32 {
                lbt_slot_ms * 2
            }
            fn rx_stuck_duration_ms(&self, mtu_airtime_ms: u32) -> Option<u32> {
                Some(mtu_airtime_ms * 5)
            }
            fn lbt_ceiling_ms(&self) -> u32 {
                100
            }
            fn lbt_refusal(&self) -> LbtRefusal {
                LbtRefusal::Requeue
            }
        }
        let (mut a, _, _) = nodes();
        let mut h = Lbt;
        a.mesh.radio().slot_ms = 30;
        a.mesh.radio().rx_end_ms = 990;
        a.mesh.radio().accept = false;
        let mut env = Env {
            ms: &a.clock,
            rtc: &mut a.rtc,
            rng: &mut a.rng,
        };
        let (slot, lag) = a.mesh.with_ctx(&mut h, &mut env, |_, ctx| {
            let p = ctx.obtain_new_packet().unwrap();
            ctx.packet_mut(&p).header = hdr(PAYLOAD_TYPE_RAW_CUSTOM, ROUTE_TYPE_DIRECT);
            ctx.packet_mut(&p).payload_len = 1;
            ctx.send_packet(p, 0, 0);
            (ctx.lbt_slot_ms(), ctx.ms_since_rx_end())
        });
        assert_eq!((slot, lag), (30, 10));
        // Refused at 1000: held two slots.
        assert_eq!(a.mesh.poll(&mut h, &mut env), Wake::At(1060));
        let s = a.mesh.lbt_stats(1000);
        assert_eq!((s.refusals, s.streak_ms), (1, 0));
        a.clock.set(1060);
        a.mesh.poll(&mut h, &mut env); // refused again
        a.clock.set(1120);
        a.mesh.poll(&mut h, &mut env); // 120 ms after the first refusal: no LBT
        assert_eq!(a.mesh.radio().no_lbt, 1);
        assert_eq!(a.mesh.radio().sent.len(), 1);
        a.mesh.radio().completion = true;
        a.mesh.poll(&mut h, &mut env);
        assert_eq!(a.mesh.lbt_stats(1120).forced, 1);
        a.mesh.reset_lbt_stats();
        assert_eq!(a.mesh.lbt_stats(1120).forced, 0);
        a.mesh.radio().completion = false;

        // The stuck-radio bound comes from the handler: 5 frames of 100 ms.
        a.mesh.radio().receiving = true;
        a.mesh.with_ctx(&mut h, &mut env, |_, ctx| {
            let p = ctx.obtain_new_packet().unwrap();
            ctx.packet_mut(&p).header = hdr(PAYLOAD_TYPE_RAW_CUSTOM, ROUTE_TYPE_DIRECT);
            ctx.packet_mut(&p).payload_len = 1;
            ctx.send_packet(p, 0, 0);
        });
        a.mesh.poll(&mut h, &mut env); // busy since 1120
        a.clock.set(1620);
        a.mesh.poll(&mut h, &mut env);
        assert_eq!(a.mesh.radio().recoveries, 0);
        a.clock.set(1680);
        a.mesh.poll(&mut h, &mut env);
        assert_eq!(a.mesh.radio().recoveries, 1);
        a.mesh.reset_stats();
    }

    #[test]
    fn hooks_can_remove_pending_retransmits() {
        struct Drop(H);
        impl MeshHandler for Drop {
            fn allow_packet_forward(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> bool {
                true
            }
            fn retransmit_delay_ms(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> u32 {
                1000
            }
            fn on_duplicate_heard(&mut self, c: &mut MeshCtx<'_>, _p: &Packet) {
                assert_eq!(c.outbound_total(), 1);
                let free = c.free_slots();
                assert!(!c.remove_outbound(1));
                assert!(c.remove_outbound(0));
                assert_eq!(c.outbound_total(), 0);
                assert_eq!(c.free_slots(), free + 1);
                assert!(!c.remove_outbound(0));
                self.0.events.push(Ev::Dup);
            }
        }
        let (mut a, _, _) = nodes();
        let mut h = Drop(H::default());
        let f = frame(0x09, 0, &[], &[0x55, 0x66, 1, 2, 3]);
        let mut env = Env {
            ms: &a.clock,
            rtc: &mut a.rtc,
            rng: &mut a.rng,
        };
        a.mesh.radio().push(&f);
        a.mesh.poll(&mut h, &mut env);
        assert_eq!(a.mesh.dispatcher().pool().outbound_total(), 1);
        a.mesh.radio().push(&f);
        a.mesh.poll(&mut h, &mut env);
        assert_eq!(h.0.events, vec![Ev::Dup]);
        assert_eq!(a.mesh.dispatcher().pool().outbound_total(), 0);
    }

    /// Arbitrary frames: no panic, every slot returns to the pool.
    #[test]
    fn random_frames_never_panic_and_conserve_pool() {
        let (mut a, b, _) = nodes();
        a.h.forward = true;
        a.h.accept_path = true;
        a.h.extra_acks = 2;
        a.h.peers = vec![(b.hash(), 1, secret(&a, &b))];
        a.h.channels = vec![([0x11], [3; 32])];
        let mut seed = 0x5EED_1234u32;
        let mut hashes = [a.hash(), b.hash(), 0x11, 0];
        for i in 0..6000u32 {
            let len = (next_random(&mut seed) >> 24) as usize;
            let mut f: StdVec<u8> = (0..len)
                .map(|_| (next_random(&mut seed) >> 24) as u8)
                .collect();
            if f.len() > 3 {
                f[0] &= 0x3F; // mostly version 1
                if i % 3 == 0 {
                    f[1] &= 0x47; // short paths
                }
                hashes[3] = f[0];
                let pick = (next_random(&mut seed) >> 30) as usize;
                let last = f.len() - 1;
                f[2.min(last)] = hashes[pick];
            }
            a.mesh.radio().push(&f);
            if i % 7 == 0 {
                a.flush_tx(5000);
            } else {
                a.poll();
            }
        }
        a.flush_tx(60_000);
        assert_eq!(a.free(), 32);
        assert_eq!(a.queued(), 0);
        assert!(a.mesh.stats().recv_flood + a.mesh.stats().recv_direct > 1000);
    }

    /// Short V2 plaintexts (0 to 20 bytes, which V1 padding never produced) through every
    /// receive path: no panic, no read past the plaintext, and the handler gets exactly the
    /// sealed bytes.
    #[cfg(feature = "crypto-v2")]
    mod v2_short_plaintexts {
        use super::*;

        /// Plaintext patterns of length `n`: zeros, 0xFF, a counter, and bytes that parse as a
        /// valid PATH (`path_len` 0 or 1 hop, then an ACK, RESPONSE or 0xFF type).
        fn patterns(n: usize) -> StdVec<StdVec<u8>> {
            let mut v = vec![
                vec![0u8; n],
                vec![0xFFu8; n],
                (0..n).map(|i| i as u8).collect(),
            ];
            for (hops, ty) in [
                (0u8, PAYLOAD_TYPE_ACK),
                (1, PAYLOAD_TYPE_RESPONSE),
                (2, 0xFF),
            ] {
                let mut d = vec![0x5Au8; n];
                if let Some(b) = d.first_mut() {
                    *b = hops;
                }
                if let Some(b) = d.get_mut(1 + usize::from(hops)) {
                    *b = ty;
                }
                v.push(d);
            }
            // Equal frames would be dropped as duplicates by the seen table.
            v.sort();
            v.dedup();
            v
        }

        /// `head ‖ V2 envelope of plain`, or `head ‖ 16 bytes` for an empty plaintext, which no
        /// sender can seal (the receiver refuses the 16-byte length before any key work).
        fn payload(
            secret: &[u8; 32],
            ty: u8,
            layout: AdLayout,
            head: &[u8],
            plain: &[u8],
        ) -> StdVec<u8> {
            let mut out = head.to_vec();
            if plain.is_empty() {
                out.extend_from_slice(&[0xA5; 16]);
                return out;
            }
            let ty = [ty];
            let mut parts: [&[u8]; AD_MAX_PARTS] = [&[]; AD_MAX_PARTS];
            let ad = payload_ad(layout, &ty, head, &mut parts);
            let mut key = KeyCtx::new(secret, KeyRole::Peer);
            let mut env = [0u8; MAX_PACKET_PAYLOAD];
            let n = envelope::seal(Envelope::V2Siv, &mut key, ad, &mut env, plain).unwrap();
            out.extend_from_slice(&env[..n]);
            out
        }

        /// What the PATH parser must report for `d`, modelled independently.
        fn path_model(d: &[u8]) -> Option<(StdVec<u8>, u8, u8)> {
            let &pl = d.first()?;
            if !Packet::is_valid_path_len(pl) {
                return None;
            }
            let bl = usize::from(pl & PATH_COUNT_MASK) * (usize::from(pl >> PATH_SIZE_SHIFT) + 1);
            let &t = d.get(1 + bl)?;
            matches!(t, PAYLOAD_TYPE_RESPONSE | PAYLOAD_TYPE_ACK | 0xFF)
                .then(|| (d[1..1 + bl].to_vec(), pl, t & 0x0F))
        }

        #[test]
        fn peer_datagrams_and_path() {
            let (mut a, b, _) = nodes();
            let s = secret(&a, &b);
            a.h.accept_v2 = true;
            a.h.peers = vec![(b.hash(), 7, s)];
            let head = [a.hash(), b.hash()];
            let types = [
                PAYLOAD_TYPE_TXT_MSG,
                PAYLOAD_TYPE_REQ,
                PAYLOAD_TYPE_RESPONSE,
                PAYLOAD_TYPE_PATH,
            ];
            let mut delivered = 0;
            for n in 0..=20 {
                for plain in patterns(n) {
                    for ty in types {
                        let pl = payload(&s, ty, AdLayout::Peer, &head, &plain);
                        a.rx(&frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], &pl));
                        let ev = a.h.take_main();
                        let want = match (n, ty) {
                            (0, _) => vec![],
                            (_, PAYLOAD_TYPE_PATH) => path_model(&plain)
                                .map(|(path, path_len, extra_type)| Ev::Path {
                                    sender: 7,
                                    path,
                                    path_len,
                                    extra_type,
                                })
                                .into_iter()
                                .collect(),
                            _ => vec![Ev::Peer {
                                ty,
                                sender: 7,
                                data: plain.clone(),
                            }],
                        };
                        delivered += want.len();
                        assert_eq!(ev, want, "type {ty} plaintext {plain:02x?}");
                    }
                }
            }
            // Every non-empty TXT/REQ/RESPONSE, and the valid PATH patterns, got through.
            assert!(delivered > 20 * 6 * 3, "{delivered}");
            assert!(a.h.envelope_calls.iter().all(|c| c.2 == Envelope::V2Siv));
        }

        #[test]
        fn anon_requests() {
            let (mut a, b, _) = nodes();
            let s = secret(&b, &a);
            a.h.accept_v2 = true;
            let mut head = vec![a.hash()];
            head.extend_from_slice(&b.id().pub_key);
            for n in 0..=20 {
                for plain in patterns(n) {
                    let ty = PAYLOAD_TYPE_ANON_REQ;
                    let pl = payload(&s, ty, AdLayout::Anon, &head, &plain);
                    a.rx(&frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], &pl));
                    let want = if n == 0 {
                        vec![]
                    } else {
                        vec![Ev::Anon {
                            sender: b.id().pub_key,
                            data: plain.clone(),
                        }]
                    };
                    assert_eq!(a.h.take_main(), want, "plaintext {plain:02x?}");
                }
            }
        }

        #[test]
        fn group_datagrams() {
            let (mut a, _, _) = nodes();
            let secret = [7u8; 32];
            a.h.accept_v2 = true;
            a.h.channels = vec![([0x42], secret)];
            for n in 0..=20 {
                for plain in patterns(n) {
                    for ty in [PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA] {
                        let pl = payload(&secret, ty, AdLayout::Group, &[0x42], &plain);
                        a.rx(&frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], &pl));
                        let want = if n == 0 {
                            vec![]
                        } else {
                            vec![Ev::Group {
                                ty,
                                data: plain.clone(),
                            }]
                        };
                        assert_eq!(a.h.take_main(), want, "type {ty} plaintext {plain:02x?}");
                    }
                }
            }
        }

        /// A failed V2 tag never counts toward the MAC-failure budget; a V1 failure does.
        #[test]
        fn v2_tag_failures_spend_no_budget() {
            let (mut a, b, _) = nodes();
            let s = secret(&a, &b);
            a.h.throttle = true;
            a.h.accept_v2 = true;
            a.h.peers = vec![(b.hash(), 7, s)];
            let head = [a.hash(), b.hash()];
            let ty = PAYLOAD_TYPE_TXT_MSG;
            for i in 0..4 * MacFailThrottle::BUDGET {
                let mut pl = payload(&[0x99; 32], ty, AdLayout::Peer, &head, &[i, 1, 2, 3, 4, 5]);
                pl[2] ^= 1;
                a.rx(&frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], &pl));
                assert!(a.h.take_main().is_empty());
            }
            let pl = payload(&s, ty, AdLayout::Peer, &head, b"after");
            a.rx(&frame(hdr(ty, ROUTE_TYPE_FLOOD), 0, &[], &pl));
            assert_eq!(a.h.take_main().len(), 1);
            assert_eq!(a.mesh.mac_throttled(), 0);
        }

        /// v2 sends follow FluxCore's size rule (header + data + 17 <= 184) and never fall
        /// back to V1; the reciprocal path return uses the envelope that was received.
        #[test]
        fn create_limits_and_path_return_envelope() {
            let (mut a, mut b, _) = nodes();
            let s = secret(&a, &b);
            let a_id = a.id();
            let ch = GroupChannel {
                hash: [0x42],
                secret: [7; 32],
            };
            b.ctx(|_, c| {
                let v2 = Envelope::V2Siv;
                let t = PAYLOAD_TYPE_TXT_MSG;
                let h = c.create_datagram(t, &a_id, &s, &[1; 165], v2).unwrap();
                c.pool.free(h);
                assert!(c.create_datagram(t, &a_id, &s, &[1; 166], v2).is_none());
                let g = PAYLOAD_TYPE_GRP_TXT;
                let h = c.create_group_datagram(g, &ch, &[1; 166], v2).unwrap();
                c.pool.free(h);
                assert!(c.create_group_datagram(g, &ch, &[1; 167], v2).is_none());
                let an = PAYLOAD_TYPE_ANON_REQ;
                let h = c
                    .create_anon_datagram(an, &a_id, &s, &[1; 134], v2)
                    .unwrap();
                c.pool.free(h);
                assert!(
                    c.create_anon_datagram(an, &a_id, &s, &[1; 135], v2)
                        .is_none()
                );
                assert!(c.create_datagram(t, &a_id, &s, &[], v2).is_none());
            });
            assert_eq!(b.free(), 32);

            // A flood PATH sealed under V2 gets a V2 reciprocal path.
            a.h.accept_v2 = true;
            a.h.accept_path = true;
            a.h.peers = vec![(b.hash(), 7, s)];
            b.ctx(|_, c| {
                let h = c
                    .create_path_return(&[a.hash()], &s, &[], 0, 0, &[], Envelope::V2Siv)
                    .unwrap();
                c.send_flood(h, None, 0, 1);
            });
            let f = b.flush_tx(1000).remove(0);
            a.rx(&f);
            assert!(matches!(a.h.take_main()[..], [Ev::Path { sender: 7, .. }]));
            let back = a.flush_tx(1000);
            let rp = parse(&back[0]);
            assert_eq!(rp.payload_type(), PAYLOAD_TYPE_PATH);
            let env_len = usize::from(rp.payload_len) - 2;
            assert_eq!(envelope::classify(env_len), Some(Envelope::V2Siv));
        }
    }
}
