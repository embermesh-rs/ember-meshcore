//! ChatMesh: port of upstream `BaseChatMesh` with `ContactInfo` and `ChannelDetails`.
//!
//! [`ChatMesh`] owns a [`ChatHandler`] (what a role overrides in C++), the contact and channel
//! tables, and implements [`MeshHandler`], so it plugs into [`crate::mesh::Mesh`]. Every
//! `BaseChatMesh.h` virtual is a [`ChatHandler`] method; the non-virtual API is on [`ChatCtx`]
//! (what handlers and role code send and look up with) and on [`ChatTables`] (tables only).
//!
//! # Using it
//!
//! ```ignore
//! let mut chat = ChatMesh::<MyHandler, 40, 8>::new(handler);
//! // role-initiated work:
//! mesh.with_ctx(&mut chat, &mut env, |chat, mctx| {
//!     chat.with_chat(mctx, |h, ctx| ctx.send_message(h, &key, ts, 0, b"hi"))
//! });
//! // events, timeouts and imported adverts:
//! mesh.poll(&mut chat, &mut env);
//! mesh.maintenance(&mut chat, &mut env); // when mesh.ms_until_maintenance(&chat, now) says so
//! ```
//!
//! # Mapping from C++
//!
//! - Pointers into the contact table (`ContactInfo*`, `const ContactInfo&` in callbacks) become
//!   snapshots (`&ContactInfo` without the cached secret) in callbacks, and the public key plus
//!   a lookup in the table everywhere else. A callback changes a contact through
//!   [`ChatTables::lookup_contact_by_pub_key`].
//! - `char*` text is `&[u8]`, cut at the first NUL like C. It is not checked for UTF-8.
//! - `sendMessage` and friends return [`Sent`] or a [`SendError`] instead of an int and out
//!   parameters. They take the handler explicitly (`ctx.send_message(h, ..)`) because the
//!   handler is the one object a [`ChatCtx`] cannot also borrow: it supplies
//!   `calc_*_timeout_millis_for` and the flood scope.
//! - The base-class bodies a subclass may call (`BaseChatMesh::onContactPathRecv`,
//!   `handleReturnPathRetry`) are the free functions [`default_on_contact_path_recv`] and
//!   [`default_handle_return_path_retry`].
//!
//! # Divergences from upstream (all follow ZephCore unless marked)
//!
//! - Transient (`ADV_TYPE_NONE`) contacts are interspersed with real ones instead of living in
//!   the first 8 slots (ZephCore). The table has `C` slots in total; a real contact is added
//!   only while fewer than `C - 8` are used (transient ones count), a transient one up to `C`; eviction skips favourites and transient slots; empty (all-zero key) slots match
//!   no lookup, and neither do empty channel slots.
//! - `sendGroupMessage` truncates an over-long sender name instead of overflowing; the base64
//!   PSK decode is bounds-checked ([`base64`]); `SIGNED_PLAIN` text and prefix reads are
//!   bounds-checked; `sendAnonReq` rejects data that does not fit.
//! - `addChannel` takes base64 (upstream, [`ChatTables::add_channel`]) or a raw PSK (ZephCore,
//!   [`ChatTables::add_channel_psk`]) and leaves the table untouched on failure.
//! - **This port:** an expected ACK of 0 never matches a connection (upstream treats it as an
//!   idle connection's "expected" value, so a forged all-zero ACK would refresh it).
//! - **This port:** the send timeout is cleared before [`ChatHandler::on_send_timeout`] runs,
//!   not after, so a resend from the hook keeps its own timeout.
//! - **This port:** [`ChatCtx::import_contact`] queues the advert and it is processed in
//!   [`MeshHandler::on_maintenance`] (upstream's `_pendingLoopback` in `loop()`); it does not
//!   go through the flood-forwarding path. Only one import can be pending.
//! - **This port:** a shared advert blob must be an ADVERT packet to be sent
//!   ([`ChatMesh::share_contact_zero_hop`]).
//! - `on_ack_recv` returns true for a matched ACK (as upstream's `markDoNotRetransmit`).
//! - ZephCore's `out_hash` of `sendGroupMessage` (contention pre-registration) is not here: the
//!   handler sees the packet in [`ChatHandler::send_flood_scoped_channel`] and can do it.
//! - A direct text that repeats one already received (ZephCore `isRepeatedText`,
//!   [`ChatHandler::is_repeated_text`]) has its ACK flooded instead of sent back over the
//!   contact's path. The default hook says no, which is upstream's behaviour.

pub mod base64;
pub mod channel;
pub mod contact;

#[cfg(test)]
mod tests;

use core::fmt;

use heapless::{Vec, VecView};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::advert::{
    ADV_TYPE_CHAT, ADV_TYPE_NONE, ADV_TYPE_ROOM, AdvertDataBuilder, AdvertDataParser,
};
use crate::consts::*;
use crate::dispatcher::{AirtimeAccounting, DutyCycle, ForwardLimits, LbtRefusal};
use crate::envelope::Envelope;
use crate::identity::{GroupChannel, Identity, LocalIdentity};
use crate::mesh::{EnvelopePeer, MAX_HASH_MATCHES, MAX_SEARCH_RESULTS, MeshCtx, MeshHandler};
use crate::packet::Packet;
use crate::pool::PacketHandle;
use crate::rng::Rng;
use crate::time::{TimeSource, UniqueTime};
use crate::txt::{
    TXT_TYPE_CLI_COMMAND, TXT_TYPE_CLI_DATA, TXT_TYPE_PLAIN, TXT_TYPE_SIGNED_PLAIN, c_str,
    is_valid_utf8_text_and_padding, strncpy,
};

pub use channel::ChannelDetails;
pub use contact::{CONTACT_RECORD_SIZE, ContactInfo, OUT_PATH_SENT, OUT_PATH_UNKNOWN};

/// Longest text of a message: `10 * CIPHER_BLOCK_SIZE` (`MAX_TEXT_LEN`).
pub const MAX_TEXT_LEN: usize = 10 * CIPHER_BLOCK_SIZE;
/// Slots in the contact table reserved for transient (anonymous) contacts (`MAX_ANON_CONTACTS`).
pub const MAX_ANON_CONTACTS: usize = 8;
/// Entries in the connection table (`MAX_CONNECTIONS`).
pub const MAX_CONNECTIONS: usize = 16;
/// Request type: get status (`REQ_TYPE_GET_STATUS`).
pub const REQ_TYPE_GET_STATUS: u8 = 0x01;
/// Request type: keep alive (`REQ_TYPE_KEEP_ALIVE`).
pub const REQ_TYPE_KEEP_ALIVE: u8 = 0x02;
/// First byte of a successful login response (`RESP_SERVER_LOGIN_OK`).
pub const RESP_SERVER_LOGIN_OK: u8 = 0;
/// Delay before an ACK or path return answers a message (`TXT_ACK_DELAY`). None, as ZephCore
/// 1.19.2 (upstream 200): the dispatcher's channel access spaces transmits.
pub const TXT_ACK_DELAY_MS: u32 = 0;
/// Delay before a response answers a request (`SERVER_RESPONSE_DELAY`). None, as ZephCore 1.19.2
/// (upstream 300).
pub const SERVER_RESPONSE_DELAY_MS: u32 = 0;
/// Delay before a CLI reply is sent (`CLI_REPLY_DELAY_MILLIS`). None, as ZephCore 1.19.2
/// (upstream 600).
///
/// A reply that follows an ACK leaves after it because it is queued after it: packets of the same
/// priority go out in queue order, and one that is refused or fails goes back to the front. So
/// send the ACK first, by the same route (flood or direct), and give the reply at least the
/// delay of the last ACK.
pub const CLI_REPLY_DELAY_MS: u32 = 0;
/// Delay before a reciprocal path is resent (`handleReturnPathRetry`).
pub const RETURN_PATH_RETRY_DELAY_MS: u32 = 3000;
/// Longest login password; more is cut (`sendLogin`).
pub const MAX_PASSWORD_LEN: usize = 15;

/// How a message went out (`MSG_SEND_SENT_FLOOD` / `MSG_SEND_SENT_DIRECT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendRoute {
    /// Flooded: the contact has no known path.
    Flood,
    /// Sent along the contact's path.
    Direct,
}

/// A successful send (`MSG_SEND_SENT_*` and the out parameters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// How the packet went out.
    pub route: SendRoute,
    /// Estimated time to wait for the answer (`est_timeout`).
    pub est_timeout_ms: u32,
    /// The expected ACK for [`ChatCtx::send_message`], the tag to match the answer for requests,
    /// 0 otherwise.
    pub token: u32,
}

/// Why a send did not happen (`MSG_SEND_FAILED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// No contact with that public key (or an empty slot).
    UnknownContact,
    /// The contact's key is not a usable curve point, so no shared secret exists.
    BadKey,
    /// The text or data does not fit in a packet.
    TooLong,
    /// The packet could not be built: the pool is empty, or the payload does not fit once
    /// encrypted.
    NoPacket,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownContact => "unknown contact",
            Self::BadKey => "contact key is unusable",
            Self::TooLong => "data too long",
            Self::NoPacket => "no packet available",
        })
    }
}

impl core::error::Error for SendError {}

/// The role's side of `BaseChatMesh`: one method per virtual, with upstream's defaults.
///
/// A handler is also a [`MeshHandler`] (all defaults are upstream's). [`ChatMesh`] forwards the
/// dispatcher and mesh policy hooks and the hooks `BaseChatMesh` does not implement
/// (`on_anon_data_recv`, `on_trace_recv`, `on_control_data_recv`, `on_raw_data_recv`, logging)
/// to it. The hooks `ChatMesh` implements itself (`search_peers_by_hash`, `peer_shared_secret`,
/// `search_channels_by_hash`, `accept_envelope`, `on_peer_data_recv`, `on_peer_path_recv`,
/// `on_advert_recv`, `on_group_data_recv`, `on_ack_recv`) are never called on the handler;
/// `accept_envelope` goes to [`ChatHandler::accept_envelope`] instead.
///
/// Contacts arrive as snapshots without their cached secret; see the module docs.
pub trait ChatHandler: MeshHandler {
    // ---- 'UI' concepts ---------------------------------------------------------------------

    /// `isAutoAddEnabled` (upstream never consults it; `should_auto_add_contact_type` decides).
    fn is_auto_add_enabled(&self) -> bool {
        true
    }
    /// Whether a new contact of this `ADV_TYPE_*` is added automatically.
    fn should_auto_add_contact_type(&self, _adv_type: u8) -> bool {
        true
    }
    /// A new contact found no free slot (`onContactsFull`).
    fn on_contacts_full(&mut self, _ctx: &mut ChatCtx<'_, '_>) {}
    /// Whether the oldest non-favourite contact is replaced when the table is full.
    fn should_overwrite_when_full(&self) -> bool {
        false
    }
    /// Hop limit for auto-adding: 0 no limit, 1 direct only, N up to N-1 hops.
    fn auto_add_max_hops(&self) -> u8 {
        0
    }
    /// A contact is about to be replaced (`onContactOverwrite`).
    fn on_contact_overwrite(&mut self, _ctx: &mut ChatCtx<'_, '_>, _pub_key: &[u8; PUB_KEY_SIZE]) {}
    /// A valid advert was heard (`onDiscoveredContact`). `is_new` is true when the contact was
    /// not added (filtered, too many hops, table full); for an added or updated contact it is
    /// false, as upstream (which never sets it).
    fn on_discovered_contact(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        is_new: bool,
        path_len: u8,
        path: &[u8],
    );
    /// Matches `data` (the first 4 ACK bytes) against pending messages (`processAck`); returns
    /// the index in [`ChatTables::contacts`] of the contact it was for. Call
    /// [`ChatCtx::check_connections_ack`] for keep-alive ACKs.
    fn process_ack(&mut self, ctx: &mut ChatCtx<'_, '_>, data: &[u8; 4]) -> Option<usize>;
    /// A contact's path changed (`onContactPathUpdated`).
    fn on_contact_path_updated(&mut self, ctx: &mut ChatCtx<'_, '_>, contact: &ContactInfo);
    /// A path was received from `from`; return true to send a reciprocal path
    /// (`onContactPathRecv`). `in_path` is the path the packet travelled, `out_path` the one
    /// `from` says reaches it. The default is [`default_on_contact_path_recv`].
    #[allow(clippy::too_many_arguments)] // mirrors upstream's virtual one to one
    fn on_contact_path_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        from: &ContactInfo,
        in_path: &[u8],
        in_path_len: u8,
        out_path: &[u8],
        out_path_len: u8,
        extra_type: u8,
        extra: &[u8],
    ) -> bool {
        default_on_contact_path_recv(
            self,
            ctx,
            from,
            in_path,
            in_path_len,
            out_path,
            out_path_len,
            extra_type,
            extra,
        )
    }
    /// A plain text message (`onMessageRecv`).
    fn on_message_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        pkt: &Packet,
        sender_timestamp: u32,
        text: &[u8],
    );
    /// A CLI reply (`onCommandDataRecv`).
    fn on_command_data_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        pkt: &Packet,
        sender_timestamp: u32,
        text: &[u8],
    );
    /// A CLI command; write the reply, if any, into `reply` (`onCLICommandRecv`).
    fn on_cli_command_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        pkt: &Packet,
        sender_timestamp: u32,
        text: &[u8],
        reply: &mut Vec<u8, MAX_TEXT_LEN>,
    );
    /// A signed message (`onSignedMessageRecv`); `sender_prefix` is the 4-byte author prefix.
    fn on_signed_message_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        pkt: &Packet,
        sender_timestamp: u32,
        sender_prefix: &[u8; 4],
        text: &[u8],
    );
    /// How long to wait for an ACK of a flooded packet (`calcFloodTimeoutMillisFor`).
    fn calc_flood_timeout_millis_for(&self, pkt_airtime_millis: u32) -> u32;
    /// How long to wait for an ACK of a direct packet (`calcDirectTimeoutMillisFor`).
    fn calc_direct_timeout_millis_for(&self, pkt_airtime_millis: u32, path_len: u8) -> u32;
    /// The ACK of the last message did not arrive in time (`onSendTimeout`).
    fn on_send_timeout(&mut self, ctx: &mut ChatCtx<'_, '_>);
    /// A channel text (`onChannelMessageRecv`).
    fn on_channel_message_recv(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        channel: &GroupChannel,
        pkt: &Packet,
        timestamp: u32,
        text: &[u8],
    );
    /// A channel datagram (`onChannelDataRecv`).
    fn on_channel_data_recv(
        &mut self,
        _ctx: &mut ChatCtx<'_, '_>,
        _channel: &GroupChannel,
        _pkt: &Packet,
        _data_type: u16,
        _data: &[u8],
    ) {
    }
    /// A request; write the response into `reply` and return its length, 0 for none
    /// (`onContactRequest`).
    fn on_contact_request(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        sender_timestamp: u32,
        data: &[u8],
        reply: &mut [u8],
    ) -> usize;
    /// A response (`onContactResponse`).
    fn on_contact_response(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        data: &[u8],
    );
    /// The other side keeps flooding although we have a path: resend the reciprocal path
    /// (`handleReturnPathRetry`). The default is [`default_handle_return_path_retry`].
    fn handle_return_path_retry(
        &mut self,
        ctx: &mut ChatCtx<'_, '_>,
        contact: &ContactInfo,
        path: &[u8],
        path_len: u8,
    ) {
        default_handle_return_path_retry(self, ctx, contact, path, path_len);
    }
    /// Sends a flood addressed to a contact (`sendFloodScoped(ContactInfo)`). The default floods
    /// unscoped with 1-byte hashes. Roles with a region scope set transport codes here.
    fn send_flood_scoped_contact(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        _recipient: &ContactInfo,
        pkt: PacketHandle,
        delay_ms: u32,
    ) {
        ctx.send_flood(pkt, None, delay_ms, 1);
    }
    /// Sends a flood to a channel (`sendFloodScoped(GroupChannel)`).
    fn send_flood_scoped_channel(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        _channel: &GroupChannel,
        pkt: PacketHandle,
        delay_ms: u32,
    ) {
        ctx.send_flood(pkt, None, delay_ms, 1);
    }
    /// ZephCore `isRepeatedText`: called for every plain and signed text received from `from`
    /// (flooded or direct), after it was reported. True means it repeats a text already
    /// received (same sender timestamp), so the ACK of that one was lost: the ACK of a direct
    /// repeat is then flooded instead of sent back over the contact's path. A flooded text is
    /// answered with a path return either way. The default is false (upstream).
    fn is_repeated_text(&mut self, _from: &ContactInfo, _sender_timestamp: u32) -> bool {
        false
    }
    /// ZephCore `onAdvertTimeSample`: every verified advert, before filtering and dedup, except
    /// share rebroadcasts.
    fn on_advert_time_sample(&mut self, _id: &Identity, _timestamp: u32, _hops: u8) {}

    // ---- storage concepts ------------------------------------------------------------------

    /// Reads the blob stored under `key` into `dest` and returns its length, 0 if none
    /// (`getBlobByKey`). Used for the last raw advert of a contact.
    fn get_blob_by_key(&mut self, _key: &[u8], _dest: &mut [u8]) -> usize {
        0
    }
    /// Stores a blob under `key` (`putBlobByKey`).
    fn put_blob_by_key(&mut self, _key: &[u8], _src: &[u8]) -> bool {
        false
    }

    // ---- envelope policy -------------------------------------------------------------------

    /// The envelope to seal with when sending to `contact`. The default is [`Envelope::V1`].
    fn contact_envelope(&self, _contact: &ContactInfo) -> Envelope {
        Envelope::V1
    }
    /// The envelope to seal with when sending to `channel`. The default is [`Envelope::V1`].
    fn channel_envelope(&self, _channel: &GroupChannel) -> Envelope {
        Envelope::V1
    }
    /// Whether a payload that opened for `from` under `env` is accepted, before it is
    /// dispatched. False drops it for this candidate (see [`MeshHandler::accept_envelope`],
    /// which `ChatMesh` implements by calling this). The default accepts only
    /// [`Envelope::V1`].
    ///
    /// A type that is both a `ChatHandler` and a `MeshHandler` has two methods of this name;
    /// call this one as `ChatHandler::accept_envelope(h, ..)`.
    fn accept_envelope(&mut self, _from: ChatPeer<'_>, env: Envelope) -> bool {
        env == Envelope::V1
    }
}

/// The peer a payload opened for, as given to [`ChatHandler::accept_envelope`].
#[derive(Clone, Copy, Debug)]
pub enum ChatPeer<'a> {
    /// A contact (a snapshot without its cached secret).
    Contact(&'a ContactInfo),
    /// A channel.
    Channel(&'a GroupChannel),
    /// The sender of an ANON_REQ.
    Anon(&'a Identity),
}

/// `BaseChatMesh::onContactPathRecv`: replaces the contact's out path with the one received,
/// reports it, then handles an ACK or RESPONSE carried with it. Returns true.
#[allow(clippy::too_many_arguments)] // mirrors upstream's virtual one to one
pub fn default_on_contact_path_recv<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    from: &ContactInfo,
    _in_path: &[u8],
    _in_path_len: u8,
    out_path: &[u8],
    out_path_len: u8,
    extra_type: u8,
    extra: &[u8],
) -> bool {
    let now = ctx.mesh.rtc().now();
    let Some(idx) = ctx.tables.contact_index(&from.id.pub_key, PUB_KEY_SIZE) else {
        return false;
    };
    let c = &mut ctx.tables.contacts[idx];
    // A path the mesh validated always fits; an invalid one leaves the old path in place.
    c.set_out_path(out_path, out_path_len);
    c.lastmod = now;
    let snap = c.snapshot();
    h.on_contact_path_updated(ctx, &snap);

    if extra_type == PAYLOAD_TYPE_ACK {
        if let Some(ack) = extra.first_chunk::<4>()
            && h.process_ack(ctx, ack).is_some()
        {
            ctx.misc.txt_send_timeout = None; // matched one we're waiting for
        }
    } else if extra_type == PAYLOAD_TYPE_RESPONSE && !extra.is_empty() {
        h.on_contact_response(ctx, &snap, extra);
    }
    true // send reciprocal path if necessary
}

/// `BaseChatMesh::handleReturnPathRetry`: sends a reciprocal path to the contact, directly, after
/// [`RETURN_PATH_RETRY_DELAY_MS`].
pub fn default_handle_return_path_retry<H: ChatHandler + ?Sized>(
    h: &H,
    ctx: &mut ChatCtx<'_, '_>,
    contact: &ContactInfo,
    path: &[u8],
    path_len: u8,
) {
    let Some(idx) = ctx.tables.contact_index(&contact.id.pub_key, PUB_KEY_SIZE) else {
        return;
    };
    let Some(secret) = ctx.secret_for(idx) else {
        return;
    };
    let c = &ctx.tables.contacts[idx];
    let env = h.contact_envelope(contact);
    if let Some(rp) =
        ctx.mesh
            .create_path_return(&c.id.pub_key, &secret, path, path_len, 0, &[], env)
    {
        ctx.mesh
            .send_direct(rp, &c.out_path, c.out_path_len, RETURN_PATH_RETRY_DELAY_MS);
    }
}

/// One keep-alive connection (`ConnectionInfo`).
#[derive(Clone, Copy, Debug, Default)]
struct Connection {
    server_id: Identity,
    next_ping: u32,
    last_activity: u32,
    keep_alive_millis: u32,
    expected_ack: u32,
}

impl Connection {
    const BLANK: Self = Self {
        server_id: Identity::new([0; PUB_KEY_SIZE]),
        next_ping: 0,
        last_activity: 0,
        keep_alive_millis: 0,
        expected_ack: 0,
    };

    fn free(&mut self) {
        self.keep_alive_millis = 0;
        self.next_ping = 0;
        self.expected_ack = 0;
        self.last_activity = 0;
    }
}

/// State of `BaseChatMesh` that is not a table.
#[derive(Debug)]
struct Misc {
    txt_send_timeout: Option<u32>,
    unique: UniqueTime,
    connections: [Connection; MAX_CONNECTIONS],
    /// `_pendingLoopback`: an imported advert waiting for [`MeshHandler::on_maintenance`].
    loopback: Option<Packet>,
}

impl Misc {
    const fn new() -> Self {
        Self {
            txt_send_timeout: None,
            unique: UniqueTime::new(),
            connections: [Connection::BLANK; MAX_CONNECTIONS],
            loopback: None,
        }
    }
}

/// True once `now` is strictly past `t` (`millisHasNowPassed`).
fn has_passed(now: u32, t: u32) -> bool {
    (now.wrapping_sub(t) as i32) > 0
}

/// Milliseconds from `now` until `has_passed(.., t)` first holds.
fn until_passed(now: u32, t: u32) -> u32 {
    let d = t.wrapping_sub(now) as i32;
    if d >= 0 { d as u32 + 1 } else { 0 }
}

/// SHA-256 over the parts, first 4 bytes (`Utils::sha256(dest, 4, ..)`).
fn sha256_4(parts: &[&[u8]]) -> [u8; 4] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// The path bytes of a received packet.
fn packet_path(p: &Packet) -> &[u8] {
    &p.path[..p.path_byte_len().min(MAX_PATH_SIZE)]
}

/// The contact and channel tables, borrowed from a [`ChatMesh`]. They need no mesh and no
/// handler, so storage code can use them directly ([`ChatMesh::tables`]).
pub struct ChatTables<'a> {
    contacts: &'a mut VecView<ContactInfo>,
    channels: &'a mut [ChannelDetails],
    num_channels: &'a mut usize,
}

impl fmt::Debug for ChatTables<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatTables")
            .field("contacts", &self.contacts.len())
            .field("channels", &self.channels.len())
            .finish()
    }
}

impl ChatTables<'_> {
    // ---- contacts --------------------------------------------------------------------------

    /// All contacts in table order, including transient and empty slots.
    pub fn contacts(&self) -> &[ContactInfo] {
        self.contacts.as_slice()
    }

    /// All contacts, mutably.
    pub fn contacts_mut(&mut self) -> &mut [ContactInfo] {
        self.contacts.as_mut_slice()
    }

    /// Number of used slots (`getNumContacts`; ZephCore counts transient ones too).
    pub fn num_contacts(&self) -> usize {
        self.contacts.len()
    }

    /// Total slots, real and transient.
    pub fn capacity(&self) -> usize {
        self.contacts.capacity()
    }

    /// The `idx`th contact (`getContactByIdx`).
    pub fn get_contact_by_idx(&self, idx: usize) -> Option<&ContactInfo> {
        self.contacts.get(idx)
    }

    /// Empties the table (`resetContacts`).
    pub fn reset_contacts(&mut self) {
        self.contacts.clear();
    }

    /// Appends a contact restored from storage, with no replacement policy and no callbacks.
    /// False if every slot is used.
    pub fn load_contact(&mut self, mut contact: ContactInfo) -> bool {
        contact.clear_shared_secret();
        self.contacts.push(contact).is_ok()
    }

    /// Index of the first contact whose key starts with the first `prefix_len` bytes of
    /// `pub_key`; empty slots never match. `None` if `prefix_len` exceeds the key or the slice.
    pub fn contact_index(&self, pub_key: &[u8], prefix_len: usize) -> Option<usize> {
        if prefix_len > PUB_KEY_SIZE {
            return None;
        }
        let prefix = pub_key.get(..prefix_len)?;
        self.contacts
            .iter()
            .position(|c| !c.is_empty_slot() && c.id.pub_key[..prefix_len] == *prefix)
    }

    /// `lookupContactByPubKey`.
    pub fn lookup_contact_by_pub_key(
        &mut self,
        pub_key: &[u8],
        prefix_len: usize,
    ) -> Option<&mut ContactInfo> {
        let i = self.contact_index(pub_key, prefix_len)?;
        self.contacts.get_mut(i)
    }

    /// First contact whose name starts with `name_prefix` (`searchContactsByPrefix`); an empty
    /// prefix matches the first named contact.
    pub fn search_contacts_by_prefix(&mut self, name_prefix: &[u8]) -> Option<&mut ContactInfo> {
        let prefix = c_str(name_prefix);
        self.contacts
            .iter_mut()
            .find(|c| !c.is_empty_slot() && c.name[0] != 0 && c.name.starts_with(prefix))
    }

    /// Removes the contact with this key, keeping the order of the rest (`removeContact`).
    pub fn remove_contact(&mut self, id: &Identity) -> bool {
        let Some(i) = self
            .contacts
            .iter()
            .position(|c| !c.is_empty_slot() && c.id == *id)
        else {
            return false;
        };
        self.contacts.remove(i);
        true
    }

    /// Forgets the path to a contact, so the next send floods (`resetPathTo`).
    pub fn reset_path(&mut self, pub_key: &[u8; PUB_KEY_SIZE]) -> bool {
        match self.lookup_contact_by_pub_key(pub_key, PUB_KEY_SIZE) {
            Some(c) => {
                c.reset_path();
                true
            }
            None => false,
        }
    }

    /// Visits the `last_n` contacts with the newest adverts first, all of them for 0
    /// (`scanRecentContacts`). Equal timestamps go in table order.
    pub fn scan_recent_contacts(&self, last_n: usize, mut visit: impl FnMut(&ContactInfo)) {
        let n = self.contacts.len();
        let last_n = if last_n == 0 { n } else { last_n.min(n) };
        // Selection by (timestamp desc, index asc): no scratch table needed.
        let mut prev: Option<usize> = None;
        for _ in 0..last_n {
            let after_prev = |i: usize, c: &ContactInfo| match prev {
                None => true,
                Some(p) => {
                    let pt = self.contacts[p].last_advert_timestamp;
                    c.last_advert_timestamp < pt || (c.last_advert_timestamp == pt && i > p)
                }
            };
            let mut best: Option<usize> = None;
            for (i, c) in self.contacts.iter().enumerate() {
                if !after_prev(i, c) {
                    continue;
                }
                if best.is_none_or(|b| {
                    c.last_advert_timestamp > self.contacts[b].last_advert_timestamp
                }) {
                    best = Some(i);
                }
            }
            let Some(b) = best else { return };
            visit(&self.contacts[b]);
            prev = Some(b);
        }
    }

    // ---- channels --------------------------------------------------------------------------

    /// All channel slots, including empty ones.
    pub fn channels(&self) -> &[ChannelDetails] {
        self.channels
    }

    /// Highest used channel slot plus one (ZephCore keeps it current in `setChannel`).
    pub fn num_channels(&self) -> usize {
        *self.num_channels
    }

    /// The `idx`th channel slot (`getChannel`).
    pub fn channel(&self, idx: usize) -> Option<&ChannelDetails> {
        self.channels.get(idx)
    }

    /// Adds a channel from a base64 PSK of 16 or 32 bytes (upstream `addChannel`); returns its
    /// slot. `None` if the table is full or the PSK does not decode to 16 or 32 bytes (the table
    /// is left unchanged).
    pub fn add_channel(&mut self, name: &[u8], psk_base64: &[u8]) -> Option<usize> {
        let d = ChannelDetails::from_psk_base64(name, psk_base64)?;
        self.push_channel(d)
    }

    /// As [`add_channel`](Self::add_channel) with a raw 16 or 32 byte PSK (ZephCore).
    pub fn add_channel_psk(&mut self, name: &[u8], psk: &[u8]) -> Option<usize> {
        let d = ChannelDetails::from_psk(name, psk)?;
        self.push_channel(d)
    }

    fn push_channel(&mut self, d: ChannelDetails) -> Option<usize> {
        let i = *self.num_channels;
        *self.channels.get_mut(i)? = d;
        *self.num_channels += 1;
        Some(i)
    }

    /// Replaces slot `idx` and recomputes its hash from the secret (`setChannel`); false if out
    /// of range.
    pub fn set_channel(&mut self, idx: usize, src: &ChannelDetails) -> bool {
        let Some(slot) = self.channels.get_mut(idx) else {
            return false;
        };
        *slot = src.clone();
        slot.channel.hash[0] = ChannelDetails::hash_for_secret(&slot.channel.secret);
        *self.num_channels = self
            .channels
            .iter()
            .rposition(|c| c.name[0] != 0 || !c.is_empty_slot())
            .map_or(0, |i| i + 1);
        true
    }

    /// Slot whose secret equals `ch`'s (`findChannelIdx`).
    pub fn find_channel_idx(&self, ch: &GroupChannel) -> Option<usize> {
        self.channels
            .iter()
            .position(|c| bool::from(c.channel.secret.ct_eq(&ch.secret)))
    }
}

/// What a [`ChatHandler`] callback or role code works with: the mesh context, the tables and
/// the sending API of `BaseChatMesh`.
pub struct ChatCtx<'a, 'm> {
    mesh: &'a mut MeshCtx<'m>,
    tables: ChatTables<'a>,
    misc: &'a mut Misc,
}

impl fmt::Debug for ChatCtx<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatCtx")
            .field("tables", &self.tables)
            .finish_non_exhaustive()
    }
}

impl<'a, 'm> ChatCtx<'a, 'm> {
    /// The mesh context, for packets this API does not cover.
    pub fn mesh(&mut self) -> &mut MeshCtx<'m> {
        self.mesh
    }

    /// The contact and channel tables.
    pub fn tables(&mut self) -> &mut ChatTables<'a> {
        &mut self.tables
    }

    /// The contact table.
    pub fn contacts(&self) -> &[ContactInfo] {
        self.tables.contacts()
    }

    /// The shared secret with contact `idx`, copied out so the mesh can be used meanwhile.
    fn secret_for(&mut self, idx: usize) -> Option<Zeroizing<[u8; 32]>> {
        let c = self.tables.contacts.get_mut(idx)?;
        let s = c.shared_secret(self.mesh.self_id())?;
        Some(Zeroizing::new(*s.as_bytes()))
    }

    fn live_idx(&self, key: &[u8; PUB_KEY_SIZE]) -> Result<usize, SendError> {
        self.tables
            .contact_index(key, PUB_KEY_SIZE)
            .ok_or(SendError::UnknownContact)
    }

    /// The next unique message timestamp from ChatMesh's single `UniqueTime`
    /// (upstream `getRTCClock()->getCurrentTimeUnique()`); roles use this so all
    /// outgoing timestamps come from one generator.
    pub fn unique_time(&mut self) -> u32 {
        self.misc.unique.next(&*self.mesh.rtc())
    }

    // ---- sending ---------------------------------------------------------------------------

    /// Floods or sends direct to contact `idx` and returns the route and the estimated timeout
    /// (the tail every `send*` shares upstream).
    fn dispatch_to<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        idx: usize,
        pkt: PacketHandle,
    ) -> Result<(SendRoute, u32), SendError> {
        let airtime = self.mesh.airtime_ms(self.mesh.packet(&pkt).raw_len());
        let Some(c) = self.tables.contacts.get(idx) else {
            self.mesh.release(pkt);
            return Err(SendError::UnknownContact);
        };
        if c.out_path_len == OUT_PATH_UNKNOWN {
            let recipient = c.snapshot();
            h.send_flood_scoped_contact(self.mesh, &recipient, pkt, 0);
            Ok((SendRoute::Flood, h.calc_flood_timeout_millis_for(airtime)))
        } else {
            self.mesh.send_direct(pkt, &c.out_path, c.out_path_len, 0);
            Ok((
                SendRoute::Direct,
                h.calc_direct_timeout_millis_for(airtime, c.out_path_len),
            ))
        }
    }

    /// Sends a plain text message (`sendMessage`). `attempt` is the retry number (above 3 it is
    /// also hidden at the end of the payload). The ACK to wait for is in `token`; the send
    /// timeout is armed, and fires [`ChatHandler::on_send_timeout`] from `on_maintenance`.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLong`] for text over [`MAX_TEXT_LEN`] (`MAX_TEXT_LEN - 2` when
    /// `attempt > 3`), [`SendError::UnknownContact`], [`SendError::BadKey`],
    /// [`SendError::NoPacket`].
    pub fn send_message<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        timestamp: u32,
        attempt: u8,
        text: &[u8],
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        let text = c_str(text);
        if text.len() > MAX_TEXT_LEN || (attempt > 3 && text.len() > MAX_TEXT_LEN - 2) {
            return Err(SendError::TooLong);
        }
        let mut temp = [0u8; 5 + MAX_TEXT_LEN + 2];
        temp[..4].copy_from_slice(&timestamp.to_le_bytes());
        temp[4] = attempt & 3;
        temp[5..5 + text.len()].copy_from_slice(text);
        let mut len = 5 + text.len();
        // the ACK the recipient will compute
        let ack = u32::from_le_bytes(sha256_4(&[
            &temp[..len],
            &self.mesh.self_id().identity().pub_key,
        ]));
        if attempt > 3 {
            temp[len] = 0; // null terminator
            temp[len + 1] = attempt; // hide attempt number at tail end of payload
            len += 2;
        }
        let secret = self.secret_for(idx).ok_or(SendError::BadKey)?;
        let id = self.tables.contacts[idx].id;
        let env = h.contact_envelope(&self.tables.contacts[idx].snapshot());
        let pkt = self
            .mesh
            .create_datagram(PAYLOAD_TYPE_TXT_MSG, &id, &secret, &temp[..len], env)
            .ok_or(SendError::NoPacket)?;
        let (route, est) = self.dispatch_to(h, idx, pkt)?;
        self.misc.txt_send_timeout = Some(self.mesh.millis().wrapping_add(est));
        Ok(Sent {
            route,
            est_timeout_ms: est,
            token: ack,
        })
    }

    /// Sends text of another `TXT_TYPE_*`, such as a CLI command (`sendCommandData`). Arms the
    /// send timeout like [`send_message`](Self::send_message); `token` is 0.
    ///
    /// # Errors
    ///
    /// As [`send_message`](Self::send_message), with a limit of [`MAX_TEXT_LEN`].
    pub fn send_command_data<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        timestamp: u32,
        attempt: u8,
        txt_type: u8,
        text: &[u8],
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        let text = c_str(text);
        if text.len() > MAX_TEXT_LEN {
            return Err(SendError::TooLong);
        }
        let mut temp = [0u8; 5 + MAX_TEXT_LEN];
        temp[..4].copy_from_slice(&timestamp.to_le_bytes());
        temp[4] = (attempt & 3) | txt_type.wrapping_shl(2);
        temp[5..5 + text.len()].copy_from_slice(text);
        let secret = self.secret_for(idx).ok_or(SendError::BadKey)?;
        let id = self.tables.contacts[idx].id;
        let env = h.contact_envelope(&self.tables.contacts[idx].snapshot());
        let pkt = self
            .mesh
            .create_datagram(
                PAYLOAD_TYPE_TXT_MSG,
                &id,
                &secret,
                &temp[..5 + text.len()],
                env,
            )
            .ok_or(SendError::NoPacket)?;
        let (route, est) = self.dispatch_to(h, idx, pkt)?;
        self.misc.txt_send_timeout = Some(self.mesh.millis().wrapping_add(est));
        Ok(Sent {
            route,
            est_timeout_ms: est,
            token: 0,
        })
    }

    /// Floods `<sender_name>: <text>` to a channel (`sendGroupMessage`). The whole text is cut
    /// to [`MAX_TEXT_LEN`] bytes. Sends no ACK and arms no timeout.
    ///
    /// # Errors
    ///
    /// [`SendError::NoPacket`] when the pool is empty.
    pub fn send_group_message<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        timestamp: u32,
        channel: &GroupChannel,
        sender_name: &[u8],
        text: &[u8],
    ) -> Result<(), SendError> {
        let mut temp = [0u8; 5 + MAX_TEXT_LEN];
        temp[..4].copy_from_slice(&timestamp.to_le_bytes());
        temp[4] = TXT_TYPE_PLAIN;
        let mut n = 0;
        for part in [c_str(sender_name), b": ", text] {
            let take = part.len().min(MAX_TEXT_LEN - n);
            temp[5 + n..5 + n + take].copy_from_slice(&part[..take]);
            n += take;
        }
        let pkt = self
            .mesh
            .create_group_datagram(
                PAYLOAD_TYPE_GRP_TXT,
                channel,
                &temp[..5 + n],
                h.channel_envelope(channel),
            )
            .ok_or(SendError::NoPacket)?;
        h.send_flood_scoped_channel(self.mesh, channel, pkt, 0);
        Ok(())
    }

    /// Sends a group datagram (`sendGroupData`): flooded if `path_len` is [`OUT_PATH_UNKNOWN`],
    /// else along `path`.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLong`] over [`MAX_GROUP_DATA_LENGTH`], [`SendError::NoPacket`].
    pub fn send_group_data<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        channel: &GroupChannel,
        path: &[u8],
        path_len: u8,
        data_type: u16,
        data: &[u8],
    ) -> Result<(), SendError> {
        if data.len() > MAX_GROUP_DATA_LENGTH {
            return Err(SendError::TooLong);
        }
        let mut temp = [0u8; 3 + MAX_GROUP_DATA_LENGTH];
        temp[..2].copy_from_slice(&data_type.to_le_bytes());
        temp[2] = data.len() as u8; // at most MAX_GROUP_DATA_LENGTH, which fits
        temp[3..3 + data.len()].copy_from_slice(data);
        let pkt = self
            .mesh
            .create_group_datagram(
                PAYLOAD_TYPE_GRP_DATA,
                channel,
                &temp[..3 + data.len()],
                h.channel_envelope(channel),
            )
            .ok_or(SendError::NoPacket)?;
        if path_len == OUT_PATH_UNKNOWN {
            h.send_flood_scoped_channel(self.mesh, channel, pkt, 0);
        } else {
            self.mesh.send_direct(pkt, path, path_len, 0);
        }
        Ok(())
    }

    /// Logs in to a server or room with an ANON_REQ (`sendLogin`). The password is cut to
    /// [`MAX_PASSWORD_LEN`]; a room also gets the contact's `sync_since`. `token` is 0.
    ///
    /// # Errors
    ///
    /// [`SendError::UnknownContact`], [`SendError::BadKey`], [`SendError::NoPacket`].
    pub fn send_login<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        password: &[u8],
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        let now = self.unique_time();
        let mut temp = [0u8; 8 + MAX_PASSWORD_LEN];
        temp[..4].copy_from_slice(&now.to_le_bytes());
        let c = &self.tables.contacts[idx];
        let mut n = 4;
        if c.adv_type == ADV_TYPE_ROOM {
            temp[4..8].copy_from_slice(&c.sync_since.to_le_bytes());
            n = 8;
        }
        let pw = c_str(password);
        let pw = &pw[..pw.len().min(MAX_PASSWORD_LEN)];
        temp[n..n + pw.len()].copy_from_slice(pw);
        n += pw.len();
        self.send_anon(h, idx, &temp[..n], 0)
    }

    /// Sends an ANON_REQ carrying `data` after a unique tag (`sendAnonReq`); `token` is the tag.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLong`] if the tag and data do not fit a packet, plus those of
    /// [`send_login`](Self::send_login).
    pub fn send_anon_req<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        data: &[u8],
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        if 4 + data.len() > MAX_PACKET_PAYLOAD {
            return Err(SendError::TooLong);
        }
        let tag = self.unique_time();
        let mut temp = [0u8; MAX_PACKET_PAYLOAD];
        temp[..4].copy_from_slice(&tag.to_le_bytes());
        temp[4..4 + data.len()].copy_from_slice(data);
        self.send_anon(h, idx, &temp[..4 + data.len()], tag)
    }

    fn send_anon<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        idx: usize,
        data: &[u8],
        token: u32,
    ) -> Result<Sent, SendError> {
        let secret = self.secret_for(idx).ok_or(SendError::BadKey)?;
        let id = self.tables.contacts[idx].id;
        let env = h.contact_envelope(&self.tables.contacts[idx].snapshot());
        let pkt = self
            .mesh
            .create_anon_datagram(PAYLOAD_TYPE_ANON_REQ, &id, &secret, data, env)
            .ok_or(SendError::NoPacket)?;
        let (route, est) = self.dispatch_to(h, idx, pkt)?;
        Ok(Sent {
            route,
            est_timeout_ms: est,
            token,
        })
    }

    /// Sends a REQ of a given type with a unique tag and a random blob (`sendRequest`); `token`
    /// is the tag.
    ///
    /// # Errors
    ///
    /// [`SendError::UnknownContact`], [`SendError::BadKey`], [`SendError::NoPacket`].
    pub fn send_request<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        req_type: u8,
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        let tag = self.unique_time();
        let mut temp = [0u8; 13];
        temp[..4].copy_from_slice(&tag.to_le_bytes());
        temp[4] = req_type; // temp[5..9] reserved, possibly for a 'since' parameter
        self.mesh.rng().fill_bytes(&mut temp[9..]); // helps make the packet hash unique
        self.send_req(h, idx, &temp, tag)
    }

    /// Sends a REQ with a unique tag followed by `req_data` (`sendRequest` with data); `token`
    /// is the tag.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLong`] for more than `MAX_PACKET_PAYLOAD - 16` bytes, plus those of
    /// [`send_request`](Self::send_request).
    pub fn send_request_data<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        to: &[u8; PUB_KEY_SIZE],
        req_data: &[u8],
    ) -> Result<Sent, SendError> {
        let idx = self.live_idx(to)?;
        if req_data.len() > MAX_PACKET_PAYLOAD - 16 {
            return Err(SendError::TooLong);
        }
        let tag = self.unique_time();
        let mut temp = [0u8; MAX_PACKET_PAYLOAD];
        temp[..4].copy_from_slice(&tag.to_le_bytes());
        temp[4..4 + req_data.len()].copy_from_slice(req_data);
        self.send_req(h, idx, &temp[..4 + req_data.len()], tag)
    }

    fn send_req<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        idx: usize,
        data: &[u8],
        tag: u32,
    ) -> Result<Sent, SendError> {
        let secret = self.secret_for(idx).ok_or(SendError::BadKey)?;
        let id = self.tables.contacts[idx].id;
        let env = h.contact_envelope(&self.tables.contacts[idx].snapshot());
        let pkt = self
            .mesh
            .create_datagram(PAYLOAD_TYPE_REQ, &id, &secret, data, env)
            .ok_or(SendError::NoPacket)?;
        let (route, est) = self.dispatch_to(h, idx, pkt)?;
        Ok(Sent {
            route,
            est_timeout_ms: est,
            token: tag,
        })
    }

    /// Forgets the path to a contact (`resetPathTo`).
    pub fn reset_path(&mut self, pub_key: &[u8; PUB_KEY_SIZE]) -> bool {
        self.tables.reset_path(pub_key)
    }

    /// A signed advert of this node as a chat client, with an optional location in degrees
    /// (`createSelfAdvert`). The caller sends it.
    pub fn create_self_advert(
        &mut self,
        name: &[u8],
        lat_lon: Option<(f64, f64)>,
    ) -> Option<PacketHandle> {
        let mut b = AdvertDataBuilder::new(ADV_TYPE_CHAT).name(name);
        if let Some((lat, lon)) = lat_lon {
            b = b.lat_lon_degrees(lat, lon);
        }
        let mut app = [0u8; MAX_ADVERT_DATA_SIZE];
        let n = b.encode_to(&mut app);
        self.mesh.create_advert(&app[..n])
    }

    // ---- contacts that need the handler ---------------------------------------------------

    /// A slot for a new contact (`allocateContactSlot`): a free one, else (if
    /// `transient_only` or the handler agrees) the least recently heard evictable one. Only
    /// transient slots are recycled for transient contacts; real ones never evict favourites or
    /// transient slots.
    fn allocate_contact_slot<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        transient_only: bool,
    ) -> Option<usize> {
        let cap = self.tables.capacity();
        let max_slots = if transient_only {
            cap
        } else {
            cap.saturating_sub(MAX_ANON_CONTACTS)
        };
        let n = self.tables.num_contacts();
        if n < max_slots {
            self.tables.contacts.push(ContactInfo::default()).ok()?;
            return Some(n);
        }
        if !(transient_only || h.should_overwrite_when_full()) {
            return None;
        }
        let mut oldest: Option<(usize, u32)> = None;
        let mut oldest_lastmod = u32::MAX;
        for (i, c) in self.tables.contacts.iter().enumerate() {
            let eligible = if transient_only {
                c.adv_type == ADV_TYPE_NONE
            } else {
                !c.is_fav() && c.adv_type != ADV_TYPE_NONE
            };
            if eligible && c.lastmod < oldest_lastmod {
                oldest_lastmod = c.lastmod;
                oldest = Some((i, c.lastmod));
            }
        }
        let (i, _) = oldest?;
        if !transient_only {
            let key = self.tables.contacts[i].id.pub_key;
            h.on_contact_overwrite(self, &key); // not for a recycled transient slot
        }
        Some(i)
    }

    /// Adds a contact (`addContact`), replacing the least recently heard one if the table is
    /// full and the handler allows it. A contact of type `ADV_TYPE_NONE` takes a transient slot.
    /// False if there is no room.
    pub fn add_contact<H: ChatHandler + ?Sized>(
        &mut self,
        h: &mut H,
        contact: ContactInfo,
    ) -> bool {
        let Some(i) = self.allocate_contact_slot(h, contact.adv_type == ADV_TYPE_NONE) else {
            return false;
        };
        let Some(slot) = self.tables.contacts.get_mut(i) else {
            return false;
        };
        *slot = contact;
        slot.clear_shared_secret();
        true
    }

    /// Sets the clock from the newest contact (`bootstrapRTCfromContacts`); true if it was set.
    pub fn bootstrap_rtc_from_contacts(&mut self) -> bool {
        let latest = self
            .tables
            .contacts
            .iter()
            .map(|c| c.lastmod)
            .max()
            .unwrap_or(0);
        latest != 0
            && self
                .mesh
                .rtc()
                .set(latest.wrapping_add(1), TimeSource::ClockReboot)
                .is_ok()
    }

    /// Queues a raw advert packet, as exported by [`ChatMesh::export_contact`], to be processed
    /// as if it had just been received (`importContact`). False if it does not parse, is not an
    /// advert, or another import is still pending. The advert is handled by the next
    /// [`MeshHandler::on_maintenance`] ([`ChatMesh::ms_until_maintenance`] reports it as due).
    pub fn import_contact(&mut self, raw: &[u8]) -> bool {
        if self.misc.loopback.is_some() {
            return false;
        }
        let mut pkt = Packet::new();
        if pkt.read_from(raw).is_err() || pkt.payload_type() != PAYLOAD_TYPE_ADVERT {
            return false;
        }
        pkt.header |= ROUTE_TYPE_FLOOD; // simulate it being received flood-mode
        self.mesh.tables().clear(&pkt); // so we can receive/process it again
        self.misc.loopback = Some(pkt);
        true
    }

    // ---- connections -----------------------------------------------------------------------

    /// Starts keeping a connection to a server alive with periodic requests
    /// (`startConnection`). False if the table is full.
    pub fn start_connection(&mut self, contact: &ContactInfo, keep_alive_secs: u16) -> bool {
        let mut use_idx = None;
        for (i, c) in self.misc.connections.iter().enumerate() {
            if c.keep_alive_millis == 0 {
                use_idx = Some(i); // free slot
            } else if c.server_id == contact.id {
                use_idx = Some(i); // already in table
                break;
            }
        }
        let Some(i) = use_idx else {
            return false;
        };
        let now = self.mesh.millis();
        let rtc = self.mesh.rtc().now();
        let interval = u32::from(keep_alive_secs) * 1000;
        self.misc.connections[i] = Connection {
            server_id: contact.id,
            next_ping: now.wrapping_add(interval),
            last_activity: rtc,
            keep_alive_millis: interval,
            expected_ack: 0,
        };
        true
    }

    /// Stops the connection to this server (`stopConnection`).
    pub fn stop_connection(&mut self, pub_key: &[u8; PUB_KEY_SIZE]) {
        if let Some(c) = self
            .misc
            .connections
            .iter_mut()
            .find(|c| c.server_id.pub_key == *pub_key)
        {
            c.free();
        }
    }

    /// Whether a connection to this server is active (`hasConnectionTo`).
    pub fn has_connection_to(&self, pub_key: &[u8; PUB_KEY_SIZE]) -> bool {
        self.misc
            .connections
            .iter()
            .any(|c| c.keep_alive_millis > 0 && c.server_id.pub_key == *pub_key)
    }

    /// Notes that the server was heard from and delays the next keep-alive
    /// (`markConnectionActive`).
    pub fn mark_connection_active(&mut self, contact: &ContactInfo) {
        let now = self.mesh.millis();
        let rtc = self.mesh.rtc().now();
        if let Some(c) = self
            .misc
            .connections
            .iter_mut()
            .find(|c| c.keep_alive_millis > 0 && c.server_id == contact.id)
        {
            c.last_activity = rtc;
            c.next_ping = now.wrapping_add(c.keep_alive_millis);
        }
    }

    /// Matches an ACK against pending keep-alives (`checkConnectionsAck`); returns the index of
    /// the server's contact. An expected ACK of 0 (none pending) never matches.
    pub fn check_connections_ack(&mut self, data: &[u8; 4]) -> Option<usize> {
        let ack = u32::from_le_bytes(*data);
        let now = self.mesh.millis();
        let rtc = self.mesh.rtc().now();
        let c =
            self.misc.connections.iter_mut().find(|c| {
                c.keep_alive_millis > 0 && c.expected_ack != 0 && c.expected_ack == ack
            })?;
        c.expected_ack = 0;
        c.last_activity = rtc;
        c.next_ping = now.wrapping_add(c.keep_alive_millis);
        let key = c.server_id.pub_key;
        self.tables.contact_index(&key, PUB_KEY_SIZE)
    }

    /// Drops lost connections and sends due keep-alive requests (`checkConnections`).
    fn check_connections<H: ChatHandler + ?Sized>(&mut self, h: &H) {
        for i in 0..MAX_CONNECTIONS {
            let c = self.misc.connections[i];
            if c.keep_alive_millis == 0 {
                continue; // unused slot
            }
            let now_rtc = self.mesh.rtc().now();
            let expire_secs = (c.keep_alive_millis / 1000) * 5 / 2; // 2.5 x keep_alive interval
            if now_rtc >= c.last_activity.saturating_add(expire_secs) {
                self.misc.connections[i].free(); // connection now lost
                continue;
            }
            if !has_passed(self.mesh.millis(), c.next_ping) {
                continue;
            }
            let Some(idx) = self
                .tables
                .contact_index(&c.server_id.pub_key, PUB_KEY_SIZE)
            else {
                continue; // contact not found
            };
            let contact = &self.tables.contacts[idx];
            if contact.out_path_len == OUT_PATH_UNKNOWN {
                continue; // no out_path
            }
            let mut data = [0u8; 9];
            let stamp = self.unique_time();
            data[..4].copy_from_slice(&stamp.to_le_bytes());
            data[4] = REQ_TYPE_KEEP_ALIVE;
            data[5..].copy_from_slice(&self.tables.contacts[idx].sync_since.to_le_bytes());
            let ack = sha256_4(&[&data, &self.mesh.self_id().identity().pub_key]);
            self.misc.connections[i].expected_ack = u32::from_le_bytes(ack);

            if let Some(secret) = self.secret_for(idx) {
                let contact = &self.tables.contacts[idx];
                let env = h.contact_envelope(&contact.snapshot());
                if let Some(pkt) =
                    self.mesh
                        .create_datagram(PAYLOAD_TYPE_REQ, &contact.id, &secret, &data, env)
                {
                    self.mesh
                        .send_direct(pkt, &contact.out_path, contact.out_path_len, 0);
                }
            }
            // schedule next KEEP_ALIVE
            self.misc.connections[i].next_ping =
                self.mesh.millis().wrapping_add(c.keep_alive_millis);
        }
    }
}

/// The chat engine: handler, tables, and a [`MeshHandler`] for [`crate::mesh::Mesh`].
///
/// `C` is the number of contact slots in total (upstream's `MAX_CONTACTS + MAX_ANON_CONTACTS`):
/// a real contact is only added while fewer than `C - MAX_ANON_CONTACTS` are in use, so the
/// last [`MAX_ANON_CONTACTS`] slots are for transient contacts. `CH` is the number of channel slots
/// (`MAX_GROUP_CHANNELS`).
pub struct ChatMesh<H, const C: usize, const CH: usize> {
    handler: H,
    /// Public key of the identity the cached contact secrets belong to; the cache is dropped
    /// when the mesh's identity differs.
    secret_owner: Option<[u8; PUB_KEY_SIZE]>,
    contacts: Vec<ContactInfo, C>,
    channels: [ChannelDetails; CH],
    num_channels: usize,
    misc: Misc,
}

impl<H: fmt::Debug, const C: usize, const CH: usize> fmt::Debug for ChatMesh<H, C, CH> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatMesh")
            .field("handler", &self.handler)
            .field("contacts", &self.contacts.len())
            .field("channels", &self.num_channels)
            .finish_non_exhaustive()
    }
}

/// Drops every cached contact secret unless it was computed for `self_id`.
fn sync_secret_owner(
    contacts: &mut [ContactInfo],
    owner: &mut Option<[u8; PUB_KEY_SIZE]>,
    self_id: &LocalIdentity,
) {
    let key = self_id.identity().pub_key;
    if *owner != Some(key) {
        for c in contacts {
            c.clear_shared_secret();
        }
        *owner = Some(key);
    }
}

impl<H: ChatHandler, const C: usize, const CH: usize> ChatMesh<H, C, CH> {
    /// A chat engine with empty tables. Contact secrets are computed from the identity the
    /// mesh passes in, and dropped if that identity changes.
    ///
    /// `const`, and all-zero whenever `handler` is, so a role can live in `.bss`.
    pub const fn new(handler: H) -> Self {
        const { assert!(C > MAX_ANON_CONTACTS, "C must leave room for real contacts") };
        Self {
            handler,
            secret_owner: None,
            contacts: Vec::new(),
            channels: [const { ChannelDetails::BLANK }; CH],
            num_channels: 0,
            misc: Misc::new(),
        }
    }

    /// The handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// The handler, mutably.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// Splits into the handler and a [`ChatCtx`] over the tables.
    fn parts<'a, 'm>(&'a mut self, mesh: &'a mut MeshCtx<'m>) -> (&'a mut H, ChatCtx<'a, 'm>) {
        let Self {
            handler,
            contacts,
            channels,
            num_channels,
            misc,
            secret_owner,
        } = self;
        sync_secret_owner(contacts, secret_owner, mesh.self_id());
        (
            handler,
            ChatCtx {
                mesh,
                tables: ChatTables {
                    contacts: contacts.as_mut_view(),
                    channels: &mut channels[..],
                    num_channels,
                },
                misc,
            },
        )
    }

    /// The tables, for code that needs no mesh (storage load and save).
    pub fn tables(&mut self) -> ChatTables<'_> {
        ChatTables {
            contacts: self.contacts.as_mut_view(),
            channels: &mut self.channels[..],
            num_channels: &mut self.num_channels,
        }
    }

    /// Runs role code with the handler and a [`ChatCtx`], typically inside
    /// [`crate::mesh::Mesh::with_ctx`].
    pub fn with_chat<T>(
        &mut self,
        mesh: &mut MeshCtx<'_>,
        f: impl FnOnce(&mut H, &mut ChatCtx<'_, '_>) -> T,
    ) -> T {
        let (h, mut ctx) = self.parts(mesh);
        f(h, &mut ctx)
    }

    /// Reads the stored raw advert of a contact into `dest` (`exportContact`); returns its
    /// length, 0 if there is none.
    pub fn export_contact(&mut self, pub_key: &[u8; PUB_KEY_SIZE], dest: &mut [u8]) -> usize {
        self.handler.get_blob_by_key(pub_key, dest).min(dest.len())
    }

    /// Sends the stored raw advert of a contact to neighbours only (`shareContactZeroHop`).
    /// False if none is stored, it is not an advert, or the pool is empty.
    pub fn share_contact_zero_hop(
        &mut self,
        mesh: &mut MeshCtx<'_>,
        pub_key: &[u8; PUB_KEY_SIZE],
    ) -> bool {
        let mut buf = [0u8; MAX_TRANS_UNIT];
        let n = self
            .handler
            .get_blob_by_key(pub_key, &mut buf)
            .min(buf.len());
        if n == 0 {
            return false;
        }
        let Some(h) = mesh.obtain_new_packet() else {
            return false;
        };
        let p = mesh.packet_mut(&h);
        if p.read_from(&buf[..n]).is_err() || p.payload_type() != PAYLOAD_TYPE_ADVERT {
            mesh.release(h);
            return false;
        }
        mesh.send_zero_hop(h, Some([0, 0]), 0); // { 0, 0 } means 'send this nowhere'
        true
    }
}

/// `BaseChatMesh::populateContactFromAdvert`.
fn populate_contact(
    ci: &mut ContactInfo,
    id: &Identity,
    parser: &AdvertDataParser<'_>,
    timestamp: u32,
    now: u32,
) {
    *ci = ContactInfo::new(*id);
    ci.out_path_len = OUT_PATH_UNKNOWN;
    strncpy(&mut ci.name, parser.name());
    ci.adv_type = parser.adv_type();
    if parser.has_lat_lon() {
        ci.gps_lat = parser.lat_e6();
        ci.gps_lon = parser.lon_e6();
    }
    ci.last_advert_timestamp = timestamp;
    ci.lastmod = now;
}

/// `BaseChatMesh::onAdvertRecv`.
fn advert_recv<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    p: &Packet,
    id: &Identity,
    timestamp: u32,
    app_data: &[u8],
) {
    // ZephCore: a time sample from every verified advert, except share rebroadcasts.
    if !(p.has_transport_codes() && p.transport_codes == [0, 0]) {
        h.on_advert_time_sample(id, timestamp, p.path_hash_count());
    }

    let Some(parser) = AdvertDataParser::parse(app_data) else {
        return;
    };
    if !parser.has_name() {
        return;
    }
    // ZephCore 1.19.1 (BaseChatMesh.cpp onAdvertRecv): `ADV_TYPE_NONE` marks this node's own
    // temporary (anon request) slots, so an advert of that type is dropped here: no contact, no
    // path update, no discovered-contact push and no replay state. The time sample above is kept.
    if parser.adv_type() == ADV_TYPE_NONE {
        return;
    }

    let mut from = None;
    for (i, c) in ctx.tables.contacts.iter().enumerate() {
        if c.is_empty_slot() || c.id != *id {
            continue;
        }
        if timestamp <= c.last_advert_timestamp {
            return; // check for replay attacks!!
        }
        from = Some(i);
        break;
    }

    // save a copy of the raw advert packet (to support "Share..."), never with transport codes
    let mut raw = [0u8; MAX_TRANS_UNIT];
    let raw_len = {
        let mut q = p.clone();
        q.header = (q.header & !PH_ROUTE_MASK) | ROUTE_TYPE_FLOOD;
        q.write_to(&mut raw)
    };

    if let Some(i) = from
        && ctx.tables.contacts[i].adv_type == ADV_TYPE_NONE
    {
        // already in contacts, but from a temporary ANON_REQ: clear it and do the normal add
        ctx.tables.contacts[i] = ContactInfo::default();
        from = None;
    }

    let path = packet_path(p);
    let now = ctx.mesh.rtc().now();
    let idx = match from {
        Some(i) => i,
        None => {
            let mut ci = ContactInfo::default();
            populate_contact(&mut ci, id, &parser, timestamp, now);
            if !h.should_auto_add_contact_type(parser.adv_type()) {
                h.on_discovered_contact(ctx, &ci, true, p.path_len, path); // let UI know
                return;
            }
            // hop limit for new contacts: 0 no limit, 1 direct, N up to N-1 hops
            let max_hops = h.auto_add_max_hops();
            if max_hops > 0 && p.path_hash_count() >= max_hops {
                h.on_discovered_contact(ctx, &ci, true, p.path_len, path);
                return;
            }
            let Some(i) = ctx.allocate_contact_slot(h, false) else {
                h.on_discovered_contact(ctx, &ci, true, p.path_len, path);
                h.on_contacts_full(ctx);
                return;
            };
            ci.sync_since = 0;
            ctx.tables.contacts[i] = ci;
            i
        }
    };

    // update
    h.put_blob_by_key(&id.pub_key, &raw[..raw_len]);
    let c = &mut ctx.tables.contacts[idx];
    strncpy(&mut c.name, parser.name());
    c.adv_type = parser.adv_type();
    if parser.has_lat_lon() {
        c.gps_lat = parser.lat_e6();
        c.gps_lon = parser.lon_e6();
    }
    c.last_advert_timestamp = timestamp;
    c.lastmod = now;
    let snap = c.snapshot();
    // upstream's `is_new` is never set to true on this path
    h.on_discovered_contact(ctx, &snap, false, p.path_len, path);
}

/// A flood's `ACK`/`RESPONSE` carried in a PATH, or a plain ACK: the packet for [`send_ack_to`].
fn make_ack(ctx: &mut ChatCtx<'_, '_>, ack: &[u8]) -> Option<PacketHandle> {
    let first = u32::from_le_bytes(*ack.first_chunk::<4>()?);
    let h = ctx.mesh.create_ack(first)?;
    let p = ctx.mesh.packet_mut(&h);
    p.payload[..ack.len()].copy_from_slice(ack);
    p.payload_len = ack.len() as u8;
    Some(h)
}

fn make_multi_ack(ctx: &mut ChatCtx<'_, '_>, ack: &[u8], remaining: u8) -> Option<PacketHandle> {
    let first = u32::from_le_bytes(*ack.first_chunk::<4>()?);
    let h = ctx.mesh.create_multi_ack(first, remaining)?;
    let p = ctx.mesh.packet_mut(&h);
    p.payload[1..1 + ack.len()].copy_from_slice(ack);
    p.payload_len = (1 + ack.len()) as u8;
    Some(h)
}

/// `BaseChatMesh::sendAckTo`: `ack` is 4 to 6 bytes.
fn send_ack_to<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    dest: &ContactInfo,
    ack: &[u8],
) {
    if dest.out_path_len == OUT_PATH_UNKNOWN {
        if let Some(a) = make_ack(ctx, ack) {
            h.send_flood_scoped_contact(ctx.mesh, dest, a, TXT_ACK_DELAY_MS);
        }
        return;
    }
    let mut d = TXT_ACK_DELAY_MS;
    if h.extra_ack_transmit_count() > 0 {
        if let Some(a1) = make_multi_ack(ctx, ack, 1) {
            ctx.mesh
                .send_direct(a1, &dest.out_path, dest.out_path_len, d);
        }
        d += 300;
    }
    if let Some(a2) = make_ack(ctx, ack) {
        ctx.mesh
            .send_direct(a2, &dest.out_path, dest.out_path_len, d);
    }
}

/// ZephCore's ACK of a repeated text: one plain ACK, flooded to `dest` whatever its path (no
/// extra multipart ACK, as ZephCore's `createAck` and `sendFloodScoped`).
fn flood_ack_to<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    dest: &ContactInfo,
    ack: &[u8],
) {
    if let Some(a) = make_ack(ctx, ack) {
        h.send_flood_scoped_contact(ctx.mesh, dest, a, TXT_ACK_DELAY_MS);
    }
}

/// Floods a PATH back to `from` that carries `extra` (an ACK or a response).
fn send_path_return<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    from: &ContactInfo,
    secret: &[u8; 32],
    p: &Packet,
    (extra_type, extra): (u8, &[u8]),
    delay_ms: u32,
) {
    if let Some(pkt) = ctx.mesh.create_path_return(
        &from.id.pub_key,
        secret,
        packet_path(p),
        p.path_len,
        extra_type,
        extra,
        h.contact_envelope(from),
    ) {
        h.send_flood_scoped_contact(ctx.mesh, from, pkt, delay_ms);
    }
}

/// Replaces `from` with the table's current version of the same contact, if it is still there.
fn refresh(ctx: &ChatCtx<'_, '_>, idx: usize, from: &mut ContactInfo) {
    if let Some(c) = ctx.tables.contacts.get(idx)
        && c.id == from.id
    {
        *from = c.snapshot();
    }
}

/// `BaseChatMesh::onPeerDataRecv`.
fn peer_data_recv<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    p: &Packet,
    ty: u8,
    idx: usize,
    secret: &[u8; 32],
    data: &[u8],
) {
    let Some(mut from) = ctx.tables.contacts.get(idx).map(ContactInfo::snapshot) else {
        return;
    };
    let ts_at = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);

    if ty == PAYLOAD_TYPE_TXT_MSG && data.len() > 5 {
        let sender_timestamp = ts_at(0);
        let flags = data[4] >> 2; // message attempt number, and other flags
        // MeshCore 1.19: a text is valid UTF-8, then zero padding (its attempt number may follow
        // the NUL; a plain one may also carry ZephCore's padding hint, which stock 1.19 drops);
        // anything else, such as the random bytes of a MAC forgery, is dropped. A signed text
        // starts 4 bytes later.
        let text_ofs = if flags == TXT_TYPE_SIGNED_PLAIN { 9 } else { 5 };
        if data.len() < text_ofs
            || !is_valid_utf8_text_and_padding(&data[text_ofs..], flags == TXT_TYPE_PLAIN)
        {
            return;
        }
        let text = c_str(&data[5..]);

        match flags {
            TXT_TYPE_PLAIN => {
                let now = ctx.mesh.rtc().now();
                ctx.tables.contacts[idx].lastmod = now; // update last heard time
                from.lastmod = now;
                h.on_message_recv(ctx, &from, p, sender_timestamp, text);

                // the ACK: hash of timestamp + text + sender pub_key, proving we got it
                let text_len = text.len();
                let mut ack = [0u8; 6];
                ack[..4].copy_from_slice(&sha256_4(&[&data[..5 + text_len], &from.id.pub_key]));
                // the (potential) extended attempt byte, to make the packet hash unique
                ack[4] = data.get(5 + text_len + 1).copied().unwrap_or(0);
                ctx.mesh.rng().fill_bytes(&mut ack[5..]); // 6th byte is random
                let repeated = h.is_repeated_text(&from, sender_timestamp);

                refresh(ctx, idx, &mut from);
                if p.is_route_flood() {
                    // let the sender know the path TO here, and ALSO encode the ACK
                    send_path_return(
                        h,
                        ctx,
                        &from,
                        secret,
                        p,
                        (PAYLOAD_TYPE_ACK, &ack),
                        TXT_ACK_DELAY_MS,
                    );
                } else if repeated {
                    // ZephCore: our ACK of the first copy was lost on the way back, so this
                    // one floods
                    flood_ack_to(h, ctx, &from, &ack);
                } else {
                    send_ack_to(h, ctx, &from, &ack);
                }
            }
            TXT_TYPE_CLI_DATA => {
                h.on_command_data_recv(ctx, &from, p, sender_timestamp, text);
                // NOTE: no ack expected for CLI_DATA replies
            }
            TXT_TYPE_CLI_COMMAND => {
                let mut reply: Vec<u8, MAX_TEXT_LEN> = Vec::new();
                h.on_cli_command_recv(ctx, &from, p, sender_timestamp, text, &mut reply);
                // NOTE: no ack expected for CLI_COMMAND replies
                let reply = c_str(&reply);
                if !reply.is_empty() {
                    let mut timestamp = ctx.unique_time();
                    if timestamp == sender_timestamp {
                        // the two timestamps need to be different, in the CLI view
                        timestamp = timestamp.wrapping_add(1);
                    }
                    let mut temp = [0u8; 5 + MAX_TEXT_LEN];
                    temp[..4].copy_from_slice(&timestamp.to_le_bytes());
                    temp[4] = TXT_TYPE_CLI_DATA << 2;
                    temp[5..5 + reply.len()].copy_from_slice(reply);
                    refresh(ctx, idx, &mut from);
                    if let Some(pkt) = ctx.mesh.create_datagram(
                        PAYLOAD_TYPE_TXT_MSG,
                        &from.id,
                        secret,
                        &temp[..5 + reply.len()],
                        h.contact_envelope(&from),
                    ) {
                        if from.out_path_len == OUT_PATH_UNKNOWN {
                            h.send_flood_scoped_contact(ctx.mesh, &from, pkt, CLI_REPLY_DELAY_MS);
                        } else {
                            ctx.mesh.send_direct(
                                pkt,
                                &from.out_path,
                                from.out_path_len,
                                CLI_REPLY_DELAY_MS,
                            );
                        }
                    }
                }
            }
            TXT_TYPE_SIGNED_PLAIN => {
                if sender_timestamp > from.sync_since {
                    // make sure 'sync_since' is up-to-date
                    ctx.tables.contacts[idx].sync_since = sender_timestamp;
                    from.sync_since = sender_timestamp;
                }
                let now = ctx.mesh.rtc().now();
                ctx.tables.contacts[idx].lastmod = now;
                from.lastmod = now;
                // the prefix reads as zero past the end of the data, like upstream's zeroed buffer
                let mut prefix = [0u8; 4];
                for (d, s) in prefix.iter_mut().zip(&data[5..]) {
                    *d = *s;
                }
                let text = c_str(data.get(9..).unwrap_or_default());
                h.on_signed_message_recv(ctx, &from, p, sender_timestamp, &prefix, text);

                // hash of timestamp + prefix + text + OUR pub_key
                let signed = data.get(..9 + text.len()).unwrap_or(data);
                let ack = sha256_4(&[signed, &ctx.mesh.self_id().identity().pub_key]);
                let repeated = h.is_repeated_text(&from, sender_timestamp);
                refresh(ctx, idx, &mut from);
                if p.is_route_flood() {
                    send_path_return(
                        h,
                        ctx,
                        &from,
                        secret,
                        p,
                        (PAYLOAD_TYPE_ACK, &ack),
                        TXT_ACK_DELAY_MS,
                    );
                } else if repeated {
                    // ZephCore: as for a plain text
                    flood_ack_to(h, ctx, &from, &ack);
                } else {
                    send_ack_to(h, ctx, &from, &ack);
                }
            }
            _ => {} // unsupported message type
        }
    } else if ty == PAYLOAD_TYPE_REQ && data.len() > 4 {
        let sender_timestamp = ts_at(0);
        let mut reply = [0u8; MAX_TRANS_UNIT];
        let n = h
            .on_contact_request(ctx, &from, sender_timestamp, &data[4..], &mut reply)
            .min(reply.len());
        if n > 0 {
            refresh(ctx, idx, &mut from);
            let reply = &reply[..n];
            if p.is_route_flood() {
                // let the sender know the path TO here, and ALSO encode the response
                send_path_return(
                    h,
                    ctx,
                    &from,
                    secret,
                    p,
                    (PAYLOAD_TYPE_RESPONSE, reply),
                    SERVER_RESPONSE_DELAY_MS,
                );
            } else if let Some(pkt) = ctx.mesh.create_datagram(
                PAYLOAD_TYPE_RESPONSE,
                &from.id,
                secret,
                reply,
                h.contact_envelope(&from),
            ) {
                if from.out_path_len != OUT_PATH_UNKNOWN {
                    ctx.mesh.send_direct(
                        pkt,
                        &from.out_path,
                        from.out_path_len,
                        SERVER_RESPONSE_DELAY_MS,
                    );
                } else {
                    h.send_flood_scoped_contact(ctx.mesh, &from, pkt, SERVER_RESPONSE_DELAY_MS);
                }
            }
        }
    } else if ty == PAYLOAD_TYPE_RESPONSE && !data.is_empty() {
        h.on_contact_response(ctx, &from, data);
        refresh(ctx, idx, &mut from);
        if p.is_route_flood() && from.out_path_len != OUT_PATH_UNKNOWN {
            // we have a direct path, but the other node still floods: it may not have our
            // reciprocal path
            h.handle_return_path_retry(ctx, &from, packet_path(p), p.path_len);
        }
    }
}

/// `BaseChatMesh::onGroupDataRecv`.
fn group_data_recv<H: ChatHandler + ?Sized>(
    h: &mut H,
    ctx: &mut ChatCtx<'_, '_>,
    p: &Packet,
    ty: u8,
    channel: &GroupChannel,
    data: &[u8],
) {
    if ty == PAYLOAD_TYPE_GRP_TXT {
        if data.len() < 5 || data[4] >> 2 != 0 {
            return; // short, or an unsupported text type
        }
        let timestamp = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        h.on_channel_message_recv(ctx, channel, p, timestamp, c_str(&data[5..]));
    } else if ty == PAYLOAD_TYPE_GRP_DATA {
        if data.len() < 3 {
            return;
        }
        let data_type = u16::from_le_bytes([data[0], data[1]]);
        let data_len = usize::from(data[2]);
        let Some(body) = data[3..].get(..data_len) else {
            return; // malformed: claims more than is there
        };
        h.on_channel_data_recv(ctx, channel, p, data_type, body);
    }
}

/// The advert path of `Mesh::onRecvPacket` for a looped-back import: checks, signature, then
/// [`advert_recv`].
fn loopback_advert<H: ChatHandler + ?Sized>(h: &mut H, ctx: &mut ChatCtx<'_, '_>, pkt: &Packet) {
    const HEADER: usize = PUB_KEY_SIZE + 4 + SIGNATURE_SIZE;
    let pl = usize::from(pkt.payload_len);
    if pl < HEADER
        || pkt.payload[..PUB_KEY_SIZE] == ctx.mesh.self_id().identity().pub_key
        || pl - HEADER > MAX_ADVERT_DATA_SIZE
        || ctx.mesh.tables().was_seen(pkt)
    {
        return;
    }
    ctx.mesh.tables().mark_seen(pkt);
    let mut key = [0u8; PUB_KEY_SIZE];
    key.copy_from_slice(&pkt.payload[..PUB_KEY_SIZE]);
    let id = Identity::new(key);
    let ts = u32::from_le_bytes([
        pkt.payload[PUB_KEY_SIZE],
        pkt.payload[PUB_KEY_SIZE + 1],
        pkt.payload[PUB_KEY_SIZE + 2],
        pkt.payload[PUB_KEY_SIZE + 3],
    ]);
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig.copy_from_slice(&pkt.payload[PUB_KEY_SIZE + 4..HEADER]);
    let app_data = &pkt.payload[HEADER..pl];
    let mut msg = [0u8; PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
    let msg_len = PUB_KEY_SIZE + 4 + app_data.len();
    msg[..PUB_KEY_SIZE + 4].copy_from_slice(&pkt.payload[..PUB_KEY_SIZE + 4]);
    msg[PUB_KEY_SIZE + 4..msg_len].copy_from_slice(app_data);
    if id.verify(&sig, &msg[..msg_len]) {
        advert_recv(h, ctx, pkt, &id, ts, app_data);
    }
}

impl<H: ChatHandler, const C: usize, const CH: usize> MeshHandler for ChatMesh<H, C, CH> {
    // ---- forwarded policy ------------------------------------------------------------------

    fn rx_delay_ms(&self, score: f32, airtime_ms: u32) -> u32 {
        self.handler.rx_delay_ms(score, airtime_ms)
    }
    fn cad_fail_retry_delay_ms(&self, rng: &mut dyn Rng, lbt_slot_ms: u32) -> u32 {
        self.handler.cad_fail_retry_delay_ms(rng, lbt_slot_ms)
    }
    fn cad_fail_max_duration_ms(&self) -> u32 {
        self.handler.cad_fail_max_duration_ms()
    }
    fn rx_stuck_duration_ms(&self, mtu_airtime_ms: u32) -> Option<u32> {
        self.handler.rx_stuck_duration_ms(mtu_airtime_ms)
    }
    fn lbt_ceiling_ms(&self) -> u32 {
        self.handler.lbt_ceiling_ms()
    }
    fn lbt_window_ms(&self, lbt_slot_ms: u32) -> u32 {
        self.handler.lbt_window_ms(lbt_slot_ms)
    }
    fn interference_threshold(&self) -> i16 {
        self.handler.interference_threshold()
    }
    fn duty_cycle(&self) -> DutyCycle {
        self.handler.duty_cycle()
    }
    fn duty_cycle_window_ms(&self) -> u32 {
        self.handler.duty_cycle_window_ms()
    }
    fn lbt_refusal(&self) -> LbtRefusal {
        self.handler.lbt_refusal()
    }
    fn tx_starvation_ms(&self) -> Option<u32> {
        self.handler.tx_starvation_ms()
    }
    fn on_tx_starvation(&mut self, streak_ms: u32) {
        self.handler.on_tx_starvation(streak_ms);
    }
    fn airtime_accounting(&self) -> AirtimeAccounting {
        self.handler.airtime_accounting()
    }
    fn deadline_maintenance(&self) -> bool {
        self.handler.deadline_maintenance()
    }
    fn forward_limits(&self, pool: usize) -> ForwardLimits {
        self.handler.forward_limits(pool)
    }
    fn filter_recv_flood(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> bool {
        self.handler.filter_recv_flood(ctx, p)
    }
    fn allow_packet_forward(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> bool {
        self.handler.allow_packet_forward(ctx, p)
    }
    fn retransmit_delay_ms(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> u32 {
        self.handler.retransmit_delay_ms(ctx, p)
    }
    fn direct_retransmit_delay_ms(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> u32 {
        self.handler.direct_retransmit_delay_ms(ctx, p)
    }
    fn initial_flood_jitter_ms(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) -> u32 {
        self.handler.initial_flood_jitter_ms(ctx, p)
    }
    fn extra_ack_transmit_count(&self) -> u8 {
        self.handler.extra_ack_transmit_count()
    }
    fn on_flood_heard(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) {
        self.handler.on_flood_heard(ctx, p);
    }
    fn on_duplicate_heard(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) {
        self.handler.on_duplicate_heard(ctx, p);
    }
    fn on_forward_queued(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) {
        self.handler.on_forward_queued(ctx, p);
    }

    /// The soonest of the send timeout, due keep-alives and an imported advert, and the
    /// handler's own deadline.
    fn ms_until_maintenance(&self, now: u32) -> Option<u32> {
        let mut soonest = self.handler.ms_until_maintenance(now);
        let mut note = |ms: u32| soonest = Some(soonest.map_or(ms, |s| s.min(ms)));
        if self.misc.loopback.is_some() {
            note(0);
        }
        if let Some(t) = self.misc.txt_send_timeout {
            note(until_passed(now, t));
        }
        for c in self
            .misc
            .connections
            .iter()
            .filter(|c| c.keep_alive_millis > 0)
        {
            // the next ping, and a poll for the (second-resolution) expiry check
            note(until_passed(now, c.next_ping).min(1000));
        }
        soonest
    }

    /// Upstream `BaseChatMesh::loop()` after `Mesh::loop()`: the send timeout, an imported
    /// advert and the connections, then the handler's own work.
    fn on_maintenance(&mut self, ctx: &mut MeshCtx<'_>) {
        {
            let (h, mut c) = self.parts(&mut *ctx);
            let now = c.mesh.millis();
            if let Some(t) = c.misc.txt_send_timeout
                && has_passed(now, t)
            {
                // failed to get an ACK
                c.misc.txt_send_timeout = None;
                h.on_send_timeout(&mut c);
            }
            if let Some(pkt) = c.misc.loopback.take() {
                loopback_advert(h, &mut c, &pkt); // as if received over radio
            }
            c.check_connections(h);
        }
        self.handler.on_maintenance(ctx);
    }

    // ---- lookups ---------------------------------------------------------------------------

    fn search_peers_by_hash(
        &mut self,
        self_id: &LocalIdentity,
        hash: u8,
        out: &mut Vec<u16, MAX_SEARCH_RESULTS>,
    ) {
        let Self {
            contacts,
            secret_owner,
            ..
        } = self;
        sync_secret_owner(contacts, secret_owner, self_id);
        for (i, c) in contacts.iter_mut().enumerate() {
            // An empty slot (all-zero key) would match hash 0 and has an all-zero shared secret.
            if c.is_empty_slot() || !c.id.is_hash_match(&[hash]) {
                continue;
            }
            // A contact whose key gives no shared secret must never be tried: the mesh would
            // decrypt with an all-zero key.
            if c.shared_secret(self_id).is_none() {
                continue;
            }
            let Ok(i) = u16::try_from(i) else { break };
            if out.push(i).is_err() {
                break;
            }
        }
    }

    fn peer_shared_secret(&mut self, self_id: &LocalIdentity, idx: u16, out: &mut [u8; 32]) {
        let Self {
            contacts,
            secret_owner,
            ..
        } = self;
        sync_secret_owner(contacts, secret_owner, self_id);
        if let Some(c) = contacts.get_mut(usize::from(idx))
            && let Some(s) = c.shared_secret(self_id)
        {
            out.copy_from_slice(s.as_bytes());
        }
    }

    fn search_channels_by_hash(&mut self, hash: u8, out: &mut Vec<GroupChannel, MAX_HASH_MATCHES>) {
        for d in &self.channels {
            // An empty slot has an all-zero secret and would accept null-key traffic.
            if d.is_empty_slot() || d.channel.hash[0] != hash {
                continue;
            }
            if out.push(d.channel.clone()).is_err() {
                break;
            }
        }
    }

    fn accept_envelope(&mut self, from: EnvelopePeer<'_>, env: Envelope) -> bool {
        let peer_snap;
        let peer = match from {
            EnvelopePeer::Contact(idx) => {
                let Some(c) = self.contacts.get(usize::from(idx)) else {
                    return false; // not a contact the mesh could have found
                };
                peer_snap = c.snapshot();
                ChatPeer::Contact(&peer_snap)
            }
            EnvelopePeer::Channel(ch) => ChatPeer::Channel(ch),
            EnvelopePeer::Anon(id) => ChatPeer::Anon(id),
        };
        ChatHandler::accept_envelope(&mut self.handler, peer, env)
    }

    // ---- events ----------------------------------------------------------------------------

    fn on_advert_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        id: &Identity,
        ts: u32,
        app_data: &[u8],
    ) {
        let (h, mut c) = self.parts(ctx);
        advert_recv(h, &mut c, p, id, ts, app_data);
    }

    fn on_peer_data_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        ty: u8,
        sender: u16,
        secret: &[u8; 32],
        data: &[u8],
    ) {
        let (h, mut c) = self.parts(ctx);
        peer_data_recv(h, &mut c, p, ty, usize::from(sender), secret, data);
    }

    fn on_peer_path_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        sender: u16,
        _secret: &[u8; 32],
        path: &[u8],
        path_len: u8,
        extra_type: u8,
        extra: &[u8],
    ) -> bool {
        let (h, mut c) = self.parts(ctx);
        let Some(from) = c
            .tables
            .contacts
            .get(usize::from(sender))
            .map(ContactInfo::snapshot)
        else {
            return false;
        };
        h.on_contact_path_recv(
            &mut c,
            &from,
            packet_path(p),
            p.path_len,
            path,
            path_len,
            extra_type,
            extra,
        )
    }

    fn on_ack_recv(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet, ack: u32) -> bool {
        let (h, mut c) = self.parts(ctx);
        let Some(idx) = h.process_ack(&mut c, &ack.to_le_bytes()) else {
            return false;
        };
        c.misc.txt_send_timeout = None; // matched one we're waiting for
        // consumed: the mesh marks the ACK do-not-retransmit
        let Some(from) = c.tables.contacts.get(idx).map(ContactInfo::snapshot) else {
            return true;
        };
        if p.is_route_flood() && from.out_path_len != OUT_PATH_UNKNOWN {
            // we have a direct path, but the other node still floods: it may not have our
            // reciprocal path
            h.handle_return_path_retry(&mut c, &from, packet_path(p), p.path_len);
        }
        true
    }

    fn on_group_data_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        ty: u8,
        ch: &GroupChannel,
        data: &[u8],
    ) {
        let (h, mut c) = self.parts(ctx);
        group_data_recv(h, &mut c, p, ty, ch, data);
    }

    // ---- forwarded events ------------------------------------------------------------------

    fn on_anon_data_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        secret: &[u8; 32],
        sender: &Identity,
        data: &[u8],
    ) {
        self.handler.on_anon_data_recv(ctx, p, secret, sender, data);
    }
    fn on_trace_recv(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        p: &Packet,
        tag: u32,
        auth: u32,
        flags: u8,
        snrs: &[u8],
        hashes: &[u8],
    ) {
        self.handler
            .on_trace_recv(ctx, p, tag, auth, flags, snrs, hashes);
    }
    fn on_control_data_recv(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) {
        self.handler.on_control_data_recv(ctx, p);
    }
    fn on_raw_data_recv(&mut self, ctx: &mut MeshCtx<'_>, p: &Packet) {
        self.handler.on_raw_data_recv(ctx, p);
    }
    fn log_rx_raw(&mut self, snr: f32, rssi: f32, raw: &[u8]) {
        self.handler.log_rx_raw(snr, rssi, raw);
    }
    fn log_rx(&mut self, p: &Packet, len: usize, score: f32) {
        self.handler.log_rx(p, len, score);
    }
    fn log_tx(&mut self, p: &Packet, len: usize) {
        self.handler.log_tx(p, len);
    }
    fn log_tx_fail(&mut self, p: &Packet, len: usize) {
        self.handler.log_tx_fail(p, len);
    }
}
