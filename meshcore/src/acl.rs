//! Client access list (`helpers/ClientACL`, W4a).
//!
//! The persisted file is a sequence of 136-byte records (`ClientACL.cpp:35-41`), little-endian:
//!
//! ```text
//! pub_key[32]  permissions u8  sync_since u32  reserved[2]  out_path_len u8  out_path[64]
//! shared_secret[32]
//! ```
//!
//! Storage I/O is out of scope: [`ClientAcl::load`] parses a file image and [`ClientAcl::save`]
//! writes one. ZephCore keeps this file at `<root>/acl` (upstream: `/s_contacts`).
//!
//! Upstream's `extra` union has a room-server and a sensor member. ZephCore has no sensor role;
//! the sensor state ([`SensorExtra`]) is RAM-only except `expiry_timestamp`, which upstream keeps
//! in the bytes the room server uses for `sync_since` (record bytes 33..37), so the 136-byte
//! record is unchanged ([`ClientInfo::sensor_expiry`]). The sensor's alert permission bits are
//! [`PERM_RECV_ALERTS_LO`] and [`PERM_RECV_ALERTS_HI`].
//!
//! As in MeshCore 1.19, a login with a shared password (guest, or the read-only role
//! [`PERM_ACL_READ_ONLY`]) is a RAM-only entry ([`ClientInfo::shared_login`]): it is never
//! saved, it is evicted before saved entries, and it never evicts a saved entry
//! ([`ClientAcl::put_shared_client`]). Unlike upstream, a guest login evicts only a guest entry,
//! and an entry that leaves the table keeps its replay marks for a while
//! ([`ClientAcl::forgotten_timestamp`]).

use core::fmt;

use heapless::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::consts::{MAX_PATH_SIZE, PUB_KEY_SIZE};
use crate::identity::{Identity, LocalIdentity};
use crate::packet::Packet;

/// Mask of the role bits in `permissions`.
pub const PERM_ACL_ROLE_MASK: u8 = 3;
/// Guest (not persisted).
pub const PERM_ACL_GUEST: u8 = 0;
/// Read-only.
pub const PERM_ACL_READ_ONLY: u8 = 1;
/// Read-write.
pub const PERM_ACL_READ_WRITE: u8 = 2;
/// Admin.
pub const PERM_ACL_ADMIN: u8 = 3;
/// Receives low-priority sensor alerts (upstream `PERM_RECV_ALERTS_LO`).
pub const PERM_RECV_ALERTS_LO: u8 = 1 << 6;
/// Receives high-priority sensor alerts (upstream `PERM_RECV_ALERTS_HI`).
pub const PERM_RECV_ALERTS_HI: u8 = 1 << 7;

/// `out_path_len` value meaning no route is known.
pub const OUT_PATH_UNKNOWN: u8 = 0xFF;

/// Default number of clients (`MAX_CLIENTS`).
pub const MAX_CLIENTS: usize = 32;

/// Size of one persisted record.
pub const ACL_RECORD_SIZE: usize = 136;

/// Size of one timestamp record of the sidecar file: public key and last timestamp.
pub const ACL_TS_RECORD_SIZE: usize = PUB_KEY_SIZE + 4;
/// Size of the largest timestamp sidecar (magic, `MAX_CLIENTS` records, checksum).
pub const ACL_TS_FILE_MAX: usize = 4 + MAX_CLIENTS * ACL_TS_RECORD_SIZE + 4;
/// Magic of the timestamp sidecar.
const ACL_TS_MAGIC: [u8; 4] = *b"EMT1";

/// CLI replies remembered per client ([`ClientInfo::replies`]).
pub const REPLY_MARKS: usize = 6;
/// Size of one record of the marks file: public key, the request and blank re-login marks,
/// then [`REPLY_MARKS`] reply marks as timestamp and hash (little-endian `u32` each).
pub const ACL_MARKS_RECORD_SIZE: usize = PUB_KEY_SIZE + 8 + REPLY_MARKS * 8;
/// Size of one record of the first marks format (`EMM1`): public key, request and blank
/// re-login marks, one reply hash. Still read.
const ACL_MARKS_V1_RECORD_SIZE: usize = PUB_KEY_SIZE + 12;
/// Largest role trailer the marks file carries (see [`ClientAcl::save_marks`]).
pub const ACL_MARKS_TRAILER_MAX: usize = 128;
/// Size of the largest marks file (magic, trailer length and trailer, `MAX_CLIENTS` records,
/// checksum).
pub const ACL_MARKS_FILE_MAX: usize =
    4 + 2 + ACL_MARKS_TRAILER_MAX + MAX_CLIENTS * ACL_MARKS_RECORD_SIZE + 4;
/// Magic of the marks file.
const ACL_MARKS_MAGIC: [u8; 4] = *b"EMM2";
/// Magic of the first marks format, still read (see [`ClientAcl::load_marks`]).
const ACL_MARKS_V1_MAGIC: [u8; 4] = *b"EMM1";

/// How far behind the trusted clock an admin timestamp may be.
pub const REPLAY_WINDOW_SECS: u32 = 3600;

/// FNV-1a over `data`, the sidecar's checksum (it guards against damage, not an attacker).
fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811C_9DC5u32, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// Errors from [`ClientAcl::save`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// The output buffer is too small for the records to write.
    BufferTooSmall,
}

impl fmt::Display for AclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ACL output buffer too small")
    }
}

impl core::error::Error for AclError {}

/// Per-client state for a room server (the `room` member of upstream's `extra` union).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoomExtra {
    /// Sync messages since this timestamp (by our clock); the only member persisted.
    pub sync_since: u32,
    /// Ack the client still owes.
    pub pending_ack: u32,
    /// Timestamp of the last pushed post.
    pub push_post_timestamp: u32,
    /// Ack timeout (a 32-bit millisecond time).
    pub ack_timeout: u32,
    /// Consecutive push failures.
    pub push_failures: u8,
}

/// Per-client state for a sensor (the `sensor` member of upstream's `extra` union), RAM-only.
/// The subscription expiry is not here: see [`ClientInfo::sensor_expiry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SensorExtra {
    /// Tag echoed in telemetry pushes.
    pub push_tag: u32,
    /// Region the subscription is scoped to.
    pub scope_region_id: u16,
    /// Length of `min_deltas`.
    pub min_deltas_len: u8,
    /// Per-channel minimum change that triggers a push.
    pub min_deltas: [u8; 14],
    /// The telemetry last pushed, for the delta test.
    pub prev_telem: [u8; 14],
}

/// The top bit of [`ReplyMark::hash`]: the reply reads as a state-changing command. The low 31
/// bits are the hash itself, so the flag is saved with the mark and the marks file keeps its
/// layout.
pub const REPLY_COMMAND_BIT: u32 = 1 << 31;

/// A CLI reply the node sent a client: its timestamp (the node's clock) and a hash of its
/// plaintext (the role chooses the hash, 31 bits), with [`REPLY_COMMAND_BIT`] set when the reply
/// would change state if it came back as a command. A hash of 0 marks an empty slot; a timestamp
/// of 0 means the time is unknown (a mark read from the first marks format), and such a mark
/// matches on the hash alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplyMark {
    /// The reply's timestamp, 0 for unknown.
    pub ts: u32,
    /// The hash of the reply's plaintext and the command flag; 0 for an empty slot.
    pub hash: u32,
}

impl ReplyMark {
    /// Whether the reply reads as a state-changing command ([`REPLY_COMMAND_BIT`]).
    pub const fn is_command(&self) -> bool {
        self.hash & REPLY_COMMAND_BIT != 0
    }

    /// The hash without the command flag.
    pub const fn key(&self) -> u32 {
        self.hash & !REPLY_COMMAND_BIT
    }
}

/// Union-member state of a client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientExtra {
    /// Room server state.
    pub room: RoomExtra,
    /// Sensor state.
    pub sensor: SensorExtra,
}

/// One client entry (`ClientInfo`).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientInfo {
    /// The client's public key.
    pub id: Identity,
    /// Role in the low 2 bits ([`PERM_ACL_ROLE_MASK`]); 0 marks a deleted entry when saving.
    pub permissions: u8,
    /// Encoded path length, or [`OUT_PATH_UNKNOWN`].
    pub out_path_len: u8,
    /// Route to the client; the first path-byte-length bytes are meaningful.
    pub out_path: [u8; MAX_PATH_SIZE],
    /// ECDH secret with the client. Zeroized when the entry is dropped.
    pub shared_secret: [u8; PUB_KEY_SIZE],
    /// Last timestamp seen, by the client's clock (transient).
    pub last_timestamp: u32,
    /// Last activity, by our clock (transient).
    pub last_activity: u32,
    /// Last request (REQ) timestamp seen, by the client's clock (transient). Requests keep their
    /// own replay mark (ZephCore `last_req_timestamp`), so a forged request cannot move
    /// [`last_timestamp`](Self::last_timestamp), the mark of login and CLI. A password login
    /// resets it.
    pub last_req_timestamp: u32,
    /// Last blank (password-less) re-login timestamp accepted, by the client's clock
    /// (transient). A recorded blank re-login cannot be replayed past it.
    pub last_blank_timestamp: u32,
    /// The newest CLI replies this node sent the client that the client's
    /// [`last_timestamp`](Self::last_timestamp) has not yet passed (transient; see
    /// [`note_reply`](Self::note_reply)). A CLI text or request with the timestamp and hash of
    /// one of them is that reply sent back, even once the role's own memory of replies has moved
    /// on.
    pub replies: [ReplyMark; REPLY_MARKS],
    /// Logged in with a shared (guest or read-only) password (transient, upstream
    /// `shared_login`). Such an entry is never saved, is evicted before saved entries, and a
    /// shared login never changes the role of a saved entry. An admin login or
    /// [`ClientAcl::apply_permissions`] clears it. See [`is_saved`](Self::is_saved).
    pub shared_login: bool,
    /// Role-specific state.
    pub extra: ClientExtra,
}

impl ClientInfo {
    /// Upstream's union keeps the sensor's `expiry_timestamp` where the room keeps `sync_since`
    /// (record bytes 33..37); the sensor stores it there so the 136-byte record is unchanged.
    pub fn sensor_expiry(&self) -> u32 {
        self.extra.room.sync_since
    }

    /// Sets the sensor subscription expiry (see [`sensor_expiry`](Self::sensor_expiry)).
    pub fn set_sensor_expiry(&mut self, t: u32) {
        self.extra.room.sync_since = t;
    }
}

impl Default for ClientInfo {
    /// A cleared entry. As ZephCore, `out_path_len` is [`OUT_PATH_UNKNOWN`]: 0 would claim a
    /// usable zero-hop route.
    fn default() -> Self {
        Self {
            id: Identity::default(),
            permissions: 0,
            out_path_len: OUT_PATH_UNKNOWN,
            out_path: [0; MAX_PATH_SIZE],
            shared_secret: [0; PUB_KEY_SIZE],
            last_timestamp: 0,
            last_activity: 0,
            last_req_timestamp: 0,
            last_blank_timestamp: 0,
            replies: [ReplyMark::default(); REPLY_MARKS],
            shared_login: false,
            extra: ClientExtra::default(),
        }
    }
}

impl fmt::Debug for ClientInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientInfo")
            .field("id", &self.id)
            .field("permissions", &self.permissions)
            .field("out_path_len", &self.out_path_len)
            .field("shared_login", &self.shared_login)
            .field("shared_secret", &"..")
            .finish_non_exhaustive()
    }
}

impl Drop for ClientInfo {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
    }
}

impl ClientInfo {
    /// Whether the role is admin.
    pub const fn is_admin(&self) -> bool {
        self.permissions & PERM_ACL_ROLE_MASK == PERM_ACL_ADMIN
    }

    /// Whether [`ClientAcl::save`] writes this entry: non-zero permissions and not a
    /// [`shared_login`](Self::shared_login). Unsaved entries are the first to be evicted.
    pub const fn is_saved(&self) -> bool {
        self.permissions != 0 && !self.shared_login
    }

    /// Raises [`last_timestamp`](Self::last_timestamp) to `ts` (never lowers it) and forgets the
    /// replies older than it: a reply sent back with such a timestamp is already refused as
    /// older than the client's last message.
    pub fn advance_timestamp(&mut self, ts: u32) {
        self.last_timestamp = self.last_timestamp.max(ts);
        let last = self.last_timestamp;
        for m in &mut self.replies {
            if m.ts != 0 && m.ts < last {
                *m = ReplyMark::default();
            }
        }
    }

    /// Remembers a CLI reply sent at `ts` with plaintext hash `hash` (its top bit is ignored; a
    /// hash of 0 is not remembered). `command` says the reply reads as a state-changing command
    /// ([`REPLY_COMMAND_BIT`]).
    ///
    /// With every slot taken one mark is dropped: the oldest that is not a command, which
    /// raises nothing (sent back, it runs as a command that changes nothing). Only when all
    /// [`REPLY_MARKS`] are commands is the oldest of them dropped, and `last_timestamp` is raised
    /// to its timestamp: that reply sent back is then refused (or taken as a retry, which runs
    /// nothing) as no newer than the client's last message. A client whose clock runs behind
    /// this node's then waits until its clock passes it, which takes that many state-changing
    /// commands (`password`) within the lag. An unknown time counts as oldest and raises
    /// nothing. Returns the dropped mark.
    pub fn note_reply(&mut self, ts: u32, hash: u32, command: bool) -> Option<ReplyMark> {
        let key = hash & !REPLY_COMMAND_BIT;
        if key == 0 {
            return None;
        }
        let flag = if command { REPLY_COMMAND_BIT } else { 0 };
        let mark = ReplyMark {
            ts,
            hash: key | flag,
        };
        if let Some(m) = self.replies.iter_mut().find(|m| m.hash == 0) {
            *m = mark;
            return None;
        }
        let oldest = |only_plain: bool| {
            self.replies
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, m)| !only_plain || !m.is_command())
                .min_by_key(|(_, m)| m.ts)
        };
        let (i, old) = match oldest(true) {
            Some(plain) => plain,
            None => oldest(false)?,
        };
        self.replies[i] = ReplyMark::default();
        if old.is_command() {
            self.advance_timestamp(old.ts);
        }
        if let Some(m) = self.replies.iter_mut().find(|m| m.hash == 0) {
            *m = mark;
        }
        Some(old)
    }

    /// Whether a message with timestamp `ts` and plaintext hash `hash` is one of the remembered
    /// replies (a mark of unknown time matches on the hash alone).
    /// The command flag is not compared.
    pub fn is_reply(&self, ts: u32, hash: u32) -> bool {
        let key = hash & !REPLY_COMMAND_BIT;
        key != 0
            && self
                .replies
                .iter()
                .any(|m| m.hash != 0 && m.key() == key && (m.ts == ts || m.ts == 0))
    }

    /// Serialises the persisted fields into `r` in place (no intermediate copy of the secret).
    pub fn write_record(&self, r: &mut [u8; ACL_RECORD_SIZE]) {
        r.fill(0);
        r[..32].copy_from_slice(&self.id.pub_key);
        r[32] = self.permissions;
        r[33..37].copy_from_slice(&self.extra.room.sync_since.to_le_bytes());
        // r[37..39] reserved, zero.
        r[39] = self.out_path_len;
        r[40..104].copy_from_slice(&self.out_path);
        r[104..].copy_from_slice(&self.shared_secret);
    }

    /// Serialises the persisted fields. The record holds the shared secret, so it is zeroized
    /// when dropped.
    pub fn to_record(&self) -> Zeroizing<[u8; ACL_RECORD_SIZE]> {
        let mut r = Zeroizing::new([0u8; ACL_RECORD_SIZE]);
        self.write_record(&mut r);
        r
    }

    /// Parses a record. Transient fields are zero.
    ///
    /// ZephCore's fix: an `out_path_len` that is neither [`OUT_PATH_UNKNOWN`] nor a valid encoded
    /// length (for instance a reserved hash size) becomes [`OUT_PATH_UNKNOWN`]. The stored
    /// shared secret is returned as read; [`ClientAcl::load`] recomputes it.
    pub fn from_record(r: &[u8; ACL_RECORD_SIZE]) -> Self {
        let mut c = Self::default();
        c.id.pub_key.copy_from_slice(&r[..32]);
        c.permissions = r[32];
        c.extra.room.sync_since = u32::from_le_bytes([r[33], r[34], r[35], r[36]]);
        let len = r[39];
        c.out_path_len = if len != OUT_PATH_UNKNOWN && !Packet::is_valid_path_len(len) {
            OUT_PATH_UNKNOWN
        } else {
            len
        };
        c.out_path.copy_from_slice(&r[40..104]);
        c.shared_secret.copy_from_slice(&r[104..]);
        c
    }
}

/// How many evicted or removed entries keep their replay marks in RAM
/// ([`ClientAcl::forgotten_timestamp`]): room for every entry of a full table of
/// [`MAX_CLIENTS`] (a reboot forgets them all at once, see [`ClientAcl::load_shared_marks`]) and
/// 8 more.
pub const FORGOTTEN_MARKS: usize = MAX_CLIENTS + 8;

/// Size of one record of the shared marks file: public key, then the login, request and blank
/// re-login marks (little-endian `u32` each).
pub const ACL_SHARED_RECORD_SIZE: usize = PUB_KEY_SIZE + 12;
/// Size of the largest shared marks file (magic, [`FORGOTTEN_MARKS`] records, checksum).
pub const ACL_SHARED_FILE_MAX: usize = 4 + FORGOTTEN_MARKS * ACL_SHARED_RECORD_SIZE + 4;
/// Magic of the shared marks file.
const ACL_SHARED_MAGIC: [u8; 4] = *b"EMS1";

/// The replay marks of an entry that left the table (RAM only). An all-zero key (never a
/// client's: it is not a curve point) marks an empty slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ForgottenMarks {
    key: [u8; PUB_KEY_SIZE],
    /// Login, request and blank re-login marks.
    marks: [u32; 3],
    /// The ring's count when the marks were kept: the further behind the current count, the
    /// older the slot.
    seq: u32,
    /// The entry had role guest: such a slot is reused first and is not persisted.
    guest: bool,
}

impl ForgottenMarks {
    const EMPTY: Self = Self {
        key: [0; PUB_KEY_SIZE],
        marks: [0; 3],
        seq: 0,
        guest: false,
    };

    fn is_empty(&self) -> bool {
        self.key == [0; PUB_KEY_SIZE]
    }
}

/// Table of up to `N` clients.
///
/// An entry that is evicted or removed leaves its replay marks (`last_timestamp`, the request
/// and blank re-login marks) in a ring of [`FORGOTTEN_MARKS`] slots. A new entry for the same key
/// starts from them instead of 0, so a recorded login of an evicted unsaved (shared) entry cannot
/// be replayed to re-create it.
///
/// A guest entry's marks take a free slot or the oldest guest slot, never a slot that holds
/// another role's marks, so no number of guest logins (the guest password is blank by default)
/// can push a read-only user's marks out. Other roles' marks take a free slot, else the oldest
/// guest slot, else the oldest slot. The non-guest marks, with those of the live read-only
/// shared entries, survive a reboot through [`save_shared_marks`](Self::save_shared_marks).
#[derive(Clone, Debug)]
pub struct ClientAcl<const N: usize = MAX_CLIENTS> {
    clients: Vec<ClientInfo, N>,
    forgotten: [ForgottenMarks; FORGOTTEN_MARKS],
    forgotten_seq: u32,
}

impl<const N: usize> Default for ClientAcl<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ClientAcl<N> {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            clients: Vec::new(),
            forgotten: [ForgottenMarks::EMPTY; FORGOTTEN_MARKS],
            forgotten_seq: 0,
        }
    }

    /// Keeps the replay marks of `c`, which leaves the table, in the ring.
    fn remember(&mut self, c: &ClientInfo) {
        let marks = [
            c.last_timestamp,
            c.last_req_timestamp,
            c.last_blank_timestamp,
        ];
        let guest = c.permissions & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST;
        self.keep_marks(&c.id.pub_key, marks, guest);
    }

    /// Keeps `marks` (login, request, blank re-login) of `key` in the ring: in the slot that
    /// already holds the key (the larger of each mark), else a free slot, else the oldest guest
    /// slot, else, for a non-guest only, the oldest slot. A guest's marks are dropped when every
    /// slot holds another role's.
    fn keep_marks(&mut self, key: &[u8; PUB_KEY_SIZE], marks: [u32; 3], guest: bool) {
        if *key == [0; PUB_KEY_SIZE] {
            return; // the empty-slot key; never a client's
        }
        let seq = self.forgotten_seq;
        let oldest = |only_guest: bool| {
            self.forgotten
                .iter()
                .enumerate()
                .filter(|(_, f)| !only_guest || f.guest)
                .max_by_key(|(_, f)| seq.wrapping_sub(f.seq))
                .map(|(i, _)| i)
        };
        let slot = self
            .forgotten_pos(key)
            .or_else(|| self.forgotten.iter().position(ForgottenMarks::is_empty))
            .or_else(|| oldest(true))
            .or_else(|| if guest { None } else { oldest(false) });
        let Some(i) = slot else {
            return;
        };
        let old = if self.forgotten[i].key == *key {
            self.forgotten[i]
        } else {
            ForgottenMarks::EMPTY
        };
        let next = seq.wrapping_add(1);
        self.forgotten_seq = next;
        self.forgotten[i] = ForgottenMarks {
            key: *key,
            marks: [0, 1, 2].map(|k| marks[k].max(old.marks[k])),
            seq: next,
            // Marks a non-guest left keep their rank.
            guest: guest && (old.is_empty() || old.guest),
        };
    }

    /// The ring slot that holds the marks of `key`.
    fn forgotten_pos(&self, key: &[u8; PUB_KEY_SIZE]) -> Option<usize> {
        if *key == [0; PUB_KEY_SIZE] {
            return None;
        }
        self.forgotten.iter().position(|f| f.key == *key)
    }

    /// The `last_timestamp` an entry for `pub_key` had when it was last evicted or removed, if
    /// the ring still holds it; else 0. A login for a key with no entry must be newer than this
    /// (the new entry starts from it).
    pub fn forgotten_timestamp(&self, pub_key: &[u8; PUB_KEY_SIZE]) -> u32 {
        self.forgotten_pos(pub_key)
            .map_or(0, |i| self.forgotten[i].marks[0])
    }

    /// Removes the entry at `i`, keeping its replay marks.
    fn remove_at(&mut self, i: usize) {
        let c = self.clients.remove(i);
        self.remember(&c);
    }

    /// Removes every shared login ([`ClientInfo::shared_login`]) whose role is `role`, for
    /// example when that role's shared password changes, so the sessions it opened end; returns
    /// how many went. Saved entries stay. The replay marks are kept as for an eviction.
    pub fn remove_shared(&mut self, role: u8) -> usize {
        let role = role & PERM_ACL_ROLE_MASK;
        let mut n = 0;
        let mut i = 0;
        while i < self.clients.len() {
            let c = &self.clients[i];
            if c.shared_login && c.permissions & PERM_ACL_ROLE_MASK == role {
                self.remove_at(i);
                n += 1;
            } else {
                i += 1;
            }
        }
        n
    }

    /// Replaces the table with the records in `data` and returns how many entries were loaded.
    ///
    /// Shared secrets are recomputed with `self_id` in case the private key changed. An entry
    /// whose key is not a valid curve point is dropped (upstream would keep an unusable secret).
    /// A trailing partial record is ignored, and so is anything past the capacity `N`.
    pub fn load(&mut self, data: &[u8], self_id: &LocalIdentity) -> usize {
        self.clients.clear();
        for rec in data.as_chunks::<ACL_RECORD_SIZE>().0 {
            if self.clients.is_full() {
                break;
            }
            let mut c = ClientInfo::from_record(rec);
            let Some(secret) = self_id.shared_secret(&c.id.pub_key) else {
                continue;
            };
            c.shared_secret = *secret.as_bytes();
            // Cannot fail: checked `is_full` above.
            let _ = self.clients.push(c);
        }
        self.clients.len()
    }

    /// Writes records for the saved entries ([`ClientInfo::is_saved`]: non-zero permissions and
    /// not a shared login) that `filter` accepts into `out` and returns the number of bytes
    /// written. On `Err`, `out` holds a partial image.
    pub fn save(
        &self,
        out: &mut [u8],
        mut filter: impl FnMut(&ClientInfo) -> bool,
    ) -> Result<usize, AclError> {
        let mut pos = 0;
        for c in &self.clients {
            if !c.is_saved() || !filter(c) {
                continue;
            }
            let dst = out
                .get_mut(pos..pos + ACL_RECORD_SIZE)
                .and_then(|d| <&mut [u8; ACL_RECORD_SIZE]>::try_from(d).ok())
                .ok_or(AclError::BufferTooSmall)?;
            c.write_record(dst);
            pos += ACL_RECORD_SIZE;
        }
        Ok(pos)
    }

    /// Writes the timestamp sidecar into `out` and returns its length: the magic `EMT1`, then a
    /// record (32-byte public key, little-endian `u32` last timestamp) for each saved entry
    /// ([`ClientInfo::is_saved`]) that `filter` accepts and whose timestamp is non-zero, then the
    /// FNV-1a checksum of everything before it. The ACL file itself is unchanged, so a
    /// downgrade ignores the sidecar. The other marks are in the marks file
    /// ([`save_marks`](Self::save_marks)), so an older image still reads this one.
    ///
    /// # Errors
    ///
    /// [`AclError::BufferTooSmall`] if `out` cannot hold the file.
    pub fn save_timestamps(
        &self,
        out: &mut [u8],
        mut filter: impl FnMut(&ClientInfo) -> bool,
    ) -> Result<usize, AclError> {
        out.get_mut(..4)
            .ok_or(AclError::BufferTooSmall)?
            .copy_from_slice(&ACL_TS_MAGIC);
        let mut pos = 4;
        for c in &self.clients {
            if !c.is_saved() || c.last_timestamp == 0 || !filter(c) {
                continue;
            }
            let dst = out
                .get_mut(pos..pos + ACL_TS_RECORD_SIZE)
                .ok_or(AclError::BufferTooSmall)?;
            dst[..PUB_KEY_SIZE].copy_from_slice(&c.id.pub_key);
            dst[PUB_KEY_SIZE..].copy_from_slice(&c.last_timestamp.to_le_bytes());
            pos += ACL_TS_RECORD_SIZE;
        }
        let sum = fnv1a(&out[..pos]).to_le_bytes();
        out.get_mut(pos..pos + 4)
            .ok_or(AclError::BufferTooSmall)?
            .copy_from_slice(&sum);
        Ok(pos + 4)
    }

    /// Applies a timestamp sidecar: each entry whose key is in the table gets the larger of its
    /// timestamp and the stored one. The request mark is raised to it too, so a node without a
    /// marks file still refuses a request older than the last login or command. Entries for
    /// unknown keys are ignored; a file that is damaged (wrong magic, length or checksum) is
    /// ignored whole. Returns the number applied.
    pub fn load_timestamps(&mut self, data: &[u8]) -> usize {
        let Some(body_len) = data.len().checked_sub(4) else {
            return 0;
        };
        let (body, sum) = data.split_at(body_len);
        if !body.starts_with(&ACL_TS_MAGIC)
            || sum != fnv1a(body).to_le_bytes()
            || !(body.len() - 4).is_multiple_of(ACL_TS_RECORD_SIZE)
        {
            return 0;
        }
        let mut applied = 0;
        for rec in body[4..].as_chunks::<ACL_TS_RECORD_SIZE>().0 {
            let (key, ts) = rec.split_at(PUB_KEY_SIZE);
            let ts = u32::from_le_bytes([ts[0], ts[1], ts[2], ts[3]]);
            if let Some(c) = self.clients.iter_mut().find(|c| c.id.pub_key == key) {
                c.advance_timestamp(ts);
                c.last_req_timestamp = c.last_req_timestamp.max(ts);
                applied += 1;
            }
        }
        applied
    }

    /// Writes the marks file into `out` and returns its length: the magic `EMM2`, the
    /// little-endian `u16` length of `trailer` and `trailer` (the role's own state, at most
    /// [`ACL_MARKS_TRAILER_MAX`] bytes), then a record (32-byte public key, request and blank
    /// re-login marks, then the [`REPLY_MARKS`] reply marks as timestamp and hash, the hash's top
    /// bit the [`REPLY_COMMAND_BIT`]) for each entry
    /// that is saved ([`ClientInfo::is_saved`]), that `filter` accepts and has any non-zero mark, then the FNV-1a
    /// checksum of everything before it.
    ///
    /// An image that knows only `EMM1` ignores this file whole (its magic differs): it keeps the
    /// marks of the timestamp sidecar, which is unchanged.
    ///
    /// # Errors
    ///
    /// [`AclError::BufferTooSmall`] if `out` cannot hold the file or `trailer` is too long.
    pub fn save_marks(
        &self,
        out: &mut [u8],
        trailer: &[u8],
        mut filter: impl FnMut(&ClientInfo) -> bool,
    ) -> Result<usize, AclError> {
        if trailer.len() > ACL_MARKS_TRAILER_MAX {
            return Err(AclError::BufferTooSmall);
        }
        let head = 6 + trailer.len();
        let dst = out.get_mut(..head).ok_or(AclError::BufferTooSmall)?;
        dst[..4].copy_from_slice(&ACL_MARKS_MAGIC);
        // Cannot truncate: at most ACL_MARKS_TRAILER_MAX.
        dst[4..6].copy_from_slice(&(trailer.len() as u16).to_le_bytes());
        dst[6..].copy_from_slice(trailer);
        let mut pos = head;
        for c in &self.clients {
            let mut marks = [0u32; 2 + 2 * REPLY_MARKS];
            marks[0] = c.last_req_timestamp;
            marks[1] = c.last_blank_timestamp;
            for (d, m) in marks[2..].as_chunks_mut::<2>().0.iter_mut().zip(&c.replies) {
                *d = [m.ts, m.hash];
            }
            if !c.is_saved() || marks.iter().all(|&m| m == 0) || !filter(c) {
                continue;
            }
            let dst = out
                .get_mut(pos..pos + ACL_MARKS_RECORD_SIZE)
                .ok_or(AclError::BufferTooSmall)?;
            dst[..PUB_KEY_SIZE].copy_from_slice(&c.id.pub_key);
            for (d, m) in dst[PUB_KEY_SIZE..]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(marks)
            {
                d.copy_from_slice(&m.to_le_bytes());
            }
            pos += ACL_MARKS_RECORD_SIZE;
        }
        let sum = fnv1a(&out[..pos]).to_le_bytes();
        out.get_mut(pos..pos + 4)
            .ok_or(AclError::BufferTooSmall)?
            .copy_from_slice(&sum);
        Ok(pos + 4)
    }

    /// Applies a marks file: each entry whose key is in the table gets the larger of each mark
    /// and the stored one, and the stored reply marks if it has none (then those its
    /// `last_timestamp` has passed are dropped). Returns the role trailer, or `None` (nothing
    /// applied) for a file that is damaged (wrong magic, length or checksum).
    ///
    /// The first format (`EMM1`, one reply hash per record) is read too: its hash becomes a
    /// reply mark of unknown time, kept as a command (its text is unknown), which matches on the
    /// hash alone until it is pushed out.
    pub fn load_marks<'d>(&mut self, data: &'d [u8]) -> Option<&'d [u8]> {
        let body_len = data.len().checked_sub(4)?;
        let (body, sum) = data.split_at(body_len);
        let v1 = body.starts_with(&ACL_MARKS_V1_MAGIC);
        if !(v1 || body.starts_with(&ACL_MARKS_MAGIC)) || sum != fnv1a(body).to_le_bytes() {
            return None;
        }
        let tlen = usize::from(u16::from_le_bytes([*body.get(4)?, *body.get(5)?]));
        let trailer = body.get(6..6 + tlen)?;
        let records = &body[6 + tlen..];
        let size = if v1 {
            ACL_MARKS_V1_RECORD_SIZE
        } else {
            ACL_MARKS_RECORD_SIZE
        };
        if tlen > ACL_MARKS_TRAILER_MAX || !records.len().is_multiple_of(size) {
            return None;
        }
        let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        for rec in records.chunks_exact(size) {
            let (key, m) = rec.split_at(PUB_KEY_SIZE);
            let Some(c) = self.clients.iter_mut().find(|c| c.id.pub_key == key) else {
                continue;
            };
            c.last_req_timestamp = c.last_req_timestamp.max(le(&m[0..4]));
            c.last_blank_timestamp = c.last_blank_timestamp.max(le(&m[4..8]));
            // Replies, not times: the stored ones are taken unless RAM already has some.
            if c.replies.iter().any(|r| r.hash != 0) {
                continue;
            }
            if v1 {
                // Its text is unknown: kept as a command, so it is never the one pushed out
                // while another mark could go (it raises nothing when it goes).
                let key = le(&m[8..12]) & !REPLY_COMMAND_BIT;
                if key != 0 {
                    c.replies[0] = ReplyMark {
                        ts: 0,
                        hash: key | REPLY_COMMAND_BIT,
                    };
                }
            } else {
                for (r, s) in c.replies.iter_mut().zip(m[8..].as_chunks::<8>().0) {
                    *r = ReplyMark {
                        ts: le(&s[0..4]),
                        hash: le(&s[4..8]),
                    };
                }
            }
            let last = c.last_timestamp;
            c.advance_timestamp(last);
        }
        Some(trailer)
    }

    /// Writes the shared marks file into `out` and returns its length: the magic `EMS1`, then a
    /// record (32-byte public key, then the login, request and blank re-login marks as
    /// little-endian `u32`) for each live non-guest entry that is not saved (a read-only shared
    /// login), then for each non-guest slot of the ring of evicted entries, newest first, at
    /// most [`FORGOTTEN_MARKS`] records, then the FNV-1a checksum of everything before it.
    /// Records whose marks are all 0 are left out.
    ///
    /// These are the marks no other file holds: a reboot ends every shared login, so on the next
    /// boot [`load_shared_marks`](Self::load_shared_marks) puts them all in the ring, as if the
    /// entries had been evicted, and a recorded read-only login cannot re-create its entry.
    /// Guest marks are not kept across a reboot. Returns 0, and writes nothing, when there is no
    /// record to write, so a node without read-only logins needs no file.
    ///
    /// # Errors
    ///
    /// [`AclError::BufferTooSmall`] if `out` cannot hold the file.
    pub fn save_shared_marks(&self, out: &mut [u8]) -> Result<usize, AclError> {
        let live = self
            .clients
            .iter()
            .filter(|c| c.permissions & PERM_ACL_ROLE_MASK != PERM_ACL_GUEST && !c.is_saved())
            .map(|c| {
                let marks = [
                    c.last_timestamp,
                    c.last_req_timestamp,
                    c.last_blank_timestamp,
                ];
                (&c.id.pub_key, marks)
            });
        // The ring's non-guest slots, newest first: each step takes the youngest slot older
        // than the last one taken (every slot's count differs). A scan per record, at most 40
        // of 40 slots, is smaller code than a sort and runs only when the file is saved.
        let seq = self.forgotten_seq;
        let mut last_age: Option<u32> = None;
        let ringed = core::iter::from_fn(|| {
            let f = self
                .forgotten
                .iter()
                .filter(|f| !f.is_empty() && !f.guest)
                .filter(|f| last_age.is_none_or(|a| seq.wrapping_sub(f.seq) > a))
                .min_by_key(|f| seq.wrapping_sub(f.seq))?;
            last_age = Some(seq.wrapping_sub(f.seq));
            Some((&f.key, f.marks))
        });
        let mut pos = 4;
        for (key, marks) in live
            .chain(ringed)
            .filter(|(_, m)| m.iter().any(|&t| t != 0))
            .take(FORGOTTEN_MARKS)
        {
            let dst = out
                .get_mut(pos..pos + ACL_SHARED_RECORD_SIZE)
                .ok_or(AclError::BufferTooSmall)?;
            dst[..PUB_KEY_SIZE].copy_from_slice(key);
            for (d, m) in dst[PUB_KEY_SIZE..]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(marks)
            {
                d.copy_from_slice(&m.to_le_bytes());
            }
            pos += ACL_SHARED_RECORD_SIZE;
        }
        if pos == 4 {
            return Ok(0);
        }
        out.get_mut(..4)
            .ok_or(AclError::BufferTooSmall)?
            .copy_from_slice(&ACL_SHARED_MAGIC);
        let sum = fnv1a(&out[..pos]).to_le_bytes();
        out.get_mut(pos..pos + 4)
            .ok_or(AclError::BufferTooSmall)?
            .copy_from_slice(&sum);
        Ok(pos + 4)
    }

    /// Applies a shared marks file ([`save_shared_marks`](Self::save_shared_marks)): each
    /// record's marks go into the ring as an evicted non-guest entry's (the first record the
    /// newest), or, for a key that has an entry, raise that entry's marks. A file that is
    /// damaged (wrong magic, length or checksum) is ignored whole. Returns the number of records
    /// applied.
    pub fn load_shared_marks(&mut self, data: &[u8]) -> usize {
        let Some(body_len) = data.len().checked_sub(4) else {
            return 0;
        };
        let (body, sum) = data.split_at(body_len);
        if !body.starts_with(&ACL_SHARED_MAGIC)
            || sum != fnv1a(body).to_le_bytes()
            || !(body.len() - 4).is_multiple_of(ACL_SHARED_RECORD_SIZE)
        {
            return 0;
        }
        let mut applied = 0;
        // Oldest first, so the first record ends up the newest slot.
        for rec in body[4..]
            .as_chunks::<ACL_SHARED_RECORD_SIZE>()
            .0
            .iter()
            .rev()
        {
            let Some((key, m)) = rec.split_first_chunk::<PUB_KEY_SIZE>() else {
                continue; // cannot happen: a record is longer than a key
            };
            let le = |i: usize| u32::from_le_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]]);
            let marks = [le(0), le(4), le(8)];
            if *key == [0; PUB_KEY_SIZE] {
                continue;
            }
            if let Some(c) = self.clients.iter_mut().find(|c| c.id.pub_key == *key) {
                c.advance_timestamp(marks[0]);
                c.last_req_timestamp = c.last_req_timestamp.max(marks[1]);
                c.last_blank_timestamp = c.last_blank_timestamp.max(marks[2]);
            } else {
                self.keep_marks(key, marks, false);
            }
            applied += 1;
        }
        applied
    }

    /// Removes all clients, and the replay marks of evicted ones.
    pub fn clear(&mut self) {
        self.clients.clear();
        self.forgotten = [ForgottenMarks::EMPTY; FORGOTTEN_MARKS];
        self.forgotten_seq = 0;
    }

    /// Number of clients.
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// The client at `idx`.
    pub fn get_by_idx(&self, idx: usize) -> Option<&ClientInfo> {
        self.clients.get(idx)
    }

    /// The client at `idx`, mutable.
    pub fn get_by_idx_mut(&mut self, idx: usize) -> Option<&mut ClientInfo> {
        self.clients.get_mut(idx)
    }

    /// Iterates the clients.
    pub fn iter(&self) -> core::slice::Iter<'_, ClientInfo> {
        self.clients.iter()
    }

    fn position(&self, prefix: &[u8]) -> Option<usize> {
        if prefix.is_empty() || prefix.len() > PUB_KEY_SIZE {
            return None;
        }
        self.clients
            .iter()
            .position(|c| c.id.pub_key.starts_with(prefix))
    }

    /// Finds a client by public key or key prefix. An empty or over-long `prefix` finds nothing
    /// (upstream's `memcmp` would match everything, or read out of bounds).
    pub fn get_client(&self, prefix: &[u8]) -> Option<&ClientInfo> {
        self.position(prefix).map(|i| &self.clients[i])
    }

    /// Mutable [`ClientAcl::get_client`].
    pub fn get_client_mut(&mut self, prefix: &[u8]) -> Option<&mut ClientInfo> {
        let i = self.position(prefix)?;
        Some(&mut self.clients[i])
    }

    /// Returns the entry for `id`, adding it with `init_perms` if unknown (`putClient` with
    /// `shared_login = false`, for an admin login or `setperm`).
    ///
    /// A full table evicts, of the non-admin entries, the unsaved one (see
    /// [`ClientInfo::is_saved`]) with the oldest `last_activity`, and only when there is none the
    /// saved one with the oldest `last_activity`. An admin is never evicted, so `None` when the
    /// table is full of admins (upstream 1.18 would replace the last entry) or when `N` is 0.
    /// A known client is returned as is.
    pub fn put_client(&mut self, id: &Identity, init_perms: u8) -> Option<&mut ClientInfo> {
        self.put(id, init_perms, false, &|c| !c.is_admin())
    }

    /// [`put_client`](Self::put_client) for a login with a shared (guest or read-only) password
    /// (`putClient` with `shared_login = true`). A new entry has
    /// [`shared_login`](ClientInfo::shared_login) set, so it is never saved.
    ///
    /// A full table makes room only by evicting an unsaved non-admin entry, the one with the
    /// oldest `last_activity`: a shared login never evicts a saved entry. A guest login
    /// (`init_perms` of role [`PERM_ACL_GUEST`]) evicts only an unsaved guest entry, never a
    /// read-only one, so whoever knows the guest password (blank by default) cannot push the
    /// read-only sessions out; upstream lets it evict any unsaved entry. `None` when there is
    /// none (the login is refused) or `N` is 0. A known client is returned as is, its role and
    /// flag unchanged: the caller decides whether the login may change them (upstream changes
    /// neither on a saved entry).
    pub fn put_shared_client(&mut self, id: &Identity, init_perms: u8) -> Option<&mut ClientInfo> {
        let guest = init_perms & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST;
        self.put(id, init_perms, true, &move |c| {
            !c.is_admin()
                && !c.is_saved()
                && (!guest || c.permissions & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST)
        })
    }

    /// [`put_client`](Self::put_client) for a guest login that is not a shared login (the room
    /// server): a full table makes room only by evicting a guest (permission role 0) entry, the
    /// one with the oldest `last_activity`; admins, read-only and read-write entries are never
    /// evicted. `None` when the table is full of non-guests (the login is refused) or `N` is 0. A
    /// known client is returned as is. A role with read-only logins uses
    /// [`put_shared_client`](Self::put_shared_client) instead.
    pub fn put_guest_client(&mut self, id: &Identity) -> Option<&mut ClientInfo> {
        self.put(id, PERM_ACL_GUEST, false, &|c| {
            c.permissions & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST
        })
    }

    /// Finds `id`, or adds it with `init_perms` and `shared`. A full table evicts the entry
    /// `evictable` accepts that is unsaved and least active, else the one that is least active;
    /// ties go to the first entry, as upstream. The evicted entry's replay marks are kept
    /// ([`forgotten_timestamp`](Self::forgotten_timestamp)), and a new entry starts from the
    /// marks kept for its key.
    fn put(
        &mut self,
        id: &Identity,
        init_perms: u8,
        shared: bool,
        evictable: &dyn Fn(&ClientInfo) -> bool,
    ) -> Option<&mut ClientInfo> {
        if let Some(i) = self.clients.iter().position(|c| c.id == *id) {
            return Some(&mut self.clients[i]);
        }
        let victim = if self.clients.is_full() {
            let oldest = |unsaved_only: bool| {
                self.clients
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| evictable(c) && (!unsaved_only || !c.is_saved()))
                    .min_by_key(|(_, c)| c.last_activity)
                    .map(|(i, _)| i)
            };
            Some(oldest(true).or_else(|| oldest(false))?)
        } else {
            None
        };
        let mut fresh = ClientInfo {
            id: *id,
            permissions: init_perms,
            shared_login: shared,
            ..ClientInfo::default()
        };
        if let Some(i) = self.forgotten_pos(&id.pub_key) {
            let m = self.forgotten[i];
            [
                fresh.last_timestamp,
                fresh.last_req_timestamp,
                fresh.last_blank_timestamp,
            ] = m.marks;
            // A guest entry for a key that left non-guest marks leaves them in the ring, so
            // guests cannot push them out once it is evicted again (the slot is merged then).
            if m.guest || init_perms & PERM_ACL_ROLE_MASK != PERM_ACL_GUEST {
                self.forgotten[i] = ForgottenMarks::EMPTY;
            }
        }
        match victim {
            Some(i) => {
                let old = core::mem::replace(&mut self.clients[i], fresh);
                self.remember(&old);
                Some(&mut self.clients[i])
            }
            None => {
                self.clients.push(fresh).ok()?;
                self.clients.last_mut()
            }
        }
    }

    /// Sets a client's role (`applyPermissions`).
    ///
    /// Role guest removes the client found by `pubkey` (a prefix is enough); false if absent.
    /// Any other role needs the full 32-byte key (extra bytes are ignored): the client is added
    /// if new (evicting as [`put_client`](Self::put_client)), given `perms`, made a saved entry
    /// (its [`shared_login`](ClientInfo::shared_login) cleared), and its shared secret computed.
    /// False if the key is short or not a valid curve point, or the table is full of admins.
    pub fn apply_permissions(&mut self, self_id: &LocalIdentity, pubkey: &[u8], perms: u8) -> bool {
        if perms & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST {
            let Some(i) = self.position(pubkey) else {
                return false;
            };
            self.remove_at(i);
            return true;
        }
        let Some(key) = pubkey.first_chunk::<PUB_KEY_SIZE>() else {
            return false;
        };
        let Some(secret) = self_id.shared_secret(key) else {
            return false;
        };
        let Some(c) = self.put_client(&Identity::new(*key), 0) else {
            return false;
        };
        c.permissions = perms;
        c.shared_login = false; // an explicit role is saved, even over a shared login
        c.shared_secret = *secret.as_bytes();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::PATH_SIZE_SHIFT;

    fn me() -> LocalIdentity {
        LocalIdentity::from_seed(&[7u8; 32])
    }

    fn peer(n: u8) -> Identity {
        *LocalIdentity::from_seed(&[n; 32]).identity()
    }

    #[test]
    fn sensor_expiry_shares_the_sync_since_bytes() {
        let mut c = ClientInfo::default();
        c.set_sensor_expiry(0x0403_0201);
        assert_eq!(c.extra.room.sync_since, 0x0403_0201);
        assert_eq!(c.sensor_expiry(), 0x0403_0201);
        assert_eq!(PERM_RECV_ALERTS_LO | PERM_RECV_ALERTS_HI, 0xC0);
    }

    #[test]
    fn record_layout() {
        let mut c = ClientInfo {
            id: Identity::new([1; 32]),
            permissions: PERM_ACL_ADMIN,
            out_path_len: 3,
            shared_secret: [9; 32],
            last_activity: 55,
            ..ClientInfo::default()
        };
        c.out_path[0] = 0xAB;
        c.out_path[63] = 0xCD;
        c.extra.room.sync_since = 0x0403_0201;
        let r = c.to_record();
        assert_eq!(r.len(), 136);
        assert_eq!(&r[..32], &[1; 32]);
        assert_eq!(r[32], 3);
        assert_eq!(&r[33..37], &[1, 2, 3, 4]);
        assert_eq!(&r[37..39], &[0, 0]);
        assert_eq!(r[39], 3);
        assert_eq!((r[40], r[103]), (0xAB, 0xCD));
        assert_eq!(&r[104..], &[9; 32]);
        let back = ClientInfo::from_record(&r);
        assert_eq!(back.last_activity, 0); // transient
        assert_eq!(back.id, c.id);
        assert_eq!(back.extra.room.sync_since, 0x0403_0201);
        assert_eq!(back.out_path_len, 3);
        assert_eq!(back.shared_secret, [9; 32]);
    }

    #[test]
    fn out_path_len_sanitised_on_load() {
        let mut rec = ClientInfo::default().to_record();
        for (len, want) in [
            (0u8, 0u8),
            (5, 5),
            (OUT_PATH_UNKNOWN, OUT_PATH_UNKNOWN),
            (0xC0, OUT_PATH_UNKNOWN), // reserved hash size 4
            (0xFE, OUT_PATH_UNKNOWN),
            (63, 63),
            (1 << PATH_SIZE_SHIFT | 33, OUT_PATH_UNKNOWN), // 33 * 2 > 64
        ] {
            rec[39] = len;
            assert_eq!(ClientInfo::from_record(&rec).out_path_len, want, "{len:#x}");
        }
    }

    #[test]
    fn load_recomputes_secrets_and_drops_bad_keys() {
        let me = me();
        let good = peer(1);
        let mut data = std::vec::Vec::new();
        let mut c = ClientInfo {
            id: good,
            permissions: PERM_ACL_READ_WRITE,
            shared_secret: [0xEE; 32], // stale
            ..ClientInfo::default()
        };
        data.extend_from_slice(&c.to_record()[..]);
        // y = 2 does not decode to a curve point: dropped.
        let mut bad_key = [0u8; 32];
        bad_key[0] = 2;
        c.id = Identity::new(bad_key);
        assert!(me.shared_secret(&bad_key).is_none());
        data.extend_from_slice(&c.to_record()[..]);
        data.extend_from_slice(&[0u8; 100]); // trailing partial record
        let mut acl = ClientAcl::<4>::new();
        assert_eq!(acl.load(&data, &me), 1);
        let got = acl.get_by_idx(0).expect("entry");
        let want = me.shared_secret(&good.pub_key).expect("secret");
        assert_eq!(got.shared_secret, *want.as_bytes());
        assert_eq!(got.permissions, PERM_ACL_READ_WRITE);
        assert_eq!(acl.load(&[], &me), 0);
        assert!(acl.is_empty());
    }

    #[test]
    fn load_stops_at_capacity() {
        let me = me();
        let mut data = std::vec::Vec::new();
        for n in 1..=5 {
            let c = ClientInfo {
                id: peer(n),
                permissions: 1,
                ..ClientInfo::default()
            };
            data.extend_from_slice(&c.to_record()[..]);
        }
        let mut acl = ClientAcl::<3>::new();
        assert_eq!(acl.load(&data, &me), 3);
    }

    #[test]
    fn save_skips_guests_and_filtered_and_checks_space() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        for n in 1..=3 {
            assert!(acl.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_READ_ONLY));
        }
        acl.get_by_idx_mut(1).expect("idx").permissions = 0;
        let mut buf = [0u8; 3 * ACL_RECORD_SIZE];
        assert_eq!(acl.save(&mut buf, |_| true), Ok(2 * ACL_RECORD_SIZE));
        assert_eq!(&buf[..32], &peer(1).pub_key);
        assert_eq!(&buf[136..168], &peer(3).pub_key);
        let skip3 = |c: &ClientInfo| c.id != peer(3);
        assert_eq!(acl.save(&mut buf, skip3), Ok(ACL_RECORD_SIZE));
        assert_eq!(
            acl.save(&mut buf[..2 * ACL_RECORD_SIZE - 1], |_| true),
            Err(AclError::BufferTooSmall)
        );
        assert_eq!(acl.save(&mut [], |_| false), Ok(0));
        // Save then load round-trips.
        let n = acl.save(&mut buf, |_| true).expect("save");
        let mut acl2 = ClientAcl::<4>::new();
        assert_eq!(acl2.load(&buf[..n], &me), 2);
    }

    #[test]
    fn lookup_by_prefix() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        let p = peer(1);
        assert!(acl.apply_permissions(&me, &p.pub_key, PERM_ACL_ADMIN));
        assert!(acl.get_client(&p.pub_key).is_some());
        assert!(acl.get_client(&p.pub_key[..6]).is_some());
        assert!(acl.get_client(&[]).is_none());
        assert!(acl.get_client(&[0u8; 33]).is_none());
        let mut other = p.pub_key;
        other[5] ^= 1;
        assert!(acl.get_client(&other[..6]).is_none());
        assert!(acl.get_client_mut(&p.pub_key[..1]).is_some());
        assert!(acl.get_by_idx(1).is_none());
    }

    #[test]
    fn apply_permissions_rules() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        let p = peer(1);
        // Short key cannot add.
        assert!(!acl.apply_permissions(&me, &p.pub_key[..31], PERM_ACL_READ_ONLY));
        // Invalid curve point cannot add.
        let mut bad = [0u8; 32];
        bad[0] = 2;
        assert!(!acl.apply_permissions(&me, &bad, PERM_ACL_READ_ONLY));
        assert!(acl.is_empty());
        assert!(acl.apply_permissions(&me, &p.pub_key, PERM_ACL_READ_ONLY));
        let c = acl.get_client(&p.pub_key).expect("added");
        assert_eq!(c.out_path_len, OUT_PATH_UNKNOWN);
        assert_eq!(
            c.shared_secret,
            *me.shared_secret(&p.pub_key).expect("s").as_bytes()
        );
        // Modify in place.
        assert!(acl.apply_permissions(&me, &p.pub_key, PERM_ACL_ADMIN));
        assert_eq!(acl.len(), 1);
        assert!(acl.get_client(&p.pub_key).expect("c").is_admin());
        // Higher bits are kept as given.
        assert!(acl.apply_permissions(&me, &p.pub_key, 0x82));
        assert_eq!(acl.get_client(&p.pub_key).expect("c").permissions, 0x82);
        // Guest role deletes (even by prefix); unknown or empty prefix fails.
        assert!(!acl.apply_permissions(&me, &peer(2).pub_key[..4], PERM_ACL_GUEST));
        assert!(!acl.apply_permissions(&me, &[], PERM_ACL_GUEST));
        assert!(acl.apply_permissions(&me, &p.pub_key[..4], PERM_ACL_GUEST));
        assert!(acl.is_empty());
        // Role bits only: 0x04 is guest.
        assert!(!acl.apply_permissions(&me, &p.pub_key, 0x04));
    }

    #[test]
    fn delete_preserves_order() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        for n in 1..=3 {
            acl.apply_permissions(&me, &peer(n).pub_key, 1);
        }
        assert!(acl.apply_permissions(&me, &peer(2).pub_key, PERM_ACL_GUEST));
        assert_eq!(acl.get_by_idx(0).map(|c| c.id), Some(peer(1)));
        assert_eq!(acl.get_by_idx(1).map(|c| c.id), Some(peer(3)));
    }

    #[test]
    fn eviction_picks_least_active_non_admin() {
        let mut acl = ClientAcl::<3>::new();
        for (n, (perm, act)) in [(1u8, 50u32), (PERM_ACL_ADMIN, 1), (1, 20)]
            .iter()
            .enumerate()
        {
            let c = acl.put_client(&peer(n as u8 + 1), *perm).expect("room");
            c.last_activity = *act;
        }
        assert_eq!(acl.put_client(&peer(1), 9).map(|c| c.permissions), Some(1)); // known: unchanged
        let c = acl.put_client(&peer(9), 2).expect("evict");
        assert_eq!(
            (c.permissions, c.out_path_len, c.last_activity),
            (2, OUT_PATH_UNKNOWN, 0)
        );
        assert!(acl.get_client(&peer(3).pub_key).is_none()); // activity 20 was oldest
        assert!(acl.get_client(&peer(2).pub_key).is_some()); // admin survives
        assert_eq!(acl.len(), 3);
    }

    #[test]
    fn eviction_never_removes_an_admin() {
        let mut acl = ClientAcl::<2>::new();
        acl.put_client(&peer(1), PERM_ACL_ADMIN);
        acl.put_client(&peer(2), PERM_ACL_ADMIN);
        assert!(acl.put_client(&peer(3), 1).is_none());
        assert!(acl.get_client(&peer(1).pub_key).is_some());
        assert!(acl.get_client(&peer(2).pub_key).is_some());
        assert!(acl.get_client(&peer(3).pub_key).is_none());
        assert!(ClientAcl::<0>::new().put_client(&peer(1), 1).is_none());
    }

    #[test]
    fn timestamp_sidecar_round_trips_and_ignores_unknown() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        for n in 1..=3 {
            assert!(acl.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_ADMIN));
        }
        acl.get_by_idx_mut(0).expect("c").last_timestamp = 500;
        acl.get_by_idx_mut(2).expect("c").last_timestamp = 900;
        let mut buf = [0u8; ACL_TS_FILE_MAX];
        let n = acl.save_timestamps(&mut buf, |_| true).expect("save");
        assert_eq!(&buf[..4], b"EMT1", "unchanged, so an older image reads it");
        assert_eq!(n, 4 + 2 * ACL_TS_RECORD_SIZE + 4); // idx 1 has ts 0: skipped
        // A reloaded table (timestamps 0), with a stale entry gone and a newer RAM value kept.
        let mut acl2 = ClientAcl::<4>::new();
        for n in [1u8, 3, 4] {
            assert!(acl2.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_ADMIN));
        }
        acl2.get_client_mut(&peer(3).pub_key)
            .expect("c")
            .last_timestamp = 2_000;
        assert_eq!(acl2.load_timestamps(&buf[..n]), 2);
        assert_eq!(
            acl2.get_client(&peer(1).pub_key).expect("c").last_timestamp,
            500
        );
        assert_eq!(
            acl2.get_client(&peer(3).pub_key).expect("c").last_timestamp,
            2_000
        );
        // The request mark starts at the stored mark too (raised, never lowered).
        assert_eq!(
            acl2.get_client(&peer(1).pub_key)
                .expect("c")
                .last_req_timestamp,
            500
        );
        assert_eq!(
            acl2.get_client(&peer(4).pub_key).expect("c").last_timestamp,
            0
        );
        // The filter applies, and a small buffer errors.
        let m = acl
            .save_timestamps(&mut buf, |c| c.id == peer(1))
            .expect("f");
        assert_eq!(m, 4 + ACL_TS_RECORD_SIZE + 4);
        assert_eq!(
            acl.save_timestamps(&mut buf[..n - 1], |_| true),
            Err(AclError::BufferTooSmall)
        );
        assert_eq!(
            acl.save_timestamps(&mut [], |_| true),
            Err(AclError::BufferTooSmall)
        );
    }

    #[test]
    fn corrupt_timestamp_sidecar_is_ignored() {
        let me = me();
        let mut acl = ClientAcl::<2>::new();
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        acl.get_by_idx_mut(0).expect("c").last_timestamp = 77;
        let mut buf = [0u8; ACL_TS_FILE_MAX];
        let n = acl.save_timestamps(&mut buf, |_| true).expect("save");
        let good = buf[..n].to_vec();
        let load = |data: &[u8]| {
            let mut a = ClientAcl::<2>::new();
            assert!(a.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
            let n = a.load_timestamps(data);
            (n, a.get_by_idx(0).expect("c").last_timestamp)
        };
        assert_eq!(load(&good), (1, 77));
        assert_eq!(load(&[]), (0, 0));
        assert_eq!(load(&good[..3]), (0, 0));
        assert_eq!(load(&good[..good.len() - 1]), (0, 0)); // truncated
        let mut bit = good.clone();
        bit[10] ^= 1; // flipped key bit: checksum fails
        assert_eq!(load(&bit), (0, 0));
        let mut magic = good.clone();
        magic[0] = b'X';
        assert_eq!(load(&magic), (0, 0));
        let mut long = good.clone();
        long.insert(n - 4, 0); // length not a whole number of records
        assert_eq!(load(&long), (0, 0));
        // Empty (header and checksum only) is valid and applies nothing.
        let mut empty = ACL_TS_MAGIC.to_vec();
        empty.extend_from_slice(&fnv1a(&ACL_TS_MAGIC).to_le_bytes());
        assert_eq!(load(&empty), (0, 0));
    }

    /// `setperm` with a small-order key is refused (ZephCore 1.18.3 `applyPermissions`): its
    /// ECDH secret would be all zero.
    #[test]
    fn small_order_keys_get_no_permissions() {
        let me = me();
        let mut acl = ClientAcl::<2>::new();
        let mut one = [0u8; 32];
        one[0] = 1;
        for k in [[0u8; 32], one] {
            assert!(!acl.apply_permissions(&me, &k, PERM_ACL_ADMIN));
        }
        assert!(acl.is_empty());
    }

    #[test]
    fn marks_file_round_trips_with_its_trailer() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        for n in 1..=3 {
            assert!(acl.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_ADMIN));
        }
        {
            let c = acl.get_by_idx_mut(0).expect("c");
            c.last_req_timestamp = 600;
            c.last_blank_timestamp = 700;
            c.note_reply(800, 0xA1, true);
            c.note_reply(801, 0xA2, false);
        }
        acl.get_by_idx_mut(2).expect("c").note_reply(90, 9, false);
        let mut buf = [0u8; ACL_MARKS_FILE_MAX];
        let n = acl.save_marks(&mut buf, b"role", |_| true).expect("save");
        assert_eq!(&buf[..4], b"EMM2");
        assert_eq!(n, 6 + 4 + 2 * ACL_MARKS_RECORD_SIZE + 4); // idx 1 has no mark
        let mut acl2 = ClientAcl::<4>::new();
        for n in [1u8, 3] {
            assert!(acl2.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_ADMIN));
        }
        acl2.get_by_idx_mut(0).expect("c").last_blank_timestamp = 5_000; // newer: kept
        // The timestamp sidecar was applied first: replies it has passed are dropped.
        acl2.get_by_idx_mut(1).expect("c").last_timestamp = 91;
        assert_eq!(acl2.load_marks(&buf[..n]), Some(&b"role"[..]));
        let c = acl2.get_client(&peer(1).pub_key).expect("c");
        assert_eq!((c.last_req_timestamp, c.last_blank_timestamp), (600, 5_000));
        assert!(c.is_reply(800, 0xA1) && c.is_reply(801, 0xA2));
        assert!(!c.is_reply(801, 0xA1), "the timestamp must match too");
        // The command flag survives the file.
        let flags: std::vec::Vec<bool> = c.replies[..2].iter().map(ReplyMark::is_command).collect();
        assert_eq!(flags, [true, false]);
        let c3 = acl2.get_client(&peer(3).pub_key).expect("c");
        assert_eq!(c3.replies, [ReplyMark::default(); REPLY_MARKS]);
        // Damage, a short file, a trailer over the limit and a small buffer.
        let mut bad = buf[..n].to_vec();
        bad[12] ^= 1;
        assert_eq!(acl2.load_marks(&bad), None);
        assert_eq!(acl2.load_marks(&buf[..3]), None);
        let mut magic = buf[..n].to_vec();
        magic[3] = b'9';
        let sum = fnv1a(&magic[..n - 4]).to_le_bytes();
        magic[n - 4..].copy_from_slice(&sum);
        assert_eq!(acl2.load_marks(&magic), None, "unknown version");
        assert_eq!(
            acl.save_marks(&mut buf, &[0; ACL_MARKS_TRAILER_MAX + 1], |_| true),
            Err(AclError::BufferTooSmall)
        );
        assert_eq!(
            acl.save_marks(&mut buf[..n - 1], b"role", |_| true),
            Err(AclError::BufferTooSmall)
        );
        // An empty table still carries the trailer.
        let m = ClientAcl::<1>::new()
            .save_marks(&mut buf, b"xy", |_| true)
            .expect("save");
        assert_eq!(
            ClientAcl::<1>::new().load_marks(&buf[..m]),
            Some(&b"xy"[..])
        );
    }

    /// The first marks format, written by an earlier image: request and blank re-login marks
    /// and one reply hash per record.
    #[test]
    fn marks_file_v1_is_still_read() {
        let me = me();
        let mut file = std::vec::Vec::new();
        file.extend_from_slice(b"EMM1");
        file.extend_from_slice(&2u16.to_le_bytes());
        file.extend_from_slice(b"tr");
        file.extend_from_slice(&peer(1).pub_key);
        for m in [600u32, 700, 0xBEEF] {
            file.extend_from_slice(&m.to_le_bytes());
        }
        let sum = fnv1a(&file).to_le_bytes();
        file.extend_from_slice(&sum);
        let mut acl = ClientAcl::<2>::new();
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        acl.get_by_idx_mut(0).expect("c").last_timestamp = 5_000;
        assert_eq!(acl.load_marks(&file), Some(&b"tr"[..]));
        let c = acl.get_by_idx_mut(0).expect("c");
        assert_eq!((c.last_req_timestamp, c.last_blank_timestamp), (600, 700));
        // Its time is unknown: it matches on the hash alone, and outlives timestamp advances.
        assert!(c.is_reply(1, 0xBEEF) && c.is_reply(9_999, 0xBEEF));
        c.advance_timestamp(6_000);
        assert!(c.is_reply(1, 0xBEEF));
        // Its text is unknown, so it is kept as a command: ordinary replies go before it.
        assert!(c.replies[0].is_command());
        for t in 0..REPLY_MARKS as u32 - 1 {
            assert_eq!(c.note_reply(7_000 + t, 1 + t, false), None);
        }
        assert_eq!(
            c.note_reply(7_500, 0x55, true).map(|m| m.ts),
            Some(7_000),
            "the oldest ordinary reply goes first"
        );
        assert!(c.is_reply(1, 0xBEEF));
        for t in 0..REPLY_MARKS as u32 {
            c.note_reply(8_000 + t, 0x60 + t, true);
        }
        // Pushed out among the commands (after the 7500 one, which raised the mark).
        assert_eq!(c.last_timestamp, 7_500);
        assert!(!c.is_reply(1, 0xBEEF));
        let mut d = ClientInfo {
            last_timestamp: 6_000,
            ..ClientInfo::default()
        };
        d.replies[0] = ReplyMark {
            ts: 0,
            hash: 0xBEEF | REPLY_COMMAND_BIT,
        };
        for t in 1..REPLY_MARKS as u32 {
            d.note_reply(8_000 + t, 0x60 + t, true);
        }
        assert_eq!(
            d.note_reply(9_000, 0x70, true),
            Some(ReplyMark {
                ts: 0,
                hash: 0xBEEF | REPLY_COMMAND_BIT
            })
        );
        assert_eq!(d.last_timestamp, 6_000);
        // A v1 record length that does not divide is damage.
        let mut bad = file[..file.len() - 4].to_vec();
        bad.push(0);
        let sum = fnv1a(&bad).to_le_bytes();
        bad.extend_from_slice(&sum);
        assert_eq!(acl.load_marks(&bad), None);
    }

    #[test]
    fn reply_ring_follows_the_client_timestamp() {
        let mut c = ClientInfo::default();
        assert!(!c.is_reply(0, 0), "an empty slot matches nothing");
        assert_eq!(c.note_reply(10, 0, true), None, "hash 0 is ignored");
        assert_eq!(
            c.note_reply(10, REPLY_COMMAND_BIT, true),
            None,
            "so is the flag alone"
        );
        assert!(c.replies.iter().all(|m| m.hash == 0));
        for t in 0..REPLY_MARKS as u32 {
            assert_eq!(c.note_reply(100 + t, 0x10 + t, true), None);
        }
        assert!(c.is_reply(100, 0x10) && c.is_reply(105, 0x15));
        assert!(!c.is_reply(100, 0x11) && !c.is_reply(101, 0x10));
        // The flag is not part of the match.
        assert!(c.is_reply(100, 0x10 | REPLY_COMMAND_BIT));
        // The client's clock passes some of them: those are dropped, the rest kept.
        c.advance_timestamp(103);
        assert_eq!(c.last_timestamp, 103);
        assert!(!c.is_reply(102, 0x12) && c.is_reply(103, 0x13) && c.is_reply(105, 0x15));
        // Never lowered.
        c.advance_timestamp(50);
        assert_eq!(c.last_timestamp, 103);
        // Room again: no eviction.
        for t in 0..3 {
            assert_eq!(c.note_reply(200 + t, 0x20 + t, true), None);
        }
        // Full of commands: the oldest (103) is pushed out and becomes the last timestamp.
        assert_eq!(
            c.note_reply(300, 0x30, true),
            Some(ReplyMark {
                ts: 103,
                hash: 0x13 | REPLY_COMMAND_BIT
            })
        );
        assert_eq!(c.last_timestamp, 103);
        assert_eq!(c.note_reply(301, 0x31, true).map(|m| m.ts), Some(104));
        assert_eq!(c.last_timestamp, 104);
        assert!(c.is_reply(301, 0x31) && c.is_reply(105, 0x15) && !c.is_reply(104, 0x14));
        // Timestamps near the top of the range.
        let mut d = ClientInfo::default();
        d.note_reply(u32::MAX, 1, true);
        d.advance_timestamp(u32::MAX);
        assert!(
            d.is_reply(u32::MAX, 1),
            "a reply at the mark itself is kept"
        );
    }

    /// Ordinary replies are pushed out without raising anything, so a client whose clock lags
    /// can send any number of them; only a ring full of commands raises the mark.
    #[test]
    fn ordinary_replies_are_pushed_out_first_and_raise_nothing() {
        let mut c = ClientInfo {
            last_timestamp: 50,
            ..ClientInfo::default()
        };
        for t in 0..100u32 {
            c.note_reply(1_000 + t, 1 + t, false);
            assert_eq!(c.last_timestamp, 50, "reply {t}");
        }
        assert!(c.is_reply(1_099, 100) && !c.is_reply(1_093, 94));
        // A command among them stays while ordinary ones go.
        c.note_reply(2_000, 0x500, true);
        for t in 0..10u32 {
            assert!(
                !c.note_reply(3_000 + t, 0x600 + t, false)
                    .is_some_and(|m| m.is_command())
            );
        }
        assert!(c.is_reply(2_000, 0x500));
        assert_eq!(c.last_timestamp, 50);
        // Commands fill the ring one by one, pushing the ordinary ones out; the seventh command
        // finds no ordinary mark and raises the mark to the oldest command.
        for t in 1..REPLY_MARKS as u32 {
            c.note_reply(4_000 + t, 0x700 + t, true);
            assert_eq!(c.last_timestamp, 50);
        }
        assert!(c.replies.iter().all(ReplyMark::is_command));
        assert_eq!(c.note_reply(5_000, 0x800, true).map(|m| m.ts), Some(2_000));
        assert_eq!(c.last_timestamp, 2_000);
        // An ordinary reply into a ring of commands: the oldest command goes, and raises.
        assert_eq!(c.note_reply(5_001, 0x801, false).map(|m| m.ts), Some(4_001));
        assert_eq!(c.last_timestamp, 4_001);
        // Now there is an ordinary mark: it goes next, raising nothing.
        assert_eq!(c.note_reply(5_002, 0x802, true).map(|m| m.ts), Some(5_001));
        assert_eq!(c.last_timestamp, 4_001);
    }

    #[test]
    fn timestamp_sidecar_drops_passed_replies() {
        let me = me();
        let mut acl = ClientAcl::<2>::new();
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        let c = acl.get_by_idx_mut(0).expect("c");
        c.last_timestamp = 400;
        c.note_reply(450, 7, false);
        c.note_reply(550, 8, false);
        let mut buf = [0u8; ACL_TS_FILE_MAX];
        let n = acl.save_timestamps(&mut buf, |_| true).expect("save");
        let mut acl2 = ClientAcl::<2>::new();
        assert!(acl2.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        let c2 = acl2.get_by_idx_mut(0).expect("c");
        c2.note_reply(350, 6, false);
        c2.note_reply(450, 7, false);
        assert_eq!(acl2.load_timestamps(&buf[..n]), 1);
        let c2 = acl2.get_by_idx(0).expect("c");
        assert!(!c2.is_reply(350, 6) && c2.is_reply(450, 7));
    }

    #[test]
    fn guest_put_evicts_only_guests() {
        let mut acl = ClientAcl::<3>::new();
        acl.put_client(&peer(1), PERM_ACL_ADMIN);
        acl.put_client(&peer(2), PERM_ACL_GUEST)
            .expect("c")
            .last_activity = 30;
        acl.put_client(&peer(3), PERM_ACL_GUEST)
            .expect("c")
            .last_activity = 10;
        // Known client: returned as is.
        assert!(acl.put_guest_client(&peer(2)).is_some());
        let c = acl.put_guest_client(&peer(9)).expect("evicts a guest");
        assert_eq!((c.permissions, c.last_timestamp), (PERM_ACL_GUEST, 0));
        assert!(acl.get_client(&peer(3).pub_key).is_none()); // the least recently active guest
        assert!(acl.get_client(&peer(1).pub_key).is_some());
        assert!(acl.get_client(&peer(2).pub_key).is_some());
        // No guest left to evict: refused, nothing changes.
        let mut full = ClientAcl::<2>::new();
        full.put_client(&peer(1), PERM_ACL_ADMIN);
        full.put_client(&peer(2), PERM_ACL_READ_WRITE);
        assert!(full.put_guest_client(&peer(3)).is_none());
        assert!(full.get_client(&peer(1).pub_key).is_some());
        assert!(full.get_client(&peer(2).pub_key).is_some());
        assert!(ClientAcl::<0>::new().put_guest_client(&peer(1)).is_none());
    }

    /// Fills a table: (role, shared, last_activity) per entry, keys `peer(1..)`.
    fn table<const N: usize>(entries: &[(u8, bool, u32)]) -> ClientAcl<N> {
        let mut acl = ClientAcl::<N>::new();
        for (n, &(perm, shared, act)) in entries.iter().enumerate() {
            let c = acl.put_client(&peer(n as u8 + 1), perm).expect("room");
            c.shared_login = shared;
            c.last_activity = act;
        }
        acl
    }

    #[test]
    fn is_saved_needs_permissions_and_no_shared_login() {
        let mut c = ClientInfo::default();
        assert!(!c.is_saved());
        c.permissions = PERM_ACL_READ_ONLY;
        assert!(c.is_saved());
        c.shared_login = true;
        assert!(!c.is_saved());
        c.permissions = PERM_RECV_ALERTS_HI; // role guest, other bits set: still written
        c.shared_login = false;
        assert!(c.is_saved());
    }

    /// 1.19 `putClient`: an unsaved entry goes first, even when a saved one is less active.
    #[test]
    fn put_client_evicts_unsaved_entries_first() {
        let mut acl = table::<4>(&[
            (PERM_ACL_READ_WRITE, false, 5),
            (PERM_ACL_GUEST, false, 40),
            (PERM_ACL_READ_ONLY, true, 30),
            (PERM_ACL_ADMIN, false, 1),
        ]);
        let c = acl.put_client(&peer(9), PERM_ACL_ADMIN).expect("evicts");
        assert!(!c.shared_login);
        assert!(acl.get_client(&peer(3).pub_key).is_none(), "oldest unsaved");
        let c = acl.put_client(&peer(10), PERM_ACL_ADMIN).expect("evicts");
        assert_eq!(c.permissions, PERM_ACL_ADMIN);
        assert!(
            acl.get_client(&peer(2).pub_key).is_none(),
            "the other unsaved"
        );
        // Only one saved non-admin left (peer 1): it goes.
        acl.put_client(&peer(11), PERM_ACL_ADMIN).expect("evicts");
        assert!(acl.get_client(&peer(1).pub_key).is_none());
        // Now admins only: refused, nothing changes.
        assert!(acl.iter().all(ClientInfo::is_admin));
        assert!(acl.put_client(&peer(12), PERM_ACL_READ_WRITE).is_none());
        assert_eq!(acl.len(), 4);
    }

    #[test]
    fn put_shared_client_never_evicts_a_saved_entry() {
        // Room left: a new shared entry is flagged.
        let mut acl = table::<3>(&[(PERM_ACL_READ_WRITE, false, 1)]);
        let c = acl
            .put_shared_client(&peer(8), PERM_ACL_READ_ONLY)
            .expect("room");
        assert!(c.shared_login && !c.is_saved());
        assert_eq!(c.permissions, PERM_ACL_READ_ONLY);
        // A known saved entry is returned unchanged: the caller keeps its role.
        let c = acl
            .put_shared_client(&peer(1), PERM_ACL_GUEST)
            .expect("known");
        assert_eq!(
            (c.permissions, c.shared_login),
            (PERM_ACL_READ_WRITE, false)
        );

        // Full: a read-only login evicts the least active unsaved entry (a guest or a shared
        // login alike).
        let mut acl = table::<4>(&[
            (PERM_ACL_READ_WRITE, false, 1),
            (PERM_ACL_GUEST, true, 50),
            (PERM_ACL_READ_ONLY, true, 20),
            (PERM_ACL_ADMIN, false, 0),
        ]);
        acl.put_shared_client(&peer(9), PERM_ACL_READ_ONLY)
            .expect("evicts")
            .last_activity = 60;
        assert!(acl.get_client(&peer(3).pub_key).is_none());
        acl.put_shared_client(&peer(10), PERM_ACL_READ_ONLY)
            .expect("evicts");
        assert!(acl.get_client(&peer(2).pub_key).is_none());
        // Make the two new entries saved: no unsaved entry is left, so refused.
        for k in [9u8, 10] {
            let c = acl.get_client_mut(&peer(k).pub_key).expect("c");
            c.shared_login = false;
            c.permissions = PERM_ACL_READ_ONLY;
        }
        assert!(
            acl.put_shared_client(&peer(11), PERM_ACL_READ_ONLY)
                .is_none()
        );
        assert_eq!(acl.len(), 4);
        assert!(acl.get_client(&peer(1).pub_key).is_some());
        assert!(
            ClientAcl::<0>::new()
                .put_shared_client(&peer(1), 0)
                .is_none()
        );
    }

    #[test]
    fn a_guest_login_never_evicts_a_read_only_shared_entry() {
        let mut acl = table::<3>(&[
            (PERM_ACL_READ_ONLY, true, 1),
            (PERM_ACL_GUEST, true, 50),
            (PERM_ACL_ADMIN, false, 0),
        ]);
        // The guest entry goes, although the read-only one is less active.
        acl.put_shared_client(&peer(9), PERM_ACL_GUEST)
            .expect("evicts the guest");
        assert!(acl.get_client(&peer(2).pub_key).is_none());
        assert!(acl.get_client(&peer(1).pub_key).is_some());
        // Mark the new guest saved: no unsaved guest is left, so a guest login is refused...
        acl.get_client_mut(&peer(9).pub_key)
            .expect("c")
            .shared_login = false;
        acl.get_client_mut(&peer(9).pub_key).expect("c").permissions = PERM_ACL_READ_WRITE;
        assert!(acl.put_shared_client(&peer(10), PERM_ACL_GUEST).is_none());
        assert!(acl.get_client(&peer(1).pub_key).is_some());
        // ...while a read-only login still evicts the read-only shared entry.
        acl.put_shared_client(&peer(10), PERM_ACL_READ_ONLY)
            .expect("evicts");
        assert!(acl.get_client(&peer(1).pub_key).is_none());
    }

    #[test]
    fn evicted_and_removed_entries_keep_their_replay_marks() {
        let mut acl = table::<2>(&[(PERM_ACL_READ_ONLY, true, 1), (PERM_ACL_ADMIN, false, 0)]);
        {
            let c = acl.get_client_mut(&peer(1).pub_key).expect("c");
            c.last_timestamp = 100;
            c.last_req_timestamp = 120;
            c.last_blank_timestamp = 110;
        }
        assert_eq!(acl.forgotten_timestamp(&peer(1).pub_key), 0);
        // Evicted by another read-only login: its marks stay.
        acl.put_shared_client(&peer(3), PERM_ACL_READ_ONLY)
            .expect("evicts");
        assert!(acl.get_client(&peer(1).pub_key).is_none());
        assert_eq!(acl.forgotten_timestamp(&peer(1).pub_key), 100);
        // Re-created, it starts from them (and the ring forgets them).
        let c = acl
            .put_shared_client(&peer(1), PERM_ACL_READ_ONLY)
            .expect("evicts peer 3");
        assert_eq!(
            (
                c.last_timestamp,
                c.last_req_timestamp,
                c.last_blank_timestamp
            ),
            (100, 120, 110)
        );
        assert_eq!(acl.forgotten_timestamp(&peer(1).pub_key), 0);
        // A refused put keeps them.
        acl.get_client_mut(&peer(1).pub_key)
            .expect("c")
            .shared_login = false;
        assert!(
            acl.put_shared_client(&peer(3), PERM_ACL_READ_ONLY)
                .is_none()
        );
        assert!(acl.get_client(&peer(3).pub_key).is_none());
        // `setperm` to guest removes and remembers.
        assert!(acl.apply_permissions(&me(), &peer(1).pub_key, PERM_ACL_GUEST));
        assert_eq!(acl.forgotten_timestamp(&peer(1).pub_key), 100);
        // The ring holds the last FORGOTTEN_MARKS keys (one more stays in the table).
        let mut big = ClientAcl::<1>::new();
        for k in 10..10 + FORGOTTEN_MARKS as u8 + 2 {
            let c = big
                .put_shared_client(&peer(k), PERM_ACL_GUEST)
                .expect("put");
            c.last_timestamp = u32::from(k);
        }
        assert_eq!(big.forgotten_timestamp(&peer(10).pub_key), 0, "pushed out");
        assert_eq!(big.forgotten_timestamp(&peer(11).pub_key), 11);
        big.clear();
        assert_eq!(big.forgotten_timestamp(&peer(11).pub_key), 0);
    }

    /// A key for ring tests that need more keys than `peer` (no curve point needed).
    fn raw_key(n: u16) -> Identity {
        let mut k = [0xA5u8; PUB_KEY_SIZE];
        k[..2].copy_from_slice(&n.to_le_bytes());
        Identity::new(k)
    }

    /// Adds `id` as a read-only shared login with all marks `ts`, then removes it, so its marks
    /// go to the ring.
    fn ring_read_only(acl: &mut ClientAcl<1>, id: &Identity, ts: u32) {
        let c = acl.put_shared_client(id, PERM_ACL_READ_ONLY).expect("room");
        c.last_timestamp = ts;
        c.last_req_timestamp = ts;
        c.last_blank_timestamp = ts;
        assert_eq!(acl.remove_shared(PERM_ACL_READ_ONLY), 1);
    }

    /// Lets `n` guest logins from fresh keys `from..` evict one another in a one-entry table.
    fn guest_churn(acl: &mut ClientAcl<1>, from: u16, n: u16) {
        for k in from..from + n {
            acl.put_shared_client(&raw_key(k), PERM_ACL_GUEST)
                .expect("evicts the last guest")
                .last_timestamp = u32::from(k);
        }
    }

    #[test]
    fn guest_churn_never_pushes_read_only_marks_out_of_the_ring() {
        // One read-only key in the ring: guests take the free slots, then reuse their own.
        let mut acl = ClientAcl::<1>::new();
        ring_read_only(&mut acl, &raw_key(1), 100);
        guest_churn(&mut acl, 1000, 5000);
        assert_eq!(acl.forgotten_timestamp(&raw_key(1).pub_key), 100);
        // The newest guests are still remembered; the oldest are not.
        assert_eq!(acl.forgotten_timestamp(&raw_key(5998).pub_key), 5998);
        assert_eq!(acl.forgotten_timestamp(&raw_key(1000).pub_key), 0);

        // A ring full of read-only marks: guest marks find no slot and are dropped.
        let mut full = ClientAcl::<1>::new();
        for k in 0..FORGOTTEN_MARKS as u16 {
            ring_read_only(&mut full, &raw_key(k + 1), u32::from(k) + 10);
        }
        guest_churn(&mut full, 1000, 3000);
        for k in 0..FORGOTTEN_MARKS as u16 {
            assert_eq!(
                full.forgotten_timestamp(&raw_key(k + 1).pub_key),
                u32::from(k) + 10,
                "read-only key {k} pushed out by guests"
            );
        }
        assert_eq!(full.forgotten_timestamp(&raw_key(3999).pub_key), 0);

        // A read-only eviction takes the oldest guest slot before any read-only one, and only
        // with no guest slot left the oldest read-only one.
        let mut mixed = ClientAcl::<1>::new();
        for k in 0..FORGOTTEN_MARKS as u16 - 1 {
            ring_read_only(&mut mixed, &raw_key(k + 1), 50);
        }
        guest_churn(&mut mixed, 1000, 10); // one free slot: the evicted guests share it
        assert_eq!(mixed.forgotten_timestamp(&raw_key(1008).pub_key), 1008);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(1007).pub_key), 0);
        mixed.remove_shared(PERM_ACL_GUEST);
        ring_read_only(&mut mixed, &raw_key(500), 60);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(1009).pub_key), 0);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(1).pub_key), 50);
        ring_read_only(&mut mixed, &raw_key(501), 70);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(1).pub_key), 0, "oldest");
        assert_eq!(mixed.forgotten_timestamp(&raw_key(2).pub_key), 50);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(500).pub_key), 60);
        assert_eq!(mixed.forgotten_timestamp(&raw_key(501).pub_key), 70);
    }

    #[test]
    fn a_guest_slot_that_held_read_only_marks_keeps_their_rank() {
        let mut acl = ClientAcl::<1>::new();
        ring_read_only(&mut acl, &raw_key(1), 100);
        // The same key later logs in as a guest and is evicted: the slot keeps the higher marks
        // and stays a read-only slot.
        acl.put_shared_client(&raw_key(1), PERM_ACL_GUEST)
            .expect("room");
        assert_eq!(
            acl.get_client(&raw_key(1).pub_key)
                .expect("c")
                .last_timestamp,
            100
        );
        acl.remove_shared(PERM_ACL_GUEST);
        guest_churn(&mut acl, 1000, 2000);
        assert_eq!(acl.forgotten_timestamp(&raw_key(1).pub_key), 100);
    }

    #[test]
    fn shared_marks_file_round_trips_the_read_only_marks() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        // A saved admin (its marks have their own files), a live read-only login, a live guest.
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        acl.get_by_idx_mut(0).expect("c").last_timestamp = 5;
        let r = acl
            .put_shared_client(&peer(2), PERM_ACL_READ_ONLY)
            .expect("room");
        (
            r.last_timestamp,
            r.last_req_timestamp,
            r.last_blank_timestamp,
        ) = (20, 25, 21);
        acl.put_shared_client(&peer(3), PERM_ACL_GUEST)
            .expect("room")
            .last_timestamp = 30;
        // An evicted read-only login and an evicted guest in the ring.
        let e = acl
            .put_shared_client(&peer(4), PERM_ACL_READ_ONLY)
            .expect("room");
        e.last_timestamp = 40;
        assert!(acl.apply_permissions(&me, &peer(4).pub_key, PERM_ACL_GUEST));
        acl.put_shared_client(&peer(5), PERM_ACL_GUEST)
            .expect("room")
            .last_timestamp = 50;
        assert!(acl.apply_permissions(&me, &peer(5).pub_key, PERM_ACL_GUEST));

        let mut buf = [0u8; ACL_SHARED_FILE_MAX];
        let n = acl.save_shared_marks(&mut buf).expect("fits");
        assert_eq!(n, 4 + 2 * ACL_SHARED_RECORD_SIZE + 4);
        assert_eq!(&buf[..4], b"EMS1");
        assert_eq!(&buf[4..36], &peer(2).pub_key, "live entries first");
        assert_eq!(
            acl.save_shared_marks(&mut buf[..n - 1]),
            Err(AclError::BufferTooSmall)
        );
        let n = acl.save_shared_marks(&mut buf).expect("fits");

        // A reboot: the shared logins are gone, their marks are in the ring.
        let mut back = ClientAcl::<4>::new();
        assert_eq!(back.load_shared_marks(&buf[..n]), 2);
        assert_eq!(back.forgotten_timestamp(&peer(2).pub_key), 20);
        assert_eq!(back.forgotten_timestamp(&peer(4).pub_key), 40);
        assert_eq!(
            back.forgotten_timestamp(&peer(3).pub_key),
            0,
            "guests not kept"
        );
        assert_eq!(
            back.forgotten_timestamp(&peer(5).pub_key),
            0,
            "guests not kept"
        );
        assert_eq!(
            back.forgotten_timestamp(&peer(1).pub_key),
            0,
            "saved, not here"
        );
        let c = back
            .put_shared_client(&peer(2), PERM_ACL_READ_ONLY)
            .expect("room");
        assert_eq!(
            (
                c.last_timestamp,
                c.last_req_timestamp,
                c.last_blank_timestamp
            ),
            (20, 25, 21)
        );
        // Saved again, the restored ring marks are written as they were.
        let mut again = [0u8; ACL_SHARED_FILE_MAX];
        let m = back.save_shared_marks(&mut again).expect("fits");
        assert_eq!(m, n);

        // A key with an entry has its marks raised, not ringed.
        let mut live = ClientAcl::<4>::new();
        live.put_shared_client(&peer(2), PERM_ACL_READ_ONLY)
            .expect("room")
            .last_timestamp = 3;
        assert_eq!(live.load_shared_marks(&buf[..n]), 2);
        let c = live.get_client(&peer(2).pub_key).expect("c");
        assert_eq!((c.last_timestamp, c.last_req_timestamp), (20, 25));
        assert_eq!(live.forgotten_timestamp(&peer(2).pub_key), 0);

        // Damaged files are ignored whole.
        let mut bad = buf;
        bad[40] ^= 1;
        for d in [&bad[..n], &buf[..n - 1], &buf[..3], &[][..]] {
            let mut a = ClientAcl::<4>::new();
            assert_eq!(a.load_shared_marks(d), 0);
            assert_eq!(a.forgotten_timestamp(&peer(2).pub_key), 0);
        }

        // Nothing to keep: no file.
        let mut none = ClientAcl::<4>::new();
        none.put_shared_client(&peer(3), PERM_ACL_GUEST)
            .expect("room");
        assert_eq!(none.save_shared_marks(&mut buf), Ok(0));
        assert_eq!(ClientAcl::<4>::new().save_shared_marks(&mut []), Ok(0));
    }

    #[test]
    fn shared_marks_file_keeps_the_newest_records_and_a_reboot_loses_none() {
        // A full table of live read-only logins and more evicted ones than the file holds.
        let mut acl = ClientAcl::<MAX_CLIENTS>::new();
        for k in 0..12u16 {
            acl.put_shared_client(&raw_key(k + 1), PERM_ACL_READ_ONLY)
                .expect("room")
                .last_timestamp = 100 + u32::from(k);
            acl.remove_shared(PERM_ACL_READ_ONLY);
        }
        for k in 0..MAX_CLIENTS as u16 {
            acl.put_shared_client(&raw_key(k + 200), PERM_ACL_READ_ONLY)
                .expect("room")
                .last_timestamp = 500 + u32::from(k);
        }
        let mut buf = [0u8; ACL_SHARED_FILE_MAX];
        let n = acl.save_shared_marks(&mut buf).expect("fits");
        assert_eq!(n, ACL_SHARED_FILE_MAX);
        let mut back = ClientAcl::<MAX_CLIENTS>::new();
        assert_eq!(back.load_shared_marks(&buf[..n]), FORGOTTEN_MARKS);
        // Every live login, and the 8 newest evicted ones.
        for k in 0..MAX_CLIENTS as u16 {
            assert_eq!(
                back.forgotten_timestamp(&raw_key(k + 200).pub_key),
                500 + u32::from(k)
            );
        }
        for k in 0..12u16 {
            let want = if k >= 4 { 100 + u32::from(k) } else { 0 };
            assert_eq!(
                back.forgotten_timestamp(&raw_key(k + 1).pub_key),
                want,
                "{k}"
            );
        }
    }

    #[test]
    fn remove_shared_removes_only_shared_logins_of_the_role() {
        let mut acl = table::<5>(&[
            (PERM_ACL_READ_ONLY, true, 1),
            (PERM_ACL_GUEST, true, 1),
            (PERM_ACL_READ_ONLY, false, 1),
            (PERM_ACL_READ_ONLY, true, 1),
            (PERM_ACL_ADMIN, false, 1),
        ]);
        acl.get_client_mut(&peer(4).pub_key)
            .expect("c")
            .last_timestamp = 7;
        assert_eq!(acl.remove_shared(PERM_ACL_READ_ONLY), 2);
        assert_eq!(acl.len(), 3);
        assert!(acl.get_client(&peer(2).pub_key).is_some());
        assert!(acl.get_client(&peer(3).pub_key).is_some(), "saved stays");
        assert_eq!(acl.forgotten_timestamp(&peer(4).pub_key), 7);
        assert_eq!(acl.remove_shared(PERM_ACL_GUEST), 1);
        assert_eq!(acl.remove_shared(PERM_ACL_GUEST), 0);
        assert_eq!(acl.len(), 2);
    }

    #[test]
    fn shared_logins_are_not_saved() {
        let me = me();
        let mut acl = ClientAcl::<4>::new();
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_READ_WRITE));
        acl.put_shared_client(&peer(2), PERM_ACL_READ_ONLY)
            .expect("room");
        for i in [0usize, 1] {
            let e = acl.get_by_idx_mut(i).expect("c");
            e.last_timestamp = 9;
            e.last_req_timestamp = 9;
        }
        let mut buf = [0u8; ACL_MARKS_FILE_MAX];
        assert_eq!(acl.save(&mut buf, |_| true), Ok(ACL_RECORD_SIZE));
        assert_eq!(&buf[..32], &peer(1).pub_key);
        assert_eq!(
            acl.save_timestamps(&mut buf, |_| true),
            Ok(4 + ACL_TS_RECORD_SIZE + 4)
        );
        assert_eq!(
            acl.save_marks(&mut buf, &[], |_| true),
            Ok(6 + ACL_MARKS_RECORD_SIZE + 4)
        );
        // `setperm` makes it a saved entry.
        assert!(acl.apply_permissions(&me, &peer(2).pub_key, PERM_ACL_READ_ONLY));
        assert!(!acl.get_client(&peer(2).pub_key).expect("c").shared_login);
        assert_eq!(acl.save(&mut buf, |_| true), Ok(2 * ACL_RECORD_SIZE));
    }

    #[test]
    fn apply_permissions_fails_on_a_table_of_admins() {
        let me = me();
        let mut acl = ClientAcl::<1>::new();
        assert!(acl.apply_permissions(&me, &peer(1).pub_key, PERM_ACL_ADMIN));
        assert!(!acl.apply_permissions(&me, &peer(2).pub_key, PERM_ACL_READ_ONLY));
        assert_eq!(acl.len(), 1);
    }

    #[test]
    fn debug_hides_secret_and_clear_empties() {
        let c = ClientInfo {
            shared_secret: [0x5A; 32],
            ..ClientInfo::default()
        };
        assert!(!std::format!("{c:?}").contains("90"));
        let mut acl = ClientAcl::<2>::new();
        acl.put_client(&peer(1), 1);
        acl.clear();
        assert_eq!(acl.iter().count(), 0);
    }
}
