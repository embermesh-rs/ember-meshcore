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

/// Size of one record of the marks file: public key, then the request and blank re-login
/// marks and the last reply hash (little-endian `u32` each).
pub const ACL_MARKS_RECORD_SIZE: usize = PUB_KEY_SIZE + 12;
/// Largest role trailer the marks file carries (see [`ClientAcl::save_marks`]).
pub const ACL_MARKS_TRAILER_MAX: usize = 128;
/// Size of the largest marks file (magic, trailer length and trailer, `MAX_CLIENTS` records,
/// checksum).
pub const ACL_MARKS_FILE_MAX: usize =
    4 + 2 + ACL_MARKS_TRAILER_MAX + MAX_CLIENTS * ACL_MARKS_RECORD_SIZE + 4;
/// Magic of the marks file.
const ACL_MARKS_MAGIC: [u8; 4] = *b"EMM1";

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
    /// A hash of the newest CLI reply this node sent the client (its plaintext; the role
    /// chooses the hash, 0 for none; transient). A CLI text with this hash is that reply sent
    /// back, even once the role's own memory of replies has moved on.
    pub last_reply_hash: u32,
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
            last_reply_hash: 0,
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

/// Table of up to `N` clients.
#[derive(Clone, Debug, Default)]
pub struct ClientAcl<const N: usize = MAX_CLIENTS> {
    clients: Vec<ClientInfo, N>,
}

impl<const N: usize> ClientAcl<N> {
    /// An empty table.
    pub const fn new() -> Self {
        Self {
            clients: Vec::new(),
        }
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

    /// Writes records for the entries with non-zero permissions that `filter` accepts into `out`
    /// and returns the number of bytes written. On `Err`, `out` holds a partial image.
    pub fn save(
        &self,
        out: &mut [u8],
        mut filter: impl FnMut(&ClientInfo) -> bool,
    ) -> Result<usize, AclError> {
        let mut pos = 0;
        for c in &self.clients {
            if c.permissions == 0 || !filter(c) {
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
    /// record (32-byte public key, little-endian `u32` last timestamp) for each entry with
    /// non-zero permissions that `filter` accepts and whose timestamp is non-zero, then the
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
            if c.permissions == 0 || c.last_timestamp == 0 || !filter(c) {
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
                c.last_timestamp = c.last_timestamp.max(ts);
                c.last_req_timestamp = c.last_req_timestamp.max(ts);
                applied += 1;
            }
        }
        applied
    }

    /// Writes the marks file into `out` and returns its length: the magic `EMM1`, the
    /// little-endian `u16` length of `trailer` and `trailer` (the role's own state, at most
    /// [`ACL_MARKS_TRAILER_MAX`] bytes), then a record (32-byte public key, request and blank
    /// re-login marks, last reply hash) for each entry with non-zero permissions that `filter` accepts
    /// and a non-zero mark, then the FNV-1a checksum of everything before it.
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
            let marks = [
                c.last_req_timestamp,
                c.last_blank_timestamp,
                c.last_reply_hash,
            ];
            if c.permissions == 0 || marks == [0; 3] || !filter(c) {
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
    /// and the stored one, and the stored reply hash if it has none. Returns the role trailer, or `None` (nothing applied) for a file that
    /// is damaged (wrong magic, length or checksum).
    pub fn load_marks<'d>(&mut self, data: &'d [u8]) -> Option<&'d [u8]> {
        let body_len = data.len().checked_sub(4)?;
        let (body, sum) = data.split_at(body_len);
        if !body.starts_with(&ACL_MARKS_MAGIC) || sum != fnv1a(body).to_le_bytes() {
            return None;
        }
        let tlen = usize::from(u16::from_le_bytes([*body.get(4)?, *body.get(5)?]));
        let trailer = body.get(6..6 + tlen)?;
        let records = &body[6 + tlen..];
        if tlen > ACL_MARKS_TRAILER_MAX || !records.len().is_multiple_of(ACL_MARKS_RECORD_SIZE) {
            return None;
        }
        let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        for rec in records.as_chunks::<ACL_MARKS_RECORD_SIZE>().0 {
            let (key, m) = rec.split_at(PUB_KEY_SIZE);
            if let Some(c) = self.clients.iter_mut().find(|c| c.id.pub_key == key) {
                c.last_req_timestamp = c.last_req_timestamp.max(le(&m[0..4]));
                c.last_blank_timestamp = c.last_blank_timestamp.max(le(&m[4..8]));
                // A hash, not a time: the stored one is taken unless RAM already has one.
                if c.last_reply_hash == 0 {
                    c.last_reply_hash = le(&m[8..12]);
                }
            }
        }
        Some(trailer)
    }

    /// Removes all clients.
    pub fn clear(&mut self) {
        self.clients.clear();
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

    /// Returns the entry for `id`, adding it with `init_perms` if unknown.
    ///
    /// A full table evicts the non-admin entry with the oldest `last_activity`; an admin is never
    /// evicted, so `None` when the table is full of admins (upstream would replace the last
    /// entry) or when `N` is 0.
    pub fn put_client(&mut self, id: &Identity, init_perms: u8) -> Option<&mut ClientInfo> {
        if let Some(i) = self.clients.iter().position(|c| c.id == *id) {
            return Some(&mut self.clients[i]);
        }
        let fresh = ClientInfo {
            id: *id,
            permissions: init_perms,
            ..ClientInfo::default()
        };
        if !self.clients.is_full() {
            self.clients.push(fresh).ok()?;
            return self.clients.last_mut();
        }
        // Never an admin: a table full of admins refuses the newcomer.
        let oldest = self
            .clients
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.is_admin())
            .min_by_key(|(_, c)| c.last_activity)
            .map(|(i, _)| i)?;
        let slot = &mut self.clients[oldest];
        *slot = fresh;
        Some(slot)
    }

    /// [`put_client`](Self::put_client) for a guest login: a full table makes room only by
    /// evicting a guest (permission role 0) entry, the one with the oldest `last_activity`;
    /// admins, read-only and read-write entries are never evicted. `None` when the table is full
    /// of non-guests (the login is refused) or `N` is 0. A known client is returned as is.
    pub fn put_guest_client(&mut self, id: &Identity) -> Option<&mut ClientInfo> {
        if let Some(i) = self.clients.iter().position(|c| c.id == *id) {
            return Some(&mut self.clients[i]);
        }
        let fresh = ClientInfo {
            id: *id,
            permissions: PERM_ACL_GUEST,
            ..ClientInfo::default()
        };
        if !self.clients.is_full() {
            self.clients.push(fresh).ok()?;
            return self.clients.last_mut();
        }
        let oldest = self
            .clients
            .iter()
            .enumerate()
            .filter(|(_, c)| c.permissions & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST)
            .min_by_key(|(_, c)| c.last_activity)
            .map(|(i, _)| i)?;
        let slot = &mut self.clients[oldest];
        *slot = fresh;
        Some(slot)
    }

    /// Sets a client's role (`applyPermissions`).
    ///
    /// Role guest removes the client found by `pubkey` (a prefix is enough); false if absent.
    /// Any other role needs the full 32-byte key (extra bytes are ignored): the client is added
    /// if new, given `perms`, and its shared secret computed. False if the key is short or not a
    /// valid curve point.
    pub fn apply_permissions(&mut self, self_id: &LocalIdentity, pubkey: &[u8], perms: u8) -> bool {
        if perms & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST {
            let Some(i) = self.position(pubkey) else {
                return false;
            };
            self.clients.remove(i);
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
            c.last_reply_hash = 800;
        }
        acl.get_by_idx_mut(2).expect("c").last_reply_hash = 9;
        let mut buf = [0u8; ACL_MARKS_FILE_MAX];
        let n = acl.save_marks(&mut buf, b"role", |_| true).expect("save");
        assert_eq!(&buf[..4], b"EMM1");
        assert_eq!(n, 6 + 4 + 2 * ACL_MARKS_RECORD_SIZE + 4); // idx 1 has no mark
        let mut acl2 = ClientAcl::<4>::new();
        for n in [1u8, 3] {
            assert!(acl2.apply_permissions(&me, &peer(n).pub_key, PERM_ACL_ADMIN));
        }
        acl2.get_by_idx_mut(0).expect("c").last_blank_timestamp = 5_000; // newer: kept
        assert_eq!(acl2.load_marks(&buf[..n]), Some(&b"role"[..]));
        let c = acl2.get_client(&peer(1).pub_key).expect("c");
        assert_eq!(
            (
                c.last_req_timestamp,
                c.last_blank_timestamp,
                c.last_reply_hash
            ),
            (600, 5_000, 800)
        );
        assert_eq!(
            acl2.get_client(&peer(3).pub_key)
                .expect("c")
                .last_reply_hash,
            9
        );
        // Damage, a short file, a trailer over the limit and a small buffer.
        let mut bad = buf[..n].to_vec();
        bad[12] ^= 1;
        assert_eq!(acl2.load_marks(&bad), None);
        assert_eq!(acl2.load_marks(&buf[..3]), None);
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
