//! `ContactInfo` (upstream `helpers/ContactInfo.h`) and its 152-byte `contacts3` record.

use crate::consts::{MAX_PATH_SIZE, PUB_KEY_SIZE};
use crate::identity::{Identity, LocalIdentity, SharedSecret};
use crate::packet::Packet;
use crate::txt::c_str;

use crate::advert::ADV_TYPE_NONE;

/// `out_path_len` of a contact with no known path (`OUT_PATH_UNKNOWN`).
pub const OUT_PATH_UNKNOWN: u8 = 0xFF;
/// `out_path_len` of an offline-queue entry this device sent (ZephCore `OUT_PATH_SENT`). Never
/// a real path length.
pub const OUT_PATH_SENT: u8 = 0xFE;

/// Size of one contact in the `contacts3` file (ZephCore `ZephyrDataStore.cpp`
/// `CONTACT_DATA_SZ`, Arduino-compatible).
pub const CONTACT_RECORD_SIZE: usize = 152;

/// Flag bit: favourite (never evicted).
pub const CONTACT_FLAG_FAV: u8 = 0x01;
/// Flag bit: may read telemetry base values.
pub const CONTACT_FLAG_TELEM_BASE: u8 = 0x02;
/// Flag bit: may read telemetry location.
pub const CONTACT_FLAG_TELEM_LOC: u8 = 0x04;
/// Flag bit: may read telemetry environment values.
pub const CONTACT_FLAG_TELEM_ENV: u8 = 0x08;
/// Flag bit: may run remote CLI commands.
pub const CONTACT_FLAG_REMOTE_CLI: u8 = 0x10;

/// A known node. Field order and meaning follow upstream; the ECDH secret with the contact is
/// cached privately and is never part of the record.
#[derive(Clone, Debug)]
pub struct ContactInfo {
    /// Public key.
    pub id: Identity,
    /// Node name, NUL-terminated within 32 bytes.
    pub name: [u8; 32],
    /// One of the `ADV_TYPE_*` values; [`ADV_TYPE_NONE`] marks a transient (anonymous) slot.
    pub adv_type: u8,
    /// `CONTACT_FLAG_*` bits.
    pub flags: u8,
    /// Encoded path length of `out_path`, or [`OUT_PATH_UNKNOWN`].
    pub out_path_len: u8,
    /// Path to this node; valid up to the byte length `out_path_len` encodes.
    pub out_path: [u8; MAX_PATH_SIZE],
    /// Timestamp of the last advert, by THEIR clock.
    pub last_advert_timestamp: u32,
    /// Last time we heard from them, by OUR clock.
    pub lastmod: u32,
    /// Latitude in micro-degrees.
    pub gps_lat: i32,
    /// Longitude in micro-degrees.
    pub gps_lon: i32,
    /// Room-server sync cursor.
    pub sync_since: u32,
    secret: Option<SharedSecret>,
}

impl Default for ContactInfo {
    /// All zero, as C `ContactInfo{}`: an empty slot with `out_path_len` 0.
    fn default() -> Self {
        Self {
            id: Identity::default(),
            name: [0; 32],
            adv_type: ADV_TYPE_NONE,
            flags: 0,
            out_path_len: 0,
            out_path: [0; MAX_PATH_SIZE],
            last_advert_timestamp: 0,
            lastmod: 0,
            gps_lat: 0,
            gps_lon: 0,
            sync_since: 0,
            secret: None,
        }
    }
}

/// Compares everything but the cached secret.
impl PartialEq for ContactInfo {
    fn eq(&self, o: &Self) -> bool {
        self.id == o.id
            && self.name == o.name
            && self.adv_type == o.adv_type
            && self.flags == o.flags
            && self.out_path_len == o.out_path_len
            && self.out_path == o.out_path
            && self.last_advert_timestamp == o.last_advert_timestamp
            && self.lastmod == o.lastmod
            && self.gps_lat == o.gps_lat
            && self.gps_lon == o.gps_lon
            && self.sync_since == o.sync_since
    }
}

impl Eq for ContactInfo {}

impl ContactInfo {
    /// A contact with this key and no other data.
    pub fn new(id: Identity) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    /// The ECDH secret shared with this contact, computed on first use (`getSharedSecret`).
    ///
    /// `None` if the key is not a usable curve point; nothing is cached then.
    pub fn shared_secret(&mut self, self_id: &LocalIdentity) -> Option<&SharedSecret> {
        if self.secret.is_none() {
            self.secret = self_id.shared_secret(&self.id.pub_key);
        }
        self.secret.as_ref()
    }

    /// The secret shared with this contact if it was already computed, without computing it
    /// (no X25519 runs).
    pub fn cached_shared_secret(&self) -> Option<&SharedSecret> {
        self.secret.as_ref()
    }

    /// Forgets the cached secret (`shared_secret_valid = false`), e.g. after the identity changed.
    pub fn clear_shared_secret(&mut self) {
        self.secret = None;
    }

    /// A copy without the cached secret, for handing to callbacks.
    ///
    /// The fields are copied one by one rather than through `clone()`, so the secret is never
    /// copied (and then wiped on drop). That also lets the compiler drop a snapshot nobody reads.
    pub(crate) fn snapshot(&self) -> Self {
        Self {
            id: self.id,
            name: self.name,
            adv_type: self.adv_type,
            flags: self.flags,
            out_path_len: self.out_path_len,
            out_path: self.out_path,
            last_advert_timestamp: self.last_advert_timestamp,
            lastmod: self.lastmod,
            gps_lat: self.gps_lat,
            gps_lon: self.gps_lon,
            sync_since: self.sync_since,
            secret: None,
        }
    }

    /// Whether the favourite flag is set (`isFav`).
    pub const fn is_fav(&self) -> bool {
        self.flags & CONTACT_FLAG_FAV != 0
    }
    /// `isTelemBaseAllowed`.
    pub const fn is_telem_base_allowed(&self) -> bool {
        self.flags & CONTACT_FLAG_TELEM_BASE != 0
    }
    /// `isTelemLocAllowed`.
    pub const fn is_telem_loc_allowed(&self) -> bool {
        self.flags & CONTACT_FLAG_TELEM_LOC != 0
    }
    /// `isTelemEnvAllowed`.
    pub const fn is_telem_env_allowed(&self) -> bool {
        self.flags & CONTACT_FLAG_TELEM_ENV != 0
    }
    /// `isRemoteCLIAllowed`.
    pub const fn is_remote_cli_allowed(&self) -> bool {
        self.flags & CONTACT_FLAG_REMOTE_CLI != 0
    }

    /// Whether the key is all zero: an unconfigured slot (ZephCore `isEmptySlot`).
    pub fn is_empty_slot(&self) -> bool {
        self.id.pub_key.iter().all(|&b| b == 0)
    }

    /// Whether a path to this contact is known.
    pub const fn has_out_path(&self) -> bool {
        self.out_path_len != OUT_PATH_UNKNOWN
    }

    /// Forgets the path, so the next send floods (`resetPathTo`).
    pub fn reset_path(&mut self) {
        self.out_path_len = OUT_PATH_UNKNOWN;
    }

    /// The name up to its NUL.
    pub fn name_bytes(&self) -> &[u8] {
        c_str(&self.name)
    }

    /// The name as text, if it is valid UTF-8.
    pub fn name_str(&self) -> Option<&str> {
        core::str::from_utf8(self.name_bytes()).ok()
    }

    /// Stores a received path as the out path (`Packet::copyPath`); false and no change if
    /// `path_len` is not a valid encoding or `path` is shorter than it says.
    pub(crate) fn set_out_path(&mut self, path: &[u8], path_len: u8) -> bool {
        if !Packet::is_valid_path_len(path_len) {
            return false;
        }
        let bl = usize::from(path_len & crate::consts::PATH_COUNT_MASK)
            * (usize::from(path_len >> crate::consts::PATH_SIZE_SHIFT) + 1);
        let Some(src) = path.get(..bl) else {
            return false;
        };
        self.out_path[..bl].copy_from_slice(src);
        self.out_path_len = path_len;
        true
    }

    /// Packs the `contacts3` record (ZephCore `contact_to_record`):
    /// `pub(32) name(32) type flags 0 sync_since(4) out_path_len last_advert(4) out_path(64)
    /// lastmod(4) lat(4) lon(4)`, all multi-byte fields little-endian.
    pub fn to_record(&self) -> [u8; CONTACT_RECORD_SIZE] {
        let mut r = [0u8; CONTACT_RECORD_SIZE];
        r[0..32].copy_from_slice(&self.id.pub_key);
        r[32..64].copy_from_slice(&self.name);
        r[64] = self.adv_type;
        r[65] = self.flags;
        // r[66] is unused upstream and stays 0.
        r[67..71].copy_from_slice(&self.sync_since.to_le_bytes());
        r[71] = self.out_path_len;
        r[72..76].copy_from_slice(&self.last_advert_timestamp.to_le_bytes());
        r[76..140].copy_from_slice(&self.out_path);
        r[140..144].copy_from_slice(&self.lastmod.to_le_bytes());
        r[144..148].copy_from_slice(&self.gps_lat.to_le_bytes());
        r[148..152].copy_from_slice(&self.gps_lon.to_le_bytes());
        r
    }

    /// Unpacks a `contacts3` record (ZephCore `record_to_contact`). The cached secret starts
    /// empty. Unlike upstream, a name without a NUL is cut to 31 bytes, so the name is always a
    /// valid C string.
    pub fn from_record(r: &[u8; CONTACT_RECORD_SIZE]) -> Self {
        let u32_at = |i: usize| u32::from_le_bytes([r[i], r[i + 1], r[i + 2], r[i + 3]]);
        let mut pub_key = [0u8; PUB_KEY_SIZE];
        pub_key.copy_from_slice(&r[0..32]);
        let mut name = [0u8; 32];
        name.copy_from_slice(&r[32..64]);
        name[31] = 0;
        let mut out_path = [0u8; MAX_PATH_SIZE];
        out_path.copy_from_slice(&r[76..140]);
        Self {
            id: Identity::new(pub_key),
            name,
            adv_type: r[64],
            flags: r[65],
            out_path_len: r[71],
            out_path,
            last_advert_timestamp: u32_at(72),
            lastmod: u32_at(140),
            gps_lat: u32_at(144) as i32,
            gps_lon: u32_at(148) as i32,
            sync_since: u32_at(67),
            secret: None,
        }
    }

    /// As [`from_record`](Self::from_record), for a slice; `None` unless it is exactly
    /// [`CONTACT_RECORD_SIZE`] bytes.
    pub fn from_record_slice(r: &[u8]) -> Option<Self> {
        Some(Self::from_record(r.try_into().ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ContactInfo {
        let mut c = ContactInfo::default();
        for (i, b) in c.id.pub_key.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        c.name[..5].copy_from_slice(b"alice");
        c.adv_type = 2;
        c.flags = 0x11;
        c.out_path_len = 3;
        for (i, b) in c.out_path.iter_mut().enumerate() {
            *b = 0xA0 ^ i as u8;
        }
        c.last_advert_timestamp = 0x0102_0304;
        c.lastmod = 0x1112_1314;
        c.gps_lat = -33_868_820;
        c.gps_lon = 151_209_290;
        c.sync_since = 0x2122_2324;
        c
    }

    #[test]
    fn record_layout_is_contacts3() {
        let r = sample().to_record();
        assert_eq!(r.len(), 152);
        assert_eq!(&r[..4], &[1, 2, 3, 4]);
        assert_eq!(&r[32..37], b"alice");
        assert_eq!(&r[64..67], &[2, 0x11, 0]);
        assert_eq!(&r[67..71], &[0x24, 0x23, 0x22, 0x21]);
        assert_eq!(r[71], 3);
        assert_eq!(&r[72..76], &[4, 3, 2, 1]);
        assert_eq!(r[76], 0xA0);
        assert_eq!(r[139], 0xA0 ^ 63);
        assert_eq!(&r[140..144], &[0x14, 0x13, 0x12, 0x11]);
        assert_eq!(&r[144..148], &(-33_868_820i32).to_le_bytes());
        assert_eq!(&r[148..152], &151_209_290i32.to_le_bytes());
    }

    #[test]
    fn record_round_trip() {
        let c = sample();
        assert_eq!(ContactInfo::from_record(&c.to_record()), c);
        assert_eq!(ContactInfo::from_record_slice(&c.to_record()), Some(c));
    }

    #[test]
    fn record_slice_length_is_checked() {
        assert!(ContactInfo::from_record_slice(&[0; 151]).is_none());
        assert!(ContactInfo::from_record_slice(&[0; 153]).is_none());
        assert!(ContactInfo::from_record_slice(&[]).is_none());
    }

    #[test]
    fn unterminated_name_is_cut() {
        let mut r = sample().to_record();
        r[32..64].fill(b'x');
        let c = ContactInfo::from_record(&r);
        assert_eq!(c.name_bytes().len(), 31);
        assert_eq!(c.name[31], 0);
    }

    #[test]
    fn unused_byte_ignored_and_written_zero() {
        let mut r = sample().to_record();
        r[66] = 0x77;
        assert_eq!(ContactInfo::from_record(&r).to_record()[66], 0);
    }

    #[test]
    fn secret_is_cached_and_never_in_record_or_debug() {
        let me = LocalIdentity::from_seed(&[1; 32]);
        let peer = LocalIdentity::from_seed(&[2; 32]);
        let mut c = ContactInfo::new(*peer.identity());
        assert!(c.cached_shared_secret().is_none(), "nothing computed yet");
        let s1 = *c.shared_secret(&me).unwrap().as_bytes();
        assert_eq!(c.cached_shared_secret().map(|s| *s.as_bytes()), Some(s1));
        assert_eq!(
            s1,
            *peer
                .shared_secret(&me.identity().pub_key)
                .unwrap()
                .as_bytes()
        );
        assert!(c.secret.is_some());
        assert!(!c.to_record().windows(32).any(|w| w == s1));
        assert!(std::format!("{c:?}").contains("redacted"));
        assert!(c.snapshot().secret.is_none());
        c.clear_shared_secret();
        assert!(c.secret.is_none());
        assert!(c.cached_shared_secret().is_none());
    }

    #[test]
    fn invalid_key_has_no_secret() {
        let me = LocalIdentity::from_seed(&[1; 32]);
        let mut c = ContactInfo::default(); // all-zero key
        assert!(c.is_empty_slot());
        assert!(c.shared_secret(&me).is_none());
    }

    #[test]
    fn path_helpers() {
        let mut c = ContactInfo::default();
        assert!(c.set_out_path(&[1, 2, 3], 3));
        assert_eq!((c.out_path_len, &c.out_path[..3]), (3, &[1u8, 2, 3][..]));
        // 2-byte hashes, 2 hops = 4 bytes
        assert!(c.set_out_path(&[9, 8, 7, 6], 0x42));
        assert_eq!(&c.out_path[..4], &[9, 8, 7, 6]);
        // invalid encodings and short slices leave the contact alone
        assert!(!c.set_out_path(&[1; 64], 0xC1));
        assert!(!c.set_out_path(&[1; 2], 3));
        assert!(!c.set_out_path(&[], OUT_PATH_UNKNOWN));
        assert_eq!(c.out_path_len, 0x42);
        c.reset_path();
        assert!(!c.has_out_path());
    }

    #[test]
    fn flag_accessors() {
        let mut c = ContactInfo::default();
        assert!(!c.is_fav() && !c.is_remote_cli_allowed());
        c.flags = 0x1F;
        assert!(c.is_fav() && c.is_telem_base_allowed() && c.is_telem_loc_allowed());
        assert!(c.is_telem_env_allowed() && c.is_remote_cli_allowed());
    }
}
