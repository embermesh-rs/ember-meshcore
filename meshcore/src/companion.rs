//! Companion-protocol opcodes, response/push codes and fixed-layout frames
//! (`examples/companion_radio/MyMesh.cpp:9-142`, frame writers in `MyMesh.cpp`).
//!
//! Pure data and byte layout: every multi-byte field is little-endian, and nothing here decides
//! what to send or when. Frames are carried by [`crate::frame`] (serial) or one per BLE write.
//!
//! Each frame struct has `encode(&self, out) -> Option<usize>` (bytes written, `None` if `out` is
//! too small or the frame would exceed [`MAX_FRAME_SIZE`]) and `decode(frame) -> Option<Self>`
//! (`None` if the code byte is wrong or the frame is shorter than the fixed layout; trailing
//! bytes are ignored). Decoders never panic.

pub use crate::consts::MAX_FRAME_SIZE;
use crate::consts::{MAX_PATH_SIZE, PUB_KEY_SIZE};
use crate::packet::Packet;

// ---- command opcodes (host to node) -----------------------------------------------------------

/// `CMD_APP_START`.
pub const CMD_APP_START: u8 = 1;
/// `CMD_SEND_TXT_MSG`.
pub const CMD_SEND_TXT_MSG: u8 = 2;
/// `CMD_SEND_CHANNEL_TXT_MSG`.
pub const CMD_SEND_CHANNEL_TXT_MSG: u8 = 3;
/// `CMD_GET_CONTACTS` (optional `since` u32).
pub const CMD_GET_CONTACTS: u8 = 4;
/// `CMD_GET_DEVICE_TIME`.
pub const CMD_GET_DEVICE_TIME: u8 = 5;
/// `CMD_SET_DEVICE_TIME`.
pub const CMD_SET_DEVICE_TIME: u8 = 6;
/// `CMD_SEND_SELF_ADVERT`.
pub const CMD_SEND_SELF_ADVERT: u8 = 7;
/// `CMD_SET_ADVERT_NAME`.
pub const CMD_SET_ADVERT_NAME: u8 = 8;
/// `CMD_ADD_UPDATE_CONTACT`.
pub const CMD_ADD_UPDATE_CONTACT: u8 = 9;
/// `CMD_SYNC_NEXT_MESSAGE`.
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 10;
/// `CMD_SET_RADIO_PARAMS`.
pub const CMD_SET_RADIO_PARAMS: u8 = 11;
/// `CMD_SET_RADIO_TX_POWER`.
pub const CMD_SET_RADIO_TX_POWER: u8 = 12;
/// `CMD_RESET_PATH`.
pub const CMD_RESET_PATH: u8 = 13;
/// `CMD_SET_ADVERT_LATLON`.
pub const CMD_SET_ADVERT_LATLON: u8 = 14;
/// `CMD_REMOVE_CONTACT`.
pub const CMD_REMOVE_CONTACT: u8 = 15;
/// `CMD_SHARE_CONTACT`.
pub const CMD_SHARE_CONTACT: u8 = 16;
/// `CMD_EXPORT_CONTACT`.
pub const CMD_EXPORT_CONTACT: u8 = 17;
/// `CMD_IMPORT_CONTACT`.
pub const CMD_IMPORT_CONTACT: u8 = 18;
/// `CMD_REBOOT`.
pub const CMD_REBOOT: u8 = 19;
/// `CMD_GET_BATT_AND_STORAGE`.
pub const CMD_GET_BATT_AND_STORAGE: u8 = 20;
/// `CMD_SET_TUNING_PARAMS`.
pub const CMD_SET_TUNING_PARAMS: u8 = 21;
/// `CMD_DEVICE_QUERY`.
pub const CMD_DEVICE_QUERY: u8 = 22;
/// `CMD_EXPORT_PRIVATE_KEY`.
pub const CMD_EXPORT_PRIVATE_KEY: u8 = 23;
/// `CMD_IMPORT_PRIVATE_KEY`.
pub const CMD_IMPORT_PRIVATE_KEY: u8 = 24;
/// `CMD_SEND_RAW_DATA`.
pub const CMD_SEND_RAW_DATA: u8 = 25;
/// `CMD_SEND_LOGIN`.
pub const CMD_SEND_LOGIN: u8 = 26;
/// `CMD_SEND_STATUS_REQ`.
pub const CMD_SEND_STATUS_REQ: u8 = 27;
/// `CMD_HAS_CONNECTION`.
pub const CMD_HAS_CONNECTION: u8 = 28;
/// `CMD_LOGOUT`.
pub const CMD_LOGOUT: u8 = 29;
/// `CMD_GET_CONTACT_BY_KEY`.
pub const CMD_GET_CONTACT_BY_KEY: u8 = 30;
/// `CMD_GET_CHANNEL`.
pub const CMD_GET_CHANNEL: u8 = 31;
/// `CMD_SET_CHANNEL`.
pub const CMD_SET_CHANNEL: u8 = 32;
/// `CMD_SIGN_START`.
pub const CMD_SIGN_START: u8 = 33;
/// `CMD_SIGN_DATA`.
pub const CMD_SIGN_DATA: u8 = 34;
/// `CMD_SIGN_FINISH`.
pub const CMD_SIGN_FINISH: u8 = 35;
/// `CMD_SEND_TRACE_PATH`.
pub const CMD_SEND_TRACE_PATH: u8 = 36;
/// `CMD_SET_DEVICE_PIN`.
pub const CMD_SET_DEVICE_PIN: u8 = 37;
/// `CMD_SET_OTHER_PARAMS`.
pub const CMD_SET_OTHER_PARAMS: u8 = 38;
/// `CMD_SEND_TELEMETRY_REQ`.
pub const CMD_SEND_TELEMETRY_REQ: u8 = 39;
/// `CMD_GET_CUSTOM_VARS`.
pub const CMD_GET_CUSTOM_VARS: u8 = 40;
/// `CMD_SET_CUSTOM_VAR`.
pub const CMD_SET_CUSTOM_VAR: u8 = 41;
/// `CMD_GET_ADVERT_PATH`.
pub const CMD_GET_ADVERT_PATH: u8 = 42;
/// `CMD_GET_TUNING_PARAMS`.
pub const CMD_GET_TUNING_PARAMS: u8 = 43;
/// `CMD_SEND_BINARY_REQ`.
pub const CMD_SEND_BINARY_REQ: u8 = 50;
/// `CMD_FACTORY_RESET`.
pub const CMD_FACTORY_RESET: u8 = 51;
/// `CMD_SEND_PATH_DISCOVERY_REQ`.
pub const CMD_SEND_PATH_DISCOVERY_REQ: u8 = 52;
/// `CMD_SET_FLOOD_SCOPE_KEY` (v8+).
pub const CMD_SET_FLOOD_SCOPE_KEY: u8 = 54;
/// `CMD_SEND_CONTROL_DATA` (v8+).
pub const CMD_SEND_CONTROL_DATA: u8 = 55;
/// `CMD_GET_STATS` (v8+; second byte is the stats type).
pub const CMD_GET_STATS: u8 = 56;
/// `CMD_SEND_ANON_REQ`.
pub const CMD_SEND_ANON_REQ: u8 = 57;
/// `CMD_SET_AUTOADD_CONFIG`.
pub const CMD_SET_AUTOADD_CONFIG: u8 = 58;
/// `CMD_GET_AUTOADD_CONFIG`.
pub const CMD_GET_AUTOADD_CONFIG: u8 = 59;
/// `CMD_GET_ALLOWED_REPEAT_FREQ`.
pub const CMD_GET_ALLOWED_REPEAT_FREQ: u8 = 60;
/// `CMD_SET_PATH_HASH_MODE`.
pub const CMD_SET_PATH_HASH_MODE: u8 = 61;
/// `CMD_SEND_CHANNEL_DATA`.
pub const CMD_SEND_CHANNEL_DATA: u8 = 62;
/// `CMD_SET_DEFAULT_FLOOD_SCOPE`.
pub const CMD_SET_DEFAULT_FLOOD_SCOPE: u8 = 63;
/// `CMD_GET_DEFAULT_FLOOD_SCOPE`.
pub const CMD_GET_DEFAULT_FLOOD_SCOPE: u8 = 64;
/// `CMD_SEND_RAW_PACKET`.
pub const CMD_SEND_RAW_PACKET: u8 = 65;
/// `CMD_RUN_CLI_COMMAND` (v14+).
pub const CMD_RUN_CLI_COMMAND: u8 = 66;

// ---- stats types -------------------------------------------------------------------------------

/// `STATS_TYPE_CORE`.
pub const STATS_TYPE_CORE: u8 = 0;
/// `STATS_TYPE_RADIO`.
pub const STATS_TYPE_RADIO: u8 = 1;
/// `STATS_TYPE_PACKETS`.
pub const STATS_TYPE_PACKETS: u8 = 2;

// ---- response codes (node to host, direct replies) ---------------------------------------------

/// `RESP_CODE_OK`.
pub const RESP_CODE_OK: u8 = 0;
/// `RESP_CODE_ERR`.
pub const RESP_CODE_ERR: u8 = 1;
/// `RESP_CODE_CONTACTS_START`.
pub const RESP_CODE_CONTACTS_START: u8 = 2;
/// `RESP_CODE_CONTACT`.
pub const RESP_CODE_CONTACT: u8 = 3;
/// `RESP_CODE_END_OF_CONTACTS`.
pub const RESP_CODE_END_OF_CONTACTS: u8 = 4;
/// `RESP_CODE_SELF_INFO`.
pub const RESP_CODE_SELF_INFO: u8 = 5;
/// `RESP_CODE_SENT`.
pub const RESP_CODE_SENT: u8 = 6;
/// `RESP_CODE_CONTACT_MSG_RECV` (app version < 3).
pub const RESP_CODE_CONTACT_MSG_RECV: u8 = 7;
/// `RESP_CODE_CHANNEL_MSG_RECV` (app version < 3).
pub const RESP_CODE_CHANNEL_MSG_RECV: u8 = 8;
/// `RESP_CODE_CURR_TIME`.
pub const RESP_CODE_CURR_TIME: u8 = 9;
/// `RESP_CODE_NO_MORE_MESSAGES`.
pub const RESP_CODE_NO_MORE_MESSAGES: u8 = 10;
/// `RESP_CODE_EXPORT_CONTACT`.
pub const RESP_CODE_EXPORT_CONTACT: u8 = 11;
/// `RESP_CODE_BATT_AND_STORAGE`.
pub const RESP_CODE_BATT_AND_STORAGE: u8 = 12;
/// `RESP_CODE_DEVICE_INFO`.
pub const RESP_CODE_DEVICE_INFO: u8 = 13;
/// `RESP_CODE_PRIVATE_KEY`.
pub const RESP_CODE_PRIVATE_KEY: u8 = 14;
/// `RESP_CODE_DISABLED`.
pub const RESP_CODE_DISABLED: u8 = 15;
/// `RESP_CODE_CONTACT_MSG_RECV_V3`.
pub const RESP_CODE_CONTACT_MSG_RECV_V3: u8 = 16;
/// `RESP_CODE_CHANNEL_MSG_RECV_V3`.
pub const RESP_CODE_CHANNEL_MSG_RECV_V3: u8 = 17;
/// `RESP_CODE_CHANNEL_INFO`.
pub const RESP_CODE_CHANNEL_INFO: u8 = 18;
/// `RESP_CODE_SIGN_START`.
pub const RESP_CODE_SIGN_START: u8 = 19;
/// `RESP_CODE_SIGNATURE`.
pub const RESP_CODE_SIGNATURE: u8 = 20;
/// `RESP_CODE_CUSTOM_VARS`.
pub const RESP_CODE_CUSTOM_VARS: u8 = 21;
/// `RESP_CODE_ADVERT_PATH`.
pub const RESP_CODE_ADVERT_PATH: u8 = 22;
/// `RESP_CODE_TUNING_PARAMS`.
pub const RESP_CODE_TUNING_PARAMS: u8 = 23;
/// `RESP_CODE_STATS` (second byte is the stats type).
pub const RESP_CODE_STATS: u8 = 24;
/// `RESP_CODE_AUTOADD_CONFIG`.
pub const RESP_CODE_AUTOADD_CONFIG: u8 = 25;
/// `RESP_ALLOWED_REPEAT_FREQ`.
pub const RESP_ALLOWED_REPEAT_FREQ: u8 = 26;
/// `RESP_CODE_CHANNEL_DATA_RECV`.
pub const RESP_CODE_CHANNEL_DATA_RECV: u8 = 27;
/// `RESP_CODE_DEFAULT_FLOOD_SCOPE`.
pub const RESP_CODE_DEFAULT_FLOOD_SCOPE: u8 = 28;
/// `RESP_CODE_CLI_REPLY` (v14+).
pub const RESP_CODE_CLI_REPLY: u8 = 29;

// ---- push codes (node to host, unsolicited; high bit set) --------------------------------------

/// `PUSH_CODE_ADVERT`.
pub const PUSH_CODE_ADVERT: u8 = 0x80;
/// `PUSH_CODE_PATH_UPDATED`.
pub const PUSH_CODE_PATH_UPDATED: u8 = 0x81;
/// `PUSH_CODE_SEND_CONFIRMED`.
pub const PUSH_CODE_SEND_CONFIRMED: u8 = 0x82;
/// `PUSH_CODE_MSG_WAITING`.
pub const PUSH_CODE_MSG_WAITING: u8 = 0x83;
/// `PUSH_CODE_RAW_DATA`.
pub const PUSH_CODE_RAW_DATA: u8 = 0x84;
/// `PUSH_CODE_LOGIN_SUCCESS`.
pub const PUSH_CODE_LOGIN_SUCCESS: u8 = 0x85;
/// `PUSH_CODE_LOGIN_FAIL`.
pub const PUSH_CODE_LOGIN_FAIL: u8 = 0x86;
/// `PUSH_CODE_STATUS_RESPONSE`.
pub const PUSH_CODE_STATUS_RESPONSE: u8 = 0x87;
/// `PUSH_CODE_LOG_RX_DATA`.
pub const PUSH_CODE_LOG_RX_DATA: u8 = 0x88;
/// `PUSH_CODE_TRACE_DATA`.
pub const PUSH_CODE_TRACE_DATA: u8 = 0x89;
/// `PUSH_CODE_NEW_ADVERT`.
pub const PUSH_CODE_NEW_ADVERT: u8 = 0x8A;
/// `PUSH_CODE_TELEMETRY_RESPONSE`.
pub const PUSH_CODE_TELEMETRY_RESPONSE: u8 = 0x8B;
/// `PUSH_CODE_BINARY_RESPONSE`.
pub const PUSH_CODE_BINARY_RESPONSE: u8 = 0x8C;
/// `PUSH_CODE_PATH_DISCOVERY_RESPONSE`.
pub const PUSH_CODE_PATH_DISCOVERY_RESPONSE: u8 = 0x8D;
/// `PUSH_CODE_CONTROL_DATA` (v8+).
pub const PUSH_CODE_CONTROL_DATA: u8 = 0x8E;
/// `PUSH_CODE_CONTACT_DELETED`.
pub const PUSH_CODE_CONTACT_DELETED: u8 = 0x8F;
/// `PUSH_CODE_CONTACTS_FULL`.
pub const PUSH_CODE_CONTACTS_FULL: u8 = 0x90;

// ---- error codes (payload of `RESP_CODE_ERR`) --------------------------------------------------

/// `ERR_CODE_UNSUPPORTED_CMD`.
pub const ERR_CODE_UNSUPPORTED_CMD: u8 = 1;
/// `ERR_CODE_NOT_FOUND`.
pub const ERR_CODE_NOT_FOUND: u8 = 2;
/// `ERR_CODE_TABLE_FULL`.
pub const ERR_CODE_TABLE_FULL: u8 = 3;
/// `ERR_CODE_BAD_STATE`.
pub const ERR_CODE_BAD_STATE: u8 = 4;
/// `ERR_CODE_FILE_IO_ERROR`.
pub const ERR_CODE_FILE_IO_ERROR: u8 = 5;
/// `ERR_CODE_ILLEGAL_ARG`.
pub const ERR_CODE_ILLEGAL_ARG: u8 = 6;

// ---- auto-add bitmask --------------------------------------------------------------------------

/// Overwrite the oldest non-favourite contact when the table is full.
pub const AUTO_ADD_OVERWRITE_OLDEST: u8 = 1 << 0;
/// Auto-add chat contacts.
pub const AUTO_ADD_CHAT: u8 = 1 << 1;
/// Auto-add repeaters.
pub const AUTO_ADD_REPEATER: u8 = 1 << 2;
/// Auto-add room servers.
pub const AUTO_ADD_ROOM_SERVER: u8 = 1 << 3;
/// Auto-add sensors.
pub const AUTO_ADD_SENSOR: u8 = 1 << 4;

/// Largest channel-data payload (`MAX_CHANNEL_DATA_LENGTH`).
pub const MAX_CHANNEL_DATA_LENGTH: usize = MAX_FRAME_SIZE - 9;
/// Path-length byte used for direct-routed messages.
pub const PATH_LEN_DIRECT: u8 = 0xFF;

/// Longest contact/channel name field and node name (`strzcpy` size).
pub const NAME_FIELD_SIZE: usize = 32;
/// Channel secret bytes carried in the channel frames (128-bit only).
pub const CHANNEL_SECRET_SIZE: usize = 16;

// ---- byte helpers ------------------------------------------------------------------------------

/// Copies `src` up to its first NUL into a zero-padded `[u8; N]`, always leaving the last byte
/// NUL (`StrHelper::strzcpy`).
pub fn strzcpy<const N: usize>(src: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let text = src.split(|&b| b == 0).next().unwrap_or_default();
    let n = text.len().min(N.saturating_sub(1));
    out[..n].copy_from_slice(&text[..n]);
    out
}

struct Put<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Put<'_> {
    fn bytes(&mut self, b: &[u8]) -> Option<()> {
        let end = self.at.checked_add(b.len())?;
        if end > MAX_FRAME_SIZE {
            return None;
        }
        self.out.get_mut(self.at..end)?.copy_from_slice(b);
        self.at = end;
        Some(())
    }
    fn u8(&mut self, v: u8) -> Option<()> {
        self.bytes(&[v])
    }
    fn u16(&mut self, v: u16) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    fn u32(&mut self, v: u32) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    fn i32(&mut self, v: i32) -> Option<()> {
        self.bytes(&v.to_le_bytes())
    }
    fn done(self) -> Option<usize> {
        Some(self.at)
    }
}

struct Get<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Get<'a> {
    fn new(buf: &'a [u8], code: u8) -> Option<Self> {
        (buf.first() == Some(&code)).then_some(Self { buf, at: 1 })
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.buf.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.array()?))
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.array()?))
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.at..).unwrap_or_default();
        self.at = self.buf.len();
        s
    }
}

// ---- simple replies ----------------------------------------------------------------------------

/// Encodes `RESP_CODE_OK` (1 byte).
pub fn encode_ok(out: &mut [u8]) -> Option<usize> {
    let mut p = Put { out, at: 0 };
    p.u8(RESP_CODE_OK)?;
    p.done()
}

/// Encodes `RESP_CODE_DISABLED` (1 byte).
pub fn encode_disabled(out: &mut [u8]) -> Option<usize> {
    let mut p = Put { out, at: 0 };
    p.u8(RESP_CODE_DISABLED)?;
    p.done()
}

/// Encodes `RESP_CODE_ERR` with an `ERR_CODE_*` (2 bytes).
pub fn encode_err(err_code: u8, out: &mut [u8]) -> Option<usize> {
    let mut p = Put { out, at: 0 };
    p.u8(RESP_CODE_ERR)?;
    p.u8(err_code)?;
    p.done()
}

/// A frame that is a code byte followed by a public key: `PUSH_CODE_ADVERT`,
/// `PUSH_CODE_PATH_UPDATED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PubKeyFrame {
    /// Code byte.
    pub code: u8,
    /// Contact public key.
    pub pub_key: [u8; PUB_KEY_SIZE],
}

impl PubKeyFrame {
    /// Encoded size.
    pub const LEN: usize = 1 + PUB_KEY_SIZE;

    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(self.code)?;
        p.bytes(&self.pub_key)?;
        p.done()
    }

    /// Decodes a frame whose code is `code`.
    pub fn decode(code: u8, frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, code)?;
        Some(Self {
            code,
            pub_key: g.array()?,
        })
    }
}

// ---- contact -----------------------------------------------------------------------------------

/// Contact record: `RESP_CODE_CONTACT`, `PUSH_CODE_NEW_ADVERT` and `CMD_ADD_UPDATE_CONTACT` all
/// share this layout (`writeContactRespFrame` / `updateContactFromFrame`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactFrame {
    /// Code byte (the opcode or response/push code the frame carries).
    pub code: u8,
    /// Public key.
    pub pub_key: [u8; PUB_KEY_SIZE],
    /// Advert type.
    pub adv_type: u8,
    /// Contact flags.
    pub flags: u8,
    /// Outbound path length byte.
    pub out_path_len: u8,
    /// Outbound path bytes.
    pub out_path: [u8; MAX_PATH_SIZE],
    /// Name, NUL padded (see [`strzcpy`]).
    pub name: [u8; NAME_FIELD_SIZE],
    /// Timestamp of the last advert.
    pub last_advert_timestamp: u32,
    /// Latitude, micro-degrees.
    pub gps_lat: i32,
    /// Longitude, micro-degrees.
    pub gps_lon: i32,
    /// Last-modified timestamp.
    pub lastmod: u32,
}

impl ContactFrame {
    /// Full encoded size.
    pub const LEN: usize = 1 + PUB_KEY_SIZE + 3 + MAX_PATH_SIZE + NAME_FIELD_SIZE + 4 * 4;
    /// Shortest frame [`decode_update`](Self::decode_update) accepts (no GPS, no lastmod).
    pub const MIN_LEN: usize = 1 + PUB_KEY_SIZE + 3 + MAX_PATH_SIZE + NAME_FIELD_SIZE + 4;

    /// Encodes the full 148-byte frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(self.code)?;
        p.bytes(&self.pub_key)?;
        p.u8(self.adv_type)?;
        p.u8(self.flags)?;
        p.u8(self.out_path_len)?;
        p.bytes(&self.out_path)?;
        p.bytes(&self.name)?;
        p.u32(self.last_advert_timestamp)?;
        p.i32(self.gps_lat)?;
        p.i32(self.gps_lon)?;
        p.u32(self.lastmod)?;
        p.done()
    }

    /// Decodes like upstream `updateContactFromFrame`: GPS (8 bytes) and `lastmod` (4 bytes) are
    /// optional, and when absent take the supplied defaults (the existing contact's values, or
    /// the fallback time). The code byte is returned as-is, not checked.
    ///
    /// Upstream only requires 36 bytes from the caller and reads the rest from a stale buffer;
    /// this returns `None` below [`MIN_LEN`](Self::MIN_LEN) instead.
    pub fn decode_update(
        frame: &[u8],
        default_lat: i32,
        default_lon: i32,
        default_lastmod: u32,
    ) -> Option<Self> {
        let code = *frame.first()?;
        let mut g = Get { buf: frame, at: 1 };
        let pub_key = g.array()?;
        let adv_type = g.u8()?;
        let flags = g.u8()?;
        let out_path_len = g.u8()?;
        let out_path = g.array()?;
        let name = g.array()?;
        let last_advert_timestamp = g.u32()?;
        let has_gps = frame.len() >= g.at + 8;
        let (gps_lat, gps_lon) = if has_gps {
            (g.i32()?, g.i32()?)
        } else {
            (default_lat, default_lon)
        };
        let lastmod = if has_gps {
            g.u32().unwrap_or(default_lastmod)
        } else {
            default_lastmod
        };
        Some(Self {
            code,
            pub_key,
            adv_type,
            flags,
            out_path_len,
            out_path,
            name,
            last_advert_timestamp,
            gps_lat,
            gps_lon,
            lastmod,
        })
    }
}

// ---- device info / self info -------------------------------------------------------------------

/// `RESP_CODE_DEVICE_INFO` (reply to `CMD_DEVICE_QUERY`), 82 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// `FIRMWARE_VER_CODE`.
    pub firmware_ver_code: u8,
    /// `MAX_CONTACTS / 2`.
    pub max_contacts_div2: u8,
    /// `MAX_GROUP_CHANNELS`.
    pub max_group_channels: u8,
    /// BLE PIN.
    pub ble_pin: u32,
    /// Build date text, NUL padded.
    pub build_date: [u8; 12],
    /// Manufacturer name, NUL padded.
    pub manufacturer: [u8; 40],
    /// Firmware version text, NUL padded.
    pub version: [u8; 20],
    /// Repeat mode enabled (v9+).
    pub repeat_enabled: u8,
    /// Path hash mode (v10+).
    pub path_hash_mode: u8,
}

impl DeviceInfo {
    /// Encoded size.
    pub const LEN: usize = 1 + 3 + 4 + 12 + 40 + 20 + 2;

    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_DEVICE_INFO)?;
        p.u8(self.firmware_ver_code)?;
        p.u8(self.max_contacts_div2)?;
        p.u8(self.max_group_channels)?;
        p.u32(self.ble_pin)?;
        p.bytes(&self.build_date)?;
        p.bytes(&self.manufacturer)?;
        p.bytes(&self.version)?;
        p.u8(self.repeat_enabled)?;
        p.u8(self.path_hash_mode)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_DEVICE_INFO)?;
        Some(Self {
            firmware_ver_code: g.u8()?,
            max_contacts_div2: g.u8()?,
            max_group_channels: g.u8()?,
            ble_pin: g.u32()?,
            build_date: g.array()?,
            manufacturer: g.array()?,
            version: g.array()?,
            repeat_enabled: g.u8()?,
            path_hash_mode: g.u8()?,
        })
    }
}

/// `RESP_CODE_SELF_INFO` (reply to `CMD_APP_START`): 58 fixed bytes plus the node name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfInfo<'a> {
    /// Advert type this node identifies as.
    pub adv_type: u8,
    /// Current TX power, dBm.
    pub tx_power_dbm: u8,
    /// Maximum TX power, dBm.
    pub max_tx_power: u8,
    /// Public key.
    pub pub_key: [u8; PUB_KEY_SIZE],
    /// Latitude, micro-degrees.
    pub lat: i32,
    /// Longitude, micro-degrees.
    pub lon: i32,
    /// Extra ACK count.
    pub multi_acks: u8,
    /// Advert location policy.
    pub advert_loc_policy: u8,
    /// `(env << 4) | (loc << 2) | base` telemetry modes.
    pub telemetry_modes: u8,
    /// Manual-add-contacts flags.
    pub manual_add_contacts: u8,
    /// Frequency, kHz.
    pub freq_khz: u32,
    /// Bandwidth, Hz.
    pub bw_hz: u32,
    /// Spreading factor.
    pub sf: u8,
    /// Coding rate.
    pub cr: u8,
    /// Node name bytes, no terminator.
    pub name: &'a [u8],
}

impl<'a> SelfInfo<'a> {
    /// Encoded size without the name.
    pub const FIXED_LEN: usize = 1 + 3 + PUB_KEY_SIZE + 8 + 4 + 8 + 2;

    /// Encodes the frame; `None` if it would exceed [`MAX_FRAME_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_SELF_INFO)?;
        p.u8(self.adv_type)?;
        p.u8(self.tx_power_dbm)?;
        p.u8(self.max_tx_power)?;
        p.bytes(&self.pub_key)?;
        p.i32(self.lat)?;
        p.i32(self.lon)?;
        p.u8(self.multi_acks)?;
        p.u8(self.advert_loc_policy)?;
        p.u8(self.telemetry_modes)?;
        p.u8(self.manual_add_contacts)?;
        p.u32(self.freq_khz)?;
        p.u32(self.bw_hz)?;
        p.u8(self.sf)?;
        p.u8(self.cr)?;
        p.bytes(self.name)?;
        p.done()
    }

    /// Decodes the frame; the name is the remainder.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_SELF_INFO)?;
        Some(Self {
            adv_type: g.u8()?,
            tx_power_dbm: g.u8()?,
            max_tx_power: g.u8()?,
            pub_key: g.array()?,
            lat: g.i32()?,
            lon: g.i32()?,
            multi_acks: g.u8()?,
            advert_loc_policy: g.u8()?,
            telemetry_modes: g.u8()?,
            manual_add_contacts: g.u8()?,
            freq_khz: g.u32()?,
            bw_hz: g.u32()?,
            sf: g.u8()?,
            cr: g.u8()?,
            name: g.rest(),
        })
    }
}

// ---- small fixed replies -----------------------------------------------------------------------

macro_rules! fixed_frame {
    (
        $(#[$m:meta])* $name:ident, $code:expr, $len:expr,
        { $( $(#[$fm:meta])* $f:ident : $t:ident ),+ $(,)? }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fm])* pub $f: $t, )+
        }
        impl $name {
            /// Encoded size.
            pub const LEN: usize = $len;
            /// Encodes the frame.
            pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
                let mut p = Put { out, at: 0 };
                p.u8($code)?;
                $( fixed_frame!(@put p, self.$f, $t); )+
                p.done()
            }
            /// Decodes the frame.
            pub fn decode(frame: &[u8]) -> Option<Self> {
                let mut g = Get::new(frame, $code)?;
                Some(Self { $( $f: fixed_frame!(@get g, $t), )+ })
            }
        }
    };
    (@put $p:ident, $v:expr, u8) => { $p.u8($v)? };
    (@put $p:ident, $v:expr, u16) => { $p.u16($v)? };
    (@put $p:ident, $v:expr, u32) => { $p.u32($v)? };
    (@put $p:ident, $v:expr, i8) => { $p.u8($v as u8)? };
    (@put $p:ident, $v:expr, i16) => { $p.u16($v as u16)? };
    (@get $g:ident, u8) => { $g.u8()? };
    (@get $g:ident, u16) => { $g.u16()? };
    (@get $g:ident, u32) => { $g.u32()? };
    (@get $g:ident, i8) => { $g.u8()? as i8 };
    (@get $g:ident, i16) => { $g.u16()? as i16 };
}

fixed_frame!(
    /// `RESP_CODE_SENT` (reply to a send command).
    SentFrame, RESP_CODE_SENT, 10,
    {
        /// 1 if sent as flood, 0 if direct.
        is_flood: u8,
        /// Expected ACK / tag, matched by the app against later pushes.
        tag: u32,
        /// Suggested timeout, milliseconds.
        est_timeout_ms: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_CURR_TIME`.
    CurrTime, RESP_CODE_CURR_TIME, 5,
    {
        /// Seconds since the epoch.
        time: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_BATT_AND_STORAGE`.
    BattAndStorage, RESP_CODE_BATT_AND_STORAGE, 11,
    {
        /// Battery, millivolts.
        battery_mv: u16,
        /// Storage used, KiB.
        used_kb: u32,
        /// Storage total, KiB.
        total_kb: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_TUNING_PARAMS`.
    TuningParams, RESP_CODE_TUNING_PARAMS, 9,
    {
        /// RX delay base times 1000.
        rx_delay_base_x1000: u32,
        /// Airtime factor times 1000.
        airtime_factor_x1000: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_AUTOADD_CONFIG`.
    AutoAddConfig, RESP_CODE_AUTOADD_CONFIG, 3,
    {
        /// `AUTO_ADD_*` bitmask.
        config: u8,
        /// Maximum hops (0 = no limit).
        max_hops: u8,
    }
);

fixed_frame!(
    /// `PUSH_CODE_SEND_CONFIRMED`.
    SendConfirmed, PUSH_CODE_SEND_CONFIRMED, 9,
    {
        /// The ACK that was received.
        ack: u32,
        /// Round-trip time, milliseconds.
        trip_time_ms: u32,
    }
);

/// `RESP_CODE_CHANNEL_INFO` (reply to `CMD_GET_CHANNEL`), 50 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelInfo {
    /// Channel index.
    pub idx: u8,
    /// Name, NUL padded.
    pub name: [u8; NAME_FIELD_SIZE],
    /// 128-bit secret.
    pub secret: [u8; CHANNEL_SECRET_SIZE],
}

impl ChannelInfo {
    /// Encoded size.
    pub const LEN: usize = 2 + NAME_FIELD_SIZE + CHANNEL_SECRET_SIZE;

    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_CHANNEL_INFO)?;
        p.u8(self.idx)?;
        p.bytes(&self.name)?;
        p.bytes(&self.secret)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_CHANNEL_INFO)?;
        Some(Self {
            idx: g.u8()?,
            name: g.array()?,
            secret: g.array()?,
        })
    }
}

/// The three `RESP_CODE_STATS` replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stats {
    /// `STATS_TYPE_CORE`, 11 bytes.
    Core {
        /// Battery, millivolts.
        battery_mv: u16,
        /// Uptime, seconds.
        uptime_secs: u32,
        /// Error flags.
        err_flags: u16,
        /// Outbound queue length.
        queue_len: u8,
    },
    /// `STATS_TYPE_RADIO`, 14 bytes.
    Radio {
        /// Noise floor, dBm.
        noise_floor: i16,
        /// Last RSSI, dBm.
        last_rssi: i8,
        /// Last SNR times 4.
        last_snr_x4: i8,
        /// Total TX airtime, seconds.
        tx_air_secs: u32,
        /// Total RX airtime, seconds.
        rx_air_secs: u32,
    },
    /// `STATS_TYPE_PACKETS`, 30 bytes.
    Packets {
        /// Packets received.
        recv: u32,
        /// Packets sent.
        sent: u32,
        /// Flood packets sent.
        sent_flood: u32,
        /// Direct packets sent.
        sent_direct: u32,
        /// Flood packets received.
        recv_flood: u32,
        /// Direct packets received.
        recv_direct: u32,
        /// Receive errors.
        recv_errors: u32,
    },
}

impl Stats {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_STATS)?;
        match *self {
            Self::Core {
                battery_mv,
                uptime_secs,
                err_flags,
                queue_len,
            } => {
                p.u8(STATS_TYPE_CORE)?;
                p.u16(battery_mv)?;
                p.u32(uptime_secs)?;
                p.u16(err_flags)?;
                p.u8(queue_len)?;
            }
            Self::Radio {
                noise_floor,
                last_rssi,
                last_snr_x4,
                tx_air_secs,
                rx_air_secs,
            } => {
                p.u8(STATS_TYPE_RADIO)?;
                p.u16(noise_floor as u16)?;
                p.u8(last_rssi as u8)?;
                p.u8(last_snr_x4 as u8)?;
                p.u32(tx_air_secs)?;
                p.u32(rx_air_secs)?;
            }
            Self::Packets {
                recv,
                sent,
                sent_flood,
                sent_direct,
                recv_flood,
                recv_direct,
                recv_errors,
            } => {
                p.u8(STATS_TYPE_PACKETS)?;
                for v in [
                    recv,
                    sent,
                    sent_flood,
                    sent_direct,
                    recv_flood,
                    recv_direct,
                    recv_errors,
                ] {
                    p.u32(v)?;
                }
            }
        }
        p.done()
    }

    /// Decodes the frame; unknown stats types give `None`.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_STATS)?;
        match g.u8()? {
            STATS_TYPE_CORE => Some(Self::Core {
                battery_mv: g.u16()?,
                uptime_secs: g.u32()?,
                err_flags: g.u16()?,
                queue_len: g.u8()?,
            }),
            STATS_TYPE_RADIO => Some(Self::Radio {
                noise_floor: g.u16()? as i16,
                last_rssi: g.u8()? as i8,
                last_snr_x4: g.u8()? as i8,
                tx_air_secs: g.u32()?,
                rx_air_secs: g.u32()?,
            }),
            STATS_TYPE_PACKETS => Some(Self::Packets {
                recv: g.u32()?,
                sent: g.u32()?,
                sent_flood: g.u32()?,
                sent_direct: g.u32()?,
                recv_flood: g.u32()?,
                recv_direct: g.u32()?,
                recv_errors: g.u32()?,
            }),
            _ => None,
        }
    }
}

// ---- messages ----------------------------------------------------------------------------------

/// Contact message (`RESP_CODE_CONTACT_MSG_RECV` / `_V3`).
///
/// `data` is everything after the timestamp: for signed messages the 4-byte signer prefix, then
/// the text. Upstream truncates the text so the frame fits [`MAX_FRAME_SIZE`]; `encode` does too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactMsg<'a> {
    /// `RESP_CODE_CONTACT_MSG_RECV_V3` layout (app version >= 3).
    pub v3: bool,
    /// SNR times 4 (v3 only).
    pub snr_x4: i8,
    /// First 6 bytes of the sender's public key.
    pub sender_prefix: [u8; 6],
    /// Hop count for flood messages, [`PATH_LEN_DIRECT`] otherwise.
    pub path_len: u8,
    /// `TXT_TYPE_*`.
    pub txt_type: u8,
    /// Sender timestamp.
    pub timestamp: u32,
    /// Extra bytes plus text.
    pub data: &'a [u8],
}

impl<'a> ContactMsg<'a> {
    /// Encodes the frame, truncating `data` to fit; `None` if `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        if self.v3 {
            p.u8(RESP_CODE_CONTACT_MSG_RECV_V3)?;
            p.u8(self.snr_x4 as u8)?;
            p.u16(0)?;
        } else {
            p.u8(RESP_CODE_CONTACT_MSG_RECV)?;
        }
        p.bytes(&self.sender_prefix)?;
        p.u8(self.path_len)?;
        p.u8(self.txt_type)?;
        p.u32(self.timestamp)?;
        let room = MAX_FRAME_SIZE - p.at;
        p.bytes(self.data.get(..self.data.len().min(room))?)?;
        p.done()
    }

    /// Decodes either layout.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let v3 = match *frame.first()? {
            RESP_CODE_CONTACT_MSG_RECV_V3 => true,
            RESP_CODE_CONTACT_MSG_RECV => false,
            _ => return None,
        };
        let mut g = Get { buf: frame, at: 1 };
        let snr_x4 = if v3 {
            let s = g.u8()? as i8;
            g.u16()?;
            s
        } else {
            0
        };
        Some(Self {
            v3,
            snr_x4,
            sender_prefix: g.array()?,
            path_len: g.u8()?,
            txt_type: g.u8()?,
            timestamp: g.u32()?,
            data: g.rest(),
        })
    }
}

/// Channel message (`RESP_CODE_CHANNEL_MSG_RECV` / `_V3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelMsg<'a> {
    /// `RESP_CODE_CHANNEL_MSG_RECV_V3` layout (app version >= 3).
    pub v3: bool,
    /// SNR times 4 (v3 only).
    pub snr_x4: i8,
    /// Channel index.
    pub channel_idx: u8,
    /// Hop count for flood messages, [`PATH_LEN_DIRECT`] otherwise.
    pub path_len: u8,
    /// `TXT_TYPE_*`.
    pub txt_type: u8,
    /// Sender timestamp.
    pub timestamp: u32,
    /// Message text, truncated on encode to fit [`MAX_FRAME_SIZE`].
    pub text: &'a [u8],
}

impl<'a> ChannelMsg<'a> {
    /// Encodes the frame, truncating `text` to fit; `None` if `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        if self.v3 {
            p.u8(RESP_CODE_CHANNEL_MSG_RECV_V3)?;
            p.u8(self.snr_x4 as u8)?;
            p.u16(0)?;
        } else {
            p.u8(RESP_CODE_CHANNEL_MSG_RECV)?;
        }
        p.u8(self.channel_idx)?;
        p.u8(self.path_len)?;
        p.u8(self.txt_type)?;
        p.u32(self.timestamp)?;
        let room = MAX_FRAME_SIZE - p.at;
        p.bytes(self.text.get(..self.text.len().min(room))?)?;
        p.done()
    }

    /// Decodes either layout.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let v3 = match *frame.first()? {
            RESP_CODE_CHANNEL_MSG_RECV_V3 => true,
            RESP_CODE_CHANNEL_MSG_RECV => false,
            _ => return None,
        };
        let mut g = Get { buf: frame, at: 1 };
        let snr_x4 = if v3 {
            let s = g.u8()? as i8;
            g.u16()?;
            s
        } else {
            0
        };
        Some(Self {
            v3,
            snr_x4,
            channel_idx: g.u8()?,
            path_len: g.u8()?,
            txt_type: g.u8()?,
            timestamp: g.u32()?,
            text: g.rest(),
        })
    }
}

/// `PUSH_CODE_LOG_RX_DATA`: SNR x4, RSSI, then the raw received packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRxData<'a> {
    /// SNR times 4.
    pub snr_x4: i8,
    /// RSSI, dBm.
    pub rssi: i8,
    /// Raw packet bytes.
    pub raw: &'a [u8],
}

impl<'a> LogRxData<'a> {
    /// Encodes the frame; upstream drops the push when `raw.len() + 3 > MAX_FRAME_SIZE`, which is
    /// `None` here.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_LOG_RX_DATA)?;
        p.u8(self.snr_x4 as u8)?;
        p.u8(self.rssi as u8)?;
        p.bytes(self.raw)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_LOG_RX_DATA)?;
        Some(Self {
            snr_x4: g.u8()? as i8,
            rssi: g.u8()? as i8,
            raw: g.rest(),
        })
    }
}

// ---- remaining responses and pushes ------------------------------------------------------------

/// Byte length of a path whose length byte is `path_len` (`hash_count * hash_size`, upstream
/// `Packet::writePath`); `None` unless [`Packet::is_valid_path_len`] accepts it (reserved hash
/// size 4, or more than [`MAX_PATH_SIZE`] bytes).
pub fn path_byte_len(path_len: u8) -> Option<usize> {
    Packet::is_valid_path_len(path_len)
        .then(|| usize::from(path_len & 63) * (usize::from(path_len >> 6) + 1))
}

/// Encodes a frame that is just a code byte: [`RESP_CODE_NO_MORE_MESSAGES`],
/// [`PUSH_CODE_MSG_WAITING`], [`PUSH_CODE_CONTACTS_FULL`].
pub fn encode_code_only(code: u8, out: &mut [u8]) -> Option<usize> {
    let mut p = Put { out, at: 0 };
    p.u8(code)?;
    p.done()
}

fixed_frame!(
    /// `RESP_CODE_CONTACTS_START`.
    ContactsStart, RESP_CODE_CONTACTS_START, 5,
    {
        /// Total contact count (not filtered).
        count: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_END_OF_CONTACTS`.
    EndOfContacts, RESP_CODE_END_OF_CONTACTS, 5,
    {
        /// Most recent `lastmod` sent, for the app's next `since`.
        most_recent_lastmod: u32,
    }
);

fixed_frame!(
    /// `RESP_CODE_SIGN_START`.
    SignStart, RESP_CODE_SIGN_START, 6,
    {
        /// Reserved, 0.
        reserved: u8,
        /// Maximum data length the node will accept.
        max_len: u32,
    }
);

/// A code byte followed by opaque bytes: `RESP_CODE_EXPORT_CONTACT`, `RESP_CODE_CUSTOM_VARS`,
/// `RESP_CODE_CLI_REPLY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesFrame<'a> {
    /// Code byte.
    pub code: u8,
    /// Payload.
    pub data: &'a [u8],
}

impl<'a> BytesFrame<'a> {
    /// Encodes the frame; `None` if it exceeds [`MAX_FRAME_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(self.code)?;
        p.bytes(self.data)?;
        p.done()
    }

    /// Decodes a frame whose code is `code`.
    pub fn decode(code: u8, frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, code)?;
        Some(Self {
            code,
            data: g.rest(),
        })
    }
}

/// A code byte followed by 64 bytes: `RESP_CODE_SIGNATURE` or `RESP_CODE_PRIVATE_KEY`. `Debug`
/// does not print the bytes, the bytes are zeroized on drop, and the type is not `Clone`.
pub struct Bytes64Frame {
    /// Code byte.
    pub code: u8,
    /// The signature or expanded private key.
    pub bytes: zeroize::Zeroizing<[u8; 64]>,
}

impl core::fmt::Debug for Bytes64Frame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bytes64Frame")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl Bytes64Frame {
    /// Encoded size.
    pub const LEN: usize = 65;

    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(self.code)?;
        p.bytes(&*self.bytes)?;
        p.done()
    }

    /// Decodes a frame whose code is `code`.
    pub fn decode(code: u8, frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, code)?;
        Some(Self {
            code,
            bytes: zeroize::Zeroizing::new(g.array()?),
        })
    }
}

/// Extra fields of the new-style login response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginExt {
    /// Server timestamp.
    pub server_timestamp: u32,
    /// ACL permissions.
    pub acl_permissions: u8,
    /// Firmware version level.
    pub fw_ver_level: u8,
}

/// `PUSH_CODE_LOGIN_SUCCESS`: 8 bytes (legacy) or 14 bytes with [`LoginExt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginSuccess {
    /// Permissions (0 for the legacy response).
    pub permissions: u8,
    /// First 6 bytes of the server's public key.
    pub pub_key_prefix: [u8; 6],
    /// New-style fields, absent in the legacy form.
    pub ext: Option<LoginExt>,
}

impl LoginSuccess {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_LOGIN_SUCCESS)?;
        p.u8(self.permissions)?;
        p.bytes(&self.pub_key_prefix)?;
        if let Some(e) = self.ext {
            p.u32(e.server_timestamp)?;
            p.u8(e.acl_permissions)?;
            p.u8(e.fw_ver_level)?;
        }
        p.done()
    }

    /// Decodes the frame; the extension is read when 6 more bytes are present.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_LOGIN_SUCCESS)?;
        let permissions = g.u8()?;
        let pub_key_prefix = g.array()?;
        let ext = match g.u32() {
            Some(server_timestamp) => Some(LoginExt {
                server_timestamp,
                acl_permissions: g.u8()?,
                fw_ver_level: g.u8()?,
            }),
            None => None,
        };
        Some(Self {
            permissions,
            pub_key_prefix,
            ext,
        })
    }
}

/// `PUSH_CODE_LOGIN_FAIL`, 8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginFail {
    /// First 6 bytes of the server's public key.
    pub pub_key_prefix: [u8; 6],
}

impl LoginFail {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_LOGIN_FAIL)?;
        p.u8(0)?;
        p.bytes(&self.pub_key_prefix)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_LOGIN_FAIL)?;
        g.u8()?;
        Some(Self {
            pub_key_prefix: g.array()?,
        })
    }
}

/// Response pushes of the form `code, 0, pub_key_prefix[6], data`:
/// `PUSH_CODE_STATUS_RESPONSE`, `PUSH_CODE_TELEMETRY_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixedResponse<'a> {
    /// Code byte.
    pub code: u8,
    /// First 6 bytes of the responder's public key.
    pub pub_key_prefix: [u8; 6],
    /// Response data.
    pub data: &'a [u8],
}

impl<'a> PrefixedResponse<'a> {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(self.code)?;
        p.u8(0)?;
        p.bytes(&self.pub_key_prefix)?;
        p.bytes(self.data)?;
        p.done()
    }

    /// Decodes a frame whose code is `code`; the reserved byte is ignored.
    pub fn decode(code: u8, frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, code)?;
        g.u8()?;
        Some(Self {
            code,
            pub_key_prefix: g.array()?,
            data: g.rest(),
        })
    }
}

/// `PUSH_CODE_BINARY_RESPONSE`: `code, 0, tag (u32), data`. An unmatched response is pushed with
/// the same layout, its first four bytes being the tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryResponse<'a> {
    /// Request tag, matched by the app against `RESP_CODE_SENT`.
    pub tag: u32,
    /// Response data.
    pub data: &'a [u8],
}

impl<'a> BinaryResponse<'a> {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_BINARY_RESPONSE)?;
        p.u8(0)?;
        p.u32(self.tag)?;
        p.bytes(self.data)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_BINARY_RESPONSE)?;
        g.u8()?;
        Some(Self {
            tag: g.u32()?,
            data: g.rest(),
        })
    }
}

/// `PUSH_CODE_PATH_DISCOVERY_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathDiscoveryResponse<'a> {
    /// First 6 bytes of the contact's public key.
    pub pub_key_prefix: [u8; 6],
    /// Outbound path length byte.
    pub out_path_len: u8,
    /// Outbound path bytes ([`path_byte_len`] of `out_path_len`).
    pub out_path: &'a [u8],
    /// Inbound path length byte.
    pub in_path_len: u8,
    /// Inbound path bytes.
    pub in_path: &'a [u8],
}

impl<'a> PathDiscoveryResponse<'a> {
    /// Encodes the frame; `None` if a path length byte is invalid or disagrees with its slice.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if path_byte_len(self.out_path_len)? != self.out_path.len()
            || path_byte_len(self.in_path_len)? != self.in_path.len()
        {
            return None;
        }
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_PATH_DISCOVERY_RESPONSE)?;
        p.u8(0)?;
        p.bytes(&self.pub_key_prefix)?;
        p.u8(self.out_path_len)?;
        p.bytes(self.out_path)?;
        p.u8(self.in_path_len)?;
        p.bytes(self.in_path)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_PATH_DISCOVERY_RESPONSE)?;
        g.u8()?;
        let pub_key_prefix = g.array()?;
        let out_path_len = g.u8()?;
        let out_path = g.bytes(path_byte_len(out_path_len)?)?;
        let in_path_len = g.u8()?;
        let in_path = g.bytes(path_byte_len(in_path_len)?)?;
        Some(Self {
            pub_key_prefix,
            out_path_len,
            out_path,
            in_path_len,
            in_path,
        })
    }
}

/// `PUSH_CODE_CONTROL_DATA`: `code, snr_x4, rssi, path_len, payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlData<'a> {
    /// SNR times 4.
    pub snr_x4: i8,
    /// RSSI, dBm.
    pub rssi: i8,
    /// Packet path length byte.
    pub path_len: u8,
    /// Control payload.
    pub payload: &'a [u8],
}

impl<'a> ControlData<'a> {
    /// Encodes the frame; `None` if it exceeds [`MAX_FRAME_SIZE`] (upstream drops it).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_CONTROL_DATA)?;
        p.u8(self.snr_x4 as u8)?;
        p.u8(self.rssi as u8)?;
        p.u8(self.path_len)?;
        p.bytes(self.payload)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_CONTROL_DATA)?;
        Some(Self {
            snr_x4: g.u8()? as i8,
            rssi: g.u8()? as i8,
            path_len: g.u8()?,
            payload: g.rest(),
        })
    }
}

/// `PUSH_CODE_RAW_DATA`: `code, snr_x4, rssi, 0xFF, payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawData<'a> {
    /// SNR times 4.
    pub snr_x4: i8,
    /// RSSI, dBm.
    pub rssi: i8,
    /// Raw payload.
    pub payload: &'a [u8],
}

impl<'a> RawData<'a> {
    /// Encodes the frame; `None` if it exceeds [`MAX_FRAME_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_RAW_DATA)?;
        p.u8(self.snr_x4 as u8)?;
        p.u8(self.rssi as u8)?;
        p.u8(PATH_LEN_DIRECT)?;
        p.bytes(self.payload)?;
        p.done()
    }

    /// Decodes the frame; the reserved byte is ignored.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_RAW_DATA)?;
        let snr_x4 = g.u8()? as i8;
        let rssi = g.u8()? as i8;
        g.u8()?;
        Some(Self {
            snr_x4,
            rssi,
            payload: g.rest(),
        })
    }
}

/// `PUSH_CODE_TRACE_DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceData<'a> {
    /// Path length in bytes (number of hash bytes).
    pub path_len: u8,
    /// Trace flags; the low two bits are the path-hash size exponent.
    pub flags: u8,
    /// Trace tag.
    pub tag: u32,
    /// Authentication code.
    pub auth_code: u32,
    /// `path_len` hash bytes.
    pub path_hashes: &'a [u8],
    /// `path_len >> (flags & 3)` SNR bytes (x4).
    pub path_snrs: &'a [u8],
    /// SNR x4 of the final hop to this node.
    pub final_snr_x4: i8,
}

impl<'a> TraceData<'a> {
    /// Fixed bytes before the path.
    pub const HEADER_LEN: usize = 12;

    /// Encodes the frame; `None` if the slices do not match `path_len` and `flags`, or the frame
    /// would exceed [`MAX_FRAME_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let snr_len = usize::from(self.path_len >> (self.flags & 3));
        if self.path_hashes.len() != usize::from(self.path_len) || self.path_snrs.len() != snr_len {
            return None;
        }
        let mut p = Put { out, at: 0 };
        p.u8(PUSH_CODE_TRACE_DATA)?;
        p.u8(0)?;
        p.u8(self.path_len)?;
        p.u8(self.flags)?;
        p.u32(self.tag)?;
        p.u32(self.auth_code)?;
        p.bytes(self.path_hashes)?;
        p.bytes(self.path_snrs)?;
        p.u8(self.final_snr_x4 as u8)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, PUSH_CODE_TRACE_DATA)?;
        g.u8()?;
        let path_len = g.u8()?;
        let flags = g.u8()?;
        let tag = g.u32()?;
        let auth_code = g.u32()?;
        let path_hashes = g.bytes(usize::from(path_len))?;
        let path_snrs = g.bytes(usize::from(path_len >> (flags & 3)))?;
        let final_snr_x4 = g.u8()? as i8;
        Some(Self {
            path_len,
            flags,
            tag,
            auth_code,
            path_hashes,
            path_snrs,
            final_snr_x4,
        })
    }
}

/// `RESP_CODE_ADVERT_PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertPath<'a> {
    /// When the advert was received.
    pub recv_timestamp: u32,
    /// Path length byte.
    pub path_len: u8,
    /// Path bytes ([`path_byte_len`] of `path_len`).
    pub path: &'a [u8],
}

impl<'a> AdvertPath<'a> {
    /// Encodes the frame; `None` if `path_len` is invalid or disagrees with `path`.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if path_byte_len(self.path_len)? != self.path.len() {
            return None;
        }
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_ADVERT_PATH)?;
        p.u32(self.recv_timestamp)?;
        p.u8(self.path_len)?;
        p.bytes(self.path)?;
        p.done()
    }

    /// Decodes the frame.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_ADVERT_PATH)?;
        let recv_timestamp = g.u32()?;
        let path_len = g.u8()?;
        let path = g.bytes(path_byte_len(path_len)?)?;
        Some(Self {
            recv_timestamp,
            path_len,
            path,
        })
    }
}

/// `RESP_CODE_CHANNEL_DATA_RECV`: 9 fixed bytes then up to [`MAX_CHANNEL_DATA_LENGTH`] bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelDataRecv<'a> {
    /// SNR times 4.
    pub snr_x4: i8,
    /// Channel index.
    pub channel_idx: u8,
    /// Hop count for flood, [`PATH_LEN_DIRECT`] otherwise.
    pub path_len: u8,
    /// Application data type.
    pub data_type: u16,
    /// Payload.
    pub data: &'a [u8],
}

impl<'a> ChannelDataRecv<'a> {
    /// Encodes the frame; `None` if `data` is over [`MAX_CHANNEL_DATA_LENGTH`] (upstream drops it).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if self.data.len() > MAX_CHANNEL_DATA_LENGTH {
            return None;
        }
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_CHANNEL_DATA_RECV)?;
        p.u8(self.snr_x4 as u8)?;
        p.u16(0)?;
        p.u8(self.channel_idx)?;
        p.u8(self.path_len)?;
        p.u16(self.data_type)?;
        p.u8(self.data.len() as u8)?; // at most 167
        p.bytes(self.data)?;
        p.done()
    }

    /// Decodes the frame; the length byte must match the remaining bytes.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_CHANNEL_DATA_RECV)?;
        let snr_x4 = g.u8()? as i8;
        g.u16()?;
        let channel_idx = g.u8()?;
        let path_len = g.u8()?;
        let data_type = g.u16()?;
        let n = usize::from(g.u8()?);
        let data = g.bytes(n)?;
        Some(Self {
            snr_x4,
            channel_idx,
            path_len,
            data_type,
            data,
        })
    }
}

/// Length of a flood-scope name field.
pub const SCOPE_NAME_SIZE: usize = 31;
/// Length of a flood-scope key.
pub const SCOPE_KEY_SIZE: usize = 16;

/// Name and key of a default flood scope.
pub type ScopeNameKey = ([u8; SCOPE_NAME_SIZE], [u8; SCOPE_KEY_SIZE]);

/// `RESP_CODE_DEFAULT_FLOOD_SCOPE`: 1 byte when unset, 48 bytes when set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultFloodScope {
    /// Name and key, or `None` for no default scope.
    pub scope: Option<ScopeNameKey>,
}

impl DefaultFloodScope {
    /// Encodes the frame.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(RESP_CODE_DEFAULT_FLOOD_SCOPE)?;
        if let Some((name, key)) = &self.scope {
            p.bytes(name)?;
            p.bytes(key)?;
        }
        p.done()
    }

    /// Decodes the frame; anything shorter than 48 bytes means no scope.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, RESP_CODE_DEFAULT_FLOOD_SCOPE)?;
        let scope = match (g.array(), g.array()) {
            (Some(name), Some(key)) => Some((name, key)),
            _ => None,
        };
        Some(Self { scope })
    }
}

/// Encodes `RESP_ALLOWED_REPEAT_FREQ` from `(lower, upper)` ranges. Ranges that do not fit in
/// [`MAX_FRAME_SIZE`] are dropped from the end, as upstream stops adding them.
pub fn encode_allowed_repeat_freq(ranges: &[(u32, u32)], out: &mut [u8]) -> Option<usize> {
    let mut p = Put { out, at: 0 };
    p.u8(RESP_ALLOWED_REPEAT_FREQ)?;
    for &(lo, hi) in ranges {
        if p.at + 8 > MAX_FRAME_SIZE {
            break;
        }
        p.u32(lo)?;
        p.u32(hi)?;
    }
    p.done()
}

/// Decodes `RESP_ALLOWED_REPEAT_FREQ` into its `(lower, upper)` ranges; a trailing partial pair is
/// ignored.
pub fn decode_allowed_repeat_freq(frame: &[u8]) -> Option<impl Iterator<Item = (u32, u32)> + '_> {
    let mut g = Get::new(frame, RESP_ALLOWED_REPEAT_FREQ)?;
    let (pairs, _) = g.rest().as_chunks::<8>();
    Some(pairs.iter().map(|&[a, b, c, d, e, f, g, h]| {
        (
            u32::from_le_bytes([a, b, c, d]),
            u32::from_le_bytes([e, f, g, h]),
        )
    }))
}

// ---- commands (host to node) --------------------------------------------------------------------
//
// Only commands with a non-trivial fixed layout are decoded here. Trivial ones (single opcode, or
// opcode plus one byte or u32) are read by the role with the constants above. Minimum lengths
// follow the upstream `len >=` checks.

/// `CMD_DEVICE_QUERY`: opcode, app protocol version (`len >= 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceQuery {
    /// Protocol version the app understands.
    pub app_target_ver: u8,
}

impl DeviceQuery {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_DEVICE_QUERY)?;
        p.u8(self.app_target_ver)?;
        p.done()
    }

    /// Decodes the command.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_DEVICE_QUERY)?;
        Some(Self {
            app_target_ver: g.u8()?,
        })
    }
}

/// `CMD_APP_START`: opcode, 7 reserved bytes, app name (`len >= 8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStart<'a> {
    /// Reserved bytes.
    pub reserved: [u8; 7],
    /// App name, no terminator.
    pub app_name: &'a [u8],
}

impl<'a> AppStart<'a> {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_APP_START)?;
        p.bytes(&self.reserved)?;
        p.bytes(self.app_name)?;
        p.done()
    }

    /// Decodes the command.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_APP_START)?;
        Some(Self {
            reserved: g.array()?,
            app_name: g.rest(),
        })
    }
}

/// `CMD_SEND_TXT_MSG` (`len >= 14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendTxtMsg<'a> {
    /// `TXT_TYPE_*`.
    pub txt_type: u8,
    /// Retry attempt number.
    pub attempt: u8,
    /// Sender timestamp.
    pub timestamp: u32,
    /// Recipient public-key prefix.
    pub pub_key_prefix: [u8; 6],
    /// Message text, no terminator.
    pub text: &'a [u8],
}

impl<'a> SendTxtMsg<'a> {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SEND_TXT_MSG)?;
        p.u8(self.txt_type)?;
        p.u8(self.attempt)?;
        p.u32(self.timestamp)?;
        p.bytes(&self.pub_key_prefix)?;
        p.bytes(self.text)?;
        p.done()
    }

    /// Decodes the command; needs at least one text byte, as upstream's `len >= 14`.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        if frame.len() < 14 {
            return None;
        }
        let mut g = Get::new(frame, CMD_SEND_TXT_MSG)?;
        Some(Self {
            txt_type: g.u8()?,
            attempt: g.u8()?,
            timestamp: g.u32()?,
            pub_key_prefix: g.array()?,
            text: g.rest(),
        })
    }
}

/// `CMD_SEND_CHANNEL_TXT_MSG`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendChannelTxtMsg<'a> {
    /// `TXT_TYPE_*` (only plain is accepted by the node).
    pub txt_type: u8,
    /// Channel index.
    pub channel_idx: u8,
    /// Sender timestamp.
    pub timestamp: u32,
    /// Message text, no terminator.
    pub text: &'a [u8],
}

impl<'a> SendChannelTxtMsg<'a> {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SEND_CHANNEL_TXT_MSG)?;
        p.u8(self.txt_type)?;
        p.u8(self.channel_idx)?;
        p.u32(self.timestamp)?;
        p.bytes(self.text)?;
        p.done()
    }

    /// Decodes the command.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_SEND_CHANNEL_TXT_MSG)?;
        Some(Self {
            txt_type: g.u8()?,
            channel_idx: g.u8()?,
            timestamp: g.u32()?,
            text: g.rest(),
        })
    }
}

/// `CMD_SEND_CHANNEL_DATA` (`len >= 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendChannelData<'a> {
    /// Channel index.
    pub channel_idx: u8,
    /// Path length byte, or [`PATH_LEN_DIRECT`] (0xFF, flood) with no path bytes.
    pub path_len: u8,
    /// Path bytes ([`path_byte_len`] of `path_len`; empty for 0xFF).
    pub path: &'a [u8],
    /// Application data type.
    pub data_type: u16,
    /// Payload.
    pub payload: &'a [u8],
}

impl<'a> SendChannelData<'a> {
    /// Encodes the command; `None` if `path` disagrees with `path_len`.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let want = if self.path_len == PATH_LEN_DIRECT {
            0
        } else {
            path_byte_len(self.path_len)?
        };
        if want != self.path.len() {
            return None;
        }
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SEND_CHANNEL_DATA)?;
        p.u8(self.channel_idx)?;
        p.u8(self.path_len)?;
        p.bytes(self.path)?;
        p.u16(self.data_type)?;
        p.bytes(self.payload)?;
        p.done()
    }

    /// Decodes the command; an invalid path length byte gives `None`.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        if frame.len() < 4 {
            return None;
        }
        let mut g = Get::new(frame, CMD_SEND_CHANNEL_DATA)?;
        let channel_idx = g.u8()?;
        let path_len = g.u8()?;
        let path = if path_len == PATH_LEN_DIRECT {
            &[][..]
        } else {
            g.bytes(path_byte_len(path_len)?)?
        };
        let data_type = g.u16()?;
        Some(Self {
            channel_idx,
            path_len,
            path,
            data_type,
            payload: g.rest(),
        })
    }
}

/// `CMD_SET_CHANNEL` (`len >= 50`; the 32-byte secret variant is unsupported upstream).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetChannel {
    /// Channel index.
    pub idx: u8,
    /// Name, NUL padded.
    pub name: [u8; NAME_FIELD_SIZE],
    /// 128-bit secret.
    pub secret: [u8; CHANNEL_SECRET_SIZE],
}

impl SetChannel {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SET_CHANNEL)?;
        p.u8(self.idx)?;
        p.bytes(&self.name)?;
        p.bytes(&self.secret)?;
        p.done()
    }

    /// Decodes the command.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        // Upstream answers ERR_CODE_UNSUPPORTED_CMD for len >= 2 + 32 + 32 (256-bit secrets);
        // never store a truncated secret.
        if frame.len() >= 2 + NAME_FIELD_SIZE + 2 * CHANNEL_SECRET_SIZE {
            return None;
        }

        let mut g = Get::new(frame, CMD_SET_CHANNEL)?;
        Some(Self {
            idx: g.u8()?,
            name: g.array()?,
            secret: g.array()?,
        })
    }
}

/// `CMD_SEND_TRACE_PATH` (`len > 10`, path shorter than `MAX_PACKET_PAYLOAD - 5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendTracePath<'a> {
    /// Trace tag.
    pub tag: u32,
    /// Authentication code.
    pub auth_code: u32,
    /// Flags; the low two bits are the path-hash size exponent.
    pub flags: u8,
    /// Path bytes; the role validates length against `flags`.
    pub path: &'a [u8],
}

impl<'a> SendTracePath<'a> {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SEND_TRACE_PATH)?;
        p.u32(self.tag)?;
        p.u32(self.auth_code)?;
        p.u8(self.flags)?;
        p.bytes(self.path)?;
        p.done()
    }

    /// Decodes the command; needs a non-empty path under the upstream length bound.
    pub fn decode(frame: &'a [u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_SEND_TRACE_PATH)?;
        let tag = g.u32()?;
        let auth_code = g.u32()?;
        let flags = g.u8()?;
        let path = g.rest();
        let ok = !path.is_empty() && path.len() < crate::consts::MAX_PACKET_PAYLOAD - 5;
        ok.then_some(Self {
            tag,
            auth_code,
            flags,
            path,
        })
    }
}

/// `CMD_SET_DEFAULT_FLOOD_SCOPE`: with 48 bytes sets the scope, shorter clears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetDefaultFloodScope {
    /// Name and key, or `None` to clear.
    pub scope: Option<ScopeNameKey>,
}

impl SetDefaultFloodScope {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SET_DEFAULT_FLOOD_SCOPE)?;
        if let Some((name, key)) = &self.scope {
            p.bytes(name)?;
            p.bytes(key)?;
        }
        p.done()
    }

    /// Decodes the command.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_SET_DEFAULT_FLOOD_SCOPE)?;
        let scope = match (g.array::<SCOPE_NAME_SIZE>(), g.array()) {
            (Some(name), Some(key)) => {
                // Upstream: 0 < strlen(name) < 31, else ERR_CODE_ILLEGAL_ARG.
                if name.first().is_none_or(|&b| b == 0) || !name.contains(&0) {
                    return None;
                }
                Some((name, key))
            }
            _ => None,
        };
        Some(Self { scope })
    }
}

/// `CMD_SET_FLOOD_SCOPE_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetFloodScopeKey {
    /// Sub-command 0: set the override key, or reset it when no key is present.
    Key(Option<[u8; SCOPE_KEY_SIZE]>),
    /// Sub-command 1 (v12+): send unscoped.
    Unscoped,
}

impl SetFloodScopeKey {
    /// Encodes the command.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut p = Put { out, at: 0 };
        p.u8(CMD_SET_FLOOD_SCOPE_KEY)?;
        match self {
            Self::Key(key) => {
                p.u8(0)?;
                if let Some(k) = key {
                    p.bytes(k)?;
                }
            }
            Self::Unscoped => p.u8(1)?,
        }
        p.done()
    }

    /// Decodes the command; unknown sub-commands give `None`.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        let mut g = Get::new(frame, CMD_SET_FLOOD_SCOPE_KEY)?;
        match g.u8()? {
            0 => Some(Self::Key(g.array())),
            1 => Some(Self::Unscoped),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buf() -> [u8; MAX_FRAME_SIZE] {
        [0xEE; MAX_FRAME_SIZE]
    }

    fn contact() -> ContactFrame {
        let mut out_path = [0u8; MAX_PATH_SIZE];
        out_path[0] = 0xAB;
        out_path[63] = 0xCD;
        ContactFrame {
            code: RESP_CODE_CONTACT,
            pub_key: core::array::from_fn(|i| i as u8),
            adv_type: 2,
            flags: 1,
            out_path_len: 5,
            out_path,
            name: strzcpy(b"alice"),
            last_advert_timestamp: 0x0102_0304,
            gps_lat: -33_868_800,
            gps_lon: 151_209_300,
            lastmod: 0xA0B0_C0D0,
        }
    }

    #[test]
    fn opcode_values_match_upstream_anchors() {
        assert_eq!(CMD_APP_START, 1);
        assert_eq!(CMD_GET_TUNING_PARAMS, 43);
        assert_eq!(CMD_SEND_BINARY_REQ, 50);
        assert_eq!(CMD_SET_FLOOD_SCOPE_KEY, 54);
        assert_eq!(CMD_RUN_CLI_COMMAND, 66);
        assert_eq!(RESP_CODE_CLI_REPLY, 29);
        assert_eq!(RESP_ALLOWED_REPEAT_FREQ, 26);
        assert_eq!(PUSH_CODE_ADVERT, 0x80);
        assert_eq!(PUSH_CODE_CONTACTS_FULL, 0x90);
        assert_eq!(ERR_CODE_ILLEGAL_ARG, 6);
        assert_eq!(MAX_CHANNEL_DATA_LENGTH, 167);
    }

    #[test]
    fn contact_layout_and_round_trip() {
        let c = contact();
        let mut b = buf();
        let n = c.encode(&mut b).unwrap();
        assert_eq!(n, 148);
        assert_eq!(ContactFrame::LEN, 148);
        assert_eq!(b[0], RESP_CODE_CONTACT);
        assert_eq!(b[1..33], c.pub_key);
        assert_eq!(b[33..36], [2, 1, 5]);
        assert_eq!(b[36], 0xAB);
        assert_eq!(b[36 + 63], 0xCD);
        assert_eq!(&b[100..105], b"alice");
        assert_eq!(b[132..136], [4, 3, 2, 1]);
        assert_eq!(b[136..140], (-33_868_800i32).to_le_bytes());
        assert_eq!(b[144..148], [0xD0, 0xC0, 0xB0, 0xA0]);
        assert_eq!(ContactFrame::decode_update(&b[..n], 0, 0, 0), Some(c));
    }

    #[test]
    fn contact_optional_tail_uses_defaults() {
        let c = contact();
        let mut b = buf();
        c.encode(&mut b).unwrap();
        let no_gps = ContactFrame::decode_update(&b[..ContactFrame::MIN_LEN], 7, 8, 9).unwrap();
        assert_eq!((no_gps.gps_lat, no_gps.gps_lon, no_gps.lastmod), (7, 8, 9));
        for len in [ContactFrame::MIN_LEN + 1, ContactFrame::MIN_LEN + 7] {
            let r = ContactFrame::decode_update(&b[..len], 7, 8, 9).unwrap();
            assert_eq!((r.gps_lat, r.gps_lon, r.lastmod), (7, 8, 9), "len {len}");
        }
        let gps_only = ContactFrame::decode_update(&b[..144], 7, 8, 9).unwrap();
        assert_eq!(
            (gps_only.gps_lat, gps_only.gps_lon, gps_only.lastmod),
            (c.gps_lat, c.gps_lon, 9)
        );
        let partial_lastmod = ContactFrame::decode_update(&b[..147], 7, 8, 9).unwrap();
        assert_eq!(partial_lastmod.lastmod, 9);
        assert_eq!(
            ContactFrame::decode_update(&b[..ContactFrame::MIN_LEN - 1], 0, 0, 0),
            None
        );
        assert_eq!(ContactFrame::decode_update(&[], 0, 0, 0), None);
        assert_eq!(ContactFrame::decode_update(&[9], 0, 0, 0), None);
    }

    #[test]
    fn contact_encode_needs_room() {
        let c = contact();
        let mut small = [0u8; 147];
        assert_eq!(c.encode(&mut small), None);
        let mut exact = [0u8; 148];
        assert_eq!(c.encode(&mut exact), Some(148));
    }

    #[test]
    fn strzcpy_semantics() {
        assert_eq!(strzcpy::<4>(b"abcdef"), *b"abc\0");
        assert_eq!(strzcpy::<4>(b"ab"), *b"ab\0\0");
        assert_eq!(strzcpy::<4>(b"a\0bcd"), *b"a\0\0\0");
        assert_eq!(strzcpy::<1>(b"x"), [0]);
        assert_eq!(strzcpy::<0>(b"x"), [0u8; 0]);
    }

    #[test]
    fn device_info_layout() {
        let d = DeviceInfo {
            firmware_ver_code: 14,
            max_contacts_div2: 50,
            max_group_channels: 8,
            ble_pin: 123_456,
            build_date: strzcpy(b"15 Oct 2026"),
            manufacturer: strzcpy(b"Heltec"),
            version: strzcpy(b"v1.19.0"),
            repeat_enabled: 1,
            path_hash_mode: 2,
        };
        let mut b = buf();
        let n = d.encode(&mut b).unwrap();
        assert_eq!(n, 82);
        assert_eq!(b[..8], [13, 14, 50, 8, 0x40, 0xE2, 0x01, 0x00]);
        assert_eq!(&b[8..19], b"15 Oct 2026");
        assert_eq!(&b[20..26], b"Heltec");
        assert_eq!(b[80..82], [1, 2]);
        assert_eq!(DeviceInfo::decode(&b[..n]), Some(d));
        assert_eq!(DeviceInfo::decode(&b[..n - 1]), None);
    }

    #[test]
    fn self_info_layout_and_name_limit() {
        let s = SelfInfo {
            adv_type: 1,
            tx_power_dbm: 22,
            max_tx_power: 30,
            pub_key: [7; 32],
            lat: -1,
            lon: 2,
            multi_acks: 1,
            advert_loc_policy: 0,
            telemetry_modes: 0x24,
            manual_add_contacts: 1,
            freq_khz: 869_618,
            bw_hz: 62_500,
            sf: 8,
            cr: 5,
            name: b"node",
        };
        let mut b = buf();
        let n = s.encode(&mut b).unwrap();
        assert_eq!(n, SelfInfo::FIXED_LEN + 4);
        assert_eq!(SelfInfo::FIXED_LEN, 58);
        assert_eq!(b[..4], [5, 1, 22, 30]);
        assert_eq!(b[36..40], [0xFF; 4]);
        assert_eq!(b[44..48], [1, 0, 0x24, 1]);
        assert_eq!(b[48..52], 869_618u32.to_le_bytes());
        assert_eq!(b[56..58], [8, 5]);
        assert_eq!(SelfInfo::decode(&b[..n]), Some(s.clone()));
        let long = [b'n'; 118];
        let fit = SelfInfo {
            name: &long,
            ..s.clone()
        };
        assert_eq!(fit.encode(&mut b), Some(MAX_FRAME_SIZE));
        let long = [b'n'; 119];
        let over = SelfInfo { name: &long, ..s };
        assert_eq!(over.encode(&mut b), None);
        assert_eq!(SelfInfo::decode(&b[..SelfInfo::FIXED_LEN - 1]), None);
    }

    #[test]
    fn small_frames_exact_bytes() {
        let mut b = buf();
        let n = SentFrame {
            is_flood: 1,
            tag: 0x0403_0201,
            est_timeout_ms: 5000,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [6, 1, 1, 2, 3, 4, 0x88, 0x13, 0, 0]);
        let n = CurrTime { time: 0x6000_0000 }.encode(&mut b).unwrap();
        assert_eq!(b[..n], [9, 0, 0, 0, 0x60]);
        let n = BattAndStorage {
            battery_mv: 4100,
            used_kb: 1,
            total_kb: 2,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [12, 0x04, 0x10, 1, 0, 0, 0, 2, 0, 0, 0]);
        let n = TuningParams {
            rx_delay_base_x1000: 1000,
            airtime_factor_x1000: 2000,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [23, 0xE8, 3, 0, 0, 0xD0, 7, 0, 0]);
        let n = AutoAddConfig {
            config: 0x1F,
            max_hops: 64,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [25, 0x1F, 64]);
        let n = SendConfirmed {
            ack: 1,
            trip_time_ms: 2,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [0x82, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(encode_ok(&mut b), Some(1));
        assert_eq!(b[0], 0);
        assert_eq!(encode_err(ERR_CODE_NOT_FOUND, &mut b), Some(2));
        assert_eq!(b[..2], [1, 2]);
        assert_eq!(encode_disabled(&mut b), Some(1));
        assert_eq!(b[0], 15);
    }

    #[test]
    fn small_frames_round_trip_and_reject_wrong_code_or_short() {
        let mut b = buf();
        let s = SentFrame {
            is_flood: 0,
            tag: 9,
            est_timeout_ms: 10,
        };
        let n = s.encode(&mut b).unwrap();
        assert_eq!(SentFrame::decode(&b[..n]), Some(s));
        assert_eq!(SentFrame::decode(&b[..n - 1]), None);
        assert_eq!(SentFrame::decode(&[]), None);
        b[0] = RESP_CODE_OK;
        assert_eq!(SentFrame::decode(&b[..n]), None);
        let q = BattAndStorage {
            battery_mv: u16::MAX,
            used_kb: u32::MAX,
            total_kb: 0,
        };
        let n = q.encode(&mut b).unwrap();
        assert_eq!(BattAndStorage::decode(&b[..n]), Some(q));
        let mut tiny = [0u8; 2];
        assert_eq!(q.encode(&mut tiny), None);
        assert_eq!(encode_ok(&mut []), None);
        assert_eq!(encode_err(1, &mut [0u8; 1]), None);
    }

    #[test]
    fn channel_info_round_trip() {
        let c = ChannelInfo {
            idx: 3,
            name: strzcpy(b"Public"),
            secret: [0x5A; 16],
        };
        let mut b = buf();
        let n = c.encode(&mut b).unwrap();
        assert_eq!(n, 50);
        assert_eq!(b[..2], [18, 3]);
        assert_eq!(ChannelInfo::decode(&b[..n]), Some(c));
        assert_eq!(ChannelInfo::decode(&b[..49]), None);
    }

    #[test]
    fn stats_round_trip_and_sizes() {
        let mut b = buf();
        let core = Stats::Core {
            battery_mv: 3900,
            uptime_secs: 99,
            err_flags: 3,
            queue_len: 4,
        };
        let radio = Stats::Radio {
            noise_floor: -120,
            last_rssi: -90,
            last_snr_x4: -20,
            tx_air_secs: 5,
            rx_air_secs: 6,
        };
        let packets = Stats::Packets {
            recv: 1,
            sent: 2,
            sent_flood: 3,
            sent_direct: 4,
            recv_flood: 5,
            recv_direct: 6,
            recv_errors: 7,
        };
        for (s, len) in [(core, 11), (radio, 14), (packets, 30)] {
            let n = s.encode(&mut b).unwrap();
            assert_eq!(n, len);
            assert_eq!(Stats::decode(&b[..n]), Some(s));
            assert_eq!(Stats::decode(&b[..n - 1]), None);
        }
        let n = radio.encode(&mut b).unwrap();
        assert_eq!(b[..n][..6], [24, 1, 0x88, 0xFF, 0xA6, 0xEC]);
        assert_eq!(Stats::decode(&[RESP_CODE_STATS, 9, 0, 0, 0]), None);
        assert_eq!(Stats::decode(&[RESP_CODE_STATS]), None);
    }

    #[test]
    fn contact_msg_v3_and_legacy() {
        let m = ContactMsg {
            v3: true,
            snr_x4: -8,
            sender_prefix: [1, 2, 3, 4, 5, 6],
            path_len: PATH_LEN_DIRECT,
            txt_type: 2,
            timestamp: 0x1122_3344,
            data: b"\xAA\xBB\xCC\xDDhello",
        };
        let mut b = buf();
        let n = m.encode(&mut b).unwrap();
        assert_eq!(b[..6], [16, 0xF8, 0, 0, 1, 2]);
        assert_eq!(b[10..16], [0xFF, 2, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(ContactMsg::decode(&b[..n]), Some(m.clone()));
        let legacy = ContactMsg {
            v3: false,
            snr_x4: 0,
            ..m.clone()
        };
        let n = legacy.encode(&mut b).unwrap();
        assert_eq!(b[0], 7);
        assert_eq!(n, 13 + 9);
        assert_eq!(ContactMsg::decode(&b[..n]), Some(legacy));
        assert_eq!(ContactMsg::decode(&b[..12]), None);
        assert_eq!(
            ContactMsg::decode(&[RESP_CODE_CONTACT_MSG_RECV_V3, 0, 0]),
            None
        );
        assert_eq!(ContactMsg::decode(&[]), None);
        assert_eq!(ContactMsg::decode(&[RESP_CODE_OK]), None);
    }

    #[test]
    fn messages_truncate_text_like_upstream() {
        let text = [b'x'; 300];
        let mut b = buf();
        let m = ContactMsg {
            v3: true,
            snr_x4: 0,
            sender_prefix: [0; 6],
            path_len: 0,
            txt_type: 0,
            timestamp: 0,
            data: &text,
        };
        assert_eq!(m.encode(&mut b), Some(MAX_FRAME_SIZE));
        let c = ChannelMsg {
            v3: false,
            snr_x4: 0,
            channel_idx: 1,
            path_len: 2,
            txt_type: 0,
            timestamp: 3,
            text: &text,
        };
        assert_eq!(c.encode(&mut b), Some(MAX_FRAME_SIZE));
        let exact = [b'y'; MAX_FRAME_SIZE - 8];
        let c2 = ChannelMsg {
            text: &exact,
            ..c.clone()
        };
        assert_eq!(c2.encode(&mut b), Some(MAX_FRAME_SIZE));
        let mut short_out = [0u8; 100];
        assert_eq!(c.encode(&mut short_out), None);
    }

    #[test]
    fn channel_msg_round_trip() {
        let c = ChannelMsg {
            v3: true,
            snr_x4: 12,
            channel_idx: 4,
            path_len: 3,
            txt_type: 0,
            timestamp: 77,
            text: b"Bob: hi",
        };
        let mut b = buf();
        let n = c.encode(&mut b).unwrap();
        assert_eq!(b[..5], [17, 12, 0, 0, 4]);
        assert_eq!(ChannelMsg::decode(&b[..n]), Some(c));
        assert_eq!(ChannelMsg::decode(&b[..10]), None);
        let legacy = [RESP_CODE_CHANNEL_MSG_RECV, 1, 2, 0, 5, 0, 0, 0];
        let d = ChannelMsg::decode(&legacy).unwrap();
        assert!(!d.v3 && d.text.is_empty() && d.channel_idx == 1 && d.timestamp == 5);
    }

    #[test]
    fn pubkey_and_log_rx() {
        let k = PubKeyFrame {
            code: PUSH_CODE_PATH_UPDATED,
            pub_key: [9; 32],
        };
        let mut b = buf();
        let n = k.encode(&mut b).unwrap();
        assert_eq!(n, 33);
        assert_eq!(
            PubKeyFrame::decode(PUSH_CODE_PATH_UPDATED, &b[..n]),
            Some(k)
        );
        assert_eq!(PubKeyFrame::decode(PUSH_CODE_ADVERT, &b[..n]), None);
        assert_eq!(PubKeyFrame::decode(PUSH_CODE_PATH_UPDATED, &b[..32]), None);
        let raw = [0xABu8; MAX_FRAME_SIZE - 3];
        let l = LogRxData {
            snr_x4: -4,
            rssi: -100,
            raw: &raw,
        };
        let n = l.encode(&mut b).unwrap();
        assert_eq!(n, MAX_FRAME_SIZE);
        assert_eq!(b[..3], [0x88, 0xFC, 0x9C]);
        assert_eq!(LogRxData::decode(&b[..n]), Some(l));
        let too_big = [0u8; MAX_FRAME_SIZE - 2];
        let mut big = [0u8; 400];
        assert_eq!(
            LogRxData {
                snr_x4: 0,
                rssi: 0,
                raw: &too_big
            }
            .encode(&mut big),
            None
        );
        assert_eq!(LogRxData::decode(&[PUSH_CODE_LOG_RX_DATA, 1]), None);
    }

    #[test]
    fn decoders_never_panic_on_any_prefix() {
        let mut b = buf();
        let frames: [&[u8]; 3] = [&[], &[0xFF; 3], &[RESP_CODE_SELF_INFO]];
        for f in frames {
            let _ = SelfInfo::decode(f);
            let _ = ContactFrame::decode_update(f, 0, 0, 0);
            let _ = DeviceInfo::decode(f);
        }
        let n = contact().encode(&mut b).unwrap();
        for len in 0..=n {
            let f = &b[..len];
            let _ = ContactFrame::decode_update(f, 0, 0, 0);
            let _ = DeviceInfo::decode(f);
            let _ = ContactMsg::decode(f);
            let _ = ChannelMsg::decode(f);
            let _ = Stats::decode(f);
            let _ = ChannelInfo::decode(f);
        }
    }

    #[test]
    fn contacts_framing_frames() {
        let mut b = buf();
        let n = ContactsStart { count: 300 }.encode(&mut b).unwrap();
        assert_eq!(b[..n], [2, 0x2C, 1, 0, 0]);
        let n = EndOfContacts {
            most_recent_lastmod: 7,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [4, 7, 0, 0, 0]);
        let n = SignStart {
            reserved: 0,
            max_len: 8192,
        }
        .encode(&mut b)
        .unwrap();
        assert_eq!(b[..n], [19, 0, 0, 0x20, 0, 0]);
        assert_eq!(SignStart::decode(&b[..n]).unwrap().max_len, 8192);
        assert_eq!(ContactsStart::decode(&[2, 1, 2, 3]), None);
        assert_eq!(encode_code_only(PUSH_CODE_CONTACTS_FULL, &mut b), Some(1));
        assert_eq!(b[0], 0x90);
        assert_eq!(encode_code_only(1, &mut []), None);
    }

    #[test]
    fn bytes_frames() {
        let mut b = buf();
        let f = BytesFrame {
            code: RESP_CODE_CLI_REPLY,
            data: b"ok",
        };
        let n = f.encode(&mut b).unwrap();
        assert_eq!(b[..n], [29, b'o', b'k']);
        assert_eq!(BytesFrame::decode(RESP_CODE_CLI_REPLY, &b[..n]), Some(f));
        assert_eq!(BytesFrame::decode(RESP_CODE_CUSTOM_VARS, &b[..n]), None);
        assert_eq!(BytesFrame::decode(RESP_CODE_CLI_REPLY, &[]), None);
        let big = [0u8; MAX_FRAME_SIZE];
        let mut out = [0u8; 400];
        assert_eq!(
            BytesFrame {
                code: 1,
                data: &big
            }
            .encode(&mut out),
            None
        );
        assert_eq!(
            BytesFrame {
                code: 1,
                data: &big[..MAX_FRAME_SIZE - 1]
            }
            .encode(&mut out),
            Some(MAX_FRAME_SIZE)
        );
        let k = Bytes64Frame {
            code: RESP_CODE_PRIVATE_KEY,
            bytes: zeroize::Zeroizing::new([0x77; 64]),
        };
        let n = k.encode(&mut b).unwrap();
        assert_eq!(n, 65);
        let d = Bytes64Frame::decode(RESP_CODE_PRIVATE_KEY, &b[..n]).unwrap();
        assert_eq!((d.code, *d.bytes), (k.code, *k.bytes));
        assert!(Bytes64Frame::decode(RESP_CODE_PRIVATE_KEY, &b[..64]).is_none());
        assert!(!std::format!("{k:?}").contains("77"));
    }

    #[test]
    fn login_frames() {
        let mut b = buf();
        let legacy = LoginSuccess {
            permissions: 0,
            pub_key_prefix: [1; 6],
            ext: None,
        };
        let n = legacy.encode(&mut b).unwrap();
        assert_eq!((n, b[0]), (8, 0x85));
        assert_eq!(LoginSuccess::decode(&b[..n]), Some(legacy));
        let new = LoginSuccess {
            permissions: 3,
            pub_key_prefix: [2; 6],
            ext: Some(LoginExt {
                server_timestamp: 9,
                acl_permissions: 4,
                fw_ver_level: 5,
            }),
        };
        let n = new.encode(&mut b).unwrap();
        assert_eq!(n, 14);
        assert_eq!(LoginSuccess::decode(&b[..n]), Some(new));
        // 1..=3 stray extension bytes, or an extension cut before its last byte, are rejected
        assert_eq!(LoginSuccess::decode(&b[..n - 1]), None);
        assert_eq!(LoginSuccess::decode(&b[..7]), None);
        let f = LoginFail {
            pub_key_prefix: [3; 6],
        };
        let n = f.encode(&mut b).unwrap();
        assert_eq!(b[..2], [0x86, 0]);
        assert_eq!(LoginFail::decode(&b[..n]), Some(f));
        assert_eq!(LoginFail::decode(&b[..7]), None);
    }

    #[test]
    fn prefixed_and_binary_responses() {
        let mut b = buf();
        let r = PrefixedResponse {
            code: PUSH_CODE_STATUS_RESPONSE,
            pub_key_prefix: [4; 6],
            data: b"abc",
        };
        let n = r.encode(&mut b).unwrap();
        assert_eq!(b[..2], [0x87, 0]);
        assert_eq!(
            PrefixedResponse::decode(PUSH_CODE_STATUS_RESPONSE, &b[..n]),
            Some(r)
        );
        assert_eq!(
            PrefixedResponse::decode(PUSH_CODE_TELEMETRY_RESPONSE, &b[..n]),
            None
        );
        assert_eq!(
            PrefixedResponse::decode(PUSH_CODE_STATUS_RESPONSE, &b[..7]),
            None
        );
        let r = BinaryResponse {
            tag: 0x0A0B_0C0D,
            data: &[],
        };
        let n = r.encode(&mut b).unwrap();
        assert_eq!(b[..n], [0x8C, 0, 0x0D, 0x0C, 0x0B, 0x0A]);
        assert_eq!(BinaryResponse::decode(&b[..n]), Some(r));
        assert_eq!(BinaryResponse::decode(&b[..5]), None);
    }

    #[test]
    fn path_byte_len_cases() {
        assert_eq!(path_byte_len(0), Some(0));
        assert_eq!(path_byte_len(5), Some(5));
        assert_eq!(path_byte_len(0x40 | 5), Some(10));
        assert_eq!(path_byte_len(0x80 | 21), Some(63));
        assert_eq!(path_byte_len(0x80 | 16), Some(48));
        for p in 0xC0..=0xFFu8 {
            assert_eq!(path_byte_len(p), None, "{p:#x}");
        }
        assert_eq!(path_byte_len(0xC1), None);
        assert_eq!(path_byte_len(63), Some(63));
        assert_eq!(path_byte_len(0x40 | 33), None);
    }

    #[test]
    fn path_discovery_rejects_reserved_hash_size() {
        let mut b = buf();
        for p in 0xC0..=0xFFu8 {
            let mut f = [0u8; 40];
            f[0] = PUSH_CODE_PATH_DISCOVERY_RESPONSE;
            f[8] = p;
            assert_eq!(PathDiscoveryResponse::decode(&f), None, "out {p:#x}");
            f[8] = 0;
            f[9] = p;
            assert_eq!(PathDiscoveryResponse::decode(&f), None, "in {p:#x}");
        }
        let r = PathDiscoveryResponse {
            pub_key_prefix: [0; 6],
            out_path_len: 0xC1,
            out_path: &[1, 2, 3, 4],
            in_path_len: 0,
            in_path: &[],
        };
        assert_eq!(r.encode(&mut b), None);
    }

    #[test]
    fn path_discovery_and_advert_path() {
        let mut b = buf();
        let p = PathDiscoveryResponse {
            pub_key_prefix: [5; 6],
            out_path_len: 0x41,
            out_path: &[1, 2],
            in_path_len: 0,
            in_path: &[],
        };
        let n = p.encode(&mut b).unwrap();
        assert_eq!(b[..n], [0x8D, 0, 5, 5, 5, 5, 5, 5, 0x41, 1, 2, 0]);
        assert_eq!(PathDiscoveryResponse::decode(&b[..n]), Some(p.clone()));
        for len in 0..n {
            assert_eq!(PathDiscoveryResponse::decode(&b[..len]), None, "len {len}");
        }
        let bad = PathDiscoveryResponse {
            out_path: &[1],
            ..p.clone()
        };
        assert_eq!(bad.encode(&mut b), None);
        let toolong = PathDiscoveryResponse {
            in_path_len: 0xC0 | 17,
            ..p
        };
        assert_eq!(toolong.encode(&mut b), None);
        let mut f = [0u8; 12];
        f[0] = 0x8D;
        f[8] = 0xFF; // invalid out path length
        assert_eq!(PathDiscoveryResponse::decode(&f), None);

        let a = AdvertPath {
            recv_timestamp: 5,
            path_len: 3,
            path: &[9, 8, 7],
        };
        let n = a.encode(&mut b).unwrap();
        assert_eq!(b[..n], [22, 5, 0, 0, 0, 3, 9, 8, 7]);
        assert_eq!(AdvertPath::decode(&b[..n]), Some(a));
        assert_eq!(AdvertPath::decode(&b[..n - 1]), None);
        assert_eq!(AdvertPath::decode(&[22, 0, 0, 0, 0, 0xFF]), None);
        assert_eq!(
            AdvertPath {
                recv_timestamp: 0,
                path_len: 2,
                path: &[]
            }
            .encode(&mut b),
            None
        );
    }

    #[test]
    fn control_and_raw_data() {
        let mut b = buf();
        let c = ControlData {
            snr_x4: -4,
            rssi: -90,
            path_len: 2,
            payload: &[0x81, 1],
        };
        let n = c.encode(&mut b).unwrap();
        assert_eq!(b[..n], [0x8E, 0xFC, 0xA6, 2, 0x81, 1]);
        assert_eq!(ControlData::decode(&b[..n]), Some(c));
        assert_eq!(ControlData::decode(&b[..3]), None);
        let r = RawData {
            snr_x4: 8,
            rssi: -50,
            payload: b"hi",
        };
        let n = r.encode(&mut b).unwrap();
        assert_eq!(b[..n], [0x84, 8, 0xCE, 0xFF, b'h', b'i']);
        assert_eq!(RawData::decode(&b[..n]), Some(r));
        assert_eq!(RawData::decode(&b[..3]), None);
        let max = [0u8; MAX_FRAME_SIZE - 4];
        let mut big = [0u8; 400];
        assert_eq!(
            RawData {
                snr_x4: 0,
                rssi: 0,
                payload: &max
            }
            .encode(&mut big),
            Some(MAX_FRAME_SIZE)
        );
        assert_eq!(
            RawData {
                snr_x4: 0,
                rssi: 0,
                payload: &[0; MAX_FRAME_SIZE - 3]
            }
            .encode(&mut big),
            None
        );
        assert_eq!(
            ControlData {
                snr_x4: 0,
                rssi: 0,
                path_len: 0,
                payload: &[0; MAX_FRAME_SIZE - 3]
            }
            .encode(&mut big),
            None
        );
    }

    #[test]
    fn trace_data_layouts() {
        let mut b = buf();
        let t = TraceData {
            path_len: 4,
            flags: 1,
            tag: 1,
            auth_code: 2,
            path_hashes: &[0xA, 0xB, 0xC, 0xD],
            path_snrs: &[1, 2],
            final_snr_x4: -3,
        };
        let n = t.encode(&mut b).unwrap();
        assert_eq!(n, TraceData::HEADER_LEN + 4 + 2 + 1);
        assert_eq!(b[..12], [0x89, 0, 4, 1, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(b[18], 0xFD);
        assert_eq!(TraceData::decode(&b[..n]), Some(t.clone()));
        for len in 0..n {
            assert_eq!(TraceData::decode(&b[..len]), None, "len {len}");
        }
        let wrong = TraceData {
            path_snrs: &[1, 2, 3],
            ..t.clone()
        };
        assert_eq!(wrong.encode(&mut b), None);
        let empty = TraceData {
            path_len: 0,
            flags: 0,
            path_hashes: &[],
            path_snrs: &[],
            ..t
        };
        let n = empty.encode(&mut b).unwrap();
        assert_eq!(n, 13);
        assert_eq!(TraceData::decode(&b[..n]), Some(empty));
        // a declared path longer than the frame does not panic
        let mut f = [0u8; 13];
        f[0] = 0x89;
        f[2] = 255;
        assert_eq!(TraceData::decode(&f), None);
        let long = [0u8; 100];
        let big = TraceData {
            path_len: 100,
            flags: 0,
            tag: 0,
            auth_code: 0,
            path_hashes: &long,
            path_snrs: &long,
            final_snr_x4: 0,
        };
        let mut out = [0u8; 400];
        assert_eq!(big.encode(&mut out), None);
    }

    #[test]
    fn channel_data_recv() {
        let mut b = buf();
        let c = ChannelDataRecv {
            snr_x4: 4,
            channel_idx: 2,
            path_len: 0xFF,
            data_type: 0x0102,
            data: b"xyz",
        };
        let n = c.encode(&mut b).unwrap();
        assert_eq!(b[..12], [27, 4, 0, 0, 2, 0xFF, 2, 1, 3, b'x', b'y', b'z']);
        assert_eq!(ChannelDataRecv::decode(&b[..n]), Some(c.clone()));
        assert_eq!(ChannelDataRecv::decode(&b[..n - 1]), None);
        let max = [1u8; MAX_CHANNEL_DATA_LENGTH];
        let m = ChannelDataRecv {
            data: &max,
            ..c.clone()
        };
        assert_eq!(m.encode(&mut b), Some(MAX_FRAME_SIZE));
        let over = [1u8; MAX_CHANNEL_DATA_LENGTH + 1];
        let mut out = [0u8; 400];
        assert_eq!(ChannelDataRecv { data: &over, ..c }.encode(&mut out), None);
        assert_eq!(
            ChannelDataRecv::decode(&[27, 0, 0, 0, 0, 0, 0, 0, 200]),
            None
        );
        // trailing bytes beyond the declared length are ignored
        let d = ChannelDataRecv::decode(&[27, 0, 0, 0, 0, 0, 0, 0, 1, 9, 9]).unwrap();
        assert_eq!(d.data, [9]);
    }

    #[test]
    fn default_flood_scope_and_repeat_freq() {
        let mut b = buf();
        let none = DefaultFloodScope { scope: None };
        assert_eq!(none.encode(&mut b), Some(1));
        assert_eq!(DefaultFloodScope::decode(&b[..1]), Some(none));
        let some = DefaultFloodScope {
            scope: Some((strzcpy(b"home"), [7; 16])),
        };
        let n = some.encode(&mut b).unwrap();
        assert_eq!(n, 48);
        assert_eq!(DefaultFloodScope::decode(&b[..n]), Some(some));
        assert_eq!(DefaultFloodScope::decode(&b[..47]), Some(none));
        assert_eq!(DefaultFloodScope::decode(&[]), None);

        let ranges = [(433_000, 434_000), (869_000, 870_000)];
        let n = encode_allowed_repeat_freq(&ranges, &mut b).unwrap();
        assert_eq!(n, 17);
        assert_eq!(b[0], 26);
        let got: std::vec::Vec<_> = decode_allowed_repeat_freq(&b[..n]).unwrap().collect();
        assert_eq!(got, ranges);
        let got: std::vec::Vec<_> = decode_allowed_repeat_freq(&b[..n - 3]).unwrap().collect();
        assert_eq!(got, ranges[..1]);
        assert!(decode_allowed_repeat_freq(&[26]).unwrap().next().is_none());
        assert!(decode_allowed_repeat_freq(&[1, 2]).is_none());
        let many = [(1u32, 2u32); 40];
        let n = encode_allowed_repeat_freq(&many, &mut b).unwrap();
        assert_eq!(n, 1 + 21 * 8);
        assert!(n <= MAX_FRAME_SIZE);
        assert_eq!(encode_allowed_repeat_freq(&ranges, &mut [0u8; 10]), None);
    }

    #[test]
    fn command_decoders() {
        let mut b = buf();
        let q = DeviceQuery { app_target_ver: 3 };
        let n = q.encode(&mut b).unwrap();
        assert_eq!(b[..n], [22, 3]);
        assert_eq!(DeviceQuery::decode(&b[..n]), Some(q));
        assert_eq!(DeviceQuery::decode(&[22]), None);

        let a = AppStart {
            reserved: [0; 7],
            app_name: b"app",
        };
        let n = a.encode(&mut b).unwrap();
        assert_eq!(AppStart::decode(&b[..n]), Some(a));
        assert_eq!(AppStart::decode(&b[..7]), None);
        assert_eq!(AppStart::decode(&b[..8]).unwrap().app_name, b"");

        let m = SendTxtMsg {
            txt_type: 0,
            attempt: 1,
            timestamp: 5,
            pub_key_prefix: [6; 6],
            text: b"hi",
        };
        let n = m.encode(&mut b).unwrap();
        assert_eq!(SendTxtMsg::decode(&b[..n]), Some(m));
        assert_eq!(SendTxtMsg::decode(&b[..13]), None);
        assert_eq!(SendTxtMsg::decode(&b[..14]).unwrap().text, b"h");

        let c = SendChannelTxtMsg {
            txt_type: 0,
            channel_idx: 1,
            timestamp: 9,
            text: b"yo",
        };
        let n = c.encode(&mut b).unwrap();
        assert_eq!(SendChannelTxtMsg::decode(&b[..n]), Some(c));
        assert_eq!(SendChannelTxtMsg::decode(&b[..6]), None);

        let d = SendChannelData {
            channel_idx: 1,
            path_len: 2,
            path: &[7, 8],
            data_type: 0x1234,
            payload: b"p",
        };
        let n = d.encode(&mut b).unwrap();
        assert_eq!(SendChannelData::decode(&b[..n]), Some(d));
        let flood = SendChannelData {
            channel_idx: 1,
            path_len: 0xFF,
            path: &[],
            data_type: 1,
            payload: &[],
        };
        let n = flood.encode(&mut b).unwrap();
        assert_eq!(n, 5);
        assert_eq!(SendChannelData::decode(&b[..n]), Some(flood.clone()));
        assert_eq!(SendChannelData::decode(&[62, 1, 2]), None);
        assert_eq!(SendChannelData::decode(&[62, 1, 5, 1, 2, 3, 4]), None);
        for p in 0xC0..=0xFEu8 {
            assert_eq!(
                SendChannelData::decode(&[62, 1, p, 0, 0, 0, 0, 0, 0, 0]),
                None,
                "{p:#x}"
            );
        }
        assert_eq!(
            SendChannelData {
                path_len: 0xC1,
                path: &[1, 2, 3, 4],
                ..flood.clone()
            }
            .encode(&mut b),
            None
        );
        assert_eq!(
            SendChannelData {
                path: &[1],
                ..flood
            }
            .encode(&mut b),
            None
        );

        let s = SetChannel {
            idx: 2,
            name: strzcpy(b"chan"),
            secret: [1; 16],
        };
        let n = s.encode(&mut b).unwrap();
        assert_eq!(n, 50);
        assert_eq!(SetChannel::decode(&b[..n]), Some(s));
        assert_eq!(SetChannel::decode(&b[..49]), None);
        let mut long = [0u8; 80];
        long[0] = CMD_SET_CHANNEL;
        assert!(SetChannel::decode(&long[..65]).is_some());
        assert_eq!(SetChannel::decode(&long[..66]), None);
        assert_eq!(SetChannel::decode(&long), None);

        let t = SendTracePath {
            tag: 1,
            auth_code: 2,
            flags: 0,
            path: &[1, 2, 3],
        };
        let n = t.encode(&mut b).unwrap();
        assert_eq!(SendTracePath::decode(&b[..n]), Some(t));
        assert_eq!(SendTracePath::decode(&b[..10]), None);
        let mut long = [0u8; 10 + 179];
        long[0] = CMD_SEND_TRACE_PATH;
        assert!(SendTracePath::decode(&long[..10 + 178]).is_some());
        assert_eq!(SendTracePath::decode(&long), None);

        let f = SetDefaultFloodScope {
            scope: Some((strzcpy(b"x"), [1; 16])),
        };
        let n = f.encode(&mut b).unwrap();
        assert_eq!(SetDefaultFloodScope::decode(&b[..n]), Some(f));
        assert_eq!(
            SetDefaultFloodScope::decode(&b[..1]),
            Some(SetDefaultFloodScope { scope: None })
        );
        assert_eq!(SetDefaultFloodScope::decode(&[]), None);
        let mut raw = [0u8; 48];
        raw[0] = CMD_SET_DEFAULT_FLOOD_SCOPE;
        assert_eq!(SetDefaultFloodScope::decode(&raw), None); // empty name
        raw[1..32].fill(b'a');
        assert_eq!(SetDefaultFloodScope::decode(&raw), None); // 31 chars, no terminator
        raw[31] = 0;
        assert!(SetDefaultFloodScope::decode(&raw).is_some()); // 30 chars
        raw[1] = 0;
        assert_eq!(SetDefaultFloodScope::decode(&raw), None);

        for k in [
            SetFloodScopeKey::Key(Some([3; 16])),
            SetFloodScopeKey::Key(None),
            SetFloodScopeKey::Unscoped,
        ] {
            let n = k.encode(&mut b).unwrap();
            assert_eq!(SetFloodScopeKey::decode(&b[..n]), Some(k));
        }
        assert_eq!(SetFloodScopeKey::decode(&[54, 2]), None);
        assert_eq!(SetFloodScopeKey::decode(&[54]), None);
        assert_eq!(
            SetFloodScopeKey::decode(&[54, 0, 1, 2]),
            Some(SetFloodScopeKey::Key(None))
        );
    }

    #[test]
    fn new_decoders_never_panic_on_garbage() {
        let mut x = 0x2468_ACE1u32;
        for _ in 0..4000 {
            let mut f = [0u8; 40];
            for v in &mut f {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *v = (x >> 16) as u8;
            }
            let code = [
                0x84u8, 0x85, 0x86, 0x87, 0x89, 0x8C, 0x8D, 0x8E, 22, 27, 28, 26, 1, 2, 3, 22, 54,
                62, 63, 36, 32,
            ][(x >> 8) as usize % 21];
            f[0] = code;
            let n = (x >> 4) as usize % 41;
            let f = &f[..n];
            let _ = LoginSuccess::decode(f);
            let _ = LoginFail::decode(f);
            let _ = PrefixedResponse::decode(code, f);
            let _ = BinaryResponse::decode(f);
            let _ = PathDiscoveryResponse::decode(f);
            let _ = ControlData::decode(f);
            let _ = RawData::decode(f);
            let _ = TraceData::decode(f);
            let _ = AdvertPath::decode(f);
            let _ = ChannelDataRecv::decode(f);
            let _ = DefaultFloodScope::decode(f);
            let _ = decode_allowed_repeat_freq(f).map(Iterator::count);
            let _ = SendTxtMsg::decode(f);
            let _ = SendChannelTxtMsg::decode(f);
            let _ = SendChannelData::decode(f);
            let _ = SendTracePath::decode(f);
            let _ = SetChannel::decode(f);
            let _ = SetDefaultFloodScope::decode(f);
            let _ = SetFloodScopeKey::decode(f);
            let _ = AppStart::decode(f);
            let _ = DeviceQuery::decode(f);
        }
    }
}
