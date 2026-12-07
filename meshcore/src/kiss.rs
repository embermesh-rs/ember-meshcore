//! KISS codec for the MeshCore KISS modem (`examples/kiss_modem/KissModem.{h,cpp}`,
//! `docs/kiss_modem_protocol.md`).
//!
//! Only framing and the command/response constants live here. The modem state machine (CSMA,
//! TX queue, hardware sub-commands) belongs to the role.

/// Frame delimiter.
pub const FEND: u8 = 0xC0;
/// Escape character.
pub const FESC: u8 = 0xDB;
/// Escaped FEND (`FESC TFEND`).
pub const TFEND: u8 = 0xDC;
/// Escaped FESC (`FESC TFESC`).
pub const TFESC: u8 = 0xDD;

/// Maximum unescaped frame size, type byte included (`KISS_MAX_FRAME_SIZE`).
pub const KISS_MAX_FRAME_SIZE: usize = 512;
/// Maximum Data-command payload (`KISS_MAX_PACKET_SIZE`, equal to `MAX_TRANS_UNIT`).
pub const KISS_MAX_PACKET_SIZE: usize = 255;
/// Largest encoded frame: two FENDs plus every byte of type, sub-command and payload escaped
/// (`KISS_MAX_ENCODED_FRAME_SIZE`).
pub const KISS_MAX_ENCODED_FRAME_SIZE: usize = 2 + 2 * (KISS_MAX_FRAME_SIZE + 2);

/// Data command: queue a packet for transmission / a received packet.
pub const CMD_DATA: u8 = 0x00;
/// TXDELAY, 10 ms units.
pub const CMD_TXDELAY: u8 = 0x01;
/// CSMA persistence.
pub const CMD_PERSISTENCE: u8 = 0x02;
/// CSMA slot time, 10 ms units.
pub const CMD_SLOTTIME: u8 = 0x03;
/// TX tail, 10 ms units.
pub const CMD_TXTAIL: u8 = 0x04;
/// Full-duplex flag.
pub const CMD_FULLDUPLEX: u8 = 0x05;
/// MeshCore extensions; first data byte is a `HW_CMD_*` / `HW_RESP_*` sub-command.
pub const CMD_SETHARDWARE: u8 = 0x06;
/// Exit KISS mode (full type byte, no-op).
pub const CMD_RETURN: u8 = 0xFF;

/// Default TXDELAY.
pub const DEFAULT_TXDELAY: u8 = 50;
/// Default persistence.
pub const DEFAULT_PERSISTENCE: u8 = 63;
/// Default slot time.
pub const DEFAULT_SLOTTIME: u8 = 10;
/// Firmware version reported by `GetVersion`: [`KISS_PROTOCOL_V2`], as MeshCore 1.19 and
/// ZephCore 1.18.3, since the modem answers the sub-commands `0x1B..=0x21`. The pinned MeshCore
/// 1.18 oracle's KISS vectors still record 1.
pub const KISS_FIRMWARE_VERSION: u8 = KISS_PROTOCOL_V2;
/// The KISS protocol version of MeshCore 1.19 (`KISS_FIRMWARE_VERSION 2`), which added the
/// capability, AGC reset, FEM and RX boosted gain sub-commands (`0x1B..=0x21`).
pub const KISS_PROTOCOL_V2: u8 = 2;

/// AGC reset interval at power-on, seconds (`KISS_AGC_RESET_DEFAULT_SEC`; a multiple of
/// [`KISS_AGC_RESET_STEP_SEC`], so a host can set it back).
pub const KISS_AGC_RESET_DEFAULT_SEC: u16 = 32;
/// Largest AGC reset interval a host may set, seconds (`KISS_AGC_RESET_MAX_SEC`).
pub const KISS_AGC_RESET_MAX_SEC: u16 = 1020;
/// Resolution of the AGC reset interval, seconds (`KISS_AGC_RESET_STEP_SEC`).
pub const KISS_AGC_RESET_STEP_SEC: u16 = 4;
/// FEM requests that may wait behind a transmission before the modem answers
/// [`HW_ERR_TX_BUSY`] (`KISS_FEM_OP_QUEUE_DEPTH`).
pub const KISS_FEM_OP_QUEUE_DEPTH: usize = 4;

/// The effective AGC reset interval for a `SetAgcResetInterval` request of `secs`
/// (`KissModem::handleSetAgcResetInterval`): rounded down to a multiple of
/// [`KISS_AGC_RESET_STEP_SEC`] (so 1 to 3 disable the reset, like 0), or `None` above
/// [`KISS_AGC_RESET_MAX_SEC`], which the modem answers with [`HW_ERR_INVALID_PARAM`].
pub const fn agc_reset_interval(secs: u16) -> Option<u16> {
    if secs > KISS_AGC_RESET_MAX_SEC {
        None
    } else {
        Some(secs - secs % KISS_AGC_RESET_STEP_SEC)
    }
}

/// `GetIdentity`.
pub const HW_CMD_GET_IDENTITY: u8 = 0x01;
/// `GetRandom`.
pub const HW_CMD_GET_RANDOM: u8 = 0x02;
/// `VerifySignature`.
pub const HW_CMD_VERIFY_SIGNATURE: u8 = 0x03;
/// `SignData`.
pub const HW_CMD_SIGN_DATA: u8 = 0x04;
/// `EncryptData`.
pub const HW_CMD_ENCRYPT_DATA: u8 = 0x05;
/// `DecryptData`.
pub const HW_CMD_DECRYPT_DATA: u8 = 0x06;
/// `KeyExchange`.
pub const HW_CMD_KEY_EXCHANGE: u8 = 0x07;
/// `Hash`.
pub const HW_CMD_HASH: u8 = 0x08;
/// `SetRadio`.
pub const HW_CMD_SET_RADIO: u8 = 0x09;
/// `SetTxPower`.
pub const HW_CMD_SET_TX_POWER: u8 = 0x0A;
/// `GetRadio`.
pub const HW_CMD_GET_RADIO: u8 = 0x0B;
/// `GetTxPower`.
pub const HW_CMD_GET_TX_POWER: u8 = 0x0C;
/// `GetCurrentRssi`.
pub const HW_CMD_GET_CURRENT_RSSI: u8 = 0x0D;
/// `IsChannelBusy`.
pub const HW_CMD_IS_CHANNEL_BUSY: u8 = 0x0E;
/// `GetAirtime`.
pub const HW_CMD_GET_AIRTIME: u8 = 0x0F;
/// `GetNoiseFloor`.
pub const HW_CMD_GET_NOISE_FLOOR: u8 = 0x10;
/// `GetVersion`.
pub const HW_CMD_GET_VERSION: u8 = 0x11;
/// `GetStats`.
pub const HW_CMD_GET_STATS: u8 = 0x12;
/// `GetBattery`.
pub const HW_CMD_GET_BATTERY: u8 = 0x13;
/// `GetMCUTemp`.
pub const HW_CMD_GET_MCU_TEMP: u8 = 0x14;
/// `GetSensors`.
pub const HW_CMD_GET_SENSORS: u8 = 0x15;
/// `GetDeviceName`.
pub const HW_CMD_GET_DEVICE_NAME: u8 = 0x16;
/// `Ping`.
pub const HW_CMD_PING: u8 = 0x17;
/// `Reboot`.
pub const HW_CMD_REBOOT: u8 = 0x18;
/// `SetSignalReport`.
pub const HW_CMD_SET_SIGNAL_REPORT: u8 = 0x19;
/// `GetSignalReport`.
pub const HW_CMD_GET_SIGNAL_REPORT: u8 = 0x1A;
/// `GetCapabilities` (v2): answered with `hw_resp(0x1B)` and the `HW_CAP_*` bits as a
/// little-endian `u32`.
pub const HW_CMD_GET_CAPABILITIES: u8 = 0x1B;
/// `SetAgcResetInterval` (v2): seconds as a little-endian `u16`; answered with the
/// `GetAgcResetInterval` response (see [`agc_reset_interval`]).
pub const HW_CMD_SET_AGC_RESET_INTERVAL: u8 = 0x1C;
/// `GetAgcResetInterval` (v2): answered with `hw_resp(0x1D)` and the effective seconds as a
/// little-endian `u16`.
pub const HW_CMD_GET_AGC_RESET_INTERVAL: u8 = 0x1D;
/// `SetFemState` (v2): apply mask and value mask (`HW_FEM_*` bits); answered with the
/// `GetFemState` response, or [`HW_ERR_UNSUPPORTED`] for a bit the board cannot control.
pub const HW_CMD_SET_FEM_STATE: u8 = 0x1E;
/// `GetFemState` (v2): answered with `hw_resp(0x1F)`, the capability mask and the value mask.
pub const HW_CMD_GET_FEM_STATE: u8 = 0x1F;
/// `SetRxBoostedGain` (v2): one byte, 0 disables and anything else enables; answered with the
/// `GetRxBoostedGain` response.
pub const HW_CMD_SET_RX_BOOSTED_GAIN: u8 = 0x20;
/// `GetRxBoostedGain` (v2): answered with `hw_resp(0x21)` and 0 (power saving) or 1 (boosted).
pub const HW_CMD_GET_RX_BOOSTED_GAIN: u8 = 0x21;

/// `GetCapabilities` bit: the AGC reset interval can be set (always set in v2).
pub const HW_CAP_AGC_RESET: u32 = 1 << 0;
/// `GetCapabilities` bit: the external FEM RX (LNA) gain can be controlled.
pub const HW_CAP_FEM_RX_GAIN: u32 = 1 << 1;
/// `GetCapabilities` bit: the external FEM TX (PA) gain can be controlled.
pub const HW_CAP_FEM_TX_GAIN: u32 = 1 << 2;
/// `GetCapabilities` bit: the radio's boosted RX gain can be controlled.
pub const HW_CAP_RX_BOOSTED_GAIN: u32 = 1 << 3;

/// `SetFemState` / `GetFemState` mask bit: FEM RX gain.
pub const HW_FEM_RX_GAIN: u8 = 1 << 0;
/// `SetFemState` / `GetFemState` mask bit: FEM TX gain.
pub const HW_FEM_TX_GAIN: u8 = 1 << 1;

/// Response code for request `cmd` (`HW_RESP(cmd)`: `cmd | 0x80`).
pub const fn hw_resp(cmd: u8) -> u8 {
    cmd | 0x80
}

/// Generic OK response.
pub const HW_RESP_OK: u8 = 0xF0;
/// Generic error response; data is one `HW_ERR_*` byte.
pub const HW_RESP_ERROR: u8 = 0xF1;
/// Unsolicited TX-done notification.
pub const HW_RESP_TX_DONE: u8 = 0xF8;
/// Unsolicited RX metadata (SNR x4, RSSI).
pub const HW_RESP_RX_META: u8 = 0xF9;

/// Request data too short.
pub const HW_ERR_INVALID_LENGTH: u8 = 0x01;
/// Invalid parameter value.
pub const HW_ERR_INVALID_PARAM: u8 = 0x02;
/// Feature not available.
pub const HW_ERR_NO_CALLBACK: u8 = 0x03;
/// MAC verification failed.
pub const HW_ERR_MAC_FAILED: u8 = 0x04;
/// Unknown sub-command.
pub const HW_ERR_UNKNOWN_CMD: u8 = 0x05;
/// Encryption failed.
pub const HW_ERR_ENCRYPT_FAILED: u8 = 0x06;
/// Radio TX busy, or host output queue full.
pub const HW_ERR_TX_BUSY: u8 = 0x07;
/// The command is known, but this board does not support it (v2).
pub const HW_ERR_UNSUPPORTED: u8 = 0x08;

/// A complete, unescaped KISS frame as `KissModem::processFrame` receives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KissFrame<'a> {
    /// Type byte: port in the high nibble, command in the low nibble (`0xFF` is Return).
    pub type_byte: u8,
    /// Everything after the type byte.
    pub data: &'a [u8],
}

impl KissFrame<'_> {
    /// Port number (high nibble of the type byte).
    pub const fn port(&self) -> u8 {
        (self.type_byte >> 4) & 0x0F
    }

    /// Command number (low nibble of the type byte).
    pub const fn command(&self) -> u8 {
        self.type_byte & 0x0F
    }

    /// True for the Return type byte (`0xFF`), which the modem ignores.
    pub const fn is_return(&self) -> bool {
        self.type_byte == CMD_RETURN
    }
}

/// Incremental KISS receive decoder (`KissModem::loop` receive half).
///
/// Bytes before the first FEND are ignored. A FEND ends the current frame (reported if it holds at
/// least one byte, the type byte) and starts the next. An escape followed by anything other than
/// TFEND/TFESC drops that byte. A frame that would exceed [`KISS_MAX_FRAME_SIZE`] is abandoned and
/// everything up to the next FEND is ignored.
#[derive(Debug, Clone)]
pub struct KissDecoder {
    buf: [u8; KISS_MAX_FRAME_SIZE],
    len: usize,
    escaped: bool,
    active: bool,
}

impl Default for KissDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl KissDecoder {
    /// Creates a decoder waiting for the first FEND.
    pub const fn new() -> Self {
        Self {
            buf: [0; KISS_MAX_FRAME_SIZE],
            len: 0,
            escaped: false,
            active: false,
        }
    }

    /// Drops any partial frame and waits for a FEND (`KissModem::begin`).
    pub fn reset(&mut self) {
        self.len = 0;
        self.escaped = false;
        self.active = false;
    }

    /// Overwrites the frame buffer with zeros. Call it after handling a frame that carried
    /// secret data (a SETHARDWARE request holds keys and plaintext); the next frame starts
    /// clean anyway, so this does not change decoding.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }

    /// Consumes one byte; returns the frame this byte completed, if any.
    ///
    /// The frame borrows the decoder and is valid until the next call.
    pub fn push(&mut self, b: u8) -> Option<KissFrame<'_>> {
        if b == FEND {
            let done = self.active && self.len > 0;
            let len = self.len;
            self.len = 0;
            self.escaped = false;
            self.active = true;
            if !done {
                return None;
            }
            let (&type_byte, data) = self.buf.get(..len)?.split_first()?;
            return Some(KissFrame { type_byte, data });
        }
        if !self.active {
            return None;
        }
        if b == FESC {
            self.escaped = true;
            return None;
        }
        let mut b = b;
        if self.escaped {
            self.escaped = false;
            b = match b {
                TFEND => FEND,
                TFESC => FESC,
                _ => return None,
            };
        }
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        } else {
            self.reset();
        }
        None
    }
}

fn put_escaped(out: &mut [u8], idx: usize, b: u8) -> Option<usize> {
    if b == FEND || b == FESC {
        let esc = if b == FEND { TFEND } else { TFESC };
        let [x, y] = out.get_mut(idx..idx + 2)? else {
            return None;
        };
        *x = FESC;
        *y = esc;
        Some(idx + 2)
    } else {
        *out.get_mut(idx)? = b;
        Some(idx + 1)
    }
}

fn encode_parts(type_byte: u8, head: &[u8], data: &[u8], out: &mut [u8]) -> usize {
    let mut go = || -> Option<usize> {
        *out.first_mut()? = FEND;
        let mut idx = put_escaped(out, 1, type_byte)?;
        for &b in head.iter().chain(data) {
            idx = put_escaped(out, idx, b)?;
        }
        *out.get_mut(idx)? = FEND;
        Some(idx + 1)
    };
    go().unwrap_or(0)
}

/// Encodes a KISS frame (`FEND type escaped(data) FEND`) into `out`.
///
/// Returns the encoded length, or 0 if `out` is too small (upstream `encodeFrame`). `out` may be
/// partially written on failure. [`KISS_MAX_ENCODED_FRAME_SIZE`] always suffices for data up to
/// [`KISS_MAX_FRAME_SIZE`] bytes.
pub fn encode(type_byte: u8, data: &[u8], out: &mut [u8]) -> usize {
    encode_parts(type_byte, &[], data, out)
}

/// Encodes a SetHardware frame: type [`CMD_SETHARDWARE`], then `sub_cmd`, then `data`.
///
/// Returns 0 if `data` is longer than [`KISS_MAX_FRAME_SIZE`] (upstream `queueHardwareFrame`) or
/// if `out` is too small.
pub fn encode_hardware(sub_cmd: u8, data: &[u8], out: &mut [u8]) -> usize {
    if data.len() > KISS_MAX_FRAME_SIZE {
        return 0;
    }
    encode_parts(CMD_SETHARDWARE, &[sub_cmd], data, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn decode_all(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut d = KissDecoder::new();
        let mut v = Vec::new();
        for &b in bytes {
            if let Some(f) = d.push(b) {
                v.push((f.type_byte, f.data.to_vec()));
            }
        }
        v
    }

    #[test]
    fn wipe_clears_the_frame_buffer_and_decoding_goes_on() {
        let mut d = KissDecoder::new();
        for &b in &[FEND, 0x1F, 0xAA, 0xBB, 0xCC, FEND] {
            let _ = d.push(b);
        }
        assert!(d.buf.starts_with(&[0x1F, 0xAA, 0xBB, 0xCC]));
        d.wipe();
        assert!(d.buf.iter().all(|&b| b == 0));
        // The next frame decodes as usual.
        let f = d.push(0x01).is_none() && d.push(FEND).is_some_and(|f| f.type_byte == 0x01);
        assert!(f);
    }

    #[test]
    fn simple_frame() {
        assert_eq!(
            decode_all(&[FEND, 0x00, 1, 2, 3, FEND]),
            [(0, std::vec![1, 2, 3])]
        );
    }

    #[test]
    fn leading_garbage_ignored_and_shared_fend() {
        let got = decode_all(&[9, 9, FEND, 0x01, 5, FEND, 0x02, 6, FEND]);
        assert_eq!(got, [(1, std::vec![5]), (2, std::vec![6])]);
    }

    #[test]
    fn empty_frames_are_skipped() {
        assert!(decode_all(&[FEND, FEND, FEND]).is_empty());
        assert_eq!(decode_all(&[FEND, FEND, 0x10, FEND]), [(0x10, std::vec![])]);
    }

    #[test]
    fn unterminated_frame_not_reported() {
        assert!(decode_all(&[FEND, 0, 1, 2]).is_empty());
    }

    #[test]
    fn escapes_decode() {
        let got = decode_all(&[FEND, 0, FESC, TFEND, FESC, TFESC, 7, FEND]);
        assert_eq!(got, [(0, std::vec![FEND, FESC, 7])]);
    }

    #[test]
    fn invalid_escape_drops_the_byte() {
        let got = decode_all(&[FEND, 0, 1, FESC, 0x55, 2, FEND]);
        assert_eq!(got, [(0, std::vec![1, 2])]);
    }

    #[test]
    fn escape_then_fend_ends_frame() {
        let got = decode_all(&[FEND, 0, 1, FESC, FEND, 0, 2, FEND]);
        assert_eq!(got, [(0, std::vec![1]), (0, std::vec![2])]);
    }

    #[test]
    fn double_escape_stays_escaped() {
        let got = decode_all(&[FEND, 0, FESC, FESC, TFEND, FEND]);
        assert_eq!(got, [(0, std::vec![FEND])]);
    }

    #[test]
    fn type_byte_can_be_escaped() {
        let got = decode_all(&[FEND, FESC, TFESC, 1, FEND]);
        assert_eq!(got, [(FESC, std::vec![1])]);
    }

    #[test]
    fn frame_accessors() {
        let f = KissFrame {
            type_byte: 0x36,
            data: &[],
        };
        assert_eq!((f.port(), f.command(), f.is_return()), (3, 6, false));
        assert!(
            KissFrame {
                type_byte: 0xFF,
                data: &[]
            }
            .is_return()
        );
    }

    #[test]
    fn max_size_frame_accepted() {
        let mut bytes = std::vec![FEND, 0x00];
        bytes.extend(std::iter::repeat_n(0x11, KISS_MAX_FRAME_SIZE - 1));
        bytes.push(FEND);
        let got = decode_all(&bytes);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.len(), KISS_MAX_FRAME_SIZE - 1);
    }

    #[test]
    fn oversize_frame_abandoned_until_next_fend() {
        let mut bytes = std::vec![FEND, 0x00];
        bytes.extend(std::iter::repeat_n(0x11, KISS_MAX_FRAME_SIZE)); // 513 bytes with type
        bytes.extend([0x22, 0x33, FEND]); // tail ignored; this FEND only re-arms
        bytes.extend([0x00, 0x44, FEND]);
        let got = decode_all(&bytes);
        assert_eq!(got, [(0, std::vec![0x44])]);
    }

    #[test]
    fn fend_exactly_after_full_buffer_is_still_a_frame() {
        let mut bytes = std::vec![FEND, 0x00];
        bytes.extend(std::iter::repeat_n(0x11, KISS_MAX_FRAME_SIZE - 1));
        bytes.push(FEND);
        assert_eq!(decode_all(&bytes).len(), 1);
    }

    #[test]
    fn reset_discards_partial() {
        let mut d = KissDecoder::default();
        for b in [FEND, 0, 1] {
            assert!(d.push(b).is_none());
        }
        d.reset();
        assert!(d.push(FEND).is_none()); // inactive: only arms
        assert!(d.push(0).is_none());
        assert_eq!(d.push(FEND).map(|f| f.data.len()), Some(0));
    }

    #[test]
    fn any_byte_stream_never_panics() {
        let mut d = KissDecoder::new();
        let mut x = 0x1234_5678u32;
        for _ in 0..20_000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let b = match x >> 29 {
                0 => FEND,
                1 => FESC,
                2 => TFEND,
                3 => TFESC,
                _ => (x >> 8) as u8,
            };
            let _ = d.push(b);
        }
    }

    #[test]
    fn encode_escapes_and_frames() {
        let mut out = [0u8; 32];
        let n = encode(CMD_DATA, &[1, FEND, FESC, 2], &mut out);
        assert_eq!(out[..n], [FEND, 0, 1, FESC, TFEND, FESC, TFESC, 2, FEND]);
        let n = encode(CMD_RETURN, &[], &mut out);
        assert_eq!(out[..n], [FEND, 0xFF, FEND]);
    }

    #[test]
    fn encode_too_small_returns_zero() {
        let mut out = [0u8; 8];
        assert_eq!(encode(0, &[1, 2, 3, 4, 5, 6], &mut out), 0); // needs 9
        assert_eq!(encode(0, &[1, 2, 3, 4, 5], &mut out), 8);
        let mut tiny = [0u8; 1];
        assert_eq!(encode(0, &[], &mut tiny), 0);
        assert_eq!(encode(0, &[], &mut []), 0);
        // an escaped byte needs two slots
        let mut five = [0u8; 5];
        assert_eq!(encode(0, &[FEND, 1], &mut five), 0);
        let mut six = [0u8; 6];
        assert_eq!(encode(0, &[FEND, 1], &mut six), 6);
    }

    /// Protocol v2 response codes (`docs/kiss_modem_protocol.md`): the Set commands answer
    /// with the Get response, so 0x9C, 0x9E and 0xA0 are never sent.
    #[test]
    fn v2_response_codes() {
        assert_eq!(KISS_PROTOCOL_V2, 2);
        assert_eq!(KISS_FIRMWARE_VERSION, KISS_PROTOCOL_V2);
        assert_eq!(hw_resp(HW_CMD_GET_CAPABILITIES), 0x9B);
        assert_eq!(hw_resp(HW_CMD_GET_AGC_RESET_INTERVAL), 0x9D);
        assert_eq!(hw_resp(HW_CMD_GET_FEM_STATE), 0x9F);
        assert_eq!(hw_resp(HW_CMD_GET_RX_BOOSTED_GAIN), 0xA1);
        assert_eq!(
            HW_CAP_AGC_RESET | HW_CAP_FEM_RX_GAIN | HW_CAP_FEM_TX_GAIN | HW_CAP_RX_BOOSTED_GAIN,
            0x0F
        );
        assert_eq!(HW_FEM_RX_GAIN | HW_FEM_TX_GAIN, 0x03);
        assert_eq!(HW_ERR_UNSUPPORTED, 0x08);
    }

    #[test]
    fn agc_reset_interval_rounds_down_and_caps() {
        assert_eq!(agc_reset_interval(0), Some(0));
        for s in 1..4 {
            assert_eq!(agc_reset_interval(s), Some(0), "{s} disables");
        }
        assert_eq!(agc_reset_interval(4), Some(4));
        assert_eq!(agc_reset_interval(31), Some(28));
        assert_eq!(
            agc_reset_interval(KISS_AGC_RESET_DEFAULT_SEC),
            Some(KISS_AGC_RESET_DEFAULT_SEC)
        );
        assert_eq!(agc_reset_interval(1019), Some(1016));
        assert_eq!(agc_reset_interval(1020), Some(1020));
        assert_eq!(agc_reset_interval(1021), None);
        assert_eq!(agc_reset_interval(u16::MAX), None);
    }

    #[test]
    fn encode_hardware_prepends_sub_cmd() {
        let mut out = [0u8; 16];
        let n = encode_hardware(HW_RESP_ERROR, &[HW_ERR_TX_BUSY], &mut out);
        assert_eq!(out[..n], [FEND, 0x06, 0xF1, 0x07, FEND]);
        // sub-command and data are escaped too
        let n = encode_hardware(FEND, &[FESC], &mut out);
        assert_eq!(out[..n], [FEND, 0x06, FESC, TFEND, FESC, TFESC, FEND]);
        assert_eq!(hw_resp(HW_CMD_GET_IDENTITY), 0x81);
        assert_eq!(hw_resp(HW_CMD_GET_SIGNAL_REPORT), 0x9A);
    }

    #[test]
    fn encode_hardware_data_limit() {
        let mut out = [0u8; KISS_MAX_ENCODED_FRAME_SIZE];
        let ok = [FEND; KISS_MAX_FRAME_SIZE];
        assert_eq!(
            encode_hardware(1, &ok, &mut out),
            2 + 1 + 1 + 2 * KISS_MAX_FRAME_SIZE
        );
        let over = [FEND; KISS_MAX_FRAME_SIZE + 1];
        assert_eq!(encode_hardware(1, &over, &mut out), 0);
    }

    #[test]
    fn round_trip_through_decoder_all_bytes() {
        let data: Vec<u8> = (0..=255u8).collect();
        let mut out = [0u8; KISS_MAX_ENCODED_FRAME_SIZE];
        let n = encode(CMD_DATA, &data, &mut out);
        assert!(n > 0);
        assert_eq!(decode_all(&out[..n]), [(0, data)]);
    }
}
