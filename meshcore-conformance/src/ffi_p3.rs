//! ZephCore prefs, base64 and companion additions to the oracle C ABI (`oracle/include/mcx.h`) and safe wrappers.

use std::os::raw::c_int;

/// `MCX_PREFS_*` role of a prefs.json case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefsRole {
    /// `companionPrefsToJson` / `FromJson`.
    Companion = 0,
    /// `serverPrefsToJson` / `FromJson`, repeater defaults.
    Repeater = 1,
    /// `serverPrefsToJson` / `FromJson`, room server defaults.
    Room = 2,
}

unsafe extern "C" {
    fn mcx_zc_prefs_json(
        role: c_int,
        input: *const u8,
        in_len: usize,
        has_in: c_int,
        load_ok: *mut c_int,
        out: *mut u8,
        cap: usize,
    ) -> usize;
}

unsafe extern "C" {
    fn mcx_zc_prefs_json_guard(
        role: c_int,
        input: *const u8,
        in_len: usize,
        has_in: c_int,
        load_ok: *mut c_int,
        out: *mut u8,
        cap: usize,
    ) -> usize;
}

/// As [`zc_prefs_json`], with `helpers/PrefsJson.cpp` built as a GPS guard build
/// (`CONFIG_ZEPHCORE_GPS_GUARD`: `gps.fence` and `gps.guard`).
pub fn zc_prefs_json_guard(role: PrefsRole, input: Option<&[u8]>) -> (bool, Vec<u8>) {
    let mut ok: c_int = 0;
    let mut out = vec![0u8; 8192];
    let (p, n) = input.map_or((std::ptr::null(), 0), |s| (s.as_ptr(), s.len()));
    // SAFETY: pointers are valid for the given lengths; the oracle writes at most `cap` bytes.
    let len = unsafe {
        mcx_zc_prefs_json_guard(
            role as c_int,
            p,
            n,
            c_int::from(input.is_some()),
            &mut ok,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert!(len <= out.len(), "prefs output too large");
    out.truncate(len);
    (ok != 0, out)
}

/// ZephCore: role defaults, optionally loaded from `input`, then saved. Returns `(load_ok, text)`.
pub fn zc_prefs_json(role: PrefsRole, input: Option<&[u8]>) -> (bool, Vec<u8>) {
    let mut ok: c_int = 0;
    let mut out = vec![0u8; 8192];
    let (p, n) = input.map_or((std::ptr::null(), 0), |s| (s.as_ptr(), s.len()));
    // SAFETY: pointers are valid for the given lengths; the oracle writes at most `cap` bytes.
    let len = unsafe {
        mcx_zc_prefs_json(
            role as c_int,
            p,
            n,
            c_int::from(input.is_some()),
            &mut ok,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert!(len <= out.len(), "prefs output too large");
    out.truncate(len);
    (ok != 0, out)
}

unsafe extern "C" {
    fn mcx_zc_cli_session(
        self_prv_pub: *const u8,
        neighbours: *const u8,
        nb: c_int,
        uptime_ms: i64,
        cmds: *const *const std::ffi::c_char,
        sender_ts: *const u32,
        n: c_int,
        out: *mut std::ffi::c_char,
        cap: usize,
    ) -> usize;
    fn mcx_zc_cli_ext(
        dc_restarts: u32,
        shutdown_reason: u8,
        cad_text: *const std::ffi::c_char,
        bootloader: *const std::ffi::c_char,
    );
}

/// What the harness board's `getBootloaderVersion` returns unless a session says otherwise.
pub const DEFAULT_BOOTLOADER: &str = "UF2 Bootloader 0.9.2";

/// Serialises sessions that set the process-wide `mcx_zc_cli_ext` state.
static CLI_EXT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// As [`zc_cli_session`], with the board/radio state the CLI reads set first: duty-cycle restarts,
/// the shutdown-reason code, the text the radio's `formatCadStatus` returns (`None`: unavailable)
/// and what the board's `getBootloaderVersion` returns (`None`: it returns false).
pub fn zc_cli_session_ext(
    self_prv_pub: &[u8; 96],
    neighbours: &[CliNeighbour],
    uptime_ms: i64,
    cmds: &[(&str, u32)],
    dc_restarts: u32,
    shutdown_reason: u8,
    cad_text: Option<&str>,
    bootloader: Option<&str>,
) -> Vec<serde_json::Value> {
    let _g = CLI_EXT.lock().unwrap_or_else(|e| e.into_inner());
    let cad = cad_text.map(|t| std::ffi::CString::new(t).expect("no NUL"));
    let bl = bootloader.map(|t| std::ffi::CString::new(t).expect("no NUL"));
    // SAFETY: the pointer is NUL-terminated or null and only read during the call.
    unsafe {
        mcx_zc_cli_ext(
            dc_restarts,
            shutdown_reason,
            cad.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            bl.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        );
    }
    let r = zc_cli_session(self_prv_pub, neighbours, uptime_ms, cmds);
    let default_bl = std::ffi::CString::new(DEFAULT_BOOTLOADER).expect("no NUL");
    // SAFETY: restores the defaults; the pointer is NUL-terminated and only read during the call.
    unsafe { mcx_zc_cli_ext(0, 0, std::ptr::null(), default_bl.as_ptr()) };
    r
}

unsafe extern "C" {
    fn mcx_zc_cli_lbt(contention_est: f32, lbt_win: u32, lbt_text: *const std::ffi::c_char);
}

/// As [`zc_cli_session`], with the listen-before-talk state the CLI reads set first: the contention
/// estimate and window in slots that `get txdelay` shows, and the text `get lbt.stats` shows (`None`:
/// unavailable).
pub fn zc_cli_session_lbt(
    self_prv_pub: &[u8; 96],
    neighbours: &[CliNeighbour],
    uptime_ms: i64,
    cmds: &[(&str, u32)],
    contention_est: f32,
    lbt_win: u32,
    lbt_text: Option<&str>,
) -> Vec<serde_json::Value> {
    let _g = CLI_EXT.lock().unwrap_or_else(|e| e.into_inner());
    let text = lbt_text.map(|t| std::ffi::CString::new(t).expect("no NUL"));
    // SAFETY: the pointer is NUL-terminated or null and only read during the call.
    unsafe {
        mcx_zc_cli_lbt(
            contention_est,
            lbt_win,
            text.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        );
    }
    let r = zc_cli_session(self_prv_pub, neighbours, uptime_ms, cmds);
    // SAFETY: restores the defaults.
    unsafe { mcx_zc_cli_lbt(0.0, 0, std::ptr::null()) };
    r
}

unsafe extern "C" {
    fn mcx_zc_cli_gps(found: c_int, guard_prefs: c_int);
}

/// As [`zc_cli_session`] on a board with a GPS and the GPS guard: `found` says the receiver
/// answered (`isGPSDetected`), and prefs.json is written as a guard build writes it. Steps that
/// start with `#` drive the receiver side (see `oracle/src/cli_harness.cpp`).
pub fn zc_cli_session_gps(
    self_prv_pub: &[u8; 96],
    neighbours: &[CliNeighbour],
    uptime_ms: i64,
    cmds: &[(&str, u32)],
    found: bool,
) -> Vec<serde_json::Value> {
    let _g = CLI_EXT.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: plain integers; the setting lasts until it is reset below.
    unsafe { mcx_zc_cli_gps(c_int::from(found), 1) };
    let r = zc_cli_session(self_prv_pub, neighbours, uptime_ms, cmds);
    // SAFETY: as above; back to the board without a receiver.
    unsafe { mcx_zc_cli_gps(0, 0) };
    r
}

/// One repeater neighbour of the CLI fixture.
#[derive(Clone, Copy, Debug)]
pub struct CliNeighbour {
    /// Public key.
    pub pub_key: [u8; 32],
    /// Advert timestamp.
    pub advert_ts: u32,
    /// Heard timestamp (RTC seconds).
    pub heard_ts: u32,
    /// SNR x4.
    pub snr: i8,
}

/// ZephCore repeater CLI session: a fresh repeater, then `cmds` (text, sender timestamp) in order.
/// Returns one JSON object per command (`reply`, `console`, `prefs` hex; `effects` text).
pub fn zc_cli_session(
    self_prv_pub: &[u8; 96],
    neighbours: &[CliNeighbour],
    uptime_ms: i64,
    cmds: &[(&str, u32)],
) -> Vec<serde_json::Value> {
    let mut nb = Vec::new();
    for n in neighbours {
        nb.extend_from_slice(&n.pub_key);
        nb.extend_from_slice(&n.advert_ts.to_le_bytes());
        nb.extend_from_slice(&n.heard_ts.to_le_bytes());
        nb.push(n.snr as u8);
    }
    let cstr: Vec<std::ffi::CString> = cmds
        .iter()
        .map(|(c, _)| std::ffi::CString::new(*c).expect("no NUL in command"))
        .collect();
    let ptrs: Vec<*const std::ffi::c_char> = cstr.iter().map(|c| c.as_ptr()).collect();
    let ts: Vec<u32> = cmds.iter().map(|c| c.1).collect();
    let mut out = vec![0u8; 4 << 20];
    // SAFETY: all pointers are valid for the lengths given; the oracle writes at most `cap` bytes.
    let len = unsafe {
        mcx_zc_cli_session(
            self_prv_pub.as_ptr(),
            nb.as_ptr(),
            neighbours.len() as c_int,
            uptime_ms,
            ptrs.as_ptr(),
            ts.as_ptr(),
            cmds.len() as c_int,
            out.as_mut_ptr().cast(),
            out.len(),
        )
    };
    assert!(len <= out.len(), "cli output too large");
    String::from_utf8_lossy(&out[..len])
        .lines()
        .map(|l| serde_json::from_str(l).expect("cli json"))
        .collect()
}

unsafe extern "C" {
    fn mcx_up_base64_decode_psk(psk: *const std::ffi::c_char, out: *mut u8) -> u32;
}

/// Upstream `decode_base64(psk, strlen(psk), out)` (densaugeo/base64 1.4.0). `psk` may contain a NUL;
/// decoding stops there as `strlen` does. Returns the decoded bytes.
pub fn up_base64_decode_psk(psk: &[u8]) -> Vec<u8> {
    let mut z = psk.to_vec();
    z.push(0);
    let mut out = vec![0u8; psk.len() + 4];
    // SAFETY: `z` is NUL-terminated; `out` holds at least strlen(psk) bytes, the decoder's maximum.
    let n = unsafe { mcx_up_base64_decode_psk(z.as_ptr().cast(), out.as_mut_ptr()) } as usize;
    assert!(n <= out.len());
    out.truncate(n);
    out
}

/// `mcx_comp_config` (see `oracle/include/mcx.h`).
#[repr(C)]
struct McxCompConfig {
    self_prv_pub: *const u8,
    rtc_base: u32,
    t_start: u32,
    t_end: u32,
    airtime_base_ms: u32,
    airtime_per_byte_ms: u32,
    rng: *const u8,
    rng_len: usize,
    connected: c_int,
    vcontact: c_int,
    boot_contacts: *const u8,
    n_boot_contacts: c_int,
    boot_blobs: *const u8,
    n_boot_blobs: c_int,
}

/// `mcx_comp_step`.
#[repr(C)]
struct McxCompStep {
    t: u32,
    kind: c_int,
    data: *const u8,
    len: c_int,
    snr: f32,
    rssi: f32,
}

/// `mcx_peer_req`.
#[repr(C)]
struct McxPeerReq {
    kind: c_int,
    peer_prv_pub: *const u8,
    dest_pub: *const u8,
    channel_secret: *const u8,
    ty: u8,
    data: *const u8,
    len: c_int,
    path: *const u8,
    path_len: u8,
    ack: u32,
    rtc: u32,
    route: c_int,
    flood_hops: c_int,
}

unsafe extern "C" {
    fn mcx_zc_companion_session(
        cfg: *const McxCompConfig,
        steps: *const McxCompStep,
        n_steps: c_int,
        out: *mut std::ffi::c_char,
        cap: usize,
    ) -> usize;
    fn mcx_zc_peer_packet(rq: *const McxPeerReq, out: *mut u8) -> c_int;
}

/// One companion session's fixture (`mcx_comp_config`).
#[derive(Clone, Debug)]
pub struct CompConfig {
    /// The stored identity, prv (64) || pub (32).
    pub self_prv_pub: [u8; 96],
    /// RTC at `t_start`, UNIX seconds.
    pub rtc_base: u32,
    /// First scripted millisecond.
    pub t_start: u32,
    /// Last scripted millisecond (inclusive).
    pub t_end: u32,
    /// Airtime model: `base + per_byte * len` ms.
    pub airtime_base_ms: u32,
    /// Airtime model, per byte.
    pub airtime_per_byte_ms: u32,
    /// Bytes the RNG replays (zeros after).
    pub rng: Vec<u8>,
    /// A client is connected from boot.
    pub connected: bool,
    /// `prefs.v_contact_enabled`.
    pub vcontact: bool,
    /// `contacts3` records present at boot (152 bytes each).
    pub boot_contacts: Vec<[u8; 152]>,
    /// `adv_blobs` entries present at boot: raw advert packets (flood header, empty path).
    pub boot_blobs: Vec<Vec<u8>>,
}

/// What a scripted step does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompStepKind {
    /// A frame from the app.
    App = 0,
    /// A frame on the radio.
    Rx = 1,
    /// A client connects.
    Connect = 2,
    /// The last client leaves.
    Disconnect = 3,
}

/// One scripted step.
#[derive(Clone, Debug)]
pub struct CompStep {
    /// Millisecond.
    pub t: u32,
    /// Kind.
    pub kind: CompStepKind,
    /// Frame bytes (app or radio).
    pub data: Vec<u8>,
    /// Radio SNR.
    pub snr: f32,
    /// Radio RSSI.
    pub rssi: f32,
}

/// ZephCore companion session: boot, then the steps. Returns `n_steps + 1` JSON objects (boot, then
/// one per step): `app` and `tx` (hex frames), `effects` (text).
pub fn zc_companion_session(cfg: &CompConfig, steps: &[CompStep]) -> Vec<serde_json::Value> {
    let contacts: Vec<u8> = cfg.boot_contacts.iter().flatten().copied().collect();
    let mut blobs = Vec::new();
    for b in &cfg.boot_blobs {
        blobs.push(u8::try_from(b.len()).expect("blob fits a byte length"));
        blobs.extend_from_slice(b);
    }
    let c = McxCompConfig {
        self_prv_pub: cfg.self_prv_pub.as_ptr(),
        rtc_base: cfg.rtc_base,
        t_start: cfg.t_start,
        t_end: cfg.t_end,
        airtime_base_ms: cfg.airtime_base_ms,
        airtime_per_byte_ms: cfg.airtime_per_byte_ms,
        rng: cfg.rng.as_ptr(),
        rng_len: cfg.rng.len(),
        connected: c_int::from(cfg.connected),
        vcontact: c_int::from(cfg.vcontact),
        boot_contacts: contacts.as_ptr(),
        n_boot_contacts: cfg.boot_contacts.len() as c_int,
        boot_blobs: blobs.as_ptr(),
        n_boot_blobs: cfg.boot_blobs.len() as c_int,
    };
    let st: Vec<McxCompStep> = steps
        .iter()
        .map(|s| McxCompStep {
            t: s.t,
            kind: s.kind as c_int,
            data: s.data.as_ptr(),
            len: s.data.len() as c_int,
            snr: s.snr,
            rssi: s.rssi,
        })
        .collect();
    let mut out = vec![0u8; 8 << 20];
    // SAFETY: every pointer is valid for its length; the oracle writes at most `cap` bytes.
    let len = unsafe {
        mcx_zc_companion_session(
            &c,
            st.as_ptr(),
            st.len() as c_int,
            out.as_mut_ptr().cast(),
            out.len(),
        )
    };
    assert!(len <= out.len(), "companion output too large");
    String::from_utf8_lossy(&out[..len])
        .lines()
        .map(|l| serde_json::from_str(l).expect("companion json"))
        .collect()
}

/// What a peer builds (`MCX_PEER_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// `createAdvert(peer, data)`.
    Advert = 0,
    /// `createDatagram(ty, dest, ECDH, data)`.
    Datagram = 1,
    /// `createGroupDatagram(ty, channel, data)`.
    Group = 2,
    /// `createPathReturn(dest, secret, path, path_len, ty, data)`.
    Path = 3,
    /// `createAck(ack)`.
    Ack = 4,
    /// `createRawData(data)`.
    Raw = 6,
    /// `createControlData(data)`.
    Control = 7,
}

/// A packet a peer node builds with ZephCore's `mesh::Mesh`.
#[derive(Clone, Debug)]
pub struct PeerReq {
    /// Kind.
    pub kind: PeerKind,
    /// The peer, prv (64) || pub (32).
    pub peer_prv_pub: [u8; 96],
    /// Destination public key.
    pub dest_pub: [u8; 32],
    /// Group channel secret (16 bytes).
    pub channel_secret: [u8; 16],
    /// Payload type (datagram, group) or extra type (path).
    pub ty: u8,
    /// Plaintext / app data / extra.
    pub data: Vec<u8>,
    /// Path being returned (path kind), encoded length `path_len`.
    pub path: Vec<u8>,
    /// Encoded path length (path kind).
    pub path_len: u8,
    /// ACK CRC.
    pub ack: u32,
    /// Peer's RTC (advert timestamp).
    pub rtc: u32,
    /// Route: flood (`Some(hops)`, 1-byte hashes) or direct zero hop (`None`).
    pub flood_hops: Option<u8>,
}

/// Builds the wire bytes of `rq`.
pub fn zc_peer_packet(rq: &PeerReq) -> Vec<u8> {
    let r = McxPeerReq {
        kind: rq.kind as c_int,
        peer_prv_pub: rq.peer_prv_pub.as_ptr(),
        dest_pub: rq.dest_pub.as_ptr(),
        channel_secret: rq.channel_secret.as_ptr(),
        ty: rq.ty,
        data: rq.data.as_ptr(),
        len: rq.data.len() as c_int,
        path: rq.path.as_ptr(),
        path_len: rq.path_len,
        ack: rq.ack,
        rtc: rq.rtc,
        route: c_int::from(rq.flood_hops.is_none()),
        flood_hops: c_int::from(rq.flood_hops.unwrap_or(0)),
    };
    let mut out = vec![0u8; 512];
    // SAFETY: pointers valid for their lengths; a packet is at most 255 bytes on the wire.
    let n = unsafe { mcx_zc_peer_packet(&r, out.as_mut_ptr()) };
    assert!(n > 0, "peer packet refused");
    out.truncate(n as usize);
    out
}
