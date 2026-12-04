//! Bridge additions to the oracle C ABI (`oracle/include/mcx.h`): upstream `helpers/bridges/*.cpp`.
//! Safe wrappers. Each call builds a fresh bridge, so there is no state to carry.

use serde_json::Value;
use std::ffi::CString;
use std::os::raw::c_char;

unsafe extern "C" {
    fn mcx_up_bridge_fletcher(d: *const u8, n: usize) -> u16;
    fn mcx_up_bridge_rs232_tx(raw: *const u8, n: usize, out: *mut c_char, cap: usize) -> usize;
    fn mcx_up_bridge_rs232_rx(
        inp: *const u8,
        n: usize,
        now: u32,
        delay: u16,
        out: *mut c_char,
        cap: usize,
    ) -> usize;
    fn mcx_up_bridge_espnow_tx(
        secret: *const c_char,
        raw: *const u8,
        n: usize,
        out: *mut c_char,
        cap: usize,
    ) -> usize;
    fn mcx_up_bridge_espnow_rx(
        secret: *const c_char,
        frame: *const u8,
        n: usize,
        now: u32,
        delay: u16,
        out: *mut c_char,
        cap: usize,
    ) -> usize;
}

/// Calls `f(out, cap)` with a buffer big enough for its JSON and parses it.
fn json(f: impl Fn(*mut c_char, usize) -> usize) -> Value {
    let mut cap = 4096;
    loop {
        let mut buf = vec![0u8; cap];
        let n = f(buf.as_mut_ptr().cast(), cap);
        if n < cap {
            buf.truncate(n);
            return serde_json::from_slice(&buf).expect("bridge oracle JSON");
        }
        cap = n + 1;
    }
}

fn cstr(secret: &[u8]) -> CString {
    CString::new(secret).expect("a bridge secret has no NUL")
}

/// `BridgeBase::fletcher16`.
pub fn up_fletcher16(data: &[u8]) -> u16 {
    // SAFETY: the pointer and length describe `data`, which outlives the call.
    unsafe { mcx_up_bridge_fletcher(data.as_ptr(), data.len()) }
}

/// `RS232Bridge::sendPacket` on the packet `raw` parses to (see `mcx.h` for the result).
pub fn up_rs232_tx(raw: &[u8]) -> Value {
    // SAFETY: `raw` is valid for its length; `out` is a buffer of `cap` bytes.
    json(|out, cap| unsafe { mcx_up_bridge_rs232_tx(raw.as_ptr(), raw.len(), out, cap) })
}

/// `RS232Bridge::loop` over `input` as the serial RX bytes.
pub fn up_rs232_rx(input: &[u8], now: u32, delay: u16) -> Value {
    // SAFETY: as `up_rs232_tx`.
    json(|out, cap| unsafe {
        mcx_up_bridge_rs232_rx(input.as_ptr(), input.len(), now, delay, out, cap)
    })
}

/// `ESPNowBridge::sendPacket` on the packet `raw` parses to; `secret` is 1 to 15 bytes, no NUL.
pub fn up_espnow_tx(secret: &[u8], raw: &[u8]) -> Value {
    let s = cstr(secret);
    // SAFETY: `s` is NUL-terminated and outlives the call; the rest as `up_rs232_tx`.
    json(|out, cap| unsafe {
        mcx_up_bridge_espnow_tx(s.as_ptr(), raw.as_ptr(), raw.len(), out, cap)
    })
}

/// `ESPNowBridge::onDataRecv` with `frame`.
pub fn up_espnow_rx(secret: &[u8], frame: &[u8], now: u32, delay: u16) -> Value {
    let s = cstr(secret);
    // SAFETY: as `up_espnow_tx`.
    json(|out, cap| unsafe {
        mcx_up_bridge_espnow_rx(
            s.as_ptr(),
            frame.as_ptr(),
            frame.len(),
            now,
            delay,
            out,
            cap,
        )
    })
}
