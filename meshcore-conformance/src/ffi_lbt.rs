//! Safe wrappers over the ZephCore listen-before-talk functions of the oracle
//! (`mcx_zc_lbt_*` in `oracle/include/mcx.h`, `oracle/src/lbt_harness.cpp`).

use std::ffi::{CString, c_char};
use std::os::raw::c_int;

unsafe extern "C" {
    fn mcx_zc_lbt_slots(est: f32) -> u32;
    fn mcx_zc_lbt_delay_ms(window_ms: u32, slot_ms: u32, rnd: u32) -> u32;
    fn mcx_zc_lbt_status(
        now: u32,
        busy_start: u32,
        streak_max: u32,
        refusals: u8,
        forced: u32,
        radio_text: *const c_char,
        cap: c_int,
        out: *mut c_char,
    ) -> c_int;
}

/// `mesh::lbtBackoffSlots(est)`.
pub fn zc_lbt_slots(est: f32) -> u32 {
    // SAFETY: plain value call.
    unsafe { mcx_zc_lbt_slots(est) }
}

/// `mesh::lbtBackoffDelayMs(window_ms, slot_ms, rnd)`.
pub fn zc_lbt_delay_ms(window_ms: u32, slot_ms: u32, rnd: u32) -> u32 {
    // SAFETY: plain value call.
    unsafe { mcx_zc_lbt_delay_ms(window_ms, slot_ms, rnd) }
}

/// The dispatcher state `formatLbtStatus` reads.
#[derive(Clone, Copy)]
pub struct LbtState {
    /// The clock (`getMillis()`).
    pub now: u32,
    /// `lbt_busy_start` (0 = no streak).
    pub busy_start: u32,
    /// `lbt_streak_max`.
    pub streak_max: u32,
    /// `lbt_refusals`.
    pub refusals: u8,
    /// `lbt_forced`.
    pub forced: u32,
}

/// `Dispatcher::formatLbtStatus(buf, cap)` with `radio_text` as the radio's `formatLbtCounters` output
/// (`None`: it returns 0). Returns the function's result and the buffer text up to the NUL (empty for a
/// result of 0 or `cap <= 0`). Asserts that no byte past `cap` was written.
pub fn zc_lbt_status(s: &LbtState, radio_text: Option<&[u8]>, cap: i32) -> (i32, Vec<u8>) {
    let text = radio_text.map(|t| CString::new(t).expect("no NUL in the radio text"));
    let n = cap.max(1) as usize;
    let mut buf = vec![0xAAu8; n + 16];
    // SAFETY: `buf` holds at least max(cap, 1) bytes; the text is NUL-terminated or null.
    let ret = unsafe {
        mcx_zc_lbt_status(
            s.now,
            s.busy_start,
            s.streak_max,
            s.refusals,
            s.forced,
            text.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            cap,
            buf.as_mut_ptr().cast(),
        )
    };
    assert!(
        buf[n..].iter().all(|&b| b == 0xAA),
        "formatLbtStatus wrote past cap {cap}"
    );
    let out = if cap <= 0 || ret == 0 {
        Vec::new()
    } else {
        let end = buf[..n]
            .iter()
            .position(|&b| b == 0)
            .expect("NUL within cap");
        buf[..end].to_vec()
    };
    (ret, out)
}
