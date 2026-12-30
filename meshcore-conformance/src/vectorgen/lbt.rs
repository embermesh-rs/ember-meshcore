//! ZephCore listen-before-talk slot model: `mesh::lbtBackoffSlots` and `mesh::lbtBackoffDelayMs`
//! (`include/mesh/LbtBackoff.h`, compiled in place) and `Dispatcher::formatLbtStatus` (function text
//! extracted from `src/Dispatcher.cpp`), through `oracle/src/lbt_harness.cpp`. The model is described in
//! `vectors/README.md` ("lbt.json").
//!
//! Every expected value comes from the C++ functions. The inputs are chosen here: edge values of each
//! parameter, a sweep, and fixed-seed filler. The radio part of a status line is an input (the text the
//! radio's `formatLbtCounters` would write), not oracle output.

use super::{Rng, Sources, emit, hex};
use crate::ffi_lbt::{LbtState, zc_lbt_delay_ms, zc_lbt_slots, zc_lbt_status};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "ZephCore LBT slot model: lbtBackoffSlots(est), lbtBackoffDelayMs(window, slot, rnd) and Dispatcher::formatLbtStatus (the `get lbt.stats` text) over edge grids";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/include/mesh/LbtBackoff.h",
        "zephcore/src/Dispatcher.cpp",
        "zephcore/include/mesh/Dispatcher.h",
    ],
    up_project: None,
    zc_project: Some(
        "ZephCore include/mesh/LbtBackoff.h (compiled in place) and the text of Dispatcher::formatLbtStatus extracted from src/Dispatcher.cpp, over a stand-in Dispatcher and Radio (oracle/src/lbt_harness.cpp)",
    ),
};

fn est_json(est: f32) -> Value {
    let v = if est.is_nan() {
        json!("nan")
    } else if est.is_infinite() {
        json!(if est > 0.0 { "inf" } else { "-inf" })
    } else {
        json!(est)
    };
    json!({"est_bits": est.to_bits(), "est": v})
}

fn slots_cases(out: &mut Vec<Value>) {
    let mut n = 0usize;
    let mut add = |label: &str, est: f32, out: &mut Vec<Value>| {
        emit(
            out,
            &format!("lbt/slots/{n:03}-{label}"),
            "lbt_slots",
            est_json(est),
            None,
            Some(json!({"slots": zc_lbt_slots(est)})),
            None,
        );
        n += 1;
    };
    // Not a positive number: the window is the minimum (the estimate has not warmed up).
    for (l, e) in [
        ("nan", f32::NAN),
        ("nan-negative", f32::from_bits(0xffc0_0000)),
        ("nan-payload", f32::from_bits(0x7f80_0001)),
        ("minus-inf", f32::NEG_INFINITY),
        ("minus-one", -1.0),
        ("minus-tiny", -f32::MIN_POSITIVE),
        ("minus-zero", -0.0),
        ("zero", 0.0),
        ("denormal", f32::from_bits(1)),
        ("min-positive", f32::MIN_POSITIVE),
    ] {
        add(l, e, out);
    }
    // Fractions, and the points where 2*est+2 is 10 (est 4, the minimum window before ZephCore 1.19.2) and
    // where it reaches the minimum window of 16 slots (est 7).
    for (l, e) in [
        ("tenth", 0.1),
        ("half", 0.5),
        ("one", 1.0),
        ("three-nine-nine", 3.99),
        ("four", 4.0),
        ("four-quarter", 4.25),
        ("four-half", 4.5),
        ("five", 5.0),
        ("ten-half", 10.5),
        ("twenty", 20.0),
        ("thirty-point-nine", 30.9),
        ("thirty-one", 31.0),
        ("thirty-one-half", 31.5),
        ("thirty-two", 32.0),
        ("sixty-two-half", 62.5),
        ("sixty-three", 63.0),
        ("sixty-three-point-nine", 63.9),
    ] {
        add(l, e, out);
    }
    // One representable step either side of each point: 4 (2*est+2 = 10), 31.5 (65 slots), 64.
    for (l, b) in [
        ("four", 4.0f32),
        ("thirty-one-half", 31.5),
        ("sixty-four", 64.0),
    ] {
        add(&format!("{l}-below"), f32::from_bits(b.to_bits() - 1), out);
        add(&format!("{l}-above"), f32::from_bits(b.to_bits() + 1), out);
    }
    // At and above the largest window: the cap, whatever the estimate.
    for (l, e) in [
        ("sixty-four", 64.0),
        ("sixty-five", 65.0),
        ("hundred", 100.0),
        ("million", 1.0e6),
        ("two-pow-31", 2147483648.0),
        ("two-pow-32", 4294967296.0),
        ("max", f32::MAX),
        ("inf", f32::INFINITY),
    ] {
        add(l, e, out);
    }
    // A sweep in quarters over the whole range, then fixed-seed filler.
    for k in 0..=280u32 {
        add(&format!("sweep-{k}"), k as f32 * 0.25, out);
    }
    let mut r = Rng(0x4c42_545f_534c_4f54);
    for k in 0..60 {
        let est = (r.below(70_000) as f32) / 1000.0;
        add(&format!("filler-{k}"), est, out);
    }
    // The boundary of the 16-slot minimum window (est 7), appended so the ids above stay as they are.
    add("seven-below", f32::from_bits(7.0f32.to_bits() - 1), out);
    add("seven-above", f32::from_bits(7.0f32.to_bits() + 1), out);
    add("seven-half", 7.5, out);
    add("eight", 8.0, out);
}

fn delay_cases(out: &mut Vec<Value>) {
    let mut n = 0usize;
    let mut add = |window: u32, slot: u32, rnd: u32, out: &mut Vec<Value>| {
        emit(
            out,
            &format!("lbt/delay/{n:04}"),
            "lbt_delay",
            json!({"window_ms": window, "slot_ms": slot, "rnd": rnd}),
            None,
            Some(json!({"ms": zc_lbt_delay_ms(window, slot, rnd)})),
            None,
        );
        n += 1;
    };
    let mut r = Rng(0x4c42_545f_444c_5931);
    let windows = [
        0u32,
        1,
        2,
        3,
        10,
        19,
        20,
        99,
        100,
        120,
        640,
        1000,
        0xFFFF_FFFF,
    ];
    // slot 0 selects the fallback slot; 0xFFFFFFFF makes the product wrap.
    let slot_list = [0u32, 1, 2, 3, 7, 10, 12, 35, 64, 100, 641, 0xFFFF_FFFF];
    for &w in &windows {
        for &s in &slot_list {
            let eff = if s == 0 { 10 } else { s };
            let slots = (w / eff).max(2);
            let rnds = [
                0,
                1,
                slots - 1,
                slots,
                slots.wrapping_add(1),
                0xFFFF_FFFF,
                r.next_u64() as u32,
            ];
            for rnd in rnds {
                add(w, s, rnd, out);
            }
        }
    }
    // What the dispatcher passes: window = slot * lbtBackoffSlots(est), slots 10 and 11 (below
    // the 16-slot minimum of ZephCore 1.19.2), 20, 64.
    for slot in [6u32, 10, 12, 19, 35, 70, 134] {
        for slots in [10u32, 11, 20, 64] {
            for rnd in [0, slots - 1, slots, 0xFFFF_FFFE, r.next_u64() as u32] {
                add(slot * slots, slot, rnd, out);
            }
        }
    }
    // The dispatcher's draw is nextInt(0, 0xFFFFFFFF) = x % 0xFFFFFFFF: rnd never reaches 0xFFFFFFFF there,
    // but the function takes any 32-bit value.
    for rnd in [0x7FFF_FFFFu32, 0x8000_0000, 0x1234_5678, 0xDEAD_BEEF] {
        add(120, 12, rnd, out);
    }
    // The cold window of 16 slots.
    for slot in [10u32, 12, 35] {
        for rnd in [0, 15, 16, 0xFFFF_FFFE, r.next_u64() as u32] {
            add(slot * 16, slot, rnd, out);
        }
    }
}

/// The radio's counters text: `[clear, busy, busy %, rx, err, gate, slot ms, cad symbols]`.
fn counters(v: [u32; 8]) -> String {
    let [clr, busy, pct, rx, err, gate, slot, cad] = v;
    format!(" clr:{clr} busy:{busy}({pct}%) rx:{rx} err:{err} gate:{gate} slot:{slot}ms cad:{cad}s")
}

fn status_cases(out: &mut Vec<Value>) {
    let mut n = 0usize;
    let mut add =
        |label: &str, s: LbtState, text: Option<&str>, cap: i32, out: &mut Vec<Value>| -> i32 {
            let (ret, buf) = zc_lbt_status(&s, text.map(str::as_bytes), cap);
            emit(
                out,
                &format!("lbt/status/{n:03}-{label}"),
                "lbt_status",
                json!({
                    "now": s.now, "busy_start": s.busy_start, "streak_max": s.streak_max,
                    "refusals": s.refusals, "forced": s.forced,
                    "radio": text.map(|t| hex(t.as_bytes())), "cap": cap,
                }),
                None,
                Some(json!({"ret": ret, "text": hex(&buf)})),
                None,
            );
            n += 1;
            ret
        };
    let st = |now, busy_start, streak_max, refusals, forced| LbtState {
        now,
        busy_start,
        streak_max,
        refusals,
        forced,
    };
    let states: [(&str, LbtState); 9] = [
        ("idle", st(1_000_000, 0, 0, 0, 0)),
        ("streak-above-max", st(100_000, 95_000, 3_000, 4, 1)),
        ("streak-below-max", st(100_000, 99_000, 7_000, 12, 0)),
        ("streak-equals-max", st(100_000, 98_000, 2_000, 1, 0)),
        ("max-only", st(100_000, 0, 65_432, 0, 7)),
        (
            "saturated",
            st(0xFFFF_FFFF, 1, 0xFFFF_FFFF, 255, 0xFFFF_FFFF),
        ),
        ("clock-wrapped", st(5, 0xFFFF_FFF0, 0, 2, 0)),
        ("streak-zero", st(70_000, 70_000, 0, 1, 0)),
        ("busy-start-after-now", st(10, 20, 0, 3, 0)),
    ];
    let busy_pct = counters([120, 30, 20, 25, 1, 4, 12, 4]);
    let big = counters([
        u32::MAX,
        u32::MAX,
        100,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        16,
    ]);
    let none = " lbt:none gate:3 slot:10ms".to_string();
    let long = "z".repeat(300);
    let radios: [(&str, Option<&str>); 6] = [
        ("noradio", None),
        ("empty", Some("")),
        ("counters", Some(&busy_pct)),
        ("big", Some(&big)),
        ("none", Some(&none)),
        ("long", Some(&long)),
    ];
    // Every state with every radio text, in a buffer that fits (local console: 256 minus the "> ").
    for (sl, s) in &states {
        for (rl, t) in &radios {
            add(&format!("{sl}-{rl}-254"), *s, *t, 254, out);
        }
    }
    // Buffer sizes: around zero, tiny, and either side of each text's full length; the remote reply caps
    // (161 minus the header, minus the "> ").
    let s = states[1].1;
    for (rl, t) in &radios[..5] {
        let full = add(&format!("len-probe-{rl}"), s, *t, 1024, out);
        let prefix = add(&format!("len-probe-prefix-{rl}"), s, None, 1024, out);
        let mut caps: Vec<i32> = vec![
            -1, 0, 1, 2, 3, 8, 16, 24, 31, 32, 33, 40, 63, 64, 100, 154, 155, 156, 160,
        ];
        for base in [prefix, full] {
            for d in [-2i32, -1, 0, 1, 2] {
                caps.push(base + d);
            }
        }
        caps.sort_unstable();
        caps.dedup();
        for cap in caps {
            if cap == 1024 {
                continue;
            }
            add(&format!("{rl}-cap{cap}"), s, *t, cap, out);
        }
    }
    // The long text against the remote caps, and against the saturated state.
    for cap in [154, 156, 160, 161, 254] {
        add(
            &format!("long-remote-cap{cap}"),
            states[5].1,
            Some(&long),
            cap,
            out,
        );
        add(
            &format!("big-remote-cap{cap}"),
            states[5].1,
            Some(&big),
            cap,
            out,
        );
    }
    // Fixed-seed filler states.
    let mut r = Rng(0x4c42_545f_5354_4154);
    for k in 0..24 {
        let now = r.next_u64() as u32;
        let busy = if k % 4 == 0 { 0 } else { r.next_u64() as u32 };
        let s = st(
            now,
            busy,
            if k % 3 == 0 {
                0
            } else {
                r.next_u64() as u32 % 200_000
            },
            r.next_u64() as u8,
            if k % 5 == 0 {
                0
            } else {
                r.next_u64() as u32 % 5000
            },
        );
        let text = counters([
            r.next_u64() as u32 % 100_000,
            r.next_u64() as u32 % 100_000,
            r.next_u64() as u32 % 101,
            r.next_u64() as u32 % 50_000,
            r.next_u64() as u32 % 100,
            r.next_u64() as u32 % 1000,
            6 + r.next_u64() as u32 % 140,
            [4, 8, 16][(r.next_u64() % 3) as usize],
        ]);
        add(&format!("filler-{k}"), s, Some(&text), 254, out);
    }
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    slots_cases(&mut out);
    delay_cases(&mut out);
    status_cases(&mut out);
    out
}
