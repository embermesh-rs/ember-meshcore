//! Airtime suite: ZephCore `LoRaRadio::getEstAirtimeFor`.

use super::{Value, emit};
use crate::ffi::{zc_airtime_ms, zc_preamble};
use serde_json::json;

/// Suite description.
pub const DESCRIPTION: &str =
    "ZephCore LoRaRadio::getEstAirtimeFor (milliseconds, uint32 truncation of float math)";

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let lens = [1, 2, 5, 10, 16, 20, 32, 50, 64, 100, 128, 184, 200, 255];
    let few = [1, 64, 255];
    let bws: [f32; 4] = [62.5, 125.0, 250.0, 500.0];
    let mut n = 0;
    let mut add = |sf: u8, bw: f32, cr: u8, len: i32, sx: bool, out: &mut Vec<Value>| {
        let ms = zc_airtime_ms(sf, bw, cr, len, sx);
        let input = json!({"sf": sf, "bw_khz": bw, "cr": cr, "len": len, "sx127x": sx});
        emit(
            out,
            &format!("airtime/{n}"),
            "airtime",
            input,
            None,
            Some(json!({"preamble_symbols": zc_preamble(sf), "ms": ms})),
            None,
        );
        n += 1;
    };
    for sf in 7..=12u8 {
        for bw in bws {
            for cr in 5..=8u8 {
                for len in lens {
                    add(sf, bw, cr, len, false, &mut out);
                }
                for len in few {
                    add(sf, bw, cr, len, true, &mut out);
                }
            }
        }
    }
    // SF5/SF6 only exist on the non-SX127x ops tables (SX127x clamps to SF6), and clamping is part of the contract.
    for sf in [5u8, 6] {
        for bw in [125.0f32, 500.0] {
            for cr in [5u8, 8] {
                for len in few {
                    add(sf, bw, cr, len, false, &mut out);
                    add(sf, bw, cr, len, true, &mut out);
                }
            }
        }
    }
    // Out-of-range inputs clamped by the function: SF4/13, CR4/9, BW below 7 kHz.
    for (sf, bw, cr) in [
        (4u8, 125.0f32, 5u8),
        (13, 125.0, 5),
        (7, 125.0, 4),
        (7, 125.0, 9),
        (7, 3.0, 5),
        (7, 100.0, 5),
    ] {
        add(sf, bw, cr, 64, false, &mut out);
    }
    out
}
