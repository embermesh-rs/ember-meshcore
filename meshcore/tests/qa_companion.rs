//! QA: every companion decode fn on hostile frames; decode -> encode -> decode stability.
#![allow(missing_docs)]
mod qa_common;
use meshcore::companion::*;
use meshcore::consts::MAX_FRAME_SIZE;
use qa_common::Rng;

fn frames(r: &mut Rng, n: usize) -> Vec<Vec<u8>> {
    let mut v = vec![vec![], vec![0], vec![0xFF]];
    for i in 0..n {
        let len = match i % 4 {
            0 => r.below(12),
            1 => MAX_FRAME_SIZE - 2 + r.below(5),
            2 => r.below(MAX_FRAME_SIZE + 1),
            _ => r.below(400),
        };
        let mut f = r.bytes(len);
        if !f.is_empty() {
            f[0] = (r.below(80)) as u8;
            if i % 9 == 0 && f.len() > 1 {
                f[1] = [0, 1, 2, 0xFF, 0x3F, 0x40, 0x80][r.below(7)];
            }
        }
        v.push(f);
    }
    v
}

/// decode -> encode -> decode must reproduce the value whenever encode accepts it.
macro_rules! rt {
    ($frame:expr, $dec:expr) => {{
        if let Some(x) = $dec($frame).filter(|_| $frame.len() <= MAX_FRAME_SIZE) {
            let mut out = [0u8; MAX_FRAME_SIZE + 64];
            if let Some(n) = x.encode(&mut out) {
                assert_eq!($dec(&out[..n]), Some(x), "roundtrip, frame {:02x?}", $frame);
            }
        }
    }};
}

#[test]
fn all_decoders_survive_hostile_frames_and_roundtrip() {
    let mut r = Rng(0xC0FFEE);
    for f in frames(&mut r, 60_000) {
        let f = &f[..];
        for code in 0..=255u8 {
            if code % 16 == f.first().copied().unwrap_or(0) % 16 || code < 4 {
                let _ = PubKeyFrame::decode(code, f);
                let _ = BytesFrame::decode(code, f);
                let _ = Bytes64Frame::decode(code, f);
                let _ = PrefixedResponse::decode(code, f);
            }
        }
        let _ = ContactFrame::decode_update(f, 1, 2, 3);
        rt!(f, DeviceInfo::decode);
        rt!(f, SelfInfo::decode);
        rt!(f, SentFrame::decode);
        rt!(f, CurrTime::decode);
        rt!(f, BattAndStorage::decode);
        rt!(f, TuningParams::decode);
        rt!(f, AutoAddConfig::decode);
        rt!(f, SendConfirmed::decode);
        rt!(f, ChannelInfo::decode);
        rt!(f, Stats::decode);
        rt!(f, ContactMsg::decode);
        rt!(f, ChannelMsg::decode);
        rt!(f, LogRxData::decode);
        rt!(f, LoginSuccess::decode);
        rt!(f, LoginFail::decode);
        rt!(f, BinaryResponse::decode);
        rt!(f, PathDiscoveryResponse::decode);
        rt!(f, ControlData::decode);
        rt!(f, RawData::decode);
        rt!(f, TraceData::decode);
        rt!(f, AdvertPath::decode);
        rt!(f, ChannelDataRecv::decode);
        rt!(f, DefaultFloodScope::decode);
        rt!(f, DeviceQuery::decode);
        rt!(f, AppStart::decode);
        rt!(f, SendTxtMsg::decode);
        rt!(f, SendChannelTxtMsg::decode);
        rt!(f, SendChannelData::decode);
        rt!(f, SetChannel::decode);
        rt!(f, SendTracePath::decode);
        rt!(f, SetDefaultFloodScope::decode);
        rt!(f, SetFloodScopeKey::decode);
        if let Some(it) = decode_allowed_repeat_freq(f) {
            let v: Vec<_> = it.collect();
            assert!(v.len() * 8 <= f.len());
        }
        if let Some(c) =
            ContactFrame::decode_update(f, 0, 0, 0).filter(|_| f.len() <= MAX_FRAME_SIZE)
        {
            let mut out = [0u8; 200];
            if let Some(n) = c.encode(&mut out) {
                let d = ContactFrame::decode_update(&out[..n], 9, 9, 9).unwrap();
                assert_eq!(d, c);
            }
        }
    }
}

#[test]
fn exhaustive_truncation_of_valid_frames_never_panics() {
    // Start from a maximal-looking frame for each leading code and cut it at every length.
    let mut r = Rng(42);
    for code in 0..=255u8 {
        let mut full = r.bytes(MAX_FRAME_SIZE);
        full[0] = code;
        for sub in [0u8, 1, 2] {
            full[1] = sub;
            for n in 0..=full.len() {
                let f = &full[..n];
                let _ = DeviceInfo::decode(f);
                let _ = SelfInfo::decode(f);
                let _ = Stats::decode(f);
                let _ = ContactMsg::decode(f);
                let _ = ChannelMsg::decode(f);
                let _ = TraceData::decode(f);
                let _ = PathDiscoveryResponse::decode(f);
                let _ = SendChannelData::decode(f);
                let _ = ChannelDataRecv::decode(f);
                let _ = AdvertPath::decode(f);
                let _ = LogRxData::decode(f);
                let _ = SendTracePath::decode(f);
                let _ = ContactFrame::decode_update(f, 0, 0, 0);
                let _ = decode_allowed_repeat_freq(f).map(|i| i.count());
            }
        }
    }
}

#[test]
fn encoders_never_panic_on_tiny_or_oversize_buffers() {
    let mut r = Rng(3);
    let big = r.bytes(400);
    for cap in 0..=MAX_FRAME_SIZE + 4 {
        let mut out = vec![0u8; cap];
        let _ = encode_ok(&mut out);
        let _ = encode_disabled(&mut out);
        let _ = encode_err(3, &mut out);
        let _ = encode_code_only(5, &mut out);
        let _ = BytesFrame {
            code: 11,
            data: &big,
        }
        .encode(&mut out);
        let _ = SelfInfo {
            adv_type: 1,
            tx_power_dbm: 1,
            max_tx_power: 1,
            pub_key: [0; 32],
            lat: 0,
            lon: 0,
            multi_acks: 0,
            advert_loc_policy: 0,
            telemetry_modes: 0,
            manual_add_contacts: 0,
            freq_khz: 0,
            bw_hz: 0,
            sf: 0,
            cr: 0,
            name: &big[..cap.min(200)],
        }
        .encode(&mut out);
        let _ = ContactMsg {
            v3: true,
            snr_x4: 0,
            sender_prefix: [0; 6],
            path_len: 0,
            txt_type: 0,
            timestamp: 0,
            data: &big,
        }
        .encode(&mut out);
        let ranges: Vec<(u32, u32)> = (0..100).map(|i| (i, i + 1)).collect();
        if let Some(n) = encode_allowed_repeat_freq(&ranges, &mut out) {
            assert!(n <= MAX_FRAME_SIZE);
        }
    }
}

#[test]
fn strzcpy_never_panics_and_always_terminates() {
    let mut r = Rng(8);
    for _ in 0..2000 {
        let s = r.upto(100);
        let a: [u8; 1] = strzcpy(&s);
        assert_eq!(a, [0]);
        let b: [u8; 8] = strzcpy(&s);
        assert_eq!(b[7], 0);
        let _: [u8; 0] = strzcpy(&s);
    }
}
