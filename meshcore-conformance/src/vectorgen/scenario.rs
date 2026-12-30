//! Scenario suite: event traces replayed into the real upstream Mesh/Dispatcher and the real ZephCore
//! Mesh/Dispatcher through the scripted environment of `oracle/src/script_radio.hpp`. The trace format and
//! the replay model are specified in `vectors/README.md` ("scenario.json").
//!
//! Inbound frames are inputs: they are produced by upstream peer nodes run on the same oracle (so they are
//! well-formed and correctly signed/encrypted), then pasted into the trace as hex.

use super::{Rng, Sources, emit, hex};
use crate::ffi::Oracle;
use crate::ffi_p2::{
    MeshConfig, MeshNode, MeshPolicy, MeshSend, RADIO_BUSY, RADIO_FAIL_NEXT, RADIO_LBT_SLOT,
    RADIO_REFUSE, RADIO_RX_END, RADIO_RX_START,
};
use serde_json::{Map, Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Scripted Mesh/Dispatcher scenarios: trace (RX frames, clock, RNG bytes, radio state, role sends) in, TX bytes + callbacks + times + final counters out; upstream Mesh vs ZephCore Mesh";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "src/Dispatcher.cpp",
        "src/Dispatcher.h",
        "src/Mesh.cpp",
        "src/Mesh.h",
        "src/helpers/StaticPoolPacketManager.cpp",
        "src/helpers/SimpleMeshTables.h",
    ],
    zephcore: &[
        "zephcore/src/Dispatcher.cpp",
        "zephcore/include/mesh/Dispatcher.h",
        "zephcore/src/Mesh.cpp",
        "zephcore/include/mesh/Mesh.h",
        "zephcore/src/ContentionTracker.cpp",
        "zephcore/include/mesh/ContentionTracker.h",
        "zephcore/src/StaticPoolPacketManager.cpp",
        "zephcore/include/mesh/SimpleMeshTables.h",
        "zephcore/include/mesh/Maintenance.h",
        "zephcore/include/mesh/LbtBackoff.h",
        "zephcore/src/Utils.cpp",
    ],
    up_project: Some(
        "MeshCore src/Dispatcher.cpp, Mesh.cpp, helpers/StaticPoolPacketManager.cpp (32 packets), SimpleMeshTables (+ Identity, Utils, orlp, rweather)",
    ),
    zc_project: Some(
        "ZephCore src/Dispatcher.cpp, Mesh.cpp, ContentionTracker.cpp, StaticPoolPacketManager.cpp, SimpleMeshTables (+ Identity/Monocypher, Utils.cpp over the host PSA model)",
    ),
};

const SEND_ADVERT: u8 = 0;
const SEND_DATAGRAM: u8 = 1;
const SEND_ANON: u8 = 2;
const SEND_GROUP: u8 = 3;
const SEND_ACK: u8 = 4;
const SEND_MULTI_ACK: u8 = 5;
const SEND_PATH_RETURN: u8 = 6;
const SEND_RAW: u8 = 7;
const SEND_TRACE: u8 = 8;
const SEND_CONTROL: u8 = 9;
const ROUTE_FLOOD: u8 = 0;
const ROUTE_DIRECT: u8 = 1;
const ROUTE_ZERO: u8 = 2;
const ROUTE_TFLOOD: u8 = 3;
const ROUTE_TZERO: u8 = 4;

/// A role-initiated send (serialisable form of `mcx_mesh_send`).
#[derive(Clone, Default)]
struct Send {
    kind: u8,
    route: u8,
    path_hash_size: u8,
    path_len: u8,
    path: Vec<u8>,
    rpath_len: u8,
    rpath: Vec<u8>,
    codes: [u16; 2],
    a: [u32; 3],
    delay_ms: u32,
    data: Vec<u8>,
}
impl Send {
    fn new(kind: u8, route: u8) -> Send {
        Send {
            kind,
            route,
            path_hash_size: 1,
            ..Default::default()
        }
    }
    fn c(&self) -> MeshSend {
        MeshSend {
            kind: self.kind,
            route: self.route,
            path_hash_size: self.path_hash_size,
            path_len: self.path_len,
            rpath_len: self.rpath_len,
            codes: self.codes,
            a0: self.a[0],
            a1: self.a[1],
            a2: self.a[2],
            delay_ms: self.delay_ms,
            path: self.path.as_ptr(),
            rpath: self.rpath.as_ptr(),
            data: self.data.as_ptr(),
            data_len: self.data.len() as u16,
        }
    }
    fn json(&self) -> Value {
        json!({"kind": self.kind, "route": self.route, "path_hash_size": self.path_hash_size,
            "path_len": self.path_len, "path": hex(&self.path), "rpath_len": self.rpath_len, "rpath": hex(&self.rpath),
            "codes": self.codes, "a0": self.a[0], "a1": self.a[1], "a2": self.a[2], "delay_ms": self.delay_ms, "data": hex(&self.data)})
    }
}

#[derive(Clone)]
enum Ev {
    Rx {
        frame: Vec<u8>,
        snr: f32,
        rssi: f32,
        score: f32,
    },
    Busy(bool),
    Refuse(i32),
    FailTx(i32),
    /// A reception ended: the radio's end sequence moves and its end stamp reads the given time
    /// (ZephCore only; `0` = no stamp). The start of the reception is not known.
    RxEnd(u32),
    /// As `RxEnd(end)`, for a reception whose start the radio saw: `(start, end)`.
    RxSpan(u32, u32),
    Send(Send),
}

struct Node {
    prv: [u8; 64],
    pubk: [u8; 32],
}
fn node(seed_byte: u8, want_hash_not: &[u8]) -> Node {
    let mut s = [seed_byte; 32];
    for k in 0u8.. {
        s[31] = k;
        let (pubk, prv) = Oracle::Upstream.keypair(&s);
        if !want_hash_not.contains(&pubk[0]) && pubk[0] != 0 && pubk[0] != 0xff {
            return Node { prv, pubk };
        }
    }
    unreachable!()
}
fn id96(n: &Node) -> [u8; 96] {
    let mut id = [0u8; 96];
    id[..64].copy_from_slice(&n.prv);
    id[64..].copy_from_slice(&n.pubk);
    id
}

#[derive(Clone, Copy)]
struct Policy {
    forward: bool,
    extra_acks: u8,
    path_accept: bool,
    zc_adaptive: bool,
    zc_duty_pct: u8,
    up_factor: f32,
    window: u32,
    /// `getLbtCeilingMs()` (ZephCore; 0 = never).
    zc_lbt_ceiling_ms: u32,
}
const DEFAULT_POLICY: Policy = Policy {
    forward: true,
    extra_acks: 0,
    path_accept: true,
    zc_adaptive: false,
    zc_duty_pct: 10,
    up_factor: 1.0,
    window: 3_600_000,
    zc_lbt_ceiling_ms: 0,
};

struct Scenario {
    label: String,
    note: String,
    me: usize, // index into nodes
    peers: Vec<usize>,
    channels: Vec<(u8, [u8; 32])>,
    policy: Policy,
    t_start: u32,
    t_end: u32,
    events: Vec<(u32, Ev)>,
    /// `getLbtSlotMs()` of the scripted radio (ZephCore; 0 = unknown, the dispatcher's fallback slot).
    lbt_slot_ms: u32,
    /// Only ZephCore is run: the trace uses radio events upstream has no counterpart for.
    zc_only: bool,
}

/// The second reception of the frozen-backoff traces.
const FROZEN_START: u32 = 1504;
const FROZEN_END: u32 = 1900;

const AIR_BASE: u32 = 20;
const AIR_PER_BYTE: u32 = 1;
const RTC_BASE: u32 = 1_700_000_000;

struct World {
    nodes: Vec<Node>,
    rng: Vec<u8>,
}

fn config(n: &Node, p: Policy, t_start: u32) -> MeshConfig {
    MeshConfig {
        self_prv_pub: id96(n),
        policy: MeshPolicy {
            forward: p.forward as u8,
            extra_acks: p.extra_acks,
            path_accept: p.path_accept as u8,
            zc_adaptive_delays: p.zc_adaptive as u8,
            zc_duty_pct: p.zc_duty_pct,
            up_airtime_budget_factor: p.up_factor,
            duty_window_ms: p.window,
            zc_lbt_ceiling_ms: p.zc_lbt_ceiling_ms,
        },
        rng: std::ptr::null(),
        rng_len: 0,
        rtc_base: RTC_BASE,
        t_start,
        airtime_base_ms: AIR_BASE,
        airtime_per_byte_ms: AIR_PER_BYTE,
    }
}

impl World {
    /// Runs `sends` on an upstream peer node (`me`) and returns the frames it transmits, in order.
    fn peer_frames(
        &self,
        me: usize,
        peers: &[usize],
        chans: &[(u8, [u8; 32])],
        sends: &[Send],
        t0: u32,
    ) -> Vec<Vec<u8>> {
        let mut p = DEFAULT_POLICY;
        p.forward = false;
        let mut n = MeshNode::new(
            Oracle::Upstream,
            config(&self.nodes[me], p, t0),
            self.rng.clone(),
        );
        for &q in peers {
            n.add_peer(&self.nodes[q].pubk);
        }
        for (h, s) in chans {
            n.add_channel(*h, s);
        }
        n.tick(t0);
        for s in sends {
            assert!(n.send(&s.c()), "peer send failed");
        }
        let mut frames = Vec::new();
        for t in t0..t0 + 20_000 {
            n.tick(t);
            n.run_loop();
            for e in n.events() {
                if e["ev"] == "tx" {
                    frames.push(crate::vectorgen::unhex(e["bytes"].as_str().unwrap()));
                }
            }
            if frames.len() == sends.len() {
                break;
            }
        }
        assert_eq!(frames.len(), sends.len(), "peer did not transmit");
        frames
    }

    fn run(&self, o: Oracle, s: &Scenario) -> Value {
        let mut n = MeshNode::new(
            o,
            config(&self.nodes[s.me], s.policy, s.t_start),
            self.rng.clone(),
        );
        for &q in &s.peers {
            n.add_peer(&self.nodes[q].pubk);
        }
        for (h, sec) in &s.channels {
            n.add_channel(*h, sec);
        }
        if s.lbt_slot_ms != 0 {
            n.radio(RADIO_LBT_SLOT, s.lbt_slot_ms as i32);
        }
        let mut out = n.events();
        for t in s.t_start..=s.t_end {
            n.tick(t);
            for (_, e) in s.events.iter().filter(|(et, _)| *et == t) {
                match e {
                    Ev::Rx {
                        frame,
                        snr,
                        rssi,
                        score,
                    } => n.rx(frame, *snr, *rssi, *score),
                    Ev::Busy(b) => n.radio(RADIO_BUSY, *b as i32),
                    Ev::Refuse(c) => n.radio(RADIO_REFUSE, *c),
                    Ev::FailTx(c) => n.radio(RADIO_FAIL_NEXT, *c),
                    Ev::RxEnd(at) => n.radio(RADIO_RX_END, *at as i32),
                    Ev::RxSpan(start, at) => {
                        n.radio(RADIO_RX_END, *at as i32);
                        n.radio(RADIO_RX_START, *start as i32);
                    }
                    Ev::Send(sd) => {
                        n.send(&sd.c());
                    }
                }
            }
            n.run_loop();
            out.extend(n.events());
        }
        let st = n.stats();
        json!({"out": out, "final": {
            "sent_flood": st.sent_flood, "sent_direct": st.sent_direct, "recv_flood": st.recv_flood, "recv_direct": st.recv_direct,
            "total_air_ms": st.total_air_ms, "rx_air_ms": st.rx_air_ms, "tx_budget_ms": st.tx_budget_ms,
            "free_packets": st.free_packets, "queued_outbound": st.queued_outbound, "rng_consumed": st.rng_consumed,
            "rng_exhausted": st.rng_exhausted != 0, "flood_dups": st.flood_dups, "direct_dups": st.direct_dups,
            "rx_pending": st.rx_pending, "err_flags": st.err_flags}})
    }

    fn input(&self, s: &Scenario) -> Value {
        let me = &self.nodes[s.me];
        let p = s.policy;
        let events: Vec<Value> = s
            .events
            .iter()
            .map(|(t, e)| match e {
                Ev::Rx { frame, snr, rssi, score } => json!({"t": t, "ev": "rx", "frame": hex(frame), "snr": snr, "rssi": rssi, "score": score}),
                Ev::Busy(b) => json!({"t": t, "ev": "busy", "on": b}),
                Ev::Refuse(c) => json!({"t": t, "ev": "refuse_tx", "count": c}),
                Ev::FailTx(c) => json!({"t": t, "ev": "fail_tx", "count": c}),
                Ev::RxEnd(at) => json!({"t": t, "ev": "rx_end", "at": at}),
                Ev::RxSpan(start, at) => json!({"t": t, "ev": "rx_end", "at": at, "start": start}),
                Ev::Send(sd) => {
                    let mut m = Map::new();
                    m.insert("t".into(), json!(t));
                    m.insert("ev".into(), json!("send"));
                    if let Value::Object(o) = sd.json() {
                        m.extend(o);
                    }
                    Value::Object(m)
                }
            })
            .collect();
        // The ZephCore LBT fields are written only when set, so the traces that predate them are unchanged.
        let mut policy = json!({"forward": p.forward, "extra_acks": p.extra_acks, "path_accept": p.path_accept,
                "zc_adaptive_delays": p.zc_adaptive, "zc_duty_pct": p.zc_duty_pct,
                "up_airtime_budget_factor": p.up_factor, "duty_window_ms": p.window});
        if p.zc_lbt_ceiling_ms != 0 {
            policy["zc_lbt_ceiling_ms"] = json!(p.zc_lbt_ceiling_ms);
        }
        let mut radio = json!({"airtime_base_ms": AIR_BASE, "airtime_per_byte_ms": AIR_PER_BYTE});
        if s.lbt_slot_ms != 0 {
            radio["lbt_slot_ms"] = json!(s.lbt_slot_ms);
        }
        json!({
            "node": {"prv": hex(&me.prv), "pub": hex(&me.pubk)},
            "policy": policy,
            "radio": radio,
            "peers": s.peers.iter().map(|&q| hex(&self.nodes[q].pubk)).collect::<Vec<_>>(),
            "channels": s.channels.iter().map(|(h, k)| json!({"hash": h, "secret": hex(k)})).collect::<Vec<_>>(),
            "rng": hex(&self.rng), "rtc_base": RTC_BASE, "t_start": s.t_start, "t_end": s.t_end, "events": events,
        })
    }
}

fn rx(frame: Vec<u8>, snr: f32, score: f32) -> Ev {
    Ev::Rx {
        frame,
        snr,
        rssi: -80.0,
        score,
    }
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    // nodes: 0 = DUT, 1 = A, 2 = B, 3 = C (repeater hashes distinct)
    let d = node(0xd0, &[]);
    let a = node(0xa0, &[d.pubk[0]]);
    let b = node(0xb0, &[d.pubk[0], a.pubk[0]]);
    let c = node(0xc0, &[d.pubk[0], a.pubk[0], b.pubk[0]]);
    let (dh, bh, ch) = (d.pubk[0], b.pubk[0], c.pubk[0]);
    let mut r = Rng(0x5343_454e_4152_4f01);
    let world = World {
        nodes: vec![d, a, b, c],
        rng: r.bytes(2048),
    };
    let chan_secret: [u8; 32] = {
        let mut s = [0u8; 32];
        s[..16].copy_from_slice(&r.bytes(16));
        s
    };
    let chan_hash = crate::ffi::up_sha256(&chan_secret[..16], 1)[0];
    let chans = vec![(chan_hash, chan_secret)];

    let mut adv = Send::new(SEND_ADVERT, ROUTE_FLOOD);
    adv.data = b"\x81PeerA".to_vec();
    let a_adv = world.peer_frames(1, &[], &[], &[adv.clone()], 5000)[0].clone();
    // the same advert as relayed by C (C's hash appended to the path, path_len 1)
    let mut a_adv_via_c = a_adv.clone();
    a_adv_via_c[1] = 1;
    a_adv_via_c.insert(2, ch);
    let mut forged = a_adv.clone();
    forged[2 + 32 + 4 + 5] ^= 0x40;
    let mut dadv = Send::new(SEND_ADVERT, ROUTE_FLOOD);
    dadv.data = b"\x82DUT".to_vec();
    let d_adv_echo = {
        // the DUT's own advert as a neighbour relays it back (path = [C])
        let mut f = world.peer_frames(0, &[], &[], &[dadv.clone()], 5000)[0].clone();
        f[1] = 1;
        f.insert(2, ch);
        f
    };
    let mut txt = Send::new(SEND_DATAGRAM, ROUTE_DIRECT);
    txt.a = [2, 0, 0];
    txt.data = b"\x10\x00\x00\x00\x00hello direct".to_vec();
    txt.path = vec![dh, bh];
    txt.path_len = 2;
    // A -> B through the DUT (A knows B as peer 0)
    let a_txt_via_dut = world.peer_frames(1, &[2], &[], &[txt.clone()], 6000)[0].clone();
    let mut txt_other = txt.clone();
    txt_other.path = vec![ch, bh];
    let a_txt_not_me = world.peer_frames(1, &[2], &[], &[txt_other], 6000)[0].clone();
    let mut txt_to_dut = Send::new(SEND_DATAGRAM, ROUTE_FLOOD);
    txt_to_dut.a = [2, 0, 0];
    txt_to_dut.data = b"\x11\x00\x00\x00\x00hi DUT".to_vec();
    let a_txt_to_dut = world.peer_frames(1, &[0], &[], &[txt_to_dut], 6000)[0].clone();
    let mut pr = Send::new(SEND_PATH_RETURN, ROUTE_FLOOD);
    pr.a = [3, 0, 0];
    pr.rpath = vec![ch, bh];
    pr.rpath_len = 2;
    pr.data = vec![0x78, 0x56, 0x34, 0x12, 0x01, 0x02];
    let a_path_to_dut = {
        let mut f = world.peer_frames(1, &[0], &[], &[pr], 7000)[0].clone();
        f[1] = 1; // as relayed by C
        f.insert(2, ch);
        f
    };
    let mut ack = Send::new(SEND_ACK, ROUTE_FLOOD);
    ack.a = [0xdead_beef, 0, 0];
    let a_ack_flood = world.peer_frames(1, &[], &[], &[ack.clone()], 7000)[0].clone();
    let mut ackd = ack.clone();
    ackd.route = ROUTE_DIRECT;
    ackd.path = vec![dh, bh];
    ackd.path_len = 2;
    ackd.a = [0x0102_0304, 0, 0];
    let a_ack_direct = world.peer_frames(1, &[], &[], &[ackd], 7000)[0].clone();
    let mut tr = Send::new(SEND_TRACE, ROUTE_DIRECT);
    tr.a = [0x1111_2222, 0x3333_4444, 0];
    tr.path = vec![dh, bh];
    tr.path_len = 2;
    let a_trace = world.peer_frames(1, &[], &[], &[tr.clone()], 7000)[0].clone();
    let mut tr_end = tr.clone();
    tr_end.path = vec![ch, dh];
    // TRACE that has already passed C (one SNR byte) and ends at the DUT
    let a_trace_end = {
        let mut f = world.peer_frames(1, &[], &[], &[tr_end], 7000)[0].clone();
        f[1] = 2;
        f.insert(2, 0x18);
        f.insert(3, 0xf4);
        f
    };
    let mut grp = Send::new(SEND_GROUP, ROUTE_FLOOD);
    grp.a = [5, 0, 0];
    grp.data = b"\x00\x00\x00\x00\x00PeerA: hi channel".to_vec();
    let a_grp = world.peer_frames(1, &[], &chans, &[grp], 7000)[0].clone();
    let mut anon = Send::new(SEND_ANON, ROUTE_FLOOD);
    anon.a = [7, 0, 0];
    anon.data = b"\x01\x02\x03\x04login".to_vec();
    let a_anon = world.peer_frames(1, &[0], &[], &[anon], 7000)[0].clone();
    let mut ctl = Send::new(SEND_CONTROL, ROUTE_ZERO);
    ctl.data = vec![0x80, 1, 2, 3];
    let a_ctl = world.peer_frames(1, &[], &[], &[ctl], 7000)[0].clone();
    let mut raw = Send::new(SEND_RAW, ROUTE_DIRECT);
    raw.data = b"raw custom".to_vec();
    let a_raw = world.peer_frames(1, &[], &[], &[raw], 7000)[0].clone();

    let base = |label: &str, note: &str, events: Vec<(u32, Ev)>, t_end: u32| Scenario {
        label: label.into(),
        note: note.into(),
        me: 0,
        peers: vec![1, 2],
        channels: chans.clone(),
        policy: DEFAULT_POLICY,
        t_start: 1000,
        t_end,
        events,
        lbt_slot_ms: 0,
        zc_only: false,
    };
    let mut sc: Vec<Scenario> = Vec::new();
    sc.push(base("advert-flood-repeat", "flood advert from A: verified, onAdvertRecv, re-flooded with the DUT hash appended. Upstream delays processing by calcRxDelay(score, airtime) and retransmits after nextInt(0,5) x airtime-based slot", vec![(1100, rx(a_adv.clone(), 6.25, 0.5))], 4000));
    let mut s = base(
        "advert-flood-repeat-adaptive",
        "as advert-flood-repeat with ZephCore's adaptive flood delay (repeater/companion policy)",
        vec![(1100, rx(a_adv.clone(), 6.25, 0.5))],
        4000,
    );
    s.policy.zc_adaptive = true;
    sc.push(s);
    let mut s = base(
        "advert-no-forward",
        "forward disabled: onAdvertRecv only",
        vec![(1100, rx(a_adv.clone(), -3.5, 0.9))],
        2500,
    );
    s.policy.forward = false;
    sc.push(s);
    sc.push(base(
        "advert-high-score",
        "score 1.0: calcRxDelay < 50 ms, processed at once upstream",
        vec![(1100, rx(a_adv.clone(), 10.0, 1.0))],
        3000,
    ));
    sc.push(base("advert-dedup", "the same advert three times (direct, relayed by C, much later): one onAdvertRecv, one retransmit; later copies count as flood dups. ZephCore records dupes heard while its own copy is pending", vec![(1100, rx(a_adv.clone(), 6.0, 0.5)), (1150, rx(a_adv_via_c.clone(), 2.0, 0.5)), (1200, rx(a_adv.clone(), 6.0, 0.5)), (5000, rx(a_adv_via_c.clone(), 2.0, 0.5))], 6000));
    let mut s = base(
        "advert-dedup-adaptive",
        "advert-dedup with ZephCore adaptive delays: upstream reads both dupes while the retransmit is pending and does not move it; ZephCore draws a 30 ms delay, so its retransmit is on the air when they arrive and it reads them after the TX. Both count them as flood dups and send nothing more",
        vec![
            (1100, rx(a_adv.clone(), 6.0, 0.5)),
            (1150, rx(a_adv_via_c.clone(), 2.0, 0.5)),
            (1160, rx(a_adv_via_c.clone(), 2.0, 0.5)),
        ],
        6000,
    );
    s.policy.zc_adaptive = true;
    sc.push(s);
    sc.push(base(
        "advert-self-and-forged",
        "own advert echoed back (ignored) and a forged signature (dropped)",
        vec![
            (1100, rx(d_adv_echo.clone(), 6.0, 0.5)),
            (1200, rx(forged.clone(), 6.0, 0.5)),
        ],
        2500,
    ));
    let mut s1 = dadv.clone();
    s1.delay_ms = 0;
    let mut s2 = dadv.clone();
    s2.route = ROUTE_ZERO;
    let mut s3 = dadv.clone();
    s3.route = ROUTE_TFLOOD;
    s3.codes = [0x1234, 0];
    s3.path_hash_size = 2;
    let mut s4 = dadv.clone();
    s4.route = ROUTE_TZERO;
    s4.codes = [0xabcd, 0x0001];
    s4.delay_ms = 300;
    sc.push(base("advert-originate", "DUT sends its advert: flood, zero-hop, transport flood (2-byte path hashes), transport zero-hop (delay 300); priority 3 floods vs 0 zero-hop", vec![(1010, Ev::Send(s1)), (1010, Ev::Send(s2)), (1010, Ev::Send(s3)), (1010, Ev::Send(s4))], 3500));
    sc.push(base("direct-forward", "direct TXT_MSG A->B with path [DUT, B]: DUT strips itself and forwards at priority 0; a second copy is a direct dup; a packet whose next hop is C is dropped", vec![(1100, rx(a_txt_via_dut.clone(), 4.0, 0.5)), (1500, rx(a_txt_via_dut.clone(), 4.0, 0.5)), (1600, rx(a_txt_not_me.clone(), 4.0, 0.5))], 2500));
    let mut s = base(
        "direct-forward-adaptive",
        "direct-forward with ZephCore's adaptive direct delay",
        vec![(1100, rx(a_txt_via_dut.clone(), 4.0, 0.5))],
        2500,
    );
    s.policy.zc_adaptive = true;
    sc.push(s);
    sc.push(base("txt-to-dut", "flood TXT_MSG from known peer A to the DUT: onPeerDataRecv, marked do-not-retransmit (no relay)", vec![(1100, rx(a_txt_to_dut.clone(), 4.0, 0.5))], 2500));
    sc.push(base("path-return", "PATH from A (via C) to the DUT carrying an ACK extra: onPeerPathRecv returns true, so the DUT sends a reciprocal PATH directly along the received path (4 RNG bytes in it): after 500 ms upstream, at once on ZephCore", vec![(1100, rx(a_path_to_dut.clone(), 4.0, 0.5))], 3500));
    let mut s = base(
        "path-return-refused",
        "as path-return, onPeerPathRecv returns false",
        vec![(1100, rx(a_path_to_dut.clone(), 4.0, 0.5))],
        3000,
    );
    s.policy.path_accept = false;
    sc.push(s);
    sc.push(base(
        "ack-flood",
        "flood ACK: onAckRecv then re-flooded",
        vec![
            (1100, rx(a_ack_flood.clone(), 4.0, 0.5)),
            (1300, rx(a_ack_flood.clone(), 4.0, 0.5)),
        ],
        3000,
    ));
    let mut s = base(
        "ack-direct-multi",
        "direct ACK with the DUT as next hop and extra_acks 2: early onAckRecv, two MULTIPART acks 300 ms apart then the ACK",
        vec![(1100, rx(a_ack_direct.clone(), 4.0, 0.5))],
        3000,
    );
    s.policy.extra_acks = 2;
    sc.push(s);
    sc.push(base("trace-forward", "direct TRACE with path [DUT, B] in the payload: DUT appends its SNR x4 to path[] and forwards at priority 5", vec![(1100, rx(a_trace.clone(), -7.25, 0.5)), (1400, rx(a_trace.clone(), -7.25, 0.5))], 2500));
    let mut tro = tr.clone();
    tro.path = vec![bh, ch];
    sc.push(base("trace-end-and-originate", "TRACE whose path ends at the DUT -> onTraceRecv; then the DUT originates a TRACE along [B, C]", vec![(1100, rx(a_trace_end.clone(), 3.0, 0.5)), (1500, Ev::Send(tro))], 2500));
    sc.push(base("group-and-anon", "GRP_TXT on a known channel (onGroupDataRecv + relay); ANON_REQ to the DUT (onAnonDataRecv, not relayed)", vec![(1100, rx(a_grp.clone(), 4.0, 0.5)), (1500, rx(a_anon.clone(), 4.0, 0.5))], 3500));
    sc.push(base("control-and-raw", "zero-hop CONTROL with bit 7 set (onControlDataRecv) and a direct RAW_CUSTOM (onRawDataRecv), each twice", vec![(1100, rx(a_ctl.clone(), 4.0, 0.5)), (1150, rx(a_ctl.clone(), 4.0, 0.5)), (1200, rx(a_raw.clone(), 4.0, 0.5)), (1250, rx(a_raw.clone(), 4.0, 0.5))], 1500));
    // Frames shorter than their header are left out: upstream tryParsePacket then reads uninitialised
    // stack bytes past `len` (undefined, not reproducible); ZephCore rejects them (see packet.json parse).
    sc.push(base("rx-garbage", "frames the dispatcher must refuse: version 1, path mode 3, path longer than the frame; and a 0-length payload (parsed, then dropped by Mesh as an unknown/short packet)", vec![
        (1101, rx(vec![0x51, 0x00, 0x01], 0.0, 0.5)), (1102, rx(vec![0x11, 0xc1, 0x01, 0x02], 0.0, 0.5)),
        (1103, rx(vec![0x11, 0x05, 0x01], 0.0, 0.5)), (1105, rx(vec![0x11, 0x00], 0.0, 0.5))], 1300));
    // duty cycle: 12 raw floods of 100 bytes queued at once
    let mut raws = Vec::new();
    for k in 0..16u8 {
        let mut s = Send::new(SEND_RAW, ROUTE_FLOOD);
        s.data = vec![k; 150];
        raws.push((1010, Ev::Send(s)));
    }
    let mut s = base(
        "duty-cycle",
        "16 x 150-byte floods queued at once with a 10% duty cycle over a 10 s window (1 s budget) (upstream budget factor 9, ZephCore 10%): sends stop when the budget falls under half an MTU's airtime and resume as it refills",
        raws.clone(),
        40_000,
    );
    s.policy.up_factor = 9.0;
    s.policy.zc_duty_pct = 10;
    s.policy.window = 10_000;
    sc.push(s);
    let mut req = Send::new(SEND_DATAGRAM, ROUTE_FLOOD);
    req.a = [0, 0, 0];
    req.data = b"\x01\x00\x00\x00admin".to_vec();
    let mut ev = raws.clone();
    ev.push((2500, Ev::Send(req)));
    let mut s = base(
        "duty-cycle-admin",
        "duty-cycle plus a REQ datagram at 2.5 s, when the budget is spent: ZephCore lets the node's own due admin packet, and only that one, past an empty budget",
        ev,
        20_000,
    );
    s.policy.up_factor = 9.0;
    s.policy.window = 10_000;
    sc.push(s);
    let mut q3 = Vec::new();
    for k in 0..3u8 {
        let mut s = Send::new(SEND_RAW, ROUTE_FLOOD);
        s.data = vec![0x40 + k; 20];
        q3.push((1010, Ev::Send(s)));
    }
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(q3.clone());
    ev.push((2500, Ev::Busy(false)));
    sc.push(base("channel-busy", "isReceiving() true from 1005 to 2500 ms with 3 packets queued: CAD retry delays (upstream nextInt(1,4) x 120 via Mesh), then all three go out", ev, 4000));
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(q3.clone());
    sc.push(base("channel-busy-timeout", "channel busy forever: after getCADFailMaxDuration (4 s) the dispatcher forces the send (ZephCore also calls recoverRxState)", ev, 8000));
    let mut ev = vec![(1005, Ev::Refuse(3))];
    ev.extend(q3.clone());
    sc.push(base("lbt-refusal", "startSendRaw refuses 3 times: upstream drops each refused packet (logTxFail); ZephCore re-queues it and holds every transmit for getCADFailRetryDelay", ev, 4000));
    let mut ev = vec![(1005, Ev::FailTx(1))];
    ev.extend(q3);
    sc.push(base("tx-timeout", "the first transmit never completes: the dispatcher times out after 1.5 x airtime (ZephCore: at least 300 ms, and only once the radio has concluded). Upstream drops the packet; ZephCore queues it again once", ev, 4000));
    let mut many = Vec::new();
    for k in 0..34u8 {
        let mut s = Send::new(SEND_RAW, ROUTE_FLOOD);
        s.data = vec![k; 10];
        many.push((1010, Ev::Send(s)));
    }
    sc.push(base(
        "pool-exhaustion",
        "34 sends into a 32-packet pool: the last creations fail (created:false)",
        many,
        8000,
    ));

    // ---- ZephCore listen-before-talk (1.18.3 and later). Only ZephCore runs these: upstream has no slot
    // model and no reception-end events. The radio reports a 12 ms slot unless a trace says otherwise.
    let lbt = |label: &str, note: &str, events: Vec<(u32, Ev)>, t_end: u32| {
        let mut s = base(label, note, events, t_end);
        s.zc_only = true;
        s.lbt_slot_ms = 12;
        s
    };
    let raw3 = |first: u8| -> Vec<(u32, Ev)> {
        (0..3u8)
            .map(|k| {
                let mut s = Send::new(SEND_RAW, ROUTE_FLOOD);
                s.data = vec![first + k; 20];
                (1010, Ev::Send(s))
            })
            .collect()
    };
    // retry counted from the end of the reception that held the transmit, with the end 20 ms before the
    // mesh thread saw it
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(raw3(0x40));
    ev.push((1500, Ev::RxEnd(1480)));
    ev.push((1500, Ev::Busy(false)));
    sc.push(lbt("lbt-rx-end-retry", "isReceiving() true from 1005 to 1500 ms with 3 packets queued; every hold waits for a reception end. The reception ends at 1500 with the radio stamping 1480 (20 ms of lag): the retry is one slot draw counted from the stamp, not from 1500", ev, 3000));
    // a stamp older than 2 s counts as none: the retry is counted from now
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(raw3(0x40));
    ev.push((3600, Ev::RxEnd(1500)));
    ev.push((3600, Ev::Busy(false)));
    sc.push(lbt("lbt-rx-end-stale", "as lbt-rx-end-retry with the reception ending at 3600 and stamped 1500: the stamp is 2100 ms old, over the 2000 ms limit, so the lag is 0 and the retry counts from 3600", ev, 6000));
    // cad.ceiling
    let mut ev = vec![(1005, Ev::Refuse(1000))];
    ev.extend(raw3(0x50));
    let mut s = lbt(
        "lbt-ceiling",
        "startSendRaw refuses every try with a 2000 ms ceiling: each packet is sent without LBT (tx_nolbt) once it has been deferred 2000 ms since its own first refusal; the refusals before that are re-queued at the front",
        ev,
        12_000,
    );
    s.policy.zc_lbt_ceiling_ms = 2000;
    sc.push(s);
    let mut ev = vec![(1005, Ev::Refuse(1000))];
    ev.extend(raw3(0x50));
    sc.push(lbt("lbt-ceiling-off", "as lbt-ceiling with the ceiling 0 (never): the packets are refused until the end of the trace, never sent without LBT", ev, 5000));
    let mut ev = vec![(1005, Ev::Refuse(1000))];
    ev.extend(raw3(0x50));
    ev.push((1900, Ev::Busy(true)));
    ev.push((3300, Ev::RxEnd(3300)));
    ev.push((3300, Ev::Busy(false)));
    let mut s = lbt(
        "lbt-ceiling-rx-holds",
        "as lbt-ceiling with 1000 ms, and a reception in progress from 1900 to 3300 ms (the 1000 ms are up at 2010): the ceiling does not override the receive gate, so nothing is sent until the reception ends, and the first try after it is already past the ceiling and goes out without LBT",
        ev,
        9000,
    );
    s.policy.zc_lbt_ceiling_ms = 1000;
    sc.push(s);
    // front re-queue
    let mut ev = vec![(1005, Ev::Refuse(3))];
    ev.extend(raw3(0x60));
    let mut z = Send::new(SEND_RAW, ROUTE_ZERO);
    z.data = vec![0x70; 20];
    ev.push((1100, Ev::Send(z)));
    sc.push(lbt("lbt-requeue-front", "the first three startSendRaw calls refuse: the refused packet goes back to the front of its priority, so the three flood packets still go out in order; a zero-hop packet (a better priority) queued meanwhile goes ahead of them once the hold ends", ev, 4000));
    // 10 s stuck-radio recovery
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(raw3(0x40));
    let mut s = lbt(
        "lbt-rx-stuck-recovery",
        "isReceiving() true for good with 3 packets queued: the dispatcher keeps deferring, and only after getRxStuckDuration (10 s: the larger of 10000 and 3 x the airtime of a full frame) with no reception ending does it call recoverRxState and send",
        ev,
        14_000,
    );
    s.lbt_slot_ms = 20;
    sc.push(s);
    let mut ev = vec![(1005, Ev::Busy(true))];
    ev.extend(raw3(0x40));
    ev.push((9000, Ev::RxEnd(9000)));
    let mut s = lbt(
        "lbt-rx-stuck-rx-end-resets",
        "as lbt-rx-stuck-recovery with a reception ending at 9000 ms: a completed reception proves the radio is not stuck, so the 10 s count starts over and the recovery comes about 10 s after it",
        ev,
        21_500,
    );
    s.lbt_slot_ms = 20;
    sc.push(s);
    // forward delay = one slot draw minus the lag since the reception ended
    let fwd = |label: &str, note: &str, events: Vec<(u32, Ev)>, t_end: u32| {
        let mut s = lbt(label, note, events, t_end);
        s.policy.zc_adaptive = true;
        s
    };
    sc.push(fwd("forward-lag", "forwards drawn one LBT slot after the reception end: an advert (flood) with the end stamped 20 ms before, a direct TXT with 1 ms of lag, and a flood ACK with 500 ms of lag (more than any draw: the delay is 1 ms)", vec![
        (1100, Ev::RxEnd(1080)), (1100, rx(a_adv.clone(), 6.0, 0.5)),
        (3000, Ev::RxEnd(2999)), (3000, rx(a_txt_via_dut.clone(), 4.0, 0.5)),
        (5000, Ev::RxEnd(4500)), (5000, rx(a_ack_flood.clone(), 4.0, 0.5)),
    ], 8000));
    sc.push(fwd("forward-lag-limits", "the limits of the lag: a group message (flood) with a 2000 ms old stamp (lag 2000, more than any draw: 1 ms), a flood ACK with a 2001 ms old one (over the limit: lag 0, a whole draw), a direct TRACE whose stamp is 100 ms after now (the unsigned difference is huge: lag 0), and a direct TXT after a reception end with no stamp (0: lag 0)", vec![
        (4000, Ev::RxEnd(2000)), (4000, rx(a_grp.clone(), 4.0, 0.5)),
        (6000, Ev::RxEnd(3999)), (6000, rx(a_ack_flood.clone(), 4.0, 0.5)),
        (8000, Ev::RxEnd(8100)), (8000, rx(a_trace.clone(), -7.25, 0.5)),
        (10_000, Ev::RxEnd(0)), (10_000, rx(a_txt_via_dut.clone(), 4.0, 0.5)),
    ], 12_000));
    // the window grows with the contention estimate (5 floods heard 9 or 40 more times each, finalised
    // after the 10 s window; warm after 4 samples)
    for (label, dupes, note) in [
        (
            "lbt-window-grows",
            9usize,
            "5 flood ACKs, each forwarded and then heard 9 more times: the contention estimate settles at 9 dupes per forward once 4 samples are finalised (10 s after each), so the window is 2 x 9 + 2 = 20 slots; the advert at 13000 draws from it (the forwards before it draw from the cold window of 16 slots)",
        ),
        (
            "lbt-window-cap",
            40usize,
            "as lbt-window-grows with 40 dupes per forward: the window is capped at 64 slots",
        ),
    ] {
        let mut ev = Vec::new();
        for k in 0..5u32 {
            let mut ack = Send::new(SEND_ACK, ROUTE_FLOOD);
            ack.a = [0x1000_0000 + k, 0, 0];
            let f = world.peer_frames(1, &[], &[], &[ack], 7000)[0].clone();
            let t0 = 1100 + 200 * k;
            ev.push((t0, rx(f.clone(), 4.0, 0.5)));
            for j in 0..dupes {
                ev.push((t0 + 10 + 2 * j as u32, rx(f.clone(), 4.0, 0.5)));
            }
        }
        ev.push((13_000, rx(a_adv.clone(), 6.0, 0.5)));
        sc.push(fwd(label, note, ev, 16_000));
    }
    // the duty budget refills in hundredths of a millisecond, the remainder carried between calls
    for (label, pct, window, note) in [
        (
            "duty-cycle-fraction",
            3u8,
            10_000u32,
            "16 x 150-byte floods queued at once with a 3% duty cycle over a 10 s window: the loop runs every millisecond, so each refill is 3 hundredths of a millisecond and only the carried remainder adds up to whole milliseconds",
        ),
        (
            "duty-cycle-fraction-7",
            7,
            4000,
            "as duty-cycle-fraction with 7% over a 4 s window (a budget of 280 ms), a remainder that never divides 100 evenly",
        ),
    ] {
        let mut s = lbt(label, note, raws.clone(), 60_000);
        s.policy.zc_duty_pct = pct;
        s.policy.window = window;
        sc.push(s);
    }

    // ---- Cases added with ZephCore 1.19.2, appended so the ids above stay as they are.
    // An ACK sent as a multipart copy and then as the plain ACK, through the DUT as a repeater.
    let mut mack = Send::new(SEND_MULTI_ACK, ROUTE_DIRECT);
    mack.a = [0x0102_0304, 1, 0];
    mack.path = vec![dh, bh];
    mack.path_len = 2;
    let a_mack_direct = world.peer_frames(1, &[], &[], &[mack.clone()], 7000)[0].clone();
    // the same with the DUT as the destination: no path left
    mack.path = vec![];
    mack.path_len = 0;
    let a_mack_end = world.peer_frames(1, &[], &[], &[mack], 7000)[0].clone();
    let mut ack_end = ack.clone();
    ack_end.route = ROUTE_DIRECT;
    ack_end.a = [0x0102_0304, 0, 0];
    let a_ack_end = world.peer_frames(1, &[], &[], &[ack_end], 7000)[0].clone();
    sc.push(base("multipart-ack-then-ack", "a MULTIPART ACK (1 remaining) and then the plain ACK with the same checksum, both with the DUT as next hop. Upstream hashes the two under different types and forwards the ACK twice; ZephCore hashes the multipart one as the plain ACK, so the second is a duplicate and one ACK goes out", vec![(1100, rx(a_mack_direct.clone(), 4.0, 0.5)), (1400, rx(a_ack_direct.clone(), 4.0, 0.5))], 4000));
    sc.push(base("ack-then-multipart-ack", "multipart-ack-then-ack in the other order: the late multipart copy is a duplicate for ZephCore only", vec![(1100, rx(a_ack_direct.clone(), 4.0, 0.5)), (1400, rx(a_mack_direct.clone(), 4.0, 0.5))], 4000));
    let mut s = base(
        "multipart-ack-then-ack-extra",
        "multipart-ack-then-ack with extra_acks 1: each ACK a node forwards goes out as a MULTIPART copy and the plain ACK 300 ms later",
        vec![
            (1100, rx(a_mack_direct, 4.0, 0.5)),
            (1400, rx(a_ack_direct, 4.0, 0.5)),
        ],
        4000,
    );
    s.policy.extra_acks = 1;
    sc.push(s);
    sc.push(base("multipart-ack-to-dut", "a MULTIPART ACK and then the plain ACK with the same checksum, for the DUT itself: onAckRecv twice upstream, once on ZephCore", vec![(1100, rx(a_mack_end, 4.0, 0.5)), (1400, rx(a_ack_end, 4.0, 0.5))], 3000));
    // a transmit that fails twice
    let mut ev = vec![(1005, Ev::FailTx(2))];
    ev.extend(raw3(0x40));
    sc.push(base("tx-fail-twice", "the first two transmits never complete, with 3 packets queued: upstream drops the two packets; ZephCore sends the first packet again, once, and drops it when that fails too", ev, 6000));
    // the path length limit of a flood
    for hops in [62u8, 63] {
        let mut f = a_adv.clone();
        f[1] = hops;
        // no byte of the path is the DUT's own hash
        f.splice(2..2, vec![ch; usize::from(hops)]);
        sc.push(base(&format!("flood-{hops}-hops"), "a flood advert that has taken 62 or 63 one-byte hops: with 63 in the path upstream still appends its hash (64 bytes fit, but the count field wraps to 0), ZephCore does not relay it", vec![(1100, rx(f, 4.0, 0.5))], 4000));
    }
    // over budget, an admin packet that is only relayed is not exempt
    let mut rreq = Send::new(SEND_DATAGRAM, ROUTE_DIRECT);
    rreq.a = [0, 0, 0];
    rreq.data = b"\x01\x00\x00\x00relayed".to_vec();
    rreq.path = vec![dh, bh];
    rreq.path_len = 2;
    let a_req_via_dut = world.peer_frames(1, &[2], &[], &[rreq], 6000)[0].clone();
    let mut ev = raws.clone();
    ev.push((2500, rx(a_req_via_dut, 4.0, 0.5)));
    let mut s = base(
        "duty-cycle-admin-relayed",
        "duty-cycle with a REQ from A to B to relay at 2.5 s, when the budget is spent: the exemption is for the node's own admin packets, so ZephCore holds the relayed one until the budget allows a send",
        ev,
        20_000,
    );
    s.policy.up_factor = 9.0;
    s.policy.window = 10_000;
    sc.push(s);
    // Frozen backoff. The first reception ends at 1480 (seen at 1500) and the retry is drawn from there.
    // A second reception starts before that count is over and stops it.
    let frozen = |label: &str, note: &str, second: Ev, t_end: u32| {
        let mut ev = vec![(1005, Ev::Busy(true))];
        ev.extend(raw3(0x40));
        ev.push((1500, Ev::RxSpan(1000, 1480)));
        ev.push((1500, Ev::Busy(false)));
        ev.push((FROZEN_START, Ev::Busy(true)));
        ev.push((FROZEN_END, second));
        ev.push((FROZEN_END, Ev::Busy(false)));
        lbt(label, note, ev, t_end)
    };
    sc.push(frozen("lbt-frozen-resume", "3 packets queued behind a reception that ends at 1480; the retry count drawn from there is stopped by a second reception, from 1504 to 1900 with its start known: the count resumes at 1900 with what was left of it when that reception began, in whole slots, so the deadline moves by the length of the reception", Ev::RxSpan(FROZEN_START, FROZEN_END), 4000));
    sc.push(frozen("lbt-frozen-no-start", "as lbt-frozen-resume with the start of the second reception not known: nothing to resume, a new draw is counted from 1900", Ev::RxEnd(FROZEN_END), 4000));

    // The limits of the resumed count. A reception ends at 1050, the channel is busy again from 1100, and
    // the packets are queued at `queued`, which is when the count stops. The second reception ends at 1600.
    for (label, start, queued, note) in [
        (
            "lbt-frozen-cap",
            1100,
            1500,
            "packets queued 400 ms into a reception: the count left is capped at the window (16 slots of 12 ms), so the send is due 192 ms after the reception ends",
        ),
        (
            "lbt-frozen-round-up",
            1100,
            1113,
            "packets queued 13 ms into a reception: the count left is rounded up to whole slots, 24 ms",
        ),
        (
            "lbt-frozen-one-slot",
            1100,
            1100,
            "packets queued in the millisecond the reception began: nothing is left of the count, and one slot is waited",
        ),
        (
            "lbt-frozen-start-late",
            1150,
            1110,
            "the reception that ends began after the count had stopped: it did not stop it, so there is nothing to resume and a new draw is made",
        ),
    ] {
        let mut ev = vec![(1050, Ev::RxSpan(1010, 1050)), (1100, Ev::Busy(true))];
        ev.extend(raw3(0x40).into_iter().map(|(_, e)| (queued, e)));
        ev.push((1600, Ev::RxSpan(start, 1600)));
        ev.push((1600, Ev::Busy(false)));
        sc.push(lbt(label, note, ev, 3000));
    }

    let mut out = Vec::new();
    for (i, s) in sc.iter().enumerate() {
        let input = world.input(s);
        let u = (!s.zc_only).then(|| world.run(Oracle::Upstream, s));
        let z = world.run(Oracle::Zephcore, s);
        emit(
            &mut out,
            &format!("scenario/{i:02}-{}", s.label),
            "scenario",
            input,
            u,
            Some(z),
            Some(&s.note),
        );
    }
    out
}
