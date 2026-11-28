//! P3: ChatMesh-side vectors.
//!
//! * `helpers.json` `ack_hash`: the expected ACK of a text message (`BaseChatMesh::composeMsgPacket`
//!   construction: SHA-256(ts ‖ attempt&3 ‖ text, sender pub)[..4]). The vector's `pub_key` is the
//!   sender's; its private key is not in the vector, so the ACK is checked on the **receive**
//!   path: a fixed local identity receives a zero-hop TXT_MSG from that sender (encrypted with
//!   the ECDH secret computed from the local side) and must send back an ACK packet carrying the
//!   vector's 4 bytes.
//! * `helpers.json` `channel_hash` is checked in `p2_vectors.rs` (`ChannelDetails`).
//!
//! Run: `cargo test -p meshcore-conformance --test p3_chat -- --nocapture`

use std::cell::Cell;
use std::path::PathBuf;

use heapless::Vec as HVec;
use meshcore::advert::ADV_TYPE_CHAT;
use meshcore::chat::base64 as rb64;
use meshcore::chat::{ChannelDetails, ChatCtx, ChatHandler, ChatMesh, ContactInfo, MAX_TEXT_LEN};
use meshcore::consts::{
    MAX_TRANS_UNIT, PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_TXT_MSG, PH_TYPE_SHIFT, ROUTE_TYPE_DIRECT,
};
use meshcore::crypto::encrypt_then_mac;
use meshcore::dispatcher::{Env, try_parse_packet};
use meshcore::identity::{GroupChannel, Identity, LocalIdentity};
use meshcore::mesh::{Mesh, MeshHandler};
use meshcore::packet::Packet;
use meshcore::radio::{Radio, RxMeta, TxOutcome, TxStartError};
use meshcore::rng::Rng;
use meshcore::time::{ClockError, MillisClock, RtcClock, TimeSource};
use serde_json::Value;

// ---- minimal environment ------------------------------------------------------------------

struct Clock(Cell<u32>);
impl MillisClock for Clock {
    fn millis(&self) -> u32 {
        self.0.get()
    }
}
struct FixedRtc(u32);
impl RtcClock for FixedRtc {
    fn now(&self) -> u32 {
        self.0
    }
    fn set(&mut self, _t: u32, _s: TimeSource) -> Result<(), ClockError> {
        Ok(())
    }
}
struct ZeroRng;
impl Rng for ZeroRng {
    fn fill_bytes(&mut self, d: &mut [u8]) {
        d.fill(0);
    }
}

/// Every transmit completes at once; received frames have score 1 (no RX delay).
#[derive(Default)]
struct InstantRadio {
    rx: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
    done: bool,
}
impl Radio for InstantRadio {
    fn recv_raw(&mut self, buf: &mut [u8; MAX_TRANS_UNIT]) -> Option<RxMeta> {
        let f = (!self.rx.is_empty()).then(|| self.rx.remove(0))?;
        buf[..f.len()].copy_from_slice(&f);
        Some(RxMeta {
            len: f.len() as u8,
            snr_q4: 20,
            rssi_dbm: -60,
        })
    }
    fn est_airtime_ms(&self, len: usize) -> u32 {
        20 + len as u32
    }
    fn packet_score(&self, _snr: f32, _len: usize) -> f32 {
        1.0
    }
    fn start_send_raw(&mut self, f: &[u8]) -> Result<(), TxStartError> {
        self.sent.push(f.to_vec());
        self.done = true;
        Ok(())
    }
    fn take_send_outcome(&mut self) -> Option<TxOutcome> {
        std::mem::take(&mut self.done).then_some(TxOutcome::Sent { airtime_ms: 1 })
    }
    fn is_tx_active(&self) -> bool {
        false
    }
    fn on_send_finished(&mut self) {}
    fn is_in_recv_mode(&self) -> bool {
        true
    }
    fn is_receiving(&mut self) -> bool {
        false
    }
}

/// Records received text messages; everything else does nothing.
#[derive(Default)]
struct H {
    msgs: Vec<(u32, Vec<u8>)>,
}
impl MeshHandler for H {}
impl ChatHandler for H {
    fn on_discovered_contact(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: bool,
        _: u8,
        _: &[u8],
    ) {
    }
    fn process_ack(&mut self, _: &mut ChatCtx<'_, '_>, _: &[u8; 4]) -> Option<usize> {
        None
    }
    fn on_contact_path_updated(&mut self, _: &mut ChatCtx<'_, '_>, _: &ContactInfo) {}
    fn on_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: &Packet,
        ts: u32,
        text: &[u8],
    ) {
        self.msgs.push((ts, text.to_vec()));
    }
    fn on_command_data_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: &Packet,
        _: u32,
        _: &[u8],
    ) {
    }
    fn on_cli_command_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: &Packet,
        _: u32,
        _: &[u8],
        _: &mut HVec<u8, MAX_TEXT_LEN>,
    ) {
    }
    fn on_signed_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: &Packet,
        _: u32,
        _: &[u8; 4],
        _: &[u8],
    ) {
    }
    fn calc_flood_timeout_millis_for(&self, a: u32) -> u32 {
        a * 10
    }
    fn calc_direct_timeout_millis_for(&self, a: u32, _: u8) -> u32 {
        a * 10
    }
    fn on_send_timeout(&mut self, _: &mut ChatCtx<'_, '_>) {}
    fn on_channel_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &GroupChannel,
        _: &Packet,
        _: u32,
        _: &[u8],
    ) {
    }
    fn on_contact_request(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: u32,
        _: &[u8],
        _: &mut [u8],
    ) -> usize {
        0
    }
    fn on_contact_response(&mut self, _: &mut ChatCtx<'_, '_>, _: &ContactInfo, _: &[u8]) {}
}

type Chat = ChatMesh<H, 32, 2>;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The ACK bytes the local node sends after receiving `text` from `sender` (zero-hop direct).
/// `None` if no ACK packet went out.
fn ack_on_receipt(sender: [u8; 32], ts: u32, attempt: u8, text: &[u8]) -> (Option<Vec<u8>>, usize) {
    // Fixed local identity (test seed; not a real key).
    let me = LocalIdentity::from_seed(&[0x5a; 32]);
    let secret = *me
        .shared_secret(&sender)
        .expect("sender on curve")
        .as_bytes();
    let my_hash = me.identity().pub_key[0];
    let mut mesh: Mesh<InstantRadio> = Mesh::new(InstantRadio::default(), me, 1000);
    let mut chat = Chat::new(H::default());
    let mut c = ContactInfo::new(Identity::new(sender));
    c.adv_type = ADV_TYPE_CHAT;
    c.out_path_len = 0; // known zero-hop path: the ACK goes out direct
    assert!(chat.tables().load_contact(c));

    // TXT_MSG: dest hash ‖ src hash ‖ MAC ‖ E(ts ‖ attempt ‖ text), zero-hop direct.
    let mut plain = ts.to_le_bytes().to_vec();
    plain.push(attempt);
    plain.extend_from_slice(text);
    let mut frame = vec![
        (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT) | ROUTE_TYPE_DIRECT,
        0,
        my_hash,
        sender[0],
    ];
    let mut enc = [0u8; 256];
    let n = encrypt_then_mac(&secret, &mut enc, &plain);
    frame.extend_from_slice(&enc[..n]);

    let clock = Clock(Cell::new(1000));
    let mut rtc = FixedRtc(1_800_000_000);
    let mut rng = ZeroRng;
    mesh.radio().rx.push(frame);
    for t in 1000..4000 {
        clock.0.set(t);
        let mut env = Env {
            ms: &clock,
            rtc: &mut rtc,
            rng: &mut rng,
        };
        mesh.poll(&mut chat, &mut env);
    }
    let msgs = chat.handler().msgs.len();
    let ack = mesh.radio().sent.iter().find_map(|f| {
        let mut p = Packet::new();
        (try_parse_packet(&mut p, f) && p.payload_type() == PAYLOAD_TYPE_ACK)
            .then(|| p.payload[..usize::from(p.payload_len)].to_vec())
    });
    (ack, msgs)
}

#[test]
fn ack_hash_vectors() {
    let doc = load("helpers.json");
    let mut n = 0;
    let mut fails = vec![];
    for c in doc["cases"].as_array().unwrap() {
        if c["kind"] != "ack_hash" {
            continue;
        }
        n += 1;
        let id = c["id"].as_str().unwrap();
        let i = &c["input"];
        let sender: [u8; 32] = unhex(i["pub_key"].as_str().unwrap()).try_into().unwrap();
        let ts = i["timestamp"].as_u64().unwrap() as u32;
        let attempt = i["attempt"].as_u64().unwrap() as u8;
        let text = unhex(i["text"].as_str().unwrap());
        let (ack, msgs) = ack_on_receipt(sender, ts, attempt, &text);
        let want = c["expect"]["ack_bytes"].as_str().unwrap();
        // Upstream/ZephCore send a 6-byte ACK (BaseChatMesh.cpp onPeerDataRecv: hash[4] ‖ hidden
        // attempt byte (0 when none) ‖ one RNG byte (0 with this zero RNG)); the vector is the hash.
        let got = ack.as_deref().map(|a| {
            assert_eq!(a.len(), 6, "{id}: ACK payload length");
            assert_eq!(a[4..], [0, 0], "{id}: ACK tail");
            hex(&a[..4])
        });
        if got.as_deref() != Some(want) {
            fails.push(format!(
                "FAIL {id}: expected ACK {want}, actual {got:?} (messages delivered: {msgs})"
            ));
        }
    }
    println!(
        "== ack_hash (receive path): cases {n}, FAILED {}",
        fails.len()
    );
    for f in &fails {
        println!("{f}");
    }
    assert!(n > 0);
    assert!(fails.is_empty(), "{} ack divergences", fails.len());
}

/// `vectors/chat.json` `channel_psk`: upstream `addChannel` with the real densaugeo/base64 1.4.0
/// decoder. Compared: `ChannelDetails::from_psk_base64` acceptance, secret and hash, and
/// `chat::base64::decode` length and bytes (which, unlike upstream, refuses an output longer than
/// its buffer: given a large buffer here).
#[test]
fn channel_psk_vectors() {
    let doc = load("chat.json");
    let mut fails = vec![];
    let mut n = 0;
    for c in doc["cases"].as_array().unwrap() {
        n += 1;
        let id = c["id"].as_str().unwrap();
        let psk = unhex(c["input"]["psk"].as_str().unwrap());
        // addChannel takes a C string: strlen() ends it at the first NUL.
        let cstr = &psk[..psk.iter().position(|&b| b == 0).unwrap_or(psk.len())];
        let e = &c["expect"];
        let mut buf = [0u8; 512];
        let got = rb64::decode(cstr, &mut buf).map(|k| hex(&buf[..k]));
        let want = e["decoded"].as_str().unwrap();
        if got.as_deref() != Ok(want) {
            fails.push(format!(
                "FAIL {id} [decoded] psk {cstr:02x?}: expected {want}, actual {got:?}"
            ));
        }
        let ch = ChannelDetails::from_psk_base64(b"ch", cstr);
        let acc = e["accepted"].as_bool().unwrap();
        if ch.is_some() != acc {
            fails.push(format!(
                "FAIL {id} [accepted] expected {acc}, actual {}",
                ch.is_some()
            ));
        }
        if let Some(ch) = ch {
            let h = hex(&ch.channel.hash);
            if h != e["hash"].as_str().unwrap() {
                fails.push(format!(
                    "FAIL {id} [hash] expected {}, actual {h}",
                    e["hash"]
                ));
            }
            let mut want_secret = unhex(want);
            want_secret.resize(32, 0);
            if ch.channel.secret[..] != want_secret[..] {
                fails.push(format!("FAIL {id} [secret] differs"));
            }
        }
    }
    println!("== channel_psk: cases {n}, FAILED {}", fails.len());
    for f in &fails {
        println!("{f}");
    }
    assert!(fails.is_empty(), "{} base64 divergences", fails.len());
}
