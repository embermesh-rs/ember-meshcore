//! QA: feed hostile and structured frames through Mesh::poll with a scripted radio.
#![allow(missing_docs)]
mod qa_common;
use std::cell::Cell;
use std::collections::VecDeque;

use heapless::Vec as HVec;
use meshcore::consts::*;
use meshcore::crypto::encrypt_then_mac;
use meshcore::dispatcher::Env;
use meshcore::envelope::Envelope;
use meshcore::identity::{GroupChannel, Identity, LocalIdentity};
use meshcore::mesh::*;
use meshcore::packet::Packet;
use meshcore::radio::*;
use meshcore::rng::Rng as MRng;
use meshcore::time::{ClockError, MillisClock, RtcClock, TimeSource};
use qa_common::Rng;

#[derive(Default)]
struct Radio {
    rx: VecDeque<(Vec<u8>, RxMeta)>,
    tx_active: bool,
    sent: Vec<Vec<u8>>,
    hostile_len: bool,
    history: Vec<Vec<u8>>,
}
impl meshcore::radio::Radio for Radio {
    fn recv_raw(&mut self, buf: &mut [u8; MAX_TRANS_UNIT]) -> Option<RxMeta> {
        let (raw, mut meta) = self.rx.pop_front()?;
        self.history.push(raw.clone());
        let n = raw.len().min(MAX_TRANS_UNIT);
        buf[..n].copy_from_slice(&raw[..n]);
        if !self.hostile_len {
            meta.len = n as u8;
        }
        Some(meta)
    }
    fn est_airtime_ms(&self, len: usize) -> u32 {
        20 + len as u32
    }
    fn packet_score(&self, _s: f32, _l: usize) -> f32 {
        0.5
    }
    fn start_send_raw(&mut self, frame: &[u8]) -> Result<(), TxStartError> {
        if frame.len() > MAX_TRANS_UNIT {
            return Err(TxStartError::TooLong);
        }
        assert!(frame.len() >= 2, "emitted degenerate frame");
        // everything we transmit must itself parse
        let mut p = Packet::new();
        let n = self.history.len();
        assert!(
            meshcore::dispatcher::try_parse_packet(&mut p, frame),
            "node transmitted an unparseable frame {frame:02x?}; recent rx {:02x?}",
            &self.history[n.saturating_sub(40)..]
        );
        self.sent.push(frame.to_vec());
        self.tx_active = true;
        Ok(())
    }
    fn take_send_outcome(&mut self) -> Option<TxOutcome> {
        if self.tx_active {
            self.tx_active = false;
            Some(TxOutcome::Sent { airtime_ms: 30 })
        } else {
            None
        }
    }
    fn is_tx_active(&self) -> bool {
        self.tx_active
    }
    fn on_send_finished(&mut self) {}
    fn is_in_recv_mode(&self) -> bool {
        !self.tx_active
    }
    fn is_receiving(&mut self) -> bool {
        false
    }
}

struct Clock(Cell<u32>);
impl MillisClock for Clock {
    fn millis(&self) -> u32 {
        self.0.get()
    }
}
struct Rtc(u32);
impl RtcClock for Rtc {
    fn now(&self) -> u32 {
        self.0
    }
    fn set(&mut self, t: u32, _s: TimeSource) -> Result<(), ClockError> {
        self.0 = t;
        Ok(())
    }
}
struct R(u64);
impl MRng for R {
    fn fill_bytes(&mut self, d: &mut [u8]) {
        for b in d {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

struct H {
    peer_hash: u8,
    peer_secret: [u8; 32],
    chan: GroupChannel,
    peer_id: Identity,
    got: usize,
}
impl MeshHandler for H {
    fn allow_packet_forward(&mut self, _c: &mut MeshCtx<'_>, _p: &Packet) -> bool {
        true
    }
    fn extra_ack_transmit_count(&self) -> u8 {
        3
    }
    fn search_peers_by_hash(
        &mut self,
        _self_id: &LocalIdentity,
        hash: u8,
        out: &mut HVec<u16, MAX_SEARCH_RESULTS>,
    ) {
        if hash == self.peer_hash {
            let _ = out.push(0);
            let _ = out.push(1);
            let _ = out.push(2);
            let _ = out.push(3);
        }
    }
    fn peer_shared_secret(&mut self, _self_id: &LocalIdentity, _i: u16, out: &mut [u8; 32]) {
        out.copy_from_slice(&self.peer_secret);
    }
    fn search_channels_by_hash(
        &mut self,
        hash: u8,
        out: &mut HVec<GroupChannel, MAX_HASH_MATCHES>,
    ) {
        if hash == self.chan.hash[0] {
            let _ = out.push(self.chan.clone());
        }
    }
    fn on_peer_data_recv(
        &mut self,
        c: &mut MeshCtx<'_>,
        _p: &Packet,
        ty: u8,
        _s: u16,
        secret: &[u8; 32],
        data: &[u8],
    ) {
        self.got += 1;
        // echo back, attacker-controlled length
        if let Some(h) = c.create_datagram(ty, &self.peer_id, secret, data, Envelope::V1) {
            c.send_flood(h, None, 10, 1);
        }
        if let Some(h) = c.create_ack(data.len() as u32) {
            c.send_direct(h, &data[..data.len().min(10)], 5, 0);
        }
    }
    fn on_peer_path_recv(
        &mut self,
        c: &mut MeshCtx<'_>,
        _p: &Packet,
        _s: u16,
        secret: &[u8; 32],
        path: &[u8],
        path_len: u8,
        et: u8,
        extra: &[u8],
    ) -> bool {
        self.got += 1;
        assert!(path.len() == (usize::from(path_len & 63) * (usize::from(path_len >> 6) + 1)));
        if let Some(h) = c.create_path_return(
            &[self.peer_hash],
            secret,
            path,
            path_len,
            et,
            extra,
            Envelope::V1,
        ) {
            c.send_flood(h, None, 0, 1 + (path_len & 1));
        }
        true
    }
    fn on_anon_data_recv(
        &mut self,
        c: &mut MeshCtx<'_>,
        _p: &Packet,
        secret: &[u8; 32],
        sender: &Identity,
        data: &[u8],
    ) {
        self.got += 1;
        if let Some(h) =
            c.create_datagram(PAYLOAD_TYPE_RESPONSE, sender, secret, data, Envelope::V1)
        {
            c.send_direct(h, &[1, 2, 3], 3, 0);
        }
    }
    fn on_group_data_recv(
        &mut self,
        c: &mut MeshCtx<'_>,
        _p: &Packet,
        ty: u8,
        ch: &GroupChannel,
        data: &[u8],
    ) {
        self.got += 1;
        if let Some(h) = c.create_group_datagram(ty, ch, data, Envelope::V1) {
            c.send_flood(h, Some([1, 2]), 5, 2);
        }
    }
    fn on_advert_recv(
        &mut self,
        _c: &mut MeshCtx<'_>,
        _p: &Packet,
        _id: &Identity,
        _ts: u32,
        app: &[u8],
    ) {
        self.got += 1;
        assert!(app.len() <= MAX_ADVERT_DATA_SIZE);
    }
    fn on_trace_recv(
        &mut self,
        c: &mut MeshCtx<'_>,
        _p: &Packet,
        tag: u32,
        auth: u32,
        flags: u8,
        snrs: &[u8],
        hashes: &[u8],
    ) {
        self.got += 1;
        assert!(snrs.len() <= 64);
        assert!(hashes.len() <= MAX_PACKET_PAYLOAD);
        if let Some(h) = c.create_trace(tag, auth, flags) {
            c.send_direct(h, hashes, hashes.len().min(255) as u8, 0);
        }
    }
    fn on_control_data_recv(&mut self, c: &mut MeshCtx<'_>, p: &Packet) {
        if let Some(h) = c.create_control_data(&p.payload[..p.payload_len as usize]) {
            c.send_zero_hop(h, Some([9, 9]), 0);
        }
    }
    fn on_raw_data_recv(&mut self, c: &mut MeshCtx<'_>, p: &Packet) {
        if let Some(h) = c.create_raw_data(&p.payload[..p.payload_len as usize]) {
            c.send_zero_hop(h, None, 0);
        }
    }
}

fn pkt(header: u8, transport: bool, path_len: u8, path: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut f = vec![header];
    if transport {
        f.extend_from_slice(&[1, 2, 3, 4]);
    }
    f.push(path_len);
    f.extend_from_slice(path);
    f.extend_from_slice(payload);
    f
}

fn run(seed: u64, iters: usize, hostile_meta: bool) {
    let me = LocalIdentity::from_seed(&[1u8; 32]);
    let peer = LocalIdentity::from_seed(&[2u8; 32]);
    let secret = *me
        .shared_secret(&peer.identity().pub_key)
        .unwrap()
        .as_bytes();
    let chan = GroupChannel {
        hash: [0x42],
        secret: [7; 32],
    };
    let chan_secret = chan.secret;
    let me_pub = me.identity().pub_key;
    let my_hash = me.identity().pub_key[0];
    let peer_hash = peer.identity().pub_key[0];
    let mut mesh = Mesh::<Radio, 32>::new(
        Radio {
            hostile_len: hostile_meta,
            ..Default::default()
        },
        me,
        1000,
    );
    let mut h = H {
        peer_hash,
        peer_secret: secret,
        chan: chan.clone(),
        peer_id: *peer.identity(),
        got: 0,
    };
    let clock = Clock(Cell::new(1000));
    let mut rtc = Rtc(1_700_000_000);
    let mut rng = R(seed);
    let mut r = Rng(seed);
    let strangers: Vec<LocalIdentity> = (10..14u8)
        .map(|i| LocalIdentity::from_seed(&[i; 32]))
        .collect();

    for it in 0..iters {
        let route = [0u8, 1, 2, 3][r.below(4)];
        let ty = r.below(16) as u8;
        let header = route
            | (ty << 2)
            | (if r.below(12) == 0 {
                (r.below(4) as u8) << 6
            } else {
                0
            });
        let transport = route == 0 || route == 3;
        // path
        let (path_len, path) = if r.below(3) == 0 {
            (r.byte(), r.upto(70))
        } else {
            let hs = 1 + r.below(3);
            let cnt = r.below(64 / hs + 1).min(63);
            let mut p = r.bytes(hs * cnt);
            if cnt > 0 && r.below(2) == 0 {
                p[0] = my_hash;
            }
            ((((hs - 1) as u8) << 6) | cnt as u8, p)
        };
        // payload
        let payload: Vec<u8> = match ty {
            0..=2 | 8 => {
                // peer datagram: valid MAC
                let plain = if ty == 8 {
                    let mut v = vec![r.byte()];
                    v.extend(r.upto(80));
                    if r.below(2) == 0 {
                        let hs = 1 + r.below(3);
                        let cnt = r.below(10);
                        v[0] = (((hs - 1) as u8) << 6) | cnt as u8;
                        v.extend(r.bytes(hs * cnt + 2));
                    }
                    v
                } else {
                    r.upto(170)
                };
                let mut enc = vec![0u8; 200];
                let n = encrypt_then_mac(&secret, &mut enc, &plain);
                let mut p = vec![
                    if r.below(8) == 0 { r.byte() } else { my_hash },
                    if r.below(8) == 0 { r.byte() } else { peer_hash },
                ];
                p.extend_from_slice(&enc[..n]);
                if r.below(6) == 0 {
                    let k = r.below(p.len() + 1);
                    p.truncate(k);
                }
                if r.below(6) == 0 && p.len() > 4 {
                    let i = r.below(p.len());
                    p[i] ^= 1 << r.below(8);
                }
                p
            }
            3 => r.upto(12),
            4 => {
                // advert, signed by stranger (valid) or garbage
                let s = &strangers[r.below(4)];
                let mx = if r.below(8) == 0 { 60 } else { 34 };
                let app = r.upto(mx);
                let mut msg = s.identity().pub_key.to_vec();
                msg.extend_from_slice(&r.next().to_le_bytes()[..4]);
                msg.extend_from_slice(&app);
                let sig = s.sign(&msg);
                let mut p = msg[..36].to_vec();
                p.extend_from_slice(&sig);
                p.extend_from_slice(&app);
                if r.below(5) == 0 {
                    let k = r.below(p.len() + 1);
                    p.truncate(k);
                }
                if r.below(8) == 0 && !p.is_empty() {
                    let i = r.below(p.len());
                    p[i] ^= 0x10;
                }
                if r.below(10) == 0 && p.len() >= 32 {
                    p[..32].copy_from_slice(&me_pub);
                }
                p
            }
            5 | 6 => {
                let plain = r.upto(170);
                let mut enc = vec![0u8; 200];
                let n = encrypt_then_mac(&chan_secret, &mut enc, &plain);
                let mut p = vec![if r.below(8) == 0 { r.byte() } else { 0x42 }];
                p.extend_from_slice(&enc[..n]);
                if r.below(6) == 0 {
                    let k = r.below(p.len() + 1);
                    p.truncate(k);
                }
                p
            }
            7 => {
                let s = &strangers[r.below(4)];
                let sec = *s.shared_secret(&me_pub).unwrap().as_bytes();
                let plain = r.upto(140);
                let mut enc = vec![0u8; 200];
                let n = encrypt_then_mac(&sec, &mut enc, &plain);
                let mut p = vec![my_hash];
                if r.below(10) == 0 {
                    p.extend(r.bytes(32));
                } else {
                    p.extend_from_slice(&s.identity().pub_key);
                }
                p.extend_from_slice(&enc[..n]);
                if r.below(6) == 0 {
                    let k = r.below(p.len() + 1);
                    p.truncate(k);
                }
                p
            }
            9 => {
                let flags = r.byte();
                let mut p = r.bytes(8);
                p.push(flags);
                let n = r.below(120);
                let mut hashes = r.bytes(n);
                for hsh in hashes.iter_mut() {
                    if r.below(4) == 0 {
                        *hsh = my_hash;
                    }
                }
                p.extend(hashes);
                if r.below(8) == 0 {
                    p.truncate(r.below(12));
                }
                p
            }
            10 => {
                let mut p = vec![
                    (r.below(16) as u8) << 4 | if r.below(2) == 0 { 3 } else { r.byte() & 15 },
                ];
                p.extend(r.upto(12));
                p
            }
            11 => {
                let mut p = vec![0x80 | r.byte()];
                p.extend(r.upto(40));
                if r.below(10) == 0 {
                    p.clear();
                }
                p
            }
            _ => r.upto(190),
        };
        let mut frame = pkt(header, transport, path_len, &path, &payload);
        if r.below(10) == 0 {
            frame.truncate(r.below(frame.len() + 1));
        }
        if r.below(30) == 0 {
            frame.extend(r.upto(60));
        }
        let meta = RxMeta {
            len: if hostile_meta {
                [0u8, 1, 255, frame.len().min(255) as u8][r.below(4)]
            } else {
                0
            },
            snr_q4: [i8::MIN, i8::MAX, 0, r.byte() as i8][r.below(4)],
            rssi_dbm: [i16::MIN, i16::MAX, -100, 0][r.below(4)],
        };
        mesh.radio().rx.push_back((frame, meta));
        if r.below(3) == 0 {
            mesh.radio().rx.push_back((vec![], meta));
        }
        // advance time (including wrap)
        let c = clock.0.get();
        clock.0.set(if it == iters / 2 {
            u32::MAX - 500
        } else {
            c.wrapping_add(r.below(700) as u32)
        });
        let mut env = Env {
            ms: &clock,
            rtc: &mut rtc,
            rng: &mut rng,
        };
        let _ = mesh.poll(&mut h, &mut env);
    }
    // drain: advance time until idle; pool must be fully returned
    for _ in 0..200_000 {
        let mut env = Env {
            ms: &clock,
            rtc: &mut rtc,
            rng: &mut rng,
        };
        match mesh.poll(&mut h, &mut env) {
            meshcore::dispatcher::Wake::Now => {}
            meshcore::dispatcher::Wake::At(t) => clock.0.set(t),
            meshcore::dispatcher::Wake::Idle => break,
        }
    }
    let d = mesh.dispatcher();
    assert_eq!(d.pool().outbound_total(), 0, "queue not drained");
    assert_eq!(d.pool().free_count(), 32, "leaked pool slots");
    let sent = mesh.radio().sent.len();
    eprintln!("seed {seed}: handler events {} frames sent {}", h.got, sent);
    if !hostile_meta {
        // A PATH whose extra type is not RESPONSE, ACK or the filler is refused before the
        // handler (ZephCore), so random PATH bodies reach it less often than they used to.
        assert!(h.got > iters / 25, "fuzzer not reaching handlers");
        assert!(sent > iters / 10);
    }
}

#[test]
fn mesh_structured_hostile_frames_conserve_pool() {
    for seed in 1..=4u64 {
        run(seed * 0x9E37_79B9, 4000, false);
    }
}

#[test]
fn mesh_radio_lies_about_length_and_meta() {
    // meta.len 0 / 1 / 255 regardless of the real frame; extreme SNR/RSSI
    for seed in 1..=3u64 {
        run(seed * 77, 3000, true);
    }
}
