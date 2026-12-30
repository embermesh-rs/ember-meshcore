//! ChatMesh tests: two or three real [`Mesh`] nodes over fake radios, plus direct calls of the
//! private receive functions for malformed input.

use std::vec;
use std::vec::Vec as StdVec;

use super::*;
use crate::advert::ADV_TYPE_REPEATER;
use crate::crypto::mac_then_decrypt;
use crate::dispatcher::test_support::*;
use crate::dispatcher::{Env, Wake, try_parse_packet};
use crate::mesh::Mesh;

type Chat = ChatMesh<TH, 12, 4>; // 4 real contacts + 8 transient, 4 channels

const PSK: &[u8] = b"izOH6cXN6mrJ5e26oRXNcg==";

#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Discovered {
        name: StdVec<u8>,
        is_new: bool,
        path_len: u8,
        ty: u8,
    },
    Full,
    Overwrite(u8),
    PathUpdated(u8),
    Msg {
        from: u8,
        ts: u32,
        text: StdVec<u8>,
    },
    Cmd {
        from: u8,
        ts: u32,
        text: StdVec<u8>,
    },
    Cli {
        from: u8,
        text: StdVec<u8>,
    },
    Signed {
        ts: u32,
        prefix: [u8; 4],
        text: StdVec<u8>,
    },
    Timeout,
    ChanMsg {
        ts: u32,
        text: StdVec<u8>,
    },
    ChanData {
        ty: u16,
        data: StdVec<u8>,
    },
    Req {
        from: u8,
        data: StdVec<u8>,
    },
    Resp {
        from: u8,
        data: StdVec<u8>,
    },
    Anon(StdVec<u8>),
    TimeSample {
        ts: u32,
        hops: u8,
    },
}

#[derive(Debug)]
struct TH {
    ev: StdVec<Ev>,
    /// ACKs `process_ack` accepts, with the contact they are for.
    expect: StdVec<(u32, [u8; 32])>,
    no_auto: bool,
    overwrite: bool,
    max_hops: u8,
    flood_ms: u32,
    direct_ms: u32,
    extra_acks: u8,
    cli_reply: StdVec<u8>,
    req_reply: StdVec<u8>,
    blobs: StdVec<(StdVec<u8>, StdVec<u8>)>,
    scoped: StdVec<(u8, u32)>,
    forward: bool,
    /// `accept_envelope` also takes envelopes other than V1.
    accept_v2: bool,
    /// What `is_repeated_text` answers.
    repeated: bool,
    /// `is_repeated_text` calls: sender hash and timestamp.
    repeat_calls: StdVec<(u8, u32)>,
}

impl TH {
    fn new() -> Self {
        Self {
            ev: StdVec::new(),
            expect: StdVec::new(),
            no_auto: false,
            overwrite: false,
            max_hops: 0,
            flood_ms: 1000,
            direct_ms: 500,
            extra_acks: 0,
            cli_reply: StdVec::new(),
            req_reply: StdVec::new(),
            blobs: StdVec::new(),
            scoped: StdVec::new(),
            forward: false,
            accept_v2: false,
            repeated: false,
            repeat_calls: StdVec::new(),
        }
    }
    fn take(&mut self) -> StdVec<Ev> {
        core::mem::take(&mut self.ev)
    }
}

impl MeshHandler for TH {
    fn lbt_window_ms(&self, lbt_slot_ms: u32) -> u32 {
        lbt_slot_ms * 7
    }
    fn extra_ack_transmit_count(&self) -> u8 {
        self.extra_acks
    }
    fn allow_packet_forward(&mut self, _: &mut MeshCtx<'_>, _: &Packet) -> bool {
        self.forward
    }
    fn on_anon_data_recv(
        &mut self,
        _: &mut MeshCtx<'_>,
        _: &Packet,
        _: &[u8; 32],
        _: &Identity,
        data: &[u8],
    ) {
        self.ev.push(Ev::Anon(data.to_vec()));
    }
}

impl ChatHandler for TH {
    fn should_auto_add_contact_type(&self, _ty: u8) -> bool {
        !self.no_auto
    }
    fn on_contacts_full(&mut self, _: &mut ChatCtx<'_, '_>) {
        self.ev.push(Ev::Full);
    }
    fn should_overwrite_when_full(&self) -> bool {
        self.overwrite
    }
    fn auto_add_max_hops(&self) -> u8 {
        self.max_hops
    }
    fn on_contact_overwrite(&mut self, _: &mut ChatCtx<'_, '_>, k: &[u8; 32]) {
        self.ev.push(Ev::Overwrite(k[0]));
    }
    fn on_discovered_contact(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        c: &ContactInfo,
        is_new: bool,
        path_len: u8,
        _path: &[u8],
    ) {
        self.ev.push(Ev::Discovered {
            name: c.name_bytes().to_vec(),
            is_new,
            path_len,
            ty: c.adv_type,
        });
    }
    fn process_ack(&mut self, ctx: &mut ChatCtx<'_, '_>, data: &[u8; 4]) -> Option<usize> {
        let ack = u32::from_le_bytes(*data);
        if let Some(i) = self.expect.iter().position(|e| e.0 == ack) {
            let (_, key) = self.expect.remove(i);
            return ctx.tables().contact_index(&key, 32);
        }
        ctx.check_connections_ack(data)
    }
    fn on_contact_path_updated(&mut self, _: &mut ChatCtx<'_, '_>, c: &ContactInfo) {
        self.ev.push(Ev::PathUpdated(c.id.pub_key[0]));
    }
    fn on_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        c: &ContactInfo,
        _: &Packet,
        ts: u32,
        text: &[u8],
    ) {
        self.ev.push(Ev::Msg {
            from: c.id.pub_key[0],
            ts,
            text: text.to_vec(),
        });
    }
    fn on_command_data_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        c: &ContactInfo,
        _: &Packet,
        ts: u32,
        text: &[u8],
    ) {
        self.ev.push(Ev::Cmd {
            from: c.id.pub_key[0],
            ts,
            text: text.to_vec(),
        });
    }
    fn on_cli_command_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        c: &ContactInfo,
        _: &Packet,
        _ts: u32,
        text: &[u8],
        reply: &mut Vec<u8, MAX_TEXT_LEN>,
    ) {
        self.ev.push(Ev::Cli {
            from: c.id.pub_key[0],
            text: text.to_vec(),
        });
        let _ = reply.extend_from_slice(&self.cli_reply);
    }
    fn on_signed_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &ContactInfo,
        _: &Packet,
        ts: u32,
        prefix: &[u8; 4],
        text: &[u8],
    ) {
        self.ev.push(Ev::Signed {
            ts,
            prefix: *prefix,
            text: text.to_vec(),
        });
    }
    fn calc_flood_timeout_millis_for(&self, _airtime: u32) -> u32 {
        self.flood_ms
    }
    fn calc_direct_timeout_millis_for(&self, _airtime: u32, _path_len: u8) -> u32 {
        self.direct_ms
    }
    fn on_send_timeout(&mut self, _: &mut ChatCtx<'_, '_>) {
        self.ev.push(Ev::Timeout);
    }
    fn on_channel_message_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &GroupChannel,
        _: &Packet,
        ts: u32,
        text: &[u8],
    ) {
        self.ev.push(Ev::ChanMsg {
            ts,
            text: text.to_vec(),
        });
    }
    fn on_channel_data_recv(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        _: &GroupChannel,
        _: &Packet,
        ty: u16,
        data: &[u8],
    ) {
        self.ev.push(Ev::ChanData {
            ty,
            data: data.to_vec(),
        });
    }
    fn on_contact_request(
        &mut self,
        _: &mut ChatCtx<'_, '_>,
        c: &ContactInfo,
        _ts: u32,
        data: &[u8],
        reply: &mut [u8],
    ) -> usize {
        self.ev.push(Ev::Req {
            from: c.id.pub_key[0],
            data: data.to_vec(),
        });
        reply[..self.req_reply.len()].copy_from_slice(&self.req_reply);
        self.req_reply.len()
    }
    fn on_contact_response(&mut self, _: &mut ChatCtx<'_, '_>, c: &ContactInfo, data: &[u8]) {
        self.ev.push(Ev::Resp {
            from: c.id.pub_key[0],
            data: data.to_vec(),
        });
    }
    fn send_flood_scoped_contact(
        &mut self,
        ctx: &mut MeshCtx<'_>,
        r: &ContactInfo,
        pkt: PacketHandle,
        delay_ms: u32,
    ) {
        self.scoped.push((r.id.pub_key[0], delay_ms));
        ctx.send_flood(pkt, None, delay_ms, 1);
    }
    fn on_advert_time_sample(&mut self, _: &Identity, ts: u32, hops: u8) {
        self.ev.push(Ev::TimeSample { ts, hops });
    }
    fn is_repeated_text(&mut self, from: &ContactInfo, sender_timestamp: u32) -> bool {
        self.repeat_calls
            .push((from.id.pub_key[0], sender_timestamp));
        self.repeated
    }
    fn get_blob_by_key(&mut self, key: &[u8], dest: &mut [u8]) -> usize {
        match self.blobs.iter().find(|b| b.0 == key) {
            Some((_, v)) => {
                let n = v.len().min(dest.len());
                dest[..n].copy_from_slice(&v[..n]);
                n
            }
            None => 0,
        }
    }
    fn put_blob_by_key(&mut self, key: &[u8], src: &[u8]) -> bool {
        self.blobs.retain(|b| b.0 != key);
        self.blobs.push((key.to_vec(), src.to_vec()));
        true
    }
    fn accept_envelope(&mut self, _from: ChatPeer<'_>, env: Envelope) -> bool {
        env == Envelope::V1 || self.accept_v2
    }
}

struct Node {
    clock: TestClock,
    rtc: TestRtc,
    rng: ScriptRng,
    mesh: Mesh<FakeRadio>,
    chat: Chat,
}

impl Node {
    fn new(seed: u8) -> Self {
        let mut radio = FakeRadio::default();
        radio.score = 1.0; // no score-based RX delay
        let mesh = Mesh::new(radio, LocalIdentity::from_seed(&[seed; 32]), 1000);
        let chat = ChatMesh::new(TH::new());
        Self {
            clock: TestClock::new(1000),
            rtc: TestRtc(1_700_000_000 + u32::from(seed)),
            rng: ScriptRng::default(),
            mesh,
            chat,
        }
    }
    fn id(&self) -> Identity {
        *self.mesh.self_id().identity()
    }
    fn key(&self) -> [u8; 32] {
        self.id().pub_key
    }
    fn hash(&self) -> u8 {
        self.key()[0]
    }
    fn h(&mut self) -> &mut TH {
        self.chat.handler_mut()
    }
    fn with_env<T>(
        &mut self,
        f: impl FnOnce(&mut Mesh<FakeRadio>, &mut Chat, &mut Env<'_>) -> T,
    ) -> T {
        let mut env = Env {
            ms: &self.clock,
            rtc: &mut self.rtc,
            rng: &mut self.rng,
        };
        f(&mut self.mesh, &mut self.chat, &mut env)
    }
    fn poll(&mut self) -> Wake {
        self.with_env(|m, c, e| m.poll(c, e))
    }
    fn maintenance(&mut self) {
        self.with_env(|m, c, e| m.maintenance(c, e));
    }
    /// Role code with the handler and a `ChatCtx`.
    fn run<T>(&mut self, f: impl FnOnce(&mut TH, &mut ChatCtx<'_, '_>) -> T) -> T {
        self.with_env(|m, c, e| m.with_ctx(c, e, |chat, mctx| chat.with_chat(mctx, f)))
    }
    /// Role code with the `ChatMesh` and the raw mesh context.
    fn raw<T>(&mut self, f: impl FnOnce(&mut Chat, &mut MeshCtx<'_>) -> T) -> T {
        self.with_env(|m, c, e| m.with_ctx(c, e, f))
    }
    fn rx(&mut self, frame: &[u8]) {
        self.mesh.radio().push(frame);
        self.poll();
    }
    fn now(&self) -> u32 {
        self.clock.get()
    }
    fn advance(&mut self, ms: u32) {
        self.clock.set(self.now().wrapping_add(ms));
    }
    /// Polls (completing each TX at once) until idle or `horizon_ms` passes; returns the frames.
    fn flush_tx(&mut self, horizon_ms: u32) -> StdVec<StdVec<u8>> {
        let end = self.now().wrapping_add(horizon_ms);
        for _ in 0..10_000 {
            let w = self.poll();
            if self.mesh.radio().active {
                self.mesh.radio().completion = true;
                continue;
            }
            match w {
                Wake::Now => {}
                Wake::At(t) if end.wrapping_sub(t) as i32 >= 0 => self.clock.set(t),
                _ => return core::mem::take(&mut self.mesh.radio().sent),
            }
        }
        panic!("flush_tx did not settle");
    }
    /// Adds `o` as a contact with no path.
    fn learn(&mut self, o: &Node, name: &[u8]) {
        let mut c = ContactInfo::new(o.id());
        strncpy(&mut c.name, name);
        c.adv_type = ADV_TYPE_CHAT;
        c.out_path_len = OUT_PATH_UNKNOWN;
        assert!(self.chat.tables().load_contact(c));
    }
    fn set_path(&mut self, o: &Node, path: &[u8]) {
        let k = o.key();
        let mut t = self.chat.tables();
        let c = t.lookup_contact_by_pub_key(&k, 32).unwrap();
        assert!(c.set_out_path(path, path.len() as u8));
    }
    fn contact(&mut self, o: &Node) -> ContactInfo {
        let k = o.key();
        self.chat
            .tables()
            .lookup_contact_by_pub_key(&k, 32)
            .unwrap()
            .clone()
    }
    fn add_channel(&mut self) -> GroupChannel {
        let i = self.chat.tables().add_channel(b"Public", PSK).unwrap();
        self.chat.tables().channel(i).unwrap().channel.clone()
    }
}

/// Two nodes that know each other, with no paths.
fn pair() -> (Node, Node) {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    assert_ne!(a.hash(), b.hash());
    a.learn(&b, b"bob");
    b.learn(&a, b"alice");
    (a, b)
}

/// Like [`pair`], with an empty (zero-hop) path in both directions.
fn linked_pair() -> (Node, Node) {
    let (mut a, mut b) = pair();
    a.set_path(&b, &[]);
    b.set_path(&a, &[]);
    (a, b)
}

fn parse(f: &[u8]) -> Packet {
    let mut p = Packet::new();
    assert!(try_parse_packet(&mut p, f), "{f:02x?}");
    p
}

fn ty(f: &[u8]) -> u8 {
    parse(f).payload_type()
}

fn payload(f: &[u8]) -> StdVec<u8> {
    let p = parse(f);
    p.payload[..usize::from(p.payload_len)].to_vec()
}

fn secret(a: &Node, b: &Node) -> [u8; 32] {
    *a.mesh.self_id().shared_secret(&b.key()).unwrap().as_bytes()
}

/// Decrypts the data of a peer datagram (`dest ‖ src ‖ MAC ‖ ciphertext`).
fn decrypt_peer(frame: &[u8], secret: &[u8; 32]) -> StdVec<u8> {
    let p = payload(frame);
    let mut out = [0u8; MAX_PACKET_PAYLOAD];
    let n = mac_then_decrypt(secret, &mut out, &p[2..]).expect("MAC");
    out[..n].to_vec()
}

fn ident(seed: u8) -> Identity {
    *LocalIdentity::from_seed(&[seed; 32]).identity()
}

/// A contact table entry for the table tests.
fn entry(seed: u8, lastmod: u32, flags: u8, ty: u8) -> ContactInfo {
    let mut c = ContactInfo::new(ident(seed));
    strncpy(&mut c.name, std::format!("n{seed}").as_bytes());
    c.adv_type = ty;
    c.flags = flags;
    c.lastmod = lastmod;
    c.out_path_len = OUT_PATH_UNKNOWN;
    c
}

fn advert_frame(n: &mut Node, name: &[u8], lat_lon: Option<(f64, f64)>) -> StdVec<u8> {
    n.run(|_, ctx| {
        let h = ctx.create_self_advert(name, lat_lon).unwrap();
        ctx.mesh().send_flood(h, None, 0, 1);
    });
    let mut f = n.flush_tx(1000);
    assert_eq!(f.len(), 1);
    f.remove(0)
}

// ---- catalog ---------------------------------------------------------------------------------

/// UNIT-CHAT-001: an empty contact slot (all-zero key) matches no lookup.
#[test]
fn empty_slot_skipped() {
    let mut n = Node::new(1);
    // a real contact whose key starts with 0x00 (found from a known seed)
    let real_id = *LocalIdentity::from_seed(&{
        let mut s = [0u8; 32];
        s[0] = 0x63;
        s[1] = 0x01;
        s
    })
    .identity();
    assert_eq!(real_id.pub_key[0], 0);
    let mut real = ContactInfo::new(real_id);
    strncpy(&mut real.name, b"alice");
    real.adv_type = ADV_TYPE_CHAT;

    let mut empty = ContactInfo::default(); // what a cleared anon slot holds
    assert!(empty.is_empty_slot());
    assert!(!real.is_empty_slot());
    n.run(|h, ctx| {
        assert!(ctx.add_contact(h, empty.clone())); // occupies a slot inside num_contacts
        assert!(ctx.add_contact(h, real.clone()));
    });
    assert_eq!(n.chat.tables().num_contacts(), 2);

    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat
        .search_peers_by_hash(n.mesh.self_id(), 0x00, &mut found);
    assert_eq!(found.len(), 1); // only the real contact with hash 0x00
    let mut t = n.chat.tables();
    let zero = [0u8; 32];
    assert!(t.lookup_contact_by_pub_key(&zero, 32).is_none());
    assert!(t.lookup_contact_by_pub_key(&zero, 1).is_some());
    assert_eq!(t.lookup_contact_by_pub_key(&zero, 1).unwrap().id, real_id);
    let by_name = t.search_contacts_by_prefix(b"").unwrap();
    assert_eq!(by_name.name_bytes(), b"alice");
    empty.adv_type = ADV_TYPE_NONE;
    assert!(!t.remove_contact(&empty.id)); // the empty slot is not a removable match
    assert!(t.remove_contact(&real_id));
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat
        .search_peers_by_hash(n.mesh.self_id(), 0x00, &mut found);
    assert!(found.is_empty());
}

/// UNIT-CHAT-002: `sendGroupMessage` refuses a negative text length. A slice cannot have one;
/// the port's equivalent is that any text, however long, is cut instead of overrunning.
#[test]
fn group_msg_negative_len() {
    let (mut a, mut b) = pair();
    let ch = a.add_channel();
    b.add_channel();
    let long_name = [b'n'; 200];
    let long_text = [b'x'; 1000];
    a.run(|h, ctx| ctx.send_group_message(h, 1, &ch, &long_name, &long_text))
        .unwrap();
    // an unconfigured (all-zero) channel works too, and empty text is fine
    let zero = GroupChannel::default();
    a.run(|h, ctx| ctx.send_group_message(h, 2, &zero, b"me", b""))
        .unwrap();
    let frames = a.flush_tx(2000);
    assert_eq!(frames.len(), 2);
    b.rx(&frames[0]);
    let Ev::ChanMsg { text, .. } = b.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(text.len(), MAX_TEXT_LEN);
    assert!(text.starts_with(&[b'n'; 160]));
}

/// The dispatcher sees the role's backoff window through the chat layer.
#[test]
fn lbt_window_reaches_the_mesh() {
    let n = Node::new(1);
    assert_eq!(MeshHandler::lbt_window_ms(&n.chat, 12), 84);
}

/// The fixed delays ZephCore 1.19.2 removed, and those it kept.
#[test]
fn reply_delays_are_zephcores() {
    assert_eq!(TXT_ACK_DELAY_MS, 0);
    assert_eq!(SERVER_RESPONSE_DELAY_MS, 0);
    assert_eq!(CLI_REPLY_DELAY_MS, 0);
    assert_eq!(RETURN_PATH_RETRY_DELAY_MS, 3000);
    assert_eq!(crate::mesh::ACK_SPACING_MS, 300);
}

// ---- direct messages -------------------------------------------------------------------------

#[test]
fn dm_flood_ack_path_learning_and_reciprocal() {
    let (mut a, mut b) = pair();
    let kb = b.key();
    let sent = a
        .run(|h, ctx| ctx.send_message(h, &kb, 1234, 0, b"hello"))
        .unwrap();
    assert_eq!(sent.route, SendRoute::Flood);
    assert_eq!(sent.est_timeout_ms, 1000);
    // the ACK is SHA-256(ts ‖ flags ‖ text ‖ sender pub)[..4]
    let mut buf = std::vec![];
    buf.extend_from_slice(&1234u32.to_le_bytes());
    buf.push(0);
    buf.extend_from_slice(b"hello");
    buf.extend_from_slice(&a.key());
    let mut d = [0u8; 4];
    crate::crypto::sha256_into(&mut d, &[&buf]);
    assert_eq!(sent.token, u32::from_le_bytes(d));
    a.h().expect.push((sent.token, kb));

    let frames = a.flush_tx(2000);
    assert_eq!(frames.len(), 1);
    assert_eq!(ty(&frames[0]), PAYLOAD_TYPE_TXT_MSG);
    assert!(parse(&frames[0]).is_route_flood());
    assert_eq!(a.h().scoped, vec![(b.hash(), 0)]);

    b.rx(&frames[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::Msg {
            from: a.hash(),
            ts: 1234,
            text: b"hello".to_vec()
        }]
    );
    // a flood is answered with a PATH that carries the ACK (6 bytes: hash, attempt, random)
    let back = b.flush_tx(2000);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_PATH);
    assert_eq!(b.h().scoped, vec![(a.hash(), TXT_ACK_DELAY_MS)]);
    let data = decrypt_peer(&back[0], &secret(&b, &a));
    assert_eq!(data[0], 0); // empty path
    assert_eq!(data[1], PAYLOAD_TYPE_ACK);
    assert_eq!(&data[2..6], &sent.token.to_le_bytes());
    assert_eq!(data[6], 0); // attempt tail: none

    a.rx(&back[0]);
    assert_eq!(a.h().take(), vec![Ev::PathUpdated(b.hash())]);
    let c = a.contact(&b);
    assert_eq!(c.out_path_len, 0); // a known, zero-hop path
    assert_eq!(c.lastmod, a.rtc.0);
    // the ACK matched: no timeout, nothing due
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
    a.advance(5000);
    a.maintenance();
    assert!(a.h().take().is_empty());

    // a reciprocal path goes back, directly
    let recip = a.flush_tx(2000);
    assert_eq!(recip.len(), 1);
    assert_eq!(ty(&recip[0]), PAYLOAD_TYPE_PATH);
    b.rx(&recip[0]);
    assert_eq!(b.h().take(), vec![Ev::PathUpdated(a.hash())]);
    assert_eq!(b.contact(&a).out_path_len, 0);

    // now both ways are direct: message, ACK
    let sent = a
        .run(|h, ctx| ctx.send_message(h, &kb, 1235, 0, b"again"))
        .unwrap();
    assert_eq!(sent.route, SendRoute::Direct);
    assert_eq!(sent.est_timeout_ms, 500);
    a.h().expect.push((sent.token, kb));
    let frames = a.flush_tx(2000);
    assert!(parse(&frames[0]).is_route_direct());
    b.rx(&frames[0]);
    assert_eq!(b.h().take().len(), 1);
    let acks = b.flush_tx(2000);
    assert_eq!(acks.len(), 1);
    assert_eq!(ty(&acks[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&acks[0]).is_route_direct());
    assert_eq!(payload(&acks[0]).len(), 6);
    assert_eq!(&payload(&acks[0])[..4], &sent.token.to_le_bytes());
    a.rx(&acks[0]);
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None); // timeout cancelled
}

#[test]
fn multi_ack_precedes_ack_when_enabled() {
    let (mut a, mut b) = linked_pair();
    b.h().extra_acks = 1;
    let kb = b.key();
    let sent = a
        .run(|h, ctx| ctx.send_message(h, &kb, 1, 0, b"x"))
        .unwrap();
    a.h().expect.push((sent.token, kb));
    let f = a.flush_tx(2000);
    b.rx(&f[0]);
    let acks = b.flush_tx(2000);
    assert_eq!(acks.len(), 2);
    assert_eq!(ty(&acks[0]), PAYLOAD_TYPE_MULTIPART);
    assert_eq!(ty(&acks[1]), PAYLOAD_TYPE_ACK);
    let multi = payload(&acks[0]);
    assert_eq!(multi[0], (1 << 4) | PAYLOAD_TYPE_ACK);
    assert_eq!(&multi[1..5], &sent.token.to_le_bytes());
    assert_eq!(multi.len(), 7);
    assert_eq!(payload(&acks[1]).len(), 6);
    // the receiver takes the first ACK it hears and ignores the second
    a.rx(&acks[0]);
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
    a.rx(&acks[1]);
    assert!(a.h().expect.is_empty());
}

#[test]
fn ack_unknown_does_not_cancel_timeout() {
    let (mut a, b) = pair();
    let kb = b.key();
    let sent = a
        .run(|h, ctx| ctx.send_message(h, &kb, 1, 0, b"x"))
        .unwrap();
    assert_eq!(
        a.chat.ms_until_maintenance(a.now()),
        Some(sent.est_timeout_ms + 1)
    );
    // an ACK for something else, and one that is all zero
    for ack in [sent.token ^ 1, 0] {
        let mut f = vec![PAYLOAD_TYPE_ACK << 2 | ROUTE_TYPE_FLOOD, 0];
        f.extend_from_slice(&ack.to_le_bytes());
        a.rx(&f);
    }
    assert!(a.chat.ms_until_maintenance(a.now()).is_some());
}

#[test]
fn send_timeout_fires_once_when_no_ack() {
    let (mut a, b) = pair();
    let kb = b.key();
    a.run(|h, ctx| ctx.send_message(h, &kb, 1, 0, b"x"))
        .unwrap();
    a.maintenance();
    assert!(a.h().take().is_empty()); // not yet
    a.advance(1000);
    a.maintenance();
    assert!(a.h().take().is_empty()); // millisHasNowPassed is strict
    a.advance(1);
    assert_eq!(a.chat.ms_until_maintenance(a.now()), Some(0));
    a.maintenance();
    assert_eq!(a.h().take(), vec![Ev::Timeout]);
    a.maintenance();
    assert!(a.h().take().is_empty());
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
}

#[test]
fn timeout_survives_wrap_of_the_millis_clock() {
    let (mut a, b) = pair();
    let kb = b.key();
    a.clock.set(u32::MAX - 100);
    a.run(|h, ctx| ctx.send_message(h, &kb, 1, 0, b"x"))
        .unwrap();
    a.advance(900);
    a.maintenance();
    assert!(a.h().take().is_empty());
    a.advance(201); // now = 1000 past the send, wrapped
    a.maintenance();
    assert_eq!(a.h().take(), vec![Ev::Timeout]);
}

#[test]
fn retry_attempts_carry_the_attempt_number() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    let s = secret(&a, &b);
    // attempt 2 is in the flags byte only
    a.run(|h, ctx| ctx.send_message(h, &kb, 9, 2, b"hey"))
        .unwrap();
    let f = a.flush_tx(1000);
    let d = decrypt_peer(&f[0], &s);
    assert_eq!(&d[..9], &[9, 0, 0, 0, 2, b'h', b'e', b'y', 0]);
    b.rx(&f[0]);
    assert_eq!(b.h().take().len(), 1);
    let ack2 = payload(&b.flush_tx(1000)[0]);
    // attempt 5: the number is hidden after the text's NUL
    let sent = a
        .run(|h, ctx| ctx.send_message(h, &kb, 10, 5, b"hey"))
        .unwrap();
    let f = a.flush_tx(1000);
    let d = decrypt_peer(&f[0], &s);
    assert_eq!(&d[..10], &[10, 0, 0, 0, 1, b'h', b'e', b'y', 0, 5]);
    b.rx(&f[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::Msg {
            from: a.hash(),
            ts: 10,
            text: b"hey".to_vec()
        }]
    );
    let ack5 = payload(&b.flush_tx(1000)[0]);
    assert_eq!(ack5[4], 5); // the attempt byte makes the ACK packet unique
    assert_ne!(ack2[..4], ack5[..4]);
    // the expected ACK ignores the hidden tail: hash(ts ‖ attempt&3 ‖ text ‖ pub)
    assert_eq!(&ack5[..4], &sent.token.to_le_bytes());
}

#[test]
fn send_limits_and_errors() {
    let (mut a, b) = pair();
    let kb = b.key();
    let ok = [b'a'; MAX_TEXT_LEN];
    assert!(a.run(|h, c| c.send_message(h, &kb, 1, 0, &ok)).is_ok());
    let long = [b'a'; MAX_TEXT_LEN + 1];
    assert_eq!(
        a.run(|h, c| c.send_message(h, &kb, 1, 0, &long)),
        Err(SendError::TooLong)
    );
    // with a hidden attempt tail there are two bytes less room
    assert_eq!(
        a.run(|h, c| c.send_message(h, &kb, 1, 4, &ok)),
        Err(SendError::TooLong)
    );
    assert!(
        a.run(|h, c| c.send_message(h, &kb, 1, 4, &ok[..MAX_TEXT_LEN - 2]))
            .is_ok()
    );
    // text is a C string
    assert!(
        a.run(|h, c| c.send_message(h, &kb, 1, 0, b"ab\0cd"))
            .is_ok()
    );
    // empty text is allowed
    assert!(a.run(|h, c| c.send_message(h, &kb, 1, 0, b"")).is_ok());
    // unknown contact, empty key
    assert_eq!(
        a.run(|h, c| c.send_message(h, &[7; 32], 1, 0, b"x")),
        Err(SendError::UnknownContact)
    );
    assert_eq!(
        a.run(|h, c| c.send_message(h, &[0; 32], 1, 0, b"x")),
        Err(SendError::UnknownContact)
    );
    // a key that is a small-order point has no shared secret
    let mut bad = ContactInfo::new(Identity::new({
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }));
    bad.adv_type = ADV_TYPE_CHAT;
    a.chat.tables().load_contact(bad);
    let mut k = [0u8; 32];
    k[0] = 1;
    assert_eq!(
        a.run(|h, c| c.send_message(h, &k, 1, 0, b"x")),
        Err(SendError::BadKey)
    );
    assert_eq!(
        a.run(|h, c| c.send_login(h, &k, b"pw")),
        Err(SendError::BadKey)
    );
}

#[test]
fn send_with_empty_pool_fails_cleanly() {
    let (mut a, b) = pair();
    let kb = b.key();
    let free = a.mesh.dispatcher().pool().free_count();
    let mut held = StdVec::new();
    a.raw(|_, m| {
        for _ in 0..free {
            held.push(m.obtain_new_packet().unwrap());
        }
    });
    assert_eq!(
        a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")),
        Err(SendError::NoPacket)
    );
    assert_eq!(
        a.run(|h, c| c.send_request(h, &kb, 1)),
        Err(SendError::NoPacket)
    );
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None); // no timeout armed
    a.raw(|_, m| {
        for h in held.drain(..) {
            m.release(h);
        }
    });
    assert!(a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).is_ok());
}

#[test]
fn flood_and_direct_a_message_both_ways_through_a_relay_path() {
    // a path with a hop: the direct packet carries it
    let (mut a, mut b) = pair();
    let kb = b.key();
    a.set_path(&b, &[0x55]);
    let sent = a.run(|h, c| c.send_message(h, &kb, 1, 0, b"via")).unwrap();
    assert_eq!(sent.route, SendRoute::Direct);
    let f = a.flush_tx(1000);
    let p = parse(&f[0]);
    assert!(p.is_route_direct());
    assert_eq!((p.path_len, p.path[0]), (1, 0x55));
    // an unforwarded direct packet for another hop is not for b
    b.rx(&f[0]);
    assert!(b.h().take().is_empty());
}

#[test]
fn reset_path_floods_again() {
    let (mut a, b) = linked_pair();
    let kb = b.key();
    assert_eq!(
        a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x"))
            .unwrap()
            .route,
        SendRoute::Direct
    );
    assert!(a.run(|_, c| c.reset_path(&kb)));
    assert_eq!(
        a.run(|h, c| c.send_message(h, &kb, 2, 0, b"x"))
            .unwrap()
            .route,
        SendRoute::Flood
    );
    assert!(!a.run(|_, c| c.reset_path(&[9; 32])));
}

// ---- repeated texts (ZephCore isRepeatedText) ------------------------------------------------

/// `a` sends `b` a plain text over their direct path; `b` answers it with `repeated` from the
/// hook. Returns what `b` sent back.
fn direct_text_answer(repeated: bool, extra_acks: u8) -> (Node, Node, StdVec<StdVec<u8>>, u32) {
    let (mut a, mut b) = linked_pair();
    b.h().repeated = repeated;
    b.h().extra_acks = extra_acks;
    let kb = b.key();
    let sent = a
        .run(|h, c| c.send_message(h, &kb, 4321, 1, b"again?"))
        .unwrap();
    assert_eq!(sent.route, SendRoute::Direct);
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(b.h().take().len(), 1); // reported to the role either way
    let back = b.flush_tx(2000);
    (a, b, back, sent.token)
}

#[test]
fn direct_text_not_repeated_is_acked_over_the_path() {
    let (a, b, back, token) = direct_text_answer(false, 0);
    assert_eq!(b.chat.handler().repeat_calls, vec![(a.hash(), 4321)]);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&back[0]).is_route_direct());
    assert_eq!(&payload(&back[0])[..4], &token.to_le_bytes());
    assert!(b.chat.handler().scoped.is_empty()); // nothing flooded
}

#[test]
fn direct_text_repeated_floods_one_ack() {
    let (mut a, b, back, token) = direct_text_answer(true, 0);
    assert_eq!(b.chat.handler().repeat_calls, vec![(a.hash(), 4321)]);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&back[0]).is_route_flood());
    // the 6-byte ACK of a plain text, through the role's flood scope, after the ACK delay
    let pl = payload(&back[0]);
    assert_eq!(pl.len(), 6);
    assert_eq!(&pl[..4], &token.to_le_bytes());
    assert_eq!(pl[4], 0); // attempt 1 lives in the flags byte, not the tail
    assert_eq!(b.chat.handler().scoped, vec![(a.hash(), TXT_ACK_DELAY_MS)]);
    // the sender takes it like any ACK
    let kb = b.key();
    a.h().expect.push((token, kb));
    a.rx(&back[0]);
    assert!(a.h().expect.is_empty());
}

#[test]
fn repeated_text_ack_floods_without_a_multipart_ack() {
    // multi_acks adds a MULTIPART ACK to a direct ACK, never to the flooded one (ZephCore
    // floods a single createAck)
    let (_, _, back, _) = direct_text_answer(false, 1);
    assert_eq!(back.len(), 2);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_MULTIPART);
    let (_, _, back, _) = direct_text_answer(true, 1);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&back[0]).is_route_flood());
}

#[test]
fn flooded_text_repeated_still_gets_a_path_return() {
    let (mut a, mut b) = pair();
    b.h().repeated = true;
    let kb = b.key();
    a.run(|h, c| c.send_message(h, &kb, 77, 0, b"flood"))
        .unwrap();
    let f = a.flush_tx(1000);
    assert!(parse(&f[0]).is_route_flood());
    b.rx(&f[0]);
    // asked, so the role can record the text, but a flood is answered by a path return
    assert_eq!(b.h().repeat_calls, vec![(a.hash(), 77)]);
    let back = b.flush_tx(2000);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_PATH);
}

#[test]
fn repeated_text_without_a_path_floods_as_before() {
    // a direct text from a contact whose path we do not know: the ACK floods either way
    for repeated in [false, true] {
        let (mut a, mut b) = linked_pair();
        b.h().repeated = repeated;
        assert!(b.run(|_, c| c.reset_path(&a.key())));
        let kb = b.key();
        a.run(|h, c| c.send_message(h, &kb, 5, 0, b"x")).unwrap();
        let f = a.flush_tx(1000);
        b.rx(&f[0]);
        let back = b.flush_tx(2000);
        assert_eq!(back.len(), 1);
        assert_eq!(ty(&back[0]), PAYLOAD_TYPE_ACK);
        assert!(parse(&back[0]).is_route_flood());
        assert_eq!(b.h().scoped, vec![(a.hash(), TXT_ACK_DELAY_MS)]);
    }
}

#[test]
fn signed_text_repeated_floods_its_four_byte_ack() {
    let (mut a, mut b) = linked_pair();
    b.h().repeated = true;
    let kb = b.key();
    let text = [0x11, 0x22, 0x33, 0x44, b'h', b'i'];
    a.run(|h, c| c.send_command_data(h, &kb, 777, 0, TXT_TYPE_SIGNED_PLAIN, &text))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(b.h().repeat_calls, vec![(a.hash(), 777)]);
    let back = b.flush_tx(2000);
    assert_eq!(back.len(), 1);
    assert_eq!(ty(&back[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&back[0]).is_route_flood());
    assert_eq!(payload(&back[0]).len(), 4);
}

#[test]
fn cli_texts_never_ask_the_repeat_hook() {
    let (mut a, mut b) = linked_pair();
    b.h().repeated = true;
    let kb = b.key();
    for t in [TXT_TYPE_CLI_COMMAND, TXT_TYPE_CLI_DATA] {
        a.run(|h, c| c.send_command_data(h, &kb, 9, 0, t, b"x"))
            .unwrap();
        let f = a.flush_tx(1000);
        b.rx(&f[0]);
    }
    assert!(b.h().repeat_calls.is_empty());
    assert!(b.flush_tx(2000).is_empty()); // no ACK, flooded or not
}

// ---- CLI and signed messages -----------------------------------------------------------------

#[test]
fn cli_command_reply_round_trip() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    b.h().cli_reply = b"v1.2".to_vec();
    a.run(|h, c| c.send_command_data(h, &kb, 50, 0, TXT_TYPE_CLI_COMMAND, b"ver"))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::Cli {
            from: a.hash(),
            text: b"ver".to_vec()
        }]
    );
    // the reply is a CLI_DATA text, direct, after 600 ms; no ACK for either
    let r = b.flush_tx(1000);
    assert_eq!(r.len(), 1);
    assert_eq!(ty(&r[0]), PAYLOAD_TYPE_TXT_MSG);
    a.rx(&r[0]);
    let Ev::Cmd { from, ts, text } = a.h().take().remove(0) else {
        panic!()
    };
    assert_eq!((from, text), (b.hash(), b"v1.2".to_vec()));
    assert_ne!(ts, 50); // the reply's timestamp differs from the command's
    assert!(a.flush_tx(1000).is_empty()); // no ACK for a reply
}

#[test]
fn cli_reply_timestamp_avoids_the_senders() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    b.h().cli_reply = b"ok".to_vec();
    let ts = b.rtc.0; // the unique time b will pick
    a.run(|h, c| c.send_command_data(h, &kb, ts, 0, TXT_TYPE_CLI_COMMAND, b"x"))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    let r = b.flush_tx(1000);
    a.rx(&r[0]);
    let Ev::Cmd { ts: rts, .. } = a.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(rts, ts + 1);
}

#[test]
fn cli_command_without_reply_sends_nothing() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    a.run(|h, c| c.send_command_data(h, &kb, 50, 0, TXT_TYPE_CLI_COMMAND, b"x"))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(b.h().take().len(), 1);
    assert!(b.flush_tx(2000).is_empty());
}

#[test]
fn cli_data_is_delivered_without_ack() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    a.run(|h, c| c.send_command_data(h, &kb, 5, 0, TXT_TYPE_CLI_DATA, b"out"))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::Cmd {
            from: a.hash(),
            ts: 5,
            text: b"out".to_vec()
        }]
    );
    assert!(b.flush_tx(2000).is_empty());
}

#[test]
fn signed_message_acks_with_receivers_key_and_updates_sync_since() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    let text = [0x11, 0x22, 0x33, 0x44, b'h', b'i'];
    a.run(|h, c| c.send_command_data(h, &kb, 777, 0, TXT_TYPE_SIGNED_PLAIN, &text))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::Signed {
            ts: 777,
            prefix: [0x11, 0x22, 0x33, 0x44],
            text: b"hi".to_vec()
        }]
    );
    assert_eq!(b.contact(&a).sync_since, 777);
    let acks = b.flush_tx(1000);
    assert_eq!(acks.len(), 1);
    let p = payload(&acks[0]);
    assert_eq!(p.len(), 4); // a 4-byte ACK, unlike plain text
    // SHA-256(data[..9+len] ‖ receiver's pub)[..4]
    let mut msg = StdVec::new();
    msg.extend_from_slice(&777u32.to_le_bytes());
    msg.push(TXT_TYPE_SIGNED_PLAIN << 2);
    msg.extend_from_slice(&text);
    msg.extend_from_slice(&b.key());
    let mut d = [0u8; 4];
    crate::crypto::sha256_into(&mut d, &[&msg]);
    assert_eq!(p, d);
    // an older signed message does not move sync_since back
    a.run(|h, c| c.send_command_data(h, &kb, 100, 0, TXT_TYPE_SIGNED_PLAIN, &text))
        .unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(b.contact(&a).sync_since, 777);
}

// ---- requests, responses, logins -------------------------------------------------------------

#[test]
fn request_flood_is_answered_with_a_path_carrying_the_response() {
    let (mut a, mut b) = pair();
    let kb = b.key();
    b.h().req_reply = b"OK!".to_vec();
    let sent = a
        .run(|h, c| c.send_request(h, &kb, REQ_TYPE_GET_STATUS))
        .unwrap();
    assert_eq!(sent.route, SendRoute::Flood);
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None); // requests arm no text timeout
    let f = a.flush_tx(1000);
    assert_eq!(ty(&f[0]), PAYLOAD_TYPE_REQ);
    let d = decrypt_peer(&f[0], &secret(&a, &b));
    assert_eq!(&d[..4], &sent.token.to_le_bytes());
    assert_eq!(d[4], REQ_TYPE_GET_STATUS);
    assert_eq!(&d[5..9], &[0; 4]); // reserved
    b.rx(&f[0]);
    let Ev::Req { from, data } = b.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(from, a.hash());
    assert_eq!(data[0], REQ_TYPE_GET_STATUS);
    let r = b.flush_tx(1000);
    assert_eq!(ty(&r[0]), PAYLOAD_TYPE_PATH);
    assert_eq!(b.h().scoped, vec![(a.hash(), SERVER_RESPONSE_DELAY_MS)]);
    a.rx(&r[0]);
    let ev = a.h().take();
    assert_eq!(ev[0], Ev::PathUpdated(b.hash()));
    let Ev::Resp { from, data } = &ev[1] else {
        panic!("{ev:?}")
    };
    assert_eq!(*from, b.hash());
    assert!(data.starts_with(b"OK!"));
}

#[test]
fn request_direct_is_answered_directly() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    b.h().req_reply = b"OK!".to_vec();
    let sent = a.run(|h, c| c.send_request_data(h, &kb, b"xyz")).unwrap();
    assert_eq!(sent.route, SendRoute::Direct);
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    let Ev::Req { data, .. } = b.h().take().remove(0) else {
        panic!()
    };
    assert!(data.starts_with(b"xyz"));
    let r = b.flush_tx(1000);
    assert_eq!(ty(&r[0]), PAYLOAD_TYPE_RESPONSE);
    assert!(parse(&r[0]).is_route_direct());
    a.rx(&r[0]);
    let ev = a.h().take();
    assert!(matches!(&ev[..], [Ev::Resp { data, .. }] if data.starts_with(b"OK!")));
}

#[test]
fn request_with_no_reply_is_silent_and_size_limits_hold() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    a.run(|h, c| c.send_request(h, &kb, 9)).unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    assert_eq!(b.h().take().len(), 1);
    assert!(b.flush_tx(2000).is_empty());
    // upstream's pre-check is MAX_PACKET_PAYLOAD - 16; the packet itself holds 163 bytes
    assert!(
        a.run(|h, c| c.send_request_data(h, &kb, &[1u8; 163]))
            .is_ok()
    );
    assert_eq!(
        a.run(|h, c| c.send_request_data(h, &kb, &[1u8; 164])),
        Err(SendError::NoPacket)
    );
    assert_eq!(
        a.run(|h, c| c.send_request_data(h, &kb, &[1u8; MAX_PACKET_PAYLOAD - 15])),
        Err(SendError::TooLong)
    );
    assert_eq!(
        a.run(|h, c| c.send_anon_req(h, &kb, &[1u8; MAX_PACKET_PAYLOAD - 3])),
        Err(SendError::TooLong)
    );
}

#[test]
fn response_flood_with_known_path_resends_reciprocal_path() {
    // a knows the path to b; b does not know one to a, so its response floods
    let (mut a, mut b) = pair();
    let kb = b.key();
    a.set_path(&b, &[]);
    b.h().req_reply = b"OK!".to_vec();
    a.run(|h, c| c.send_request(h, &kb, 1)).unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    let r = b.flush_tx(1000);
    assert_eq!(ty(&r[0]), PAYLOAD_TYPE_RESPONSE);
    assert!(parse(&r[0]).is_route_flood());
    a.rx(&r[0]);
    assert!(matches!(&a.h().take()[..], [Ev::Resp { .. }]));
    // the default handle_return_path_retry: a PATH, direct, 3 s later
    assert!(a.flush_tx(2900).is_empty());
    a.advance(100);
    let p = a.flush_tx(1000);
    assert_eq!(p.len(), 1);
    assert_eq!(ty(&p[0]), PAYLOAD_TYPE_PATH);
    assert!(parse(&p[0]).is_route_direct());
}

#[test]
fn ack_flood_with_known_path_resends_reciprocal_path() {
    let (mut a, mut b) = pair();
    let kb = b.key();
    a.set_path(&b, &[]);
    let sent = a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).unwrap();
    a.h().expect.push((sent.token, kb));
    let f = a.flush_tx(1000);
    b.rx(&f[0]); // direct message, but b has no path to a
    let acks = b.flush_tx(1000);
    assert_eq!(ty(&acks[0]), PAYLOAD_TYPE_ACK);
    assert!(parse(&acks[0]).is_route_flood());
    a.rx(&acks[0]);
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
    a.advance(3000);
    let p = a.flush_tx(1000);
    assert_eq!(p.len(), 1);
    assert_eq!(ty(&p[0]), PAYLOAD_TYPE_PATH);
}

#[test]
fn login_carries_password_and_room_sync_since() {
    let (mut a, mut b) = pair();
    let kb = b.key();
    let sent = a
        .run(|h, c| c.send_login(h, &kb, b"0123456789abcdefXYZ"))
        .unwrap();
    assert_eq!((sent.route, sent.token), (SendRoute::Flood, 0));
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
    let f = a.flush_tx(1000);
    assert_eq!(ty(&f[0]), PAYLOAD_TYPE_ANON_REQ);
    b.rx(&f[0]);
    let Ev::Anon(d) = b.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(&d[..4], &a.rtc.0.to_le_bytes());
    assert_eq!(&d[4..19], b"0123456789abcde"); // cut to 15
    assert!(d[19..].iter().all(|&x| x == 0));

    // a room also gets sync_since
    {
        let k = b.key();
        let mut t = a.chat.tables();
        let c = t.lookup_contact_by_pub_key(&k, 32).unwrap();
        c.adv_type = ADV_TYPE_ROOM;
        c.sync_since = 0x0403_0201;
    }
    a.run(|h, c| c.send_login(h, &kb, b"pw")).unwrap();
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    let Ev::Anon(d) = b.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(&d[4..8], &[1, 2, 3, 4]);
    assert_eq!(&d[8..10], b"pw");
    // an empty password is fine
    assert!(a.run(|h, c| c.send_login(h, &kb, b"")).is_ok());
}

#[test]
fn anon_req_carries_a_tag() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    let sent = a.run(|h, c| c.send_anon_req(h, &kb, b"data")).unwrap();
    assert_eq!(sent.route, SendRoute::Direct);
    let f = a.flush_tx(1000);
    b.rx(&f[0]);
    let Ev::Anon(d) = b.h().take().remove(0) else {
        panic!()
    };
    assert_eq!(&d[..4], &sent.token.to_le_bytes());
    assert_eq!(&d[4..8], b"data");
}

// ---- groups -----------------------------------------------------------------------------------

#[test]
fn channel_message_and_data_round_trip() {
    let (mut a, mut b) = pair();
    let ch = a.add_channel();
    b.add_channel();
    assert_eq!(ch.hash, [0x11]);
    a.run(|h, c| c.send_group_message(h, 777, &ch, b"alice", b"hello"))
        .unwrap();
    let f = a.flush_tx(1000);
    assert_eq!(ty(&f[0]), PAYLOAD_TYPE_GRP_TXT);
    assert_eq!(payload(&f[0])[0], 0x11);
    b.rx(&f[0]);
    assert_eq!(
        b.h().take(),
        vec![Ev::ChanMsg {
            ts: 777,
            text: b"alice: hello".to_vec()
        }]
    );

    // flood and direct datagrams
    a.run(|h, c| c.send_group_data(h, &ch, &[], OUT_PATH_UNKNOWN, 0x1234, &[1, 2, 3]))
        .unwrap();
    a.run(|h, c| c.send_group_data(h, &ch, &[], 0, 0xFFFF, &[]))
        .unwrap();
    let f = a.flush_tx(1000);
    assert_eq!(f.len(), 2);
    // (the direct one is queued ahead of the flood)
    assert!(parse(&f[0]).is_route_direct() && parse(&f[1]).is_route_flood());
    for fr in f.iter().rev() {
        b.rx(fr);
    }
    assert_eq!(
        b.h().take(),
        vec![
            Ev::ChanData {
                ty: 0x1234,
                data: vec![1, 2, 3]
            },
            Ev::ChanData {
                ty: 0xFFFF,
                data: vec![]
            }
        ]
    );
    // limits
    let max = [7u8; MAX_GROUP_DATA_LENGTH];
    assert!(
        a.run(|h, c| c.send_group_data(h, &ch, &[], 0xFF, 1, &max))
            .is_ok()
    );
    assert_eq!(
        a.run(|h, c| c.send_group_data(h, &ch, &[], 0xFF, 1, &[7u8; MAX_GROUP_DATA_LENGTH + 1])),
        Err(SendError::TooLong)
    );
    // an invalid direct path releases the packet instead of sending
    let free = a.mesh.dispatcher().pool().free_count();
    a.run(|h, c| c.send_group_data(h, &ch, &[1], 0x41, 1, &[]))
        .unwrap();
    assert_eq!(a.mesh.dispatcher().pool().free_count(), free);
}

#[test]
fn channel_traffic_for_unknown_or_empty_channels_is_ignored() {
    let (mut a, mut b) = pair();
    let ch = a.add_channel();
    // b has no channels at all
    a.run(|h, c| c.send_group_message(h, 1, &ch, b"a", b"x"))
        .unwrap();
    // and a null-key sender (the all-zero channel) reaches no empty slot either
    let zero = GroupChannel {
        hash: [ChannelDetails::hash_for_secret(&[0; 32])],
        secret: [0; 32],
    };
    a.run(|h, c| c.send_group_message(h, 1, &zero, b"a", b"x"))
        .unwrap();
    for f in a.flush_tx(1000) {
        b.rx(&f);
    }
    assert!(b.h().take().is_empty());
    let mut out = Vec::<GroupChannel, MAX_HASH_MATCHES>::new();
    b.chat.search_channels_by_hash(zero.hash[0], &mut out);
    assert!(out.is_empty());
    // a different channel with the same hash is tried and fails its MAC
    let mut other = ChannelDetails::from_psk(b"o", &[5u8; 16]).unwrap();
    other.channel.hash = ch.hash;
    b.chat.tables().set_channel(0, &other);
    // set_channel recomputed the hash, so force the lookup the way the mesh does
    let mut out = Vec::<GroupChannel, MAX_HASH_MATCHES>::new();
    b.chat.search_channels_by_hash(ch.hash[0], &mut out);
    assert!(out.is_empty());
}

#[test]
fn group_payload_validation() {
    let (mut a, _) = pair();
    let ch = GroupChannel::default();
    let pkt = Packet::new();
    let mut go = |ty: u8, data: &[u8]| {
        a.run(|h, ctx| group_data_recv(h, ctx, &pkt, ty, &ch, data));
        a.h().take()
    };
    assert!(go(PAYLOAD_TYPE_GRP_TXT, &[]).is_empty());
    assert!(go(PAYLOAD_TYPE_GRP_TXT, &[1, 0, 0, 0]).is_empty()); // short
    assert!(go(PAYLOAD_TYPE_GRP_TXT, &[1, 0, 0, 0, 4, b'x']).is_empty()); // text type != 0
    assert_eq!(
        go(PAYLOAD_TYPE_GRP_TXT, &[1, 0, 0, 0, 0]),
        vec![Ev::ChanMsg {
            ts: 1,
            text: vec![]
        }]
    );
    assert!(go(PAYLOAD_TYPE_GRP_DATA, &[1, 0]).is_empty()); // short
    assert!(go(PAYLOAD_TYPE_GRP_DATA, &[1, 0, 5, 9, 9]).is_empty()); // claims 5, has 2
    assert_eq!(
        go(PAYLOAD_TYPE_GRP_DATA, &[1, 0, 2, 9, 8, 0, 0]), // padding after the data
        vec![Ev::ChanData {
            ty: 1,
            data: vec![9, 8]
        }]
    );
    assert!(go(PAYLOAD_TYPE_ACK, &[0; 20]).is_empty()); // not a group type
}

// ---- adverts ---------------------------------------------------------------------------------

#[test]
fn advert_adds_a_contact_and_stores_the_raw_packet() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    let f = advert_frame(&mut a, b"alice", Some((1.5, -2.5)));
    b.rx(&f);
    assert_eq!(
        b.h().take(),
        vec![
            Ev::TimeSample {
                ts: a.rtc.0,
                hops: 0
            },
            Ev::Discovered {
                name: b"alice".to_vec(),
                is_new: false, // upstream never sets it for an added contact
                path_len: 0,
                ty: ADV_TYPE_CHAT
            }
        ]
    );
    let c = b.contact(&a);
    assert_eq!(c.name_bytes(), b"alice");
    assert_eq!(c.adv_type, ADV_TYPE_CHAT);
    assert_eq!((c.gps_lat, c.gps_lon), (1_500_000, -2_500_000));
    assert_eq!(c.out_path_len, OUT_PATH_UNKNOWN);
    assert_eq!(c.last_advert_timestamp, a.rtc.0);
    assert_eq!(c.lastmod, b.rtc.0);
    assert_eq!(c.sync_since, 0);
    // the raw advert is kept without transport codes, for sharing
    assert_eq!(b.h().blobs, vec![(a.key().to_vec(), f.clone())]);
    // a duplicate of the same packet is dropped by the seen table
    b.rx(&f);
    assert!(b.h().take().is_empty());
}

#[test]
fn advert_replay_and_update() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    let f = advert_frame(&mut a, b"alice", None);
    b.rx(&f);
    b.h().take();
    // same timestamp, different content: a replay
    let f2 = advert_frame(&mut a, b"mallory", None);
    b.rx(&f2);
    assert!(
        b.h()
            .take()
            .iter()
            .all(|e| matches!(e, Ev::TimeSample { .. }))
    );
    assert_eq!(b.contact(&a).name_bytes(), b"alice");
    // an older one too
    a.rtc.0 -= 5;
    let f3 = advert_frame(&mut a, b"old", None);
    b.rx(&f3);
    assert_eq!(b.contact(&a).name_bytes(), b"alice");
    b.h().take();
    // a newer one updates the contact in place
    a.rtc.0 += 100;
    b.rtc.0 += 50;
    let f4 = advert_frame(&mut a, b"alice2", Some((3.0, 4.0)));
    b.rx(&f4);
    let ev = b.h().take();
    assert!(matches!(
        &ev[1],
        Ev::Discovered { name, is_new: false, .. } if name == b"alice2"
    ));
    let c = b.contact(&a);
    assert_eq!(
        (c.name_bytes(), c.gps_lat, c.lastmod),
        (&b"alice2"[..], 3_000_000, b.rtc.0)
    );
    assert_eq!(b.chat.tables().num_contacts(), 1);
    // an update keeps a path and the favourite flag
    let k = a.key();
    {
        let mut t = b.chat.tables();
        let c = t.lookup_contact_by_pub_key(&k, 32).unwrap();
        c.flags = CONTACT_FLAG_FAV_TEST;
        c.set_out_path(&[7, 8], 2);
    }
    a.rtc.0 += 1;
    let f5 = advert_frame(&mut a, b"alice3", None);
    b.rx(&f5);
    let c = b.contact(&a);
    assert_eq!(
        (c.flags, c.out_path_len, c.out_path[1]),
        (CONTACT_FLAG_FAV_TEST, 2, 8)
    );
    assert_eq!(c.gps_lat, 3_000_000); // no location in the advert: the old one stays
}

const CONTACT_FLAG_FAV_TEST: u8 = contact::CONTACT_FLAG_FAV;

#[test]
fn advert_policy_filter_hops_and_malformed_app_data() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    let f = advert_frame(&mut a, b"alice", None);

    // type filter: reported as discovered, not added
    b.h().no_auto = true;
    b.rx(&f);
    let ev = b.h().take();
    assert!(matches!(&ev[1], Ev::Discovered { is_new: true, .. }));
    assert_eq!(b.chat.tables().num_contacts(), 0);
    b.h().no_auto = false;

    // hop limit 1 = direct only; the same advert arriving over one hop is not added
    b.h().max_hops = 1;
    let mut hop = vec![f[0], 1, 0xEE];
    hop.extend_from_slice(&f[2..]);
    b.mesh.tables_mut().clear(&parse(&hop)); // the hop is not hashed: f was already seen
    b.rx(&hop);
    let ev = b.h().take();
    assert!(matches!(
        &ev[1],
        Ev::Discovered {
            is_new: true,
            path_len: 1,
            ..
        }
    ));
    assert_eq!(b.chat.tables().num_contacts(), 0);
    // limit 2 allows one hop (a different packet hash is needed: the hop is not hashed, so
    // clear the seen entry the previous attempt left)
    b.h().max_hops = 2;
    b.mesh.tables_mut().clear(&parse(&hop));
    b.rx(&hop);
    let ev = b.h().take();
    assert!(matches!(
        &ev[1],
        Ev::Discovered {
            is_new: false,
            path_len: 1,
            ..
        }
    ));
    assert_eq!(b.chat.tables().num_contacts(), 1);
}

#[test]
fn advert_without_a_name_or_with_cut_fields_is_ignored() {
    let (_, mut b) = (Node::new(1), Node::new(2));
    let id = ident(9);
    let p = Packet::new();
    let go = |b: &mut Node, app: &[u8]| {
        b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 5, app));
        b.chat.tables().num_contacts()
    };
    assert_eq!(go(&mut b, &[]), 0);
    assert_eq!(go(&mut b, &[ADV_TYPE_CHAT]), 0); // no name flag
    assert_eq!(go(&mut b, &[ADV_TYPE_CHAT | 0x80]), 0); // name flag, empty name
    assert_eq!(go(&mut b, &[ADV_TYPE_CHAT | 0x90, 1, 2, 3]), 0); // location cut short
    assert_eq!(go(&mut b, &[ADV_TYPE_CHAT | 0x80, b'a']), 1);
    // the all-zero identity is not a real contact either: it is added (the mesh verified its
    // signature), but the empty slot logic keeps it out of every lookup
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    b.chat.search_peers_by_hash(b.mesh.self_id(), 0, &mut found);
    assert!(found.is_empty());
}

#[test]
fn advert_of_type_none_is_ignored_but_still_time_sampled() {
    // ZephCore 1.19.1 BaseChatMesh.cpp onAdvertRecv: type nibble 0 returns after the name check.
    let (_, mut b) = (Node::new(1), Node::new(2));
    let id = ident(9);
    let mut p = Packet::new();
    p.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT);
    b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 5, &[0x80, b'a']));
    assert_eq!(b.chat.tables().num_contacts(), 0);
    let evs = b.h().take();
    assert!(
        evs.iter()
            .any(|e| matches!(e, Ev::TimeSample { ts: 5, .. }))
    );
    assert!(!evs.iter().any(|e| matches!(e, Ev::Discovered { .. })));
    // no replay state was kept: a chat advert with an older timestamp is added
    b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 4, &[ADV_TYPE_CHAT | 0x80, b'a']));
    assert_eq!(b.chat.tables().num_contacts(), 1);
}

#[test]
fn time_sample_skips_share_rebroadcasts() {
    let (_, mut b) = (Node::new(1), Node::new(2));
    let id = ident(9);
    let app = [ADV_TYPE_CHAT | 0x80, b'a'];
    let mut p = Packet::new();
    p.header = ROUTE_TYPE_TRANSPORT_FLOOD | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT);
    p.transport_codes = [0, 0];
    b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 5, &app));
    assert!(
        !b.h()
            .take()
            .iter()
            .any(|e| matches!(e, Ev::TimeSample { .. }))
    );
    p.transport_codes = [0, 1];
    b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 6, &app));
    assert!(
        b.h()
            .take()
            .iter()
            .any(|e| matches!(e, Ev::TimeSample { ts: 6, .. }))
    );
    // a flood with a path reports its hop count
    let mut p = Packet::new();
    p.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT);
    p.path_len = 3;
    b.raw(|chat, m| chat.on_advert_recv(m, &p, &id, 7, &app));
    assert!(
        b.h()
            .take()
            .iter()
            .any(|e| matches!(e, Ev::TimeSample { ts: 7, hops: 3 }))
    );
}

#[test]
fn advert_from_a_transient_contact_replaces_it() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    // b already holds a transient (ANON_REQ) slot for a
    let mut anon = ContactInfo::new(a.id());
    anon.adv_type = ADV_TYPE_NONE;
    b.run(|h, c| assert!(c.add_contact(h, anon)));
    b.run(|h, c| assert!(c.add_contact(h, entry(30, 5, 0, ADV_TYPE_CHAT))));
    let f = advert_frame(&mut a, b"alice", None);
    b.rx(&f);
    let c = b.contact(&a);
    assert_eq!((c.adv_type, c.name_bytes()), (ADV_TYPE_CHAT, &b"alice"[..]));
    // the transient slot was cleared, the contact added behind it
    let t = b.chat.tables();
    assert!(t.contacts()[0].is_empty_slot());
    assert_eq!(t.num_contacts(), 3);
}

#[test]
fn full_table_without_overwrite_reports_and_drops() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    for i in 0..4 {
        b.run(|h, c| assert!(c.add_contact(h, entry(40 + i, 10 + u32::from(i), 0, ADV_TYPE_CHAT))));
    }
    let f = advert_frame(&mut a, b"alice", None);
    b.rx(&f);
    let ev = b.h().take();
    assert!(matches!(&ev[1], Ev::Discovered { is_new: true, .. }));
    assert_eq!(ev[2], Ev::Full);
    assert_eq!(b.chat.tables().num_contacts(), 4);
    assert!(b.h().blobs.is_empty());
    // add_contact reports it as well
    b.run(|h, c| assert!(!c.add_contact(h, entry(50, 1, 0, ADV_TYPE_CHAT))));
}

#[test]
fn full_table_with_overwrite_evicts_the_oldest_non_favourite() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    b.h().overwrite = true;
    // lastmods 30, 10 (favourite), 20, 40, so the oldest evictable is 20
    let setup = [
        (60u8, 30u32, 0u8),
        (61, 10, CONTACT_FLAG_FAV_TEST),
        (62, 20, 0),
        (63, 40, 0),
    ];
    for (seed, lastmod, flags) in setup {
        b.run(|h, c| assert!(c.add_contact(h, entry(seed, lastmod, flags, ADV_TYPE_CHAT))));
    }
    let victim = ident(62).pub_key[0];
    let f = advert_frame(&mut a, b"alice", None);
    b.rx(&f);
    let ev = b.h().take();
    assert_eq!(ev[1], Ev::Overwrite(victim));
    assert!(matches!(&ev[2], Ev::Discovered { is_new: false, .. }));
    let t = b.chat.tables();
    assert_eq!(t.num_contacts(), 4);
    assert_eq!(t.contacts()[2].name_bytes(), b"alice"); // took the victim's slot
    assert!(t.contacts().iter().any(|c| c.id == ident(61))); // favourite stays
}

#[test]
fn full_table_of_favourites_cannot_evict() {
    let mut b = Node::new(2);
    b.h().overwrite = true;
    for i in 0..4 {
        b.run(|h, c| {
            assert!(c.add_contact(h, entry(70 + i, 1, CONTACT_FLAG_FAV_TEST, ADV_TYPE_CHAT)))
        });
    }
    b.run(|h, c| assert!(!c.add_contact(h, entry(80, 1, 0, ADV_TYPE_CHAT))));
    assert!(b.h().take().is_empty()); // no overwrite callback
    // transient slots are never evicted for a real contact either
    let mut b = Node::new(2);
    b.h().overwrite = true;
    b.run(|h, c| assert!(c.add_contact(h, entry(90, 1, 0, ADV_TYPE_NONE))));
    for i in 0..3 {
        b.run(|h, c| {
            assert!(c.add_contact(h, entry(91 + i, 5, CONTACT_FLAG_FAV_TEST, ADV_TYPE_CHAT)))
        });
    }
    b.run(|h, c| assert!(!c.add_contact(h, entry(95, 1, 0, ADV_TYPE_CHAT))));
    assert_eq!(b.chat.tables().num_contacts(), 4);
}

#[test]
fn transient_contacts_use_the_extra_slots_and_recycle_oldest_silently() {
    let mut b = Node::new(2);
    b.h().overwrite = true;
    // 12 slots: transient ones may fill all of them
    for i in 0..12 {
        b.run(|h, c| {
            assert!(c.add_contact(h, entry(100 + i, 100 + u32::from(i), 0, ADV_TYPE_NONE)))
        });
    }
    assert_eq!(b.chat.tables().num_contacts(), 12);
    // the 13th recycles the oldest transient slot (lastmod 100), with no callback
    b.run(|h, c| assert!(c.add_contact(h, entry(120, 500, 0, ADV_TYPE_NONE))));
    assert!(b.h().take().is_empty());
    let t = b.chat.tables();
    assert_eq!(t.num_contacts(), 12);
    assert_eq!(t.contacts()[0].id, ident(120));
    assert!(!t.contacts().iter().any(|c| c.id == ident(100)));
}

// ---- tables ----------------------------------------------------------------------------------

#[test]
fn table_lookups_removal_and_order() {
    let mut n = Node::new(1);
    {
        let mut t = n.chat.tables();
        for i in 0..4 {
            assert!(t.load_contact(entry(10 + i, 100 + u32::from(i), 0, ADV_TYPE_CHAT)));
        }
        let k = ident(11).pub_key;
        assert_eq!(t.contact_index(&k, 32), Some(1));
        assert_eq!(t.contact_index(&k, 4), Some(1));
        assert_eq!(t.contact_index(&k, 33), None); // longer than a key
        assert_eq!(t.contact_index(&k[..8], 9), None); // longer than the slice
        assert_eq!(
            t.lookup_contact_by_pub_key(&k, 32).unwrap().name_bytes(),
            b"n11"
        );
        assert_eq!(
            t.search_contacts_by_prefix(b"n1").unwrap().name_bytes(),
            b"n10"
        );
        assert_eq!(t.search_contacts_by_prefix(b"n12").unwrap().id, ident(12));
        assert!(t.search_contacts_by_prefix(b"zz").is_none());
        assert!(t.search_contacts_by_prefix(&[b'n'; 40]).is_none());
        assert!(t.remove_contact(&ident(11)));
        assert!(!t.remove_contact(&ident(11)));
        let order: StdVec<_> = t.contacts().iter().map(|c| c.id).collect();
        assert_eq!(order, vec![ident(10), ident(12), ident(13)]);
        assert_eq!(t.get_contact_by_idx(3), None);
        assert!(t.get_contact_by_idx(2).is_some());
        t.reset_contacts();
        assert_eq!(t.num_contacts(), 0);
    }
    // load_contact refuses when every slot is used and drops a stale secret
    let mut t = n.chat.tables();
    for i in 0..12 {
        assert!(t.load_contact(entry(i + 1, 1, 0, ADV_TYPE_CHAT)));
    }
    assert!(!t.load_contact(entry(99, 1, 0, ADV_TYPE_CHAT)));
}

#[test]
fn scan_recent_contacts_orders_by_advert_time() {
    let mut n = Node::new(1);
    let mut t = n.chat.tables();
    for (seed, ts) in [(1u8, 50u32), (2, 90), (3, 50), (4, 70), (5, 0)] {
        let mut c = entry(seed, 1, 0, ADV_TYPE_CHAT);
        c.last_advert_timestamp = ts;
        t.load_contact(c);
    }
    let collect = |t: &ChatTables<'_>, n: usize| {
        let mut v = StdVec::new();
        t.scan_recent_contacts(n, |c| v.push(c.last_advert_timestamp));
        v
    };
    assert_eq!(collect(&t, 0), vec![90, 70, 50, 50, 0]);
    assert_eq!(collect(&t, 2), vec![90, 70]);
    assert_eq!(collect(&t, 99), vec![90, 70, 50, 50, 0]);
    // equal timestamps keep table order
    let mut order = StdVec::new();
    t.scan_recent_contacts(0, |c| order.push(c.name_bytes()[1]));
    assert_eq!(order, vec![b'2', b'4', b'1', b'3', b'5']);
    t.reset_contacts();
    assert!(collect(&t, 0).is_empty());
    assert!(collect(&t, 3).is_empty());
}

#[test]
fn channel_table_follows_zephcore() {
    let mut n = Node::new(1);
    let mut t = n.chat.tables();
    assert_eq!(t.num_channels(), 0);
    assert_eq!(t.add_channel(b"Public", PSK), Some(0));
    assert_eq!(t.add_channel_psk(b"raw", &[3u8; 32]), Some(1));
    assert_eq!(t.num_channels(), 2);
    // failures leave the table alone
    assert_eq!(t.add_channel(b"bad", b"AAAA"), None);
    assert_eq!(t.add_channel(b"bad", b""), None);
    assert_eq!(t.add_channel_psk(b"bad", &[1; 20]), None);
    assert_eq!(t.num_channels(), 2);
    assert!(t.channel(2).unwrap().is_empty_slot());
    assert_eq!(t.add_channel(b"c", b"izOH6cXN6mrJ5e26oRXNcg=="), Some(2));
    assert_eq!(t.add_channel(b"d", PSK), Some(3));
    assert_eq!(t.add_channel(b"e", PSK), None); // full (4 slots)
    assert!(t.channel(4).is_none());

    // find by secret
    let pubch = t.channel(0).unwrap().channel.clone();
    assert_eq!(t.find_channel_idx(&pubch), Some(0));
    assert_eq!(
        t.find_channel_idx(&GroupChannel {
            hash: [0],
            secret: [9; 32]
        }),
        None
    );

    // set_channel recomputes the hash and keeps num_channels at the highest used slot + 1
    let mut c = ChannelDetails::from_psk(b"x", &[9u8; 16]).unwrap();
    c.channel.hash = [0xEE];
    assert!(t.set_channel(3, &c));
    assert_eq!(
        t.channel(3).unwrap().channel.hash,
        [ChannelDetails::hash_for_secret(&c.channel.secret)]
    );
    assert!(!t.set_channel(4, &c));
    let cleared = ChannelDetails::default();
    for i in 1..4 {
        assert!(t.set_channel(i, &cleared));
    }
    assert_eq!(t.num_channels(), 1);
    assert_eq!(t.channel(1).unwrap().channel.hash, [0x37]); // the null-key hash
    assert!(t.set_channel(0, &cleared));
    assert_eq!(t.num_channels(), 0);
    // a named slot with no secret still counts as used
    let mut named = ChannelDetails::default();
    strncpy(&mut named.name, b"keep");
    t.set_channel(2, &named);
    assert_eq!(t.num_channels(), 3);
}

#[test]
fn bootstrap_rtc_uses_the_newest_contact() {
    let mut n = Node::new(1);
    assert!(!n.run(|_, c| c.bootstrap_rtc_from_contacts())); // no contacts
    for (s, lm) in [(1u8, 500u32), (2, 3_000_000_000), (3, 900)] {
        n.chat.tables().load_contact(entry(s, lm, 0, ADV_TYPE_CHAT));
    }
    assert!(n.run(|_, c| c.bootstrap_rtc_from_contacts()));
    assert_eq!(n.rtc.0, 3_000_000_001);
    let mut z = Node::new(1);
    z.chat.tables().load_contact(entry(1, 0, 0, ADV_TYPE_CHAT)); // lastmod 0 = never heard
    let before = z.rtc.0;
    assert!(!z.run(|_, c| c.bootstrap_rtc_from_contacts()));
    assert_eq!(z.rtc.0, before);
}

// ---- peers, secrets ---------------------------------------------------------------------------

#[test]
fn peer_lookup_skips_unusable_keys_and_caps_matches() {
    let mut n = Node::new(1);
    // a contact whose key gives no shared secret must not be offered: the mesh would decrypt
    // with an all-zero key
    let mut small = [0u8; 32];
    small[0] = 1;
    let mut c = ContactInfo::new(Identity::new(small));
    c.adv_type = ADV_TYPE_CHAT;
    n.chat.tables().load_contact(c);
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat.search_peers_by_hash(n.mesh.self_id(), 1, &mut found);
    assert!(found.is_empty());
    let mut s = [0xAA; 32];
    n.chat.peer_shared_secret(n.mesh.self_id(), 0, &mut s);
    assert_eq!(s, [0xAA; 32]); // untouched
    n.chat.peer_shared_secret(n.mesh.self_id(), 99, &mut s); // out of range
    assert_eq!(s, [0xAA; 32]);

    // a valid contact is found by its first key byte, and its secret is the ECDH secret
    let peer = Node::new(2);
    n.learn(&peer, b"p");
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat
        .search_peers_by_hash(n.mesh.self_id(), peer.hash(), &mut found);
    assert_eq!(&found[..], &[1]);
    let mut s = [0u8; 32];
    n.chat.peer_shared_secret(n.mesh.self_id(), 1, &mut s);
    assert_eq!(s, secret(&n, &peer));
}

#[test]
fn identity_change_forgets_secrets() {
    let mut n = Node::new(1);
    let peer = Node::new(2);
    n.learn(&peer, b"p");
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat
        .search_peers_by_hash(n.mesh.self_id(), peer.hash(), &mut found);
    let mut s1 = [0u8; 32];
    n.chat.peer_shared_secret(n.mesh.self_id(), 0, &mut s1);
    // no set_identity: the cache notices the mesh's identity changed
    let new_id = LocalIdentity::from_seed(&[77; 32]);
    n.mesh.set_self_id(LocalIdentity::from_seed(&[77; 32]));
    let mut s2 = [0u8; 32];
    n.chat.peer_shared_secret(n.mesh.self_id(), 0, &mut s2);
    assert_ne!(s1, s2);
    assert_eq!(s2, *new_id.shared_secret(&peer.key()).unwrap().as_bytes());
    // the sending path (which has the mesh context) follows too
    let kp = peer.key();
    n.run(|h, c| c.send_message(h, &kp, 1, 0, b"x")).unwrap();
    let f = n.flush_tx(1000);
    let mut out = [0u8; MAX_PACKET_PAYLOAD];
    let p = payload(&f[0]);
    assert!(mac_then_decrypt(&s2, &mut out, &p[2..]).is_some());
}

#[test]
fn on_ack_recv_reports_consumed_only_for_a_match() {
    let (mut a, b) = pair();
    let kb = b.key();
    let sent = a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).unwrap();
    let p = Packet::new();
    let go = |a: &mut Node, ack: u32| a.raw(|chat, m| chat.on_ack_recv(m, &p, ack));
    assert!(!go(&mut a, sent.token)); // nothing expected yet
    a.h().expect.push((sent.token, kb));
    assert!(!go(&mut a, sent.token ^ 1));
    assert!(a.chat.ms_until_maintenance(a.now()).is_some());
    assert!(go(&mut a, sent.token));
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
}

#[test]
fn matched_flood_ack_is_not_forwarded() {
    // a forwarding node that is the ACK's destination must not repeat it
    let (mut a, b) = pair();
    let kb = b.key();
    let sent = a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).unwrap();
    a.h().expect.push((sent.token, kb));
    a.h().forward = true;
    let mut f = vec![PAYLOAD_TYPE_ACK << 2 | ROUTE_TYPE_FLOOD, 0];
    f.extend_from_slice(&sent.token.to_le_bytes());
    a.flush_tx(1000);
    a.rx(&f);
    assert!(a.flush_tx(5000).is_empty());
    // an ACK for someone else is forwarded
    let mut g = vec![PAYLOAD_TYPE_ACK << 2 | ROUTE_TYPE_FLOOD, 0];
    g.extend_from_slice(&(sent.token ^ 7).to_le_bytes());
    a.rx(&g);
    assert_eq!(a.flush_tx(5000).len(), 1);
}

#[test]
fn malformed_peer_payloads_are_ignored() {
    let (mut a, _) = linked_pair();
    let secret = [3u8; 32];
    let pkt = Packet::new();
    let mut go = |ty: u8, idx: usize, data: &[u8]| {
        a.run(|h, ctx| peer_data_recv(h, ctx, &pkt, ty, idx, &secret, data));
        a.h().take()
    };
    // too short for their types
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[0; 5]).is_empty());
    assert!(go(PAYLOAD_TYPE_REQ, 0, &[0; 4]).is_empty());
    assert!(go(PAYLOAD_TYPE_RESPONSE, 0, &[]).is_empty());
    // unknown text flags, bad contact index, other payload types
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[0, 0, 0, 0, 5 << 2, b'x', 0]).is_empty());
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 7, &[0, 0, 0, 0, 0, b'x', 0]).is_empty());
    assert!(go(PAYLOAD_TYPE_ACK, 0, &[0; 30]).is_empty());
    // signed message with the prefix cut off by the buffer end: dropped, as ZephCore
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[0, 0, 0, 0, 2 << 2, 1, 2]).is_empty());
    // a signed message with a whole prefix and no text is kept
    let ev = go(PAYLOAD_TYPE_TXT_MSG, 0, &[0, 0, 0, 0, 2 << 2, 1, 2, 3, 4]);
    assert_eq!(
        ev,
        vec![Ev::Signed {
            ts: 0,
            prefix: [1, 2, 3, 4],
            text: vec![]
        }]
    );
    // text, then anything but zero padding: dropped (a MAC forgery decrypts to such bytes)
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, b'a', 0, 0, 1, 0]).is_empty());
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, b'a', 0x01, 0]).is_empty());
    // MeshCore 1.19: the attempt number after the NUL is allowed for every text type, but
    // 1..=3 is no attempt number, and the padding hint only follows a plain text
    assert!(!go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 1 << 2, b'a', 0, 7]).is_empty());
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 1 << 2, b'a', 0, 3]).is_empty());
    assert!(
        go(
            PAYLOAD_TYPE_TXT_MSG,
            0,
            &[9, 0, 0, 0, 1 << 2, b'a', 0, 7, 0x5A]
        )
        .is_empty()
    );
    // invalid UTF-8 or a C0 control in the text: dropped
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, 0x80, b'a', 0]).is_empty());
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, 0xC3, 0]).is_empty());
    assert!(go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, b'a', 0x1B, 0]).is_empty());
    // a plain text may carry its attempt number and the padding hint
    let ev = go(
        PAYLOAD_TYPE_TXT_MSG,
        0,
        &[9, 0, 0, 0, 0, b'a', 0, 5, 0x5A, 0],
    );
    assert!(matches!(&ev[..], [Ev::Msg { ts: 9, text, .. }] if text == b"a"));
    // a plain message whose text fills the buffer exactly (no NUL)
    let ev = go(PAYLOAD_TYPE_TXT_MSG, 0, &[9, 0, 0, 0, 0, b'a', b'b']);
    assert!(matches!(&ev[..], [Ev::Msg { ts: 9, text, .. }] if text == b"ab"));
}

#[test]
fn garbage_frames_never_panic() {
    let (mut a, mut b) = linked_pair();
    let ch = a.add_channel();
    b.add_channel();
    let kb = b.key();
    let mut seeds = StdVec::new();
    let mut st = 0x1234_5678u32;
    // valid frames of every kind, then mutations and random noise of them
    a.run(|h, c| c.send_message(h, &kb, 1, 0, b"hi")).unwrap();
    a.run(|h, c| c.send_group_message(h, 1, &ch, b"a", b"b"))
        .unwrap();
    a.run(|h, c| c.send_request(h, &kb, 1)).unwrap();
    a.run(|h, c| c.send_login(h, &kb, b"pw")).unwrap();
    seeds.extend(a.flush_tx(2000));
    seeds.push(advert_frame(&mut a, b"a", None));
    assert!(seeds.len() >= 5);
    for round in 0..600 {
        let mut f = seeds[round % seeds.len()].clone();
        match next_random(&mut st) % 4 {
            0 => {
                let i = next_random(&mut st) as usize % f.len();
                f[i] ^= 1 << (next_random(&mut st) % 8);
            }
            1 => f.truncate(next_random(&mut st) as usize % (f.len() + 1)),
            2 => {
                for _ in 0..4 {
                    let i = next_random(&mut st) as usize % f.len();
                    f[i] = next_random(&mut st) as u8;
                }
            }
            _ => {
                f = (0..next_random(&mut st) as usize % 120)
                    .map(|_| next_random(&mut st) as u8)
                    .collect()
            }
        }
        if f.is_empty() {
            continue;
        }
        b.rx(&f);
        b.h().take();
        b.h().expect.clear();
        // keep the pool from clogging with whatever got queued
        b.flush_tx(10_000);
        b.mesh.radio().sent.clear();
    }
    assert!(b.mesh.dispatcher().pool().free_count() > 0);
}

// ---- connections -----------------------------------------------------------------------------

#[test]
fn keep_alive_connection_lifecycle() {
    let (mut a, mut b) = linked_pair();
    let kb = b.key();
    let cb = a.contact(&b);
    assert!(a.run(|_, c| c.start_connection(&cb, 10)));
    assert!(a.run(|_, c| c.has_connection_to(&kb)));
    assert!(!a.run(|_, c| c.has_connection_to(&[3; 32])));
    // the next ping is due in 10 s; maintenance wakes at or before that
    let due = a.chat.ms_until_maintenance(a.now()).unwrap();
    assert!(due <= 1000);
    a.maintenance();
    assert!(a.flush_tx(100).is_empty());
    a.advance(10_001);
    a.rtc.0 += 10;
    a.maintenance();
    let f = a.flush_tx(1000);
    assert_eq!(f.len(), 1);
    assert_eq!(ty(&f[0]), PAYLOAD_TYPE_REQ);
    assert!(parse(&f[0]).is_route_direct());
    let d = decrypt_peer(&f[0], &secret(&a, &b));
    assert_eq!(d[4], REQ_TYPE_KEEP_ALIVE);
    assert_eq!(&d[5..9], &[0; 4]); // the contact's sync_since
    // the expected ACK is SHA-256(request ‖ our pub)[..4]
    let mut msg = d[..9].to_vec();
    msg.extend_from_slice(&a.key());
    let mut ack = [0u8; 4];
    crate::crypto::sha256_into(&mut ack, &[&msg]);
    // b serves it as a request
    b.rx(&f[0]);
    assert_eq!(b.h().take().len(), 1);
    // a zero ACK never matches; the right one does once
    assert_eq!(a.run(|_, c| c.check_connections_ack(&[0; 4])), None);
    assert_eq!(a.run(|_, c| c.check_connections_ack(&ack)), Some(0));
    assert_eq!(a.run(|_, c| c.check_connections_ack(&ack)), None);
    // hearing from the server pushes the next ping out
    let cb = a.contact(&b);
    a.run(|_, c| c.mark_connection_active(&cb));
    a.advance(5000);
    a.maintenance();
    assert!(a.flush_tx(100).is_empty());
    // the connection is lost after 2.5 intervals without activity
    a.rtc.0 += 26;
    a.maintenance();
    assert!(!a.run(|_, c| c.has_connection_to(&kb)));
    assert_eq!(a.chat.ms_until_maintenance(a.now()), None);
}

#[test]
fn connection_table_limits_and_stop() {
    let mut a = Node::new(1);
    let contacts: StdVec<ContactInfo> = (0..=MAX_CONNECTIONS as u8)
        .map(|i| entry(i + 1, 1, 0, ADV_TYPE_REPEATER))
        .collect();
    for c in &contacts[..MAX_CONNECTIONS] {
        assert!(a.run(|_, ctx| ctx.start_connection(c, 60)));
    }
    assert!(!a.run(|_, ctx| ctx.start_connection(&contacts[MAX_CONNECTIONS], 60))); // full
    // restarting an existing one reuses its slot
    assert!(a.run(|_, ctx| ctx.start_connection(&contacts[3], 30)));
    a.run(|_, ctx| ctx.stop_connection(&contacts[3].id.pub_key));
    assert!(!a.run(|_, ctx| ctx.has_connection_to(&contacts[3].id.pub_key)));
    assert!(a.run(|_, ctx| ctx.start_connection(&contacts[MAX_CONNECTIONS], 60)));
    // stopping an unknown key is a no-op
    a.run(|_, ctx| ctx.stop_connection(&[0xEE; 32]));
    // a zero keep-alive interval does not hold a slot
    let mut b = Node::new(1);
    assert!(b.run(|_, ctx| ctx.start_connection(&contacts[0], 0)));
    assert!(!b.run(|_, ctx| ctx.has_connection_to(&contacts[0].id.pub_key)));
}

#[test]
fn keep_alive_without_a_path_or_contact_is_skipped() {
    let (mut a, b) = pair(); // no path
    let cb = a.contact(&b);
    assert!(a.run(|_, c| c.start_connection(&cb, 10)));
    a.advance(10_001);
    a.maintenance();
    assert!(a.flush_tx(1000).is_empty());
    // the contact is gone: skipped too, until the connection expires
    a.chat.tables().remove_contact(&b.id());
    a.advance(1);
    a.maintenance();
    assert!(a.flush_tx(1000).is_empty());
}

// ---- export, import, share ---------------------------------------------------------------------

#[test]
fn export_import_and_share() {
    let (mut a, mut b) = (Node::new(1), Node::new(2));
    let mut c = Node::new(3);
    let f = advert_frame(&mut a, b"alice", Some((1.0, 2.0)));
    b.rx(&f);
    let ka = a.key();
    let mut blob = [0u8; MAX_TRANS_UNIT];
    let n = b.chat.export_contact(&ka, &mut blob);
    assert_eq!(&blob[..n], &f[..]);
    assert_eq!(b.chat.export_contact(&[5; 32], &mut blob), 0);
    assert_eq!(b.chat.export_contact(&ka, &mut blob[..10]), 10); // never past the buffer

    // c imports it: processed on the next maintenance, not at once
    assert!(c.run(|_, ctx| ctx.import_contact(&blob[..n])));
    assert!(!c.run(|_, ctx| ctx.import_contact(&blob[..n]))); // one pending at a time
    assert_eq!(c.chat.ms_until_maintenance(c.now()), Some(0));
    assert_eq!(c.chat.tables().num_contacts(), 0);
    c.maintenance();
    assert_eq!(c.chat.tables().num_contacts(), 1);
    assert_eq!(c.contact(&a).name_bytes(), b"alice");
    assert_eq!(c.chat.ms_until_maintenance(c.now()), None);
    // importing again is possible (the hash was cleared) but the advert is now a replay
    assert!(c.run(|_, ctx| ctx.import_contact(&blob[..n])));
    c.h().take();
    c.maintenance();
    assert_eq!(c.chat.tables().num_contacts(), 1);

    // garbage, a non-advert, and an advert from ourselves are not imported
    let mut d = Node::new(4);
    assert!(!d.run(|_, ctx| ctx.import_contact(&[])));
    assert!(!d.run(|_, ctx| ctx.import_contact(&[1, 2, 3])));
    assert!(!d.run(|_, ctx| ctx.import_contact(&[0x09, 0, 1, 2, 3, 4, 5])));
    let mut tamper = blob[..n].to_vec();
    let last = tamper.len() - 1;
    tamper[last] ^= 0xFF; // the signature no longer matches the app data
    assert!(d.run(|_, ctx| ctx.import_contact(&tamper)));
    d.maintenance();
    assert_eq!(d.chat.tables().num_contacts(), 0);
    assert!(a.run(|_, ctx| ctx.import_contact(&blob[..n])));
    a.maintenance();
    assert_eq!(a.chat.tables().num_contacts(), 0);

    // share: sent with transport codes {0, 0}, to neighbours only
    assert!(b.raw(|chat, m| chat.share_contact_zero_hop(m, &ka)));
    let s = b.flush_tx(1000);
    assert_eq!(s.len(), 1);
    let p = parse(&s[0]);
    assert!(p.has_transport_codes() && p.is_route_direct());
    assert_eq!(p.transport_codes, [0, 0]);
    assert_eq!(p.payload_type(), PAYLOAD_TYPE_ADVERT);
    assert_eq!(p.path_len, 0);
    assert!(!b.raw(|chat, m| chat.share_contact_zero_hop(m, &[9; 32]))); // nothing stored
    // a stored blob that is not an advert, or does not parse, is not sent
    b.h().blobs.push((vec![7; 32], vec![0x08, 0, 1, 2, 3]));
    assert!(!b.raw(|chat, m| chat.share_contact_zero_hop(m, &[7; 32])));
    b.h().blobs.push((vec![8; 32], vec![1]));
    assert!(!b.raw(|chat, m| chat.share_contact_zero_hop(m, &[8; 32])));
    assert!(b.flush_tx(1000).is_empty());
}

#[test]
fn self_advert_has_type_name_and_location() {
    let (mut a, _) = pair();
    let f = advert_frame(&mut a, b"alice", Some((-33.5, 151.25)));
    let p = payload(&f);
    let app = &p[100..];
    let parsed = AdvertDataParser::parse(app).unwrap();
    assert_eq!(parsed.adv_type(), ADV_TYPE_CHAT);
    assert_eq!(parsed.name(), b"alice");
    assert_eq!(
        (parsed.lat_e6(), parsed.lon_e6()),
        (-33_500_000, 151_250_000)
    );
    let f = advert_frame(&mut a, b"bob", None);
    assert!(
        !AdvertDataParser::parse(&payload(&f)[100..])
            .unwrap()
            .has_lat_lon()
    );
    // a name that cannot fit is cut, never refused
    let f = advert_frame(&mut a, &[b'n'; 60], None);
    assert!(
        AdvertDataParser::parse(&payload(&f)[100..])
            .unwrap()
            .has_name()
    );
}

#[test]
fn ms_until_maintenance_combines_with_the_handler() {
    let (mut a, b) = pair();
    assert_eq!(a.chat.ms_until_maintenance(5), None);
    let kb = b.key();
    a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).unwrap();
    assert_eq!(a.chat.ms_until_maintenance(a.now() + 400), Some(601));
    assert_eq!(a.chat.ms_until_maintenance(a.now() + 5000), Some(0)); // overdue
}

#[test]
fn debug_output_hides_secrets() {
    let (mut a, b) = pair();
    let kb = b.key();
    a.run(|h, c| c.send_message(h, &kb, 1, 0, b"x")).unwrap(); // caches the secret
    let s = std::format!("{:?}", a.chat);
    assert!(!s.contains("secret"));
    let c = a.contact(&b);
    let s = std::format!("{c:?}");
    assert!(s.contains("redacted"));
}

#[test]
fn default_envelope_hooks_send_and_accept_only_v1() {
    let mut th = TH::new();
    let c = entry(9, 0, 0, ADV_TYPE_CHAT);
    let ch = GroupChannel {
        hash: [1],
        secret: [2; 32],
    };
    let id = ident(10);
    assert_eq!(th.contact_envelope(&c), Envelope::V1);
    assert_eq!(th.channel_envelope(&ch), Envelope::V1);
    for peer in [
        ChatPeer::Contact(&c),
        ChatPeer::Channel(&ch),
        ChatPeer::Anon(&id),
    ] {
        assert!(ChatHandler::accept_envelope(&mut th, peer, Envelope::V1));
        assert!(!ChatHandler::accept_envelope(
            &mut th,
            peer,
            Envelope::TestOnly
        ));
    }

    // ChatMesh resolves a contact id for the handler; an id it never gave out is refused.
    let mut n = Node::new(1);
    n.run(|h, ctx| assert!(ctx.add_contact(h, c.clone())));
    let mut found = Vec::<u16, MAX_SEARCH_RESULTS>::new();
    n.chat
        .search_peers_by_hash(n.mesh.self_id(), c.id.pub_key[0], &mut found);
    let idx = found[0];
    let chat = &mut n.chat;
    assert!(MeshHandler::accept_envelope(
        chat,
        EnvelopePeer::Contact(idx),
        Envelope::V1
    ));
    assert!(!MeshHandler::accept_envelope(
        chat,
        EnvelopePeer::Contact(idx),
        Envelope::TestOnly
    ));
    assert!(!MeshHandler::accept_envelope(
        chat,
        EnvelopePeer::Contact(999),
        Envelope::V1
    ));
    assert!(MeshHandler::accept_envelope(
        chat,
        EnvelopePeer::Channel(&ch),
        Envelope::V1
    ));
    assert!(!MeshHandler::accept_envelope(
        chat,
        EnvelopePeer::Anon(&id),
        Envelope::TestOnly
    ));
}

/// Short V2 plaintexts (0 to 20 bytes, which V1 padding never produced) through every ChatMesh
/// receive path: TXT_MSG, REQ, RESPONSE, PATH, ANON_REQ, GRP_TXT and GRP_DATA. Nothing may
/// panic or read past the plaintext; a short valid text still arrives.
#[cfg(feature = "crypto-v2")]
mod v2_short_plaintexts {
    use super::*;
    use crate::envelope::{self, KeyCtx, KeyRole};

    /// A flood frame `header ‖ path_len 0 ‖ head ‖ V2 envelope`, with FluxCore's context
    /// `type ‖ head`. An empty plaintext cannot be sealed; it is sent as 16 bytes, a length the
    /// receiver refuses before any key work.
    fn v2_frame(ty: u8, head: &[u8], secret: &[u8; 32], plain: &[u8]) -> StdVec<u8> {
        let mut ctx = vec![ty];
        ctx.extend_from_slice(head);
        let mut f = vec![(ty << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD, 0];
        f.extend_from_slice(head);
        if plain.is_empty() {
            f.extend_from_slice(&[0xA5; 16]);
            return f;
        }
        let mut env = [0u8; MAX_PACKET_PAYLOAD];
        let mut key = KeyCtx::new(secret, KeyRole::Peer);
        let n = envelope::seal(Envelope::V2Siv, &mut key, &[&ctx], &mut env, plain).unwrap();
        f.extend_from_slice(&env[..n]);
        f
    }

    /// Plaintexts of length `n`: fixed fills, a counter, and a recent timestamp followed by
    /// each flags or request byte the handlers branch on, then text.
    fn patterns(n: usize, ts: u32) -> StdVec<StdVec<u8>> {
        let mut v = vec![
            vec![0u8; n],
            vec![0xFFu8; n],
            (0..n).map(|i| i as u8).collect(),
        ];
        for b4 in [0x00, 0x01, 0x04, 0x05, 0x08, 0x0C, 0xFF] {
            let mut d: StdVec<u8> = ts.to_le_bytes().to_vec();
            d.push(b4);
            d.extend(b"hello, short v2 text".iter());
            d.truncate(n);
            d.resize(n, 0);
            v.push(d);
        }
        // Equal frames would be dropped as duplicates by the seen table.
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn every_receive_path_survives_short_plaintexts() {
        let (mut a, b) = linked_pair();
        a.h().accept_v2 = true;
        let s = secret(&a, &b);
        let ch = a.add_channel();
        let ts = a.rtc.0 + 10;
        let peer_head = [a.hash(), b.hash()];
        let mut anon_head = vec![a.hash()];
        anon_head.extend_from_slice(&b.key());
        let mut frames = 0;
        for n in 0..=20 {
            for plain in patterns(n, ts) {
                let cases: [(u8, &[u8], &[u8; 32]); 7] = [
                    (PAYLOAD_TYPE_TXT_MSG, &peer_head, &s),
                    (PAYLOAD_TYPE_REQ, &peer_head, &s),
                    (PAYLOAD_TYPE_RESPONSE, &peer_head, &s),
                    (PAYLOAD_TYPE_PATH, &peer_head, &s),
                    (PAYLOAD_TYPE_ANON_REQ, &anon_head, &s),
                    (PAYLOAD_TYPE_GRP_TXT, &ch.hash, &ch.secret),
                    (PAYLOAD_TYPE_GRP_DATA, &ch.hash, &ch.secret),
                ];
                for (ty, head, key) in cases {
                    a.rx(&v2_frame(ty, head, key, &plain));
                    frames += 1;
                    // Send whatever the handlers queued (ACKs, path returns, replies) so the
                    // pool never runs dry.
                    a.flush_tx(60_000);
                    a.h().take();
                }
            }
        }
        assert!(frames > 21 * 7 * 3, "{frames}");

        // A short, exact v2 text still arrives: timestamp, flags 0, "hi", no NUL, no padding.
        let mut txt = (ts + 100).to_le_bytes().to_vec();
        txt.push(0);
        txt.extend_from_slice(b"hi");
        a.rx(&v2_frame(PAYLOAD_TYPE_TXT_MSG, &peer_head, &s, &txt));
        let ev = a.h().take();
        assert!(
            ev.iter()
                .any(|e| matches!(e, Ev::Msg { text, .. } if text == b"hi")),
            "{ev:?}"
        );
    }
}
