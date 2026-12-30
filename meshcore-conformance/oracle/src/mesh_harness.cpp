// Scripted Mesh/Dispatcher oracle. One source, compiled twice:
//   upstream : src/Dispatcher.cpp, src/Mesh.cpp, helpers/StaticPoolPacketManager.cpp, helpers/SimpleMeshTables.h
//   -DMCX_ZC : ZephCore src/Dispatcher.cpp, src/Mesh.cpp, src/ContentionTracker.cpp, src/StaticPoolPacketManager.cpp
//              (#included here so its file-static pool can be reset between scenarios), mesh/SimpleMeshTables.h
// The C++ classes are used unmodified; only the subclass hooks (policy, lookups, event recording) and the
// scripted radio/clock/RNG/RTC are harness code. The model is documented in vectors/README.md.
#ifdef MCX_ZC
#include <mesh/Mesh.h>
#include <mesh/SimpleMeshTables.h>
#include MCX_ZC_POOL_CPP
#define MCX_FN(x) mcx_zc_##x
#else
#include <Mesh.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/StaticPoolPacketManager.h>
#define MCX_FN(x) mcx_up_##x
#endif
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

using mcx_script::Log;
using mcx_script::RxFrame;
using mcx_script::Clock;
using mcx_script::ScriptRng;
using mcx_script::Rtc;
using mcx_script::ScriptRadio;

namespace {

struct Peer {
  uint8_t pub[32];
};

struct Node : mesh::Mesh {
  mcx_mesh_policy pol;
  Log *log;
  ScriptRadio *radio;
  std::vector<Peer> peers;
  std::vector<mesh::GroupChannel> chans;
  std::vector<int> match;

  Node(ScriptRadio &r, Clock &c, ScriptRng &g, Rtc &t, mesh::PacketManager &m, mesh::MeshTables &tb,
       const mcx_mesh_policy &p, Log *l)
      : mesh::Mesh(r, c, g, t, m, tb), pol(p), log(l), radio(&r) {}

  uint16_t errFlags() const { return _err_flags; }

  bool allowPacketForward(const mesh::Packet *) override { return pol.forward != 0; }
  uint8_t getExtraAckTransmitCount() const override { return pol.extra_acks; }
#ifdef MCX_ZC
  uint8_t getDutyCyclePercent() const override { return pol.zc_duty_pct; }
  uint32_t getDutyCycleWindowMs() const override { return pol.duty_window_ms; }
  uint32_t getLbtCeilingMs() const override { return pol.zc_lbt_ceiling_ms; }
  uint32_t getRetransmitDelay(const mesh::Packet *p) override {
    // ZephCore 1.18.3: flood and direct forwards draw one LBT slot from the reception end.
    return pol.zc_adaptive_delays ? computeForwardDelay() : mesh::Mesh::getRetransmitDelay(p);
  }
  uint32_t getDirectRetransmitDelay(const mesh::Packet *p) override {
    return pol.zc_adaptive_delays ? computeForwardDelay() : mesh::Mesh::getDirectRetransmitDelay(p);
  }
#else
  float getAirtimeBudgetFactor() const override { return pol.up_airtime_budget_factor; }
  unsigned long getDutyCycleWindowMs() const override { return pol.duty_window_ms; }
#endif

  int searchPeersByHash(const uint8_t *hash) override {
    match.clear();
    for (size_t i = 0; i < peers.size() && match.size() < 4; i++)
      if (peers[i].pub[0] == hash[0]) match.push_back((int)i);
    return (int)match.size();
  }
  void getPeerSharedSecret(uint8_t *dest, int idx) override { self_id.calcSharedSecret(dest, peers[match[idx]].pub); }
  int searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel channels[], int max_matches) override {
    int n = 0;
    for (size_t i = 0; i < chans.size() && n < max_matches; i++)
      if (chans[i].hash[0] == hash[0]) channels[n++] = chans[i];
    return n;
  }
  int chanIdx(const mesh::GroupChannel &c) const {
    for (size_t i = 0; i < chans.size(); i++)
      if (memcmp(chans[i].secret, c.secret, 32) == 0 && chans[i].hash[0] == c.hash[0]) return (int)i;
    return -1;
  }

  void onPeerDataRecv(mesh::Packet *, uint8_t type, int sender_idx, const uint8_t *, uint8_t *data, size_t len) override {
    log->begin("peer_data");
    log->u("type", type);
    log->i("peer", match[sender_idx]);
    log->h("data", data, len);
    log->end();
  }
  bool onPeerPathRecv(mesh::Packet *, int sender_idx, const uint8_t *, uint8_t *path, uint8_t path_len,
                      uint8_t extra_type, uint8_t *extra, uint8_t extra_len) override {
    log->begin("peer_path");
    log->i("peer", match[sender_idx]);
    log->u("path_len", path_len);
    log->h("path", path, (size_t)((path_len >> 6) + 1) * (path_len & 63));
    log->u("extra_type", extra_type);
    log->h("extra", extra, extra_len);
    log->end();
    return pol.path_accept != 0;
  }
  void onAdvertRecv(mesh::Packet *, const mesh::Identity &id, uint32_t ts, const uint8_t *app_data,
                    size_t app_data_len) override {
    log->begin("advert");
    log->h("pub", id.pub_key, 32);
    log->u("ts", ts);
    log->h("app_data", app_data, app_data_len);
    log->end();
  }
  void onAnonDataRecv(mesh::Packet *, const uint8_t *, const mesh::Identity &sender, uint8_t *data, size_t len) override {
    log->begin("anon_data");
    log->h("sender", sender.pub_key, 32);
    log->h("data", data, len);
    log->end();
  }
  void onAckRecv(mesh::Packet *, uint32_t ack_crc) override {
    log->begin("ack");
    log->u("crc", ack_crc);
    log->end();
  }
  void onTraceRecv(mesh::Packet *p, uint32_t tag, uint32_t auth, uint8_t flags, const uint8_t *snrs,
                   const uint8_t *hashes, uint8_t len) override {
    log->begin("trace");
    log->u("tag", tag);
    log->u("auth", auth);
    log->u("flags", flags);
    log->h("snrs", snrs, p->path_len & 63);
    log->h("hashes", hashes, len);
    log->end();
  }
  void onControlDataRecv(mesh::Packet *p) override {
    log->begin("control");
    log->h("payload", p->payload, p->payload_len);
    log->end();
  }
  void onRawDataRecv(mesh::Packet *p) override {
    log->begin("raw");
    log->h("payload", p->payload, p->payload_len);
    log->end();
  }
  void onGroupDataRecv(mesh::Packet *, uint8_t type, const mesh::GroupChannel &ch, uint8_t *data, size_t len) override {
    log->begin("group_data");
    log->u("type", type);
    log->i("channel", chanIdx(ch));
    log->h("data", data, len);
    log->end();
  }
  void logRx(mesh::Packet *, int len, float) override {
    log->begin("log_rx");
    log->i("len", len);
    log->end();
  }
  void logTx(mesh::Packet *, int len) override {
    log->begin("log_tx");
    log->i("len", len);
    log->end();
  }
  void logTxFail(mesh::Packet *, int len) override {
    log->begin("log_tx_fail");
    log->i("len", len);
    log->end();
  }
};

struct Harness {
  uint32_t now = 0;
  Log log;
  Clock clock;
  ScriptRng rng;
  Rtc rtc;
  ScriptRadio radio;
#ifdef MCX_ZC
  StaticPoolPacketManager pool;
#else
  StaticPoolPacketManager pool{32};
#endif
  SimpleMeshTables tables;
  Node node;
  Harness(const mcx_mesh_config &c)
      : node(radio, clock, rng, rtc, pool, tables, c.policy, &log) {
    log.now = &now;
    clock.now = now = c.t_start;
    rng.bytes.assign(c.rng, c.rng + c.rng_len);
    rtc.base = c.rtc_base;
    rtc.now = &now;
    radio.now = &now;
    radio.log = &log;
    radio.air_base = c.airtime_base_ms;
    radio.air_per_byte = c.airtime_per_byte_ms;
    node.self_id.readFrom(c.self_prv_pub, 96);
#ifdef MCX_ZC
    node.setTxQueuedCallback(
        [](uint32_t delay, void *self) {
          Harness *h = static_cast<Harness *>(self);
          h->log.begin("wake_req");
          h->log.u("delay", delay);
          h->log.end();
        },
        this);
#endif
  }
};

#ifdef MCX_ZC
int live_harnesses = 0;
#endif
}  // namespace

extern "C" void *MCX_FN(mesh_new)(const mcx_mesh_config *cfg) {
#ifdef MCX_ZC
  // ZephCore's packet pool is one static per process: allow one live node and start it empty.
  if (live_harnesses != 0) return nullptr;
  live_harnesses++;
  unused._num = 0;  // (each manager has its own send queue since ZephCore 1.18.3)
  initialized = false;
#endif
  Harness *h = new Harness(*cfg);
  h->node.begin();
  return h;
}

extern "C" void MCX_FN(mesh_free)(void *hp) {
  delete static_cast<Harness *>(hp);
#ifdef MCX_ZC
  live_harnesses--;
#endif
}

extern "C" void MCX_FN(mesh_add_peer)(void *hp, const uint8_t pub[32]) {
  Peer p;
  memcpy(p.pub, pub, 32);
  static_cast<Harness *>(hp)->node.peers.push_back(p);
}

extern "C" void MCX_FN(mesh_add_channel)(void *hp, uint8_t hash, const uint8_t secret[32]) {
  mesh::GroupChannel c;
  c.hash[0] = hash;
  memcpy(c.secret, secret, 32);
  static_cast<Harness *>(hp)->node.chans.push_back(c);
}

extern "C" void MCX_FN(mesh_tick)(void *hp, uint32_t now) {
  Harness *h = static_cast<Harness *>(hp);
  h->now = h->clock.now = now;
  h->radio.isr();
}

extern "C" void MCX_FN(mesh_rx)(void *hp, const uint8_t *frame, int len, float snr, float rssi, float score) {
  RxFrame f;
  f.bytes.assign(frame, frame + len);
  f.snr = snr;
  f.rssi = rssi;
  f.score = score;
  static_cast<Harness *>(hp)->radio.rxq.push_back(f);
}

extern "C" void MCX_FN(mesh_radio)(void *hp, int what, int value) {
  ScriptRadio &r = static_cast<Harness *>(hp)->radio;
  switch (what) {
    case MCX_RADIO_BUSY: r.busy = value != 0; break;
    case MCX_RADIO_REFUSE: r.refuse = value; break;
    case MCX_RADIO_FAIL_NEXT: r.fail_next = value; break;
    case MCX_RADIO_LBT_SLOT: r.lbt_slot_ms = (uint32_t)value; break;
    case MCX_RADIO_RX_END:
      r.rx_end_seq++;
      r.rx_end_ms = (uint32_t)value;
      r.rx_start_ms = 0;
      break;
    case MCX_RADIO_RX_START: r.rx_start_ms = (uint32_t)value; break;
    default: break;
  }
}

extern "C" void MCX_FN(mesh_loop)(void *hp) {
  Harness *h = static_cast<Harness *>(hp);
  h->node.loop();
#ifdef MCX_ZC
  if (h->node.msUntilNextMaintenance() == 0) {
    h->log.begin("maintenance");
    h->log.end();
    h->node.maintenanceLoop();
  }
#endif
}

extern "C" int MCX_FN(mesh_send)(void *hp, const mcx_mesh_send *s) {
  Harness *h = static_cast<Harness *>(hp);
  Node &n = h->node;
  mesh::Packet *p = nullptr;
  uint8_t secret[32];
  switch (s->kind) {
    case MCX_SEND_ADVERT: p = n.createAdvert(n.self_id, s->data, s->data_len); break;
    case MCX_SEND_DATAGRAM: {
      mesh::Identity dest(n.peers[s->a1].pub);
      n.self_id.calcSharedSecret(secret, dest);
      p = n.createDatagram((uint8_t)s->a0, dest, secret, s->data, s->data_len);
      break;
    }
    case MCX_SEND_ANON: {
      mesh::Identity dest(n.peers[s->a1].pub);
      n.self_id.calcSharedSecret(secret, dest);
      p = n.createAnonDatagram((uint8_t)s->a0, n.self_id, dest, secret, s->data, s->data_len);
      break;
    }
    case MCX_SEND_GROUP: p = n.createGroupDatagram((uint8_t)s->a0, n.chans[s->a1], s->data, s->data_len); break;
    case MCX_SEND_ACK: p = n.createAck(s->a0); break;
    case MCX_SEND_MULTI_ACK: p = n.createMultiAck(s->a0, (uint8_t)s->a1); break;
    case MCX_SEND_PATH_RETURN: {
      mesh::Identity dest(n.peers[s->a1].pub);
      n.self_id.calcSharedSecret(secret, dest);
      p = n.createPathReturn(dest, secret, s->rpath, s->rpath_len, (uint8_t)s->a0, s->data, s->data_len);
      break;
    }
    case MCX_SEND_RAW: p = n.createRawData(s->data, s->data_len); break;
    case MCX_SEND_TRACE: p = n.createTrace(s->a0, s->a1, (uint8_t)s->a2); break;
    case MCX_SEND_CONTROL: p = n.createControlData(s->data, s->data_len); break;
    default: break;
  }
  h->log.begin("send");
  h->log.u("kind", s->kind);
  h->log.b("created", p != nullptr);
  h->log.end();
  if (!p) return 0;
  uint16_t codes[2] = {s->codes[0], s->codes[1]};
  switch (s->route) {
    case MCX_ROUTE_FLOOD: n.sendFlood(p, s->delay_ms, s->path_hash_size); break;
    case MCX_ROUTE_TRANSPORT_FLOOD: n.sendFlood(p, codes, s->delay_ms, s->path_hash_size); break;
    case MCX_ROUTE_DIRECT: n.sendDirect(p, s->path, s->path_len, s->delay_ms); break;
    case MCX_ROUTE_ZERO_HOP: n.sendZeroHop(p, s->delay_ms); break;
    case MCX_ROUTE_TRANSPORT_ZERO_HOP: n.sendZeroHop(p, codes, s->delay_ms); break;
    default: n.releasePacket(p); break;
  }
  return 1;
}

extern "C" void MCX_FN(mesh_stats)(void *hp, mcx_mesh_stats *st) {
  Harness *h = static_cast<Harness *>(hp);
  Node &n = h->node;
  memset(st, 0, sizeof *st);
  st->sent_flood = n.getNumSentFlood();
  st->sent_direct = n.getNumSentDirect();
  st->recv_flood = n.getNumRecvFlood();
  st->recv_direct = n.getNumRecvDirect();
  st->total_air_ms = (uint32_t)n.getTotalAirTime();
  st->rx_air_ms = (uint32_t)n.getReceiveAirTime();
  st->tx_budget_ms = (uint32_t)n.getRemainingTxBudget();
  st->free_packets = (uint32_t)h->pool.getFreeCount();
  st->queued_outbound = (uint32_t)h->pool.getOutboundTotal();
  st->rng_consumed = (uint32_t)h->rng.pos;
  st->rng_exhausted = h->rng.exhausted ? 1 : 0;
  st->flood_dups = h->tables.getNumFloodDups();
  st->direct_dups = h->tables.getNumDirectDups();
  st->rx_pending = (uint32_t)h->radio.rxq.size();
  st->err_flags = n.errFlags();
}

extern "C" size_t MCX_FN(mesh_events)(void *hp, char *out, size_t cap) {
  return static_cast<Harness *>(hp)->log.take(out, cap);
}
