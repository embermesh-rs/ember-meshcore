#!/usr/bin/env python3
"""Independent re-computation of a subset of the golden vectors (no C++, no Rust).

Run: python3 -I meshcore-conformance/tools/crosscheck.py [vectors-dir]

Sources of truth here: Python hashlib/hmac, the openssl CLI (AES-128-ECB) and the RFC 8032 section 6
reference algorithm (pure Python, from the RFC text). It checks the oracle outputs that are mathematically
determined, which confirms the oracle build is sane. It does NOT check behaviours that are implementation
choices (verify verdicts on non-canonical input, ECDH on bad peers, parser edge cases, airtime).
Exit status 0 = every checked value agreed.
"""
import hashlib, hmac, json, subprocess, sys, os

d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../vectors")
load = lambda n: json.load(open(os.path.join(d, n + ".json")))
H = bytes.fromhex
fails = 0
checked = {}


def check(kind, ok, msg):
    global fails
    checked[kind] = checked.get(kind, 0) + 1
    if not ok:
        fails += 1
        print("MISMATCH", kind, msg)


# ---- RFC 8032 section 6 reference arithmetic ----
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
d_ = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)


def recover_x(y, sign):
    x2 = (y * y - 1) * pow(d_ * y * y + 1, p - 2, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * I % p
    if (x * x - x2) % p:
        return None
    if x & 1 != sign:
        x = p - x
    return x


gy = 4 * pow(5, p - 2, p) % p
G = (recover_x(gy, 0), gy, 1, recover_x(gy, 0) * gy % p)


def add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d_ % p
    D = 2 * P[2] * Q[2] % p
    E, F, G_, H_ = B - A, D - C, D + C, B + A
    return (E * F % p, G_ * H_ % p, F * G_ % p, E * H_ % p)


def mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = add(Q, P)
        P = add(P, P)
        s >>= 1
    return Q


def enc(P):
    zi = pow(P[2], p - 2, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


sha512 = lambda m: hashlib.sha512(m).digest()
le = lambda b: int.from_bytes(b, "little")


def pub_of_scalar(a):
    # orlp/Monocypher both reduce the scalar only implicitly; for clamped scalars (< 2^255) this is a*B
    return enc(mul(a, G))


def sign_expanded(prv, pub, msg):
    a, prefix = le(prv[:32]), prv[32:]
    r = le(sha512(prefix + msg)) % q
    R = enc(mul(r, G))
    k = le(sha512(R + pub + msg)) % q
    return R + ((r + k * a) % q).to_bytes(32, "little")


# ---- identity ----
for c in load("identity")["cases"]:
    k, i, e = c["kind"], c["input"], c["expect"]
    if k == "keypair":
        h = sha512(H(i["seed"]))
        a = bytearray(h[:32])
        a[0] &= 248; a[31] &= 63; a[31] |= 64
        prv = bytes(a) + h[32:]
        check(k, e["prv"] == prv.hex() and e["pub"] == pub_of_scalar(le(a)).hex(), c["id"])
    elif k == "sign":
        a = H(i["prv"])[:32]
        if a[31] < 0x80:  # scalar < 2^255: both oracles must agree with plain RFC arithmetic mod L
            pub = enc(mul(le(a), G))
            check(k, e["pub"] == pub.hex(), c["id"] + " pub")
            check(k, e["sig"] == sign_expanded(H(i["prv"]), pub, H(i["msg"])).hex(), c["id"] + " sig")
    elif k == "advert":
        msg = H(i["pub"]) + int(i["timestamp"]).to_bytes(4, "little") + H(i["app_data"])
        check(k, e["message"] == msg.hex(), c["id"])
        check(k, e["payload"] == (H(i["pub"]) + int(i["timestamp"]).to_bytes(4, "little") + H(e["sig"]) + H(i["app_data"])).hex(), c["id"] + " payload")
        check(k, e["sig"] == sign_expanded(H(i["prv"]), H(i["pub"]), msg).hex(), c["id"] + " sig")

# ---- crypto ----
for c in load("crypto")["cases"]:
    k, i, e = c["kind"], c["input"], c["expect"]
    if k == "sha256":
        h = hashlib.sha256(H(i["msg"])).digest()
        check(k, e["sha256"] == h.hex() and e["trunc8"] == h[:8].hex() and e["trunc4"] == h[:4].hex(), c["id"])
    elif k == "sha256_2frag":
        check(k, e["sha256"] == hashlib.sha256(H(i["a"]) + H(i["b"])).hexdigest(), c["id"])
    elif k == "hmac_sha256":
        m = hmac.new(H(i["key"]), H(i["data"]), hashlib.sha256).digest()
        check(k, e["hmac"] == m.hex() and e["mac2"] == m[:2].hex(), c["id"])
    elif k in ("encrypt_then_mac", "aes128_ecb"):
        sec = H(i["secret"])
        pt = H(i["plaintext"])
        pt += b"\0" * (-len(pt) % 16)
        ct = subprocess.run(["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", sec[:16].hex()], input=pt, capture_output=True, check=True).stdout if pt else b""
        if k == "aes128_ecb":
            check(k, e["ciphertext"] == ct.hex(), c["id"])
        else:
            mac = hmac.new(sec, ct, hashlib.sha256).digest()[:2]
            check(k, e["wire"] == (mac + ct).hex(), c["id"])
            check(k, e["decrypted"] == (pt.hex() if len(ct) else ""), c["id"] + " decrypt")

# ---- packet ----
for c in load("packet")["cases"]:
    k, i, e = c["kind"], c["input"], c["expect"]
    if k in ("roundtrip", "hash", "write") and "hash" in e:
        hdr, pl = i["header"], i["path_len"]
        ptype = (hdr >> 2) & 15
        pay = H(i["payload"])
        oracles = ["upstream", "zephcore"] if c["oracle"] == "both" else [c["oracle"]]
        for o in oracles:
            if ptype == 9:
                pre = bytes([ptype, pl, 0]) if o == "upstream" else bytes([ptype, pl])  # uint16 vs uint8 path_len
            else:
                pre = bytes([ptype])
            check("packet_hash", e["hash"] == hashlib.sha256(pre + pay).digest()[:8].hex(), c["id"] + " " + o)
    if k == "roundtrip":
        hdr = i["header"]
        tc = i["transport_codes"]
        wire = bytes([hdr]) + (b"".join(int(x).to_bytes(2, "little") for x in tc) if tc is not None else b"") + bytes([i["path_len"]]) + H(i["path"]) + H(i["payload"])
        check("packet_wire", e["wire"] == wire.hex() and e["raw_len"] == len(wire), c["id"])

# ---- observer (ZephCore MeshcoreJson.h, uplink_creds.h, ObserverMesh.cpp): re-derived from the inputs ----
import datetime, struct

OBS = "observer"
obs_dir = os.path.join(d, OBS)
if os.path.isdir(obs_dir):
    loadobs = lambda n: json.load(open(os.path.join(obs_dir, n + ".json")))

    def utc(epoch):
        t = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=epoch)
        return t, "%04d-%02d-%02dT%02d:%02d:%02d.000000" % (t.year, t.month, t.day, t.hour, t.minute, t.second)

    def snprintf_cut(full, cap):
        return len(full.encode()), (full.encode()[: max(cap - 1, 0)]).decode()

    def escaped(name):
        # The node name as the inside of a JSON string: `"` and `\\` get a backslash, bytes below 0x20 become
        # \\u00xx. The buffer is 64 bytes with its NUL: the first piece that does not fit ends the name.
        out = b""
        for c in name.encode():
            piece = b"\\" + bytes([c]) if c in b'"\\' else b"\\u%04x" % c if c < 0x20 else bytes([c])
            if len(out) + len(piece) >= 64:
                break
            out += piece
        return out.decode()

    def packet_json(i):
        t, ts = utc(i["epoch"])
        raw = H(i["raw"]).hex().upper()
        h = i["hash"].upper() if i["hash"] else "0000000000000000"
        return ('{"type":"PACKET","origin":"%s","origin_id":"%s","timestamp":"%s","direction":"rx","time":"%02d:%02d:%02d",'
                '"date":"%d/%d/%04d","len":"%d","packet_type":"%d","route":"%s","payload_len":"%d","raw":"%s","SNR":"%d",'
                '"RSSI":"%d","score":"%d","hash":"%s"}') % (
            escaped(i["origin"]), i["origin_id"], ts, t.hour, t.minute, t.second, t.day, t.month, t.year, i["raw_len"],
            i["packet_type"], i["route"], i["payload_len"], raw, i["snr"], i["rssi"], i["score_x1000"], h)

    def status_json(i):
        t, ts = utc(i["epoch"])
        return ('{"status":"%s","timestamp":"%s","origin":"%s","origin_id":"%s","radio":"%s","model":"%s","firmware_version":"%s",'
                '"client_version":"zephcoretomqtt/1.1","repeat":"%s","stats":{"battery_mv":%d,"uptime_secs":%d,"debug_flags":%d,'
                '"queue_len":%d,"noise_floor":%d,"tx_air_secs":%d,"rx_air_secs":%d,"recv_errors":%d,'
                '"packets_recv":%d,"packets_sent":%d}}') % (
            i["status"], ts, escaped(i["origin"]), i["origin_id"], i["radio"], i["model"], i["firmware_version"],
            "on" if i["repeat"] else "off", i["battery_mv"], i["uptime_secs"], i["debug_flags"], i["queue_len"],
            i["noise_floor"], i["tx_air_secs"], i["rx_air_secs"], i["recv_errors"],
            i["packets_recv"], i["packets_sent"])

    for c in loadobs("packet_json")["cases"]:
        i, e = c["input"], c["expect"]
        n, cut = snprintf_cut(packet_json(i), i["cap"])
        check("obs_packet_json", e["ret"] == n and e["json"] == cut, c["id"])
    for c in loadobs("status_json")["cases"]:
        if c["kind"] != "status_json":
            continue
        i, e = c["input"], c["expect"]
        n, cut = snprintf_cut(status_json(i), i["cap"])
        check("obs_status_json", e["ret"] == n and e["json"] == cut, c["id"])

    def strfield(s, size):
        b = s.encode()[: size - 1]
        return b + b"\0" * (size - len(b))

    CREDS = "<64s64s128sHB64s64s8sBii"
    assert struct.calcsize(CREDS) == 404

    def creds_image(i):
        return struct.pack(CREDS, strfield(i["wifi_ssid"], 64), strfield(i["wifi_psk"], 64), strfield(i["mqtt_host"], 128),
                           i["mqtt_port"], i["mqtt_tls"], strfield(i["mqtt_user"], 64), strfield(i["mqtt_password"], 64),
                           strfield(i["mqtt_iata"], 8), 0, i["lat_e6"], i["lon_e6"])

    for c in loadobs("creds")["cases"]:
        k, i, e = c["kind"], c["input"], c["expect"]
        if k == "creds_layout":
            offs = [0, 64, 128, 256, 258, 259, 323, 387, 395, 396, 400]
            names = ["wifi_ssid", "wifi_psk", "mqtt_host", "mqtt_port", "mqtt_tls", "mqtt_user", "mqtt_password", "mqtt_iata", "reserved", "lat_e6", "lon_e6"]
            check(k, e["sizeof"] == 404 and e["alignof"] == 4 and [e["offsets"][n] for n in names] == offs, c["id"])
        elif k == "creds_default":
            check(k, e["image"] == (b"\0" * 256 + struct.pack("<HB", 8883, 1) + b"\0" * 145).hex(), c["id"])
        elif k == "creds_image":
            check(k, e["image"] == creds_image(i).hex(), c["id"])
        elif k == "creds_load":
            f = H(i["file"]) if i["file"] is not None else None
            default = b"\0" * 256 + struct.pack("<HB", 8883, 1) + b"\0" * 145
            if f is not None and len(f) >= 404:
                check(k, e["ok"] and e["image"] == f[:404].hex(), c["id"])
            else:
                check(k, (not e["ok"]) and e["image"] == default.hex(), c["id"])
        elif k == "creds_save":
            check(k, e["file"] == i["image"], c["id"])

    for c in loadobs("rx")["cases"]:
        i, e = c["input"], c["expect"]
        for fr, pub in zip(i["frames"], e["published"]):
            raw = H(fr["frame"])
            if not pub:
                continue
            hdr = raw[0]
            at = 1 + (4 if hdr & 3 in (0, 3) else 0)
            plen = raw[at]
            ptype = (hdr >> 2) & 15
            pay = raw[at + 1 + (plen & 63) * ((plen >> 6) + 1):]
            pre = bytes([ptype, plen]) if ptype == 9 else bytes([ptype])
            want = hashlib.sha256(pre + pay).digest()[:8].hex().upper()
            js = pub[0]["json"]
            check("obs_rx_hash", '"hash":"%s"' % want in js and '"len":"%d"' % len(raw) in js and '"payload_len":"%d"' % len(pay) in js
                  and '"route":"%s"' % ("D" if hdr & 3 in (2, 3) else "F") in js
                  and '"raw":"%s"' % raw.hex().upper() in js, c["id"])
            snr4 = int(fr["snr"] * 4)  # float -> int8 (quarter dB), truncation toward zero; then (int)(snr4 / 4.0f)
            check("obs_rx_snr", '"SNR":"%d"' % int(snr4 / 4) in js, c["id"] + " snr")
            check("obs_rx_rssi", '"RSSI":"%d"' % int(fr["rssi"]) in js, c["id"] + " rssi")

    for c in loadobs("advert")["cases"]:
        i, e = c["input"], c["expect"]
        if "raw" not in e:
            check("obs_advert_skipped", i["name"].startswith("Observer-") or (i["lat_e6"] == 0 and i["lon_e6"] == 0), c["id"])
            continue
        prv, pub = H(i["self_prv_pub"])[:64], H(i["self_prv_pub"])[64:]
        ts = (i["rtc_base"] + i["now_ms"] // 1000) & 0xFFFFFFFF  # RTC = rtc_base + now_ms / 1000
        app = bytes([0x91]) + struct.pack("<ii", i["lat_e6"], i["lon_e6"]) + i["name"].encode()[:31] + b"\0"
        msg = pub + struct.pack("<I", ts) + app
        raw = bytes([0x12, 0]) + pub + struct.pack("<I", ts) + sign_expanded(prv, pub, msg) + app
        check("obs_advert", e["raw"] == raw.hex() and e["signed_message"] == msg.hex(), c["id"])

    for c in loadobs("cli")["cases"]:
        import re
        for st, r in zip(c["input"]["steps"], c["expect"]["results"]):
            m = re.fullmatch(r"set (lat|lon) (-?\d+(\.\d+)?)", st.get("cli", ""))
            if m and r["reply"].startswith(m.group(1) + "="):
                v = float(m.group(2))
                check("obs_cli_latlon", r["reply"] == "%s=%.6f" % (m.group(1), v), c["id"] + " " + st["cli"])
                img = H(r["creds"])
                got = struct.unpack("<ii", img[396:404])[0 if m.group(1) == "lat" else 1]
                check("obs_cli_latlon", got == int(v * 1e6), c["id"] + " stored " + st["cli"])

# ---- FluxCore crypto v2 (crypto_v2_flux): HKDF, policy id and the AES-SIV decisions re-derived ----
# HKDF-SHA256 and the policy id use hashlib/hmac only. AES-SIV (RFC 5297, AES-128) uses the `cryptography`
# package's AESSIV when it is importable (an independent implementation); without it only the hash parts
# and the length rules run. The label strings are the ones in FluxCore's CryptoV2.cpp.
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESSIV
    from cryptography.exceptions import InvalidTag
except ImportError:
    AESSIV = None
    print("note: python 'cryptography' not available: AES-SIV parts of crypto_v2_flux not cross-checked")

AD_LABEL = b"MeshCore AEAD v2"


def fx_key(secret):
    prk = hmac.new(b"\0" * 32, secret, hashlib.sha256).digest()
    return hmac.new(prk, b"MeshCore AES-SIV v2 key" + b"\x01", hashlib.sha256).digest()


def fx_open(secret, ctx, env):
    """The accept decision and plaintext of CryptoV2::open, from RFC 5297 and the length rules of the docs."""
    if len(env) <= 16 or len(env) % 16 == 2 or len(ctx) > 40 or len(env) > 184:
        return None
    siv = AESSIV(fx_key(secret))
    for e in [env] + ([env[:-1]] if len(env) % 16 == 3 and env[-1] == 0 else []):
        try:
            return siv.decrypt(e, [AD_LABEL, ctx])
        except InvalidTag:
            pass
    return None


for c in load("crypto_v2_flux")["cases"]:
    k, i, e = c["kind"], c["input"], c["expect"]
    if k == "kdf":
        sec = H(i["secret"])
        check("fx_kdf", e["key"] == fx_key(sec).hex(), c["id"])
        check("fx_kdf", e["policy_id"] == hashlib.sha256(b"MeshCore policy id" + sec).digest()[:8].hex(), c["id"] + " policy id")
    elif AESSIV is None:
        continue
    elif k == "siv_raw":
        check("fx_siv_raw", e["sealed"] == AESSIV(H(i["key"])).encrypt(H(i["plaintext"]), [H(a) for a in i["ad"]]).hex(), c["id"])
    elif k == "seal":
        pt, ctx = H(i["plaintext"]), H(i["ctx"])
        if not e["ok"]:
            check("fx_seal", len(pt) == 0 or len(ctx) > 40, c["id"] + " refusal")
            continue
        env = AESSIV(fx_key(H(i["secret"]))).encrypt(pt, [AD_LABEL, ctx])
        if len(env) % 16 == 2:
            env += b"\0"
        check("fx_seal", e["envelope"] == env.hex(), c["id"])
    elif k == "open":
        r = fx_open(H(i["secret"]), H(i["ctx"]), H(i["envelope"]))
        check("fx_open", e["ok"] == (r is not None) and (r is None or e["plaintext"] == r.hex()), c["id"])

# ---- ZephCore LBT slot model (lbt.json): re-derived from the definitions in include/mesh/LbtBackoff.h ----
# float32 values come from the bit pattern with struct; the status text is rebuilt from its format string and
# snprintf's truncation rules. The radio part of a status line is an input of the case.
import struct

M32 = 0xFFFFFFFF


def lbt_slots(bits):
    est = struct.unpack("<f", struct.pack("<I", bits))[0]
    if not est > 0.0:  # false for NaN, zero and negatives
        return 16
    if est >= 64.0:
        return 64
    two = struct.unpack("<f", struct.pack("<f", 2.0 * est))[0]  # exact: a power-of-two scale
    return min(max(int(two) + 2, 16), 64)


def lbt_delay(window, slot, rnd):
    if slot == 0:
        slot = 10
    slots = max(2, window // slot)
    return (slot * (1 + rnd % slots)) & M32


def lbt_status(i):
    now, bs, mx_in, ref, forced, cap = i["now"], i["busy_start"], i["streak_max"], i["refusals"], i["forced"], i["cap"]
    if cap <= 0:
        return 0, b""
    streak = (now - bs) & M32 if bs else 0
    mx = streak if streak > mx_in else mx_in
    head = ("streak:%dms max:%dms ref:%d ceil:%d" % (streak, mx, ref, forced)).encode()
    radio = H(i["radio"]) if i["radio"] is not None else b""
    out = head[: cap - 1]
    n = len(head)
    if n < cap:
        out += radio[: cap - n - 1]
        n += len(radio)
    return (n if n < cap else cap - 1), out


for c in load("lbt")["cases"]:
    k, i, e = c["kind"], c["input"], c["expect"]
    if k == "lbt_slots":
        check("lbt_slots", e["slots"] == lbt_slots(i["est_bits"]), c["id"])
    elif k == "lbt_delay":
        check("lbt_delay", e["ms"] == lbt_delay(i["window_ms"], i["slot_ms"], i["rnd"]), c["id"])
    elif k == "lbt_status":
        ret, text = lbt_status(i)
        check("lbt_status", (e["ret"], e["text"]) == (ret, text.hex()), c["id"])

print("checked:", checked)
print("FAILED" if fails else "OK", fails)
sys.exit(1 if fails else 0)
