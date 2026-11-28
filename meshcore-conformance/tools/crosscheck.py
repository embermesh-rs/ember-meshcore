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

print("checked:", checked)
print("FAILED" if fails else "OK", fails)
sys.exit(1 if fails else 0)
