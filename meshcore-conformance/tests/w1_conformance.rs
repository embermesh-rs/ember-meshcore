//! W1 conformance gate: runs the Rust `meshcore` crate (packet, identity, crypto) against every case
//! in the committed golden vectors `vectors/{packet,identity,crypto}.json` (C++ oracle output).
//!
//! Pure Rust, default features, no C++ toolchain. The vectors are authoritative and are never edited.
//!
//! Every comparison is `(case id, field)`. A mismatch fails unless that exact `(id, field)` is in
//! [`ALLOW`], a list of named, explained, deliberate divergences. An allow-list entry that no longer
//! diverges also fails (stale entry), so the list cannot silently grow or rot.
//!
//! Which oracle each area is meant to match (from DESIGN §3.1/§3.2/§4 and the engineers' reports):
//! * packet `read_from`: ZephCore bounds. Upstream `oob_read` cases have no value: Rust must reject
//!   without panicking.
//! * packet hash: upstream (TRACE mixes `path_len` as LE u16). ZephCore's 1-byte form is allow-listed.
//! * identity keygen/sign/import: upstream/orlp, including the `ge_scalarmult_base` bit-255 quirk.
//! * verify: decided in W1b: ed25519-dalek `verify_strict` (rejects S >= L and small-order A/R).
//!   Mismatches are allow-listed under `VERIFY_STRICT_*`; `verify_strictness_table` prints them.
//! * ECDH: orlp, except off-curve peers and all-zero results -> `None` (intentional).
//! * storage/import: Rust rejects bad lengths and mismatched pub/prv blobs (also for 96-byte
//!   `import`); upstream ignores or trusts them (allow-listed).
//! * crypto: exact upstream.
//!
//! Run: `cargo test -p meshcore-conformance --test w1_conformance -- --nocapture`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Mutex;

use meshcore::consts::{MAX_ADVERT_DATA_SIZE, MAX_PATH_SIZE, MAX_TRANS_UNIT};
use meshcore::crypto::{encrypt_then_mac, hmac_sha256_into, mac_then_decrypt, sha256_into};
use meshcore::identity::{Identity, LocalIdentity};
use meshcore::packet::Packet;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Allow-list
// ---------------------------------------------------------------------------------------------

struct Allow {
    name: &'static str,
    reason: &'static str,
    /// `(case id, field)`; field `"*"` covers every field of the case.
    entries: &'static [(&'static str, &'static str)],
}

const HASH_ZC: &str = "ZEPHCORE_TRACE_HASH_1BYTE";
const OOB: &str = "n/a";

/// Named, deliberate divergences. See each `reason`.
const ALLOW: &[Allow] = &[
    Allow {
        name: HASH_ZC,
        reason: "Packet::packet_hash follows upstream (TRACE path_len hashed as LE u16, i.e. \
                 path_len || 0x00). ZephCore hashes path_len as 1 byte. Known divergence between \
                 the oracles; the Rust targets upstream (DESIGN §3.1).",
        entries: &[
            ("packet/hash/013-t9-pl00@zephcore", "hash"),
            ("packet/hash/014-t9-pl01@zephcore", "hash"),
            ("packet/hash/015-t9-pl05@zephcore", "hash"),
            ("packet/hash/016-t9-pl3f@zephcore", "hash"),
            ("packet/hash/017-t9-pl40@zephcore", "hash"),
            ("packet/hash/018-t9-pl41@zephcore", "hash"),
            ("packet/hash/019-t9-pl45@zephcore", "hash"),
            ("packet/hash/020-t9-pl80@zephcore", "hash"),
            ("packet/hash/021-t9-pl83@zephcore", "hash"),
            ("packet/hash/022-t9-pl95@zephcore", "hash"),
            ("packet/hash/023-t9-plc0@zephcore", "hash"),
            ("packet/hash/024-t9-plc1@zephcore", "hash"),
            ("packet/hash/025-t9-plff@zephcore", "hash"),
            ("packet/roundtrip/0054-r0-t9-h1x0-p1@zephcore", "hash"),
            ("packet/roundtrip/0055-r0-t9-h1x1-p17@zephcore", "hash"),
            ("packet/roundtrip/0056-r0-t9-h1x63-p184@zephcore", "hash"),
            ("packet/roundtrip/0057-r0-t9-h2x3-p33@zephcore", "hash"),
            ("packet/roundtrip/0058-r0-t9-h2x32-p120@zephcore", "hash"),
            ("packet/roundtrip/0059-r0-t9-h3x21-p100@zephcore", "hash"),
            ("packet/roundtrip/0150-r1-t9-h1x0-p1@zephcore", "hash"),
            ("packet/roundtrip/0151-r1-t9-h1x1-p17@zephcore", "hash"),
            ("packet/roundtrip/0152-r1-t9-h1x63-p184@zephcore", "hash"),
            ("packet/roundtrip/0153-r1-t9-h2x3-p33@zephcore", "hash"),
            ("packet/roundtrip/0154-r1-t9-h2x32-p120@zephcore", "hash"),
            ("packet/roundtrip/0155-r1-t9-h3x21-p100@zephcore", "hash"),
            ("packet/roundtrip/0246-r2-t9-h1x0-p1@zephcore", "hash"),
            ("packet/roundtrip/0247-r2-t9-h1x1-p17@zephcore", "hash"),
            ("packet/roundtrip/0248-r2-t9-h1x63-p184@zephcore", "hash"),
            ("packet/roundtrip/0249-r2-t9-h2x3-p33@zephcore", "hash"),
            ("packet/roundtrip/0250-r2-t9-h2x32-p120@zephcore", "hash"),
            ("packet/roundtrip/0251-r2-t9-h3x21-p100@zephcore", "hash"),
            ("packet/roundtrip/0342-r3-t9-h1x0-p1@zephcore", "hash"),
            ("packet/roundtrip/0343-r3-t9-h1x1-p17@zephcore", "hash"),
            ("packet/roundtrip/0344-r3-t9-h1x63-p184@zephcore", "hash"),
            ("packet/roundtrip/0345-r3-t9-h2x3-p33@zephcore", "hash"),
            ("packet/roundtrip/0346-r3-t9-h2x32-p120@zephcore", "hash"),
            ("packet/roundtrip/0347-r3-t9-h3x21-p100@zephcore", "hash"),
        ],
    },
    Allow {
        name: "ZEPHCORE_DERIVE_PUB_HIGH_BIT",
        reason: "Imported scalars with bit 255 set (or unclamped): Rust follows upstream orlp \
                 ge_scalarmult_base (top radix-16 digit dropped), so pub and signature differ from \
                 ZephCore/Monocypher. Rust targets upstream for keygen/sign/import.",
        entries: &[
            (
                "identity/sign/024-imported-unclamped-random-m1@zephcore",
                "pub",
            ),
            (
                "identity/sign/024-imported-unclamped-random-m1@zephcore",
                "sig",
            ),
            (
                "identity/sign/025-imported-unclamped-random-m2@zephcore",
                "pub",
            ),
            (
                "identity/sign/025-imported-unclamped-random-m2@zephcore",
                "sig",
            ),
            ("identity/sign/032-imported-scalar-ff-m1@zephcore", "pub"),
            ("identity/sign/032-imported-scalar-ff-m1@zephcore", "sig"),
            ("identity/sign/033-imported-scalar-ff-m2@zephcore", "pub"),
            ("identity/sign/033-imported-scalar-ff-m2@zephcore", "sig"),
            ("identity/import/09-prv-only-unclamped@zephcore", "pub"),
        ],
    },
    Allow {
        name: "ZEPHCORE_FROM_STORAGE_UPSTREAM_PUB",
        reason: "zc_storage_read of a 64-byte unclamped/high-bit scalar: LocalIdentity::from_storage \
                 derives pub with upstream orlp arithmetic (same as import), while ZephCore's \
                 readFromStorage derives it with Monocypher. Follows from the upstream keygen choice.",
        entries: &[("identity/zc_storage_read/3-prv-only-unclamped", "pub")],
    },
    Allow {
        name: "ECDH_OFF_CURVE_NONE",
        reason: "Intentional (DESIGN §4 ECDH row): LocalIdentity::shared_secret returns None for a \
                 peer key that does not decode to a curve point; orlp computes a twist-point value.",
        entries: &[
            ("identity/ecdh/018-seed-a-offcurve0", "secret"),
            ("identity/ecdh/019-seed-a-offcurve1", "secret"),
            ("identity/ecdh/020-seed-a-offcurve2", "secret"),
            ("identity/ecdh/022-seed-a-y2", "secret"),
            ("identity/ecdh/041-seed-b-offcurve0", "secret"),
            ("identity/ecdh/042-seed-b-offcurve1", "secret"),
            ("identity/ecdh/043-seed-b-offcurve2", "secret"),
            ("identity/ecdh/045-seed-b-y2", "secret"),
            ("identity/ecdh/064-unclamped-offcurve0", "secret"),
            ("identity/ecdh/065-unclamped-offcurve1", "secret"),
            ("identity/ecdh/066-unclamped-offcurve2", "secret"),
            ("identity/ecdh/068-unclamped-y2", "secret"),
            ("identity/ecdh/087-scalar-L-offcurve0", "secret"),
            ("identity/ecdh/088-scalar-L-offcurve1", "secret"),
            ("identity/ecdh/089-scalar-L-offcurve2", "secret"),
            ("identity/ecdh/091-scalar-L-y2", "secret"),
            // secret_is_zero is false upstream for these; Rust has no secret (None).
            ("identity/ecdh/018-seed-a-offcurve0", "secret_is_zero"),
            ("identity/ecdh/019-seed-a-offcurve1", "secret_is_zero"),
            ("identity/ecdh/020-seed-a-offcurve2", "secret_is_zero"),
            ("identity/ecdh/022-seed-a-y2", "secret_is_zero"),
            ("identity/ecdh/041-seed-b-offcurve0", "secret_is_zero"),
            ("identity/ecdh/042-seed-b-offcurve1", "secret_is_zero"),
            ("identity/ecdh/043-seed-b-offcurve2", "secret_is_zero"),
            ("identity/ecdh/045-seed-b-y2", "secret_is_zero"),
            ("identity/ecdh/064-unclamped-offcurve0", "secret_is_zero"),
            ("identity/ecdh/065-unclamped-offcurve1", "secret_is_zero"),
            ("identity/ecdh/066-unclamped-offcurve2", "secret_is_zero"),
            ("identity/ecdh/068-unclamped-y2", "secret_is_zero"),
            ("identity/ecdh/087-scalar-L-offcurve0", "secret_is_zero"),
            ("identity/ecdh/088-scalar-L-offcurve1", "secret_is_zero"),
            ("identity/ecdh/089-scalar-L-offcurve2", "secret_is_zero"),
            ("identity/ecdh/091-scalar-L-y2", "secret_is_zero"),
        ],
    },
    Allow {
        name: "STORAGE_LENGTH_STRICT",
        reason: "LocalIdentity::from_storage accepts only 64/96-byte blobs. Upstream \
                 readFrom(Stream&) reads the first 96 bytes of a longer stream and succeeds; the \
                 Rust slice API refuses a 97-byte blob (BadLength).",
        entries: &[
            ("identity/stream_read/5-len97", "ok"),
            ("identity/stream_read/5-len97", "pub"),
            ("identity/stream_read/5-len97", "prv"),
        ],
    },
    Allow {
        name: "STORAGE_ALL_OR_NOTHING",
        reason: "A failed LocalIdentity::from_storage leaves the caller's identity untouched \
                 (modelled as the all-zero start state). Upstream readFrom(Stream&) on a short \
                 stream returns false but has already overwritten pub/prv with the bytes it read.",
        entries: &[
            ("identity/stream_read/1-len31", "pub"),
            ("identity/stream_read/2-len32", "pub"),
            ("identity/stream_read/3-len95", "pub"),
            ("identity/stream_read/3-len95", "prv"),
        ],
    },
    Allow {
        name: "NOT_IMPLEMENTED_RECOVER_FROM_STORAGE",
        reason: "ZephCore LocalIdentity::recoverFromStorage has no Rust counterpart in meshcore \
                 (W1). Cases recorded as not implemented, not as passes.",
        entries: &[
            ("identity/zc_storage_recover/0-canonical-pub-prv", "*"),
            ("identity/zc_storage_recover/1-legacy-prv-pub", "*"),
            ("identity/zc_storage_recover/2-prv-only", "*"),
            ("identity/zc_storage_recover/3-prv-only-unclamped", "*"),
            ("identity/zc_storage_recover/4-pub-mismatch", "*"),
            ("identity/zc_storage_recover/5-junk96", "*"),
            ("identity/zc_storage_recover/6-len95", "*"),
            ("identity/zc_storage_recover/7-len97", "*"),
            ("identity/zc_storage_recover/8-empty", "*"),
        ],
    },
    Allow {
        name: "VERIFY_STRICT_S_GE_L",
        reason: "Decided (W1b, cryptographer + PM approved): Identity::verify uses ed25519-dalek \
                 verify_strict, which rejects S >= L. Upstream rweather accepts S + kL; ZephCore \
                 Monocypher rejects (Rust matches ZephCore on these).",
        entries: &[
            (
                "identity/verify/010-noncanonical-S-plus-1L@upstream",
                "valid",
            ),
            (
                "identity/verify/011-noncanonical-S-plus-2L@upstream",
                "valid",
            ),
            (
                "identity/verify/012-noncanonical-S-plus-3L@upstream",
                "valid",
            ),
            (
                "identity/verify/013-noncanonical-S-plus-4L@upstream",
                "valid",
            ),
            (
                "identity/verify/014-noncanonical-S-plus-7L@upstream",
                "valid",
            ),
            (
                "identity/verify/019-rfc8032-test1-S-plus-L@upstream",
                "valid",
            ),
        ],
    },
    Allow {
        name: "VERIFY_STRICT_SMALL_ORDER",
        reason: "Decided (W1b, approved): verify_strict rejects small-order (torsion) A or R. All \
                 entries have a small-order A (checked independently: [8]A = identity). Monocypher \
                 (cofactored) accepts many; rweather accepts some (incl. non-canonical encodings). \
                 Includes oracle signatures under A = identity (imported scalar 0 or L).",
        entries: &[
            ("identity/verify/020-A-identity-Ridentity-S0", "valid"),
            (
                "identity/verify/021-A-identity-Rorder2-S0@zephcore",
                "valid",
            ),
            ("identity/verify/022-A-identity-RequalsA-S0", "valid"),
            (
                "identity/verify/023-A-identity-Rnoncanon-identity-S0",
                "valid",
            ),
            (
                "identity/verify/024-A-identity-Ridentity-xsign-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/025-A-identity-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/026-A-identity-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/027-A-identity-xsign-RequalsA-S0@zephcore",
                "valid",
            ),
            ("identity/verify/028-A-order2-Ridentity-S0", "valid"),
            ("identity/verify/029-A-order2-Rorder2-S0", "valid"),
            ("identity/verify/030-A-order2-RequalsA-S0", "valid"),
            (
                "identity/verify/031-A-order2-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/032-A-order2-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/033-A-order2-xsign-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/034-A-order4-y0-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/035-A-order4-y0-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/036-A-order4-y0-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/037-A-order4-y0-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/038-A-order4-y0-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/039-A-order4-y0-xsign-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/040-A-order8-a-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/041-A-order8-a-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/042-A-order8-a-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/043-A-order8-a-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/044-A-order8-a-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/045-A-order8-a-xsign-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/046-A-order8-b-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/047-A-order8-b-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/048-A-order8-b-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/049-A-order8-b-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/050-A-order8-b-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            ("identity/verify/051-A-order8-b-xsign-RequalsA-S0", "valid"),
            (
                "identity/verify/052-A-noncanon-y-p-is-0-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/053-A-noncanon-y-p-is-0-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/054-A-noncanon-y-p-is-0-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/055-A-noncanon-y-p1-is-1-Ridentity-S0",
                "valid",
            ),
            (
                "identity/verify/056-A-noncanon-y-p1-is-1-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/057-A-noncanon-y-p1-is-1-RequalsA-S0",
                "valid",
            ),
            (
                "identity/verify/058-A-noncanon-y-p1-is-1-Rnoncanon-identity-S0",
                "valid",
            ),
            (
                "identity/verify/059-A-noncanon-y-p1-is-1-Ridentity-xsign-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/060-A-noncanon-y-p-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/061-A-noncanon-y-p-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/062-A-noncanon-y-p-xsign-RequalsA-S0",
                "valid",
            ),
            (
                "identity/verify/063-A-noncanon-y-p1-xsign-Ridentity-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/064-A-noncanon-y-p1-xsign-Rorder2-S0@zephcore",
                "valid",
            ),
            (
                "identity/verify/065-A-noncanon-y-p1-xsign-RequalsA-S0@zephcore",
                "valid",
            ),
            (
                "identity/sign/026-imported-scalar-L-m1",
                "sig_verifies_upstream",
            ),
            (
                "identity/sign/026-imported-scalar-L-m1",
                "sig_verifies_zephcore",
            ),
            (
                "identity/sign/027-imported-scalar-L-m2",
                "sig_verifies_upstream",
            ),
            (
                "identity/sign/027-imported-scalar-L-m2",
                "sig_verifies_zephcore",
            ),
            (
                "identity/sign/034-imported-scalar-0-m1",
                "sig_verifies_upstream",
            ),
            (
                "identity/sign/034-imported-scalar-0-m1",
                "sig_verifies_zephcore",
            ),
            (
                "identity/sign/035-imported-scalar-0-m2",
                "sig_verifies_upstream",
            ),
            (
                "identity/sign/035-imported-scalar-0-m2",
                "sig_verifies_zephcore",
            ),
        ],
    },
    Allow {
        name: "ECDH_ALL_ZERO_NONE",
        reason: "Decided (W1b, approved): LocalIdentity::shared_secret returns None when the X25519 \
                 result is all-zero (small-order / torsion peer, incl. non-canonical y = p, p + 1). \
                 orlp returns the all-zero secret. Every entry's vector has secret_is_zero = true.",
        entries: &[
            ("identity/ecdh/004-seed-a-special-identity", "secret"),
            (
                "identity/ecdh/004-seed-a-special-identity",
                "secret_is_zero",
            ),
            ("identity/ecdh/005-seed-a-special-identity-xsign", "secret"),
            (
                "identity/ecdh/005-seed-a-special-identity-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/006-seed-a-special-order2", "secret"),
            ("identity/ecdh/006-seed-a-special-order2", "secret_is_zero"),
            ("identity/ecdh/007-seed-a-special-order2-xsign", "secret"),
            (
                "identity/ecdh/007-seed-a-special-order2-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/008-seed-a-special-order4-y0", "secret"),
            (
                "identity/ecdh/008-seed-a-special-order4-y0",
                "secret_is_zero",
            ),
            ("identity/ecdh/009-seed-a-special-order4-y0-xsign", "secret"),
            (
                "identity/ecdh/009-seed-a-special-order4-y0-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/010-seed-a-special-order8-a", "secret"),
            (
                "identity/ecdh/010-seed-a-special-order8-a",
                "secret_is_zero",
            ),
            ("identity/ecdh/011-seed-a-special-order8-a-xsign", "secret"),
            (
                "identity/ecdh/011-seed-a-special-order8-a-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/012-seed-a-special-order8-b", "secret"),
            (
                "identity/ecdh/012-seed-a-special-order8-b",
                "secret_is_zero",
            ),
            ("identity/ecdh/013-seed-a-special-order8-b-xsign", "secret"),
            (
                "identity/ecdh/013-seed-a-special-order8-b-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/014-seed-a-special-noncanon-y-p-is-0",
                "secret",
            ),
            (
                "identity/ecdh/014-seed-a-special-noncanon-y-p-is-0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/015-seed-a-special-noncanon-y-p1-is-1",
                "secret",
            ),
            (
                "identity/ecdh/015-seed-a-special-noncanon-y-p1-is-1",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/016-seed-a-special-noncanon-y-p-xsign",
                "secret",
            ),
            (
                "identity/ecdh/016-seed-a-special-noncanon-y-p-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/017-seed-a-special-noncanon-y-p1-xsign",
                "secret",
            ),
            (
                "identity/ecdh/017-seed-a-special-noncanon-y-p1-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/027-seed-b-special-identity", "secret"),
            (
                "identity/ecdh/027-seed-b-special-identity",
                "secret_is_zero",
            ),
            ("identity/ecdh/028-seed-b-special-identity-xsign", "secret"),
            (
                "identity/ecdh/028-seed-b-special-identity-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/029-seed-b-special-order2", "secret"),
            ("identity/ecdh/029-seed-b-special-order2", "secret_is_zero"),
            ("identity/ecdh/030-seed-b-special-order2-xsign", "secret"),
            (
                "identity/ecdh/030-seed-b-special-order2-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/031-seed-b-special-order4-y0", "secret"),
            (
                "identity/ecdh/031-seed-b-special-order4-y0",
                "secret_is_zero",
            ),
            ("identity/ecdh/032-seed-b-special-order4-y0-xsign", "secret"),
            (
                "identity/ecdh/032-seed-b-special-order4-y0-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/033-seed-b-special-order8-a", "secret"),
            (
                "identity/ecdh/033-seed-b-special-order8-a",
                "secret_is_zero",
            ),
            ("identity/ecdh/034-seed-b-special-order8-a-xsign", "secret"),
            (
                "identity/ecdh/034-seed-b-special-order8-a-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/035-seed-b-special-order8-b", "secret"),
            (
                "identity/ecdh/035-seed-b-special-order8-b",
                "secret_is_zero",
            ),
            ("identity/ecdh/036-seed-b-special-order8-b-xsign", "secret"),
            (
                "identity/ecdh/036-seed-b-special-order8-b-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/037-seed-b-special-noncanon-y-p-is-0",
                "secret",
            ),
            (
                "identity/ecdh/037-seed-b-special-noncanon-y-p-is-0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/038-seed-b-special-noncanon-y-p1-is-1",
                "secret",
            ),
            (
                "identity/ecdh/038-seed-b-special-noncanon-y-p1-is-1",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/039-seed-b-special-noncanon-y-p-xsign",
                "secret",
            ),
            (
                "identity/ecdh/039-seed-b-special-noncanon-y-p-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/040-seed-b-special-noncanon-y-p1-xsign",
                "secret",
            ),
            (
                "identity/ecdh/040-seed-b-special-noncanon-y-p1-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/050-unclamped-special-identity", "secret"),
            (
                "identity/ecdh/050-unclamped-special-identity",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/051-unclamped-special-identity-xsign",
                "secret",
            ),
            (
                "identity/ecdh/051-unclamped-special-identity-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/052-unclamped-special-order2", "secret"),
            (
                "identity/ecdh/052-unclamped-special-order2",
                "secret_is_zero",
            ),
            ("identity/ecdh/053-unclamped-special-order2-xsign", "secret"),
            (
                "identity/ecdh/053-unclamped-special-order2-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/054-unclamped-special-order4-y0", "secret"),
            (
                "identity/ecdh/054-unclamped-special-order4-y0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/055-unclamped-special-order4-y0-xsign",
                "secret",
            ),
            (
                "identity/ecdh/055-unclamped-special-order4-y0-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/056-unclamped-special-order8-a", "secret"),
            (
                "identity/ecdh/056-unclamped-special-order8-a",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/057-unclamped-special-order8-a-xsign",
                "secret",
            ),
            (
                "identity/ecdh/057-unclamped-special-order8-a-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/058-unclamped-special-order8-b", "secret"),
            (
                "identity/ecdh/058-unclamped-special-order8-b",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/059-unclamped-special-order8-b-xsign",
                "secret",
            ),
            (
                "identity/ecdh/059-unclamped-special-order8-b-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/060-unclamped-special-noncanon-y-p-is-0",
                "secret",
            ),
            (
                "identity/ecdh/060-unclamped-special-noncanon-y-p-is-0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/061-unclamped-special-noncanon-y-p1-is-1",
                "secret",
            ),
            (
                "identity/ecdh/061-unclamped-special-noncanon-y-p1-is-1",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/062-unclamped-special-noncanon-y-p-xsign",
                "secret",
            ),
            (
                "identity/ecdh/062-unclamped-special-noncanon-y-p-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/063-unclamped-special-noncanon-y-p1-xsign",
                "secret",
            ),
            (
                "identity/ecdh/063-unclamped-special-noncanon-y-p1-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/073-scalar-L-special-identity", "secret"),
            (
                "identity/ecdh/073-scalar-L-special-identity",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/074-scalar-L-special-identity-xsign",
                "secret",
            ),
            (
                "identity/ecdh/074-scalar-L-special-identity-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/075-scalar-L-special-order2", "secret"),
            (
                "identity/ecdh/075-scalar-L-special-order2",
                "secret_is_zero",
            ),
            ("identity/ecdh/076-scalar-L-special-order2-xsign", "secret"),
            (
                "identity/ecdh/076-scalar-L-special-order2-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/077-scalar-L-special-order4-y0", "secret"),
            (
                "identity/ecdh/077-scalar-L-special-order4-y0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/078-scalar-L-special-order4-y0-xsign",
                "secret",
            ),
            (
                "identity/ecdh/078-scalar-L-special-order4-y0-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/079-scalar-L-special-order8-a", "secret"),
            (
                "identity/ecdh/079-scalar-L-special-order8-a",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/080-scalar-L-special-order8-a-xsign",
                "secret",
            ),
            (
                "identity/ecdh/080-scalar-L-special-order8-a-xsign",
                "secret_is_zero",
            ),
            ("identity/ecdh/081-scalar-L-special-order8-b", "secret"),
            (
                "identity/ecdh/081-scalar-L-special-order8-b",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/082-scalar-L-special-order8-b-xsign",
                "secret",
            ),
            (
                "identity/ecdh/082-scalar-L-special-order8-b-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/083-scalar-L-special-noncanon-y-p-is-0",
                "secret",
            ),
            (
                "identity/ecdh/083-scalar-L-special-noncanon-y-p-is-0",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/084-scalar-L-special-noncanon-y-p1-is-1",
                "secret",
            ),
            (
                "identity/ecdh/084-scalar-L-special-noncanon-y-p1-is-1",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/085-scalar-L-special-noncanon-y-p-xsign",
                "secret",
            ),
            (
                "identity/ecdh/085-scalar-L-special-noncanon-y-p-xsign",
                "secret_is_zero",
            ),
            (
                "identity/ecdh/086-scalar-L-special-noncanon-y-p1-xsign",
                "secret",
            ),
            (
                "identity/ecdh/086-scalar-L-special-noncanon-y-p1-xsign",
                "secret_is_zero",
            ),
        ],
    },
    Allow {
        name: "IMPORT96_KEY_MISMATCH",
        reason: "Decided (W1b, approved): 96-byte LocalIdentity::import refuses (KeyMismatch) a blob \
                 whose pub is not the one derived from prv. Upstream readFrom(src, 96) trusts the \
                 given pub (including a swapped pub||prv blob).",
        entries: &[
            ("identity/import/07-prv-pub-96-mismatched-pub", "applied"),
            ("identity/import/07-prv-pub-96-mismatched-pub", "pub"),
            ("identity/import/07-prv-pub-96-mismatched-pub", "prv"),
            ("identity/import/10-pub-prv-96-swapped", "applied"),
            ("identity/import/10-pub-prv-96-swapped", "pub"),
            ("identity/import/10-pub-prv-96-swapped", "prv"),
        ],
    },
];

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Report {
    suite: String,
    cases: usize,
    passed: usize,
    /// reason name -> case ids
    allowed: BTreeMap<&'static str, Vec<String>>,
    failures: Vec<String>,
}

/// `(id, field)` pairs that diverged and were allowed, across all suites (for the stale check).
static ALLOW_HITS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

struct Case<'a> {
    id: &'a str,
    fn_name: &'a str,
    input: &'a Value,
    allowed: Vec<&'static str>,
    failed: Vec<String>,
}

impl Case<'_> {
    fn check(&mut self, field: &str, expected: impl ToString, actual: impl ToString) {
        let (e, a) = (expected.to_string(), actual.to_string());
        if e == a {
            return;
        }
        if let Some(name) = allowed(self.id, field) {
            ALLOW_HITS
                .lock()
                .unwrap()
                .push((self.id.to_string(), field.to_string()));
            if !self.allowed.contains(&name) {
                self.allowed.push(name);
            }
            return;
        }
        self.failed.push(format!(
            "FAIL {id} [{f}] field `{field}`\n    input:    {inp}\n    expected: {e}\n    actual:   {a}",
            id = self.id,
            f = self.fn_name,
            inp = short(&self.input.to_string()),
        ));
    }
}

fn allowed(id: &str, field: &str) -> Option<&'static str> {
    ALLOW.iter().find_map(|a| {
        a.entries
            .iter()
            .any(|(i, f)| *i == id && (*f == field || *f == "*"))
            .then_some(a.name)
    })
}

fn short(s: &str) -> String {
    if s.len() > 400 {
        format!("{}... ({} chars)", &s[..400], s.len())
    } else {
        s.to_string()
    }
}

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hx(v: &Value) -> Vec<u8> {
    unhex(
        v.as_str()
            .unwrap_or_else(|| panic!("not a hex string: {v}")),
    )
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hx(v)
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("want {N} bytes, got {}", b.len()))
}

/// Runs every case of `suite` through `run`, which returns the meshcore function exercised.
fn run_suite(suite: &str, run: impl Fn(&str, &mut Case, &Value) -> bool) -> Report {
    let doc = load(&format!("{suite}.json"));
    let mut rep = Report {
        suite: suite.to_string(),
        ..Default::default()
    };
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let kind = c["kind"].as_str().unwrap();
        let mut case = Case {
            id,
            fn_name: "",
            input: &c["input"],
            allowed: Vec::new(),
            failed: Vec::new(),
        };
        rep.cases += 1;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let known = run(kind, &mut case, c);
            (
                known,
                case.allowed.clone(),
                case.failed.clone(),
                case.fn_name,
            )
        }));
        let (known, allowed, failed) = match outcome {
            Ok((known, a, f, _)) => (known, a, f),
            Err(e) => {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                (
                    true,
                    vec![],
                    vec![format!(
                        "FAIL {id}: PANIC {msg}\n    input: {}",
                        short(&c["input"].to_string())
                    )],
                )
            }
        };
        if !known {
            rep.failures
                .push(format!("FAIL {id}: kind `{kind}` not exercised"));
        } else if !failed.is_empty() {
            rep.failures.extend(failed);
        } else if !allowed.is_empty() {
            for a in allowed {
                rep.allowed.entry(a).or_default().push(id.to_string());
            }
        } else {
            rep.passed += 1;
        }
    }
    rep
}

fn finish(rep: Report) {
    let n_allowed: HashSet<&String> = rep.allowed.values().flatten().collect();
    println!(
        "== {}: cases {}, passed {}, allow-listed {}, FAILED {}",
        rep.suite,
        rep.cases,
        rep.passed,
        n_allowed.len(),
        rep.failures.len()
    );
    for (name, ids) in &rep.allowed {
        let reason = ALLOW
            .iter()
            .find(|a| a.name == *name)
            .map_or("", |a| a.reason);
        println!("   allow-listed [{name}]: {} cases. {reason}", ids.len());
    }
    for f in &rep.failures {
        println!("{f}");
    }
    assert!(
        rep.failures.is_empty(),
        "{}: {} failures",
        rep.suite,
        rep.failures.len()
    );
}

// ---------------------------------------------------------------------------------------------
// packet.json
// ---------------------------------------------------------------------------------------------

fn packet_from_input(i: &Value) -> Packet {
    let mut p = Packet::new();
    p.header = i["header"].as_u64().unwrap() as u8;
    if let Some(tc) = i["transport_codes"].as_array() {
        p.transport_codes = [
            tc[0].as_u64().unwrap() as u16,
            tc[1].as_u64().unwrap() as u16,
        ];
    }
    p.path_len = i["path_len"].as_u64().unwrap() as u8;
    let path = hx(&i["path"]);
    assert!(path.len() <= MAX_PATH_SIZE);
    p.path[..path.len()].copy_from_slice(&path);
    let payload = hx(&i["payload"]);
    p.payload_len = u8::try_from(payload.len()).unwrap();
    p.payload[..payload.len()].copy_from_slice(&payload);
    p
}

/// `{"result":"accept","packet":{...}}` / `{"result":"reject"}` for a Rust parse of `wire`.
fn parse_json(wire: &[u8]) -> Value {
    let mut p = Packet::new();
    match p.read_from(wire) {
        Ok(()) => json!({
            "result": "accept",
            "packet": {
                "header": p.header,
                "path_len": p.path_len,
                "transport_codes": [p.transport_codes[0], p.transport_codes[1]],
                "path": hex(&p.path[..p.path_byte_len()]),
                "payload": hex(&p.payload[..usize::from(p.payload_len)]),
            }
        }),
        Err(_) => json!({"result": "reject"}),
    }
}

fn run_packet(kind: &str, c: &mut Case, v: &Value) -> bool {
    let (i, e) = (&v["input"], &v["expect"]);
    match kind {
        "roundtrip" | "write" => {
            c.fn_name = "Packet::write_to / raw_len / packet_hash / read_from";
            let p = packet_from_input(i);
            let mut buf = [0u8; MAX_TRANS_UNIT];
            let n = p.write_to(&mut buf);
            c.check("wire", e["wire"].as_str().unwrap(), hex(&buf[..n]));
            c.check("raw_len", &e["raw_len"], p.raw_len());
            if let Some(h) = e.get("hash") {
                c.check("hash", h.as_str().unwrap(), hex(&p.packet_hash()));
            }
            if let Some(rb) = e.get("read_back") {
                // Parse the *expected* wire so a write difference cannot mask a parse difference.
                c.check("read_back", rb, parse_json(&hx(&e["wire"])));
            }
        }
        "hash" => {
            c.fn_name = "Packet::packet_hash";
            let p = packet_from_input(i);
            c.check("hash", e["hash"].as_str().unwrap(), hex(&p.packet_hash()));
        }
        "path_len_valid" => {
            c.fn_name = "Packet::is_valid_path_len";
            let want = e["valid"].as_array().unwrap();
            assert_eq!(want.len(), 256);
            for (pl, w) in want.iter().enumerate() {
                c.check(
                    &format!("valid[{pl}]"),
                    w,
                    Packet::is_valid_path_len(pl as u8),
                );
            }
        }
        "parse" => {
            c.fn_name = "Packet::read_from";
            let got = parse_json(&hx(&i["wire"]));
            if e["result"] == "oob_read" {
                // Upstream read past the end: no defined value. Rust must not panic and must reject.
                c.check(
                    "result",
                    format!("reject ({OOB}: upstream oob_read)"),
                    format!(
                        "{} ({OOB}: upstream oob_read)",
                        got["result"].as_str().unwrap()
                    ),
                );
            } else {
                c.check("result", &e["result"], &got["result"]);
                if e["result"] == "accept" {
                    c.check("packet", &e["packet"], &got["packet"]);
                }
            }
        }
        _ => return false,
    }
    true
}

#[test]
fn packet_vectors() {
    finish(run_suite("packet", run_packet));
}

// ---------------------------------------------------------------------------------------------
// identity.json
// ---------------------------------------------------------------------------------------------

fn prv_of(id: &LocalIdentity) -> String {
    hex(&id.export()[..64])
}

fn import64(v: &Value) -> LocalIdentity {
    LocalIdentity::import(&hx(v)).expect("64-byte import")
}

fn import96(prv: &Value, pub_key: &Value) -> LocalIdentity {
    let mut b = hx(prv);
    b.extend(hx(pub_key));
    LocalIdentity::import(&b).expect("96-byte import")
}

fn verify(pub_key: &Value, sig: &Value, msg: &[u8]) -> bool {
    Identity::new(arr(pub_key)).verify(&arr(sig), msg)
}

/// Compares a loader's outcome with `{ok|applied, pub?, prv?}`. On failure Rust leaves the caller's
/// identity untouched, modelled as the all-zero start state the oracle uses.
fn check_load<E>(c: &mut Case, e: &Value, ok_field: &str, got: Result<LocalIdentity, E>) {
    let (ok, pub_key, prv) = match &got {
        Ok(id) => (true, hex(&id.identity().pub_key), prv_of(id)),
        Err(_) => (false, "00".repeat(32), "00".repeat(64)),
    };
    c.check(ok_field, &e[ok_field], ok);
    if let Some(p) = e.get("pub") {
        c.check("pub", p.as_str().unwrap(), pub_key);
    }
    if let Some(p) = e.get("prv") {
        c.check("prv", p.as_str().unwrap(), prv);
    }
}

fn bounded(bytes: &[u8], max_len: u64, partial: Option<usize>) -> String {
    // Emulates writeTo(buf, max_len): full blob if it fits, else `partial` prefix if that fits.
    let max = max_len as usize;
    if max >= bytes.len() {
        hex(bytes)
    } else if let Some(n) = partial.filter(|n| max >= *n) {
        hex(&bytes[..n])
    } else {
        String::new()
    }
}

fn run_identity(kind: &str, c: &mut Case, v: &Value) -> bool {
    let (i, e) = (&v["input"], &v["expect"]);
    match kind {
        "keypair" => {
            c.fn_name = "LocalIdentity::from_seed";
            let id = LocalIdentity::from_seed(&arr(&i["seed"]));
            c.check(
                "pub",
                e["pub"].as_str().unwrap(),
                hex(&id.identity().pub_key),
            );
            c.check("prv", e["prv"].as_str().unwrap(), prv_of(&id));
        }
        "sign" => {
            c.fn_name = "LocalIdentity::import(64) / sign; Identity::verify";
            let id = import64(&i["prv"]);
            let msg = hx(&i["msg"]);
            c.check(
                "pub",
                e["pub"].as_str().unwrap(),
                hex(&id.identity().pub_key),
            );
            c.check("sig", e["sig"].as_str().unwrap(), hex(&id.sign(&msg)));
            // Verify the oracle's own signature: these are verify-policy observations.
            let ok = verify(&e["pub"], &e["sig"], &msg);
            c.check("sig_verifies_upstream", &e["sig_verifies_upstream"], ok);
            c.check("sig_verifies_zephcore", &e["sig_verifies_zephcore"], ok);
        }
        "verify" => {
            c.fn_name = "Identity::verify";
            let ok = verify(&i["pub"], &i["sig"], &hx(&i["msg"]));
            c.check("valid", &e["valid"], ok);
        }
        "ecdh" => {
            c.fn_name = "LocalIdentity::import(64) / shared_secret";
            let id = import64(&i["prv"]);
            let got = id.shared_secret(&arr(&i["peer"]));
            let (s, z) = match &got {
                Some(s) => (hex(s.as_bytes()), (s.as_bytes() == &[0u8; 32]).to_string()),
                None => ("None".to_string(), "None".to_string()),
            };
            c.check("secret", e["secret"].as_str().unwrap(), s);
            c.check("secret_is_zero", &e["secret_is_zero"], z);
        }
        "ecdh_symmetric" => {
            c.fn_name = "LocalIdentity::import(96) / shared_secret";
            let a = import96(&i["prv_a"], &i["pub_a"]);
            let b = import96(&i["prv_b"], &i["pub_b"]);
            let ab = a
                .shared_secret(&arr(&i["pub_b"]))
                .map(|s| hex(s.as_bytes()));
            let ba = b
                .shared_secret(&arr(&i["pub_a"]))
                .map(|s| hex(s.as_bytes()));
            c.check(
                "secret",
                e["secret"].as_str().unwrap(),
                ab.clone().unwrap_or_else(|| "None".into()),
            );
            c.check("symmetric", &e["symmetric"], ab.is_some() && ab == ba);
        }
        "validate_prv" => {
            c.fn_name = "LocalIdentity::validate_private_key";
            let ok = LocalIdentity::validate_private_key(&arr(&i["prv"]));
            c.check("valid", &e["valid"], ok);
        }
        "export" => {
            c.fn_name = "LocalIdentity::export (max_len emulated in harness)";
            let id = import96(&i["prv"], &i["pub"]);
            let got = bounded(&id.export()[..], i["max_len"].as_u64().unwrap(), Some(64));
            c.check("bytes", e["bytes"].as_str().unwrap(), got);
        }
        "import" => {
            c.fn_name = "LocalIdentity::import";
            check_load(c, e, "applied", LocalIdentity::import(&hx(&i["src"])));
        }
        "stream_write" => {
            c.fn_name = "LocalIdentity::to_storage";
            let id = import96(&i["prv"], &i["pub"]);
            c.check(
                "bytes",
                e["bytes"].as_str().unwrap(),
                hex(&id.to_storage()[..]),
            );
        }
        "stream_read" | "zc_storage_read" => {
            c.fn_name = "LocalIdentity::from_storage";
            check_load(c, e, "ok", LocalIdentity::from_storage(&hx(&i["src"])));
        }
        "zc_storage_write" => {
            c.fn_name = "LocalIdentity::to_storage (max_len emulated in harness)";
            let id = import96(&i["prv"], &i["pub"]);
            let got = bounded(&id.to_storage()[..], i["max_len"].as_u64().unwrap(), None);
            c.check("bytes", e["bytes"].as_str().unwrap(), got);
        }
        "zc_storage_recover" => {
            c.fn_name = "(none: recoverFromStorage not implemented)";
            c.check("*", e, "<not implemented>");
        }
        "advert" => {
            c.fn_name = "LocalIdentity::sign / Identity::verify (advert message built in harness)";
            let id = import96(&i["prv"], &i["pub"]);
            let ts = i["timestamp"].as_u64().unwrap() as u32;
            let app = hx(&i["app_data"]);
            let mut msg = id.identity().pub_key.to_vec();
            msg.extend(ts.to_le_bytes());
            msg.extend(&app);
            c.check("message", e["message"].as_str().unwrap(), hex(&msg));
            let sig = id.sign(&msg);
            c.check("sig", e["sig"].as_str().unwrap(), hex(&sig));
            let mut payload = id.identity().pub_key.to_vec();
            payload.extend(ts.to_le_bytes());
            payload.extend(sig);
            payload.extend(&app);
            c.check("payload", e["payload"].as_str().unwrap(), hex(&payload));
            c.check("verifies", &e["verifies"], id.identity().verify(&sig, &msg));
        }
        "advert_recv" => {
            c.fn_name = "LocalIdentity::sign / Identity::verify (advert receive built in harness)";
            let id = import96(&i["prv"], &i["pub"]);
            let ts = i["timestamp"].as_u64().unwrap() as u32;
            let app = hx(&i["app_data"]);
            let signed = i["signed_app_len"].as_u64().unwrap() as usize;
            let mut msg = id.identity().pub_key.to_vec();
            msg.extend(ts.to_le_bytes());
            msg.extend(&app[..signed]);
            let sig = id.sign(&msg);
            let mut payload = id.identity().pub_key.to_vec();
            payload.extend(ts.to_le_bytes());
            payload.extend(sig);
            payload.extend(&app);
            c.check("payload", e["payload"].as_str().unwrap(), hex(&payload));
            // Receiver side, from the *expected* payload.
            let rx = hx(&e["payload"]);
            let (rx_pub, rx_ts, rx_sig, rx_app) =
                (&rx[..32], &rx[32..36], &rx[36..100], &rx[100..]);
            let n = rx_app.len().min(MAX_ADVERT_DATA_SIZE);
            c.check("app_data_len_verified", &e["app_data_len_verified"], n);
            let mut m = rx_pub.to_vec();
            m.extend(rx_ts);
            m.extend(&rx_app[..n]);
            let ok =
                Identity::new(rx_pub.try_into().unwrap()).verify(rx_sig.try_into().unwrap(), &m);
            c.check("valid", &e["valid"], ok);
        }
        _ => return false,
    }
    true
}

#[test]
fn identity_vectors() {
    finish(run_suite("identity", run_identity));
}

/// Prints every verify verdict where Rust differs from upstream (rweather) or ZephCore (Monocypher).
#[test]
fn verify_strictness_table() {
    let doc = load("identity.json");
    // row key -> (rust, upstream, zephcore)
    let mut rows: BTreeMap<String, (bool, Option<bool>, Option<bool>)> = BTreeMap::new();
    for c in doc["cases"].as_array().unwrap() {
        let (i, e) = (&c["input"], &c["expect"]);
        let id = c["id"].as_str().unwrap();
        let oracle = c["oracle"].as_str().unwrap();
        match c["kind"].as_str().unwrap() {
            "verify" => {
                let key = c
                    .get("group")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string();
                let r = verify(&i["pub"], &i["sig"], &hx(&i["msg"]));
                let row = rows.entry(key).or_insert((r, None, None));
                let v = e["valid"].as_bool();
                match oracle {
                    "upstream" => row.1 = v,
                    "zephcore" => row.2 = v,
                    _ => (row.1, row.2) = (v, v),
                }
            }
            "sign" => {
                // Each oracle's own signature, verified by both oracles and by Rust.
                let r = verify(&e["pub"], &e["sig"], &hx(&i["msg"]));
                rows.insert(
                    format!("{id} (oracle sig)"),
                    (
                        r,
                        e["sig_verifies_upstream"].as_bool(),
                        e["sig_verifies_zephcore"].as_bool(),
                    ),
                );
            }
            _ => {}
        }
    }
    let fmt = |b: Option<bool>| match b {
        Some(true) => "accept",
        Some(false) => "reject",
        None => "-",
    };
    let mut n = 0;
    println!("verify verdicts where Rust != upstream or != zephcore:");
    println!("| case | rust | upstream | zephcore |");
    for (k, (r, u, z)) in &rows {
        if Some(*r) != *u || Some(*r) != *z {
            n += 1;
            println!("| {k} | {} | {} | {} |", fmt(Some(*r)), fmt(*u), fmt(*z));
        }
    }
    println!(
        "{n} of {} verify rows differ from at least one oracle",
        rows.len()
    );
}

// ---------------------------------------------------------------------------------------------
// crypto.json
// ---------------------------------------------------------------------------------------------

fn decrypt(secret: &[u8; 32], wire: &[u8]) -> (String, usize) {
    let mut out = vec![0u8; wire.len()];
    match mac_then_decrypt(secret, &mut out, wire) {
        Some(n) => (hex(&out[..n]), n),
        None => (String::new(), 0),
    }
}

fn run_crypto(kind: &str, c: &mut Case, v: &Value) -> bool {
    let (i, e) = (&v["input"], &v["expect"]);
    match kind {
        "sha256" => {
            c.fn_name = "crypto::sha256_into";
            let msg = hx(&i["msg"]);
            for (field, n) in [("sha256", 32), ("trunc4", 4), ("trunc8", 8)] {
                let mut out = vec![0u8; n];
                sha256_into(&mut out, &[&msg]);
                c.check(field, e[field].as_str().unwrap(), hex(&out));
            }
        }
        "sha256_2frag" => {
            c.fn_name = "crypto::sha256_into (2 parts)";
            let (a, b) = (hx(&i["a"]), hx(&i["b"]));
            for (field, n) in [("sha256", 32), ("trunc4", 4)] {
                let mut out = vec![0u8; n];
                sha256_into(&mut out, &[&a, &b]);
                c.check(field, e[field].as_str().unwrap(), hex(&out));
            }
        }
        "hmac_sha256" => {
            c.fn_name = "crypto::hmac_sha256_into";
            let (key, data) = (hx(&i["key"]), hx(&i["data"]));
            for (field, n) in [("hmac", 32), ("mac2", 2)] {
                let mut out = vec![0u8; n];
                hmac_sha256_into(&mut out, &key, &[&data]);
                c.check(field, e[field].as_str().unwrap(), hex(&out));
            }
        }
        "aes128_ecb" => {
            // No public raw-AES API: one block through encrypt_then_mac / mac_then_decrypt.
            c.fn_name = "crypto::encrypt_then_mac / mac_then_decrypt (single block)";
            let secret: [u8; 32] = arr(&i["secret"]);
            let pt = hx(&i["plaintext"]);
            let mut out = [0u8; 2 + 16];
            let n = encrypt_then_mac(&secret, &mut out, &pt);
            c.check(
                "ciphertext",
                e["ciphertext"].as_str().unwrap(),
                hex(&out[2..n]),
            );
            c.check(
                "decrypted",
                e["decrypted"].as_str().unwrap(),
                decrypt(&secret, &out[..n]).0,
            );
        }
        "encrypt_then_mac" => {
            c.fn_name = "crypto::encrypt_then_mac / mac_then_decrypt";
            let secret: [u8; 32] = arr(&i["secret"]);
            let pt = hx(&i["plaintext"]);
            let mut out = [0u8; 2 + 256];
            let n = encrypt_then_mac(&secret, &mut out, &pt);
            c.check("wire", e["wire"].as_str().unwrap(), hex(&out[..n]));
            c.check("wire_len", &e["wire_len"], n);
            let (d, dn) = decrypt(&secret, &hx(&e["wire"]));
            c.check("decrypted", e["decrypted"].as_str().unwrap(), d);
            c.check("decrypted_len", &e["decrypted_len"], dn);
        }
        "mac_then_decrypt" => {
            c.fn_name = "crypto::mac_then_decrypt";
            let secret: [u8; 32] = arr(&i["secret"]);
            let (d, dn) = decrypt(&secret, &hx(&i["wire"]));
            c.check("decrypted", e["decrypted"].as_str().unwrap(), d);
            c.check("decrypted_len", &e["decrypted_len"], dn);
        }
        _ => return false,
    }
    true
}

#[test]
fn crypto_vectors() {
    finish(run_suite("crypto", run_crypto));
}

/// Every allow-list entry must still diverge; a fixed divergence must be removed from the list.
#[test]
fn allow_list_has_no_stale_entries() {
    // Run the suites here too so this test does not depend on test ordering.
    for (s, f) in [
        ("packet", run_packet as fn(&str, &mut Case, &Value) -> bool),
        ("identity", run_identity),
        ("crypto", run_crypto),
    ] {
        let _ = run_suite(s, f);
    }
    let hits: HashSet<(String, String)> = ALLOW_HITS.lock().unwrap().iter().cloned().collect();
    let mut stale = Vec::new();
    for a in ALLOW {
        for (id, field) in a.entries {
            let hit = hits
                .iter()
                .any(|(i, f)| i == id && (f == field || *field == "*"));
            if !hit {
                stale.push(format!("[{}] {id} `{field}`", a.name));
            }
        }
    }
    assert!(
        stale.is_empty(),
        "stale allow-list entries:\n{}",
        stale.join("\n")
    );
}

/// The vector data must support each allow-list reason, so an entry cannot hide an unrelated diff.
#[test]
fn allow_list_rationales_hold() {
    let doc = load("identity.json");
    let cases: HashMap<&str, &Value> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let entries = |name: &str| {
        ALLOW
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("no allow-list {name}"))
            .entries
    };
    for (id, _) in entries("ECDH_ALL_ZERO_NONE") {
        assert_eq!(cases[id]["expect"]["secret_is_zero"], true, "{id}");
    }
    for (id, _) in entries("ECDH_OFF_CURVE_NONE") {
        let c = cases[id];
        assert_eq!(c["input"]["peer_decodes_orlp"], false, "{id}");
        assert_eq!(c["expect"]["secret_is_zero"], false, "{id}");
    }
    for (id, _) in entries("IMPORT96_KEY_MISMATCH") {
        let src = hx(&cases[id]["input"]["src"]);
        assert_eq!(src.len(), 96, "{id}");
        let derived = LocalIdentity::import(&src[..64]).unwrap();
        assert_ne!(derived.identity().pub_key[..], src[64..], "{id}");
    }
    for (id, _) in entries("VERIFY_STRICT_S_GE_L") {
        // S (little-endian, sig[32..64]) >= L = 2^252 + 27742317777372353535851937790883648493.
        let s = &hx(&cases[id]["input"]["sig"])[32..];
        let l = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        assert!(s.iter().rev().cmp(l.iter().rev()).is_ge(), "{id}");
    }
}
