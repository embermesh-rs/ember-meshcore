//! Randomized differential test (cryptographer request): Rust `LocalIdentity` public-key
//! derivation and signing versus compiled upstream orlp ed25519 (via the oracle C ABI), for
//! imported 64-byte expanded keys with arbitrary scalars, including scalars >= L and >= 2^255.
//!
//! Needs the C++ oracle: `cargo test -p meshcore-conformance --features oracle --test sign_differential`.
//! Deterministic: fixed seed, no OS randomness, no real keys.
#![cfg(feature = "oracle")]

use meshcore::identity::LocalIdentity;
use meshcore_conformance::ffi::Oracle;

const SEED: u64 = 0x4d43_5831_5349_474e; // "MCX1SIGN"
const ITERATIONS: usize = 4096;

/// SplitMix64: small, fixed, reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }
}

/// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn add_small(a: &[u8; 32], k: u64) -> [u8; 32] {
    let mut out = *a;
    // Little-endian add of a 64-bit value; the carry out of byte 31 is dropped (never reached here).
    let mut carry = u128::from(k);
    for b in out.iter_mut() {
        let s = u128::from(*b) + (carry & 0xff);
        *b = s as u8;
        carry = (carry >> 8) + (s >> 8);
    }
    out
}

/// Scalar for iteration `i`: cycles through classes so every class gets ~ITERATIONS/8 keys.
fn scalar(i: usize, rng: &mut Rng) -> ([u8; 32], &'static str) {
    let mut s = [0u8; 32];
    rng.fill(&mut s);
    match i % 8 {
        0 => (s, "random-256"),
        1 => {
            s[31] |= 0x80;
            (s, "bit255-set")
        }
        2 => {
            s[0] &= 248;
            s[31] &= 63;
            s[31] |= 64;
            (s, "clamped")
        }
        3 => {
            // In [L, 2^253): L plus a random 64-bit offset (top bits clear).
            (add_small(&L, rng.next()), "L-plus-small")
        }
        4 => {
            s[31] &= 0x7f;
            (s, "below-2^255")
        }
        5 => {
            // Top byte 0x80..=0xff with the high nibble >= 9 exercises orlp's dropped-digit quirk.
            s[31] = 0x90 | (s[31] & 0x6f);
            (s, "top-nibble-9-plus")
        }
        6 => {
            let specials: [[u8; 32]; 8] = [
                [0; 32],
                {
                    let mut o = [0; 32];
                    o[0] = 1;
                    o
                },
                L,
                add_small(&L, 1),
                {
                    let mut o = [0xff; 32];
                    o[31] = 0x7f;
                    o
                },
                [0xff; 32],
                {
                    let mut o = [0; 32];
                    o[31] = 0x80;
                    o
                },
                {
                    let mut o = [0; 32];
                    o[31] = 0x10;
                    o
                },
            ];
            (specials[(i / 8) % specials.len()], "special")
        }
        _ => {
            s[31] = 0xff;
            (s, "top-byte-ff")
        }
    }
}

#[test]
fn rust_sign_matches_upstream_orlp_for_random_imported_keys() {
    let mut rng = Rng(SEED);
    let mut failures = Vec::new();
    let mut classes = std::collections::BTreeMap::<&str, usize>::new();
    for i in 0..ITERATIONS {
        let (a, class) = scalar(i, &mut rng);
        *classes.entry(class).or_default() += 1;
        let mut prv = [0u8; 64];
        prv[..32].copy_from_slice(&a);
        rng.fill(&mut prv[32..]);
        let mut msg = vec![0u8; (rng.next() % 201) as usize];
        rng.fill(&mut msg);

        let want_pub = Oracle::Upstream.derive_pub(&prv);
        let want_sig = Oracle::Upstream.sign(&prv, &want_pub, &msg);

        let id = LocalIdentity::import(&prv).expect("64-byte import");
        let got_pub = id.identity().pub_key;
        let got_sig = id.sign(&msg);

        // The 96-byte import path with the oracle's pub must accept and sign identically.
        let mut blob = prv.to_vec();
        blob.extend_from_slice(&want_pub);
        let sig96 = LocalIdentity::import(&blob).map(|id| id.sign(&msg));

        if got_pub != want_pub || got_sig != want_sig || sig96.as_ref().ok() != Some(&want_sig) {
            failures.push(format!(
                "iter {i} [{class}] prv={} msg_len={}\n  pub  want {} got {}\n  sig  want {} got {}\n  sig96 {:?}",
                hex(&prv),
                msg.len(),
                hex(&want_pub),
                hex(&got_pub),
                hex(&want_sig),
                hex(&got_sig),
                sig96.map(|s| hex(&s)),
            ));
        }
    }
    println!(
        "sign differential: {ITERATIONS} iterations, seed {SEED:#x}, classes {classes:?}, {} mismatches",
        failures.len()
    );
    for f in failures.iter().take(20) {
        println!("{f}");
    }
    assert!(failures.is_empty(), "{} mismatches", failures.len());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
