# Local patches to curve25519-dalek 5.0.0

crates.io `curve25519-dalek` 5.0.0 (SHA-256 `b5eed333089e2e1c1ac8c6c0398e5e2497b4c9926ca6d0365ed1e099afa5bc23`),
copied unchanged except for the changes below. Wired in through `[patch.crates-io]` in the
ember-meshcore workspace, and from the `embermesh` firmware repo (its workspace, `fw-nrf` and
`fw-nrf/host-tests`) through this repository's path, so the host tests, the conformance suites and
the firmware resolve the same source (D172).

## 1. Scalar multiply and reduce call the shared `montgomery_mul` (P7b, D172)

Size only: -5.7 KB of flash on every nRF52 image. No behaviour change: the same operations in the
same order, no new branches and no new secret-dependent memory access.

- `src/backend/serial/u32/scalar.rs`, `Scalar29::mul`:
  `montgomery_reduce(mul_internal(a, b))` then `montgomery_reduce(mul_internal(ab, RR))` becomes
  `montgomery_mul(montgomery_mul(a, b), RR)`. `montgomery_mul` is `#[inline(never)]` and is
  exactly `montgomery_reduce(mul_internal(a, b))`, so the upstream code inlined two copies of it.
- `src/scalar.rs`, `Scalar::reduce`: `montgomery_reduce(mul_internal(x, R)).pack()` becomes
  `montgomery_mul(x, R).pack()` (both backends).
- The u64 backend (`Scalar52::mul`, host builds) is not touched: it is not in the firmware.
- Tests added: `u32::scalar::test::mul_matches_inlined_upstream_formula` (needs the 32-bit
  backend: `RUSTFLAGS=--cfg curve25519_dalek_bits="32"`) and
  `scalar::test::reduce_matches_inlined_upstream_formula` (any backend). Both compare against the
  upstream expression on 20,000 pseudo-random inputs plus edge cases.

Differential check against the unpatched registry crate (scratch, not committed): random scalars
and points through the public API (scalar mul, `from_bytes_mod_order`, `from_bytes_mod_order_wide`,
basepoint mul, point mul, Ed25519-style verify equation, X25519 ECDH) give identical bytes, on both
the 32-bit and the 64-bit backend.

Upstream report: `upstream-reports/07-curve25519-dalek-scalar29-mul-reduce-dedup.md`.
