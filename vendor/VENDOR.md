# Vendored crates

Copies of crates.io releases, wired in through `[patch.crates-io]`. Each patched crate documents its
changes in its own `PATCHES.md`. The `.cargo_vcs_info.json`/`.cargo-ok` registry markers were dropped.

| Directory | Crate and version | Source | Registry checksum (SHA-256 of the .crate, from `Cargo.lock`) | License | Patched |
| --- | --- | --- | --- | --- | --- |
| `curve25519-dalek` | curve25519-dalek 5.0.0 | crates.io, https://github.com/dalek-cryptography/curve25519-dalek | `b5eed333089e2e1c1ac8c6c0398e5e2497b4c9926ca6d0365ed1e099afa5bc23` | BSD-3-Clause | yes: `Scalar29::mul` and `Scalar::reduce` call `montgomery_mul` (D172), see its PATCHES.md; wired in this workspace, and in the firmware repo (`embermesh`) through this repo's path |

To verify an unpatched crate: `cargo download`/`cargo vendor` the same version and diff the tree.
Only the files named in the PATCHES.md of each directory differ from the registry copy
(`Cargo.lock` carries no checksum for a path dependency, so the table above is the record).
