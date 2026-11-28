# ember-meshcore

Rust port of [MeshCore](https://github.com/meshcore-dev/MeshCore), the LoRa mesh
firmware protocol stack.

- `meshcore/`: the `ember-meshcore` package (library name `meshcore`): `no_std`, no-alloc,
  synchronous protocol core (packets, crypto, routing, codecs).
- `meshcore-conformance/`: std-only, unpublished test harness (C++ oracle,
  vector generation, differential tests).
- `vectors/`: committed golden test vectors (see [`vectors/README.md`](vectors/README.md)).
- `vendor/curve25519-dalek/`: the patched curve25519-dalek 5.0.0 this workspace and the
  firmware use (see [`vendor/VENDOR.md`](vendor/VENDOR.md)).

This repository builds and tests on its own:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The C++ oracle that generates the vectors is optional (`--features oracle`, see
[`vectors/README.md`](vectors/README.md)). The vectors are replayed into the firmware roles by the
sibling repository [`embermesh`](https://github.com/embermesh-rs/embermesh) (crate `em-conformance`),
which builds the ZephCore-compatible firmware on top of this crate.

Licensed under the MIT license (see `LICENSE`).
