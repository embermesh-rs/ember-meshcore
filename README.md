<p align="center">
  <img src="assets/logo/embermesh-icon.svg" alt="" width="96" height="96">
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/embermesh-wordmark-dark.svg">
    <img src="assets/logo/embermesh-wordmark-light.svg" alt="EmberMesh" width="300">
  </picture>
</p>

# ember-meshcore

The MeshCore library behind [EmberMesh](https://github.com/embermesh-rs/embermesh).

Rust port of [MeshCore](https://github.com/meshcore-dev/MeshCore), the LoRa mesh
firmware protocol stack.

> [!NOTE]
> This library is written mostly by AI (Claude, from Anthropic) and heavily directed by a human, who
> decides what gets built, reviews the result and tests it on real radios.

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
