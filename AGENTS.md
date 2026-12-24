# AGENTS.md

Rules for AI coding agents and human contributors in `ember-meshcore`: the MeshCore protocol
library, the C++ conformance oracle and the golden vectors. Each rule is meant to be checkable. The
reason follows where it is not obvious.

## Layout

- `meshcore/`: package `ember-meshcore` (library name `meshcore`). `no_std`, no alloc, synchronous
  protocol core: packets, crypto, routing, codecs.
- `meshcore-conformance/`: std-only, unpublished. The C++ oracle, vector generator
  (`src/bin/gen_vectors.rs`) and differential tests. Also `tools/crosscheck.py`.
- `vectors/`: committed golden vectors. Format and suites: `vectors/README.md`.
- `vendor/curve25519-dalek/`: patched crate, see `vendor/VENDOR.md` and its `PATCHES.md`.
- The firmware repo `embermesh` is checked out beside this one. It depends on `meshcore/` by path
  and replays the vectors (crate `em-conformance`). A change here can break it: see Gates.
- Upstream MeshCore, ZephCore and FluxCore trees sit beside this repo as `../meshcore`, `../zephcore`
  and `../fluxcore` (override with `MESHCORE_UPSTREAM`, `ZEPHCORE_UPSTREAM` and `FLUXCORE_UPSTREAM`). They are read-only references. Never
  edit them.

## Gates before every commit

Run from the repo root. These are the CI commands. All must pass.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked -p ember-meshcore --target thumbv7em-none-eabihf
```

If you touch crypto, packet or codec code, or anything the oracle covers, also run (needs `g++`,
and the three upstream trees):

```sh
cargo run --locked -p meshcore-conformance --features oracle --bin gen-vectors -- --check
cargo test --locked -p meshcore-conformance --features oracle
python3 -I meshcore-conformance/tools/crosscheck.py
```

- Without `--features oracle`, tests need no C++ toolchain and only check the committed files'
  structure.
- If you change the public API or behaviour, run `cargo test --locked --workspace` in `embermesh`
  too (it holds `em-conformance`, which replays these vectors into the roles).
- Keep `meshcore/` `no_std` and free of `alloc`. The thumb build above enforces this.

## Conformance vectors

- Expected values come only from the C++ oracles (upstream MeshCore and ZephCore). The Rust
  `meshcore` crate must never generate them.
- Never edit a vector to make a test pass. A Rust test that disagrees with a vector has found a
  divergence: fix the Rust code, or record it as a deliberate difference in the firmware repo's
  `docs/differences.md`.
- Never hand-edit files in `vectors/`. Regenerate with `gen-vectors` (do not write the files by other means):

  ```sh
  CARGO_TARGET_DIR=target/w2 cargo run -p meshcore-conformance --features oracle --bin gen-vectors
  ```

  Add `-- --check` to compare without writing (exit 1 on any difference). Output is deterministic,
  so regenerating from the same oracle sources must give byte-identical files.
- Commit regenerated vectors together with the change that caused them, and say why in the message.
- Oracle sources are pinned in `.github/workflows/conformance.yml` (`UPSTREAM_SHA`, `ZEPHCORE_SHA`, `FLUXCORE_SHA`).
  Moving a pin is its own commit. Say in the message whether any vector changed.
- Compile upstream and ZephCore sources unmodified. Only the Arduino and Zephyr surroundings may be
  shimmed (`meshcore-conformance/oracle/shim`, `zshim`). When you must transcribe a piece of C++
  instead of compiling it, say so in `vectors/README.md`.
- A new suite needs: a generator in `meshcore-conformance/src/vectorgen/`, its `SOURCES` list, a
  section in `vectors/README.md`, and a replay test.

## Commits

- Conventional Commits: `type(scope)!: subject`. Imperative subject, no trailing period.
- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- Example scopes: `meshcore`, `crypto`, `packet`, `routing`, `conformance`, `vectors`, `oracle`,
  `vendor`, `ci`.
- A breaking change has `!` after the scope and a `BREAKING CHANGE:` footer saying what breaks and
  what to do. Public API changes of `meshcore` count: `embermesh` depends on them.
- Commits are signed. Do not use `--no-gpg-sign` or `-c commit.gpgsign=false`.
- Do not commit unless asked. Do not push, tag or force-push.

## Branches and releases

- Work on `dev`. `main` holds releases.
- This repo has no release workflow. Firmware pre-releases are made in `embermesh` (Actions,
  Prerelease, run from `dev`; tags `v<version>-rc.<n>`). They build against the ref in that repo's
  `.github/ember-meshcore-ref`, which is `dev` by default. A change merged here to `dev` reaches
  the next firmware pre-release.
- The Cargo package version of `meshcore` is three-part. The four-part firmware version
  (`<upstream MeshCore version>.<EmberMesh revision>`) is defined in `embermesh/src/version.rs`, not here.

## Compatibility

- The library stays compatible with ZephCore and upstream MeshCore: the on-air packet format, hashes,
  crypto and file layouts that the vectors describe.
- Where the two upstreams disagree, the vectors hold a pair (`@upstream`, `@zephcore`). The firmware
  follows ZephCore. Do not collapse a pair into one case.
- Every deliberate difference from either upstream is recorded in `embermesh/docs/differences.md`.

## Vendored crates

- Each local change to `vendor/curve25519-dalek` is listed in its `PATCHES.md` and in
  `vendor/VENDOR.md`, in the same commit.
- Keep patches small. Report a patch upstream when it fixes a bug there.
- When you change `Cargo.lock`, the crate in `vendor/` or a dependency, run
  `python3 -I .github/scripts/cargo_deny.py` (needs `cargo install cargo-deny --locked`; CI:
  `.github/workflows/advisories.yml`). It checks all crates, the vendored one too, for security
  advisories, licences and sources, and refuses a path crate that is neither ours nor in `vendor/`.
  An accepted advisory goes into `deny.toml`, with the reason.
  Read the terms of a licence before you allow it.

## Security-sensitive code

Crypto (`meshcore` crypto, `vendor/curve25519-dalek`), key handling and the RNG need review before
merge. Say so in the PR and do not self-merge.

- Never print or log keys, seeds, shared secrets or message contents, in code, tests or CI output.
  Vector files hold only the test keys the generator makes (fixed seeds); never put a real node key in one.
- Do not weaken a check (small-order points, MAC compare, length checks) to make a vector pass.
  The vector records what C++ does. The Rust port may refuse more, but the difference must be recorded.

## Shell

- Run scripts under bash: `bash --noprofile --norc <script>`. Not an interactive shell with aliases.
- Never use `pgrep -f <pattern>` where the pattern also matches the waiting command: it never ends.
  Wait on a PID instead.

## Hardware and radio

This repo has no hardware tooling. If you flash or transmit from `embermesh`, follow that repo's
`AGENTS.md`: address boards only by `/dev/serial/by-id/*<SERIAL>*`, never write the nRF UICR, and
ask the user for a legal, separate test channel before any transmission.

## Code comments

- Say what the code does and why, in plain words.
- Do not refer to internal planning documents, phase names or decision numbers.
- Where a test depends on host behaviour (64-bit `long`, x86 undefined behaviour), say so in the
  comment and in `vectors/README.md`.
