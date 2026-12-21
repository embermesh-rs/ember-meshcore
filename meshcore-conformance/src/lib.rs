//! Test-only conformance harness for `meshcore`.
//!
//! Without the `oracle` feature this crate is empty apart from this documentation, so
//! `cargo test --workspace` needs no C++ toolchain. With `--features oracle` it builds the C++
//! oracle (upstream MeshCore and ZephCore, see `oracle/`) and exposes:
//!
//! * `ffi`, `ffi_p2`: the raw C ABI declared in `oracle/include/mcx.h` plus safe wrappers;
//! * `vectorgen`: the golden-vector generators used by the `gen-vectors` binary.
//!
//! The Rust `meshcore` crate is deliberately not a dependency: vectors come from the C++ oracle only.

#[cfg(feature = "oracle")]
pub mod ffi;
#[cfg(feature = "oracle")]
pub mod ffi_bridge;
#[cfg(feature = "oracle")]
pub mod ffi_flux;
#[cfg(feature = "oracle")]
pub mod ffi_lbt;
#[cfg(feature = "oracle")]
pub mod ffi_obs;
#[cfg(feature = "oracle")]
pub mod ffi_p2;
#[cfg(feature = "oracle")]
pub mod ffi_p3;
#[cfg(feature = "oracle")]
pub mod ffi_p5;
#[cfg(feature = "oracle")]
pub mod vectorgen;
