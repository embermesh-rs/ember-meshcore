//! Core MeshCore protocol logic: `no_std`, no allocation, synchronous.
//!
//! See the repository README of `ember-meshcore` for the layout and how it is tested.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod acl;
pub mod advert;
pub mod bridge;
pub mod chat;
pub mod companion;
pub mod config;
pub mod consts;
pub mod crypto;
pub mod decfloat;
pub mod dispatcher;
pub mod envelope;
pub mod frame;
pub mod identity;
pub mod kiss;
pub mod lpp;
pub mod mesh;
pub mod packet;
pub mod pool;
pub mod radio;
pub mod region;
pub mod rng;
pub mod tables;
pub mod time;
pub mod transport_key;
pub mod txt;
pub mod utf8;
