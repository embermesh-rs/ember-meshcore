//! Regenerates (or checks) the golden vectors from the C++ oracle.
//!
//! `cargo run -p meshcore-conformance --features oracle --bin gen-vectors [-- --check] [-- <out-dir>]`

use meshcore_conformance::vectorgen::{Meta, generate_all};
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws = manifest.parent().unwrap();
    let root = |var: &str, name: &str| -> PathBuf {
        std::env::var_os(var)
            .map(PathBuf::from)
            .unwrap_or_else(|| ws.parent().unwrap().join(name))
    };
    let meta = Meta {
        upstream_dir: root("MESHCORE_UPSTREAM", "meshcore"),
        zephcore_dir: root("ZEPHCORE_UPSTREAM", "zephcore"),
        fluxcore_dir: root("FLUXCORE_UPSTREAM", "fluxcore"),
    };
    let mut check = false;
    let mut dir = ws.join("vectors");
    for a in std::env::args().skip(1) {
        if a == "--check" {
            check = true;
        } else {
            dir = PathBuf::from(a);
        }
    }
    let mut bad = false;
    for (name, content) in generate_all(&meta) {
        let path = dir.join(name);
        if check {
            let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
            if on_disk == content {
                println!("ok       {}", path.display());
            } else {
                println!("DIFFERS  {}", path.display());
                bad = true;
            }
        } else {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &content).unwrap();
            println!("wrote {} ({} bytes)", path.display(), content.len());
        }
    }
    if bad {
        std::process::exit(1);
    }
}
