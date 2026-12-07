//! Compiles the BPF programs, which src/lsm/mod.rs embeds. Without clang, as where ephx is
//! only a library for `ephx::client`, the object stays empty and sessions do without them.

use std::{env, fs, io, path::PathBuf, process::Command};

fn main() {
    let source = "bpf/session.bpf.c";
    println!("cargo::rerun-if-changed={source}");
    println!("cargo::rerun-if-env-changed=CLANG");
    let object = PathBuf::from(env::var("OUT_DIR").unwrap()).join("session.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let status = Command::new(&clang)
        .args([
            "-target", "bpf", "-O2", "-Wall", "-Werror", "-c", source, "-o",
        ])
        .arg(&object)
        .status();
    match status {
        Ok(status) => assert!(status.success(), "{clang} failed to compile {source}"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!(
                "cargo::warning=no {clang}, so ephx is built without its BPF programs, and sessions give programs no netlink"
            );
            fs::write(&object, []).unwrap();
        }
        Err(e) => panic!("running {clang}, which compiles {source}: {e}"),
    }
}
