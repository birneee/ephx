//! `finit_module`, `init_module` and `delete_module`, emulated as `insmod` and `rmmod`

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::{Decision, ShimRun};
use crate::{key, namespace, shim::ShimTool, sys};

const MODULE_INIT_IGNORE_CHECKS: u64 =
    (libc::MODULE_INIT_IGNORE_MODVERSIONS | libc::MODULE_INIT_IGNORE_VERMAGIC) as u64;
/// The length of a module's name, with its NUL
const MODULE_NAME_LEN: usize = 56;
const MAX_MODULE_PARAMETERS: usize = 65536;

/// `finit_module(fd, params, flags)` as `insmod PATH PARAMS`, by the path the caller opened,
/// on the host: below `/nix/store`, a file of the session's chroot store at `nix_store` is
/// loaded where it is in that store
pub fn load(
    pid: libc::pid_t,
    fd: u64,
    params: u64,
    flags: u64,
    nix_store: Option<&Path>,
) -> io::Result<Decision> {
    if flags & MODULE_INIT_IGNORE_CHECKS != 0 {
        return Ok(Decision::Fail(libc::EPERM));
    }
    let path = fs::read_link(format!("/proc/{pid}/fd/{}", fd as i32))?;
    let path = path.to_string_lossy().into_owned();
    // a memfd or a deleted file has no path the policy could name
    if !path.starts_with('/') || path.ends_with(" (deleted)") {
        return Ok(Decision::Fail(libc::EPERM));
    }
    let path = match nix_store {
        Some(store_root) => namespace::host_path(store_root, Path::new(&path)),
        None => PathBuf::from(path),
    };
    let mut args = vec![path.to_string_lossy().into_owned()];
    args.extend(parameters(pid, params)?);
    Ok(Decision::emulate(ShimRun::command(
        "finit_module",
        ShimTool::Insmod,
        args,
    )))
}

/// `init_module(image, len, params)`, which kmod makes for a module it decompressed itself, in
/// another format than the kernel's, as `insmod - PARAMS` with a copy of the image on stdin
pub fn load_image(pid: libc::pid_t, image: u64, len: u64, params: u64) -> io::Result<Decision> {
    if len > key::MAX_MODULE_SIZE {
        return Ok(Decision::Fail(libc::EFBIG));
    }
    let mut copy = vec![0; len as usize];
    sys::read_memory(pid, image, &mut copy)?;
    let mut args = vec![key::MODULE_ON_STDIN.to_owned()];
    args.extend(parameters(pid, params)?);
    let mut run = ShimRun::command("init_module", ShimTool::Insmod, args);
    run.input = copy;
    Ok(Decision::emulate(run))
}

/// The parameters of a module load at address `params` of process `pid`
fn parameters(pid: libc::pid_t, params: u64) -> io::Result<Vec<String>> {
    let params = sys::read_string(pid, params, MAX_MODULE_PARAMETERS)?;
    let params = String::from_utf8_lossy(&params);
    Ok(params.split_whitespace().map(str::to_owned).collect())
}

/// `delete_module(name, flags)` as `rmmod NAME`, refusing to force it
pub fn unload(pid: libc::pid_t, name: u64, flags: u64) -> io::Result<Decision> {
    if flags & libc::O_TRUNC as u64 != 0 {
        return Ok(Decision::Fail(libc::EPERM));
    }
    let name = sys::read_string(pid, name, MODULE_NAME_LEN)?;
    let name = String::from_utf8_lossy(&name).into_owned();
    Ok(Decision::emulate(ShimRun::command(
        "delete_module",
        ShimTool::Rmmod,
        vec![name],
    )))
}
