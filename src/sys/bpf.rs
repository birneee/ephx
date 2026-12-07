//! The bpf(2) system call, of the BPF LSM programs and of the tokens the session's socket
//! hands out

use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

use super::{check, owned};

pub(crate) const BPF_MAP_CREATE: libc::c_long = 0;
pub(crate) const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
pub(crate) const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
pub(crate) const BPF_PROG_LOAD: libc::c_long = 5;
pub(crate) const BPF_OBJ_PIN: libc::c_long = 6;
pub(crate) const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_TOKEN_CREATE: libc::c_long = 36;

/// Runs `cmd` with `attr`, its member of `union bpf_attr`
pub(crate) fn bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<libc::c_long> {
    check(unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *const T, size_of::<T>()) })
}

/// A BPF token from the root of a bpffs mounted for the caller's user namespace
pub fn bpf_token_create(bpffs: BorrowedFd) -> io::Result<OwnedFd> {
    /// The `token_create` member of `union bpf_attr`
    #[repr(C)]
    struct TokenCreate {
        flags: u32,
        bpffs_fd: u32,
    }
    let attr = TokenCreate {
        flags: 0,
        bpffs_fd: bpffs.as_raw_fd() as u32,
    };
    bpf(BPF_TOKEN_CREATE, &attr).and_then(owned)
}
