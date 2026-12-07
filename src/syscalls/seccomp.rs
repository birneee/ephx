//! The seccomp listener, at which the system calls of the session's programs wait for the
//! guardian's answer

use std::{
    io,
    mem::zeroed,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

use crate::sys::{ioctl, owned};

/// Installs the seccomp filter `program` in the current process, which needs root or
/// `no_new_privs`, and returns the descriptor its notifications arrive at
pub fn listener(program: &[libc::sock_filter]) -> io::Result<OwnedFd> {
    let program = libc::sock_fprog {
        len: program.len() as libc::c_ushort,
        filter: program.as_ptr().cast_mut(),
    };
    /// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, since Linux 5.19: once the listener received
    /// a call, only a fatal signal interrupts its caller. Without it, any signal restarts
    /// the call, which a program with periodic signals would have emulated again and again.
    const WAIT_KILLABLE_RECV: libc::c_ulong = 1 << 5;
    let install = |flags: libc::c_ulong| {
        owned(unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | flags,
                &raw const program,
            )
        })
    };
    match install(WAIT_KILLABLE_RECV) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => install(0),
        listener => listener,
    }
}

/// The next system call waiting at `listener`, if its caller is still waiting
pub fn receive(listener: BorrowedFd) -> io::Result<Option<libc::seccomp_notif>> {
    // SAFETY: plain data, which the kernel wants zeroed
    let mut notification: libc::seccomp_notif = unsafe { zeroed() };
    let received = ioctl(
        listener,
        libc::SECCOMP_IOCTL_NOTIF_RECV,
        &raw mut notification as libc::c_ulong,
    );
    match received {
        Ok(_) => Ok(Some(notification)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether the caller of notification `id` still waits, so that its pid is still its own
pub fn id_valid(listener: BorrowedFd, id: u64) -> bool {
    let id = &raw const id as libc::c_ulong;
    ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, id).is_ok()
}

/// The answer to a system call waiting at a seccomp listener
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Response {
    /// The kernel runs it, with the caller's privileges
    Continue,
    Return(i64),
    Fail(i32),
}

/// Answers notification `id`; a caller that is gone meanwhile is no error
pub fn respond(listener: BorrowedFd, id: u64, response: Response) -> io::Result<()> {
    let (val, error, flags) = match response {
        Response::Continue => (0, 0, libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32),
        Response::Return(val) => (val, 0, 0),
        Response::Fail(errno) => (0, -errno, 0),
    };
    let response = libc::seccomp_notif_resp {
        id,
        val,
        error,
        flags,
    };
    let response = &raw const response as libc::c_ulong;
    ignore_gone(ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_SEND, response))
}

/// Answers notification `id` with a copy of `fd`, installed in the caller as its lowest free
/// descriptor, which the call returns
pub fn respond_with_fd(
    listener: BorrowedFd,
    id: u64,
    fd: BorrowedFd,
    cloexec: bool,
) -> io::Result<()> {
    let addfd = libc::seccomp_notif_addfd {
        id,
        flags: libc::SECCOMP_ADDFD_FLAG_SEND as u32,
        srcfd: fd.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    let addfd = &raw const addfd as libc::c_ulong;
    ignore_gone(ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_ADDFD, addfd))
}

/// The result of an answer, whose caller may be gone meanwhile
fn ignore_gone(answered: io::Result<libc::c_int>) -> io::Result<()> {
    match answered {
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e),
        _ => Ok(()),
    }
}
