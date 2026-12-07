//! Signal masks, dispositions and signalfd

use std::{
    io,
    mem::zeroed,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    ptr,
};

use super::{check, owned};

pub type SigSet = libc::sigset_t;

pub fn sigset(signals: &[libc::c_int]) -> SigSet {
    // SAFETY: plain data, initialized by sigemptyset
    let mut set: SigSet = unsafe { zeroed() };
    unsafe { libc::sigemptyset(&mut set) };
    for &signal in signals {
        unsafe { libc::sigaddset(&mut set, signal) };
    }
    set
}

fn set_mask(how: libc::c_int, set: &SigSet) -> io::Result<()> {
    match unsafe { libc::pthread_sigmask(how, set, ptr::null_mut()) } {
        0 => Ok(()),
        rc => Err(io::Error::from_raw_os_error(rc)),
    }
}

pub fn block(set: &SigSet) -> io::Result<()> {
    set_mask(libc::SIG_BLOCK, set)
}

/// Unblocks all signals and resets their handlers, for a child before it execs
pub fn reset_signals() -> io::Result<()> {
    for signal in [
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGHUP,
        libc::SIGTERM,
        libc::SIGTSTP,
        libc::SIGTTOU,
        libc::SIGTTIN,
    ] {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    set_mask(libc::SIG_SETMASK, &sigset(&[]))
}

/// A descriptor that is readable while one of the blocked signals in `set` is pending
pub fn signal_fd(set: &SigSet) -> io::Result<OwnedFd> {
    owned(unsafe { libc::signalfd(-1, set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) })
}

/// Takes a pending signal from `signal_fd`, if there is one
pub fn take_signal(signal_fd: BorrowedFd) -> io::Result<Option<libc::c_int>> {
    // SAFETY: plain data
    let mut info: libc::signalfd_siginfo = unsafe { zeroed() };
    let len = unsafe {
        libc::read(
            signal_fd.as_raw_fd(),
            (&raw mut info).cast(),
            size_of::<libc::signalfd_siginfo>(),
        )
    };
    match len {
        -1 if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock => Ok(None),
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(Some(info.ssi_signo as libc::c_int)),
    }
}

pub fn ignore(signals: &[libc::c_int]) {
    for &signal in signals {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
}

pub fn kill(pid: i32, signal: libc::c_int) -> io::Result<()> {
    check(unsafe { libc::kill(pid, signal) }).map(drop)
}
