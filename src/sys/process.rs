//! Other processes: their pidfds, `/proc` entries, memory and limits, and tracing them

use std::{
    fs, io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
        unix::fs::MetadataExt,
    },
    path::PathBuf,
    ptr,
};

use super::{
    check,
    ids::{MEMLOCK, limit},
    ioctl, owned,
};

/// `_IO(PIDFS_IOCTL_MAGIC, 9)`
const PIDFD_GET_USER_NAMESPACE: libc::Ioctl = 0xFF09;

/// A pidfd of process `pid`, which can't be confused with a later process of the same pid
pub fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    owned(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) })
}

/// A pidfd of the process the thread `tid` belongs to: system calls and writes come with
/// their thread's id, which `pidfd_open` takes only of a process's first thread
pub fn pidfd_open_of_thread(tid: libc::pid_t) -> io::Result<OwnedFd> {
    pidfd_open(status_field(tid, "Tgid:", 0)? as libc::pid_t)
}

/// The `nth` number of `field`, like `Uid:`, in the status of process `pid`
fn status_field(pid: libc::pid_t, field: &str, nth: usize) -> io::Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|numbers| numbers.split_whitespace().nth(nth)?.parse().ok())
        .ok_or_else(|| io::Error::other(format!("/proc/{pid}/status shows no {field}")))
}

/// The real uid of process `pid`
pub fn real_uid_of(pid: libc::pid_t) -> io::Result<u32> {
    status_field(pid, "Uid:", 0)
}

/// The effective uid of process `pid`
pub fn effective_uid_of(pid: libc::pid_t) -> io::Result<u32> {
    status_field(pid, "Uid:", 1)
}

/// The path of `fd` in /proc, which opens its file again
pub fn proc_path(fd: impl AsFd) -> PathBuf {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()).into()
}

/// Process `pid` as the history shows it, `pid command`
pub fn describe_process(pid: libc::pid_t) -> String {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    format!("{pid} {}", comm.trim())
}

/// Kills the process behind `pidfd`, never another one that got its pid
pub fn pidfd_kill(pidfd: BorrowedFd) -> io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    check(rc).map(drop)
}

/// Whether the process behind `pidfd` still runs as `pid`, which then can't belong to another
/// process: the kernel shows -1 as its pid once it exited
pub fn pidfd_is(pidfd: BorrowedFd, pid: i32) -> bool {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()));
    info.is_ok_and(|info| {
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .is_some_and(|shown| shown.trim() == pid.to_string())
    })
}

/// A copy of descriptor `fd` of the process behind `pidfd`
pub fn pidfd_getfd(pidfd: BorrowedFd, fd: RawFd) -> io::Result<OwnedFd> {
    owned(unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0) })
}

/// The user namespace of the process behind `pidfd`
pub fn user_namespace(pidfd: BorrowedFd) -> io::Result<OwnedFd> {
    ioctl(pidfd, PIDFD_GET_USER_NAMESPACE, 0).and_then(owned)
}

/// The network namespace of `/proc/{process}`, as its device and inode
pub fn network_namespace(process: &str) -> io::Result<(u64, u64)> {
    let namespace = fs::metadata(format!("/proc/{process}/ns/net"))?;
    Ok((namespace.dev(), namespace.ino()))
}

/// A process the caller traces: its parent can't reap it meanwhile, so no other process takes
/// its pid; let go when dropped
pub struct Traced(libc::pid_t);

/// Traces `pid` without stopping it
pub fn trace(pid: libc::pid_t) -> io::Result<Traced> {
    check(unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) })?;
    Ok(Traced(pid))
}

impl Drop for Traced {
    /// Detaches, which the kernel does only for a stopped process, passing on a signal it
    /// stopped for instead
    fn drop(&mut self) {
        let mut status = 0;
        unsafe {
            if libc::ptrace(libc::PTRACE_INTERRUPT, self.0, 0, 0) != 0
                || libc::waitpid(self.0, &mut status, libc::__WALL) != self.0
                || !libc::WIFSTOPPED(status)
            {
                return;
            }
            let signal = match status >> 16 {
                libc::PTRACE_EVENT_STOP => 0,
                _ => libc::WSTOPSIG(status),
            };
            libc::ptrace(libc::PTRACE_DETACH, self.0, 0, signal);
        }
    }
}

/// Raises the locked memory limit of `pid`, which AF_XDP charges its UMEM against, to `bytes`
pub fn raise_memlock(pid: libc::pid_t, bytes: u64) -> io::Result<()> {
    let current = limit(pid, MEMLOCK)?;
    if current.rlim_cur >= bytes {
        return Ok(());
    }
    let raised = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes.max(current.rlim_max),
    };
    check(unsafe { libc::prlimit(pid, MEMLOCK as _, &raised, ptr::null_mut()) }).map(drop)
}

/// Fills `buf` from address `address` of process `pid`
pub fn read_memory(pid: libc::pid_t, address: u64, buf: &mut [u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: address as *mut _,
        iov_len: buf.len(),
    };
    let len = check(unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) })?;
    match len as usize == buf.len() {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(libc::EFAULT)),
    }
}

/// Copies `data` to address `address` of process `pid`
pub fn write_memory(pid: libc::pid_t, address: u64, data: &[u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: address as *mut _,
        iov_len: data.len(),
    };
    let len = check(unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) })?;
    match len as usize == data.len() {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(libc::EFAULT)),
    }
}

/// The NUL-terminated string at address `address` of process `pid`, of up to `max` bytes;
/// read page by page, so that a string ending before an unmapped page is read
pub fn read_string(pid: libc::pid_t, address: u64, max: usize) -> io::Result<Vec<u8>> {
    const PAGE: u64 = 4096;
    let mut string = vec![];
    let mut next = address;
    while string.len() < max {
        let mut chunk = vec![0; (PAGE - next % PAGE) as usize];
        read_memory(pid, next, &mut chunk)?;
        if let Some(end) = chunk.iter().position(|&b| b == 0) {
            string.extend_from_slice(&chunk[..end]);
            return Ok(string);
        }
        string.extend_from_slice(&chunk);
        next += chunk.len() as u64;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("a string longer than {max} bytes"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_string_ending_before_an_unmapped_page() {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let memory = unsafe {
            libc::mmap(
                ptr::null_mut(),
                2 * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(memory, libc::MAP_FAILED);
        // not unmapped, where another test's thread could map memory meanwhile
        let unreadable = unsafe { memory.cast::<u8>().add(page).cast() };
        assert_eq!(
            unsafe { libc::mprotect(unreadable, page, libc::PROT_NONE) },
            0
        );
        let string = b"dummy\0";
        let start = unsafe { memory.cast::<u8>().add(page - string.len()) };
        unsafe { ptr::copy_nonoverlapping(string.as_ptr(), start, string.len()) };
        let pid = std::process::id() as libc::pid_t;
        match read_string(pid, start as u64, 64) {
            // qemu-user, which the flake's other architectures are tested under, lacks it
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => return,
            read => assert_eq!(read.unwrap(), b"dummy"),
        }
        unsafe { *start.add(string.len() - 1) = b'!' };
        assert!(read_string(pid, start as u64, 64).is_err());
        unsafe { libc::munmap(memory, 2 * page) };
    }
}
