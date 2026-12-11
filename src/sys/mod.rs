//! The system calls ephx makes, wrapped where std has none, by topic; what is left here are
//! descriptors, file locks, time and randomness

mod bpf;
mod ids;
mod mount;
mod net;
mod process;
mod signals;

pub use bpf::*;
pub use ids::*;
pub use mount::*;
pub use net::*;
pub use process::*;
pub use signals::*;

use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Seek, Write},
    mem::zeroed,
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

/// The result of a system call, which returns -1 and sets errno to fail
pub(crate) fn check<T: PartialEq + From<i8>>(rc: T) -> io::Result<T> {
    match rc == T::from(-1) {
        true => Err(io::Error::last_os_error()),
        false => Ok(rc),
    }
}

/// The descriptor a system call returned
pub(crate) fn owned(rc: impl Into<i64>) -> io::Result<OwnedFd> {
    // SAFETY: a successful call returned a new file descriptor
    check(rc.into()).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

// the kernel reads every argument of these variadic calls as an unsigned long, which typed
// arguments always fill

/// prctl(2) `option` with its four arguments, unused ones 0
pub(crate) fn prctl(option: libc::c_int, args: [libc::c_ulong; 4]) -> io::Result<libc::c_int> {
    let [a, b, c, d] = args;
    check(unsafe { libc::prctl(option, a, b, c, d) })
}

/// ioctl(2) `request` of `fd` with `arg`, a value or a pointer
pub(crate) fn ioctl(
    fd: BorrowedFd,
    request: libc::Ioctl,
    arg: libc::c_ulong,
) -> io::Result<libc::c_int> {
    check(unsafe { libc::ioctl(fd.as_raw_fd(), request, arg) })
}

fn c_bytes(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "contains a NUL byte"))
}

pub(crate) fn c_string(s: &str) -> io::Result<CString> {
    c_bytes(s.as_bytes())
}

pub(crate) fn c_path(path: &Path) -> io::Result<CString> {
    c_bytes(path.as_os_str().as_bytes())
}

/// Whether `a` and `b` are the metadata of the same file
pub fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// A lock on the whole file
fn whole_file(kind: libc::c_int) -> libc::flock {
    // SAFETY: plain data
    let mut lock: libc::flock = unsafe { zeroed() };
    lock.l_type = kind as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock
}

/// Takes an exclusive open file description lock on `file`, which the kernel releases when
/// the last descriptor of it is closed, so with its holder's death.
/// Returns false if another holder has it and `wait` is false.
pub fn lock(file: &File, wait: bool) -> io::Result<bool> {
    let lock = whole_file(libc::F_WRLCK);
    let cmd = if wait {
        libc::F_OFD_SETLKW
    } else {
        libc::F_OFD_SETLK
    };
    match check(unsafe { libc::fcntl(file.as_raw_fd(), cmd, &lock) }) {
        Ok(_) => Ok(true),
        Err(e) if !wait && e.raw_os_error() == Some(libc::EAGAIN) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether another open file description holds a lock on `file`
pub fn is_locked(file: &File) -> io::Result<bool> {
    let mut lock = whole_file(libc::F_WRLCK);
    check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &mut lock) })?;
    Ok(lock.l_type != libc::F_UNLCK as libc::c_short)
}

/// Marks all descriptors from 3 up close-on-exec, so nothing the caller passed in leaks
pub fn cloexec_inherited() -> io::Result<()> {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 4;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    check(rc as libc::c_int).map(drop)
}

/// Makes `fd` descriptor `target` of the current process, kept across exec
pub fn inherit_as(fd: RawFd, target: RawFd) -> io::Result<()> {
    match fd == target {
        true => check(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }).map(drop),
        false => check(unsafe { libc::dup2(fd, target) }).map(drop),
    }
}

/// Descriptors to wait for together, each found in the answer of `wait` at the position `add`
/// returned for it
#[derive(Default)]
pub struct WaitSet<'a>(Vec<BorrowedFd<'a>>);

impl<'a> WaitSet<'a> {
    pub fn add(&mut self, fd: BorrowedFd<'a>) -> usize {
        self.0.push(fd);
        self.0.len() - 1
    }

    /// Waits until any descriptor is readable, or `timeout` passed, and returns which are: with
    /// data, or an error a read takes. A hang-up alone isn't, like the seccomp listener's once no
    /// process uses its filter, after which its receive fails with `ENOENT` on newer kernels but
    /// blocks on older ones, like 6.6
    pub fn wait(&self, timeout: Option<std::time::Duration>) -> io::Result<Vec<bool>> {
        wait_readable(&self.0, timeout)
    }
}

fn wait_readable(
    fds: &[BorrowedFd],
    timeout: Option<std::time::Duration>,
) -> io::Result<Vec<bool>> {
    let mut polled: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let timeout = timeout.map_or(-1, |timeout| timeout.as_millis() as libc::c_int);
    loop {
        match check(unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as _, timeout) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let readable = |fd: &libc::pollfd| fd.revents & (libc::POLLIN | libc::POLLERR) != 0;
        return Ok(polled.iter().map(readable).collect());
    }
}

/// `secs` since the epoch in local time, formatted by strftime's `format`
pub fn local_time(secs: u64, format: &str) -> String {
    let time = secs as libc::time_t;
    // SAFETY: plain data
    let mut tm: libc::tm = unsafe { zeroed() };
    if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
        return secs.to_string();
    }
    let format = c_string(format).unwrap_or_default();
    let mut buffer = [0u8; 64];
    let len = unsafe {
        libc::strftime(
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            format.as_ptr(),
            &tm,
        )
    };
    String::from_utf8_lossy(&buffer[..len]).into_owned()
}

/// A random hex string of `bytes` bytes
pub fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buffer = vec![0u8; bytes];
    let rc = unsafe { libc::getrandom(buffer.as_mut_ptr().cast(), bytes, 0) };
    if rc != bytes as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(hex(&buffer))
}

/// An anonymous file holding `contents`, read from its start: unlike a pipe, filling it never
/// waits for a reader
pub fn memfd_with(contents: &[u8]) -> io::Result<File> {
    let name = c_string("ephx")?;
    let mut file = File::from(owned(unsafe {
        libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC)
    })?);
    file.write_all(contents)?;
    file.seek(io::SeekFrom::Start(0))?;
    Ok(file)
}

/// `bytes` in lowercase hex
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
