//! The system calls ephx makes, wrapped where std has none

use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io,
    mem::zeroed,
    net::IpAddr,
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    ptr,
};

/// The result of a system call, which returns -1 and sets errno to fail
fn check<T: PartialEq + From<i8>>(rc: T) -> io::Result<T> {
    match rc == T::from(-1) {
        true => Err(io::Error::last_os_error()),
        false => Ok(rc),
    }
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

pub fn real_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Makes all ids root, so that the caller can no longer signal this process
pub fn become_root() -> io::Result<()> {
    check(unsafe { libc::setresgid(0, 0, 0) })?;
    check(unsafe { libc::setresuid(0, 0, 0) }).map(drop)
}

#[allow(clippy::unnecessary_cast)]
const MEMLOCK: u32 = libc::RLIMIT_MEMLOCK as u32;

/// The resource limits a process has, all of which the caller of a setuid program chooses;
/// their type is u32 with glibc and i32 with musl
#[allow(clippy::unnecessary_cast)]
const LIMITS: [u32; 16] = [
    libc::RLIMIT_CPU as u32,
    libc::RLIMIT_FSIZE as u32,
    libc::RLIMIT_DATA as u32,
    libc::RLIMIT_STACK as u32,
    libc::RLIMIT_CORE as u32,
    libc::RLIMIT_RSS as u32,
    libc::RLIMIT_NPROC as u32,
    libc::RLIMIT_NOFILE as u32,
    MEMLOCK,
    libc::RLIMIT_AS as u32,
    libc::RLIMIT_LOCKS as u32,
    libc::RLIMIT_SIGPENDING as u32,
    libc::RLIMIT_MSGQUEUE as u32,
    libc::RLIMIT_NICE as u32,
    libc::RLIMIT_RTPRIO as u32,
    libc::RLIMIT_RTTIME as u32,
];

/// What a process inherits besides its ids: the caller of a setuid program chooses it, and
/// gets it back in the processes ephx starts as the caller
#[derive(Clone, Debug)]
pub struct Inherited {
    limits: Vec<(u32, libc::rlimit)>,
    umask: libc::mode_t,
    oom_score_adj: String,
}

impl Inherited {
    fn current() -> io::Result<Inherited> {
        let limits = LIMITS
            .iter()
            .map(|&resource| Ok((resource, limit(0, resource)?)))
            .collect::<io::Result<_>>()?;
        let umask = unsafe { libc::umask(0o022) };
        unsafe { libc::umask(umask) };
        let oom_score_adj = fs::read_to_string("/proc/self/oom_score_adj")?;
        Ok(Inherited {
            limits,
            umask,
            oom_score_adj: oom_score_adj.trim().to_owned(),
        })
    }

    /// Gives the current process these, which needs root to raise limits again
    fn restore(&self) -> io::Result<()> {
        for (resource, limit) in &self.limits {
            check(unsafe { libc::setrlimit(*resource as _, limit) })?;
        }
        unsafe { libc::umask(self.umask) };
        fs::write("/proc/self/oom_score_adj", &self.oom_score_adj)
    }
}

/// The limit of `resource` of process `pid`, 0 for the current one
fn limit(pid: libc::pid_t, resource: u32) -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    check(unsafe { libc::prlimit(pid, resource as _, ptr::null(), &mut limit) })?;
    Ok(limit)
}

/// Replaces what the caller passed in with what init has: the signal dispositions, limits,
/// umask and OOM score a root process could otherwise fail, hang or be killed by halfway,
/// like an ignored SIGCHLD or a file size limit
pub fn reset_inherited() -> io::Result<()> {
    for signal in 1..=64 {
        // fails for SIGKILL, SIGSTOP and numbers beyond SIGRTMAX, which need nothing
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    for &resource in &LIMITS {
        let init = limit(1, resource)?;
        check(unsafe { libc::setrlimit(resource as _, &init) })?;
    }
    unsafe { libc::umask(0o022) };
    fs::write("/proc/self/oom_score_adj", "0")
}

/// Runs `access` with the caller's permissions: the effective ids are the caller's meanwhile,
/// so that no path, or symlink swapped in, makes ephx open or follow it as root
pub fn as_caller<T>(access: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    check(unsafe { libc::setegid(libc::getgid()) })?;
    check(unsafe { libc::seteuid(libc::getuid()) })?;
    let result = access();
    check(unsafe { libc::seteuid(euid) })?;
    check(unsafe { libc::setegid(egid) })?;
    result
}

/// The identity of the user who started ephx
#[derive(Clone, Debug)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub user: String,
    pub gids: Vec<u32>,
    pub groups: Vec<String>,
    inherited: Inherited,
}

impl Caller {
    pub fn current() -> io::Result<Caller> {
        let uid = real_uid();
        let gid = unsafe { libc::getgid() };
        let count = check(unsafe { libc::getgroups(0, ptr::null_mut()) })?;
        let mut gids = vec![0; count as usize];
        let count = check(unsafe { libc::getgroups(count, gids.as_mut_ptr()) })?;
        gids.truncate(count as usize);
        if !gids.contains(&gid) {
            gids.insert(0, gid);
        }
        let groups = gids.iter().filter_map(|&gid| group_name(gid)).collect();
        let user = user_name(uid).unwrap_or_else(|| uid.to_string());
        Ok(Caller {
            uid,
            gid,
            user,
            gids,
            groups,
            inherited: Inherited::current()?,
        })
    }

    /// The caller with a locked memory limit of `bytes` instead of the one it had
    pub fn with_memlock(&self, bytes: u64) -> Caller {
        let mut caller = self.clone();
        let raised = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        caller
            .inherited
            .limits
            .retain(|(resource, _)| *resource != MEMLOCK);
        caller.inherited.limits.push((MEMLOCK, raised));
        caller
    }

    /// Drops all privileges of the current process to the caller's, irrevocably, giving it
    /// back the limits, umask and OOM score the caller had
    pub fn drop_privileges(&self) -> io::Result<()> {
        self.inherited.restore()?;
        check(unsafe { libc::setgroups(self.gids.len(), self.gids.as_ptr()) })?;
        check(unsafe { libc::setresgid(self.gid, self.gid, self.gid) })?;
        check(unsafe { libc::setresuid(self.uid, self.uid, self.uid) }).map(drop)
    }

    /// Like `drop_privileges`, but keeps `caps` as ambient capabilities, which survive exec
    pub fn drop_privileges_keeping(&self, caps: &[u32]) -> io::Result<()> {
        check(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) })?;
        self.drop_privileges()?;
        let mask = caps.iter().fold(0u64, |mask, cap| mask | 1 << cap);
        set_capabilities(mask)?;
        for &cap in caps {
            check(unsafe {
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE,
                    cap as libc::c_ulong,
                    0,
                    0,
                )
            })?;
        }
        check(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) }).map(drop)
    }
}

/// The name in an entry of the user or group database, looked up by `lookup` with a buffer
/// for the entry's strings
fn entry_name<T>(
    lookup: impl FnOnce(&mut T, &mut [libc::c_char], &mut *mut T) -> libc::c_int,
    name: impl FnOnce(&T) -> *const libc::c_char,
) -> Option<String> {
    let mut buffer = vec![0 as libc::c_char; 16384];
    // SAFETY: plain data
    let mut entry: T = unsafe { zeroed() };
    let mut result = ptr::null_mut();
    let rc = lookup(&mut entry, &mut buffer, &mut result);
    // SAFETY: a successful lookup points the name into `buffer`
    (rc == 0 && !result.is_null()).then(|| {
        unsafe { CStr::from_ptr(name(&entry)) }
            .to_string_lossy()
            .into_owned()
    })
}

fn user_name(uid: u32) -> Option<String> {
    entry_name::<libc::passwd>(
        |entry, buffer, result| unsafe {
            libc::getpwuid_r(uid, entry, buffer.as_mut_ptr(), buffer.len(), result)
        },
        |entry| entry.pw_name,
    )
}

fn group_name(gid: u32) -> Option<String> {
    entry_name::<libc::group>(
        |entry, buffer, result| unsafe {
            libc::getgrgid_r(gid, entry, buffer.as_mut_ptr(), buffer.len(), result)
        },
        |entry| entry.gr_name,
    )
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Sets the effective, permitted and inheritable capabilities of the current thread to `mask`
fn set_capabilities(mask: u64) -> io::Result<()> {
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let half = |bits: u32| CapData {
        effective: bits,
        permitted: bits,
        inheritable: bits,
    };
    let data = [half(mask as u32), half((mask >> 32) as u32)];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    check(rc as libc::c_int).map(drop)
}

/// The capability number of a name like `perfmon` or `cap_perfmon`
pub fn capability(name: &str) -> Option<u32> {
    const NAMES: [&str; 41] = [
        "chown",
        "dac_override",
        "dac_read_search",
        "fowner",
        "fsetid",
        "kill",
        "setgid",
        "setuid",
        "setpcap",
        "linux_immutable",
        "net_bind_service",
        "net_broadcast",
        "net_admin",
        "net_raw",
        "ipc_lock",
        "ipc_owner",
        "sys_module",
        "sys_rawio",
        "sys_chroot",
        "sys_ptrace",
        "sys_pacct",
        "sys_admin",
        "sys_boot",
        "sys_nice",
        "sys_resource",
        "sys_time",
        "sys_tty_config",
        "mknod",
        "lease",
        "audit_write",
        "audit_control",
        "setfcap",
        "mac_override",
        "mac_admin",
        "syslog",
        "wake_alarm",
        "block_suspend",
        "audit_read",
        "perfmon",
        "bpf",
        "checkpoint_restore",
    ];
    let name = name.to_ascii_lowercase();
    let name = name.strip_prefix("cap_").unwrap_or(&name);
    NAMES.iter().position(|&n| n == name).map(|i| i as u32)
}

/// Lets the process, which dropped its privileges, write its own files in /proc again, like
/// the id maps of a user namespace; the kernel takes that from a setuid program
pub fn make_dumpable() -> io::Result<()> {
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }).map(drop)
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

pub fn block(set: &SigSet) -> io::Result<()> {
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, set, ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(())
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
    let empty = sigset(&[]);
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &empty, ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(())
}

/// A descriptor that is readable while one of the blocked signals in `set` is pending
pub fn signal_fd(set: &SigSet) -> io::Result<OwnedFd> {
    let fd = check(unsafe { libc::signalfd(-1, set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) })?;
    // SAFETY: a successful call returned a new file descriptor
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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

/// Waits until any of `fds` is readable, and returns which of them are
pub fn wait_readable(fds: &[BorrowedFd]) -> io::Result<Vec<bool>> {
    let mut polled: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    loop {
        match check(unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as _, -1) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        return Ok(polled.iter().map(|fd| fd.revents != 0).collect());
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

/// The names and addresses of all network interfaces
pub fn interface_addresses() -> io::Result<Vec<(String, IpAddr)>> {
    let mut list = ptr::null_mut();
    check(unsafe { libc::getifaddrs(&mut list) })?;
    let mut result = vec![];
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: getifaddrs returned a valid list
        let ifa = unsafe { &*entry };
        entry = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let address = match unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int {
            libc::AF_INET => {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                IpAddr::from(u32::from_be(sin.sin_addr.s_addr).to_be_bytes())
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                IpAddr::from(sin6.sin6_addr.s6_addr)
            }
            _ => continue,
        };
        result.push((name, address));
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(result)
}

/// `secs` since the epoch in local time, formatted by strftime's `format`
pub fn local_time(secs: u64, format: &str) -> String {
    let time = secs as libc::time_t;
    // SAFETY: plain data
    let mut tm: libc::tm = unsafe { zeroed() };
    if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
        return secs.to_string();
    }
    let format = CString::new(format).unwrap_or_default();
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
    Ok(buffer.iter().map(|b| format!("{b:02x}")).collect())
}

/// Whether the real uid may read `path`, checked by the kernel against the real ids
/// Reads `path` with the caller's permissions
pub fn read_as_caller(path: &Path) -> io::Result<String> {
    as_caller(|| fs::read_to_string(path))
}

// What the session's socket needs: a bpffs for a peer's user namespace, AF_XDP sockets, and
// descriptors passed over the socket

const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;
const SO_PEERPIDFD: libc::c_int = 77;
/// `_IO(PIDFS_IOCTL_MAGIC, 9)`
const PIDFD_GET_USER_NAMESPACE: libc::c_ulong = 0xFF09;
const BPF_TOKEN_CREATE: libc::c_long = 36;
const AF_XDP: libc::c_int = 44;

fn owned(rc: libc::c_long) -> io::Result<OwnedFd> {
    // SAFETY: a successful call returned a new file descriptor
    check(rc).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn c_string(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "contains a NUL byte"))
}

/// A filesystem context for `fs`, created in the caller's user namespace
pub fn fsopen(fs: &str) -> io::Result<OwnedFd> {
    let fs = c_string(fs)?;
    owned(unsafe { libc::syscall(libc::SYS_fsopen, fs.as_ptr(), FSOPEN_CLOEXEC) })
}

pub fn fsconfig_string(context: BorrowedFd, key: &str, value: &str) -> io::Result<()> {
    let (key, value) = (c_string(key)?, c_string(value)?);
    let fd = context.as_raw_fd();
    check(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fd,
            FSCONFIG_SET_STRING,
            key.as_ptr(),
            value.as_ptr(),
            0,
        )
    })
    .map(drop)
}

/// Creates the superblock and mounts it nowhere, returning the mount's root
pub fn fsmount(context: BorrowedFd) -> io::Result<OwnedFd> {
    let fd = context.as_raw_fd();
    check(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fd,
            FSCONFIG_CMD_CREATE,
            ptr::null::<u8>(),
            ptr::null::<u8>(),
            0,
        )
    })?;
    owned(unsafe { libc::syscall(libc::SYS_fsmount, fd, FSMOUNT_CLOEXEC, 0) })
}

/// The credentials of the peer of a unix socket when it connected
pub fn peer_cred(socket: BorrowedFd) -> io::Result<libc::ucred> {
    // SAFETY: plain data
    let mut cred: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    })?;
    Ok(cred)
}

/// A pidfd of process `pid`, which can't be confused with a later process of the same pid
pub fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    owned(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as _)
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

/// A pidfd of the peer of a unix socket, which can't be confused with a later process of the same
/// pid
pub fn peer_pidfd(socket: BorrowedFd) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &mut len,
        )
    })?;
    owned(fd as _)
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

/// The user namespace of the process behind `pidfd`
pub fn user_namespace(pidfd: BorrowedFd) -> io::Result<OwnedFd> {
    owned(unsafe { libc::ioctl(pidfd.as_raw_fd(), PIDFD_GET_USER_NAMESPACE as _) } as _)
}

/// Whether `namespace` is the caller's own user namespace
pub fn is_own_user_namespace(namespace: BorrowedFd) -> io::Result<bool> {
    // SAFETY: plain data
    let mut stat: libc::stat = unsafe { zeroed() };
    check(unsafe { libc::fstat(namespace.as_raw_fd(), &mut stat) })?;
    let own = std::fs::metadata("/proc/self/ns/user")?;
    Ok(stat.st_dev == own.dev() && stat.st_ino == own.ino())
}

/// Moves the calling process, which must be single-threaded, into `namespace`
pub fn enter_user_namespace(namespace: BorrowedFd) -> io::Result<()> {
    check(unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWUSER) }).map(drop)
}

/// Gives the calling process a mount namespace of its own, owned by its user namespace
pub fn unshare_mount_namespace() -> io::Result<()> {
    check(unsafe { libc::unshare(libc::CLONE_NEWNS) }).map(drop)
}

/// Moves the calling process, which must be single-threaded, into a new user namespace in which it
/// has every capability, keeping its uid and gid
pub fn unshare_user_namespace() -> io::Result<()> {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
    std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
}

/// `dir` opened for reading, as a mount from `fsmount` is only an `O_PATH` descriptor
pub fn open_directory(dir: BorrowedFd) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    owned(unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), flags) } as _)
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
    owned(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_TOKEN_CREATE,
            &raw const attr,
            size_of::<TokenCreate>(),
        )
    })
}

pub fn af_xdp_socket() -> io::Result<OwnedFd> {
    owned(unsafe { libc::socket(AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) } as _)
}

/// Raises the locked memory limit of `pid`, which AF_XDP charges its UMEM against, to `bytes`
pub fn raise_memlock(pid: libc::pid_t, bytes: u64) -> io::Result<()> {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    check(unsafe { libc::prlimit(pid, libc::RLIMIT_MEMLOCK, ptr::null(), &mut current) })?;
    if current.rlim_cur >= bytes {
        return Ok(());
    }
    let raised = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes.max(current.rlim_max),
    };
    check(unsafe { libc::prlimit(pid, libc::RLIMIT_MEMLOCK, &raised, ptr::null_mut()) }).map(drop)
}

/// Sends `message`, with `fd` attached if given
pub fn send_with_fd(socket: BorrowedFd, message: &[u8], fd: Option<BorrowedFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: message.as_ptr() as *mut _,
        iov_len: message.len(),
    };
    // SAFETY: plain data
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u8; 64];
    if let Some(fd) = fd {
        let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as _) } as usize;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `control` has room for one header with one descriptor
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd.as_raw_fd());
        }
    }
    check(unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) }).map(drop)
}

/// Receives a message of up to `buf.len()` bytes and the descriptor attached to it, if any
pub fn recv_with_fd(socket: BorrowedFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u8; 64];
    // SAFETY: plain data
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    let len = check(unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) })?
        as usize;
    let mut fd = None;
    // SAFETY: the kernel filled `control` up to `msg_controllen`
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let raw = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
                fd = Some(OwnedFd::from_raw_fd(raw));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((len, fd))
}
