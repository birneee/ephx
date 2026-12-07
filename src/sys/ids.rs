//! The ids, capabilities and inherited limits of processes, and the user and group names

use std::{ffi::CStr, fs, io, mem::zeroed, ptr};

use super::{check, prctl};

pub fn real_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn real_gid() -> u32 {
    unsafe { libc::getgid() }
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
pub(super) const MEMLOCK: u32 = libc::RLIMIT_MEMLOCK as u32;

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
struct Inherited {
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
pub(super) fn limit(pid: libc::pid_t, resource: u32) -> io::Result<libc::rlimit> {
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

/// Gives up for good what a setuid or setgid bit gave the process: its ids become the real
/// ones, which is no change where it has none
pub fn drop_setuid() -> io::Result<()> {
    let (uid, gid) = (real_uid(), real_gid());
    check(unsafe { libc::setresgid(gid, gid, gid) })?;
    check(unsafe { libc::setresuid(uid, uid, uid) }).map(drop)
}

/// Runs `access` with the real ids as the effective ones meanwhile, so that no path, or symlink
/// swapped in, makes ephx open or follow it as root
pub fn with_real_ids<T>(access: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    with_effective_ids(real_uid(), real_gid(), access)
}

fn with_effective_ids<T>(
    uid: u32,
    gid: u32,
    access: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    check(unsafe { libc::setegid(gid) })?;
    check(unsafe { libc::seteuid(uid) })?;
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
        let (uid, gid) = (real_uid(), real_gid());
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

    /// Drops all privileges of the current process to the caller's, irrevocably, but `caps`,
    /// and gives it back the limits, umask and OOM score the caller had
    pub fn drop_privileges(&self, caps: &[u32]) -> io::Result<()> {
        self.restore_inherited()?;
        self.become_caller(caps)
    }

    /// Gives the current process back the limits, umask and OOM score the caller had
    pub fn restore_inherited(&self) -> io::Result<()> {
        self.inherited.restore()
    }

    /// Makes all ids of the current process the caller's, irrevocably, keeping `caps` as
    /// ambient capabilities, which survive exec
    pub fn become_caller(&self, caps: &[u32]) -> io::Result<()> {
        let set_ids = || {
            check(unsafe { libc::setgroups(self.gids.len(), self.gids.as_ptr()) })?;
            check(unsafe { libc::setresgid(self.gid, self.gid, self.gid) })?;
            check(unsafe { libc::setresuid(self.uid, self.uid, self.uid) }).map(drop)
        };
        if caps.is_empty() {
            return set_ids();
        }
        prctl(libc::PR_SET_KEEPCAPS, [1, 0, 0, 0])?;
        set_ids()?;
        let mask = caps.iter().fold(0u64, |mask, cap| mask | 1 << cap);
        set_capabilities(mask)?;
        for &cap in caps {
            let raise = libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong;
            prctl(libc::PR_CAP_AMBIENT, [raise, cap.into(), 0, 0])?;
        }
        prctl(libc::PR_SET_KEEPCAPS, [0, 0, 0, 0]).map(drop)
    }

    /// Runs `access` with the caller's effective ids, from a process that became root after
    /// the caller started it, so that has the caller's groups still
    pub fn with_ids<T>(&self, access: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        with_effective_ids(self.uid, self.gid, access)
    }

    /// Makes the caller's ids the real ones of the current process, keeping root's as the
    /// effective and saved ones: how a setuid program the caller starts has them
    pub fn take_setuid_ids(&self) -> io::Result<()> {
        check(unsafe { libc::setgroups(self.gids.len(), self.gids.as_ptr()) })?;
        check(unsafe { libc::setresgid(self.gid, 0, 0) })?;
        check(unsafe { libc::setresuid(self.uid, 0, 0) }).map(drop)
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
    prctl(libc::PR_SET_DUMPABLE, [1, 0, 0, 0]).map(drop)
}
