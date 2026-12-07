//! Writes to files below /proc/sys, /sys and /proc by any program: `open`, which the guardian
//! runs for a program opening such a file for writing, and `tee`, which it runs for each write
//! to the file it handed out

use std::{
    fs,
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd},
};

use super::{Result, Shim, refuse};
use crate::{
    config, irq,
    key::{self, Key},
    sys,
};

/// Where the guardian passes the `open` shim the mount of its FUSE filesystem
const FILES: i32 = 3;

/// What a write to a file changes: a sysctl, by its canonical name, or another file below
/// /sys or /proc
enum Target {
    Sysctl(String),
    File(String),
}

/// Whether `path` is absolute, without empty, `.` or `..` components
fn is_plain(path: &str) -> bool {
    let plain = |part: &str| !["", ".", ".."].contains(&part);
    path.starts_with('/') && path.split('/').skip(1).all(plain)
}

fn is_below_sys_or_proc(path: &str) -> bool {
    path.starts_with("/sys/") || path.starts_with("/proc/")
}

fn target(path: &str) -> Result<Target> {
    if !is_plain(path) {
        return refuse(format!("{path} must be an absolute path without . and .."));
    }
    if let Some(relative) = path.strip_prefix("/proc/sys/") {
        return Ok(Target::Sysctl(key::sysctl_name(&format!("/{relative}"))));
    }
    match is_below_sys_or_proc(path) {
        true => Ok(Target::File(path.into())),
        false => refuse(format!(
            "only files below /proc and /sys can be written, not {path}"
        )),
    }
}

/// `open FILE w|rw NAME`: checks the policy allows writing the file at all, and sends it, opened
/// as `NAME` on the guardian's FUSE filesystem, over stdout; the value of each write is checked
/// by `tee`
pub fn open(shim: &Shim, args: &[String]) -> Result<i32> {
    let [path, access, name] = args else {
        return refuse("open needs a file, w or rw, and its name");
    };
    // only a file of the guardian's filesystem, by the name it gave it
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
        return refuse(format!("{name} is not a name the guardian gives"));
    }
    match target(path)? {
        Target::Sysctl(name) => {
            shim.check_sysctl_file(&name)?;
            shim.rules.may_set_sysctl(&name).or_else(refuse)?;
        }
        Target::File(path) => shim.check_file(&path)?,
    }
    let access = match access.as_str() {
        "rw" => libc::O_RDWR,
        _ => libc::O_WRONLY,
    };
    let name = sys::c_string(name)?;
    let flags = access | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
    let opened = sys::owned(unsafe { libc::openat(FILES, name.as_ptr(), flags) })?;
    // SAFETY: the guardian made stdout a socket for it
    let stdout = unsafe { BorrowedFd::borrow_raw(1) };
    sys::send_with_fd(stdout, b"f", Some(opened.as_fd()))?;
    Ok(0)
}

/// `tee FILE`: checks and applies the value on stdin, written to the file
pub fn tee(shim: &Shim, args: &[String]) -> Result<i32> {
    let [path] = args else {
        return refuse("tee needs a file");
    };
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let value = key::normalize(&input);
    let key = match target(path)? {
        Target::Sysctl(name) => {
            shim.check_sysctl_file(&name)?;
            shim.rules.allows_sysctl(&name, &value).or_else(refuse)?;
            Key::Sysctl { name }
        }
        Target::File(path) => {
            shim.check_file(&path)?;
            Key::File { path }
        }
    };
    let (key, value) = irq::stable_key(key, value);
    let observed = autoloaded_module(&key, &value).into_iter().collect();
    shim.apply(vec![(key, value)], observed)?;
    Ok(0)
}

impl Shim {
    /// Checks what writing sysctl `name` changes, whatever the value
    fn check_sysctl_file(&self, name: &str) -> Result<()> {
        check_sysctl_name(name)?;
        check_restorable(&key::sysctl_path(name))?;
        let parts: Vec<_> = name.split('.').collect();
        if let ["net", "ipv4" | "ipv6", "conf" | "neigh", interface, ..] = parts[..] {
            self.check_unprotected(&interface.replace('/', "."))?;
        }
        Ok(())
    }

    fn check_file(&self, path: &str) -> Result<()> {
        check_restorable(path)?;
        let parts: Vec<_> = path.split('/').collect();
        for pair in parts.windows(2) {
            if pair[0] == "net" {
                self.check_unprotected(pair[1])?;
            }
        }
        self.rules.allows_file(path).or_else(refuse)?;
        // the file an allowed path leads to through the symlinks of /sys and /proc, resolved
        // as the caller, so that the answer shows nothing only root may see
        let resolved = sys::with_real_ids(|| fs::canonicalize(path))?;
        let resolved = resolved.to_string_lossy();
        if !is_below_sys_or_proc(&resolved) {
            return refuse(format!(
                "{path} leads to {resolved}, outside /sys and /proc"
            ));
        }
        check_restorable(&resolved)
    }
}

/// Files that trigger an action instead of holding state, so writes to them can't be rolled back
const ACTIONS: [&str; 5] = [
    "/proc/sys/vm/drop_caches",
    "/proc/sys/vm/compact_memory",
    "/proc/sys/net/ipv4/route/flush",
    "/proc/sys/net/ipv6/route/flush",
    "/proc/sysrq-trigger",
];

/// Files whose write changes more than the file, which ephx can't journal and restore
const SIDE_EFFECTS: [(&str, &str); 10] = [
    (
        "/proc/sys/net/ipv4/ip_forward",
        "sets the forwarding of every interface",
    ),
    (
        "/proc/sys/net/ipv4/conf/all/forwarding",
        "sets the forwarding of every interface",
    ),
    (
        "/proc/sys/net/ipv6/conf/all/forwarding",
        "sets the forwarding of every interface and drops routes learned from routers",
    ),
    (
        "/proc/sys/net/ipv6/conf/*/disable_ipv6",
        "drops the interface's IPv6 addresses and routes",
    ),
    (
        "/proc/sys/net/ipv6/conf/*/addr_gen_mode",
        "regenerates the interface's IPv6 addresses",
    ),
    (
        "/sys/devices/system/cpu/cpu*/online",
        "moves interrupts and cpusets off the cpu, and onlining doesn't move them back",
    ),
    (
        "/sys/devices/system/cpu/smt/control",
        "takes cpus offline, see cpu*/online",
    ),
    (
        "/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor",
        "resets the governor's tunables",
    ),
    (
        "/sys/devices/system/cpu/cpufreq/policy*/scaling_governor",
        "resets the governor's tunables",
    ),
    (
        "/sys/devices/system/cpu/intel_pstate/status",
        "switches the cpufreq driver, resetting its settings",
    ),
];

/// Refuses a sysctl whose path leaves /proc/sys: its name has an empty, `.` or `..`
/// component, like `net.ipv4.conf.//.ip_forward`
fn check_sysctl_name(name: &str) -> Result<()> {
    match is_plain(&key::sysctl_path(name)) {
        true => Ok(()),
        false => refuse(format!("{name} is not the name of a sysctl")),
    }
}

/// Refuses writes to actions and to files with side effects
fn check_restorable(path: &str) -> Result<()> {
    if ACTIONS.contains(&path) {
        return refuse(format!(
            "{path} is an action, there is nothing to roll back"
        ));
    }
    match SIDE_EFFECTS
        .iter()
        .find(|(pattern, _)| config::matches(pattern, path, '/'))
    {
        Some((_, effect)) => refuse(format!(
            "writing {path} {effect}, which ephx couldn't roll back"
        )),
        None => Ok(()),
    }
}

/// The module the kernel loads for a sysctl's value, like `tcp_bbr` for
/// `net.ipv4.tcp_congestion_control = bbr`, which the rollback unloads again
fn autoloaded_module(key: &Key, value: &str) -> Option<Key> {
    let prefix = match key {
        Key::Sysctl { name } if name == "net.ipv4.tcp_congestion_control" => "tcp_",
        Key::Sysctl { name } if name == "net.core.default_qdisc" => "sch_",
        _ => return None,
    };
    let plain = value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    plain.then(|| Key::modprobe(&format!("{prefix}{value}"), vec![]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_paths_to_targets() {
        assert!(
            matches!(target("/proc/sys/net/core/rmem_max"), Ok(Target::Sysctl(name)) if name == "net.core.rmem_max")
        );
        assert!(matches!(target("/sys/x"), Ok(Target::File(path)) if path == "/sys/x"));
        assert!(target("/etc/passwd").is_err());
        assert!(target("/sys/../etc/passwd").is_err());
        assert!(target("/sys//x").is_err());
        assert!(target("/sys/./x").is_err());
        assert!(target("/proc/sys/net/ipv4/conf/./ip_forward").is_err());
    }

    #[test]
    fn refuses_sysctls_leaving_proc_sys() {
        for name in [
            "net.core.rmem_max",
            "net/ipv4/conf/eth0.5/mtu",
            "kernel.pid_max",
        ] {
            assert!(check_sysctl_name(&key::sysctl_name(name)).is_ok(), "{name}");
        }
        for name in [
            "net/../../etc/shadow",
            "net..core",
            "net.ipv4.conf.//.ip_forward",
            "/etc/passwd/..",
            ".",
        ] {
            assert!(
                check_sysctl_name(&key::sysctl_name(name)).is_err(),
                "{name}"
            );
        }
    }
}
