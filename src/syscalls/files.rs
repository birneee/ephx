//! Files below /proc and /sys opened for writing, by any program: the `open` shim checks the
//! policy allows writing the file and opens it on the guardian's FUSE filesystem, whose
//! writes the guardian has the `tee` shim check and apply

use std::{fs, io, os::fd::RawFd};

use super::{Decision, ShimRun, Then};
use crate::{key, shim::ShimTool, sys};

/// `openat(dirfd, path, flags)` of a file below /proc or /sys for writing, emulated by the
/// `open` shim; others go to the kernel
pub fn open(pid: libc::pid_t, dirfd: RawFd, path: u64, flags: u64) -> io::Result<Decision> {
    let flags = flags as libc::c_int;
    if flags & libc::O_PATH != 0 {
        return Ok(Decision::Continue);
    }
    let path = sys::read_string(pid, path, libc::PATH_MAX as usize)?;
    let Ok(path) = String::from_utf8(path) else {
        return Ok(Decision::Continue);
    };
    let Some(path) = emulated(&absolute(pid, dirfd, &path)?) else {
        return Ok(Decision::Continue);
    };
    let access = match flags & libc::O_ACCMODE {
        libc::O_RDWR => "rw",
        _ => "w",
    };
    let run = ShimRun {
        invoked: format!("open({})", key::quote(&path)),
        tool: ShimTool::Open,
        args: vec![path, access.to_owned()],
        input: vec![],
    };
    let cloexec = flags & libc::O_CLOEXEC != 0;
    Ok(Decision::Emulate(run, Then::Install { cloexec }))
}

/// `path` as opened relative to `dirfd` by process `pid`
fn absolute(pid: libc::pid_t, dirfd: RawFd, path: &str) -> io::Result<String> {
    if path.starts_with('/') {
        return Ok(path.to_owned());
    }
    let base = match dirfd {
        libc::AT_FDCWD => fs::read_link(format!("/proc/{pid}/cwd"))?,
        dirfd => fs::read_link(format!("/proc/{pid}/fd/{dirfd}"))?,
    };
    Ok(format!(
        "{}/{path}",
        base.to_string_lossy().trim_end_matches('/')
    ))
}

/// `path` if it is one ephx emulates writes to: a plain path below /sys or /proc, but not
/// below a process's directory, which would mean the shim's own. The shim resolves it as the
/// caller and checks where it leads; others go to the kernel, which refuses the caller.
fn emulated(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
    if parts.len() < 2 || parts.iter().any(|part| ["", ".", ".."].contains(part)) {
        return None;
    }
    let process = |part: &str| {
        ["self", "thread-self"].contains(&part) || part.chars().all(|c| c.is_ascii_digit())
    };
    match parts[0] {
        "sys" => Some(path.to_owned()),
        "proc" if !process(parts[1]) => Some(path.to_owned()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulates_plain_paths_below_sys_and_proc() {
        for path in [
            "/proc/sys/net/core/rmem_max",
            "/sys/class/net/eth2/queues/rx-0/rps_cpus",
            "/proc/irq/24/smp_affinity_list",
        ] {
            assert_eq!(emulated(path).as_deref(), Some(path), "{path}");
        }
        for path in [
            "/tmp/log",
            "/sys",
            "/proc/self/oom_score_adj",
            "/proc/thread-self/attr/current",
            "/proc/1/cwd/x",
            "/proc/sys/net/ipv4/conf/./../ip_forward",
            "/sys//x",
            "/sys/x/",
            "relative/sys/x",
        ] {
            assert_eq!(emulated(path), None, "{path}");
        }
    }
}
