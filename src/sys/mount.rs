//! Filesystem contexts, mounts and the namespaces they live in

use std::{
    ffi::{CStr, CString},
    fs, io,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd},
    path::Path,
    ptr,
};

use super::{c_path, c_string, check, owned, proc_path, real_gid, real_uid, same_file};

const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSCONFIG_SET_FLAG: libc::c_uint = 0;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;

/// A filesystem context for `fs`, created in the caller's user namespace
pub fn fsopen(fs: &str) -> io::Result<OwnedFd> {
    let fs = c_string(fs)?;
    owned(unsafe { libc::syscall(libc::SYS_fsopen, fs.as_ptr(), FSOPEN_CLOEXEC) })
}

fn fsconfig(
    context: BorrowedFd,
    command: libc::c_uint,
    key: Option<&CStr>,
    value: Option<&CStr>,
) -> io::Result<()> {
    let pointer = |c: Option<&CStr>| c.map_or(ptr::null(), CStr::as_ptr);
    check(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            command,
            pointer(key),
            pointer(value),
            0,
        )
    })
    .map(drop)
}

pub fn fsconfig_string(context: BorrowedFd, key: &str, value: &str) -> io::Result<()> {
    let (key, value) = (c_string(key)?, c_string(value)?);
    fsconfig(context, FSCONFIG_SET_STRING, Some(&key), Some(&value))
}

pub fn fsconfig_flag(context: BorrowedFd, key: &str) -> io::Result<()> {
    fsconfig(context, FSCONFIG_SET_FLAG, Some(&c_string(key)?), None)
}

/// Creates the superblock and mounts it nowhere, returning the mount's root
pub fn fsmount(context: BorrowedFd) -> io::Result<OwnedFd> {
    fsconfig(context, FSCONFIG_CMD_CREATE, None, None)?;
    let fd = context.as_raw_fd();
    owned(unsafe { libc::syscall(libc::SYS_fsmount, fd, FSMOUNT_CLOEXEC, 0) })
}

/// `dir` opened for reading, as a mount from `fsmount` is only an `O_PATH` descriptor
pub fn open_directory(dir: BorrowedFd) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    owned(unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), flags) })
}

/// Whether `namespace` is the caller's own user namespace
pub fn is_own_user_namespace(namespace: BorrowedFd) -> io::Result<bool> {
    let namespace = fs::metadata(proc_path(namespace))?;
    Ok(same_file(&namespace, &fs::metadata("/proc/self/ns/user")?))
}

/// Moves the calling process, which must be single-threaded, into `namespace`
pub fn enter_user_namespace(namespace: BorrowedFd) -> io::Result<()> {
    check(unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWUSER) }).map(drop)
}

/// Moves the calling process, which must be single-threaded, into a new user namespace in which it
/// has every capability, keeping its uid and gid
pub fn unshare_user_namespace() -> io::Result<()> {
    let (uid, gid) = (real_uid(), real_gid());
    check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
}

/// Gives the calling process a mount namespace of its own, owned by its user namespace
pub fn unshare_mount_namespace() -> io::Result<()> {
    check(unsafe { libc::unshare(libc::CLONE_NEWNS) }).map(drop)
}

/// `mount(2)`, without a source or filesystem type where `None`
pub fn mount(
    source: Option<&Path>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let source = source.map(c_path).transpose()?;
    let fstype = fstype.map(c_string).transpose()?;
    let data = data.map(c_string).transpose()?;
    let pointer = |c: &Option<CString>| c.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    check(unsafe {
        libc::mount(
            pointer(&source),
            c_path(target)?.as_ptr(),
            pointer(&fstype),
            flags,
            pointer(&data).cast(),
        )
    })
    .map(drop)
}

/// Makes `root`, a mount, the calling process's root, and detaches the old one
pub fn pivot_root(root: &Path) -> io::Result<()> {
    std::env::set_current_dir(root)?;
    // the old root is stacked below the new one, from where it is detached
    check(unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) })?;
    detach(Path::new("."))?;
    std::env::set_current_dir("/")
}

/// Unmounts the mount at `path` and those below it, lazily
pub fn detach(path: &Path) -> io::Result<()> {
    check(unsafe { libc::umount2(c_path(path)?.as_ptr(), libc::MNT_DETACH) }).map(drop)
}

/// `MOUNT_ATTR_NOSUID`, for `bind_over`
pub const MOUNT_NOSUID: u64 = 0x2;

/// `mount_setattr(2)`: sets the attributes `set` and clears `clear` on the mount at `path`
/// below `dir`, and with `AT_RECURSIVE` in `flags` on those below it
fn mount_setattr(
    dir: RawFd,
    path: &CStr,
    flags: libc::c_int,
    set: u64,
    clear: u64,
) -> io::Result<()> {
    /// `struct mount_attr`
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    let attr = MountAttr {
        attr_set: set,
        attr_clr: clear,
        propagation: 0,
        userns_fd: 0,
    };
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            dir,
            path.as_ptr(),
            flags,
            &raw const attr,
            size_of::<MountAttr>(),
        )
    })
    .map(drop)
}

/// Makes the mount at `path` and every mount below it `nosuid`
pub fn set_nosuid_recursive(path: &Path) -> io::Result<()> {
    const AT_RECURSIVE: libc::c_int = 0x8000;
    mount_setattr(
        libc::AT_FDCWD,
        &c_path(path)?,
        AT_RECURSIVE,
        MOUNT_NOSUID,
        0,
    )
}

/// Mounts the file `source` over the file `target` is open at, read-only, without device
/// files and with the mount `attributes`, like `MOUNT_NOSUID`. By the descriptor, so that it
/// lands on that file, whatever is at its path by now.
pub fn bind_over(source: &Path, target: BorrowedFd, attributes: u64) -> io::Result<()> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;
    const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;
    const MOUNT_ATTR_RDONLY: u64 = 0x1;
    const MOUNT_ATTR_NODEV: u64 = 0x4;
    let source = c_path(source)?;
    let flags = OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint;
    let tree = owned(unsafe {
        libc::syscall(libc::SYS_open_tree, libc::AT_FDCWD, source.as_ptr(), flags)
    })?;
    mount_setattr(
        tree.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH,
        MOUNT_ATTR_RDONLY | MOUNT_ATTR_NODEV | attributes,
        // what the source's mount has of them is not what this one shall have
        MOUNT_NOSUID & !attributes,
    )?;
    check(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    })
    .map(drop)
}
