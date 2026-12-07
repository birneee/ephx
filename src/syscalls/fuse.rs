//! The FUSE filesystem the guardian serves, mounted nowhere, through which programs write files
//! below /proc and /sys: a write through any descriptor, also one a shell moved to stdout,
//! waits for the guardian, which has the shim check and apply it as root

use std::{
    fs::{self, File},
    io::{self, Read, Write as _},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};

use crate::sys::{self, Caller};

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const RELEASE: u32 = 18;
const INIT: u32 = 26;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;

/// What one write may carry, a page as sysfs takes; longer ones come as several
const MAX_WRITE: u32 = 4096;
/// At least `FUSE_MIN_READ_BUFFER`
const REQUEST_BUFFER: usize = 16384;
/// Reads and writes go to the server one by one, never through the page cache
const FOPEN_DIRECT_IO: u32 = 1;
/// Closing sends no FLUSH: the guardian closes its copy of each file it hands to a program, and
/// would wait for itself, the server
// todo: Linux before 5.17 ignores it, so there the guardian's first close may wait forever
const FOPEN_NOFLUSH: u32 = 1 << 5;
const IN_HEADER: usize = 40;
/// `struct fuse_write_in`, which the data of a write follows
const WRITE_IN: usize = 40;

#[repr(C)]
struct OutHeader {
    len: u32,
    error: i32,
    unique: u64,
}

#[repr(C)]
struct InitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    max_pages: u16,
    map_alignment: u16,
    flags2: u32,
    unused: [u32; 7],
}

#[repr(C)]
struct Attr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    flags: u32,
}

#[repr(C)]
struct EntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: Attr,
}

#[repr(C)]
struct AttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: Attr,
}

#[repr(C)]
struct OpenOut {
    fh: u64,
    open_flags: u32,
    backing_id: i32,
}

#[repr(C)]
struct WriteOut {
    size: u32,
    padding: u32,
}

/// The bytes of `value`, a struct of the protocol without padding
fn bytes<T>(value: &T) -> &[u8] {
    // SAFETY: the protocol's structs are plain data without padding
    unsafe { std::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

/// A program's write, which waits for `Server::answer`
pub struct Write {
    pub unique: u64,
    pub path: String,
    pub data: Vec<u8>,
    pub uid: u32,
    pub pid: u32,
}

/// The connection to the kernel and the mount, whose root holds the files programs opened
pub struct Server {
    device: File,
    mount: OwnedFd,
    /// The files by node id, from 1, the root, as the programs named them
    nodes: Vec<PathBuf>,
}

impl Server {
    pub fn new() -> io::Result<Server> {
        let device = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/fuse")?;
        let context = sys::fsopen("fuse")?;
        let fd = device.as_raw_fd().to_string();
        for (key, value) in [
            ("fd", fd.as_str()),
            ("rootmode", "40000"),
            ("user_id", "0"),
            ("group_id", "0"),
        ] {
            sys::fsconfig_string(context.as_fd(), key, value)?;
        }
        // the caller's processes get the files the guardian opened for them
        for flag in ["default_permissions", "allow_other"] {
            sys::fsconfig_flag(context.as_fd(), flag)?;
        }
        let mount = sys::fsmount(context.as_fd())?;
        Ok(Server {
            device,
            mount,
            nodes: vec![PathBuf::from("/")],
        })
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }

    /// The mount's root, which holds the registered files
    pub fn mount(&self) -> BorrowedFd<'_> {
        self.mount.as_fd()
    }

    /// Answers the waiting requests and returns the writes, which wait for `answer`; reads are
    /// served from the files, read as `caller`
    pub fn serve(&mut self, caller: &Caller) -> io::Result<Vec<Write>> {
        let mut writes = vec![];
        let mut buffer = vec![0u8; REQUEST_BUFFER];
        loop {
            let len = match (&self.device).read(&mut buffer) {
                Ok(len) => len,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(writes),
                // interrupted before it was read
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(e),
            };
            let request = &buffer[..len];
            let u32_at =
                |offset: usize| u32::from_ne_bytes(request[offset..][..4].try_into().unwrap());
            let u64_at =
                |offset: usize| u64::from_ne_bytes(request[offset..][..8].try_into().unwrap());
            let (opcode, unique, node) = (u32_at(4), u64_at(8), u64_at(16));
            match opcode {
                FORGET | BATCH_FORGET | INTERRUPT => {}
                INIT => self.reply_with(unique, Ok(init(u32_at(IN_HEADER + 4))))?,
                LOOKUP => {
                    let name = request[IN_HEADER..]
                        .split(|&b| b == 0)
                        .next()
                        .unwrap_or_default();
                    let entry = self.lookup(node, &String::from_utf8_lossy(name));
                    self.reply_with(unique, entry)?;
                }
                GETATTR => {
                    let attr = self.attr(node).map(|attr| AttrOut {
                        attr_valid: 0,
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr,
                    });
                    self.reply_with(unique, attr)?;
                }
                OPEN => {
                    let open = OpenOut {
                        fh: 0,
                        open_flags: FOPEN_DIRECT_IO | FOPEN_NOFLUSH,
                        backing_id: 0,
                    };
                    self.reply_with(unique, Ok(open))?;
                }
                READ => {
                    let (offset, size) = (u64_at(IN_HEADER + 8), u32_at(IN_HEADER + 16));
                    let read = self.read(caller, node, offset, size as usize);
                    self.reply(unique, read.as_deref().map_err(|&errno| errno))?;
                }
                WRITE => {
                    let size = u32_at(IN_HEADER + 16) as usize;
                    let Some(path) = self.path(node) else {
                        self.reply(unique, Err(libc::ENOENT))?;
                        continue;
                    };
                    writes.push(Write {
                        unique,
                        path: path.to_string_lossy().into_owned(),
                        data: request[IN_HEADER + WRITE_IN..][..size].to_vec(),
                        uid: u32_at(24),
                        pid: u32_at(32),
                    });
                }
                RELEASE | DESTROY => self.reply(unique, Ok(&[]))?,
                _ => self.reply(unique, Err(libc::ENOSYS))?,
            }
        }
    }

    /// Answers write `unique` with the bytes written, or an error
    pub fn answer(&self, unique: u64, written: Result<u32, i32>) -> io::Result<()> {
        let written = written.map(|size| WriteOut { size, padding: 0 });
        self.reply_with(unique, written)
    }

    /// Replies with `result`, a struct of the protocol, or an errno
    fn reply_with<T>(&self, unique: u64, result: Result<T, i32>) -> io::Result<()> {
        self.reply(unique, result.as_ref().map(bytes).map_err(|&errno| errno))
    }

    fn reply(&self, unique: u64, result: Result<&[u8], i32>) -> io::Result<()> {
        let (payload, error) = match result {
            Ok(payload) => (payload, 0),
            Err(errno) => (&[][..], -errno),
        };
        let header = OutHeader {
            len: (size_of::<OutHeader>() + payload.len()) as u32,
            error,
            unique,
        };
        let message = [bytes(&header), payload].concat();
        match (&self.device).write(&message) {
            // the request was interrupted and is gone
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            written => written.map(drop),
        }
    }

    fn path(&self, node: u64) -> Option<&PathBuf> {
        self.nodes.get((node as usize).checked_sub(1)?)
    }

    /// Adds the file at `path`, as a program named it, returning its name in the root
    pub fn register(&mut self, path: &str) -> String {
        let nodeid = match self
            .nodes
            .iter()
            .position(|known| known.as_os_str() == path)
        {
            Some(index) => index + 1,
            None => {
                self.nodes.push(PathBuf::from(path));
                self.nodes.len()
            }
        };
        nodeid.to_string()
    }

    /// The entry of a registered file, named by its node id in the root
    fn lookup(&mut self, node: u64, name: &str) -> Result<EntryOut, i32> {
        let nodeid: u64 = name.parse().map_err(|_| libc::ENOENT)?;
        if node != 1 || nodeid == 1 {
            return Err(libc::ENOENT);
        }
        let attr = self.attr(nodeid)?;
        Ok(EntryOut {
            nodeid,
            generation: 0,
            entry_valid: 0,
            attr_valid: 0,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr,
        })
    }

    fn attr(&self, node: u64) -> Result<Attr, i32> {
        attr(self.path(node).ok_or(libc::ENOENT)?)
    }

    fn read(&self, caller: &Caller, node: u64, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        let path = self.path(node).ok_or(libc::ENOENT)?;
        let read = caller.with_ids(|| {
            let mut buffer = vec![0u8; size];
            let len = File::open(path)?.read_at(&mut buffer, offset)?;
            buffer.truncate(len);
            Ok(buffer)
        });
        read.map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }
}

/// The answer to `INIT` from a kernel of protocol minor `minor`
fn init(minor: u32) -> InitOut {
    InitOut {
        major: 7,
        minor: minor.min(31),
        max_readahead: 0,
        flags: 0,
        max_background: 16,
        congestion_threshold: 12,
        max_write: MAX_WRITE,
        time_gran: 1,
        max_pages: 1,
        map_alignment: 0,
        flags2: 0,
        unused: [0; 7],
    }
}

/// The attributes of the file at `path`
fn attr(path: &std::path::Path) -> Result<Attr, i32> {
    let metadata = fs::metadata(path).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    Ok(Attr {
        ino: metadata.ino(),
        size: metadata.size(),
        blocks: metadata.blocks(),
        atime: metadata.atime() as u64,
        mtime: metadata.mtime() as u64,
        ctime: metadata.ctime() as u64,
        atimensec: metadata.atime_nsec() as u32,
        mtimensec: metadata.mtime_nsec() as u32,
        ctimensec: metadata.ctime_nsec() as u32,
        mode: metadata.mode(),
        nlink: metadata.nlink() as u32,
        uid: metadata.uid(),
        gid: metadata.gid(),
        rdev: metadata.rdev() as u32,
        blksize: metadata.blksize() as u32,
        flags: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_have_the_kernels_sizes() {
        assert_eq!(size_of::<OutHeader>(), 16);
        assert_eq!(size_of::<InitOut>(), 64);
        assert_eq!(size_of::<Attr>(), 88);
        assert_eq!(size_of::<EntryOut>(), 128);
        assert_eq!(size_of::<AttrOut>(), 104);
        assert_eq!(size_of::<OpenOut>(), 16);
        assert_eq!(size_of::<WriteOut>(), 8);
    }
}
