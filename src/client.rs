//! What an experiment does to get what its session grants at the session's socket: a BPF token
//! to load and attach programs with, and AF_XDP sockets.
//!
//! A request is one line over the unix stream socket, the reply one message carrying the
//! granted file descriptor or an error text. Asking moves the process into the session.

use std::{
    io::{self, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
};

use crate::sys;
pub use crate::sys::unshare_user_namespace;

/// Where a session listens
pub const SOCKET: &str = "/run/ephx/socket";

/// Asks for a bpffs mounted for the asker's user namespace, from which it creates its token
pub const TOKEN: &str = "token";
/// Asks for a new AF_XDP socket
pub const AF_XDP: &str = "af_xdp";
/// The option of `AF_XDP`, `busy_poll_budget=N`, for a socket that prefers busy polling and
/// handles up to N packets per poll
pub const BUSY_POLL_BUDGET: &str = "busy_poll_budget";

pub const OK: &str = "ok";
/// Prefix of a refusal, followed by the reason
pub const ERROR: &str = "error: ";

/// Asks the session at `socket` for `TOKEN` or `AF_XDP`, and returns the granted descriptor
pub fn request(socket: &Path, what: &str) -> io::Result<OwnedFd> {
    let mut conn = UnixStream::connect(socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => io::Error::new(
            e.kind(),
            format!("no ephx session is granting at {}: {e}", socket.display()),
        ),
        _ => e,
    })?;
    writeln!(conn, "{what}")?;
    let mut reply = [0; 512];
    let (len, fd) = sys::recv_with_fd(conn.as_fd(), &mut reply)?;
    let reply = String::from_utf8_lossy(&reply[..len]);
    match (reply.strip_prefix(ERROR), fd) {
        (Some(reason), _) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            reason.to_owned(),
        )),
        (None, Some(fd)) if reply == OK => Ok(fd),
        _ => Err(io::Error::other(format!("unexpected reply {reply:?}"))),
    }
}

/// A BPF token from the session at `socket`; the caller must be in a user namespace of its
/// own, as after `unshare_user_namespace`
pub fn token(socket: &Path) -> io::Result<OwnedFd> {
    let mount = request(socket, TOKEN)?;
    let bpffs = sys::open_directory(mount.as_fd())?;
    sys::bpf_token_create(bpffs.as_fd())
}

/// A new AF_XDP socket from the session at `socket`
pub fn af_xdp_socket(socket: &Path) -> io::Result<OwnedFd> {
    request(socket, AF_XDP)
}

/// A new AF_XDP socket from the session at `socket` that prefers busy polling
/// (`SO_PREFER_BUSY_POLL`) and handles up to `budget` packets, at least 1, per poll
/// (`SO_BUSY_POLL_BUDGET`), options that need CAP_NET_ADMIN; `SO_BUSY_POLL` the caller sets
pub fn af_xdp_socket_busy_poll(socket: &Path, budget: u16) -> io::Result<OwnedFd> {
    request(socket, &format!("{AF_XDP} {BUSY_POLL_BUDGET}={budget}"))
}
