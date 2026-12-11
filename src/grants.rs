//! The session's socket, where processes of the session's user get what the policy grants
//! without capabilities: a BPF token and AF_XDP sockets; `client` is their side of it.
//!
//! A BPF token lets a process load BPF programs, create maps and attach them without CAP_BPF
//! or CAP_NET_ADMIN, within what root delegated in the bpffs the token comes from. Only root
//! can create such a bpffs, and the token only works in the user namespace owning it, which
//! must not be the host's. So the guardian mounts one for the asker's user namespace, with
//! the delegation options of the policy. AF_XDP sockets need CAP_NET_RAW only to be created,
//! so the guardian creates them and the asker binds them.
//!
//! A process asking there may run outside the session, as in a user namespace, where the
//! setuid ephx and ambient capabilities don't work. The guardian moves it into the session's
//! cgroup, so that it is stopped with the session and what it got ends with it.

use std::{
    fs, io,
    io::Read,
    num::NonZeroU16,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    client,
    config::Config,
    history::Event,
    journal::{Granted, Session},
    lsm,
    state::State,
    sys::{self, Caller},
};

/// What the policy lets the session's user ask for
#[derive(Default)]
pub struct Permissions {
    /// bpffs delegation options and their values, as `delegate_cmds` and `prog_load:map_create`
    pub delegate: Vec<(String, String)>,
    pub af_xdp: bool,
    /// The locked memory limit the asker gets, for AF_XDP's UMEM
    pub memlock: Option<u64>,
}

/// How long a process may take to send its request and take the reply, as the guardian
/// serves nothing else meanwhile
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
/// How long the guardian waits for the journal lock a shim holds while it changes a setting
const LOCK_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest request, with room to spare
const REQUEST_LEN: usize = 64;

pub struct GrantSocket {
    listener: UnixListener,
    path: PathBuf,
    permissions: Permissions,
    /// The session's user, who must not be able to pin what a token creates
    caller: Caller,
    /// Where the kernel confines what is handed out to the policy's devices: none where it
    /// runs no BPF LSM programs, or the policy names no device
    af_xdp: Option<lsm::AfXdp>,
}

impl GrantSocket {
    /// Opens the socket, if the policy grants the session's user anything to ask for
    pub fn open(
        permissions: Permissions,
        caller: &Caller,
        af_xdp: Option<lsm::AfXdp>,
    ) -> io::Result<Option<GrantSocket>> {
        if permissions.delegate.is_empty() && !permissions.af_xdp {
            return Ok(None);
        }
        let path = PathBuf::from(client::SOCKET);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = UnixListener::bind(&path)?;
        // only the session's user may connect, also from a user namespace, which keeps the uid
        std::os::unix::fs::chown(&path, Some(caller.uid), Some(caller.gid))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(Some(GrantSocket {
            listener,
            path,
            permissions,
            caller: caller.clone(),
            af_xdp,
        }))
    }

    /// Answers the request of the process waiting at the socket
    pub fn serve(&self, config: &Config, state: &State) -> io::Result<()> {
        let (conn, _) = self.listener.accept()?;
        conn.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        let cred = sys::peer_cred(conn.as_fd())?;
        let request = read_request(&conn)?;
        let refuse = |reason: &str| {
            let reply = format!("{}{reason}", client::ERROR);
            sys::send_with_fd(conn.as_fd(), reply.as_bytes(), None)
        };
        // before anything costs the session its lock or a history entry
        match state.session()? {
            Some(session) if session.uid == cred.uid => {}
            Some(session) => return refuse(&format!("the session is {}'s", session.user)),
            None => return Ok(()),
        }
        // a shim of the session, stopped while holding the lock, must not stop the guardian
        let Some(lock) = state.try_lock_journal(LOCK_TIMEOUT)? else {
            return refuse("the session is busy changing a setting, ask again");
        };
        let Some(mut session) = state.session()? else {
            return Ok(());
        };
        let process = sys::describe_process(cred.pid);
        let result = self.grant(&conn, &cred, &session, &request);
        if let Ok(fd) = &result {
            session
                .granted
                .push(identify_handout(fd.as_fd(), &request)?);
        }
        let event = match &result {
            Ok(_) => Event::Grant {
                request,
                process: process.clone(),
            },
            Err(reason) => Event::Refused {
                invoked: format!("{request} for {process}"),
                reason: reason.clone(),
            },
        };
        if session.count_event(config.session.log.max_session_events) {
            state.log(&lock, &session, event)?;
        }
        session.store(&state.dir)?;
        match &result {
            Ok(fd) => sys::send_with_fd(conn.as_fd(), client::OK.as_bytes(), Some(fd.as_fd())),
            Err(reason) => refuse(reason),
        }
    }

    fn grant(
        &self,
        conn: &UnixStream,
        cred: &libc::ucred,
        session: &Session,
        request: &str,
    ) -> Result<OwnedFd, String> {
        let parsed = Request::parse(request)?;
        let allowed = match parsed {
            Request::Token => !self.permissions.delegate.is_empty(),
            Request::AfXdp { .. } => self.permissions.af_xdp,
        };
        if !allowed {
            return Err(format!("{request:?} is not granted"));
        }
        // AF_XDP sockets and programs of a token reach devices, which only the BPF programs
        // confine to the policy's
        let Some(af_xdp) = &self.af_xdp else {
            return Err(format!(
                "{request:?} needs the kernel's BPF LSM and a netdev rule, which confine it to the policy's devices"
            ));
        };
        // the peer is moved and given its memlock limit by pid, which the kernel takes by no
        // pidfd: traced, its pid stays its own until the end, as its parent can't reap it, and
        // the pidfd shows that the traced process is the peer
        let pidfd = sys::peer_pidfd(conn.as_fd()).map_err(|e| format!("peer pidfd: {e}"))?;
        let _traced = sys::trace(cred.pid).map_err(|e| {
            format!("tracing the asking process, to keep its pid: {e}; a debugger holds that")
        })?;
        if !sys::pidfd_is(pidfd.as_fd(), cred.pid) {
            return Err("the asking process is gone".into());
        }
        fs::write(session.cgroup.join("cgroup.procs"), cred.pid.to_string())
            .map_err(|e| format!("joining the session: {e}"))?;
        let fd = match parsed {
            Request::Token => {
                self.check_no_pinning()?;
                self.bpffs(pidfd.as_fd())?
            }
            Request::AfXdp { busy_poll_budget } => {
                let socket = sys::af_xdp_socket().map_err(|e| e.to_string())?;
                af_xdp
                    .confine(socket.as_fd())
                    .map_err(|e| format!("confining the AF_XDP socket: {e}"))?;
                // the socket binds only to devices whose rule allows AF_XDP, which allows these
                if let Some(budget) = busy_poll_budget {
                    sys::prefer_busy_poll(socket.as_fd(), budget)
                        .map_err(|e| format!("setting the busy poll options: {e}"))?;
                }
                socket
            }
        };
        if let Some(bytes) = self.permissions.memlock {
            sys::raise_memlock(cred.pid, bytes)
                .map_err(|e| format!("raising the memlock limit: {e}"))?;
        }
        Ok(fd)
    }

    /// Refuses while the session's user can write to a bpffs of the host: an object pinned
    /// there would outlive the session's processes, and so the session
    fn check_no_pinning(&self) -> Result<(), String> {
        let mounts = fs::read_to_string("/proc/mounts").map_err(|e| e.to_string())?;
        let bpffs = mounts.lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (_, dir, kind) = (fields.next()?, fields.next()?, fields.next()?);
            (kind == "bpf").then_some(dir)
        });
        for mount in bpffs {
            if let Some(dir) = writable_directory(Path::new(mount), &self.caller) {
                return Err(format!(
                    "{} can write to the bpffs directory {}, where a BPF object could be pinned and outlive the session",
                    self.caller.user,
                    dir.display()
                ));
            }
        }
        Ok(())
    }

    /// A bpffs for the user namespace of the peer `pidfd` with the policy's delegation
    /// options, mounted nowhere; the peer creates its token from it
    fn bpffs(&self, pidfd: BorrowedFd) -> Result<OwnedFd, String> {
        let namespace =
            sys::user_namespace(pidfd).map_err(|e| format!("peer user namespace: {e}"))?;
        if sys::is_own_user_namespace(namespace.as_fd()).map_err(|e| e.to_string())? {
            return Err(
                "a token only works in a user namespace of its own, see unshare(CLONE_NEWUSER)"
                    .into(),
            );
        }
        let context =
            fsopen_in(namespace).map_err(|e| format!("bpffs in the peer's user namespace: {e}"))?;
        for (key, value) in &self.permissions.delegate {
            sys::fsconfig_string(context.as_fd(), key, value)
                .map_err(|e| format!("{key}={value}: {e}"))?;
        }
        sys::fsmount(context.as_fd()).map_err(|e| format!("mounting the bpffs: {e}"))
    }
}

impl AsFd for GrantSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl Drop for GrantSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// What a process asks for at the session's socket, as `client` writes it
#[derive(Debug, PartialEq)]
enum Request {
    Token,
    AfXdp { busy_poll_budget: Option<u16> },
}

impl Request {
    fn parse(line: &str) -> Result<Request, String> {
        let budget = |option: &str| {
            let budget = option
                .strip_prefix(client::BUSY_POLL_BUDGET)?
                .strip_prefix('=')?;
            budget.parse::<NonZeroU16>().ok()
        };
        match line.split_once(' ') {
            None if line == client::TOKEN => Ok(Request::Token),
            None if line == client::AF_XDP => Ok(Request::AfXdp {
                busy_poll_budget: None,
            }),
            Some((client::AF_XDP, option)) => match budget(option) {
                Some(budget) => Ok(Request::AfXdp {
                    busy_poll_budget: Some(budget.get()),
                }),
                None => Err(format!(
                    "{option:?}: an AF_XDP socket takes `{}=N`, N from 1 to 65535",
                    client::BUSY_POLL_BUDGET
                )),
            },
            _ => Err(format!("{line:?} is not granted")),
        }
    }
}

/// The first directory at or below `dir` that `caller` may create entries in
fn writable_directory(dir: &Path, caller: &Caller) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(dir).ok()?;
    if !metadata.is_dir() {
        return None;
    }
    let mode = metadata.mode();
    let writable = mode & 0o002 != 0
        || (mode & 0o200 != 0 && metadata.uid() == caller.uid)
        || (mode & 0o020 != 0 && caller.gids.contains(&metadata.gid()));
    if writable {
        return Some(dir.to_owned());
    }
    fs::read_dir(dir)
        .ok()?
        .flatten()
        .find_map(|entry| writable_directory(&entry.path(), caller))
}

/// The line the peer of `conn` sends, within `REQUEST_TIMEOUT` however slowly it sends it
fn read_request(conn: &UnixStream) -> io::Result<String> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut request = Vec::new();
    let mut conn = conn;
    while !request.contains(&b'\n') && request.len() < REQUEST_LEN {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        conn.set_read_timeout(Some(left))?;
        let mut buf = [0; REQUEST_LEN];
        match conn.read(&mut buf)? {
            0 => break,
            len => request.extend_from_slice(&buf[..len]),
        }
    }
    Ok(String::from_utf8_lossy(&request).trim().to_owned())
}

/// A bpffs context owned by `namespace`, opened by a child process, as entering a user namespace
/// can't be undone; setting the delegation options needs this process's privileges
fn fsopen_in(namespace: OwnedFd) -> io::Result<OwnedFd> {
    let (parent, child) = UnixStream::pair()?;
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            // fsopen needs CAP_SYS_ADMIN over the mount namespace too, so one owned by the
            // entered user namespace
            let context = sys::enter_user_namespace(namespace.as_fd())
                .and_then(|()| sys::unshare_mount_namespace())
                .and_then(|()| sys::fsopen("bpf"));
            let sent = match context {
                // a stream socket only passes descriptors along with at least one byte
                Ok(context) => sys::send_with_fd(child.as_fd(), b"+", Some(context.as_fd())),
                Err(e) => sys::send_with_fd(child.as_fd(), e.to_string().as_bytes(), None),
            };
            unsafe { libc::_exit(sent.is_err().into()) }
        }
        pid => {
            drop(child);
            // the peer's user namespace could stop the child
            parent.set_read_timeout(Some(REQUEST_TIMEOUT))?;
            let mut error = [0; 256];
            let received = sys::recv_with_fd(parent.as_fd(), &mut error);
            // it has sent its answer or never will; stopped, it would keep waitpid waiting
            let _ = sys::kill(pid, libc::SIGKILL);
            let mut status = 0;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            let (len, context) = received?;
            match (context, len) {
                (Some(context), _) => Ok(context),
                (None, 0) => Err(io::Error::other(format!(
                    "the child exited with status {status:#x}"
                ))),
                (None, len) => Err(io::Error::other(
                    String::from_utf8_lossy(&error[..len]).into_owned(),
                )),
            }
        }
    }
}

/// What `fd`, handed out for `request`, is: an AF_XDP socket by its inode, a bpffs as a whole,
/// with the tokens made from it and the objects pinned in it
fn identify_handout(fd: BorrowedFd, request: &str) -> io::Result<Granted> {
    let file = fs::metadata(sys::proc_path(fd))?;
    Ok(Granted {
        dev: file.dev(),
        ino: (request != client::TOKEN).then_some(file.ino()),
    })
}

/// How long a process killed by `sweep` may take to exit
const SWEEP_TIMEOUT: Duration = Duration::from_secs(5);

/// Kills the processes, besides root's, that hold what the session's socket handed out, as
/// its processes may pass descriptors on to others: a `granted` file, or, for the processes
/// of the session's user `uid` where unprivileged BPF is off, any BPF object, which only a
/// token of the session creates then. Other users' BPF objects, like a VM's, are their own.
/// With their last descriptor the kernel detaches and frees what they attached, pinned and
/// mapped. Returns them as `pid name (what they held)`.
pub fn sweep(granted: &[Granted], uid: u32) -> Vec<String> {
    let bpf_objects = fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
        .is_ok_and(|disabled| disabled.trim() != "0");
    let mut killed = vec![];
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        // first, so that a process that got the pid meanwhile is never killed
        let Ok(pidfd) = sys::pidfd_open(pid) else {
            continue;
        };
        let proc = entry.path();
        let Ok(owner @ 1..) = sys::real_uid_of(pid) else {
            continue;
        };
        let Some(held) = held(&proc, granted, bpf_objects && owner == uid) else {
            continue;
        };
        if sys::pidfd_kill(pidfd.as_fd()).is_err() {
            continue;
        }
        killed.push(format!("{} ({held})", sys::describe_process(pid)));
        let deadline = Instant::now() + SWEEP_TIMEOUT;
        while sys::pidfd_is(pidfd.as_fd(), pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    killed
}

/// What of the session's the process at `proc` holds, if anything
fn held(proc: &Path, granted: &[Granted], bpf_objects: bool) -> Option<String> {
    for fd in fs::read_dir(proc.join("fd")).ok()?.flatten() {
        let Ok(target) = fs::read_link(fd.path()) else {
            continue;
        };
        let target = target.to_string_lossy().into_owned();
        // bpf-map, bpf-prog, bpf_link, and the like
        if let Some(kind) = target.strip_prefix("anon_inode:") {
            if bpf_objects && kind.starts_with("bpf") {
                return Some(kind.to_owned());
            }
            continue;
        }
        let Ok(file) = fs::metadata(fd.path()) else {
            continue;
        };
        let matches = |g: &Granted| g.dev == file.dev() && g.ino.is_none_or(|i| i == file.ino());
        if granted.iter().any(matches) {
            return Some(target);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_requests() {
        assert_eq!(Request::parse("token"), Ok(Request::Token));
        let af_xdp = |busy_poll_budget| Ok(Request::AfXdp { busy_poll_budget });
        assert_eq!(Request::parse("af_xdp"), af_xdp(None));
        assert_eq!(
            Request::parse("af_xdp busy_poll_budget=64"),
            af_xdp(Some(64))
        );
        for refused in [
            "af_xdp busy_poll_budget=0",
            "af_xdp busy_poll_budget=65536",
            "bpf",
        ] {
            assert!(Request::parse(refused).is_err(), "{refused}");
        }
    }
}
