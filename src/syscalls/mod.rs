//! The system calls behind the shims' commands, for programs that make them themselves: a
//! seccomp filter in the experiment hands module loading and opening files for writing to the
//! guardian, which emulates them by running a shim as the caller. Interfaces are the BPF LSM
//! programs' (`crate::lsm`), which report their requests to the guardian for journaling.

mod ethtool;
mod files;
mod filter;
mod fuse;
mod modules;
mod seccomp;

use std::{
    collections::VecDeque,
    fs,
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use crate::{
    journal::Session,
    key, lsm, message,
    shim::ShimTool,
    state,
    sys::{self, Caller},
};
use seccomp::Response;

/// Installs the filter in the current process, which must be root, and sends its listener
/// over `socket`; everything the process starts from now on inherits the filter
pub fn install(socket: &UnixStream) -> io::Result<()> {
    let listener = seccomp::listener(&filter::program())?;
    sys::send_with_fd(socket.as_fd(), b"l", Some(listener.as_fd()))
}

/// How many reported requests wait to be journaled at most; a program that makes them faster
/// than ephx journals them can't make the guardian grow without bound
const MAX_QUEUED: usize = 1024;
/// How many of the requests after one its `netlink` shim is told of, which fit its arguments
const MAX_LATER: usize = 32;
/// Where the emulator's descriptors are in the `sys::WaitSet` it added them to
pub struct Positions {
    listener: usize,
    files: usize,
    /// The reports' and the link events', if confined
    confined: Option<(usize, usize)>,
    /// The running shims', in their order
    shims: Vec<usize>,
}

/// The filesystem through which programs write files below /proc and /sys, set up before
/// the experiment starts, so that a host without FUSE fails the session before it ran anything
pub struct Files(fuse::Server);

impl Files {
    pub fn new() -> io::Result<Files> {
        fuse::Server::new().map(Files)
    }
}

/// Answers the system calls the filter hands over, and the writes to the files it opened
pub struct Emulator {
    listener: OwnedFd,
    files: fuse::Server,
    caller: Caller,
    /// The session's cgroup, which the shims are started in
    cgroup: PathBuf,
    /// What the shims know the guardian by, see `Session::secret`
    secret: String,
    /// The guardian's network namespace, whose devices and sysctls the shims change
    network: (u64, u64),
    /// The root of the chroot store the session shows at `/nix/store`
    nix_store: Option<PathBuf>,
    /// The BPF programs' reports of requests, whose changes the `netlink` shim journals, and
    /// the interfaces they allow
    confined: Option<lsm::Confined>,
    /// The reported requests not journaled yet, in order, one at a time, so that each run
    /// knows the requests after it
    queued: VecDeque<(lsm::Outcome, lsm::Request)>,
    /// How many reported requests found the queue full
    unjournaled: usize,
    running: Vec<Emulation>,
}

/// A shim emulating a system call or a write, which waits for its exit
struct Emulation {
    shim: Child,
    pidfd: OwnedFd,
    /// The guardian's end of the shim's stdout, for what the call returns
    output: Option<UnixStream>,
    waiting: Waiting,
}

/// Who waits for a shim
enum Waiting {
    Call {
        id: u64,
        then: Then,
    },
    /// A write of `len` bytes through the files
    Write {
        unique: u64,
        len: u32,
    },
    /// Nobody: a request the BPF programs reported, whose changes the shim journals
    Report,
}

/// What a system call gets if its shim succeeds
#[derive(Clone, Copy)]
enum Then {
    Return(i64),
    /// The file the shim sent over its stdout, installed as the lowest free descriptor
    Install {
        cloexec: bool,
    },
    /// 0, once the location the shim printed is written to `address` of process `pid`, the
    /// caller, who waits for the call
    Location {
        pid: libc::pid_t,
        address: u64,
    },
}

/// What to do with a system call
enum Decision {
    Continue,
    Fail(i32),
    Emulate(ShimRun, Then),
}

impl Decision {
    /// Emulating by `run`, which returns 0
    fn emulate(run: ShimRun) -> Decision {
        Decision::Emulate(run, Then::Return(0))
    }
}

/// A shim's run that emulates a system call or a write
struct ShimRun {
    /// What the history shows as the command
    invoked: String,
    tool: ShimTool,
    args: Vec<String>,
    /// The shim's stdin
    input: Vec<u8>,
}

impl ShimRun {
    /// The command `tool ARGS` for the system call `call`
    fn command(call: &str, tool: ShimTool, args: Vec<String>) -> ShimRun {
        let mut command = vec![tool.name().to_owned()];
        command.extend(args.iter().cloned());
        ShimRun {
            invoked: format!("{call}: {}", key::quote_all(&command)),
            tool,
            args,
            input: vec![],
        }
    }
}

impl Emulator {
    /// Receives the listener the experiment sent over `socket`
    pub fn receive(
        socket: &UnixStream,
        caller: &Caller,
        session: &Session,
        files: Files,
        confined: Option<lsm::Confined>,
        nix_store: Option<PathBuf>,
    ) -> io::Result<Emulator> {
        let (_, listener) = sys::recv_with_fd(socket.as_fd(), &mut [0])?;
        let listener =
            listener.ok_or_else(|| io::Error::other("the experiment sent no seccomp listener"))?;
        Ok(Emulator {
            listener,
            files: files.0,
            caller: caller.clone(),
            cgroup: session.cgroup.clone(),
            secret: session.secret.clone(),
            network: sys::network_namespace("self")?,
            nix_store,
            confined,
            queued: VecDeque::new(),
            unjournaled: 0,
            running: vec![],
        })
    }

    /// Adds the descriptors to wait for to `set`: the listener's, the files', if confined the
    /// reports' and the link events', and the running shims'
    pub fn wait_for<'a>(&'a self, set: &mut sys::WaitSet<'a>) -> Positions {
        let listener = set.add(self.listener.as_fd());
        let files = set.add(self.files.as_fd());
        let confined = self.confined.as_ref().map(|confined| {
            let reports = set.add(confined.reports.as_fd());
            (reports, set.add(confined.interfaces.as_fd()))
        });
        let shims = self.running.iter();
        let shims = shims.map(|run| set.add(run.pidfd.as_fd())).collect();
        Positions {
            listener,
            files,
            confined,
            shims,
        }
    }

    /// Answers for the shims that exited, takes the next system call, the writes, the reports
    /// and the link events, given which of those at `positions` are `readable`; never waits
    pub fn serve(&mut self, positions: &Positions, readable: &[bool]) {
        let (finished, running): (Vec<_>, Vec<_>) = std::mem::take(&mut self.running)
            .into_iter()
            .zip(&positions.shims)
            .partition(|(_, shim)| readable[**shim]);
        self.running = running
            .into_iter()
            .map(|(emulation, _)| emulation)
            .collect();
        for (emulation, _) in finished {
            if let Err(e) = self.finish(emulation) {
                message!("ephx: answering an emulated system call: {e}");
            }
        }
        if let Err(e) = self.journal_next() {
            message!("ephx: journaling a request of the session's programs: {e}");
        }
        if readable[positions.listener]
            && let Err(e) = self.take_call()
        {
            message!("ephx: emulating a system call: {e}");
        }
        if readable[positions.files]
            && let Err(e) = self.take_writes()
        {
            message!("ephx: emulating a write: {e}");
        }
        let (Some(confined), Some((reports, link_events))) =
            (&mut self.confined, positions.confined)
        else {
            return;
        };
        if readable[link_events]
            && let Err(e) = confined.interfaces.refresh()
        {
            message!("ephx: following the allowed interfaces' indexes: {e}");
        }
        if readable[reports]
            && let Err(e) = self.take_reports()
        {
            message!("ephx: journaling a request of the session's programs: {e}");
        }
    }

    /// Serves until the shims running and the requests reported are done, or `timeout`
    /// passed, so that what the experiment's last requests changed is journaled
    pub fn drain(&mut self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            self.take_reports()?;
            let left = deadline.saturating_duration_since(Instant::now());
            if (self.running.is_empty() && self.queued.is_empty()) || left.is_zero() {
                if self.unjournaled > 0 {
                    message!(
                        "ephx: {} requests of the session's programs came faster than ephx \
                         journals them, so the history lacks them; the rollback restores what \
                         they changed",
                        self.unjournaled
                    );
                }
                return Ok(());
            }
            let mut set = sys::WaitSet::default();
            let positions = self.wait_for(&mut set);
            let readable = set.wait(Some(left))?;
            self.serve(&positions, &readable);
        }
    }

    /// Queues the reported requests for `journal_next`
    fn take_reports(&mut self) -> io::Result<()> {
        let Some(lsm::Confined { reports, .. }) = &mut self.confined else {
            return Ok(());
        };
        let (reported, dropped) = reports.take(MAX_QUEUED - self.queued.len());
        self.queued.extend(reported);
        self.unjournaled += dropped;
        self.journal_next()
    }

    /// Has the `netlink` shim journal what the next queued request changed, or log its
    /// refusal, once the previous one's run is done
    fn journal_next(&mut self) -> io::Result<()> {
        let journaling = self
            .running
            .iter()
            .any(|emulation| matches!(emulation.waiting, Waiting::Report));
        if journaling {
            return Ok(());
        }
        let Some((outcome, request)) = self.queued.pop_front() else {
            return Ok(());
        };
        let (outcome, error) = match outcome {
            lsm::Outcome::Done(error) => ("done", error),
            lsm::Outcome::Refused => ("refused", 0),
        };
        let later = self.queued.iter().take(MAX_LATER);
        let later: Vec<_> = later.map(|(_, later)| later).collect();
        let args = vec![
            outcome.to_owned(),
            error.to_string(),
            serde_json::to_string(&request).map_err(io::Error::other)?,
            serde_json::to_string(&later).map_err(io::Error::other)?,
        ];
        let journal = ShimRun {
            invoked: request.call,
            tool: ShimTool::Netlink,
            args,
            input: vec![],
        };
        self.spawn(journal, None, Waiting::Report)
    }

    fn finish(&self, mut emulation: Emulation) -> io::Result<()> {
        let succeeded = emulation.shim.wait()?.success();
        let listener = self.listener.as_fd();
        match emulation.waiting {
            Waiting::Report => Ok(()),
            Waiting::Write { unique, len } => match succeeded {
                true => self.files.answer(unique, Ok(len)),
                false => self.files.answer(unique, Err(libc::EPERM)),
            },
            Waiting::Call { id, .. } if !succeeded => {
                seccomp::respond(listener, id, Response::Fail(libc::EPERM))
            }
            Waiting::Call {
                id,
                then: Then::Return(value),
            } => seccomp::respond(listener, id, Response::Return(value)),
            // the shim exited, so what it sent is there
            Waiting::Call {
                id,
                then: Then::Install { cloexec },
            } => {
                let file = emulation
                    .output
                    .map(|output| sys::recv_with_fd(output.as_fd(), &mut [0]))
                    .transpose()?
                    .and_then(|(_, file)| file);
                match file {
                    Some(file) => seccomp::respond_with_fd(listener, id, file.as_fd(), cloexec),
                    None => seccomp::respond(listener, id, Response::Fail(libc::EIO)),
                }
            }
            Waiting::Call {
                id,
                then: Then::Location { pid, address },
            } => {
                let mut printed = String::new();
                if let Some(mut output) = emulation.output {
                    output.read_to_string(&mut printed)?;
                }
                let written = printed
                    .trim()
                    .parse::<u32>()
                    .map(|location| sys::write_memory(pid, address, &location.to_ne_bytes()));
                match written {
                    Ok(Ok(())) => seccomp::respond(listener, id, Response::Return(0)),
                    _ => seccomp::respond(listener, id, Response::Fail(libc::EIO)),
                }
            }
        }
    }

    fn take_call(&mut self) -> io::Result<()> {
        let listener = self.listener.as_fd();
        let Some(notification) = seccomp::receive(listener)? else {
            return Ok(());
        };
        let id = notification.id;
        let pid = notification.pid as libc::pid_t;
        let respond = |response| seccomp::respond(listener, id, response);
        // opened first, so that once the notification shows it still waits, the pidfd is its
        let Ok(pidfd) = sys::pidfd_open_of_thread(pid) else {
            return respond(Response::Continue);
        };
        let decision = self.decide(pid, &notification.data);
        if !seccomp::id_valid(listener, id) {
            return Ok(());
        }
        let (run, then) = match decision {
            Ok(Decision::Continue) => return respond(Response::Continue),
            Ok(Decision::Fail(errno)) => return respond(Response::Fail(errno)),
            Ok(Decision::Emulate(mut run, then)) => {
                // the name the `open` shim opens the file by, which leads its writes back
                // to the path as the program named it
                if let Then::Install { .. } = then {
                    let name = self.files.register(&run.args[0]);
                    run.args.push(name);
                }
                (run, then)
            }
            Err(e) => {
                message!("ephx: emulating a system call: {e}");
                return respond(Response::Fail(libc::EPERM));
            }
        };
        let waiting = Waiting::Call { id, then };
        if let Err(e) = self.spawn(run, sys::pidfd_getfd(pidfd.as_fd(), 2).ok(), waiting) {
            seccomp::respond(self.listener.as_fd(), id, Response::Fail(libc::EPERM))?;
            return Err(e);
        }
        Ok(())
    }

    /// Has the `tee` shim apply each write, of the session's user inside the session; others
    /// fail, as of a process outside the session a descriptor was passed to
    fn take_writes(&mut self) -> io::Result<()> {
        for write in self.files.serve(&self.caller)? {
            let len = write.data.len() as u32;
            let inside = write.uid == self.caller.uid
                && state::process_in_cgroup(&write.pid.to_string(), &self.cgroup).unwrap_or(false);
            let Ok(value) = String::from_utf8(write.data) else {
                self.files.answer(write.unique, Err(libc::EINVAL))?;
                continue;
            };
            let pidfd = sys::pidfd_open_of_thread(write.pid as libc::pid_t);
            let (true, Ok(pidfd)) = (inside, pidfd) else {
                self.files.answer(write.unique, Err(libc::EPERM))?;
                continue;
            };
            // like the newline of a second `write`, which sets nothing
            if value.trim().is_empty() {
                self.files.answer(write.unique, Ok(len))?;
                continue;
            }
            let run = ShimRun {
                invoked: format!("write({}, {})", write.path, key::quote(value.trim_end())),
                tool: ShimTool::Tee,
                args: vec![write.path],
                input: value.into_bytes(),
            };
            let waiting = Waiting::Write {
                unique: write.unique,
                len,
            };
            if let Err(e) = self.spawn(run, sys::pidfd_getfd(pidfd.as_fd(), 2).ok(), waiting) {
                self.files.answer(write.unique, Err(libc::EPERM))?;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Decides on a copy of the arguments, never continuing on them for what the policy
    /// decides: another thread of the caller could change them after the check
    fn decide(&self, pid: libc::pid_t, data: &libc::seccomp_data) -> io::Result<Decision> {
        // root's calls are ephx's shims and the tools they run, which went through the
        // policy, so nothing is emulated for root; another user's are not the caller's
        if self.caller.uid == 0 || sys::effective_uid_of(pid)? != self.caller.uid {
            return Ok(Decision::Continue);
        }
        // a device's name or a sysctl there means another one
        // todo: the socket's namespace (SIOCGSKNS), which a socket passed in from another may differ from
        if sys::network_namespace(&pid.to_string())? != self.network {
            return Ok(Decision::Continue);
        }
        let args = data.args;
        match data.nr as libc::c_long {
            libc::SYS_finit_module => {
                let nix_store = self.nix_store.as_deref();
                modules::load(pid, args[0], args[1], args[2], nix_store)
            }
            libc::SYS_delete_module => modules::unload(pid, args[0], args[1]),
            libc::SYS_ioctl if args[1] as u32 == libc::SIOCETHTOOL as u32 => {
                ethtool::ioctl(pid, args[2])
            }
            libc::SYS_openat => files::open(pid, args[0] as i32, args[1], args[2]),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_open => files::open(pid, libc::AT_FDCWD, args[0], args[1]),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_creat => {
                let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC;
                files::open(pid, libc::AT_FDCWD, args[0], flags as u64)
            }
            _ => Ok(Decision::Continue),
        }
    }

    /// Starts the shim of `run` in the session's cgroup, with the ids a setuid exec by the
    /// caller gives, so that it passes the shim's session check and is stopped with the
    /// session, and with `stderr`, the calling process's, so that refusals show where they belong.
    /// The `open` shim gets the files' mount as descriptor 3 and sends the file it opened over
    /// its stdout; the `ethtool` shim prints the location a rule got there.
    fn spawn(&mut self, run: ShimRun, stderr: Option<OwnedFd>, waiting: Waiting) -> io::Result<()> {
        let procs = self.cgroup.join("cgroup.procs");
        let caller = self.caller.clone();
        let then = match &waiting {
            Waiting::Call { then, .. } => Some(*then),
            _ => None,
        };
        let (stdout, output) = match then {
            Some(Then::Install { .. } | Then::Location { .. }) => {
                let (guardian_end, shim_end) = UnixStream::pair()?;
                guardian_end.set_nonblocking(true)?;
                (Stdio::from(OwnedFd::from(shim_end)), Some(guardian_end))
            }
            _ => (Stdio::null(), None),
        };
        let mount =
            matches!(then, Some(Then::Install { .. })).then(|| self.files.mount().as_raw_fd());
        // the guardian's own program, which needs no setuid bit as it starts as root
        let mut shim = Command::new("/proc/self/exe");
        shim.args(["--shim", run.tool.name(), "--"])
            .args(&run.args)
            .env_clear()
            .env("EPHX_INVOKED", &run.invoked)
            .env("EPHX_GUARDIAN", &self.secret)
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(stderr.map_or_else(Stdio::null, Stdio::from));
        // SAFETY: the guardian is single-threaded, so the child may allocate before it execs
        unsafe {
            shim.pre_exec(move || {
                fs::write(&procs, "0")?;
                sys::reset_signals()?;
                if let Some(mount) = mount {
                    sys::inherit_as(mount, 3)?;
                }
                caller.take_setuid_ids()
            })
        };
        let mut shim = shim.spawn()?;
        // within a page, so it fits the pipe and never blocks
        if let Some(mut stdin) = shim.stdin.take() {
            let _ = stdin.write_all(&run.input);
        }
        let pidfd = sys::pidfd_open(shim.id() as libc::pid_t)?;
        self.running.push(Emulation {
            shim,
            pidfd,
            output,
            waiting,
        });
        Ok(())
    }
}
