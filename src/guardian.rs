//! The setuid process that owns a session: it holds the machine lock, runs the experiment in
//! the session's cgroup, and when it ends stops what is left and rolls back its changes

use std::{
    ffi::OsString,
    fs, io,
    os::{fd::AsFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{self, Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use crate::{
    config::Config,
    exit_code,
    grants::{self, Grants},
    history::{Event, now},
    irq,
    journal::{self, Outcome, Session},
    key::{self, Host, Key, LOADED},
    message, report,
    state::{self, State},
    sys::{self, Caller},
};

/// The exit code when another session holds the machine, `EX_TEMPFAIL`
pub const BUSY: i32 = 75;

// todo: a queue instead of failing when busy
// todo: min_tasktime, after which another user may end the session, with SIGTERM, then SIGKILL
// todo: parallel sessions with eq|min|max constraints on the keys they share

/// Runs `command` as a session, returning the exit code ephx exits with
pub fn run(config: &Config, command: Vec<String>) -> io::Result<i32> {
    if sys::effective_uid() != 0 {
        return Err(io::Error::other("must be installed setuid root"));
    }
    let caller = Caller::current()?;
    let env: Vec<_> = std::env::vars_os().collect();
    let cwd = std::env::current_dir()?;
    sys::cloexec_inherited()?;
    // before the machine lock, which the caller must not be able to keep by stopping this
    // process, by a limit, or by a full pipe or stopped terminal on stderr
    sys::become_root()?;
    sys::reset_inherited()?;
    crate::quiet_messages();
    let state = State::new(config);
    let Some(_machine) = state.lock_machine()? else {
        busy(&state);
        return Ok(BUSY);
    };
    // the caller's terminal sends these to the experiment, the guardian outlives it
    let signals = [
        libc::SIGCHLD,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGHUP,
        libc::SIGTERM,
    ];
    let signals = sys::sigset(&signals);
    sys::block(&signals)?;
    sys::ignore(&[libc::SIGTSTP, libc::SIGTTOU, libc::SIGTTIN]);
    if let Some(stale) = state.session()? {
        message!(
            "ephx: rolling back the session of {}, whose guardian died",
            stale.user
        );
        end(config, &state, stale, true)?;
    }

    let session = open(config, &state, &caller, &cwd, command.clone())?;
    message!(
        "ephx: session {} started, its changes are rolled back when it ends",
        session.id
    );
    let status = Grants::open(config.rules(&caller).permissions(), &caller)
        .and_then(|grants| Ok((grants, spawn(config, &caller, env, &cwd, &session)?)))
        .and_then(|(grants, mut child)| {
            wait(&mut child, &signals, grants.as_ref(), |grants| {
                if let Err(e) = grants.serve(config, &state) {
                    message!("ephx: answering at the session's socket: {e}");
                }
            })
        });
    let ok = end(config, &state, session, false)?;
    let code = exit_code(status?);
    match ok {
        true => {
            message!("ephx: session ended, all changes rolled back");
            Ok(code)
        }
        false => {
            message!("ephx: session failed, see `ephx history`");
            Ok(if code == 0 { 1 } else { code })
        }
    }
}

/// Creates the session's cgroup and journal, and logs its start
fn open(
    config: &Config,
    state: &State,
    caller: &Caller,
    cwd: &Path,
    command: Vec<String>,
) -> io::Result<Session> {
    let id = sys::random_hex(4)?;
    let cgroup = config.cgroup_root.join(&id);
    fs::create_dir_all(&cgroup)?;
    let session = Session {
        id,
        user: caller.user.clone(),
        uid: caller.uid,
        pid: process::id(),
        boot_id: state::boot_id(),
        start: now(),
        cwd: cwd.to_string_lossy().into_owned(),
        command,
        cgroup,
        modules: key::loaded_modules(),
        carriers: key::interfaces_with_carrier(),
        granted: vec![],
        changes: vec![],
        events: 0,
        events_dropped: 0,
    };
    let lock = state.lock_journal()?;
    session.store(&state.dir)?;
    let start = Event::Start {
        boot_id: session.boot_id.clone(),
        pid: session.pid,
        cwd: session.cwd.clone(),
        command: session.command.clone(),
    };
    state.log(&lock, &session, start)?;
    Ok(session)
}

fn busy(state: &State) {
    match state.session() {
        Ok(Some(session)) => message!(
            "ephx: machine in use by {} since {} ({}): {}",
            session.user,
            sys::local_time(session.start, "%H:%M"),
            report::format_duration(now().saturating_sub(session.start)),
            report::describe_command(&session.command)
        ),
        _ => message!("ephx: machine in use"),
    }
}

/// Starts the experiment in the session's cgroup, as the caller, with the shims first in PATH
fn spawn(
    config: &Config,
    caller: &Caller,
    env: Vec<(OsString, OsString)>,
    cwd: &Path,
    session: &Session,
) -> io::Result<Child> {
    let mut path = OsString::from(&config.shim_dir);
    if let Some((_, caller_path)) = env.iter().find(|(name, _)| name == "PATH") {
        path.push(":");
        path.push(caller_path);
    }
    let procs = session.cgroup.join("cgroup.procs");
    let caller = match config.rules(caller).memlock {
        Some(bytes) => caller.with_memlock(bytes),
        None => caller.clone(),
    };
    let mut command = Command::new(&session.command[0]);
    command
        .args(&session.command[1..])
        .env_clear()
        .envs(env.into_iter().filter(|(name, _)| name != "PATH"))
        .env("PATH", path)
        .env("EPHX_SESSION", &session.id);
    let cwd = cwd.to_owned();
    // SAFETY: the guardian is single-threaded, so the child may allocate before it execs
    unsafe {
        command.pre_exec(move || {
            fs::write(&procs, "0")?;
            sys::reset_signals()?;
            caller.drop_privileges()?;
            // as the caller, so that no directory swapped in meanwhile is entered as root
            std::env::set_current_dir(&cwd)
        })
    };
    command.spawn()
}

/// Waits for the experiment's end, forwarding the signals that end it and calling `serve`
/// whenever a process asks at the socket of `grants`, which is closed at the end
fn wait(
    child: &mut Child,
    signals: &sys::SigSet,
    grants: Option<&Grants>,
    serve: impl Fn(&Grants),
) -> io::Result<ExitStatus> {
    let signal_fd = sys::signal_fd(signals)?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let mut fds = vec![signal_fd.as_fd()];
        fds.extend(grants.map(Grants::as_fd));
        let readable = sys::wait_readable(&fds)?;
        while let Some(signal) = sys::take_signal(signal_fd.as_fd())? {
            if signal == libc::SIGHUP || signal == libc::SIGTERM {
                let _ = sys::kill(child.id() as i32, signal);
            }
        }
        if let (Some(grants), Some(true)) = (grants, readable.get(1)) {
            serve(grants);
        }
    }
}

/// Stops what is left of the session and rolls back its changes, returning whether all were
fn end(config: &Config, state: &State, session: Session, crashed: bool) -> io::Result<bool> {
    let stopped = stop(&session.cgroup, config.stop_timeout);
    let lock = state.lock_journal()?;
    let mut session = state.session()?.unwrap_or(session);
    // the rollback goes on whatever is left: a process stuck in the kernel must not keep the
    // machine in the session's state
    let event = match &stopped {
        Ok(Some((processes, killed))) => Some(Event::Stop {
            processes: processes.clone(),
            killed: *killed,
        }),
        Ok(None) => None,
        Err(e) => {
            message!("ephx: stopping the session's processes: {e}");
            Some(Event::Rollback {
                command: "(stop the session's processes)".into(),
                outcome: Outcome::Failed(e.to_string()).describe(),
            })
        }
    };
    if let Some(event) = event
        && let Err(e) = state.log(&lock, &session, event)
    {
        message!("ephx: writing the history: {e}");
    }
    // processes outside the session the descriptors of its socket were passed on to, before
    // the rollback, so that what they attached is gone when it restores the settings
    if !session.granted.is_empty() {
        let processes = grants::sweep(&session.granted, session.uid);
        if !processes.is_empty() {
            message!(
                "ephx: killed {} processes outside the session that held what its socket handed out: {}",
                processes.len(),
                processes.join(", ")
            );
            let event = Event::Stop {
                processes,
                killed: true,
            };
            if let Err(e) = state.log(&lock, &session, event) {
                message!("ephx: writing the history: {e}");
            }
        }
    }
    let mut host = Host::rolling_back(config, &session.modules);
    let changes = std::mem::take(&mut session.changes);
    let loaded_by_session: Vec<&str> = journal::last_changes(&changes)
        .into_iter()
        .filter_map(|change| match &change.key {
            Key::Module { name, .. } if change.new == LOADED => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let mut outside = journal::changed_outside(&changes, &mut host);
    outside.retain(|(change, _)| !key::is_loaded_as_user(&change.key, &loaded_by_session));
    if irq::irqbalance_runs() {
        outside.retain(|(change, _)| !irq::is_affinity(&change.key));
    }
    for (change, current) in &outside {
        let applied = change.applied();
        message!("ephx: {}", report::describe_outside(&applied, current));
        let event = Event::ChangedOutside {
            applied,
            current: current.clone(),
        };
        if let Err(e) = state.log(&lock, &session, event) {
            message!("ephx: writing the history: {e}");
        }
    }
    let kept: Vec<&Key> = outside.iter().map(|(change, _)| &change.key).collect();
    let restored = journal::rollback(&changes, &kept, &mut host, |index, change, outcome| {
        // what is left to undo, so that a guardian dying from here on leaves the next one
        // no restored keys to take for changes from outside
        session.changes = changes[..index].to_vec();
        if let Err(e) = session.store_progress(&state.dir) {
            message!("ephx: storing the rollback's progress: {e}");
        }
        if outcome.is_failure() {
            message!(
                "ephx: rollback of `{}`: {}",
                change.applied(),
                outcome.describe()
            );
        }
        // failures are always logged, the rest within the session's limit
        if !session.count_event(config.log.max_session_events) && !outcome.is_failure() {
            return;
        }
        let rollback = Event::Rollback {
            command: change.rollback(),
            outcome: outcome.describe(),
        };
        if let Err(e) = state.log(&lock, &session, rollback) {
            message!("ephx: writing the history: {e}");
        }
    });
    let touched = |dev: &&String| {
        let mut keys = changes.iter().map(|change| &change.key);
        keys.any(|key| key.interfaces().contains(dev))
    };
    let flapped: Vec<&String> = session.carriers.iter().filter(touched).collect();
    let carriers = match flapped.is_empty() {
        true => Ok(()),
        false => key::await_carriers(&flapped),
    };
    if let Err(e) = &carriers {
        message!("ephx: {e}");
        let rollback = Event::Rollback {
            command: "(wait for the carriers)".into(),
            outcome: Outcome::Failed(e.to_string()).describe(),
        };
        if let Err(e) = state.log(&lock, &session, rollback) {
            message!("ephx: writing the history: {e}");
        }
    }
    let ok = restored && outside.is_empty() && carriers.is_ok() && stopped.is_ok();
    let result = match (crashed, ok) {
        (true, _) => "crashed",
        (false, true) => "ok",
        (false, false) => "failed",
    };
    let end = Event::End {
        result: result.into(),
        duration: now().saturating_sub(session.start),
        events_dropped: session.events_dropped,
    };
    state.log(&lock, &session, end)?;
    Session::remove(&state.dir)?;
    match fs::remove_dir(&session.cgroup) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            message!("ephx: removing {}: {e}", session.cgroup.display())
        }
        _ => {}
    }
    Ok(ok)
}

/// Sends SIGTERM to every process left in `cgroup`, and SIGKILL to those still there after
/// `timeout`. Returns the processes found and whether any had to be killed, if there were any.
fn stop(cgroup: &Path, timeout: Duration) -> io::Result<Option<(Vec<String>, bool)>> {
    let found = pids(cgroup)?;
    if found.is_empty() {
        return Ok(None);
    }
    let processes: Vec<String> = found
        .iter()
        .map(|pid| {
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            format!("{pid} {}", comm.trim())
        })
        .collect();
    message!(
        "ephx: stopping {} leftover processes: {}",
        found.len(),
        processes.join(", ")
    );
    // frozen, nothing can fork away from the signal
    fs::write(cgroup.join("cgroup.freeze"), "1")?;
    for pid in pids(cgroup)? {
        let _ = sys::kill(pid, libc::SIGTERM);
        let _ = sys::kill(pid, libc::SIGCONT);
    }
    fs::write(cgroup.join("cgroup.freeze"), "0")?;
    let killed = !wait_empty(cgroup, timeout);
    if killed {
        message!("ephx: killing the processes still left after {timeout:?}");
        fs::write(cgroup.join("cgroup.kill"), "1")?;
        if !wait_empty(cgroup, Duration::from_secs(5)) {
            return Err(io::Error::other(format!(
                "{} does not empty",
                cgroup.display()
            )));
        }
    }
    Ok(Some((processes, killed)))
}

fn pids(cgroup: &Path) -> io::Result<Vec<i32>> {
    match fs::read_to_string(cgroup.join("cgroup.procs")) {
        Ok(text) => Ok(text.lines().filter_map(|l| l.parse().ok()).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// Whether the cgroup became empty within `timeout`
fn wait_empty(cgroup: &Path, timeout: Duration) -> bool {
    let events: PathBuf = cgroup.join("cgroup.events");
    let deadline = Instant::now() + timeout;
    loop {
        let populated = fs::read_to_string(&events)
            .map(|text| text.lines().any(|l| l == "populated 1"))
            .unwrap_or(false);
        if !populated {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}
