//! The setuid process that owns a session: it holds the machine lock, runs the experiment in
//! the session's cgroup, and when it ends stops what is left and rolls back its changes

use std::{
    ffi::OsString,
    fs, io,
    os::{
        fd::AsFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{self, Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use crate::{
    config::Config,
    exit_code,
    grants::{self, GrantSocket},
    history::{Event, SessionResult, now},
    irq,
    journal::{self, Change, Outcome, Session},
    key::{self, Ethtool, Host, Key, LOADED, System},
    lsm, message, namespace, netdev, protect, report,
    state::{self, State},
    sys::{self, Caller},
    syscalls::{self, Emulator},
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
    let status = experiment(config, &state, &caller, env, &cwd, &session, &signals);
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

/// Runs the experiment of `session` to its end, confined, emulated, and with the session's
/// socket where the policy grants something to ask for there
fn experiment(
    config: &Config,
    state: &State,
    caller: &Caller,
    env: Vec<(OsString, OsString)>,
    cwd: &Path,
    session: &Session,
    signals: &sys::SigSet,
) -> io::Result<ExitStatus> {
    let confined = confine(config, state, caller, session);
    let af_xdp = confined
        .as_ref()
        .map(|c| c.af_xdp.try_clone())
        .transpose()?;
    let grants = GrantSocket::open(config.rules(caller).permissions(), caller, af_xdp)?;
    let (mut child, mut emulator) = spawn(config, caller, env, cwd, session, confined)?;
    let grants = grants.as_ref();
    wait(config, state, &mut child, signals, &mut emulator, grants)
}

/// Gives the experiment `CAP_NET_ADMIN`, confined by BPF LSM programs to the netlink requests
/// the policy's `netdev` allows on the interfaces that aren't
/// protected, after journaling their settings. Returns the reports of the requests, which the
/// guardian journals what they changed by, and the interfaces, which it keeps at their indexes;
/// none where the kernel runs no BPF LSM programs, or the policy names no interface, and the
/// experiment gets no capability.
fn confine(
    config: &Config,
    state: &State,
    caller: &Caller,
    session: &Session,
) -> Option<lsm::Confined> {
    let rules = config.rules(caller);
    if rules.netdev.is_empty() || !lsm::available() {
        return None;
    }
    let protected = protect::interfaces(config);
    let mut host = Host::new(config);
    let interfaces: Vec<lsm::Interface> = key::interface_names()
        .into_iter()
        .filter(|name| !protected.contains(name))
        .filter_map(|name| {
            let netdev = rules.netdev(&name)?.clone();
            let index = sys::interface_index(&name)?;
            let limits = netdev::limits(&mut host, &name);
            Some(lsm::Interface {
                index,
                name,
                netdev,
                limits,
            })
        })
        .collect();
    let confined = journal_interfaces(state, &mut host, &interfaces)
        .and_then(|()| lsm::release())
        .and_then(|()| lsm::confine(&session.cgroup, caller.uid, &interfaces));
    match confined {
        Ok(confined) => Some(confined),
        Err(e) => {
            message!("ephx: programs can't change interfaces in this session: {e}");
            if let Err(e) = lsm::release() {
                message!("ephx: removing the session's BPF programs: {e}");
            }
            None
        }
    }
}

/// Journals the settings of `interfaces` with the values they have now, so that the rollback
/// restores what the session changed by netlink
fn journal_interfaces(
    state: &State,
    host: &mut Host,
    interfaces: &[lsm::Interface],
) -> io::Result<()> {
    let mut keys = vec![];
    for interface in interfaces {
        keys.extend(netdev::interface_keys(host, &interface.name)?);
    }
    // a key that can't be read can't be restored either, and nothing can change it then
    let changes: Vec<Change> = keys
        .into_iter()
        .filter_map(|key| {
            let old = host.read(&key).ok()?;
            Some(Change {
                key,
                old,
                new: key::PENDING.into(),
            })
        })
        .collect();
    update_session(state, |session| session.changes.extend(changes))
}

/// Changes the stored session, under the journal's lock
fn update_session(state: &State, update: impl FnOnce(&mut Session)) -> io::Result<()> {
    let _lock = state.lock_journal()?;
    let mut session = state
        .session()?
        .ok_or_else(|| io::Error::other("the session is gone"))?;
    update(&mut session);
    session.store(&state.dir)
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
    let cgroup = config.paths.cgroup_root.join(&id);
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
        secret: sys::random_hex(16)?,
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
            report::summarize_command(&session.command)
        ),
        _ => message!("ephx: machine in use"),
    }
}

/// Starts the experiment in the session's cgroup and mount namespace, as the caller, with the
/// system calls that change the system emulated, and with `CAP_NET_ADMIN` where `confined` shows
/// the BPF programs confine it
fn spawn(
    config: &Config,
    caller: &Caller,
    env: Vec<(OsString, OsString)>,
    cwd: &Path,
    session: &Session,
    confined: Option<lsm::Confined>,
) -> io::Result<(Child, Emulator)> {
    let capabilities = match confined.is_some() {
        true => vec![lsm::CAP_NET_ADMIN],
        false => vec![],
    };
    let rules = config.rules(caller);
    let nix_remote = env.iter().find(|(name, _)| name == "NIX_REMOTE");
    let nix_remote = nix_remote.map(|(_, value)| value.as_os_str());
    let mounts = namespace::Mounts::new(config, &rules, caller, nix_remote)?;
    if let Some(store) = mounts.nix_store() {
        message!(
            "ephx: the session shows the Nix store at {} in /nix/store, and runs no other \
             program setuid or with file capabilities",
            store.root.display()
        );
    }
    let nix_store = mounts.nix_store().map(|store| store.root.clone());
    let procs = session.cgroup.join("cgroup.procs");
    let experimenter = match rules.rlimits.memlock {
        Some(bytes) => caller.with_memlock(bytes),
        None => caller.clone(),
    };
    let mut command = Command::new(&session.command[0]);
    command
        .args(&session.command[1..])
        .env_clear()
        .envs(env)
        .env("EPHX_SESSION", &session.id);
    let cwd = cwd.to_owned();
    let files = syscalls::Files::new()?;
    let (guardian_end, experiment_end) = UnixStream::pair()?;
    // SAFETY: the guardian is single-threaded, so the child may allocate before it execs
    unsafe {
        command.pre_exec(move || {
            fs::write(&procs, "0")?;
            sys::reset_signals()?;
            mounts.enter()?;
            experimenter.restore_inherited()?;
            // as root, so that it needs no `no_new_privs` and setuid keeps working below it;
            // last but for what it never hands over, as the guardian answers only once this
            // process exec'd
            syscalls::install(&experiment_end)?;
            experimenter.become_caller(&capabilities)?;
            // as the caller, so that no directory swapped in meanwhile is entered as root
            std::env::set_current_dir(&cwd)
        })
    };
    let child = command.spawn()?;
    // spawn returns once the child exec'd, so the listener is sent by now; this closes the
    // experiment's end, which `pre_exec` holds
    drop(command);
    let emulator = Emulator::receive(&guardian_end, caller, session, files, confined, nix_store)?;
    Ok((child, emulator))
}

/// Waits for the experiment's end, forwarding the signals that end it, emulating the system
/// calls `emulator` gets, and answering whoever asks at the socket of `grants`
fn wait(
    config: &Config,
    state: &State,
    child: &mut Child,
    signals: &sys::SigSet,
    emulator: &mut Emulator,
    grants: Option<&GrantSocket>,
) -> io::Result<ExitStatus> {
    let signal_fd = sys::signal_fd(signals)?;
    loop {
        if let Some(status) = child.try_wait()? {
            // what the experiment's last requests changed is journaled before the rollback,
            // which restores it either way
            if let Err(e) = emulator.drain(Duration::from_secs(30)) {
                message!("ephx: journaling the last requests of the session's programs: {e}");
            }
            return Ok(status);
        }
        let mut set = sys::WaitSet::default();
        set.add(signal_fd.as_fd());
        let grant_socket = grants.map(|grants| set.add(grants.as_fd()));
        let positions = emulator.wait_for(&mut set);
        let readable = set.wait(None)?;
        while let Some(signal) = sys::take_signal(signal_fd.as_fd())? {
            if signal == libc::SIGHUP || signal == libc::SIGTERM {
                let _ = sys::kill(child.id() as i32, signal);
            }
        }
        if let (Some(grants), Some(position)) = (grants, grant_socket)
            && readable[position]
            && let Err(e) = grants.serve(config, state)
        {
            message!("ephx: answering at the session's socket: {e}");
        }
        emulator.serve(&positions, &readable);
    }
}

/// Stops what is left of the session and rolls back its changes, returning whether all were
fn end(config: &Config, state: &State, session: Session, crashed: bool) -> io::Result<bool> {
    let stopped = stop(&session.cgroup, config.session.stop_timeout);
    let lock = state.lock_journal()?;
    let mut session = state.session()?.unwrap_or(session);
    let log = |session: &Session, event| {
        if let Err(e) = state.log(&lock, session, event) {
            message!("ephx: writing the history: {e}");
        }
    };
    // the rollback goes on whatever is left: a process stuck in the kernel must not keep the
    // machine in the session's state
    match &stopped {
        Ok(Some((processes, killed))) => {
            let processes = processes.clone();
            log(
                &session,
                Event::Stop {
                    processes,
                    killed: *killed,
                },
            );
        }
        Ok(None) => {}
        Err(e) => {
            message!("ephx: stopping the session's processes: {e}");
            log(&session, failed_step("stop the session's processes", e));
        }
    }
    // only once no process is left with the capability they confine
    if stopped.is_ok()
        && let Err(e) = lsm::release()
    {
        message!("ephx: removing the session's BPF programs: {e}");
    }
    // before the rollback, so that what they attached is gone when it restores the settings
    if let Some(event) = sweep_granted(&session) {
        log(&session, event);
    }
    let mut host = Host::rolling_back(config, &session.modules);
    let changes = std::mem::take(&mut session.changes);
    let outside = outside_changes(&changes, &mut host);
    for (change, current) in &outside {
        let applied = change.applied();
        message!("ephx: {}", report::describe_outside(&applied, current));
        let current = current.clone();
        log(&session, Event::ChangedOutside { applied, current });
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
            message!("ephx: rollback of `{}`: {outcome}", change.applied());
        }
        // a setting journaled in case the session's programs change it, which they didn't
        if change.new == key::PENDING && *outcome == Outcome::AlreadyUndone {
            return;
        }
        // failures are always logged, the rest within the session's limit
        if !session.count_event(config.session.log.max_session_events) && !outcome.is_failure() {
            return;
        }
        let command = change.rollback();
        log(
            &session,
            Event::Rollback {
                command,
                outcome: outcome.clone(),
            },
        );
    });
    let carriers = await_touched_carriers(&session, &changes);
    if let Err(e) = &carriers {
        message!("ephx: {e}");
        log(&session, failed_step("wait for the carriers", e));
    }
    let ok = restored && outside.is_empty() && carriers.is_ok() && stopped.is_ok();
    let result = match (crashed, ok) {
        (true, _) => SessionResult::Crashed,
        (false, true) => SessionResult::Ok,
        (false, false) => SessionResult::Failed,
    };
    let end = Event::End {
        result,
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

/// A step of the end besides undoing changes that failed, as the history shows it
fn failed_step(step: &str, error: &io::Error) -> Event {
    Event::Rollback {
        command: format!("({step})"),
        outcome: Outcome::Failed(error.to_string()),
    }
}

/// Kills the processes outside the session that hold what its socket handed out, as its
/// processes may pass descriptors on; returns the event that logs them, if there were any
fn sweep_granted(session: &Session) -> Option<Event> {
    if session.granted.is_empty() {
        return None;
    }
    let processes = grants::sweep(&session.granted, session.uid);
    if processes.is_empty() {
        return None;
    }
    message!(
        "ephx: killed {} processes outside the session that held what its socket handed out: {}",
        processes.len(),
        processes.join(", ")
    );
    Some(Event::Stop {
        processes,
        killed: true,
    })
}

/// The last of `changes` that someone changed outside the session, with what they hold now;
/// not the modules the session loaded that a user loaded too, nor interrupt affinities while
/// irqbalance moves them
fn outside_changes<'a>(changes: &'a [Change], host: &mut Host) -> Vec<(&'a Change, String)> {
    let loaded_by_session: Vec<&str> = journal::last_changes(changes)
        .into_iter()
        .filter_map(|change| match &change.key {
            Key::Module { name, .. } if change.new == LOADED => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let mut outside = journal::changed_outside(changes, host);
    outside.retain(|(change, _)| !key::is_loaded_as_user(&change.key, &loaded_by_session));
    // the driver drops ntuple rules and resets RSS and NAPIs with its queues, as when the session
    // replaces it or turns ntuple off: to what the rollback restores anyway
    outside.retain(|(change, current)| {
        let reset = matches!(
            change.key,
            Key::NtupleRule { .. }
                | Key::Napi { .. }
                | Key::Ethtool {
                    group: Ethtool::Rss,
                    ..
                }
        );
        !(reset && journal::initial(changes, &change.key) == Some(current.as_str()))
    });
    if irq::irqbalance_runs() {
        outside.retain(|(change, _)| !irq::is_affinity(&change.key));
    }
    outside
}

/// Waits until the interfaces that had a carrier and whose settings `changes` touched have it
/// again: restoring a setting can renegotiate the link
fn await_touched_carriers(session: &Session, changes: &[Change]) -> io::Result<()> {
    let touched = |dev: &&String| {
        let mut keys = changes.iter().map(|change| &change.key);
        keys.any(|key| key.interfaces().contains(dev))
    };
    let flapped: Vec<&String> = session.carriers.iter().filter(touched).collect();
    match flapped.is_empty() {
        true => Ok(()),
        false => key::await_carriers(&flapped),
    }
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
        .map(|&pid| sys::describe_process(pid))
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
