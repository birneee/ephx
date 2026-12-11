//! The shims: `sudo` and the commands with capabilities, which the session's mount namespace
//! replaces by ephx (see `namespace`), and those the guardian runs for the system calls and
//! requests of the session's programs, which check them against the policy, journal and apply
//! them

mod caps;
mod ethtool;
mod module;
mod netlink;
mod sudo;
mod write;

use std::{io, path::Path};

use crate::{
    config::{self, Config, Rules},
    history::Event,
    journal::{Change, Session},
    key::{self, Host, Key, System},
    message, namespace, protect,
    state::{self, JournalLock, State},
    sys::{self, Caller},
};

pub enum Error {
    /// The policy forbids the command
    Refused(String),
    Failed(String),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Failed(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn refuse<T>(reason: impl Into<String>) -> Result<T> {
    Err(Error::Refused(reason.into()))
}

pub struct Shim {
    config: Config,
    caller: Caller,
    rules: Rules,
    state: State,
    protected: Vec<String>,
    /// The command line as the script wrote it, for the history
    invoked: String,
}

/// The internal shims, which the guardian runs to emulate the system calls of a session's programs
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ShimTool {
    Insmod,
    Rmmod,
    /// For a program opening a file below /proc or /sys to write
    Open,
    /// For each write to such a file
    Tee,
    /// For each request of a session's program the BPF programs reported
    Netlink,
    /// For ethtool's ioctls that set ntuple rules and RSS
    Ethtool,
}

impl ShimTool {
    const ALL: [ShimTool; 6] = [
        ShimTool::Insmod,
        ShimTool::Rmmod,
        ShimTool::Open,
        ShimTool::Tee,
        ShimTool::Netlink,
        ShimTool::Ethtool,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ShimTool::Insmod => "insmod",
            ShimTool::Rmmod => "rmmod",
            ShimTool::Open => "open",
            ShimTool::Tee => "tee",
            ShimTool::Netlink => "netlink",
            ShimTool::Ethtool => "ethtool",
        }
    }

    fn named(name: &str) -> Option<ShimTool> {
        ShimTool::ALL.into_iter().find(|tool| tool.name() == name)
    }
}

/// Runs the internal shim `tool`, which the guardian starts, returning the exit code
pub fn run_internal(tool: &str, args: Vec<String>) -> i32 {
    run_logged(tool, &args, |shim| shim.dispatch(tool, &args))
}

/// Runs the command with capabilities that the session's mount namespace replaced at `exe` by
/// ephx (see `namespace`), as the caller with the capabilities the policy gives it
pub fn run_with_caps(exe: &Path, args: Vec<String>) -> i32 {
    let name = exe
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let name = name.unwrap_or_default();
    run_logged(&name, &args, |shim| {
        let configured = shim.rules.capabilities.iter().find(|(command, _)| {
            namespace::resolve_program(&shim.config, &shim.caller, command).is_ok_and(|p| p == exe)
        });
        match configured {
            Some((command, caps)) => {
                caps::run(shim, command, caps, &namespace::kept_path(exe), &args)
            }
            None => refuse(format!("{} is not configured in ephx", exe.display())),
        }
    })
}

/// `sudo`, which the session's mount namespace replaced by ephx without its setuid bit
pub fn sudo(args: Vec<String>) -> i32 {
    match sudo::run(&args) {
        Ok(code) => code,
        Err(Error::Refused(reason) | Error::Failed(reason)) => {
            message!(
                "ephx: refused `{}`: {reason}",
                key::quote_all(&[&["sudo".to_owned()], &args[..]].concat())
            );
            1
        }
    }
}

/// Runs `run` as the shim invoked as `tool ARGS`, logging its refusal
fn run_logged(tool: &str, args: &[String], run: impl FnOnce(&Shim) -> Result<i32>) -> i32 {
    let mut invoked = vec![tool.to_owned()];
    invoked.extend(args.iter().cloned());
    let mut shim = match Shim::new(key::quote_all(&invoked)) {
        Ok(shim) => shim,
        Err(e) => {
            message!("ephx: {tool}: {e}");
            return 1;
        }
    };
    // the system call the guardian emulates, which nobody else may put in the history
    if let Ok(call) = std::env::var("EPHX_INVOKED")
        && shim.started_by_guardian()
    {
        shim.invoked = call;
    }
    match run(&shim) {
        Ok(code) => code,
        Err(Error::Refused(reason)) => {
            message!("ephx: refused `{}`: {reason}", shim.invoked);
            let event = Event::Refused {
                invoked: shim.invoked.clone(),
                reason,
            };
            if let Err(Error::Failed(e)) = shim.log(event) {
                message!("ephx: writing the history: {e}");
            }
            1
        }
        Err(Error::Failed(error)) => {
            message!("ephx: {tool}: {error}");
            1
        }
    }
}

impl Shim {
    fn new(invoked: String) -> io::Result<Shim> {
        let config = config::load()?;
        let caller = Caller::current()?;
        // what the caller passed in, like a file size limit, must not make a change fail
        // halfway; the tools run as the caller get it back
        sys::reset_inherited()?;
        let rules = config.rules(&caller);
        let state = State::new(&config);
        let protected = protect::interfaces(&config);
        Ok(Shim {
            config,
            caller,
            rules,
            state,
            protected,
            invoked,
        })
    }

    /// Runs the internal shim `name`
    fn dispatch(&self, name: &str, args: &[String]) -> Result<i32> {
        // they act as root on what they are given, which only the guardian may give
        if !self.started_by_guardian() {
            return refuse(format!(
                "{name} is the guardian's, for the system calls and requests of a session's programs"
            ));
        }
        let Some(tool) = ShimTool::named(name) else {
            return refuse(format!("{name} is not a shim of ephx"));
        };
        match tool {
            ShimTool::Insmod | ShimTool::Rmmod => module::run(self, name, args),
            ShimTool::Open => write::open(self, args),
            ShimTool::Tee => write::tee(self, args),
            ShimTool::Netlink => netlink::run(self, args),
            ShimTool::Ethtool => ethtool::run(self, args),
        }
    }

    /// Whether the session's guardian started this shim, to emulate a system call: it alone
    /// knows the session's secret
    fn started_by_guardian(&self) -> bool {
        let Ok(given) = std::env::var("EPHX_GUARDIAN") else {
            return false;
        };
        self.session()
            .is_ok_and(|session| !session.secret.is_empty() && session.secret == given)
    }

    /// The caller's session, if the caller is in it and it is alive
    fn session(&self) -> Result<Session> {
        let not_inside =
            || Error::Failed("not inside an ephx session, start one with `ephx`".into());
        let session = self.state.session()?.ok_or_else(not_inside)?;
        if session.uid != self.caller.uid || !state::process_in_cgroup("self", &session.cgroup)? {
            return Err(not_inside());
        }
        if !self.state.guardian_alive()? {
            return Err(Error::Failed("the session's guardian is gone".into()));
        }
        Ok(session)
    }

    /// Logs an event of the caller's session, within its limit of events
    fn log(&self, event: Event) -> Result<()> {
        let (lock, mut session) = self.lock_session()?;
        self.log_counted(&lock, &mut session, event)?;
        session.store(&self.state.dir)?;
        Ok(())
    }

    /// The journal's lock, and the caller's session read under it
    fn lock_session(&self) -> Result<(JournalLock, Session)> {
        // first, so that no caller outside the session ever holds the journal's lock
        self.session()?;
        let lock = self.state.lock_journal()?;
        Ok((lock, self.session()?))
    }

    fn log_counted(
        &self,
        lock: &JournalLock,
        session: &mut Session,
        event: Event,
    ) -> io::Result<()> {
        match session.count_event(self.config.session.log.max_session_events) {
            true => self.state.log(lock, session, event),
            false => Ok(()),
        }
    }

    /// Journals and applies the `requested` values; the caller checked the policy.
    /// `observed` are the other keys the change may alter. All are read before and after,
    /// and whatever changed is journaled with the values read back, so that the rollback
    /// compares canonical values and restores side effects too.
    fn apply(&self, requested: Vec<(Key, String)>, observed: Vec<Key>) -> Result<()> {
        let (lock, mut session) = self.lock_session()?;
        let mut host = self.host();
        let mut keys = observed;
        for (key, _) in &requested {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        let before = keys
            .iter()
            .map(|key| host.read(key))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|e| Error::Refused(format!("{e}, so the change could not be rolled back")))?;
        let old = |key: &Key| before[keys.iter().position(|k| k == key).unwrap()].clone();
        // all requested values are written in order, a key may be set more than once
        let writes: Vec<Change> = requested
            .into_iter()
            .map(|(key, value)| Change {
                old: old(&key),
                new: key::normalize(&value),
                key,
            })
            .collect();
        if writes.iter().all(|change| change.old == change.new) {
            return Ok(());
        }
        let asked = |key: &Key| writes.iter().any(|write| &write.key == key);
        // journaled before they are applied, with all they may change along: if the shim
        // dies from here on, as by Ctrl-C, the rollback restores them whatever they hold
        let pending = keys.iter().map(|key| Change {
            key: key.clone(),
            old: old(key),
            new: key::PENDING.into(),
        });
        let base = session.changes.len();
        session.changes.extend(side_effects_first(pending, asked));
        session.store(&self.state.dir)?;
        let failed = writes
            .iter()
            .find_map(|change| Some((change, host.write(&change.key, &change.new).err()?)));
        // if the values can't be read back, the pending journal stays
        let after = keys
            .iter()
            .map(|key| read_or_gone(&mut host, key))
            .collect::<io::Result<Vec<_>>>()?;
        session.changes.truncate(base);
        let changed = keys
            .iter()
            .zip(before.iter().zip(after))
            .filter(|(_, (old, new))| *old != new)
            .map(|(key, (old, new))| Change {
                key: key.clone(),
                old: old.clone(),
                new,
            });
        self.journal_changes(&lock, &mut session, changed, asked)?;
        if let Some((change, e)) = &failed {
            self.log_change(&lock, &mut session, change, false, Some(e.to_string()))?;
        }
        session.store(&self.state.dir)?;
        match failed {
            Some((change, e)) => Err(Error::Failed(format!("{}: {e}", change.applied()))),
            None => Ok(()),
        }
    }

    fn host(&self) -> Host<'_> {
        Host::new(&self.config)
    }

    /// Journals what a request of a session's program changed of `keys`: each that holds
    /// something else than what the journal last has of it, with the value read back, those
    /// not `asked` for as side effects. A key the session didn't journal when it started has
    /// no value to restore, and is left alone. Returns how many changed.
    fn journal_read_back(
        &self,
        host: &mut Host,
        keys: Vec<Key>,
        asked: &dyn Fn(&Key) -> bool,
    ) -> Result<usize> {
        let (lock, mut session) = self.lock_session()?;
        let changed: Vec<Change> = keys
            .into_iter()
            .filter_map(|key| {
                let last = session
                    .changes
                    .iter()
                    .rev()
                    .find(|change| change.key == key)?;
                // a pending change holds what it had when journaled
                let previous = match last.new == key::PENDING {
                    true => last.old.clone(),
                    false => last.new.clone(),
                };
                // gone with a module the session replaced, whose rollback restores it
                if previous == key::GONE {
                    return None;
                }
                let current = read_or_gone(host, &key).ok()?;
                (current != previous).then_some(Change {
                    key,
                    old: previous,
                    new: current,
                })
            })
            .collect();
        let count = changed.len();
        self.journal_changes(&lock, &mut session, changed.into_iter(), asked)?;
        session.store(&self.state.dir)?;
        Ok(count)
    }

    /// Logs and journals `changes`, those not `asked` for as side effects, first
    fn journal_changes(
        &self,
        lock: &JournalLock,
        session: &mut Session,
        changes: impl Iterator<Item = Change>,
        asked: impl Fn(&Key) -> bool,
    ) -> io::Result<()> {
        for change in side_effects_first(changes, &asked) {
            self.log_change(lock, session, &change, !asked(&change.key), None)?;
            session.changes.push(change);
        }
        Ok(())
    }

    fn log_change(
        &self,
        lock: &JournalLock,
        session: &mut Session,
        change: &Change,
        side_effect: bool,
        error: Option<String>,
    ) -> io::Result<()> {
        let event = Event::Change {
            invoked: self.invoked.clone(),
            applied: change.applied(),
            rollback: change.rollback(),
            side_effect,
            error,
        };
        self.log_counted(lock, session, event)
    }

    fn check_unprotected(&self, interface: &str) -> Result<()> {
        match self.protected.iter().any(|p| p == interface) {
            true => refuse(format!(
                "{interface} is protected, it carries the default route, this ssh connection, or is configured so"
            )),
            false => Ok(()),
        }
    }

    /// Refuses unless the policy's netdev rule for `dev` allows `name`, as `allows` tells
    fn check_netdev(
        &self,
        dev: &str,
        name: &str,
        allows: fn(&config::Settings) -> bool,
    ) -> Result<()> {
        match self.rules.netdev(dev) {
            Some(netdev) if allows(&netdev.settings) => Ok(()),
            Some(_) => refuse(format!(
                "the policy's netdev rule for {dev} doesn't allow {name}"
            )),
            None => refuse(format!("the policy's netdev names no rule for {dev}")),
        }
    }
}

/// `changes` with those not `asked` for first, so that the rollback, going backwards,
/// restores what was asked for before its side effects
fn side_effects_first(
    changes: impl Iterator<Item = Change>,
    asked: impl Fn(&Key) -> bool,
) -> Vec<Change> {
    let (asked, side_effects): (Vec<_>, Vec<_>) = changes.partition(|change| asked(&change.key));
    side_effects.into_iter().chain(asked).collect()
}

/// The value of `key`, `GONE` if it disappeared with a change
fn read_or_gone(host: &mut Host, key: &Key) -> io::Result<String> {
    match host.read(key) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(key::GONE.to_owned()),
        read => read,
    }
}
