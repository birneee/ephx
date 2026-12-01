//! The shims replacing `sudo`, `sysctl` and the other tools in a session's PATH: each checks a
//! command against the policy, journals its change and applies it

mod caps;
mod ethtool;
mod ip;
mod module;
mod sudo;
mod sysctl;
mod write;

use std::{
    fs, io,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::Command,
};

use crate::{
    config::{self, Config, Rules},
    history::Event,
    irq,
    journal::{Change, Session},
    key::{self, Host, Key, System},
    message, protect,
    state::{self, JournalLock, State},
    sys::{self, Caller},
};

/// The tools every session finds a shim for, one per line, read by the NixOS module too
const TOOLS: &str = include_str!("tools");

/// Writes the shims of `TOOLS` and of the commands the policy gives capabilities into `dir`,
/// scripts that run `program`; for hosts whose packaging doesn't generate them
pub fn write_scripts(config: &Config, dir: &Path, program: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let commands = config.caps_commands();
    for name in TOOLS.lines().chain(commands.iter().map(String::as_str)) {
        let script = format!(
            "#!/bin/sh\nexec {} --shim {} -- \"$@\"\n",
            key::quote(&program.to_string_lossy()),
            key::quote(name)
        );
        let path = dir.join(name);
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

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
    /// Whether it ran under `sudo`, for messages
    sudo: bool,
}

/// Runs the shim for `tool`, returning the exit code
pub fn main(tool: &str, args: Vec<String>) -> i32 {
    let mut invoked = vec![tool.to_owned()];
    invoked.extend(args.iter().cloned());
    let invoked = key::quote_all(&invoked);
    let mut shim = match Shim::new(invoked) {
        Ok(shim) => shim,
        Err(e) => {
            message!("ephx: {tool}: {e}");
            return 1;
        }
    };
    match shim.dispatch(tool, &args) {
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
            sudo: false,
        })
    }

    fn dispatch(&mut self, tool: &str, args: &[String]) -> Result<i32> {
        match tool {
            "sudo" => sudo::run(self, args),
            tool => self.run_tool(tool, args),
        }
    }

    /// Runs `command`, given by name or path, as a tool ephx knows, or with capabilities
    fn run_tool(&mut self, command: &str, args: &[String]) -> Result<i32> {
        let name = command.rsplit('/').next().unwrap_or(command);
        match name {
            "sysctl" => sysctl::run(self, args),
            "ethtool" => ethtool::run(self, args),
            "ip" => ip::run(self, args),
            "modprobe" | "insmod" | "rmmod" => module::run(self, name, args),
            _ => match self.rules.caps(command) {
                Some(caps) => caps::run(self, command, caps, args),
                None if self.sudo => refuse(format!(
                    "sudo {name} is not supported by ephx, run it without sudo if it needs no privileges"
                )),
                None => refuse(format!("{name} is not configured in ephx")),
            },
        }
    }

    /// The caller's session, if the caller is in it and it is alive
    fn session(&self) -> Result<Session> {
        let not_inside =
            || Error::Failed("not inside an ephx session, start one with `ephx`".into());
        let session = self.state.session()?.ok_or_else(not_inside)?;
        if session.uid != self.caller.uid || !state::in_cgroup(&session)? {
            return Err(not_inside());
        }
        if !self.state.guardian_alive()? {
            return Err(Error::Failed("the session's guardian is gone".into()));
        }
        Ok(session)
    }

    /// Logs an event of the caller's session, within its limit of events
    fn log(&self, event: Event) -> Result<()> {
        // first, so that no caller outside the session ever holds the journal's lock
        self.session()?;
        let lock = self.state.lock_journal()?;
        let mut session = self.session()?;
        self.log_counted(&lock, &mut session, event)?;
        session.store(&self.state.dir)?;
        Ok(())
    }

    fn log_counted(
        &self,
        lock: &JournalLock,
        session: &mut Session,
        event: Event,
    ) -> io::Result<()> {
        match session.count_event(self.config.log.max_session_events) {
            true => self.state.log(lock, session, event),
            false => Ok(()),
        }
    }

    /// Journals and applies the `requested` values; the caller checked the policy.
    /// `observed` are the other keys the change may alter. All are read before and after,
    /// and whatever changed is journaled with the values read back, so that the rollback
    /// compares canonical values and restores side effects too.
    fn apply(&self, requested: Vec<(Key, String)>, observed: Vec<Key>) -> Result<()> {
        self.session()?;
        let lock = self.state.lock_journal()?;
        let mut session = self.session()?;
        let mut host = Host::new(&self.config);
        let mut keys = observed;
        for (key, _) in &requested {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        let before = read_all(&mut host, &keys)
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
        let asked = |change: &Change| writes.iter().any(|write| write.key == change.key);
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
        let after = read_back(&mut host, &keys)?;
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
        for change in side_effects_first(changed, asked) {
            self.log_change(&lock, &mut session, &change, !asked(&change), None)?;
            session.changes.push(change);
        }
        if let Some((change, e)) = &failed {
            self.log_change(&lock, &mut session, change, false, Some(e.to_string()))?;
        }
        session.store(&self.state.dir)?;
        match failed {
            Some((change, e)) => Err(Error::Failed(format!("{}: {e}", change.applied()))),
            None => Ok(()),
        }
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

    /// Checks and applies a value written to a sysctl or to a file below /sys or /proc
    fn write(&self, key: Key, value: &str) -> Result<()> {
        let value = key::normalize(value);
        match &key {
            Key::Sysctl { name } => self.check_sysctl(name, &value)?,
            Key::File { path } => self.check_file(path)?,
            _ => unreachable!("only sysctls and files are written"),
        }
        let (key, value) = irq::stable(key, value);
        let observed = autoloaded_module(&key, &value).into_iter().collect();
        self.apply(vec![(key, value)], observed)
    }

    fn check_sysctl(&self, name: &str, value: &str) -> Result<()> {
        check_sysctl_name(name)?;
        check_restorable(&key::sysctl_path(name))?;
        let parts: Vec<_> = name.split('.').collect();
        if let ["net", "ipv4" | "ipv6", "conf" | "neigh", interface, ..] = parts[..] {
            self.check_unprotected(&interface.replace('/', "."))?;
        }
        self.rules.allows_sysctl(name, value).or_else(refuse)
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
        let resolved = sys::as_caller(|| fs::canonicalize(path))?;
        let resolved = resolved.to_string_lossy();
        if !resolved.starts_with("/sys/") && !resolved.starts_with("/proc/") {
            return refuse(format!(
                "{path} leads to {resolved}, outside /sys and /proc"
            ));
        }
        check_restorable(&resolved)
    }

    fn check_unprotected(&self, interface: &str) -> Result<()> {
        match self.protected.iter().any(|p| p == interface) {
            true => refuse(format!(
                "{interface} is protected, it carries the default route, this ssh connection, or is configured so"
            )),
            false => Ok(()),
        }
    }

    /// Runs a real tool for a read-only command as the caller, also under sudo: it shows what
    /// the caller could see without ephx, whatever options the tool reads
    fn passthrough(&self, tool: &str, args: &[String]) -> Result<i32> {
        let mut command = Command::new(self.config.tool(tool));
        command.args(args);
        self.caller.drop_privileges()?;
        Err(command.exec().into())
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

/// Refuses a value passed to a real tool as root that isn't plain words of letters, digits
/// and `._:`, so that it can't be read as an option or anything but a value
fn check_plain(what: &str, value: &str) -> Result<()> {
    let plain = |word: &str| {
        word.starts_with(|c: char| c.is_ascii_alphanumeric())
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._:".contains(c))
    };
    match !value.is_empty() && value.split(' ').all(plain) {
        true => Ok(()),
        false => refuse(format!("{what} {value} is not a plain value")),
    }
}

/// Refuses a sysctl whose path leaves /proc/sys: its name has an empty, `.` or `..`
/// component, like `net.ipv4.conf.//.ip_forward`
fn check_sysctl_name(name: &str) -> Result<()> {
    let path = key::sysctl_path(name);
    let below = path.strip_prefix("/proc/sys/").unwrap_or_default();
    match below.split('/').any(|part| ["", ".", ".."].contains(&part)) {
        true => refuse(format!("{name} is not the name of a sysctl")),
        false => Ok(()),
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
    let name = format!("{prefix}{value}");
    plain.then(|| Key::Module {
        load: vec!["modprobe".into(), name.clone()],
        name,
    })
}

/// `changes` with those not `asked` for first, so that the rollback, going backwards,
/// restores what was asked for before its side effects
fn side_effects_first(
    changes: impl Iterator<Item = Change>,
    asked: impl Fn(&Change) -> bool,
) -> Vec<Change> {
    let (asked, side_effects): (Vec<_>, Vec<_>) = changes.partition(asked);
    side_effects.into_iter().chain(asked).collect()
}

/// The values of `keys` after a change, `GONE` for those that disappeared with it
fn read_back(host: &mut Host, keys: &[Key]) -> io::Result<Vec<String>> {
    keys.iter()
        .map(|key| match host.read(key) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(key::GONE.to_owned()),
            read => read,
        })
        .collect()
}

fn read_all(host: &mut Host, keys: &[Key]) -> io::Result<Vec<String>> {
    keys.iter().map(|key| host.read(key)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_plain_values() {
        for value in ["4096", "on", "rs baser", "0x1f", "1.5"] {
            assert!(check_plain("value", value).is_ok(), "{value}");
        }
        for value in [
            "",
            "-x",
            "on -x",
            "a  b",
            "file=/etc/shadow",
            "$(id)",
            "a\nb",
        ] {
            assert!(check_plain("value", value).is_err(), "{value:?}");
        }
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
