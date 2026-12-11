//! The running session in `session.json`, the authority for undoing its changes

use std::{
    fmt, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::key::{GONE, Key, PENDING, System};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Session {
    pub id: String,
    pub user: String,
    pub uid: u32,
    /// The guardian's, for display only: liveness is its lock
    pub pid: u32,
    pub boot_id: String,
    /// Seconds since the epoch
    pub start: u64,
    pub cwd: String,
    pub command: Vec<String>,
    pub cgroup: PathBuf,
    /// The modules loaded when the session started. Others that a module the rollback
    /// unloads used alone, like the libraries of a driver udev loaded, go with it.
    #[serde(default)]
    pub modules: Vec<String>,
    /// The interfaces that had a carrier when the session started. Restoring a setting can
    /// renegotiate the link, which the rollback waits for.
    #[serde(default)]
    pub carriers: Vec<String>,
    /// What the session's socket handed out, which processes outside the session may hold
    /// when it ends, as its processes may pass descriptors on
    #[serde(default)]
    pub granted: Vec<Granted>,
    /// What the guardian gives the shims it starts, by which they know it started them: only
    /// root reads this file, and a process a setuid program became shows nobody its
    /// environment
    #[serde(default)]
    pub secret: String,
    /// In the order they were applied
    pub changes: Vec<Change>,
    /// Change, refused and exec events logged so far, and those beyond the limit
    pub events: u64,
    pub events_dropped: u64,
}

/// A file by device and inode, or a whole filesystem without an inode, like the session's
/// bpffs, which also holds the tokens made from it
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Granted {
    pub dev: u64,
    pub ino: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Change {
    pub key: Key,
    pub old: String,
    pub new: String,
}

impl Change {
    pub fn applied(&self) -> String {
        self.key.command(&self.new)
    }

    pub fn rollback(&self) -> String {
        self.key.command(&self.old)
    }
}

const FILE: &str = "session.json";

impl Session {
    pub fn load(dir: &Path) -> io::Result<Option<Session>> {
        match fs::read(dir.join(FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{FILE}: {e}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Replaces the file atomically, so readers never see a partial one, and durably
    pub fn store(&self, dir: &Path) -> io::Result<()> {
        self.write(dir, true)
    }

    /// Like `store`, but without waiting for the disk: for the rollback's progress, which
    /// only a dead guardian needs, and a reboot resets what is left to undo anyway
    pub fn store_progress(&self, dir: &Path) -> io::Result<()> {
        self.write(dir, false)
    }

    fn write(&self, dir: &Path, durable: bool) -> io::Result<()> {
        let temporary = dir.join(format!("{FILE}.tmp"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        // the old values were read as root; users see them through `ephx status`
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
        if durable {
            file.sync_all()?;
        }
        fs::rename(temporary, dir.join(FILE))
    }

    pub fn remove(dir: &Path) -> io::Result<()> {
        fs::remove_file(dir.join(FILE))
    }

    /// Counts an event against the session's limit, and tells whether it may be logged
    pub fn count_event(&mut self, limit: u64) -> bool {
        if self.events < limit {
            self.events += 1;
            true
        } else {
            self.events_dropped += 1;
            false
        }
    }
}

/// How undoing a change ended, in the history as `ok`, `already undone` or `failed: error`;
/// stored with `unchanged` for `already undone`
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(into = "String", from = "String")]
pub enum Outcome {
    Restored,
    /// The old value is back already, or the change was never applied
    AlreadyUndone,
    Failed(String),
}

const STORED_ALREADY_UNDONE: &str = "unchanged";

impl Outcome {
    pub fn is_failure(&self) -> bool {
        matches!(self, Outcome::Failed(_))
    }

    /// The outcome without its error
    pub fn kind(&self) -> &'static str {
        match self {
            Outcome::Restored => "ok",
            Outcome::AlreadyUndone => "already undone",
            Outcome::Failed(_) => "failed",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Outcome::Failed(error) => write!(f, "failed: {error}"),
            outcome => f.write_str(outcome.kind()),
        }
    }
}

impl From<Outcome> for String {
    fn from(outcome: Outcome) -> String {
        match outcome {
            Outcome::AlreadyUndone => STORED_ALREADY_UNDONE.into(),
            outcome => outcome.to_string(),
        }
    }
}

impl From<String> for Outcome {
    fn from(text: String) -> Outcome {
        match text.as_str() {
            "ok" => Outcome::Restored,
            STORED_ALREADY_UNDONE => Outcome::AlreadyUndone,
            _ => Outcome::Failed(text.strip_prefix("failed: ").unwrap_or(&text).to_owned()),
        }
    }
}

/// What `key` held before the first of `changes` changed it
pub fn initial<'a>(changes: &'a [Change], key: &Key) -> Option<&'a str> {
    let first = changes.iter().find(|change| change.key == *key);
    first.map(|change| change.old.as_str())
}

/// What the last of `changes` set `key` to
pub fn latest<'a>(changes: &'a [Change], key: &Key) -> Option<&'a str> {
    let last = changes.iter().rev().find(|change| change.key == *key);
    last.map(|change| change.new.as_str())
}

/// The last change of every setting, in the order they were applied
pub fn last_changes(changes: &[Change]) -> Vec<&Change> {
    let mut last_changes: Vec<&Change> = vec![];
    for change in changes.iter().rev() {
        if !last_changes
            .iter()
            .any(|last| last.key.is_same_setting(&change.key))
        {
            last_changes.push(change);
        }
    }
    last_changes.reverse();
    last_changes
}

/// The last change of every setting that no longer holds what that change set, with what it
/// holds instead: someone else changed it since
pub fn changed_outside<'a>(
    changes: &'a [Change],
    system: &mut impl System,
) -> Vec<(&'a Change, String)> {
    last_changes(changes)
        .into_iter()
        // a key that was gone comes back with a default, like the queue of a NIC, and one
        // whose last change is pending holds whatever that change got to: a shim's that died,
        // or an interface's setting the session's programs didn't change since it started
        .filter(|change| ![GONE, PENDING].contains(&&*change.new))
        // a key that can't be read fails its rollback
        .filter_map(|change| match system.read(&change.key) {
            Ok(current) if current != change.new => Some((change, current)),
            _ => None,
        })
        .collect()
}

/// Undoes `changes` in reverse order, except those of the `kept` keys, reporting each with
/// its index: the changes before it are those still to undo
pub fn rollback(
    changes: &[Change],
    kept: &[&Key],
    system: &mut impl System,
    mut report: impl FnMut(usize, &Change, &Outcome),
) -> bool {
    let mut ok = true;
    let is_kept = |change: &Change| kept.iter().any(|key| key.is_same_setting(&change.key));
    for (index, change) in changes.iter().enumerate().rev() {
        if is_kept(change) {
            continue;
        }
        let outcome = match system.read(&change.key) {
            Err(e) => Outcome::Failed(e.to_string()),
            Ok(current) if current == change.old => Outcome::AlreadyUndone,
            Ok(_) => match system.write(&change.key, &change.old) {
                Err(e) => Outcome::Failed(e.to_string()),
                // a write may be accepted and still not restore the old value
                Ok(()) => match system.read(&change.key) {
                    Ok(current) if current == change.old => Outcome::Restored,
                    Ok(current) => Outcome::Failed(format!("reads {current} after restoring")),
                    Err(e) => Outcome::Failed(e.to_string()),
                },
            },
        };
        ok &= !outcome.is_failure();
        report(index, change, &outcome);
    }
    ok
}

#[cfg(test)]
pub mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    pub struct FakeSystem(pub HashMap<String, String>);

    impl System for FakeSystem {
        fn read(&mut self, key: &Key) -> io::Result<String> {
            let name = format!("{key:?}");
            self.0
                .get(&name)
                .cloned()
                .ok_or_else(|| io::Error::other("missing"))
        }

        fn write(&mut self, key: &Key, value: &str) -> io::Result<()> {
            self.0.insert(format!("{key:?}"), value.into());
            Ok(())
        }
    }

    fn sysctl(name: &str) -> Key {
        Key::Sysctl { name: name.into() }
    }

    fn change(name: &str, old: &str, new: &str) -> Change {
        Change {
            key: sysctl(name),
            old: old.into(),
            new: new.into(),
        }
    }

    #[test]
    fn undoes_in_reverse_order() {
        let mut system = FakeSystem::default();
        system.write(&sysctl("rmem"), "128M").unwrap();
        system.write(&sysctl("wmem"), "8M").unwrap();
        let changes = [
            change("rmem", "4M", "64M"),
            change("wmem", "1M", "8M"),
            change("rmem", "64M", "128M"),
        ];
        let mut order = vec![];
        let ok = rollback(&changes, &[], &mut system, |_, change, outcome| {
            order.push((change.new.clone(), format!("{outcome:?}")));
        });
        assert!(ok);
        assert_eq!(system.read(&sysctl("rmem")).unwrap(), "4M");
        assert_eq!(system.read(&sysctl("wmem")).unwrap(), "1M");
        let news: Vec<_> = order.iter().map(|(new, _)| new.as_str()).collect();
        assert_eq!(news, ["128M", "8M", "64M"]);
    }

    #[test]
    fn finds_and_keeps_outside_changes() {
        let mut system = FakeSystem::default();
        system.write(&sysctl("rmem"), "16M").unwrap();
        system.write(&sysctl("wmem"), "8M").unwrap();
        system.write(&sysctl("reset"), "1").unwrap();
        system.write(&sysctl("rps"), "0").unwrap();
        let changes = [
            change("rmem", "4M", "32M"),
            change("wmem", "1M", "8M"),
            change("rmem", "32M", "64M"),
            change("reset", "1", "2"),
            change("rps", "3", GONE),
        ];
        let outside = changed_outside(&changes, &mut system);
        assert_eq!(
            outside,
            [
                (&changes[2], "16M".to_string()),
                (&changes[3], "1".to_string())
            ]
        );
        let kept: Vec<&Key> = outside.iter().map(|(change, _)| &change.key).collect();
        assert!(rollback(&changes, &kept, &mut system, |_, _, _| {}));
        assert_eq!(system.read(&sysctl("rmem")).unwrap(), "16M");
        assert_eq!(system.read(&sysctl("wmem")).unwrap(), "1M");
        assert_eq!(system.read(&sysctl("rps")).unwrap(), "3");
    }

    /// a setting journaled as pending when the session started, then changed by a shim and
    /// by a program, read back, is restored, and changed outside only after that
    #[test]
    fn restores_settings_changed_by_shims_and_programs() {
        let mut system = FakeSystem::default();
        system.write(&sysctl("mtu"), "4000").unwrap();
        let changes = [
            change("mtu", "1500", PENDING),
            change("mtu", "1500", "9000"),
            change("mtu", "9000", "4000"),
        ];
        assert!(changed_outside(&changes, &mut system).is_empty());
        system.write(&sysctl("mtu"), "1400").unwrap();
        assert_eq!(changed_outside(&changes, &mut system).len(), 1);
        system.write(&sysctl("mtu"), "4000").unwrap();
        assert!(rollback(&changes, &[], &mut system, |_, _, _| {}));
        assert_eq!(system.read(&sysctl("mtu")).unwrap(), "1500");
        // a setting the programs didn't touch since it was journaled is restored whatever it has
        let untouched = [change("rps", "0", PENDING)];
        system.write(&sysctl("rps"), "3").unwrap();
        assert!(changed_outside(&untouched, &mut system).is_empty());
    }

    #[test]
    fn restores_keys_that_were_gone() {
        let mut system = FakeSystem::default();
        system.write(&sysctl("rps"), "0").unwrap();
        assert!(rollback(
            &[change("rps", "3", GONE)],
            &[],
            &mut system,
            |_, _, _| {}
        ));
        assert_eq!(system.read(&sysctl("rps")).unwrap(), "3");
    }

    /// Accepts writes but ignores them, like a setting the kernel clamps
    struct StuckSystem(FakeSystem);

    impl System for StuckSystem {
        fn read(&mut self, key: &Key) -> io::Result<String> {
            self.0.read(key)
        }

        fn write(&mut self, _: &Key, _: &str) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn restores_keys_whose_change_was_pending() {
        let mut system = FakeSystem::default();
        // the kernel rounded what the shim wrote before it died, and reset a queue along
        system.write(&sysctl("ring"), "4096").unwrap();
        system.write(&sysctl("rps"), "0").unwrap();
        system.write(&sysctl("untouched"), "1").unwrap();
        let changes = [
            change("untouched", "1", PENDING),
            change("rps", "f", PENDING),
            change("ring", "512", PENDING),
        ];
        let mut outcomes = vec![];
        assert!(rollback(&changes, &[], &mut system, |_, _, o| outcomes
            .push(*o == Outcome::Restored)));
        assert_eq!(outcomes, [true, true, false]);
        assert_eq!(system.read(&sysctl("ring")).unwrap(), "512");
        assert_eq!(system.read(&sysctl("rps")).unwrap(), "f");
    }

    #[test]
    fn verifies_restored_values() {
        let mut system = StuckSystem(FakeSystem::default());
        system.0.write(&sysctl("rmem"), "64M").unwrap();
        let mut outcomes = vec![];
        let ok = rollback(
            &[change("rmem", "4M", "64M")],
            &[],
            &mut system,
            |_, _, outcome| outcomes.push(format!("{outcome:?}")),
        );
        assert!(!ok);
        assert_eq!(outcomes, ["Failed(\"reads 64M after restoring\")"]);
    }

    #[test]
    fn limits_events() {
        let mut session = Session {
            id: "s".into(),
            user: "alice".into(),
            uid: 1000,
            pid: 1,
            boot_id: "b".into(),
            start: 0,
            cwd: "/".into(),
            command: vec![],
            cgroup: "/sys/fs/cgroup/ephx/s".into(),
            modules: vec![],
            carriers: vec![],
            granted: vec![],
            secret: String::new(),
            changes: vec![],
            events: 0,
            events_dropped: 0,
        };
        assert!(session.count_event(2));
        assert!(session.count_event(2));
        assert!(!session.count_event(2));
        assert_eq!((session.events, session.events_dropped), (2, 1));
    }
}
