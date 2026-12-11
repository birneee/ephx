//! The files in `/run/ephx` and the locks that guard them

use std::{
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use crate::{
    config::Config,
    history::{self, Event, Log, Record},
    journal::Session,
    sys,
};

const RUN_DIR: &str = "/run/ephx";
const LOG_DIR: &str = "/var/log/ephx";

/// Only root, as which every ephx runs, opens the lock files: whoever can open one can take
/// a shared lock on it, which would keep ephx from ever taking its own
const LOCK_MODE: u32 = 0o600;

pub struct State {
    pub dir: PathBuf,
    pub history: Log,
}

/// Holds the journal lock until dropped
pub struct JournalLock(#[allow(dead_code)] File);

impl State {
    pub fn new(config: &Config) -> State {
        State {
            dir: RUN_DIR.into(),
            history: Log::new(Path::new(LOG_DIR), &config.session.log),
        }
    }

    fn open(&self, name: &str) -> io::Result<File> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&self.dir)?;
        // the modes above are masked by the caller's umask
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755))?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(LOCK_MODE)
            .custom_flags(libc::O_CLOEXEC)
            .open(self.dir.join(name))?;
        // also one a version that let everyone read it created
        file.set_permissions(fs::Permissions::from_mode(LOCK_MODE))?;
        Ok(file)
    }

    /// The machine lock, or None if another guardian holds it
    pub fn lock_machine(&self) -> io::Result<Option<File>> {
        let file = self.open("lock")?;
        Ok(sys::lock(&file, false)?.then_some(file))
    }

    /// Whether a guardian holds the machine lock, without taking it
    pub fn guardian_alive(&self) -> io::Result<bool> {
        match File::open(self.dir.join("lock")) {
            Ok(file) => sys::is_locked(&file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Serializes changes to the session file and the history
    pub fn lock_journal(&self) -> io::Result<JournalLock> {
        let file = self.open("journal.lock")?;
        sys::lock(&file, true)?;
        Ok(JournalLock(file))
    }

    /// The journal lock within `timeout`, or None: for the guardian, which a shim holding it
    /// and stopped by its caller must not keep waiting
    pub fn try_lock_journal(&self, timeout: Duration) -> io::Result<Option<JournalLock>> {
        let file = self.open("journal.lock")?;
        let deadline = Instant::now() + timeout;
        loop {
            if sys::lock(&file, false)? {
                return Ok(Some(JournalLock(file)));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn session(&self) -> io::Result<Option<Session>> {
        Session::load(&self.dir)
    }

    /// Appends an event of `session` to the history; the caller holds the journal lock
    pub fn log(&self, _lock: &JournalLock, session: &Session, event: Event) -> io::Result<()> {
        self.history.append(&Record {
            time: history::now(),
            session: session.id.clone(),
            user: session.user.clone(),
            event,
        })
    }
}

pub fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_owned())
        .unwrap_or_default()
}

/// Whether `/proc/{process}` is in `cgroup`, or below it
pub fn process_in_cgroup(process: &str, cgroup: &Path) -> io::Result<bool> {
    let own = fs::read_to_string(format!("/proc/{process}/cgroup"))?;
    let own = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or_default();
    let Ok(relative) = cgroup.strip_prefix("/sys/fs/cgroup") else {
        return Ok(false);
    };
    Ok(Path::new(own).starts_with(Path::new("/").join(relative)))
}
