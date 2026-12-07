//! ephx: ephemeral exec. Runs an experiment with temporary system changes, journaled and
//! rolled back when it ends, one experiment per machine at a time.

pub mod client;
pub mod config;
pub mod grants;
pub mod guardian;
pub mod history;
pub mod irq;
pub mod journal;
pub mod key;
pub mod lsm;
pub mod namespace;
pub mod netdev;
pub mod protect;
pub mod report;
pub mod shim;
pub mod state;
pub mod sys;
pub mod syscalls;

use std::os::unix::process::ExitStatusExt;

// todo: detect changes made outside ephx while they happen, with eBPF, instead of at rollback

/// Writes a line to stderr, ignoring errors: the terminal may be gone while a guardian cleans up
#[macro_export]
macro_rules! message {
    ($($arg:tt)*) => {
        $crate::write_message(format_args!($($arg)*))
    };
}

/// stderr opened again without blocking, once `quiet_messages` was called
static QUIET_STDERR: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();

/// From now on writes messages to stderr without ever blocking, dropping what doesn't fit,
/// through a description of its own, so that the caller's stderr stays as it is: a full pipe
/// or a stopped terminal must not stop a process that holds the machine. The history has
/// every message's content anyway. Where stderr can't be opened again, like a socket,
/// messages are dropped.
pub fn quiet_messages() {
    use std::os::unix::fs::OpenOptionsExt;
    let stderr = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/proc/self/fd/2");
    let _ = QUIET_STDERR.set(stderr.ok());
}

pub fn write_message(text: std::fmt::Arguments) {
    use std::io::Write;
    let line = format!("{text}\n");
    let _ = match QUIET_STDERR.get() {
        Some(Some(stderr)) => (&*stderr).write(line.as_bytes()).map(drop),
        Some(None) => Ok(()),
        None => std::io::stderr().write_all(line.as_bytes()),
    };
}

/// The exit code of a process, 128 + the signal for one killed by a signal, like shells
pub fn exit_code(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}
