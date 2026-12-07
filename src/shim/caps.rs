//! Commands the policy gives capabilities, like `perf` with `perfmon`, run as the caller

use std::{os::unix::process::CommandExt, path::Path, process::Command};

use super::{Error, Result, Shim};
use crate::{exit_code, history::Event, sys};

/// Runs `program`, the command `command` the session kept, as the caller with `caps`
pub fn run(
    shim: &Shim,
    command: &str,
    caps: &[String],
    program: &Path,
    args: &[String],
) -> Result<i32> {
    shim.session()?;
    let numbers = caps
        .iter()
        .map(|cap| {
            sys::capability(cap)
                .ok_or_else(|| Error::Failed(format!("unknown capability {cap} in the config")))
        })
        .collect::<Result<Vec<_>>>()?;
    let caller = shim.caller.clone();
    let mut child = Command::new(program);
    child.arg0(command).args(args);
    // SAFETY: the shim is single-threaded, so the child may allocate before it execs
    unsafe {
        child.pre_exec(move || {
            sys::reset_signals()?;
            caller.drop_privileges(&numbers)
        })
    };
    let mut child = child.spawn()?;
    // the terminal sends these to the command too
    sys::ignore(&[libc::SIGINT, libc::SIGQUIT]);
    let exit = exit_code(child.wait()?);
    shim.log(Event::Exec {
        invoked: shim.invoked.clone(),
        caps: caps.to_vec(),
        exit,
    })?;
    Ok(exit)
}
