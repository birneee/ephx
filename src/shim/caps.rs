//! Commands the policy gives capabilities, like `perf` with `perfmon`, run as the caller

use std::{
    fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::PathBuf,
    process::Command,
};

use super::{Error, Result, Shim};
use crate::{config::Config, exit_code, history::Event, sys};

pub fn run(shim: &Shim, command: &str, caps: &[String], args: &[String]) -> Result<i32> {
    shim.session()?;
    let numbers = caps
        .iter()
        .map(|cap| {
            sys::capability(cap)
                .ok_or_else(|| Error::Failed(format!("unknown capability {cap} in the config")))
        })
        .collect::<Result<Vec<_>>>()?;
    let program = resolve(&shim.config, command)?;
    let caller = shim.caller.clone();
    let mut child = Command::new(program);
    child.args(args);
    // SAFETY: the shim is single-threaded, so the child may allocate before it execs
    unsafe {
        child.pre_exec(move || {
            sys::reset_signals()?;
            caller.drop_privileges_keeping(&numbers)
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

/// The program `command` names: a path as configured, or a name where the system's tools are,
/// never a program of that name the caller put first in PATH
fn resolve(config: &Config, command: &str) -> Result<PathBuf> {
    let program = match command.contains('/') {
        true => PathBuf::from(command),
        false => config.tool(command),
    };
    match fs::metadata(&program) {
        Ok(m) if m.is_file() && m.permissions().mode() & 0o111 != 0 => Ok(program),
        _ => Err(Error::Failed(format!(
            "{command} is not an executable at {}",
            program.display()
        ))),
    }
}
