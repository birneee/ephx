//! `sudo`, a prefix that changes nothing: the command runs as if called without it, as the
//! caller with the capabilities it has, as ephx replaces `sudo` without its setuid bit

use std::{os::unix::process::CommandExt, process::Command};

use super::{Result, refuse};
use crate::sys;

pub fn run(args: &[String]) -> Result<i32> {
    let (command, credentials_only) = parse(args)?;
    let Some((command, args)) = command.split_first() else {
        return match credentials_only {
            true => Ok(0),
            false => refuse("sudo needs a command"),
        };
    };
    // ephx replaces sudo without its setuid bit; never as root by another name, like a hard
    // link to the setuid program
    sys::drop_setuid()?;
    Err(Command::new(command).args(args).exec().into())
}

/// Strips sudo's options, returning the command and whether they only managed credentials,
/// like `sudo -v`, which scripts use to ask for the password early
fn parse(args: &[String]) -> Result<(&[String], bool)> {
    let mut rest = args;
    let mut credentials_only = false;
    while let Some((arg, tail)) = rest.split_first() {
        let user = match arg.as_str() {
            "-u" | "--user" => match tail.split_first() {
                Some((user, tail)) => {
                    rest = tail;
                    Some(user.as_str())
                }
                None => return refuse("sudo -u needs a user"),
            },
            arg => arg.strip_prefix("--user="),
        };
        if let Some(user) = user {
            if user != "root" && user != "#0" {
                return refuse(format!("sudo -u {user}: only root is supported"));
            }
            if arg.starts_with("--user=") {
                rest = tail;
            }
            continue;
        }
        match arg.as_str() {
            "--" => {
                rest = tail;
                break;
            }
            "-v" | "--validate" | "-k" | "--reset-timestamp" | "-K" | "--remove-timestamp" => {
                credentials_only = true
            }
            "-i" | "--login" | "-s" | "--shell" | "-e" | "--edit" | "-l" | "--list" => {
                return refuse(format!("sudo {arg} is not supported by ephx"));
            }
            "--non-interactive" | "--stdin" | "--set-home" | "--preserve-groups" | "--askpass" => {}
            arg if arg.starts_with("--preserve-env") => {}
            arg if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 => {
                let flags = &arg[1..];
                if !flags.chars().all(|c| "EHnSPAkK".contains(c)) {
                    return refuse(format!("sudo option {arg} is not supported by ephx"));
                }
                credentials_only |= flags.contains(['k', 'K']);
            }
            arg if arg.starts_with('-') => {
                return refuse(format!("sudo option {arg} is not supported by ephx"));
            }
            _ => break,
        }
        rest = tail;
    }
    Ok((rest, credentials_only))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn command(line: &str) -> Option<(Vec<String>, bool)> {
        parse(&args(line)).ok().map(|(c, k)| (c.to_vec(), k))
    }

    #[test]
    fn strips_options() {
        assert_eq!(
            command("-E sysctl -w a=1"),
            Some((args("sysctl -w a=1"), false))
        );
        assert_eq!(
            command("-nE -u root -- tee /x"),
            Some((args("tee /x"), false))
        );
        assert_eq!(
            command("--user=root --preserve-env=PATH perf stat"),
            Some((args("perf stat"), false))
        );
        assert_eq!(command("-v"), Some((vec![], true)));
        assert_eq!(command("-k sysctl"), Some((args("sysctl"), true)));
    }

    #[test]
    fn refuses_what_needs_a_root_shell() {
        assert!(command("-i").is_none());
        assert!(command("-s").is_none());
        assert!(command("-u alice id").is_none());
        assert!(command("-g wheel id").is_none());
    }
}
