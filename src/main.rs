use std::{path::Path, process::ExitCode};

use ephx::{client, config, guardian, message, report, shim, sys};

const USAGE: &str = "\
usage: ephx                     a shell in which changes are journaled and rolled back at exit
       ephx -c COMMAND [ARG...] runs COMMAND with its ARGs the same way, like nix develop -c;
                                for shell syntax, ephx -c bash -c '...'
       ephx status              shows the running session and its changes
       ephx history [-a] [-v] [-n N]
                                shows your last N sessions (10), with -a everyone's, with
                                -v every setting a command changed along
       ephx check               asks the session for a BPF token and an AF_XDP socket
       ephx shims DIR           as root, writes the shims the policy needs into DIR

In a session, sudo, sysctl, ethtool, ip, modprobe, insmod, rmmod and the commands configured
with capabilities are ephx's shims: they check each change against /etc/ephx.toml and
journal it, so that it is rolled back when the session ends. Only one session runs at a
time; while one runs, ephx exits with 75.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        // the shims in a session's PATH are scripts running `ephx --shim TOOL -- ARGS`
        Some("--shim") => match &args[1..] {
            [tool, rest @ ..] => code(shim::main(
                tool,
                rest.strip_prefix(&["--".into()]).unwrap_or(rest).to_vec(),
            )),
            [] => usage("--shim needs a tool"),
        },
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("status") => run(|config| report::status(config).map(|()| 0)),
        Some("history") => {
            let mut all = false;
            let mut verbose = false;
            let mut count = 10;
            let mut rest = args[1..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "-a" | "--all" => all = true,
                    "-v" | "--verbose" => verbose = true,
                    "-n" => match rest.next().and_then(|n| n.parse().ok()) {
                        Some(n) => count = n,
                        None => usage("-n needs a number"),
                    },
                    arg => usage(&format!("unknown argument {arg}")),
                }
            }
            run(|config| report::history(config, all, verbose, count).map(|()| 0))
        }
        Some("check") => match check() {
            Ok(failed) => code(failed),
            Err(e) => {
                message!("ephx: {e}");
                ExitCode::FAILURE
            }
        },
        Some("shims") => match &args[1..] {
            [dir] => run(|config| write_shims(config, Path::new(dir)).map(|()| 0)),
            _ => usage("shims needs a directory"),
        },
        Some("-c") if args.len() > 1 => {
            let command = args[1..].to_vec();
            run(|config| guardian::run(config, command))
        }
        None => run(|config| guardian::run(config, vec!["bash".into()])),
        Some(arg) => usage(&format!("unknown argument {arg}")),
    }
}

/// Asks the running session for what it grants, as an experiment of the caller would, and
/// returns how many of the requests were refused
fn check() -> std::io::Result<i32> {
    sys::Caller::current()?.drop_privileges()?;
    sys::make_dumpable()?;
    client::unshare_user_namespace()?;
    let socket = Path::new(client::SOCKET);
    let results = [
        (client::TOKEN, client::token(socket)),
        (client::AF_XDP, client::af_xdp_socket(socket)),
    ];
    let mut failed = 0;
    for (what, result) in results {
        match result {
            Ok(_) => println!("{what}: granted"),
            Err(e) => {
                println!("{what}: {e}");
                failed += 1;
            }
        }
    }
    Ok(failed)
}

/// Only for root itself: as a setuid program, ephx would write them for anyone, anywhere
fn write_shims(config: &config::Config, dir: &Path) -> std::io::Result<()> {
    if sys::real_uid() != 0 {
        return Err(std::io::Error::other("writing shims needs root"));
    }
    shim::write_scripts(config, dir, &std::env::current_exe()?)
}

fn run(f: impl FnOnce(&config::Config) -> std::io::Result<i32>) -> ExitCode {
    let result = config::load().and_then(|config| f(&config));
    match result {
        Ok(status) => code(status),
        Err(e) => {
            message!("ephx: {e}");
            ExitCode::FAILURE
        }
    }
}

fn code(status: i32) -> ExitCode {
    ExitCode::from(status.clamp(0, 255) as u8)
}

fn usage(error: &str) -> ! {
    message!("ephx: {error}\n\n{USAGE}");
    std::process::exit(2)
}
