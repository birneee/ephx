//! `sysctl`: writes go through the journal, reads to the real sysctl as the caller

use std::path::Path;

use super::{Error, Result, Shim, check_sysctl_name, refuse};
use crate::{
    key::{self, Key},
    sys,
};

/// Options that take no value; those besides `-q`, `-n`, `-w` and `-e` only change how
/// sysctl shows settings, so ephx refuses them along with writes
const FLAGS: &str = "aAXbeNnqwhVox";
const READ_FLAGS: [&str; 15] = [
    "-a",
    "--all",
    "-A",
    "-X",
    "-b",
    "--binary",
    "-N",
    "--names",
    "-h",
    "--help",
    "-V",
    "--version",
    "-o",
    "-x",
    "--deprecated",
];

#[derive(Debug, Default, PartialEq)]
struct Request {
    quiet: bool,
    values_only: bool,
    /// An option that only shows settings
    read_option: Option<String>,
    /// Names as given, and values
    writes: Vec<(String, String)>,
    reads: Vec<String>,
    files: Vec<String>,
}

pub fn run(shim: &Shim, args: &[String]) -> Result<i32> {
    let args = expand(args)?;
    let mut request = parse(&args)?;
    for name in request
        .reads
        .iter()
        .chain(request.writes.iter().map(|(name, _)| name))
    {
        check_sysctl_name(&key::sysctl_name(name))?;
    }
    if request.writes.is_empty() && request.files.is_empty() {
        return shim.passthrough("sysctl", &args);
    }
    if let Some(option) = &request.read_option {
        return refuse(format!(
            "sysctl {option} is not supported along with writes"
        ));
    }
    for file in &request.files {
        let text = sys::read_as_caller(Path::new(file))
            .map_err(|e| Error::Failed(format!("reading {file}: {e}")))?;
        request.writes.extend(parse_file(&text));
    }
    let writes: Vec<_> = request
        .writes
        .iter()
        .map(|(name, value)| (name, key::sysctl_name(name), key::normalize(value)))
        .collect();
    for (_, canonical, value) in &writes {
        shim.check_sysctl(canonical, value)?;
    }
    for (name, canonical, value) in writes {
        shim.write(Key::Sysctl { name: canonical }, &value)?;
        print(&request, name, &value);
    }
    for name in &request.reads {
        let path = key::sysctl_path(&key::sysctl_name(name));
        let value = sys::read_as_caller(Path::new(&path))?;
        print(&request, name, &key::normalize(&value));
    }
    Ok(0)
}

fn print(request: &Request, name: &str, value: &str) {
    match (request.quiet, request.values_only) {
        (true, _) => {}
        (false, true) => println!("{value}"),
        (false, false) => println!("{name} = {value}"),
    }
}

/// The arguments with combined short options split, like `-qp FILE` into `-q -p FILE`, as
/// the real sysctl reads them; an option ephx doesn't know is refused
fn expand(args: &[String]) -> Result<Vec<String>> {
    let mut expanded = vec![];
    for arg in args {
        let Some(flags) = arg
            .strip_prefix('-')
            .filter(|f| !f.starts_with('-') && f.len() > 1)
        else {
            expanded.push(arg.clone());
            continue;
        };
        for (at, flag) in flags.char_indices() {
            expanded.push(format!("-{flag}"));
            match flag {
                // the rest of the argument is their value
                'p' | 'f' | 'r' => {
                    let value = &flags[at + 1..];
                    if !value.is_empty() {
                        expanded.push(value.into());
                    }
                    break;
                }
                flag if FLAGS.contains(flag) => {}
                flag => return refuse(format!("sysctl option -{flag} is not supported by ephx")),
            }
        }
    }
    Ok(expanded)
}

fn parse(args: &[String]) -> Result<Request> {
    let mut request = Request::default();
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-w" | "--write" | "-e" | "--ignore" => {}
            "-q" | "--quiet" => request.quiet = true,
            "-n" | "--values" => request.values_only = true,
            "-p" | "-f" | "--load" => {
                let file = args.next_if(|next| !next.starts_with('-'));
                request
                    .files
                    .push(file.map_or("/etc/sysctl.conf".into(), String::clone));
            }
            "-r" | "--pattern" => {
                if args.next().is_none() {
                    return refuse(format!("sysctl {arg} needs a pattern"));
                }
                request.read_option = Some(arg.clone());
            }
            arg if READ_FLAGS.contains(&arg) => request.read_option = Some(arg.into()),
            "--system" => {
                return refuse("sysctl --system is not supported, it loads all system configs");
            }
            arg if arg.starts_with("--load=") => request.files.push(arg["--load=".len()..].into()),
            arg if arg.starts_with("--pattern=") => request.read_option = Some(arg.into()),
            arg if arg.starts_with('-') => {
                return refuse(format!("sysctl option {arg} is not supported by ephx"));
            }
            arg => match arg.split_once('=') {
                Some((name, value)) => request.writes.push((name.into(), value.into())),
                None => request.reads.push(arg.into()),
            },
        }
    }
    Ok(request)
}

/// The settings of a sysctl.conf; ephx applies them all or none, so `-` prefixes don't matter
fn parse_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
        .filter_map(|line| line.trim_start_matches('-').split_once('='))
        .map(|(name, value)| (name.trim().into(), value.trim().into()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn request(line: &str) -> Option<Request> {
        parse(&expand(&args(line)).ok()?).ok()
    }

    #[test]
    fn splits_combined_options() {
        assert_eq!(
            expand(&args("-qp /x.conf")).ok(),
            Some(args("-q -p /x.conf"))
        );
        assert_eq!(
            expand(&args("-p/x.conf -nq")).ok(),
            Some(args("-p /x.conf -n -q"))
        );
        assert!(expand(&args("-qz")).is_err());
    }

    #[test]
    fn finds_every_write() {
        for line in [
            "-qp /x.conf",
            "-ep /x.conf",
            "--load=/x.conf",
            "-w a.b=1",
            "a.b=1",
        ] {
            let request = request(line).unwrap();
            assert!(
                !request.files.is_empty() || !request.writes.is_empty(),
                "{line}"
            );
        }
        let read = request("-n net.core.rmem_max").unwrap();
        assert!(read.files.is_empty() && read.writes.is_empty());
    }

    #[test]
    fn refuses_unknown_and_abbreviated_options() {
        for line in ["--lo=/x.conf", "--sys", "-y", "--system", "-r"] {
            assert!(request(line).is_none(), "{line}");
        }
    }

    #[test]
    fn parses_requests() {
        let request = request("-q -w a.b=1 c.d -p /x.conf -p").unwrap();
        assert!(request.quiet);
        assert_eq!(request.writes, [("a.b".into(), "1".into())]);
        assert_eq!(request.reads, ["c.d"]);
        assert_eq!(request.files, ["/x.conf", "/etc/sysctl.conf"]);
    }

    #[test]
    fn parses_files() {
        let text = "# comment\n; also\nnet.core.rmem_max = 67108864\n-net.ipv4.tcp_rmem=4096 131072 6291456\n\n";
        assert_eq!(
            parse_file(text),
            [
                ("net.core.rmem_max".into(), "67108864".into()),
                ("net.ipv4.tcp_rmem".into(), "4096 131072 6291456".into())
            ]
        );
    }
}
