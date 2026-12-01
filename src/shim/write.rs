//! Writes to files below /proc/sys, /sys and /proc, by `sudo tee` and `sudo sh -c 'echo …'`

use std::io::{self, Read, Write};

use super::{Result, Shim, refuse};
use crate::key::{self, Key};

/// The key a write to `path` changes
fn key(path: &str) -> Result<Key> {
    let plain = |part: &str| !["", ".", ".."].contains(&part);
    if !path.starts_with('/') || !path.split('/').skip(1).all(plain) {
        return refuse(format!("{path} must be an absolute path without . and .."));
    }
    if let Some(relative) = path.strip_prefix("/proc/sys/") {
        return Ok(Key::Sysctl {
            name: key::sysctl_name(&format!("/{relative}")),
        });
    }
    match path.starts_with("/sys/") || path.starts_with("/proc/") {
        true => Ok(Key::File { path: path.into() }),
        false => refuse(format!(
            "only files below /proc and /sys can be written, not {path}"
        )),
    }
}

/// Checks all writes before applying any
fn write_all(shim: &Shim, writes: &[(String, String)]) -> Result<()> {
    let keys: Vec<_> = writes
        .iter()
        .map(|(path, value)| key(path).map(|key| (key, key::normalize(value))))
        .collect::<Result<_>>()?;
    for (key, value) in &keys {
        match key {
            Key::Sysctl { name } => shim.check_sysctl(name, value)?,
            Key::File { path } => shim.check_file(path)?,
            _ => unreachable!(),
        }
    }
    for (key, value) in keys {
        shim.write(key, &value)?;
    }
    Ok(())
}

/// `tee [-a] FILE...`: copies stdin to stdout and writes it to the files
pub fn tee(shim: &Shim, args: &[String]) -> Result<i32> {
    let mut files = vec![];
    for arg in args {
        match arg.as_str() {
            "-a" | "--append" | "-i" | "--ignore-interrupts" | "-p" => {}
            arg if arg.starts_with('-') => {
                return refuse(format!("tee option {arg} is not supported by ephx"));
            }
            arg => files.push(arg),
        }
    }
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let _ = io::stdout().write_all(input.as_bytes());
    let writes: Vec<_> = files
        .into_iter()
        .map(|f| (f.to_owned(), input.clone()))
        .collect();
    write_all(shim, &writes)?;
    Ok(0)
}

/// `sh -c 'echo VALUE > FILE; …'`, the only shell script ephx understands
pub fn shell(shim: &Shim, args: &[String]) -> Result<i32> {
    let ["-c", script] = args.iter().map(String::as_str).collect::<Vec<_>>()[..] else {
        return refuse("only `sudo sh -c 'echo VALUE > FILE'` is supported");
    };
    write_all(shim, &parse_script(script)?)?;
    Ok(0)
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Redirect,
    Separator,
}

/// The writes of a script of `echo VALUE > FILE` separated by `;` or `&&`
fn parse_script(script: &str) -> Result<Vec<(String, String)>> {
    let unsupported = || refuse("only `echo VALUE > FILE` is supported in sudo sh -c");
    let tokens = tokenize(script)?;
    let mut writes = vec![];
    for statement in tokens.split(|t| *t == Token::Separator) {
        if statement.is_empty() {
            continue;
        }
        let [
            Token::Word(echo),
            values @ ..,
            Token::Redirect,
            Token::Word(path),
        ] = statement
        else {
            return unsupported();
        };
        let values: Option<Vec<&str>> = values
            .iter()
            .map(|t| match t {
                Token::Word(w) => Some(w.as_str()),
                _ => None,
            })
            .collect();
        let Some(values) = values else {
            return unsupported();
        };
        let values: Vec<_> = values.into_iter().skip_while(|&v| v == "-n").collect();
        // `-e` and the like would make echo write something else than the value ephx checks
        if echo != "echo" || values.first().is_none_or(|value| value.starts_with('-')) {
            return unsupported();
        }
        writes.push((path.clone(), values.join(" ")));
    }
    Ok(writes)
}

fn tokenize(script: &str) -> Result<Vec<Token>> {
    let unsupported =
        || refuse("only `echo VALUE > FILE` is supported in sudo sh -c, without expansions");
    let mut tokens = vec![];
    let mut word: Option<String> = None;
    let mut chars = script.chars().peekable();
    let end_word = |word: &mut Option<String>, tokens: &mut Vec<Token>| {
        if let Some(w) = word.take() {
            tokens.push(Token::Word(w));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => end_word(&mut word, &mut tokens),
            '\'' => {
                let quoted: String = chars.by_ref().take_while(|&c| c != '\'').collect();
                word.get_or_insert_default().push_str(&quoted);
            }
            '"' => loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => word.get_or_insert_default().extend(chars.next()),
                    Some('$' | '`') | None => return unsupported(),
                    Some(c) => word.get_or_insert_default().push(c),
                }
            },
            '\\' => word.get_or_insert_default().extend(chars.next()),
            '>' => {
                end_word(&mut word, &mut tokens);
                chars.next_if_eq(&'>');
                tokens.push(Token::Redirect);
            }
            ';' => {
                end_word(&mut word, &mut tokens);
                tokens.push(Token::Separator);
            }
            '&' if chars.next_if_eq(&'&').is_some() => {
                end_word(&mut word, &mut tokens);
                tokens.push(Token::Separator);
            }
            '|' | '&' | '<' | '$' | '`' | '(' | ')' | '{' | '}' | '*' | '?' | '[' | '~' | '#' => {
                return unsupported();
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    end_word(&mut word, &mut tokens);
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writes(script: &str) -> Option<Vec<(String, String)>> {
        parse_script(script).ok()
    }

    fn write(path: &str, value: &str) -> (String, String) {
        (path.into(), value.into())
    }

    #[test]
    fn parses_echo_redirects() {
        assert_eq!(
            writes("echo 67108864 > /proc/sys/net/core/rmem_max"),
            Some(vec![write("/proc/sys/net/core/rmem_max", "67108864")])
        );
        assert_eq!(
            writes("echo -n '4096 131072 6291456' >/proc/sys/net/ipv4/tcp_rmem && echo ff>/sys/x"),
            Some(vec![
                write("/proc/sys/net/ipv4/tcp_rmem", "4096 131072 6291456"),
                write("/sys/x", "ff")
            ])
        );
        assert_eq!(
            writes("echo \"a b\" >> /sys/x;"),
            Some(vec![write("/sys/x", "a b")])
        );
    }

    #[test]
    fn refuses_other_scripts() {
        assert!(writes("echo $X > /sys/x").is_none());
        assert!(writes("cat /etc/shadow | tee /sys/x").is_none());
        assert!(writes("rm -rf /").is_none());
        assert!(writes("echo > /sys/x").is_none());
        assert!(writes("echo 1 > /sys/x /sys/y").is_none());
        assert!(writes("echo -e '\\x31' > /sys/x").is_none());
        assert!(writes("echo -n -E 1 > /sys/x").is_none());
    }

    #[test]
    fn maps_paths_to_keys() {
        assert_eq!(
            key("/proc/sys/net/core/rmem_max").ok(),
            Some(Key::Sysctl {
                name: "net.core.rmem_max".into()
            })
        );
        assert_eq!(
            key("/sys/x").ok(),
            Some(Key::File {
                path: "/sys/x".into()
            })
        );
        assert!(key("/etc/passwd").is_err());
        assert!(key("/sys/../etc/passwd").is_err());
        assert!(key("/sys//x").is_err());
        assert!(key("/sys/./x").is_err());
        assert!(key("/proc/sys/net/ipv4/conf/./ip_forward").is_err());
    }
}
