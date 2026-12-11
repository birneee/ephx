//! `ephx status` and `ephx history`

use std::io;

use crate::{
    config::Config,
    history::{self, Event, Record, SessionRecords, SessionResult, now},
    journal::Session,
    key::{self, quote_all},
    state::{self, State},
    sys,
};

/// Prints a line whose text comes partly from users, without control characters, which
/// could otherwise drive the reader's terminal
macro_rules! say {
    ($($arg:tt)*) => {
        println!("{}", printable(&format!($($arg)*)))
    };
}

fn printable(text: &str) -> String {
    let replace = |c: char| match c.is_control() && c != '\n' {
        true => '?',
        false => c,
    };
    text.chars().map(replace).collect()
}

/// The widest command a summary shows whole
const SUMMARY_WIDTH: usize = 60;

/// What a session runs, as its user wrote it
pub fn describe_command(command: &[String]) -> String {
    match command {
        [shell] if shell == "bash" => "an interactive shell".into(),
        command => quote_all(written(command)),
    }
}

/// `describe_command` on one short line: a script or a longer command by the start of its
/// first line, followed by `…`
pub fn summarize_command(command: &[String]) -> String {
    let described = describe_command(command);
    if described.chars().count() <= SUMMARY_WIDTH {
        return described;
    }
    let text = written(command).join(" ");
    let first = text.lines().map(str::trim).find(|line| !line.is_empty());
    let first: String = first
        .into_iter()
        .flat_map(str::chars)
        .take(SUMMARY_WIDTH)
        .collect();
    format!("{first} …")
}

/// The words the user wrote, without the `bash -c` ephx runs them with
fn written(command: &[String]) -> &[String] {
    match command {
        [shell, flag, rest @ ..] if shell == "bash" && flag == "-c" => rest,
        command => command,
    }
}

/// A key someone else changed during the session
pub fn describe_outside(applied: &str, current: &str) -> String {
    format!("`{applied}` was changed outside ephx to {current}, which is kept")
}

pub fn format_duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        s => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

pub fn status(config: &Config) -> io::Result<()> {
    let state = State::new(config);
    let alive = state.guardian_alive()?;
    let Some(session) = state.session()? else {
        say!("machine free");
        return Ok(());
    };
    match alive {
        true => say!(
            "machine in use by {} since {} ({}): {}\nsession {}, guardian pid {}",
            session.user,
            sys::local_time(session.start, "%Y-%m-%d %H:%M"),
            format_duration(now().saturating_sub(session.start)),
            summarize_command(&session.command),
            session.id,
            session.pid,
        ),
        false => say!(
            "stale session {} of {}, whose guardian died; the next ephx rolls it back",
            session.id,
            session.user
        ),
    }
    print_changes(&session);
    Ok(())
}

fn print_changes(session: &Session) {
    // settings journaled in case the session's programs change them, or while a shim does
    let changes: Vec<_> = session
        .changes
        .iter()
        .filter(|change| change.new != key::PENDING)
        .collect();
    if changes.is_empty() {
        say!("no changes");
    }
    for change in changes {
        say!(
            "  {}\n    rollback: {}",
            change.applied(),
            change.rollback()
        );
    }
}

pub fn history(config: &Config, all: bool, verbose: bool, count: usize) -> io::Result<()> {
    let state = State::new(config);
    let caller = sys::Caller::current()?;
    let running = match state.guardian_alive()? {
        true => state.session()?.map(|s| s.id),
        false => None,
    };
    let boot_id = state::boot_id();
    let sessions = history::sessions(state.history.read()?);
    let mine: Vec<_> = sessions
        .iter()
        .filter(|s| all || s.user == caller.user)
        .collect();
    for session in &mine[mine.len().saturating_sub(count)..] {
        print_session(session, &boot_id, running.as_deref(), verbose);
    }
    Ok(())
}

fn print_session(session: &SessionRecords, boot_id: &str, running: Option<&str>, verbose: bool) {
    let result = session.result(boot_id, running);
    let (start, command) = match session.start().map(|r| (r.time, &r.event)) {
        Some((time, Event::Start { command, .. })) => (time, Some(command)),
        _ => (session.records[0].time, None),
    };
    let summary = command.map_or("(start rotated away)".into(), |c| summarize_command(c));
    let duration = session.records.iter().find_map(|r| match &r.event {
        Event::End { duration, .. } => Some(*duration),
        _ => None,
    });
    let duration = duration.unwrap_or_else(|| {
        let last = session.records.last().map_or(start, |r| r.time);
        match result {
            SessionResult::Running => now(),
            _ => last,
        }
        .saturating_sub(start)
    });
    say!(
        "{}  {}  {}  {}  {}  [{}]",
        sys::local_time(start, "%Y-%m-%d %H:%M"),
        session.user,
        format_duration(duration),
        result,
        summary,
        session.id
    );
    if verbose && let Some(command) = command {
        let described = describe_command(command);
        if described != summary {
            say!("    command   {described}");
        }
    }
    // without `verbose`, what one command changed along and the rollback are summarized
    let folds = |a: &Record, b: &Record| match (&a.event, &b.event) {
        (
            Event::Change { side_effect, .. },
            Event::Change {
                side_effect: next, ..
            },
        ) => *side_effect && *next,
        (Event::Rollback { .. }, Event::Rollback { .. }) => true,
        _ => false,
    };
    for records in session.records.chunk_by(|a, b| !verbose && folds(a, b)) {
        match (&records[0].event, records.len()) {
            (event, 1) => print_event(event),
            (Event::Change { invoked, .. }, count) => {
                say!("    changes   {invoked}: {count} settings changed along, shown with -v")
            }
            _ => print_rollbacks(records),
        }
    }
}

/// The failed ones of more than one rollback, and how many ended how
fn print_rollbacks(records: &[Record]) {
    let outcomes = records.iter().filter_map(|record| match &record.event {
        Event::Rollback { outcome, .. } => Some(outcome.kind()),
        _ => None,
    });
    let mut counts: Vec<(&str, usize)> = vec![];
    for outcome in outcomes {
        match counts.iter_mut().find(|(counted, _)| *counted == outcome) {
            Some((_, count)) => *count += 1,
            None => counts.push((outcome, 1)),
        }
    }
    let counts: Vec<_> = counts
        .iter()
        .map(|(outcome, count)| format!("{count} {outcome}"))
        .collect();
    say!("    rollback  {}, shown with -v", counts.join(", "));
    for record in records {
        if matches!(&record.event, Event::Rollback { outcome, .. } if outcome.is_failure()) {
            print_event(&record.event);
        }
    }
}

fn print_event(event: &Event) {
    match event {
        Event::Start { .. } => {}
        Event::Change {
            invoked,
            applied,
            rollback,
            error,
            ..
        } => {
            say!("    change    {invoked}");
            if invoked != applied {
                say!("              applied:  {applied}");
            }
            say!("              rollback: {rollback}");
            if let Some(error) = error {
                say!("              failed:   {error}");
            }
        }
        Event::Refused { invoked, reason } => say!("    refused   {invoked}: {reason}"),
        Event::Exec {
            invoked,
            caps,
            exit,
        } => {
            say!(
                "    exec      {invoked} (with {}), exit {exit}",
                caps.join(", ")
            )
        }
        Event::Grant { request, process } => say!("    grant     {request} to {process}"),
        Event::Stop { processes, killed } => say!(
            "    stop      {} left: {}{}",
            processes.len(),
            processes.join(", "),
            if *killed { ", killed" } else { "" }
        ),
        Event::ChangedOutside { applied, current } => {
            say!("    outside   {}", describe_outside(applied, current))
        }
        Event::Rollback { command, outcome } => say!("    rollback  {command}: {outcome}"),
        Event::End { events_dropped, .. } if *events_dropped > 0 => {
            say!("    ({events_dropped} events over the limit not logged)")
        }
        Event::End { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_scripts_by_their_first_line() {
        let words = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert_eq!(summarize_command(&words(&["sleep", "600"])), "sleep 600");
        let script = words(&[
            "bash",
            "-c",
            "\nset -x\nsudo ethtool -N enp1s0 flow-type udp4 dst-port 9999 action 1\n",
        ]);
        assert_eq!(summarize_command(&script), "set -x …");
        assert_eq!(summarize_command(&words(&["bash"])), "an interactive shell");
    }
}
