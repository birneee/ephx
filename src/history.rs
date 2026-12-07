//! The event log in `/var/log/ephx`, rotated by size, one JSON object per line

use std::{
    fmt, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{config, journal::Outcome};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    pub time: u64,
    pub session: String,
    pub user: String,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Start {
        boot_id: String,
        pid: u32,
        cwd: String,
        command: Vec<String>,
    },
    Change {
        invoked: String,
        applied: String,
        rollback: String,
        /// Whether the command changed this along, without being asked to
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        side_effect: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Refused {
        invoked: String,
        reason: String,
    },
    Exec {
        invoked: String,
        caps: Vec<String>,
        exit: i32,
    },
    /// A BPF token or AF_XDP socket handed to a process that asked at the session's socket
    Grant {
        request: String,
        process: String,
    },
    /// A key that held something else than the session set, found before the rollback
    ChangedOutside {
        applied: String,
        current: String,
    },
    Rollback {
        command: String,
        outcome: Outcome,
    },
    /// Processes left when the session's main process ended
    Stop {
        processes: Vec<String>,
        killed: bool,
    },
    End {
        result: SessionResult,
        duration: u64,
        events_dropped: u64,
    },
}

/// How a session ended, or what became of one without an end
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(into = "&'static str", try_from = "String")]
pub enum SessionResult {
    Ok,
    Failed,
    Crashed,
    Running,
    Interrupted,
}

impl SessionResult {
    const ALL: [SessionResult; 5] = [
        SessionResult::Ok,
        SessionResult::Failed,
        SessionResult::Crashed,
        SessionResult::Running,
        SessionResult::Interrupted,
    ];

    /// The result as the history writes and shows it
    fn label(self) -> &'static str {
        match self {
            SessionResult::Ok => "ok",
            SessionResult::Failed => "failed",
            SessionResult::Crashed => "crashed",
            SessionResult::Running => "running",
            SessionResult::Interrupted => "interrupted (reboot)",
        }
    }
}

impl fmt::Display for SessionResult {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl From<SessionResult> for &'static str {
    fn from(result: SessionResult) -> &'static str {
        result.label()
    }
}

impl TryFrom<String> for SessionResult {
    type Error = String;

    fn try_from(label: String) -> Result<SessionResult, String> {
        let known = SessionResult::ALL
            .into_iter()
            .find(|result| result.label() == label);
        known.ok_or_else(|| format!("unknown session result {label:?}"))
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct Log {
    dir: PathBuf,
    max_size: u64,
    keep: u32,
}

impl Log {
    pub fn new(dir: &Path, config: &config::Log) -> Log {
        Log {
            dir: dir.to_owned(),
            max_size: config.max_size,
            keep: config.keep,
        }
    }

    /// `history.jsonl` for 0, `history.1.jsonl` and up for the rotated ones
    fn file(&self, index: u32) -> PathBuf {
        match index {
            0 => self.dir.join("history.jsonl"),
            i => self.dir.join(format!("history.{i}.jsonl")),
        }
    }

    /// Appends a record; the caller holds the journal lock, so it is the only writer
    pub fn append(&self, record: &Record) -> io::Result<()> {
        let mut line = serde_json::to_vec(record).map_err(io::Error::other)?;
        line.push(b'\n');
        let current = self.file(0);
        let size = fs::metadata(&current).map_or(0, |m| m.len());
        if size > 0 && size + line.len() as u64 > self.max_size {
            self.rotate()?;
        }
        fs::create_dir_all(&self.dir)?;
        // whatever the umask of the caller that created it
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755))?;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(current)?;
        // the old values were read as root; users see them through `ephx history`
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&line)?;
        // the history must survive a crash or power loss, the case it explains afterwards
        file.sync_data()
    }

    fn rotate(&self) -> io::Result<()> {
        for index in (0..=self.keep).rev() {
            let from = self.file(index);
            let result = match index {
                i if i == self.keep => fs::remove_file(&from),
                i => fs::rename(&from, self.file(i + 1)),
            };
            match result {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// All records, oldest first; lines that don't parse are skipped
    pub fn read(&self) -> io::Result<Vec<Record>> {
        let mut records = vec![];
        for index in (0..=self.keep).rev() {
            match fs::read_to_string(self.file(index)) {
                Ok(text) => {
                    records.extend(text.lines().filter_map(|l| serde_json::from_str(l).ok()))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(records)
    }
}

/// The records of one session, in order
pub struct SessionRecords {
    pub id: String,
    pub user: String,
    pub records: Vec<Record>,
}

impl SessionRecords {
    pub fn start(&self) -> Option<&Record> {
        self.records
            .iter()
            .find(|r| matches!(r.event, Event::Start { .. }))
    }

    /// The end's result, or what became of a session without one
    pub fn result(&self, boot_id: &str, running: Option<&str>) -> SessionResult {
        let end = self.records.iter().find_map(|r| match &r.event {
            Event::End { result, .. } => Some(*result),
            _ => None,
        });
        if let Some(result) = end {
            return result;
        }
        if running == Some(self.id.as_str()) {
            return SessionResult::Running;
        }
        match self.start().map(|r| &r.event) {
            Some(Event::Start {
                boot_id: start_boot,
                ..
            }) if start_boot != boot_id => SessionResult::Interrupted,
            _ => SessionResult::Crashed,
        }
    }
}

/// Groups records by session, in the order the sessions started
pub fn sessions(records: Vec<Record>) -> Vec<SessionRecords> {
    let mut sessions: Vec<SessionRecords> = vec![];
    for record in records {
        match sessions.iter_mut().rev().find(|s| s.id == record.session) {
            Some(session) => session.records.push(record),
            None => sessions.push(SessionRecords {
                id: record.session.clone(),
                user: record.user.clone(),
                records: vec![record],
            }),
        }
    }
    sessions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ephx-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn record(session: &str, event: Event) -> Record {
        Record {
            time: 1,
            session: session.into(),
            user: "alice".into(),
            event,
        }
    }

    fn start(boot_id: &str) -> Event {
        Event::Start {
            boot_id: boot_id.into(),
            pid: 1,
            cwd: "/".into(),
            command: vec!["bash".into()],
        }
    }

    #[test]
    fn records_round_trip_flat() {
        let change = record(
            "s",
            Event::Change {
                invoked: "sudo sysctl -w a=1".into(),
                applied: "sysctl -w a=1".into(),
                rollback: "sysctl -w a=0".into(),
                side_effect: false,
                error: None,
            },
        );
        let line = serde_json::to_string(&change).unwrap();
        assert!(line.contains(r#""event":"change""#));
        assert!(!line.contains("error"));
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), change);
    }

    #[test]
    fn writes_results_as_before() {
        let rollback = record(
            "s",
            Event::Rollback {
                command: "sysctl -w a=0".into(),
                outcome: Outcome::Failed("busy".into()),
            },
        );
        let line = serde_json::to_string(&rollback).unwrap();
        assert!(line.contains(r#""outcome":"failed: busy""#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), rollback);
        let end = Event::End {
            result: SessionResult::Crashed,
            duration: 1,
            events_dropped: 0,
        };
        let line = serde_json::to_string(&record("s", end)).unwrap();
        assert!(line.contains(r#""result":"crashed""#), "{line}");
    }

    #[test]
    fn rotates_by_size() {
        let dir = temporary_dir("rotate");
        let log = Log::new(
            &dir,
            &config::Log {
                max_size: 400,
                keep: 2,
                max_session_events: 0,
            },
        );
        for i in 0..50 {
            log.append(&record(&format!("s{i}"), start("b"))).unwrap();
        }
        let total: u64 = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        assert!(total <= 400 * 3, "{total}");
        assert!(!dir.join("history.3.jsonl").exists());
        let records = log.read().unwrap();
        assert_eq!(records.last().unwrap().session, "s49");
        assert!(
            records
                .windows(2)
                .all(|w| w[0].session < w[1].session || w[0].session.len() < w[1].session.len())
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn derives_results() {
        let records = vec![
            record("a", start("old-boot")),
            record("b", start("boot")),
            record("c", start("boot")),
            record("d", start("boot")),
            record(
                "c",
                Event::End {
                    result: SessionResult::Ok,
                    duration: 3,
                    events_dropped: 0,
                },
            ),
        ];
        let sessions = sessions(records);
        let results: Vec<_> = sessions
            .iter()
            .map(|s| s.result("boot", Some("d")))
            .collect();
        use SessionResult::*;
        assert_eq!(results, [Interrupted, Crashed, Ok, Running]);
    }
}
