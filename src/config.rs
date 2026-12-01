//! The policy in `/etc/ephx.toml`: global settings, and rules per group and user

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Deserializer};

use crate::{grants::Permissions, key, sys::Caller};

pub const CONFIG: &str = "/etc/ephx.toml";
pub const RUN_DIR: &str = "/run/ephx";
pub const LOG_DIR: &str = "/var/log/ephx";
/// Written to `CONFIG` on the first run, when there is no policy yet
pub const DEFAULT_POLICY: &str = include_str!("../policy.toml");

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// How long leftover processes get between SIGTERM and SIGKILL
    #[serde(default = "default_stop_timeout", deserialize_with = "duration")]
    pub stop_timeout: Duration,
    /// Interfaces nobody may change, in addition to the default route's and ssh's
    #[serde(default)]
    pub protected_interfaces: Vec<String>,
    #[serde(default)]
    pub log: Log,
    /// The directory of the shims, prepended to the session's PATH
    #[serde(default = "default_shim_dir")]
    pub shim_dir: PathBuf,
    /// Where the sessions' cgroups are created
    #[serde(default = "default_cgroup_root")]
    pub cgroup_root: PathBuf,
    /// Absolute paths of the real tools, like `ethtool`, searched in system paths if not given
    #[serde(default)]
    pub tools: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub groups: BTreeMap<String, Rules>,
    #[serde(default)]
    pub users: BTreeMap<String, Rules>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    /// Size at which the history is rotated
    #[serde(deserialize_with = "size")]
    pub max_size: u64,
    /// How many rotated history files are kept
    pub keep: u32,
    /// How many change, refused and exec events one session may log; later ones are counted
    pub max_session_events: u64,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            max_size: 10 << 20,
            keep: 5,
            max_session_events: 10_000,
        }
    }
}

/// What a user may do; the user's groups, then the user are merged
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct Rules {
    pub sysctl: BTreeMap<String, Allowed>,
    /// Writable files below /sys and /proc, `*` matches within one path component
    pub files: Vec<String>,
    /// Interfaces ethtool and ip may change
    pub interfaces: Vec<String>,
    /// Modules that may be loaded and unloaded, by name, or by path for insmod
    pub modules: Vec<String>,
    /// Modules that may be unloaded although they were loaded before the session, because the
    /// host configures their devices again when they are loaded again
    pub reload: Vec<String>,
    /// Commands, by name or path, and the capabilities they run with, of `PROCESS_CAPS`
    pub caps: BTreeMap<String, Vec<String>>,
    /// The locked memory limit of the session's processes, e.g. for AF_XDP's UMEM
    #[serde(deserialize_with = "optional_size")]
    pub memlock: Option<u64>,
    /// What a BPF token of the session delegates
    pub bpf: Bpf,
    /// Whether the session hands out AF_XDP sockets
    pub af_xdp: Option<bool>,
}

/// The values of the bpffs options `delegate_cmds`, `delegate_maps`, `delegate_progs` and
/// `delegate_attachs`, as the kernel's BPF token documentation names them
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Bpf {
    pub cmds: Vec<String>,
    pub maps: Vec<String>,
    pub progs: Vec<String>,
    pub attachs: Vec<String>,
}

impl Bpf {
    fn options(&self) -> [(&'static str, &Vec<String>); 4] {
        [
            ("delegate_cmds", &self.cmds),
            ("delegate_maps", &self.maps),
            ("delegate_progs", &self.progs),
            ("delegate_attachs", &self.attachs),
        ]
    }
}

/// The BPF commands whose objects live only as long as a process holds their descriptor, so
/// that nothing is left to roll back once the session's processes are stopped. No token is
/// handed out while its holder could pin such an object, see `Grants::check_no_pinning`.
pub const TOKEN_CMDS: [&str; 4] = ["map_create", "prog_load", "btf_load", "link_create"];

/// The capabilities whose effects end with the process, so that nothing is left to roll back.
/// Others are refused: `net_admin`, `sys_admin` or `bpf` change the system beyond the
/// process, `sys_nice` other processes, and `ipc_lock` can lock lasting SysV shared memory.
pub const PROCESS_CAPS: [&str; 2] = ["perfmon", "net_raw"];

/// The values a sysctl may be set to
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum Allowed {
    /// `true` allows any value, `false` takes back what a less specific rule allowed
    Any(bool),
    /// Inclusive, for each number of a value like `4096 131072 6291456`
    Range([i64; 2]),
    Values(Vec<String>),
}

impl Allowed {
    pub fn allows(&self, value: &str) -> bool {
        match self {
            Allowed::Any(any) => *any,
            Allowed::Range([min, max]) => {
                !value.trim().is_empty()
                    && value
                        .split_whitespace()
                        .all(|n| n.parse::<i64>().is_ok_and(|n| (*min..=*max).contains(&n)))
            }
            Allowed::Values(values) => values.iter().any(|v| key::normalize(v) == value),
        }
    }
}

impl Rules {
    fn merge(&mut self, other: &Rules) {
        self.sysctl.extend(other.sysctl.clone());
        let union = |list: &mut Vec<String>, more: &[String]| {
            for item in more {
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
        };
        union(&mut self.files, &other.files);
        union(&mut self.interfaces, &other.interfaces);
        union(&mut self.modules, &other.modules);
        union(&mut self.reload, &other.reload);
        self.caps.extend(other.caps.clone());
        self.memlock = other.memlock.or(self.memlock);
        union(&mut self.bpf.cmds, &other.bpf.cmds);
        union(&mut self.bpf.maps, &other.bpf.maps);
        union(&mut self.bpf.progs, &other.bpf.progs);
        union(&mut self.bpf.attachs, &other.bpf.attachs);
        self.af_xdp = other.af_xdp.or(self.af_xdp);
    }

    /// Whether every BPF command delegated is one of `TOKEN_CMDS`
    fn check_bpf(&self) -> Result<(), String> {
        match self
            .bpf
            .cmds
            .iter()
            .find(|cmd| !TOKEN_CMDS.contains(&cmd.as_str()))
        {
            Some(cmd) => Err(format!(
                "bpf: what {cmd} creates could outlive the session's processes, which ephx \
                 could not roll back; only {} are allowed",
                TOKEN_CMDS.join(", ")
            )),
            None => Ok(()),
        }
    }

    /// What the session's socket hands to the processes asking there
    pub fn permissions(&self) -> Permissions {
        Permissions {
            delegate: self
                .bpf
                .options()
                .into_iter()
                .filter(|(_, values)| !values.is_empty())
                .map(|(option, values)| (option.to_owned(), values.join(":")))
                .collect(),
            af_xdp: self.af_xdp == Some(true),
            memlock: self.memlock,
        }
    }

    /// Whether every capability granted is one of `PROCESS_CAPS`
    fn check_caps(&self) -> Result<(), String> {
        for (command, caps) in &self.caps {
            for cap in caps {
                let name = cap.to_ascii_lowercase();
                let name = name.strip_prefix("cap_").unwrap_or(&name);
                if !PROCESS_CAPS.contains(&name) {
                    return Err(format!(
                        "caps of {command}: {cap} can change the system beyond the process, \
                         which ephx could not roll back; only {} are allowed",
                        PROCESS_CAPS.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }

    /// Whether `name`, in canonical sysctl form, may be set to `value`; of several matching
    /// patterns the one with the fewest wildcards decides
    pub fn allows_sysctl(&self, name: &str, value: &str) -> Result<(), String> {
        let rule = self
            .sysctl
            .iter()
            .filter(|(pattern, _)| matches(&key::sysctl_name(pattern), name, '.'))
            .min_by_key(|(pattern, _)| pattern.matches('*').count());
        match rule {
            None => Err(format!("{name} is not allowed")),
            Some((_, allowed)) if allowed.allows(value) => Ok(()),
            Some((_, allowed)) => Err(format!("{name} = {value} is not allowed, only {allowed:?}")),
        }
    }

    pub fn allows_file(&self, path: &str) -> Result<(), String> {
        match self.files.iter().any(|pattern| matches(pattern, path, '/')) {
            true => Ok(()),
            false => Err(format!("writing {path} is not allowed")),
        }
    }

    pub fn allows_interface(&self, dev: &str) -> Result<(), String> {
        match self.interfaces.iter().any(|d| d == dev) {
            true => Ok(()),
            false => Err(format!("changing {dev} is not allowed")),
        }
    }

    /// Whether the module `name` may be loaded or unloaded; insmod also passes its `path`
    pub fn allows_module(&self, name: &str, path: Option<&str>) -> Result<(), String> {
        let allowed = self.modules.iter().any(|m| match path {
            Some(path) => m == path,
            None => key::module_name(m) == name,
        });
        match allowed {
            true => Ok(()),
            false => Err(format!("module {} is not allowed", path.unwrap_or(name))),
        }
    }

    /// The capabilities `command`, as invoked, runs with, if it is configured: a name only as
    /// that name, which ephx looks up where the system's tools are, a path only as that path
    pub fn caps(&self, command: &str) -> Option<&[String]> {
        self.caps.get(command).map(Vec::as_slice)
    }
}

/// Whether `text` matches `pattern`, in which `*` matches anything within one component
pub fn matches(pattern: &str, text: &str, separator: char) -> bool {
    let (pattern, text): (Vec<_>, Vec<_>) = (
        pattern.split(separator).collect(),
        text.split(separator).collect(),
    );
    pattern.len() == text.len()
        && pattern
            .iter()
            .zip(&text)
            .all(|(p, t)| glob(p.as_bytes(), t.as_bytes()))
}

fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|i| glob(rest, &text[i..])),
        Some((c, rest)) => text
            .split_first()
            .is_some_and(|(t, text)| t == c && glob(rest, text)),
    }
}

/// Loads the policy, writing the default one first if there is none
pub fn load() -> io::Result<Config> {
    let path = Path::new(CONFIG);
    if !path.exists() {
        create_default(path)?;
    }
    Config::load(path)
}

fn create_default(path: &Path) -> io::Result<()> {
    let context = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("writing the default policy to {}: {e}", path.display()),
        )
    };
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        file => file.map_err(context)?,
    };
    fchown(&file, Some(0), Some(0)).map_err(context)?;
    // readable by everyone, whatever the caller's umask
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(context)?;
    file.write_all(DEFAULT_POLICY.as_bytes()).map_err(context)?;
    crate::message!(
        "ephx: wrote the default policy to {}, see docs/policy.md",
        path.display()
    );
    Ok(())
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Config> {
        let text = fs::read_to_string(path)
            .map_err(|e| io::Error::new(e.kind(), format!("reading {}: {e}", path.display())))?;
        Self::parse(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        })
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if config.stop_timeout > MAX_STOP_TIMEOUT {
            return Err(format!(
                "stop_timeout must be at most {MAX_STOP_TIMEOUT:?}, the session's end waits that long"
            ));
        }
        let rule_sets = config
            .groups
            .iter()
            .map(|(name, rules)| (format!("groups.{name}"), rules))
            .chain(
                config
                    .users
                    .iter()
                    .map(|(name, rules)| (format!("users.{name}"), rules)),
            );
        for (name, rules) in rule_sets {
            rules.check_caps().map_err(|e| format!("{name}: {e}"))?;
            rules.check_bpf().map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(config)
    }

    /// The rules of `caller`: its groups in name order, then its own
    pub fn rules(&self, caller: &Caller) -> Rules {
        let mut rules = Rules::default();
        for (group, group_rules) in &self.groups {
            if caller.groups.contains(group) {
                rules.merge(group_rules);
            }
        }
        if let Some(user_rules) = self.users.get(&caller.user) {
            rules.merge(user_rules);
        }
        rules
    }

    /// The commands any rule gives capabilities by name, which need a shim like the tools
    pub fn caps_commands(&self) -> Vec<String> {
        let rule_sets = self.groups.values().chain(self.users.values());
        let mut commands: Vec<String> = rule_sets
            .flat_map(|rules| rules.caps.keys())
            .filter(|command| !command.contains('/'))
            .cloned()
            .collect();
        commands.sort();
        commands.dedup();
        commands
    }

    /// The real `tool`, configured or found in the system paths
    pub fn tool(&self, name: &str) -> PathBuf {
        if let Some(path) = self.tools.get(name) {
            return path.clone();
        }
        [
            "/run/current-system/sw/bin",
            "/usr/sbin",
            "/sbin",
            "/usr/bin",
            "/bin",
        ]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| Path::new("/usr/sbin").join(name))
    }
}

const MAX_STOP_TIMEOUT: Duration = Duration::from_secs(3600);

fn default_stop_timeout() -> Duration {
    Duration::from_secs(10)
}

fn default_shim_dir() -> PathBuf {
    "/usr/lib/ephx/shims".into()
}

fn default_cgroup_root() -> PathBuf {
    "/sys/fs/cgroup/ephx".into()
}

fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration(&text).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "invalid duration {text:?}, expected e.g. 500ms, 10s, 5m, 1h"
        ))
    })
}

fn size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Size {
        Bytes(u64),
        Text(String),
    }
    match Size::deserialize(deserializer)? {
        Size::Bytes(bytes) => Ok(bytes),
        Size::Text(text) => parse_size(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid size {text:?}, expected e.g. 512K, 10M, 1G"
            ))
        }),
    }
}

fn optional_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    size(deserializer).map(Some)
}

fn split_unit(text: &str) -> (&str, &str) {
    let text = text.trim();
    text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    )
}

pub fn parse_duration(text: &str) -> Option<Duration> {
    let (number, unit) = split_unit(text);
    let number: u64 = number.parse().ok()?;
    Some(match unit.trim() {
        "ms" => Duration::from_millis(number),
        "" | "s" => Duration::from_secs(number),
        "m" | "min" => Duration::from_secs(number * 60),
        "h" => Duration::from_secs(number * 3600),
        _ => return None,
    })
}

pub fn parse_size(text: &str) -> Option<u64> {
    let (number, unit) = split_unit(text);
    let number: u64 = number.parse().ok()?;
    let shift = match unit.trim().trim_end_matches(['B', 'i']) {
        "" => 0,
        "K" | "k" => 10,
        "M" => 20,
        "G" => 30,
        _ => return None,
    };
    Some(number << shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
        stop_timeout = "3s"
        protected_interfaces = ["eno1"]
        log = { max_size = "1M", keep = 2 }

        [groups.ephx]
        sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.ipv4.tcp_rmem" = [4096, 268435456], "kernel.perf_event_paranoid" = ["-1", "2"] }
        files = ["/sys/class/net/ens1f0/queues/rx-*/rps_cpus"]
        interfaces = ["ens1f0"]
        caps = { perf = ["perfmon"] }

        [groups.thesis]
        modules = ["ice", "/home/alice/ice.ko"]
        caps = { "xdp-bench" = ["net_raw"] }
        memlock = "64M"

        [users.bob]
        sysctl = { "net.core.rmem_max" = false }
    "#;

    fn caller(user: &str, groups: &[&str]) -> Caller {
        let mut caller = Caller::current().unwrap();
        caller.user = user.into();
        caller.groups = groups.iter().map(|g| g.to_string()).collect();
        caller
    }

    #[test]
    fn parses_settings() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.stop_timeout, Duration::from_secs(3));
        assert_eq!(config.log.max_size, 1 << 20);
        assert_eq!(config.log.keep, 2);
        assert_eq!(config.log.max_session_events, 10_000);
        assert!(Config::parse("bogus = 1").is_err());
        assert_eq!(config.caps_commands(), ["perf", "xdp-bench"]);
    }

    #[test]
    fn merges_groups_and_users() {
        let config = Config::parse(EXAMPLE).unwrap();
        let alice = config.rules(&caller("alice", &["ephx", "users", "thesis"]));
        assert!(alice.allows_module("ice", None).is_ok());
        assert!(
            alice
                .allows_module("ice", Some("/home/alice/ice.ko"))
                .is_ok()
        );
        assert!(alice.allows_module("mlx5_core", None).is_err());
        assert_eq!(alice.caps("xdp-bench").unwrap(), ["net_raw"]);
        assert_eq!(alice.memlock, Some(64 << 20));
        assert_eq!(alice.caps("perf").unwrap(), ["perfmon"]);
        // a program named like a configured one isn't that one
        assert!(alice.caps("/usr/bin/perf").is_none());
        assert!(alice.caps("./perf").is_none());
        let bob = config.rules(&caller("bob", &["ephx", "users"]));
        assert!(bob.allows_module("ice", None).is_err());
        assert!(bob.caps("xdp-bench").is_none());
        assert_eq!(bob.memlock, None);
        assert!(bob.allows_sysctl("net.core.rmem_max", "8192").is_err());
    }

    #[test]
    fn refuses_capabilities_beyond_the_process() {
        let error = Config::parse("[groups.x]\ncaps = { bpftool = [\"perfmon\", \"net_admin\"] }")
            .unwrap_err();
        assert!(
            error.contains("groups.x") && error.contains("net_admin"),
            "{error}"
        );
        assert!(Config::parse("[users.a]\ncaps = { perf = [\"CAP_PERFMON\"] }").is_ok());
        assert!(Config::parse("[groups.ephx]\ncaps = { x = [\"ipc_lock\"] }").is_err());
    }

    #[test]
    fn merges_what_the_socket_grants() {
        let config = Config::parse(
            r#"
            [groups.ephx]
            bpf = { cmds = ["prog_load"], progs = ["xdp"] }
            [groups.thesis]
            bpf = { cmds = ["prog_load", "link_create"], attachs = ["xdp"] }
            af_xdp = true
            memlock = "64M"
            [users.bob]
            af_xdp = false
            "#,
        )
        .unwrap();
        let alice = config
            .rules(&caller("alice", &["ephx", "thesis"]))
            .permissions();
        let option = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        assert_eq!(
            alice.delegate,
            [
                option("delegate_cmds", "prog_load:link_create"),
                option("delegate_progs", "xdp"),
                option("delegate_attachs", "xdp"),
            ]
        );
        assert!(alice.af_xdp);
        assert_eq!(alice.memlock, Some(64 << 20));
        assert!(
            !config
                .rules(&caller("bob", &["ephx", "thesis"]))
                .permissions()
                .af_xdp
        );
        assert!(!config.rules(&caller("eve", &[])).permissions().af_xdp);
    }

    #[test]
    fn refuses_bpf_commands_whose_objects_outlive_the_process() {
        let error =
            Config::parse("[users.a]\nbpf = { cmds = [\"prog_load\", \"any\"] }").unwrap_err();
        assert!(
            error.contains("users.a") && error.contains("any"),
            "{error}"
        );
    }

    #[test]
    fn prefers_the_more_specific_sysctl_pattern() {
        let config = Config::parse(
            r#"
            [groups.ephx]
            sysctl = { "net.ipv4.conf.*.rp_filter" = true, "net.ipv4.conf.all.rp_filter" = false }
            "#,
        )
        .unwrap();
        let rules = config.rules(&caller("alice", &["ephx"]));
        assert!(
            rules
                .allows_sysctl("net.ipv4.conf.eth0.rp_filter", "1")
                .is_ok()
        );
        assert!(
            rules
                .allows_sysctl("net.ipv4.conf.all.rp_filter", "1")
                .is_err()
        );
    }

    #[test]
    fn checks_values() {
        let rules = Config::parse(EXAMPLE)
            .unwrap()
            .rules(&caller("alice", &["ephx"]));
        assert!(rules.allows_sysctl("net.core.rmem_max", "67108864").is_ok());
        assert!(rules.allows_sysctl("net.core.rmem_max", "1").is_err());
        assert!(rules.allows_sysctl("net.core.wmem_max", "8192").is_err());
        assert!(
            rules
                .allows_sysctl("net.ipv4.tcp_rmem", "4096 131072 6291456")
                .is_ok()
        );
        assert!(
            rules
                .allows_sysctl("net.ipv4.tcp_rmem", "4096 131072 999999999999")
                .is_err()
        );
        assert!(
            rules
                .allows_sysctl("kernel.perf_event_paranoid", "-1")
                .is_ok()
        );
        assert!(
            rules
                .allows_sysctl("kernel.perf_event_paranoid", "0")
                .is_err()
        );
    }

    #[test]
    fn matches_file_patterns() {
        let rules = Config::parse(EXAMPLE)
            .unwrap()
            .rules(&caller("alice", &["ephx"]));
        assert!(
            rules
                .allows_file("/sys/class/net/ens1f0/queues/rx-3/rps_cpus")
                .is_ok()
        );
        assert!(
            rules
                .allows_file("/sys/class/net/ens1f0/queues/tx-3/rps_cpus")
                .is_err()
        );
        assert!(
            rules
                .allows_file("/sys/class/net/ens1f0/queues/rx-3/x/rps_cpus")
                .is_err()
        );
    }

    #[test]
    fn default_policy_grants_the_ephx_group() {
        let config = Config::parse(DEFAULT_POLICY).unwrap();
        let alice = config.rules(&caller("alice", &["ephx"]));
        assert!(alice.allows_sysctl("net.core.rmem_max", "67108864").is_ok());
        assert_eq!(alice.caps("perf").unwrap(), ["perfmon"]);
        let eve = config.rules(&caller("eve", &[]));
        assert!(eve.allows_sysctl("net.core.rmem_max", "67108864").is_err());
    }

    #[test]
    fn parses_units() {
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("2m"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration("2x"), None);
        assert_eq!(parse_size("10M"), Some(10 << 20));
        assert_eq!(parse_size("4KiB"), Some(4 << 10));
        assert_eq!(parse_size("12"), Some(12));
    }
}
