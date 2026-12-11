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
use sha2::{Digest, Sha256};

use crate::{
    grants::Permissions,
    key,
    sys::{self, Caller},
};

pub const CONFIG: &str = "/etc/ephx.toml";
/// Written to `CONFIG` on the first run, when there is no policy yet
pub const DEFAULT_POLICY: &str = include_str!("../policy.toml");
/// The format of the policy this ephx reads
pub const VERSION: u32 = 2;

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The policy's format, `VERSION`, so that a policy written for another is refused, not
    /// read as something it doesn't mean
    pub version: u32,
    /// Network devices nobody may change, in addition to the default route's and ssh's
    #[serde(default)]
    pub protected_netdevs: Vec<String>,
    #[serde(default)]
    pub session: Session,
    #[serde(default)]
    pub paths: Paths,
    #[serde(default)]
    pub groups: BTreeMap<String, Rules>,
    #[serde(default)]
    pub users: BTreeMap<String, Rules>,
}

/// How sessions end and are logged
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct Session {
    /// How long leftover processes get between SIGTERM and SIGKILL
    #[serde(deserialize_with = "duration")]
    pub stop_timeout: Duration,
    pub log: Log,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            stop_timeout: Duration::from_secs(10),
            log: Log::default(),
        }
    }
}

/// Where ephx finds what it uses, set by the NixOS module
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct Paths {
    /// Where the sessions' cgroups are created
    pub cgroup_root: PathBuf,
    /// Absolute paths of the real tools, like `ethtool`, searched in system paths if not given
    pub tools: BTreeMap<String, PathBuf>,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            cgroup_root: "/sys/fs/cgroup/ephx".into(),
            tools: BTreeMap::new(),
        }
    }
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

/// What a user may do, named as Linux names it; the user's groups, then the user are merged
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct Rules {
    /// Below /proc/sys, by name like `net.core.rmem_max`
    pub sysctl: BTreeMap<String, Allowed>,
    /// Whether files below /sys may be written, `*` matches within one path component
    pub sysfs: BTreeMap<String, bool>,
    /// Whether files below /proc but /proc/sys may be written, `*` matches within one path
    /// component
    pub procfs: BTreeMap<String, bool>,
    /// Network devices, by name or a pattern in which `*` matches anything, and what of them
    /// may change
    pub netdev: BTreeMap<String, Netdev>,
    pub modules: Modules,
    /// Programs, by name or path, and the capabilities they run with, of `PROCESS_CAPS`
    pub capabilities: BTreeMap<String, Vec<String>>,
    pub rlimits: Rlimits,
    /// What a BPF token of the session delegates
    pub bpf_token: BpfToken,
}

/// Kernel modules a session may load and unload
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Modules {
    /// Whether a module may be loaded, and unloaded again: by name, by a file only root can
    /// replace, by the hash of a file's contents (`module_hash`), or `ANY_MODULE` for any,
    /// by name or by any file, effectively root
    pub load: BTreeMap<String, bool>,
    /// Whether a module loaded before the session may be unloaded, by name or `ANY_MODULE`,
    /// although its devices lose their configuration, as the host configures them again when
    /// the rollback loads it again
    pub unload: BTreeMap<String, bool>,
}

/// The entry of `Modules` for every module, which one of its own overrides
pub const ANY_MODULE: &str = "*";

/// Allowing a module: its own entry `false` refuses it, else one `true` allows it, else
/// `ANY_MODULE` decides
impl Modules {
    /// Whether `load` refuses a module known by any of `ids`, its name, file or hash, which
    /// no other entry overrides
    pub fn refuses(&self, ids: &[&str]) -> bool {
        ids.iter().any(|id| self.load.get(*id) == Some(&false))
    }

    /// Whether `load` allows `id` by an entry of its own
    pub fn lists(&self, id: &str) -> bool {
        self.load.get(id) == Some(&true)
    }

    /// Whether `load` allows modules it has no entry of their own for
    pub fn any(&self) -> bool {
        self.lists(ANY_MODULE)
    }

    /// Whether the module `name` may be loaded by name, and unloaded: by its own entry, a
    /// file's named after it, or `ANY_MODULE`
    pub fn allows_name(&self, name: &str) -> bool {
        !self.refuses(&[name])
            && (self.lists(name)
                || self.names_and_files().any(|m| key::module_name(m) == name)
                || self.any())
    }

    pub fn allows_unload(&self, name: &str) -> bool {
        let entry = self
            .unload
            .get(name)
            .or_else(|| self.unload.get(ANY_MODULE));
        entry == Some(&true)
    }

    /// The entries of `load` that allow a module by name, or by a file, which is named after
    /// its module; not hashes
    pub fn names_and_files(&self) -> impl Iterator<Item = &String> {
        self.load
            .iter()
            .filter(|(m, allowed)| **allowed && *m != ANY_MODULE && !m.starts_with(HASH_PREFIX))
            .map(|(m, _)| m)
    }
}

/// Resource limits of the session's processes, like `setrlimit`'s
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Rlimits {
    /// `RLIMIT_MEMLOCK`, e.g. for AF_XDP's UMEM, instead of `CAP_IPC_LOCK`
    #[serde(deserialize_with = "optional_size")]
    pub memlock: Option<u64>,
}

/// What a session may do with a network device
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Netdev {
    /// Its settings, each rolled back
    #[serde(deserialize_with = "all_or_listed")]
    pub settings: Settings,
    /// Whether AF_XDP sockets the session hands out may bind to it
    pub af_xdp: bool,
    /// Whether XDP programs the session's user loads with a BPF token may attach to it
    pub xdp: bool,
}

/// The settings of a network device that may change, named like the kernel's link
/// attributes and flags and ethtool's netlink messages; `true` for all, `false` for none
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    #[serde(deserialize_with = "all_or_listed")]
    pub link: Link,
    #[serde(deserialize_with = "all_or_listed")]
    pub rings: Rings,
    pub channels: bool,
    pub coalesce: bool,
    pub pause: bool,
    pub features: bool,
    pub privflags: bool,
    pub fec: bool,
    /// Whether ntuple rules may be added, and the session's own deleted
    pub ntuple: bool,
    /// Whether the RSS indirection table and hash key may change, from the default table
    pub rss: bool,
    /// Whether the settings of its NAPI instances may change
    pub napi: bool,
}

/// `IFLA_MTU`, `IFLA_TXQLEN` and the flags `IFF_UP`, `IFF_PROMISC` and `IFF_ALLMULTI`
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Link {
    pub mtu: Limit,
    pub txqlen: Limit,
    pub up: bool,
    pub promisc: bool,
    pub allmulti: bool,
}

/// The ring sizes of `ETHTOOL_MSG_RINGS_SET`
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Rings {
    pub rx: Limit,
    pub rx_mini: Limit,
    pub rx_jumbo: Limit,
    pub tx: Limit,
}

/// The values a number may be set to: `true` any, `false` none, the default, `[min, max]`
/// inclusive
#[derive(Deserialize, Default, Clone, Copy, Debug, PartialEq)]
#[serde(from = "LimitValue")]
pub struct Limit(pub Option<[u32; 2]>);

#[derive(Deserialize)]
#[serde(untagged)]
enum LimitValue {
    Any(bool),
    Range([u32; 2]),
}

impl From<LimitValue> for Limit {
    fn from(value: LimitValue) -> Limit {
        match value {
            LimitValue::Any(true) => Limit::ANY,
            LimitValue::Any(false) => Limit(None),
            LimitValue::Range(range) => Limit(Some(range)),
        }
    }
}

/// A rule of several settings, which `true` allows all of and `false` none of, the default
trait AllOrListed: Default + serde::de::DeserializeOwned {
    fn all() -> Self;
}

impl AllOrListed for Settings {
    /// Every setting; one ephx adds later joins only if it is rolled back like these
    fn all() -> Settings {
        Settings {
            link: Link::all(),
            rings: Rings::all(),
            channels: true,
            coalesce: true,
            pause: true,
            features: true,
            privflags: true,
            fec: true,
            ntuple: true,
            rss: true,
            napi: true,
        }
    }
}

impl AllOrListed for Link {
    fn all() -> Link {
        Link {
            mtu: Limit::ANY,
            txqlen: Limit::ANY,
            up: true,
            promisc: true,
            allmulti: true,
        }
    }
}

impl AllOrListed for Rings {
    fn all() -> Rings {
        Rings {
            rx: Limit::ANY,
            rx_mini: Limit::ANY,
            rx_jumbo: Limit::ANY,
            tx: Limit::ANY,
        }
    }
}

impl Limit {
    const ANY: Limit = Limit(Some([0, u32::MAX]));

    pub fn allows(self, value: &str) -> bool {
        let value = value.trim().parse::<u32>();
        matches!((self.0, value), (Some([min, max]), Ok(n)) if (min..=max).contains(&n))
    }
}

impl Settings {
    /// Whether the link setting `setting`, of `key::LINK_SETTINGS`, may be set to `value`
    pub fn allows_link(&self, setting: &str, value: &str) -> bool {
        match setting {
            "mtu" => self.link.mtu.allows(value),
            "txqlen" => self.link.txqlen.allows(value),
            "up" => self.link.up,
            "promisc" => self.link.promisc,
            "allmulti" => self.link.allmulti,
            _ => false,
        }
    }

    /// The limit of the ring `setting`, as ethtool's queries or the policy name it
    pub fn ring(&self, setting: &str) -> Limit {
        match setting {
            "rx" => self.rings.rx,
            "rx-mini" | "rx_mini" => self.rings.rx_mini,
            "rx-jumbo" | "rx_jumbo" => self.rings.rx_jumbo,
            "tx" => self.rings.tx,
            _ => Limit(None),
        }
    }

    /// Whether settings of the kind `group` may change: rings where any ring may
    pub fn allows(&self, group: key::Ethtool) -> bool {
        use key::Ethtool::*;
        match group {
            Rings => [
                &self.rings.rx,
                &self.rings.rx_mini,
                &self.rings.rx_jumbo,
                &self.rings.tx,
            ]
            .iter()
            .any(|limit| limit.0.is_some()),
            Channels => self.channels,
            Coalesce => self.coalesce,
            Pause => self.pause,
            Features => self.features,
            Privflags => self.privflags,
            Fec => self.fec,
            Rss => self.rss,
        }
    }
}

/// The values of the bpffs options `delegate_cmds`, `delegate_maps`, `delegate_progs` and
/// `delegate_attachs`, as the kernel's BPF token documentation names them
#[derive(Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct BpfToken {
    pub cmds: Option<Vec<String>>,
    pub maps: Option<Vec<String>>,
    pub progs: Option<Vec<String>>,
    pub attachs: Option<Vec<String>>,
}

impl BpfToken {
    fn options(&self) -> [(&'static str, &[String]); 4] {
        [
            ("delegate_cmds", &self.cmds),
            ("delegate_maps", &self.maps),
            ("delegate_progs", &self.progs),
            ("delegate_attachs", &self.attachs),
        ]
        .map(|(option, values)| (option, values.as_deref().unwrap_or_default()))
    }
}

/// The BPF commands whose objects live only as long as a process holds their descriptor, so
/// that nothing is left to roll back once the session's processes are stopped. No token is
/// handed out while its holder could pin such an object, see `GrantSocket::check_no_pinning`.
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
        // each entry replaces the earlier one of the same key
        self.sysctl.extend(other.sysctl.clone());
        self.sysfs.extend(other.sysfs.clone());
        self.procfs.extend(other.procfs.clone());
        self.netdev.extend(other.netdev.clone());
        self.modules.load.extend(other.modules.load.clone());
        self.modules.unload.extend(other.modules.unload.clone());
        self.capabilities.extend(other.capabilities.clone());
        self.rlimits.memlock = other.rlimits.memlock.or(self.rlimits.memlock);
        let (token, later) = (&mut self.bpf_token, &other.bpf_token);
        token.cmds = later.cmds.clone().or(token.cmds.take());
        token.maps = later.maps.clone().or(token.maps.take());
        token.progs = later.progs.clone().or(token.progs.take());
        token.attachs = later.attachs.clone().or(token.attachs.take());
    }

    /// Refuses rules that grant what ephx couldn't roll back
    fn validate(&self) -> Result<(), String> {
        self.check_caps()?;
        self.check_files()?;
        self.check_modules()?;
        self.check_bpf()
    }

    /// Whether every hash in `modules.load` is one `module_hash` makes
    fn check_modules(&self) -> Result<(), String> {
        let malformed = self.modules.load.keys().find(|m| {
            m.strip_prefix(HASH_PREFIX).is_some_and(|hex| {
                hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        });
        if let Some(hash) = malformed {
            return Err(format!(
                "modules: {hash} is not {HASH_PREFIX} and 64 lowercase hex digits"
            ));
        }
        Ok(())
    }

    /// Whether every capability granted is one of `PROCESS_CAPS`
    fn check_caps(&self) -> Result<(), String> {
        for (program, caps) in &self.capabilities {
            for cap in caps {
                let number = sys::capability(cap);
                let allowed = |&name: &&str| sys::capability(name) == number;
                if number.is_none() || !PROCESS_CAPS.iter().any(allowed) {
                    return Err(format!(
                        "capabilities of {program}: {cap} can change the system beyond the process, \
                         which ephx could not roll back; only {} are allowed",
                        PROCESS_CAPS.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }
    /// Whether every file is below its filesystem, and none below /proc/sys, whose files are
    /// sysctls
    fn check_files(&self) -> Result<(), String> {
        let outside = |files: &BTreeMap<String, bool>, root: &str| {
            files
                .keys()
                .find(|path| !path.starts_with(root) || path.starts_with("/proc/sys/"))
                .cloned()
        };
        if let Some(path) = outside(&self.sysfs, "/sys/") {
            return Err(format!("sysfs: {path} is not below /sys"));
        }
        if let Some(path) = outside(&self.procfs, "/proc/") {
            return Err(format!(
                "procfs: {path} is not below /proc, or is a sysctl, which `sysctl` names"
            ));
        }
        Ok(())
    }
    /// Whether every BPF command delegated is one of `TOKEN_CMDS`
    fn check_bpf(&self) -> Result<(), String> {
        match self
            .bpf_token
            .cmds
            .iter()
            .flatten()
            .find(|cmd| !TOKEN_CMDS.contains(&cmd.as_str()))
        {
            Some(cmd) => Err(format!(
                "bpf_token: what {cmd} creates could outlive the session's processes, which ephx \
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
                .bpf_token
                .options()
                .into_iter()
                .filter(|(_, values)| !values.is_empty())
                .map(|(option, values)| (option.to_owned(), values.join(":")))
                .collect(),
            af_xdp: self.netdev.values().any(|netdev| netdev.af_xdp),
            memlock: self.rlimits.memlock,
        }
    }

    /// Whether `name`, in canonical sysctl form, may be set to `value`; of several matching
    /// patterns the one with the fewest wildcards decides
    pub fn allows_sysctl(&self, name: &str, value: &str) -> Result<(), String> {
        match self.sysctl_rule(name) {
            None => Err(format!("{name} is not allowed")),
            Some(allowed) if allowed.allows(value) => Ok(()),
            Some(allowed) => Err(format!("{name} = {value} is not allowed, only {allowed:?}")),
        }
    }

    /// Whether `name` may be set to some value, before the value is known
    pub fn may_set_sysctl(&self, name: &str) -> Result<(), String> {
        match self.sysctl_rule(name) {
            None | Some(Allowed::Any(false)) => Err(format!("{name} is not allowed")),
            Some(_) => Ok(()),
        }
    }

    /// The rule for `name`, in canonical sysctl form: of several matching patterns, the one
    /// with the fewest wildcards
    fn sysctl_rule(&self, name: &str) -> Option<&Allowed> {
        most_specific(&self.sysctl, |pattern| {
            matches(&key::sysctl_name(pattern), name, '.')
        })
    }

    /// Whether `path` may be written: by the pattern with the fewest wildcards that matches it
    pub fn allows_file(&self, path: &str) -> Result<(), String> {
        let files = self.sysfs.iter().chain(&self.procfs);
        match most_specific(files, |pattern| matches(pattern, path, '/')) {
            Some(true) => Ok(()),
            _ => Err(format!("writing {path} is not allowed")),
        }
    }

    /// What may change of the network device `name`: the rule of the pattern with the fewest
    /// wildcards that matches it
    pub fn netdev(&self, name: &str) -> Option<&Netdev> {
        most_specific(&self.netdev, |pattern| {
            glob(pattern.as_bytes(), name.as_bytes())
        })
    }

    /// Whether the module `name` may be loaded by name, and unloaded, see `Modules::allows_name`
    pub fn allows_module(&self, name: &str) -> Result<(), String> {
        match self.modules.allows_name(name) {
            true => Ok(()),
            false => Err(format!("module {name} is not allowed")),
        }
    }
}

const HASH_PREFIX: &str = "sha256:";

/// The hash of a module file's `contents` as `modules.load` names it, `sha256:` and hex
pub fn module_hash(contents: &[u8]) -> String {
    format!("{HASH_PREFIX}{}", sys::hex(&Sha256::digest(contents)))
}

/// The rule of the pattern with the fewest wildcards of those that `matches`
fn most_specific<'a, T>(
    rules: impl IntoIterator<Item = (&'a String, &'a T)>,
    matches: impl Fn(&str) -> bool,
) -> Option<&'a T> {
    rules
        .into_iter()
        .filter(|(pattern, _)| matches(pattern))
        .min_by_key(|(pattern, _)| pattern.matches('*').count())
        .map(|(_, rule)| rule)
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
        // first, as a policy of another version may have keys this one doesn't know
        #[derive(Deserialize)]
        struct Versioned {
            version: Option<u32>,
        }
        let versioned: Versioned = toml::from_str(text).map_err(|e| e.to_string())?;
        if versioned.version != Some(VERSION) {
            let found = versioned
                .version
                .map_or("has no version".into(), |v| format!("is of version {v}"));
            return Err(format!(
                "the policy {found}, this ephx reads version {VERSION}; see docs/policy.md"
            ));
        }
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if config.session.stop_timeout > MAX_STOP_TIMEOUT {
            return Err(format!(
                "session.stop_timeout must be at most {MAX_STOP_TIMEOUT:?}, the session's end waits that long"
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
            rules.validate().map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(config)
    }

    /// Whether the policy has a section for `caller` or one of its groups, which alone lets it
    /// run ephx, as sudo's sudoers does
    pub fn has_rules(&self, caller: &Caller) -> bool {
        self.users.contains_key(&caller.user)
            || caller
                .groups
                .iter()
                .any(|group| self.groups.contains_key(group))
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

    /// The real `tool`, configured or found in the system paths
    pub fn tool(&self, name: &str) -> PathBuf {
        if let Some(path) = self.paths.tools.get(name) {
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

/// `true`, `false`, or the table of what is allowed
fn all_or_listed<'de, D: Deserializer<'de>, T: AllOrListed>(
    deserializer: D,
) -> Result<T, D::Error> {
    // a table's errors come from its own fields, which an untagged enum would hide
    match toml::Value::deserialize(deserializer)? {
        toml::Value::Boolean(true) => Ok(T::all()),
        toml::Value::Boolean(false) => Ok(T::default()),
        table => T::deserialize(table).map_err(serde::de::Error::custom),
    }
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

    /// Parses `text` as a policy of this version
    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(&format!("version = {VERSION}\n{text}"))
    }

    const EXAMPLE: &str = r#"
        protected_netdevs = ["eno1"]
        session = { stop_timeout = "3s", log = { max_size = "1M", keep = 2 } }

        [groups.ephx]
        sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.ipv4.tcp_rmem" = [4096, 268435456], "kernel.perf_event_paranoid" = ["-1", "2"] }
        sysfs = { "/sys/class/net/ens1f0/queues/rx-*/rps_cpus" = true }
        procfs = { "/proc/irq/*/smp_affinity_list" = true }
        capabilities = { perf = ["perfmon"] }

        [groups.ephx.netdev."ens1f*".settings]
        link = { mtu = [1280, 9000], up = true }
        rings = { rx = [64, 8192], tx = true }
        channels = true

        [groups.ephx.netdev.ens1f1.settings]
        pause = true

        [groups.ephx-drivers]
        modules = { load = { ice = true, "/opt/drivers/ice.ko" = true }, unload = { ice = true } }
        capabilities = { "xdp-bench" = ["net_raw"] }
        rlimits = { memlock = "64M" }

        [users.bob]
        sysctl = { "net.core.rmem_max" = false }

        [users.carol]
        modules.load."*" = true
    "#;

    fn caller(user: &str, groups: &[&str]) -> Caller {
        let mut caller = Caller::current().unwrap();
        caller.user = user.into();
        caller.groups = groups.iter().map(|g| g.to_string()).collect();
        caller
    }

    #[test]
    fn parses_settings() {
        let config = parse(EXAMPLE).unwrap();
        assert_eq!(config.session.stop_timeout, Duration::from_secs(3));
        assert_eq!(config.session.log.max_size, 1 << 20);
        assert_eq!(config.session.log.keep, 2);
        assert_eq!(config.session.log.max_session_events, 10_000);
        assert!(parse("bogus = 1").is_err());
        assert!(Config::parse("version = 2").is_ok());
        assert!(
            Config::parse("version = 1")
                .unwrap_err()
                .contains("is of version 1")
        );
        assert!(
            Config::parse("stop_timeout = \"3s\"")
                .unwrap_err()
                .contains("has no version")
        );
    }

    #[test]
    fn allows_callers_by_their_sections() {
        let config = parse(EXAMPLE).unwrap();
        assert!(config.has_rules(&caller("alice", &["users", "ephx"])));
        assert!(config.has_rules(&caller("carol", &[])));
        assert!(!config.has_rules(&caller("eve", &["users"])));
    }

    #[test]
    fn merges_groups_and_users() {
        let config = parse(EXAMPLE).unwrap();
        let alice = config.rules(&caller("alice", &["ephx", "users", "ephx-drivers"]));
        assert!(alice.allows_module("ice").is_ok());
        assert!(alice.allows_module("mlx5_core").is_err());
        assert_eq!(
            alice
                .capabilities
                .get("xdp-bench")
                .map(Vec::as_slice)
                .unwrap(),
            ["net_raw"]
        );
        assert_eq!(alice.rlimits.memlock, Some(64 << 20));
        assert_eq!(
            alice.capabilities.get("perf").map(Vec::as_slice).unwrap(),
            ["perfmon"]
        );
        // a program named like a configured one isn't that one
        assert!(
            alice
                .capabilities
                .get("/usr/bin/perf")
                .map(Vec::as_slice)
                .is_none()
        );
        assert!(
            alice
                .capabilities
                .get("./perf")
                .map(Vec::as_slice)
                .is_none()
        );
        let bob = config.rules(&caller("bob", &["ephx", "users"]));
        assert!(bob.allows_module("ice").is_err());
        let carol = config.rules(&caller("carol", &["ephx"]));
        assert!(carol.allows_module("mlx5_core").is_ok());
        assert!(
            bob.capabilities
                .get("xdp-bench")
                .map(Vec::as_slice)
                .is_none()
        );
        assert_eq!(bob.rlimits.memlock, None);
        assert!(bob.allows_sysctl("net.core.rmem_max", "8192").is_err());
    }

    #[test]
    fn refuses_capabilities_beyond_the_process() {
        let error = parse("[groups.x]\ncapabilities = { bpftool = [\"perfmon\", \"net_admin\"] }")
            .unwrap_err();
        assert!(
            error.contains("groups.x") && error.contains("net_admin"),
            "{error}"
        );
        assert!(parse("[users.a]\ncapabilities = { perf = [\"CAP_PERFMON\"] }").is_ok());
        assert!(parse("[groups.ephx]\ncapabilities = { x = [\"ipc_lock\"] }").is_err());
    }

    #[test]
    fn merges_what_the_socket_grants() {
        let config = parse(
            r#"
            [groups.ephx]
            bpf_token = { cmds = ["prog_load"], progs = ["xdp"] }
            [groups.ephx-drivers]
            bpf_token = { cmds = ["prog_load", "link_create"], attachs = ["xdp"] }
            rlimits = { memlock = "64M" }
            [groups.ephx-drivers.netdev."ens1f*"]
            af_xdp = true
            [users.bob.netdev."ens1f*"]
            af_xdp = false
            "#,
        )
        .unwrap();
        let alice = config
            .rules(&caller("alice", &["ephx", "ephx-drivers"]))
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
                .rules(&caller("bob", &["ephx", "ephx-drivers"]))
                .permissions()
                .af_xdp
        );
        assert!(!config.rules(&caller("eve", &[])).permissions().af_xdp);
    }

    #[test]
    fn refuses_bpf_commands_whose_objects_outlive_the_process() {
        let error =
            parse("[users.a]\nbpf_token = { cmds = [\"prog_load\", \"any\"] }").unwrap_err();
        assert!(
            error.contains("users.a") && error.contains("any"),
            "{error}"
        );
    }

    #[test]
    fn takes_back_what_a_group_allowed() {
        let config = parse(
            r#"
            [groups.ephx]
            sysfs = { "/sys/class/net/*/queues/rx-*/rps_cpus" = true }
            modules = { load = { "*" = true }, unload = { ice = true } }
            bpf_token = { cmds = ["prog_load"], progs = ["xdp"] }
            [users.bob]
            sysfs = { "/sys/class/net/eth0/queues/rx-*/rps_cpus" = false }
            modules = { load = { ice = false }, unload = { ice = false } }
            bpf_token = { progs = [] }
            "#,
        )
        .unwrap();
        let rps = |dev: &str| format!("/sys/class/net/{dev}/queues/rx-0/rps_cpus");
        let alice = config.rules(&caller("alice", &["ephx"]));
        assert!(alice.allows_file(&rps("eth0")).is_ok());
        assert!(alice.allows_module("ice").is_ok() && alice.modules.allows_unload("ice"));
        assert!(alice.modules.any() && !alice.modules.refuses(&["/home/alice/own.ko"]));
        let bob = config.rules(&caller("bob", &["ephx"]));
        assert!(bob.allows_file(&rps("eth0")).is_err() && bob.allows_file(&rps("eth1")).is_ok());
        assert!(bob.allows_module("ice").is_err() && bob.allows_module("dummy").is_ok());
        assert!(bob.modules.refuses(&["/opt/x.ko", "ice"]) && !bob.modules.allows_unload("ice"));
        let option = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        assert_eq!(
            bob.permissions().delegate,
            [option("delegate_cmds", "prog_load")]
        );
    }

    #[test]
    fn takes_module_hashes() {
        let hash = module_hash(b"abc");
        assert_eq!(
            hash,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(
            parse(&format!(
                "[users.a]\nmodules.load = {{ \"{hash}\" = true }}"
            ))
            .is_ok()
        );
        let error = parse("[users.a]\nmodules.load = { \"sha256:BA78\" = true }").unwrap_err();
        assert!(error.contains("64 lowercase hex digits"), "{error}");
    }

    #[test]
    fn prefers_the_more_specific_sysctl_pattern() {
        let config = parse(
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
        let rules = parse(EXAMPLE).unwrap().rules(&caller("alice", &["ephx"]));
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
        let rules = parse(EXAMPLE).unwrap().rules(&caller("alice", &["ephx"]));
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
        assert_eq!(
            alice.capabilities.get("perf").map(Vec::as_slice).unwrap(),
            ["perfmon"]
        );
        let eve = config.rules(&caller("eve", &[]));
        assert!(eve.allows_sysctl("net.core.rmem_max", "67108864").is_err());
    }

    #[test]
    fn matches_netdevs_by_the_most_specific_pattern() {
        let rules = parse(EXAMPLE).unwrap().rules(&caller("alice", &["ephx"]));
        let ens1f0 = &rules.netdev("ens1f0").unwrap().settings;
        assert!(ens1f0.allows_link("mtu", "9000") && !ens1f0.allows_link("mtu", "1000"));
        assert!(ens1f0.allows_link("up", "off") && !ens1f0.allows_link("promisc", "on"));
        assert!(!ens1f0.allows_link("txqlen", "500"));
        assert!(ens1f0.ring("rx").allows("4096") && !ens1f0.ring("rx").allows("16384"));
        assert!(ens1f0.ring("tx").allows("16384") && !ens1f0.ring("rx-mini").allows("0"));
        assert!(ens1f0.allows(key::Ethtool::Channels) && !ens1f0.allows(key::Ethtool::Pause));
        // the exact name decides, not merged with the pattern
        let ens1f1 = &rules.netdev("ens1f1").unwrap().settings;
        assert!(ens1f1.allows(key::Ethtool::Pause) && !ens1f1.allows(key::Ethtool::Rings));
        assert!(rules.netdev("eno1").is_none());
        assert!(parse("[users.a.netdev.x.settings]\nlink = { mtu = \"big\" }").is_err());
    }

    #[test]
    fn takes_true_and_false_for_settings() {
        let config = parse(
            r#"
            [groups.a.netdev]
            x = { settings = true, xdp = true }
            y = { settings = true }
            [groups.b.netdev]
            y = { settings = false }
            z = { settings = { link = true, rings = false, channels = true } }
            "#,
        )
        .unwrap();
        let rules = config.rules(&caller("u", &["a", "b"]));
        let x = rules.netdev("x").unwrap();
        let settings = &x.settings;
        assert!(settings.allows_link("mtu", "65535") && settings.allows_link("promisc", "on"));
        assert!(settings.ring("rx-jumbo").allows("4096") && settings.napi && settings.fec);
        assert!(x.xdp && !x.af_xdp);
        assert_eq!(rules.netdev("y").unwrap(), &Netdev::default());
        let z = &rules.netdev("z").unwrap().settings;
        assert!(z.allows_link("txqlen", "1000") && !z.ring("rx").allows("1024") && !z.pause);
        let typo = parse("[users.a.netdev.x]\nsettings = { chanels = true }").unwrap_err();
        assert!(typo.contains("chanels"), "{typo}");
        // the settings are no longer beside af_xdp and xdp
        assert!(parse("[users.a.netdev.x]\nchannels = true").is_err());
        assert!(parse("[users.a.netdev]\nx = true").is_err());
        assert!(parse("[users.a.netdev.x]\nsettings = 1").is_err());
    }

    #[test]
    fn keeps_files_on_their_filesystems() {
        assert!(parse("[users.a]\nsysfs = { \"/proc/irq/1/smp_affinity\" = true }").is_err());
        assert!(parse("[users.a]\nprocfs = { \"/proc/sys/net/core/rmem_max\" = true }").is_err());
        let rules = parse(EXAMPLE).unwrap().rules(&caller("alice", &["ephx"]));
        assert!(rules.allows_file("/proc/irq/24/smp_affinity_list").is_ok());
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
