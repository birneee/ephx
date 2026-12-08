//! The settings ephx changes, each read, written and shown as the command that writes it

use std::{
    collections::HashMap,
    fs, io,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{config::Config, irq};

mod ethtool;
mod module;
pub mod napi;
mod net;
pub mod steering;

pub use ethtool::*;
pub use module::*;
pub use net::*;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Key {
    /// In canonical form, `net.core.rmem_max`
    Sysctl { name: String },
    /// Below /sys or /proc, outside /proc/sys
    File { path: String },
    /// A setting of the kind `group` of ethtool settings, like `rx` of `rings`
    Ethtool {
        dev: String,
        group: Ethtool,
        setting: String,
    },
    /// A setting of a link, one of `LINK_SETTINGS`, named like the kernel's `IFLA_*` and `IFF_*`
    Link { dev: String, setting: String },
    /// Its value is `loaded` or `unloaded`; `load` is the command that loads it
    Module { name: String, load: Vec<String> },
    /// `present` while all of `devs` exist, which are gone with their driver. Loading it
    /// brings them back under their names a moment later, so writing waits for that.
    Interfaces { devs: Vec<String> },
    /// The carrier, addresses, routes and stacked devices of `devs`, which are gone with
    /// their driver. The host's network configuration brings them back, so writing waits for
    /// that.
    Network { devs: Vec<String> },
    /// The cpus of the interrupt named `name`, as in `smp_affinity_list`
    IrqAffinity { name: String },
    /// The cpus of MSI vector `vector` of `dev`, whose interrupt has no name of its own, as
    /// `dev` is down. Until a driver requests the interrupt, the kernel has no file for its
    /// affinity, so writing takes `dev` up for a moment.
    VectorAffinity { dev: String, vector: u64 },
    /// The ntuple rule of `dev` at `location`, as its driver shows it, or `absent`
    NtupleRule { dev: String, location: u32 },
    /// A setting of NAPI `id` of `dev`, one of `napi::SETTINGS`
    Napi {
        dev: String,
        id: u32,
        setting: String,
    },
}

pub const PRESENT: &str = "present";

/// How long a module may stay in use after its users are gone, like one that udev loaded a
/// moment ago and that still sets up its devices
const UNLOAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How long udev may take to name the `Interfaces` of a driver
const INTERFACES_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the host's network configuration may take to bring the `Network` of a driver back
const NETWORK_TIMEOUT: Duration = Duration::from_secs(60);

/// The settings of `ip link set` ephx changes; `up` is `on` or `off`
pub const LINK_SETTINGS: [&str; 5] = ["mtu", "up", "txqlen", "promisc", "allmulti"];

pub const LOADED: &str = "loaded";
pub const UNLOADED: &str = "unloaded";
/// The state of a module compiled into the kernel
pub const BUILTIN: &str = "builtin";
/// The value of a key that disappeared with a change, like the queue of a NIC
pub const GONE: &str = "(gone)";
/// The new value of a key in the journal while its change is being applied. If the shim dies
/// then, the rollback can't tell what the key was set to, and restores it whatever it holds.
pub const PENDING: &str = "(pending)";

/// Reads and writes keys; the host's implementation is `Host`, tests have their own
pub trait System {
    fn read(&mut self, key: &Key) -> io::Result<String>;
    fn write(&mut self, key: &Key, value: &str) -> io::Result<()>;
}

/// Values compare equal regardless of their whitespace
pub fn normalize(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The canonical name of a sysctl given with dots or slashes, as sysctl(8) accepts it
pub fn sysctl_name(name: &str) -> String {
    let slashes = name
        .find(['.', '/'])
        .is_some_and(|i| name.as_bytes()[i] == b'/');
    let path = if slashes {
        name.trim_start_matches('/').to_owned()
    } else {
        swap_dots(name)
    };
    swap_dots(&path)
}

/// Between a sysctl name and its path below /proc/sys, both ways:
/// dots separate components in names, and stand for dots within a component in paths
fn swap_dots(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '.' => '/',
            '/' => '.',
            c => c,
        })
        .collect()
}

pub fn sysctl_path(name: &str) -> String {
    format!("/proc/sys/{}", swap_dots(name))
}

/// Quotes `word` for a shell, if needed
pub fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c));
    if plain {
        return word.to_owned();
    }
    if !word.chars().any(char::is_control) {
        return format!("'{}'", word.replace('\'', r"'\''"));
    }
    // as bash's $'…', so that no control character reaches a terminal raw
    let escaped: String = word
        .chars()
        .map(|c| match c {
            '\\' | '\'' => format!("\\{c}"),
            '\n' => "\\n".into(),
            '\t' => "\\t".into(),
            c if c.is_control() => format!("\\x{:02x}", c as u32),
            c => c.to_string(),
        })
        .collect();
    format!("$'{escaped}'")
}

pub fn quote_all<S: AsRef<str>>(words: &[S]) -> String {
    words
        .iter()
        .map(|w| quote(w.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `keys` in a stable order, without repetitions
pub fn sorted_unique(mut keys: Vec<Key>) -> Vec<Key> {
    keys.sort_by_key(|key| format!("{key:?}"));
    keys.dedup();
    keys
}

/// The keys of the `settings` of the kind `group` of `dev`
pub fn ethtool_keys(
    dev: &str,
    group: Ethtool,
    settings: impl IntoIterator<Item = String>,
) -> Vec<Key> {
    let key = |setting| Key::Ethtool {
        dev: dev.into(),
        group,
        setting,
    };
    settings.into_iter().map(key).collect()
}

impl Key {
    /// Module `name`, loaded by modprobe with `parameters`
    pub fn modprobe(name: &str, parameters: Vec<String>) -> Key {
        let mut load = vec!["modprobe".to_owned(), name.to_owned()];
        load.extend(parameters);
        Key::Module {
            name: name.into(),
            load,
        }
    }

    /// The interfaces whose link a change of the key can take down
    pub fn interfaces(&self) -> &[String] {
        match self {
            Key::Ethtool { dev, .. } | Key::Link { dev, .. } | Key::VectorAffinity { dev, .. } => {
                std::slice::from_ref(dev)
            }
            Key::Interfaces { devs } | Key::Network { devs } => devs,
            Key::Sysctl { .. }
            | Key::File { .. }
            | Key::Module { .. }
            | Key::IrqAffinity { .. }
            | Key::NtupleRule { .. }
            | Key::Napi { .. } => &[],
        }
    }

    /// A module is one setting, however it is loaded
    pub fn is_same_setting(&self, other: &Key) -> bool {
        match (self, other) {
            (Key::Module { name, .. }, Key::Module { name: other, .. }) => name == other,
            _ => self == other,
        }
    }

    /// The command that sets the key to `value`, as written to the history
    pub fn command(&self, value: &str) -> String {
        match self {
            Key::Sysctl { name } => format!("sysctl -w {}", quote(&format!("{name}={value}"))),
            Key::File { path } => format!("echo {} > {}", quote(value), quote(path)),
            Key::Ethtool {
                dev,
                group: Ethtool::Rss,
                setting,
            } if setting == "indir" => match value {
                steering::DEFAULT => format!("ethtool -X {} default", quote(dev)),
                table => format!(
                    "(set the RSS indirection table of {dev} to {})",
                    steering::runs(table)
                ),
            },
            Key::Ethtool {
                dev,
                group,
                setting,
            } => {
                let values: Vec<_> = value.split(' ').map(quote).collect();
                format!(
                    "ethtool {} {} {} {}",
                    group.option(),
                    quote(dev),
                    quote(setting),
                    values.join(" ")
                )
            }
            Key::Link { dev, setting } => {
                format!(
                    "ip link set dev {} {}",
                    quote(dev),
                    quote_all(&link_args(setting, value))
                )
            }
            Key::Module { name, load } => match value {
                LOADED => quote_all(load),
                _ => format!("rmmod {}", quote(name)),
            },
            Key::Interfaces { devs } => match value {
                PRESENT => format!("(wait for {})", devs.join(", ")),
                _ => format!("({} are gone)", devs.join(", ")),
            },
            Key::Network { devs } => match value {
                GONE => format!("(the configuration of {} is gone)", devs.join(", ")),
                value => format!("(wait for the host to configure {value})"),
            },
            Key::IrqAffinity { name } => match value {
                GONE => format!("(the interrupt {name} is gone)"),
                cpus => format!("(pin the interrupt {name} to cpus {cpus})"),
            },
            Key::VectorAffinity { dev, vector } => match value {
                GONE => format!("(vector {vector} of {dev} is gone)"),
                cpus => format!("(pin vector {vector} of {dev} to cpus {cpus})"),
            },
            Key::NtupleRule { dev, location } => {
                steering::rule_command(&quote(dev), *location, value)
            }
            Key::Napi { id, setting, .. } => napi::command(*id, setting, value),
        }
    }
}

/// The arguments of `ip link set dev X` that set `setting` to `value`
fn link_args<'a>(setting: &'a str, value: &'a str) -> Vec<&'a str> {
    match setting {
        "up" if value == "on" => vec!["up"],
        "up" => vec!["down"],
        "txqlen" => vec!["txqueuelen", value],
        "allmulti" => vec!["allmulticast", value],
        setting => vec![setting, value],
    }
}

/// The real system, with the real tools of the config
pub struct Host<'a> {
    config: &'a Config,
    /// Outputs of ethtool queries, by interface and option, until the next write
    queries: HashMap<(String, &'static str), String>,
    /// The RSS settings and the NAPIs of interfaces, until the next write
    rss: HashMap<String, Vec<(String, String)>>,
    napis: HashMap<String, Vec<napi::Napi>>,
    /// While a session is rolled back, the modules that were loaded when it started
    initial_modules: Vec<String>,
}

impl System for Host<'_> {
    fn read(&mut self, key: &Key) -> io::Result<String> {
        match key {
            Key::Sysctl { name } => read_file(&sysctl_path(name)),
            Key::File { path } => read_file(path),
            Key::Ethtool {
                dev,
                group,
                setting,
            } => {
                check_exists(dev)?;
                self.ethtool_settings(dev, *group)?
                    .into_iter()
                    .find_map(|(name, value)| (name == *setting).then_some(value))
                    .ok_or_else(|| {
                        let error = format!("ethtool {} {dev} shows no {setting}", group.query());
                        io::Error::new(io::ErrorKind::NotFound, error)
                    })
            }
            Key::Link { dev, setting } => {
                check_exists(dev)?;
                let output = self.run("ip", &["-j", "link", "show", "dev", dev])?;
                parse_link(&output, setting).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("ip link shows no {setting} of {dev}"),
                    )
                })
            }
            Key::Module { name, .. } => Ok(module_state(name).to_owned()),
            Key::Interfaces { devs } => Ok(interfaces_state(devs).to_owned()),
            Key::Network { devs } => self.network(devs),
            Key::IrqAffinity { name } => read_file(&irq::affinity_path(name)?),
            Key::VectorAffinity { dev, vector } => {
                irq::read_vector_affinity(dev, *vector).map(|affinity| canonical(&affinity))
            }
            Key::NtupleRule { dev, location } => {
                check_exists(dev)?;
                let rule = steering::rule(dev, *location)?;
                Ok(rule.map_or_else(|| steering::ABSENT.into(), |rule| steering::colons(&rule)))
            }
            Key::Napi { dev, id, setting } => {
                check_exists(dev)?;
                let napis = self
                    .napis
                    .entry(dev.clone())
                    .or_insert_with(|| napi::of(dev));
                napi::value(napis, dev, *id, setting)
            }
        }
    }

    fn write(&mut self, key: &Key, value: &str) -> io::Result<()> {
        self.queries.clear();
        self.rss.clear();
        self.napis.clear();
        match key {
            Key::Sysctl { name } => fs::write(sysctl_path(name), value),
            Key::File { path } => fs::write(path, value),
            Key::Ethtool {
                dev,
                group: Ethtool::Rss,
                setting,
            } => steering::set_rss(dev, setting, value),
            Key::Ethtool {
                dev,
                group,
                setting,
            } => {
                let mut args = vec![group.option().to_owned(), dev.clone(), setting.clone()];
                args.extend(value.split(' ').map(str::to_owned));
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run("ethtool", &args).map(drop)
            }
            Key::Link { dev, setting } => {
                let mut args = vec!["link", "set", "dev", dev];
                args.extend(link_args(setting, value));
                self.run("ip", &args).map(drop)
            }
            Key::Module { name, load } => match value {
                LOADED => {
                    let args: Vec<&str> = load[1..].iter().map(String::as_str).collect();
                    self.run(&load[0], &args).map(drop)
                }
                _ => self.unload_module(name),
            },
            Key::Interfaces { devs } => await_until(INTERFACES_TIMEOUT, || {
                Ok((interfaces_state(devs) == value).then_some(()))
            })?
            .ok_or_else(|| {
                let error = format!("{} did not appear again", devs.join(", "));
                io::Error::other(error)
            }),
            Key::Network { devs } => self.await_network(devs, value),
            Key::IrqAffinity { name } => fs::write(irq::affinity_path(name)?, value),
            Key::VectorAffinity { dev, vector } => {
                let path = irq::vector_affinity_path(dev, *vector)?;
                if Path::new(&path).exists() {
                    return fs::write(path, value);
                }
                // the kernel keeps the affinity when the driver frees the interrupt again
                self.run("ip", &["link", "set", "dev", dev, "up"])?;
                let written = fs::write(path, value);
                self.run("ip", &["link", "set", "dev", dev, "down"])?;
                written
            }
            Key::NtupleRule { dev, location } => steering::write_rule(dev, *location, value),
            Key::Napi { id, setting, .. } => napi::write(*id, setting, value),
        }
    }
}

impl<'a> Host<'a> {
    pub fn new(config: &'a Config) -> Host<'a> {
        Host {
            config,
            queries: HashMap::new(),
            rss: HashMap::new(),
            napis: HashMap::new(),
            initial_modules: vec![],
        }
    }

    /// For rolling back a session that started with `initial_modules` loaded
    pub fn rolling_back(config: &'a Config, initial_modules: &[String]) -> Host<'a> {
        Host {
            initial_modules: initial_modules.to_vec(),
            ..Host::new(config)
        }
    }

    /// The output of the ethtool option `query`, like `-g`, for `dev`, run once until the next
    /// write
    pub fn ethtool_query(&mut self, dev: &str, query: &'static str) -> io::Result<String> {
        let id = (dev.to_owned(), query);
        if let Some(output) = self.queries.get(&id) {
            return Ok(output.clone());
        }
        let output = self.run("ethtool", &[query, dev])?;
        self.queries.insert(id, output.clone());
        Ok(output)
    }

    /// All settings of the kind `group` of `dev`, whose values its query shows
    pub fn ethtool_keys(&mut self, dev: &str, group: Ethtool) -> io::Result<Vec<Key>> {
        let settings = self.ethtool_settings(dev, group)?;
        Ok(ethtool_keys(
            dev,
            group,
            settings.into_iter().map(|(setting, _)| setting),
        ))
    }

    /// The settings of the kind `group` of `dev`, with their values. The `FEC_DRIVERS`'
    /// `--show-fec` shows the encodings they support, so theirs comes from the FEC modes they
    /// advertise.
    pub fn ethtool_settings(
        &mut self,
        dev: &str,
        group: Ethtool,
    ) -> io::Result<Vec<(String, String)>> {
        if group == Ethtool::Rss {
            if !self.rss.contains_key(dev) {
                let settings = steering::Rss::read(dev)?.settings();
                self.rss.insert(dev.to_owned(), settings);
            }
            return Ok(self.rss[dev].clone());
        }
        if group == Ethtool::Fec && fec_readable(dev) {
            let encoding = advertised_fec_encoding(&self.run("ethtool", &[dev])?);
            return Ok(encoding
                .map(|e| ("encoding".into(), e))
                .into_iter()
                .collect());
        }
        let output = self.ethtool_query(dev, group.query())?;
        Ok(parse_ethtool(group, &output))
    }

    /// The parameters a loaded module has, as `name=value` for modprobe
    pub fn module_parameters(&self, name: &str) -> Vec<String> {
        let dir = Path::new("/sys/module").join(name).join("parameters");
        let Ok(entries) = fs::read_dir(dir) else {
            return vec![];
        };
        let mut parameters: Vec<String> = entries
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let value = normalize(&fs::read_to_string(entry.path()).ok()?);
                let unset = value.is_empty() || value == "(null)";
                (!unset).then(|| format!("{}={value}", entry.file_name().to_string_lossy()))
            })
            .collect();
        parameters.sort();
        parameters
    }

    /// The name the kernel knows the module in `file` by, which the file's name need not be
    pub fn module_file_name(&self, file: &str) -> io::Result<String> {
        let name = self.run("modinfo", &["-F", "name", file])?;
        Ok(match name.trim() {
            "" => module_name(file),
            name => module_name(name),
        })
    }

    /// The modules `modprobe` loads along with `name`, by `modprobe --show-depends`
    pub fn module_dependencies(&self, name: &str) -> io::Result<Vec<String>> {
        let output = self.run("modprobe", &["--show-depends", name])?;
        Ok(output
            .lines()
            .filter_map(|line| line.strip_prefix("insmod "))
            .filter_map(|line| line.split_whitespace().next())
            .map(module_name)
            .filter(|dependency| dependency != name)
            .collect())
    }

    /// The addresses and routes of `devs` and of the devices stacked on them, `GONE` while
    /// none of `devs` exists
    fn network(&self, devs: &[String]) -> io::Result<String> {
        if !devs.iter().any(|dev| interface_exists(dev)) {
            return Ok(GONE.into());
        }
        let addresses = self.run("ip", &["-j", "address", "show"])?;
        let routes = [
            self.run("ip", &["-4", "-j", "route", "show"])?,
            self.run("ip", &["-6", "-j", "route", "show"])?,
        ];
        parse_network(devs, &addresses, &routes)
            .ok_or_else(|| io::Error::other("parsing ip's output"))
    }

    /// Waits until the host has configured `devs` as in `expected`
    fn await_network(&self, devs: &[String], expected: &str) -> io::Result<()> {
        let mut current = String::new();
        let configured = await_until(NETWORK_TIMEOUT, || {
            current = self.network(devs)?;
            Ok((current == expected).then_some(()))
        })?;
        configured.ok_or_else(|| {
            let differing = |entries: &str, others: &str| {
                let differing: Vec<_> = entries
                    .split("; ")
                    .filter(|entry| !others.split("; ").any(|other| other == *entry))
                    .collect();
                differing.join("; ")
            };
            io::Error::other(format!(
                "the host did not configure {} as before within {NETWORK_TIMEOUT:?}, missing: {}, new: {}",
                devs.join(", "),
                differing(expected, &current),
                differing(&current, expected)
            ))
        })
    }

    /// Unloads `name` after the modules using it, like the driver udev loads for a device
    /// `name` created. In a rollback, the modules `name` alone used go with it, if they came
    /// with the session, like the libraries modprobe loaded for that driver.
    fn unload_module(&self, name: &str) -> io::Result<()> {
        for user in module_users(name).iter().rev() {
            self.unload_module(user)?;
        }
        let used = modules_used_by(name);
        let mut result = Ok(());
        await_until(UNLOAD_TIMEOUT, || {
            result = self.run("rmmod", &[name]).map(drop);
            // a module that is still loading is in use, and neither live nor gone
            let gone = !Path::new("/sys/module").join(name).exists();
            Ok((result.is_ok() || gone).then_some(()))
        })?;
        result?;
        let came_with_session = |module: &String| {
            !self.initial_modules.is_empty() && !self.initial_modules.contains(module)
        };
        for module in used.iter().filter(|module| came_with_session(module)) {
            if module_users(module).is_empty() && module_state(module) == LOADED {
                self.unload_module(module)?;
            }
        }
        Ok(())
    }

    /// Runs a real tool as root with an empty environment, returning its output
    pub fn run(&self, tool: &str, args: &[&str]) -> io::Result<String> {
        let output = Command::new(self.config.tool(tool))
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "{tool} {} failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn read_file(path: &str) -> io::Result<String> {
    fs::read_to_string(path).map(|value| canonical(&value))
}

/// A value as read, in the form it is written: the selected one of `always [madvise] never`
pub fn canonical(value: &str) -> String {
    let value = normalize(value);
    let selected = value.split_whitespace().find_map(|word| {
        word.strip_prefix('[')
            .and_then(|word| word.strip_suffix(']'))
    });
    selected.map_or(value.clone(), str::to_owned)
}

/// Calls `check` until it returns a value, or None after `timeout`
fn await_until<T>(
    timeout: Duration,
    mut check: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<Option<T>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = check()? {
            return Ok(Some(value));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_sysctl_names() {
        assert_eq!(sysctl_name("net.core.rmem_max"), "net.core.rmem_max");
        assert_eq!(sysctl_name("net/core/rmem_max"), "net.core.rmem_max");
        assert_eq!(
            sysctl_name("net/ipv4/conf/eth0.100/rp_filter"),
            "net.ipv4.conf.eth0/100.rp_filter"
        );
        assert_eq!(
            sysctl_path("net.ipv4.conf.eth0/100.rp_filter"),
            "/proc/sys/net/ipv4/conf/eth0.100/rp_filter"
        );
    }

    #[test]
    fn renders_commands() {
        let rmem = Key::Sysctl {
            name: "net.core.rmem_max".into(),
        };
        assert_eq!(rmem.command("212992"), "sysctl -w net.core.rmem_max=212992");
        let tcp = Key::Sysctl {
            name: "net.ipv4.tcp_rmem".into(),
        };
        assert_eq!(
            tcp.command("4096 131072 6291456"),
            "sysctl -w 'net.ipv4.tcp_rmem=4096 131072 6291456'"
        );
        let file = Key::File {
            path: "/sys/class/net/ens1f0/queues/rx-0/rps_cpus".into(),
        };
        assert_eq!(
            file.command("ff"),
            "echo ff > /sys/class/net/ens1f0/queues/rx-0/rps_cpus"
        );
        let ring = Key::Ethtool {
            dev: "ens1f0".into(),
            group: Ethtool::Rings,
            setting: "rx".into(),
        };
        assert_eq!(ring.command("4096"), "ethtool -G ens1f0 rx 4096");
        let ice = Key::Module {
            name: "ice".into(),
            load: vec!["insmod".into(), "/home/a/ice.ko".into()],
        };
        assert_eq!(ice.command(LOADED), "insmod /home/a/ice.ko");
        assert_eq!(ice.command(UNLOADED), "rmmod ice");
        let rss = |setting: &str| Key::Ethtool {
            dev: "ens1f0".into(),
            group: Ethtool::Rss,
            setting: setting.into(),
        };
        assert_eq!(
            rss("indir").command(steering::DEFAULT),
            "ethtool -X ens1f0 default"
        );
        assert_eq!(
            rss("hfunc").command("toeplitz"),
            "ethtool -X ens1f0 hfunc toeplitz"
        );
        let rule = Key::NtupleRule {
            dev: "ens1f0".into(),
            location: 3,
        };
        assert_eq!(rule.command(steering::ABSENT), "ethtool -N ens1f0 delete 3");
    }

    #[test]
    fn quotes_control_characters_for_bash() {
        assert_eq!(quote("a\nb\tc"), r"$'a\nb\tc'");
        assert_eq!(quote("x\x1b[2J'"), r"$'x\x1b[2J\''");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn canonicalizes_values() {
        assert_eq!(canonical("always [madvise] never\n"), "madvise");
        assert_eq!(canonical("4096\t131072\t6291456\n"), "4096 131072 6291456");
    }
}
