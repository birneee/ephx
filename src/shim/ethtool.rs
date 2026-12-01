//! `ethtool`: rings, channels, coalescing, features, pause, FEC and private flags go through
//! the journal, queries to the real ethtool

use std::{fs, io, path::Path};

use super::{Result, Shim, check_plain, refuse};
use crate::{
    irq,
    key::{self, Host, Key},
};

/// The settings of a queue that drivers reset when they recreate their queues
const QUEUE_SETTINGS: [&str; 4] = ["rps_cpus", "rps_flow_cnt", "xps_cpus", "xps_rxqs"];

/// The drivers whose FEC encoding ephx can read back, and so restore: others show only the
/// encodings they support, so a change would go unnoticed
const FEC_DRIVERS: [&str; 1] = ["ice"];

/// Options that only show something, after which ethtool changes nothing
#[rustfmt::skip]
const QUERIES: [&str; 46] = [
    "-g", "--show-ring", "-l", "--show-channels", "-c", "--show-coalesce", "-k", "--show-features",
    "--show-offload", "-i", "--driver", "-S", "--statistics", "-a", "--show-pause", "-m",
    "--dump-module-eeprom", "--module-info", "-T", "--show-time-stamping", "-P", "--show-permaddr",
    "-d", "--register-dump", "-e", "--eeprom-dump", "-x", "--show-rxfh-indir", "--show-rxfh", "-n",
    "-u", "--show-nfc", "--show-ntuple", "--show-eee", "--show-fec", "--show-priv-flags",
    "--show-tunnels", "--show-module", "--show-mm", "--show-pse", "--show-plca", "-h", "--help",
    "--version", "--json", "--include-statistics",
];

pub fn run(shim: &Shim, args: &[String]) -> Result<i32> {
    let Some(first) = args.first() else {
        return shim.passthrough("ethtool", args);
    };
    let flag = match first.as_str() {
        "-G" | "--set-ring" => 'G',
        "-L" | "--set-channels" => 'L',
        "-C" | "--coalesce" => 'C',
        "-K" | "--features" | "--offload" => 'K',
        "-A" | "--pause" => 'A',
        "--set-fec" => 'F',
        "--set-priv-flags" => 'P',
        arg if !arg.starts_with('-') || QUERIES.contains(&arg) || arg == "-I" => {
            return query(shim, args);
        }
        arg => return refuse(format!("ethtool {arg} is not supported by ephx")),
    };
    let Some(dev) = args.get(1) else {
        return refuse(format!("ethtool {first} needs an interface"));
    };
    shim.check_unprotected(dev)?;
    shim.rules.allows_interface(dev).or_else(refuse)?;
    let driver = key::driver_module(dev).unwrap_or_default();
    if flag == 'F' && !FEC_DRIVERS.contains(&driver.as_str()) {
        return refuse(format!(
            "ethtool --set-fec is supported on {}, whose encoding ephx can read back, not on {driver}",
            FEC_DRIVERS.join(", ")
        ));
    }
    let settings = &args[2..];
    let pairs: Vec<(String, String)> = match (flag, settings) {
        // `encoding` takes all the encodings a link may use
        ('F', [setting, encodings @ ..]) if !encodings.is_empty() => {
            vec![(setting.clone(), encodings.join(" ").to_ascii_lowercase())]
        }
        (_, settings) if !settings.is_empty() && settings.len().is_multiple_of(2) => settings
            .chunks(2)
            .map(|pair| (pair[0].clone(), pair[1].clone()))
            .collect(),
        _ => return refuse(format!("ethtool {first} needs settings and their values")),
    };
    for (setting, value) in &pairs {
        check_plain(&format!("ethtool {first} {dev} {setting}"), value)?;
    }
    let requested: Vec<_> = pairs
        .into_iter()
        .map(|(setting, value)| {
            let setting = match flag {
                'K' => key::feature_name(&setting).to_owned(),
                _ => setting,
            };
            let key = Key::Ethtool {
                dev: dev.clone(),
                flag,
                setting,
            };
            (key, value)
        })
        .collect();
    let mut host = Host::new(&shim.config);
    if flag == 'L' {
        let lost = lost_rules(&mut host, dev);
        if !lost.is_empty() {
            return refuse(format!(
                "ethtool -L recreates the queues of {dev}, losing its {}, which ephx couldn't restore",
                lost.join(", ")
            ));
        }
    }
    // all settings of the query, because changing one can change others
    let mut observed = host.ethtool_keys(dev, flag)?;
    for (key, _) in &requested {
        if let Key::Ethtool { setting, .. } = key
            && !observed.contains(key)
        {
            let query = key::ethtool_option(flag.to_ascii_lowercase());
            return refuse(format!(
                "ethtool {query} {dev} shows no changeable {setting}, so it could not be rolled back"
            ));
        }
    }
    // drivers rebuild their queues for most changes, resetting the queues' settings, and
    // some their interrupts and coalescing too, like ice for -L
    observed.extend(queue_keys(dev)?);
    observed.extend(irq::affinity_keys(dev));
    if flag != 'C' {
        observed.extend(coalescing_keys(&mut host, dev));
    }
    shim.apply(requested, observed)?;
    Ok(0)
}

/// The settings of the queues of `dev` that can be read, and so restored
fn queue_keys(dev: &str) -> io::Result<Vec<Key>> {
    let mut keys = vec![];
    for queue in fs::read_dir(Path::new("/sys/class/net").join(dev).join("queues"))? {
        let queue = queue?.path();
        for setting in QUEUE_SETTINGS {
            let path = queue.join(setting);
            if fs::read_to_string(&path).is_ok() {
                let path = path.to_string_lossy().into_owned();
                keys.push(Key::File { path });
            }
        }
    }
    keys.sort_by_key(|key| format!("{key:?}"));
    Ok(keys)
}

/// The settings of `dev` and its queues that ephx can restore once its driver is loaded
/// again, in the reverse of the order they are restored in
pub fn device_keys(host: &mut Host, dev: &str) -> io::Result<Vec<Key>> {
    let mut keys: Vec<Key> = key::LINK_SETTINGS
        .iter()
        .map(|setting| Key::Link {
            dev: dev.into(),
            setting: (*setting).into(),
        })
        .collect();
    keys.extend(queue_keys(dev)?);
    keys.extend(coalescing_keys(host, dev));
    for flag in ['A', 'F', 'P', 'K', 'G', 'L'] {
        keys.extend(host.ethtool_keys(dev, flag).unwrap_or_default());
    }
    Ok(keys)
}

/// The coalescing settings of `dev` that stay as they are set, see `key::steady_coalescing`
fn coalescing_keys(host: &mut Host, dev: &str) -> Vec<Key> {
    // a driver without the query has no coalescing to lose
    let coalescing = host.ethtool_query(dev, 'c').unwrap_or_default();
    key::steady_coalescing(&coalescing)
        .into_iter()
        .map(|setting| Key::Ethtool {
            dev: dev.into(),
            flag: 'C',
            setting,
        })
        .collect()
}

/// The rules of `dev` that are lost with its queues, which ephx couldn't restore
pub fn lost_rules(host: &mut Host, dev: &str) -> Vec<String> {
    let mut lost = vec![];
    if host
        .ethtool_query(dev, 'x')
        .is_ok_and(|table| !key::rss_table_is_default(&table))
    {
        lost.push("RSS indirection table".into());
    }
    if host
        .ethtool_query(dev, 'n')
        .is_ok_and(|rules| key::ntuple_rule_count(&rules) > 0)
    {
        lost.push("ntuple rules".into());
    }
    lost
}

/// Passes queries through, but not changes hidden behind leading global options
fn query(shim: &Shim, args: &[String]) -> Result<i32> {
    let options = args
        .iter()
        .take_while(|a| ["--json", "-I", "--include-statistics"].contains(&a.as_str()));
    match args.get(options.count()) {
        Some(arg) if arg.starts_with('-') && !QUERIES.contains(&arg.as_str()) => {
            refuse(format!("ethtool {arg} is not supported by ephx"))
        }
        _ => shim.passthrough("ethtool", args),
    }
}
