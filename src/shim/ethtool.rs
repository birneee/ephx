//! `ethtool`, which the guardian runs for the ioctls of ethtool that set ntuple rules and RSS,
//! decoded from a copy of their arguments: it checks them, then journals and applies them as
//! the keys they set

use super::{Error, Result, Shim, refuse};
use crate::{
    key::{self, Ethtool, Key, steering},
    netdev,
};

/// `ethtool DEV insert RULE`, `ethtool DEV delete LOCATION` or `ethtool DEV rss [SETTING
/// VALUE]...`: RULE is `struct ethtool_rx_flow_spec` in hex, at a location the driver picks if
/// a special one; an insert prints the location the rule got
pub fn run(shim: &Shim, args: &[String]) -> Result<i32> {
    let (dev, args) = args.split_first().ok_or_else(usage)?;
    shim.check_unprotected(dev)?;
    match args {
        [insert, rule] if insert == "insert" => self::insert(shim, dev, rule),
        [delete, location] if delete == "delete" => {
            let location = location.parse().map_err(|_| usage())?;
            self::delete(shim, dev, location)
        }
        [rss, settings @ ..] if rss == "rss" && settings.len() % 2 == 0 => {
            self::rss(shim, dev, settings)
        }
        _ => Err(usage()),
    }?;
    Ok(0)
}

fn usage() -> Error {
    Error::Refused("ethtool takes a device and `insert RULE`, `delete LOCATION` or `rss`".into())
}

fn rule_key(dev: &str, location: u32) -> Key {
    Key::NtupleRule {
        dev: dev.into(),
        location,
    }
}

fn insert(shim: &Shim, dev: &str, rule: &str) -> Result<()> {
    shim.check_netdev(dev, "ntuple", |settings| settings.ntuple)?;
    let mut rule = steering::unhex(rule)?;
    if rule.len() != steering::RULE_LEN {
        return refuse("not an ntuple rule");
    }
    let asked = steering::u32_at(&rule, steering::LOCATION);
    let Some(location) = steering::free_location(dev, asked)? else {
        return refuse(format!("{dev} has no free location for an ntuple rule"));
    };
    rule[steering::LOCATION..][..4].copy_from_slice(&location.to_ne_bytes());
    let key = rule_key(dev, location);
    // the driver would replace it, and ephx couldn't add it back
    if steering::rule(dev, location)?.is_some()
        && !netdev::added_by_session(&key, &shim.session()?.changes)
    {
        return refuse(format!(
            "location {location} of {dev} holds an ntuple rule from before the session, which ephx couldn't restore"
        ));
    }
    shim.apply(vec![(key, steering::colons(&rule))], vec![])?;
    println!("{location}");
    Ok(())
}

fn delete(shim: &Shim, dev: &str, location: u32) -> Result<()> {
    shim.check_netdev(dev, "ntuple", |settings| settings.ntuple)?;
    let key = rule_key(dev, location);
    if !netdev::added_by_session(&key, &shim.session()?.changes) {
        return refuse(format!(
            "the session didn't add an ntuple rule at location {location} of {dev}, and deletes only its own"
        ));
    }
    shim.apply(vec![(key, steering::ABSENT.into())], vec![])
}

/// Sets the RSS `settings` of `dev`, names and values in turn, journaling all of its RSS, which
/// a driver may change along; from the table the rollback restores
fn rss(shim: &Shim, dev: &str, settings: &[String]) -> Result<()> {
    shim.check_netdev(dev, "rss", |settings| settings.rss)?;
    let mut host = shim.host();
    if !netdev::rss_was_default(&mut host, dev, &shim.session()?.changes) {
        return refuse(format!(
            "the RSS table of {dev} wasn't the default when the session started, the only one ephx restores"
        ));
    }
    let names = settings.iter().step_by(2).cloned();
    let keys = key::ethtool_keys(dev, Ethtool::Rss, names);
    let requested = keys
        .into_iter()
        .zip(settings.iter().skip(1).step_by(2).cloned());
    shim.apply(requested.collect(), host.ethtool_keys(dev, Ethtool::Rss)?)
}
