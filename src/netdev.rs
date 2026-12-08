//! What settings an interface has that ephx journals and restores, and what changing them
//! loses that the kernel and the driver don't bring back

use std::{fs, io, path::Path};

use serde_json::Value;

use crate::{
    irq,
    journal::{self, Change},
    key::{self, Ethtool, Host, Key, System, napi, steering},
    lsm,
};

/// The settings of a queue that drivers reset when they recreate their queues
const QUEUE_SETTINGS: [&str; 4] = ["rps_cpus", "rps_flow_cnt", "xps_cpus", "xps_rxqs"];

/// The lowest MTU of IPv6, below which the kernel drops the interface's IPv6 configuration
const IPV6_MIN_MTU: u32 = 1280;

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
    use Ethtool::*;
    for group in [Pause, Fec, Privflags, Features, Rings, Channels] {
        keys.extend(host.ethtool_keys(dev, group).unwrap_or_default());
    }
    Ok(keys)
}

/// The settings of `dev` a request by netlink can change: `device_keys`, the affinities of its
/// interrupts, its RSS and its NAPIs'
pub fn interface_keys(host: &mut Host, dev: &str) -> io::Result<Vec<Key>> {
    let mut keys = device_keys(host, dev)?;
    keys.extend(irq::affinity_keys(dev));
    keys.extend(host.ethtool_keys(dev, Ethtool::Rss).unwrap_or_default());
    keys.extend(napi::keys(dev, &napi::of(dev)));
    Ok(keys)
}

/// Whether the RSS table of `dev` was the kernel's default when the session of `changes`
/// started, the only table ephx restores; so where it has none
pub fn rss_was_default(host: &mut Host, dev: &str, changes: &[Change]) -> bool {
    let indir = key::ethtool_keys(dev, Ethtool::Rss, ["indir".into()]).remove(0);
    match journal::initial(changes, &indir) {
        Some(table) => table == steering::DEFAULT,
        None => !matches!(host.read(&indir), Ok(table) if table != steering::DEFAULT),
    }
}

/// Whether the session of `changes` added the ntuple rule `key` and hasn't deleted it
pub fn added_by_session(key: &Key, changes: &[Change]) -> bool {
    journal::latest(changes, key).is_some_and(|rule| rule != steering::ABSENT)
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
    Ok(key::sorted_unique(keys))
}

/// The coalescing settings of `dev` that stay as they are set, see `key::steady_coalescing`
fn coalescing_keys(host: &mut Host, dev: &str) -> Vec<Key> {
    // a driver without the query has no coalescing to lose
    let coalescing = host
        .ethtool_query(dev, Ethtool::Coalesce.query())
        .unwrap_or_default();
    key::ethtool_keys(dev, Ethtool::Coalesce, key::steady_coalescing(&coalescing))
}

/// What of `dev` a program may change by netlink without losing what ephx couldn't restore
pub fn limits(host: &mut Host, dev: &str) -> lsm::Limits {
    // where they can't be read, neither down nor another MTU
    let (down, lowest_mtu) = link_limits(host, dev).unwrap_or((false, u32::MAX));
    lsm::Limits {
        channels: lost_with(host, dev, Ethtool::Channels, &[]).is_empty(),
        features: lost_with(host, dev, Ethtool::Features, &[]).is_empty(),
        down,
        lowest_mtu,
        fec: key::fec_readable(dev),
    }
}

/// Whether `dev` may go down, and its lowest MTU, without the kernel dropping state it doesn't
/// bring back. A session's user adds no addresses or routes, so they hold for the session.
fn link_limits(host: &mut Host, dev: &str) -> io::Result<(bool, u32)> {
    let down = lost_state(host, dev, &[("up".into(), "off".into())])?.is_empty();
    let mtu: u32 = host
        .read(&Key::Link {
            dev: dev.into(),
            setting: "mtu".into(),
        })?
        .parse()
        .unwrap_or(0);
    let lower = [("mtu".to_owned(), mtu.saturating_sub(1).to_string())];
    let lowest = if !lost_state(host, dev, &lower)?.is_empty() {
        mtu
    } else if mtu >= IPV6_MIN_MTU && has_ipv6(dev) {
        IPV6_MIN_MTU
    } else {
        0
    };
    Ok((down, lowest))
}

/// What of `dev` changing its `group` settings drops, which ephx couldn't restore: the channels
/// lose the rules of the queues, an RSS indirection table and ntuple rules, which drivers like
/// ice, ixgbe and mlx5 also drop when the ntuple feature is turned off. Not those the session
/// of `changes` set itself, which its rollback restores.
pub fn lost_with(host: &mut Host, dev: &str, group: Ethtool, changes: &[Change]) -> Vec<String> {
    let mut lost = vec![];
    if group == Ethtool::Channels && !rss_was_default(host, dev, changes) {
        lost.push("RSS indirection table".into());
    }
    let from_before = |&location: &u32| {
        let rule = Key::NtupleRule {
            dev: dev.into(),
            location,
        };
        !added_by_session(&rule, changes)
    };
    if matches!(group, Ethtool::Channels | Ethtool::Features)
        && steering::rule_locations(dev)
            .is_ok_and(|(locations, _)| locations.iter().any(from_before))
    {
        lost.push("ntuple rules".into());
    }
    lost
}

fn has_ipv6(dev: &str) -> bool {
    Path::new("/proc/sys/net/ipv6/conf").join(dev).exists()
}

/// The state the kernel drops with the link `settings` and doesn't bring back when they are
/// undone: going down drops IPv6 addresses, routes and permanent neighbours, an MTU below
/// `IPV6_MIN_MTU` the IPv6 configuration, and a lower MTU the routes' own MTUs
pub fn lost_state(
    host: &mut Host,
    dev: &str,
    settings: &[(String, String)],
) -> io::Result<Vec<String>> {
    let mut current = |setting: &str| {
        host.read(&Key::Link {
            dev: dev.into(),
            setting: setting.into(),
        })
    };
    let goes_down = current("up")? == "on" && settings.contains(&("up".into(), "off".into()));
    let mtu: u32 = current("mtu")?.parse().unwrap_or(0);
    let lowest_mtu = settings
        .iter()
        .filter(|(setting, _)| setting == "mtu")
        .filter_map(|(_, value)| value.parse::<u32>().ok())
        .min()
        .filter(|&lowest| lowest < mtu);
    let mut lost = vec![];
    if lowest_mtu.is_some_and(|lowest| lowest < IPV6_MIN_MTU && mtu >= IPV6_MIN_MTU)
        && has_ipv6(dev)
    {
        lost.push("the IPv6 configuration".into());
    }
    if goes_down {
        lost.extend(global_ipv6_addresses(
            &host.run("ip", &["-j", "address", "show", "dev", dev])?,
        )?);
        let neighbours = host.run(
            "ip",
            &["-j", "neigh", "show", "dev", dev, "nud", "permanent"],
        )?;
        lost.extend(neighbours_of(&neighbours)?);
    }
    if goes_down || lowest_mtu.is_some() {
        for family in ["-4", "-6"] {
            let routes = host.run(
                "ip",
                &[family, "-j", "route", "show", "table", "all", "dev", dev],
            )?;
            lost.extend(lost_routes(&routes, goes_down, lowest_mtu.is_some())?);
        }
    }
    Ok(lost)
}

fn entries(output: &str) -> io::Result<Vec<Value>> {
    serde_json::from_str(output).map_err(|e| io::Error::other(format!("parsing ip's output: {e}")))
}

/// The IPv6 addresses the kernel doesn't add again when the link comes up, all but link-local
fn global_ipv6_addresses(output: &str) -> io::Result<Vec<String>> {
    Ok(entries(output)?
        .iter()
        .flat_map(|link| link["addr_info"].as_array().cloned().unwrap_or_default())
        .filter(|address| address["family"] == "inet6" && address["scope"] != "link")
        .map(|address| {
            format!(
                "address {}/{}",
                text(&address["local"]),
                address["prefixlen"]
            )
        })
        .collect())
}

fn neighbours_of(output: &str) -> io::Result<Vec<String>> {
    Ok(entries(output)?
        .iter()
        .map(|neighbour| format!("neighbour {}", text(&neighbour["dst"])))
        .collect())
}

/// Routes the kernel doesn't add again: with the link going down all but its own, and with
/// a lower MTU those with an MTU, which it lowers and doesn't raise again
fn lost_routes(output: &str, goes_down: bool, lowers_mtu: bool) -> io::Result<Vec<String>> {
    Ok(entries(output)?
        .iter()
        .filter(|route| {
            let has_mtu = route["metrics"]
                .as_array()
                .is_some_and(|metrics| metrics.iter().any(|m| m.get("mtu").is_some()));
            (goes_down && route["protocol"] != "kernel") || (lowers_mtu && has_mtu)
        })
        .map(|route| format!("route {}", text(&route["dst"])))
        .collect())
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_state_the_kernel_drops() {
        let addresses = r#"[{"ifname":"eth1","addr_info":[
            {"family":"inet","local":"10.0.0.1","prefixlen":24,"scope":"global"},
            {"family":"inet6","local":"fd00::1","prefixlen":64,"scope":"global"},
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]"#;
        assert_eq!(
            global_ipv6_addresses(addresses).unwrap(),
            ["address fd00::1/64"]
        );
        let routes = r#"[
            {"dst":"10.0.0.0/24","protocol":"kernel","scope":"link"},
            {"dst":"10.1.0.0/16","gateway":"10.0.0.2"},
            {"dst":"10.2.0.0/16","protocol":"kernel","metrics":[{"mtu":1400}]}]"#;
        assert_eq!(
            lost_routes(routes, true, false).unwrap(),
            ["route 10.1.0.0/16"]
        );
        assert_eq!(
            lost_routes(routes, false, true).unwrap(),
            ["route 10.2.0.0/16"]
        );
        assert!(lost_routes("bogus", true, false).is_err());
    }
}
