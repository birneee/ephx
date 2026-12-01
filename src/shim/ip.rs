//! `ip`: `ip link set` of the settings ephx can roll back, queries to the real ip

use std::{io, path::Path};

use serde_json::Value;

use super::{Error, Result, Shim, refuse};
use crate::key::{Host, Key, LINK_SETTINGS, System};

/// The lowest MTU of IPv6, below which the kernel drops the interface's IPv6 configuration
const IPV6_MIN_MTU: u64 = 1280;

/// Global options of ip that take no value and change nothing
#[rustfmt::skip]
const OPTIONS: [&str; 26] = [
    "-4", "-6", "-0", "-j", "-json", "-p", "-pretty", "-s", "-stats", "-statistics", "-d",
    "-details", "-o", "-oneline", "-c", "-color", "-br", "-brief", "-h", "-human",
    "-human-readable", "-iec", "-N", "-Numeric", "-a", "-all",
];

/// Objects in the order ip resolves abbreviations, so `ip a` is `ip address`
#[rustfmt::skip]
const OBJECTS: [&str; 20] = [
    "address", "addrlabel", "maddress", "route", "rule", "neighbour", "neighbor", "ntable",
    "link", "l2tp", "fou", "ila", "macsec", "tunnel", "tuntap", "token", "tcpmetrics",
    "monitor", "netconf", "netns",
];

/// The objects for which ip reads the command `s` as `show`
const S_SHOWS: [&str; 5] = ["address", "route", "rule", "neighbour", "neighbor"];

#[derive(Debug, PartialEq)]
enum Command {
    Query,
    /// The device and the settings with their values, in order
    LinkSet(String, Vec<(String, String)>),
}

pub fn run(shim: &Shim, args: &[String]) -> Result<i32> {
    let (dev, settings) = match parse(args)? {
        Command::Query => return shim.passthrough("ip", args),
        Command::LinkSet(dev, settings) => (dev, settings),
    };
    shim.check_unprotected(&dev)?;
    shim.rules.allows_interface(&dev).or_else(refuse)?;
    let key = |setting: &str| Key::Link {
        dev: dev.clone(),
        setting: setting.into(),
    };
    let lost = lost_state(&mut Host::new(&shim.config), &dev, &settings)?;
    if !lost.is_empty() {
        return refuse(format!(
            "the kernel would drop {} of {dev}, which ephx couldn't restore",
            lost.join(", ")
        ));
    }
    let requested = settings
        .into_iter()
        .map(|(setting, value)| (key(&setting), value))
        .collect();
    // all settings, because changing one can change others
    let observed = LINK_SETTINGS.iter().map(|setting| key(setting)).collect();
    shim.apply(requested, observed)?;
    Ok(0)
}

/// The state the kernel drops with `settings` and doesn't bring back when they are undone:
/// going down drops IPv6 addresses, routes and permanent neighbours, an MTU below
/// `IPV6_MIN_MTU` the IPv6 configuration, and a lower MTU the routes' own MTUs
fn lost_state(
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
    let goes_down =
        current("state")? == "up" && settings.contains(&("state".into(), "down".into()));
    let mtu: u64 = current("mtu")?.parse().unwrap_or(0);
    let lowest_mtu = settings
        .iter()
        .filter(|(setting, _)| setting == "mtu")
        .filter_map(|(_, value)| value.parse::<u64>().ok())
        .min()
        .filter(|&lowest| lowest < mtu);
    let mut lost = vec![];
    if lowest_mtu.is_some_and(|lowest| lowest < IPV6_MIN_MTU && mtu >= IPV6_MIN_MTU)
        && Path::new("/proc/sys/net/ipv6/conf").join(dev).exists()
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

fn parse(args: &[String]) -> Result<Command> {
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match arg.as_str() {
            "-f" | "-family" => rest = tail.get(1..).unwrap_or_default(),
            arg if OPTIONS.contains(&arg)
                || arg.starts_with("-c=")
                || arg.starts_with("-color=") =>
            {
                rest = tail
            }
            arg if arg.starts_with('-') => {
                return refuse(format!("ip option {arg} is not supported by ephx"));
            }
            _ => break,
        }
    }
    let Some((object, tail)) = rest.split_first() else {
        return Ok(Command::Query);
    };
    let object = OBJECTS
        .iter()
        .find(|name| name.starts_with(object.as_str()));
    let command = tail.first().map(String::as_str);
    // `s` is `show` where an object has it before any command that changes, `set` for a link
    let shows = |object: &&str| S_SHOWS.contains(object);
    let query = command.is_none_or(|c| {
        (c.len() >= 2 || object.is_some_and(shows))
            && ["show", "list", "lst", "get"]
                .iter()
                .any(|q| q.starts_with(c))
    });
    match (object, command) {
        (Some(_), _) if query => Ok(Command::Query),
        (Some(&"link"), Some(command)) if "set".starts_with(command) => parse_link_set(&tail[1..]),
        _ => refuse(format!(
            "ip {} is not supported by ephx, which can roll back only `ip link set` of {}",
            rest.join(" "),
            LINK_SETTINGS.join(", ")
        )),
    }
}

/// `ip link set [dev] DEV SETTING…`, the settings in order, as ip applies them; `dev DEV` may
/// stand anywhere among them
fn parse_link_set(args: &[String]) -> Result<Command> {
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    if words.contains(&"group") {
        return refuse("ip link set group is not supported by ephx");
    }
    let dev = match words.iter().position(|word| *word == "dev") {
        Some(at) if at + 1 < words.len() => words.drain(at..at + 2).nth(1),
        Some(_) => None,
        None if words.is_empty() => None,
        None => Some(words.remove(0)),
    };
    let dev = dev.ok_or_else(|| Error::Refused("ip link set needs a device".into()))?;
    let mut words = words.into_iter();
    let mut settings = vec![];
    while let Some(word) = words.next() {
        let (setting, value) = match word {
            "up" | "down" => ("state", word),
            "mtu" | "txqueuelen" | "txqlen" | "promisc" | "allmulticast" => {
                let value = words
                    .next()
                    .ok_or_else(|| Error::Refused(format!("ip link set {word} needs a value")))?;
                let valid = match word {
                    "promisc" | "allmulticast" => ["on", "off"].contains(&value),
                    _ => !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
                };
                if !valid {
                    return refuse(format!("ip link set {word} {value} is not a valid value"));
                }
                (if word == "txqlen" { "txqueuelen" } else { word }, value)
            }
            word => {
                return refuse(format!(
                    "ip link set {word} is not supported by ephx, which can roll back only {}",
                    LINK_SETTINGS.join(", ")
                ));
            }
        };
        settings.push((setting.to_owned(), value.to_owned()));
    }
    if settings.is_empty() {
        return refuse("ip link set needs a setting");
    }
    Ok(Command::LinkSet(dev.into(), settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Option<Command> {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        parse(&args).ok()
    }

    fn link_set(dev: &str, settings: &[(&str, &str)]) -> Option<Command> {
        let settings = settings
            .iter()
            .map(|(s, v)| (s.to_string(), v.to_string()))
            .collect();
        Some(Command::LinkSet(dev.into(), settings))
    }

    #[test]
    fn passes_queries() {
        for line in [
            "",
            "a",
            "-br a",
            "link show dev eth0",
            "-j -s link",
            "route get 1.1.1.1",
            "neigh",
            "a s",
            "r s dev eth0",
            "-4 n s",
        ] {
            assert_eq!(parsed(line), Some(Command::Query), "{line}");
        }
    }

    #[test]
    fn parses_link_settings_in_order() {
        assert_eq!(
            parsed("link set dev ens1f0 down mtu 9000 txqlen 2000 up"),
            link_set(
                "ens1f0",
                &[
                    ("state", "down"),
                    ("mtu", "9000"),
                    ("txqueuelen", "2000"),
                    ("state", "up")
                ]
            )
        );
        assert_eq!(
            parsed("l s ens1f0 promisc on"),
            link_set("ens1f0", &[("promisc", "on")])
        );
        assert_eq!(
            parsed("link set up mtu 9000 dev ens1f0"),
            link_set("ens1f0", &[("state", "up"), ("mtu", "9000")])
        );
    }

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

    #[test]
    fn refuses_what_it_cannot_roll_back() {
        for line in [
            "addr add 10.0.0.1/24 dev eth0",
            "route add default via 10.0.0.1",
            "link set dev eth0 name foo",
            "link set dev eth0 xdp obj prog.o",
            "link set dev eth0 mtu",
            "link set dev eth0 mtu -1500",
            "link set dev eth0 txqlen 1e3",
            "link set dev eth0 promisc yes",
            "link set up dev",
            "link s",
            "link set group 1 down",
            "link add veth0 type veth",
            "-b commands",
            "-n other link set eth0 down",
            "netns exec x sh",
        ] {
            assert_eq!(parsed(line), None, "{line}");
        }
    }
}
