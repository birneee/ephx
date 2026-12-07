//! Interfaces: whether they exist and have a carrier, and parsing ip's and tc's output

use std::{
    fs, io,
    path::Path,
    time::{Duration, Instant},
};

use super::{GONE, PRESENT, await_until};

/// How long a link may take to come up again after a setting was restored
const CARRIER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a link must keep its carrier to count as up again: a restored setting may take
/// it down only a moment later, like ice 20 ms after a pause change
const CARRIER_STABLE: Duration = Duration::from_secs(1);

pub(super) fn interfaces_state(devs: &[String]) -> &'static str {
    match devs.iter().all(|dev| interface_exists(dev)) {
        true => PRESENT,
        false => GONE,
    }
}

fn has_carrier(dev: &str) -> bool {
    let carrier = Path::new("/sys/class/net").join(dev).join("carrier");
    fs::read_to_string(carrier).is_ok_and(|carrier| carrier.trim() == "1")
}

/// The names of all network devices, sorted
pub fn interface_names() -> Vec<String> {
    let mut devs: Vec<String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.file_name().to_string_lossy().into_owned()))
        .collect();
    devs.sort();
    devs
}

/// The interfaces that have a carrier
pub fn interfaces_with_carrier() -> Vec<String> {
    let mut devs = interface_names();
    devs.retain(|dev| has_carrier(dev));
    devs
}

/// Waits until all of `devs` kept a carrier for `CARRIER_STABLE`, and fails with those that
/// have none
pub fn await_carriers(devs: &[&String]) -> io::Result<()> {
    let without = || -> Vec<&str> {
        let missing = devs.iter().filter(|dev| !has_carrier(dev));
        missing.map(|dev| dev.as_str()).collect()
    };
    let mut up_since: Option<Instant> = None;
    let stable = await_until(CARRIER_TIMEOUT, || {
        if !without().is_empty() {
            up_since = None;
            return Ok(None);
        }
        let since = *up_since.get_or_insert_with(Instant::now);
        Ok((since.elapsed() >= CARRIER_STABLE).then_some(()))
    })?;
    stable.ok_or_else(|| {
        let error = format!(
            "{} got no carrier again within {CARRIER_TIMEOUT:?}",
            without().join(", ")
        );
        io::Error::other(error)
    })
}

/// The module that drives `dev`
pub fn driver_module(dev: &str) -> Option<String> {
    let link = fs::read_link(format!("/sys/class/net/{dev}/device/driver/module")).ok()?;
    Some(link.file_name()?.to_string_lossy().into_owned())
}

/// The drivers whose FEC encoding ephx can read back, and so restore: others show only the
/// encodings they support, so a change would go unnoticed
const FEC_DRIVERS: [&str; 1] = ["ice"];

/// Whether ephx can read back the FEC encoding of `dev`, and so restore it
pub fn fec_readable(dev: &str) -> bool {
    driver_module(dev).is_some_and(|driver| FEC_DRIVERS.contains(&driver.as_str()))
}

pub(super) fn interface_exists(dev: &str) -> bool {
    Path::new("/sys/class/net").join(dev).exists()
}

/// Fails with `NotFound` for an interface that is gone, like its settings
pub(super) fn check_exists(dev: &str) -> io::Result<()> {
    match interface_exists(dev) {
        true => Ok(()),
        false => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{dev} does not exist"),
        )),
    }
}

/// The devices stacked on `devs`, like VLANs, the carrier and addresses of all of them and the
/// routes through them, in the outputs of `ip -j address show` and `ip -j route show`
pub fn parse_network(devs: &[String], addresses: &str, routes: &[String]) -> Option<String> {
    let links: Vec<serde_json::Value> = serde_json::from_str(addresses).ok()?;
    let name = |link: &serde_json::Value| link["ifname"].as_str().map(str::to_owned);
    let mut members: Vec<String> = devs.to_vec();
    loop {
        let stacked: Vec<String> = links
            .iter()
            .filter(|link| {
                link["link"]
                    .as_str()
                    .is_some_and(|lower| members.iter().any(|m| m == lower))
            })
            .filter_map(name)
            .filter(|stacked| !members.contains(stacked))
            .collect();
        if stacked.is_empty() {
            break;
        }
        members.extend(stacked);
    }
    let mut entries = vec![];
    for link in links
        .iter()
        .filter(|link| name(link).is_some_and(|n| members.contains(&n)))
    {
        let dev = name(link)?;
        if let Some(lower) = link["link"].as_str() {
            entries.push(format!("{dev}@{lower}"));
        }
        let flags = link["flags"].as_array().into_iter().flatten();
        if flags.into_iter().any(|flag| flag == "LOWER_UP") {
            entries.push(format!("{dev} carrier"));
        }
        for address in link["addr_info"].as_array().into_iter().flatten() {
            entries.push(format!(
                "{dev} {}/{}",
                address["local"].as_str()?,
                address["prefixlen"]
            ));
        }
    }
    for routes in routes {
        let routes: Vec<serde_json::Value> = serde_json::from_str(routes).ok()?;
        for route in &routes {
            let Some(dev) = route["dev"]
                .as_str()
                .filter(|dev| members.iter().any(|m| m == dev))
            else {
                continue;
            };
            let gateway = route["gateway"]
                .as_str()
                .map(|g| format!(" via {g}"))
                .unwrap_or_default();
            entries.push(format!(
                "route {}{gateway} dev {dev}",
                route["dst"].as_str()?
            ));
        }
    }
    entries.sort();
    Some(entries.join("; "))
}

/// Whether the output of `tc -j qdisc show dev X` has a queueing discipline someone attached:
/// those the kernel creates by default have the handle `0:`
pub fn has_attached_qdisc(output: &str) -> bool {
    let qdiscs: Vec<serde_json::Value> = serde_json::from_str(output).unwrap_or_default();
    qdiscs.iter().any(|qdisc| {
        qdisc["handle"]
            .as_str()
            .is_some_and(|handle| handle != "0:")
    })
}

/// The value of a link setting, one of `LINK_SETTINGS`, in the output of `ip -j link show dev X`
pub fn parse_link(output: &str, setting: &str) -> Option<String> {
    let links: serde_json::Value = serde_json::from_str(output).ok()?;
    let link = links.get(0)?;
    let flag = |name: &str| {
        let set = link["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|f| f == name));
        Some(if set { "on" } else { "off" }.to_owned())
    };
    match setting {
        "mtu" => Some(link["mtu"].as_u64()?.to_string()),
        "txqlen" => Some(link["txqlen"].as_u64()?.to_string()),
        "up" => flag("UP"),
        "promisc" => flag("PROMISC"),
        "allmulti" => flag("ALLMULTI"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Key;

    #[test]
    fn tells_attached_qdiscs_from_default_ones() {
        let default = r#"[{"kind":"mq","handle":"0:","root":true},
            {"kind":"fq_codel","handle":"0:","parent":":1"}]"#;
        let attached = r#"[{"kind":"fq","handle":"8001:","root":true}]"#;
        let ingress = r#"[{"kind":"mq","handle":"0:","root":true},
            {"kind":"clsact","handle":"ffff:","parent":"ffff:fff1"}]"#;
        assert!(!has_attached_qdisc(default));
        assert!(has_attached_qdisc(attached));
        assert!(has_attached_qdisc(ingress));
    }

    #[test]
    fn snapshots_the_network_of_a_driver() {
        let addresses = r#"[
            {"ifname":"eno1","addr_info":[{"local":"192.0.2.7","prefixlen":24}]},
            {"ifname":"enp1s0","flags":["UP","LOWER_UP"],"addr_info":[{"local":"10.50.0.1","prefixlen":24},
                {"local":"fe80::1","prefixlen":64}]},
            {"ifname":"p0","link":"enp1s0","addr_info":[{"local":"10.0.10.1","prefixlen":24}]},
            {"ifname":"enp3s0","addr_info":[]}]"#;
        let routes = [
            r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eno1"},
                {"dst":"10.50.0.0/24","dev":"enp1s0"},
                {"dst":"10.9.0.0/16","gateway":"10.0.10.2","dev":"p0"}]"#
                .to_owned(),
            r#"[{"dst":"fe80::/64","dev":"enp1s0"}]"#.to_owned(),
        ];
        let devs = ["enp1s0".to_owned(), "enp3s0".to_owned()];
        assert_eq!(
            parse_network(&devs, addresses, &routes).unwrap(),
            "enp1s0 10.50.0.1/24; enp1s0 carrier; enp1s0 fe80::1/64; p0 10.0.10.1/24; p0@enp1s0; \
             route 10.50.0.0/24 dev enp1s0; route 10.9.0.0/16 via 10.0.10.2 dev p0; \
             route fe80::/64 dev enp1s0"
        );
        let network = Key::Network { devs: devs.into() };
        assert_eq!(
            network.command(GONE),
            "(the configuration of enp1s0, enp3s0 is gone)"
        );
    }

    #[test]
    fn reads_link_settings() {
        let output = r#"[{"ifindex":2,"ifname":"ens1f0","flags":["BROADCAST","MULTICAST","PROMISC","UP"],"mtu":9000,"txqlen":1000}]"#;
        let read = |setting| parse_link(output, setting);
        assert_eq!(read("mtu").as_deref(), Some("9000"));
        assert_eq!(read("up").as_deref(), Some("on"));
        assert_eq!(read("promisc").as_deref(), Some("on"));
        assert_eq!(read("allmulti").as_deref(), Some("off"));
        assert_eq!(read("txqlen").as_deref(), Some("1000"));
        let mtu = Key::Link {
            dev: "ens1f0".into(),
            setting: "mtu".into(),
        };
        assert_eq!(mtu.command("1500"), "ip link set dev ens1f0 mtu 1500");
        let up = Key::Link {
            dev: "ens1f0".into(),
            setting: "up".into(),
        };
        assert_eq!(up.command("off"), "ip link set dev ens1f0 down");
        let txqlen = Key::Link {
            dev: "ens1f0".into(),
            setting: "txqlen".into(),
        };
        assert_eq!(
            txqlen.command("500"),
            "ip link set dev ens1f0 txqueuelen 500"
        );
    }
}
