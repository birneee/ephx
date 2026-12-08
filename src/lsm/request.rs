//! What a session's program asked for, decoded from a report, for the history and to tell the
//! settings it asked for from those its request changed along

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{
    key::{Ethtool, Key, napi},
    sys,
};

const NETLINK_ROUTE: u16 = 0;
const NETLINK_GENERIC: u16 = 16;
const IFF_UP: u32 = 0x1;
const IFF_PROMISC: u32 = 0x100;
const IFF_ALLMULTI: u32 = 0x200;

/// A request: the call, like `RTM_SETLINK eth2: mtu 9000`, its interface, the settings it shows,
/// and those it asked for, as keys or as all of a kind of ethtool settings
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub call: String,
    pub dev: Option<String>,
    pub settings: Vec<(String, String)>,
    pub asked: Vec<Key>,
    pub asked_all: Option<Ethtool>,
}

/// The settings of coalescing, in the order of the netlink attributes from 2 and of `struct
/// ethtool_coalesce`'s fields after its cmd, named as `ethtool -c` shows them
const COALESCING: [&str; 22] = [
    "rx-usecs",
    "rx-frames",
    "rx-usecs-irq",
    "rx-frames-irq",
    "tx-usecs",
    "tx-frames",
    "tx-usecs-irq",
    "tx-frames-irq",
    "stats-block-usecs",
    "adaptive-rx",
    "adaptive-tx",
    "pkt-rate-low",
    "rx-usecs-low",
    "rx-frame-low",
    "tx-usecs-low",
    "tx-frame-low",
    "pkt-rate-high",
    "rx-usecs-high",
    "rx-frame-high",
    "tx-usecs-high",
    "tx-frame-high",
    "sample-interval",
];
const RINGS: [&str; 4] = ["rx", "rx-mini", "rx-jumbo", "tx"];
const CHANNELS: [&str; 4] = ["rx", "tx", "other", "combined"];
const PAUSE: [&str; 3] = ["autoneg", "rx", "tx"];

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    super::bytes_at(bytes, offset).map(u16::from_ne_bytes)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    super::bytes_at(bytes, offset).map(u32::from_ne_bytes)
}

fn on_off(value: u32) -> String {
    if value != 0 { "on" } else { "off" }.into()
}

fn name_of(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// The ids of the generic netlink families whose requests are decoded, where the kernel has them,
/// and the interfaces of the NAPIs when the session started
pub(super) struct Families {
    pub ethtool: Option<u16>,
    pub netdev: Option<u16>,
    pub napis: HashMap<u32, String>,
}

impl Request {
    /// The message `request` of netlink protocol `protocol`
    pub(super) fn decode(protocol: u16, request: &[u8], families: &Families) -> Request {
        Request::decode_with(protocol, request, families, &sys::interface_name)
    }

    fn decode_with(
        protocol: u16,
        request: &[u8],
        families: &Families,
        name_of_index: &dyn Fn(u32) -> Option<String>,
    ) -> Request {
        let family = u16_at(request, 4);
        match protocol {
            NETLINK_ROUTE => route(request, name_of_index),
            NETLINK_GENERIC if family.is_some() && family == families.ethtool => {
                ethtool(request, name_of_index)
            }
            NETLINK_GENERIC if family.is_some() && family == families.netdev => {
                netdev(request, &families.napis)
            }
            protocol => Request::unknown(format!(
                "netlink protocol {protocol} message {}",
                u16_at(request, 4).unwrap_or_default()
            )),
        }
    }

    fn unknown(call: String) -> Request {
        Request {
            call,
            dev: None,
            settings: vec![],
            asked: vec![],
            asked_all: None,
        }
    }

    fn with(call: &str, dev: Option<String>, settings: Vec<(String, String)>) -> Request {
        let mut described = call.to_owned();
        if let Some(dev) = &dev {
            described += &format!(" {dev}");
        }
        if !settings.is_empty() {
            let pairs: Vec<String> = settings.iter().map(|(s, v)| format!("{s} {v}")).collect();
            described += &format!(": {}", pairs.join(" "));
        }
        Request {
            call: described,
            dev,
            settings,
            asked: vec![],
            asked_all: None,
        }
    }

    /// Whether the request asked for the setting `key`
    pub fn asks(&self, key: &Key) -> bool {
        self.asked.contains(key)
            || matches!(key, Key::Ethtool { dev, group, .. }
                if Some(*group) == self.asked_all && self.dev.as_ref() == Some(dev))
    }

    fn asking(mut self, keys: impl IntoIterator<Item = Key>) -> Request {
        self.asked.extend(keys);
        self
    }
}

/// An rtnetlink message; the link messages with their settings
fn route(request: &[u8], name_of_index: &dyn Fn(u32) -> Option<String>) -> Request {
    let kind = u16_at(request, 4).unwrap_or_default();
    let call = match kind {
        16 => "RTM_NEWLINK",
        17 => "RTM_DELLINK",
        19 => "RTM_SETLINK",
        20 => "RTM_NEWADDR",
        21 => "RTM_DELADDR",
        24 => "RTM_NEWROUTE",
        25 => "RTM_DELROUTE",
        28 => "RTM_NEWNEIGH",
        29 => "RTM_DELNEIGH",
        36 => "RTM_NEWQDISC",
        37 => "RTM_DELQDISC",
        _ => return Request::unknown(format!("rtnetlink message {kind}")),
    };
    // links, addresses, neighbours and queueing disciplines name their interface by index
    // where routes have their family and lengths
    let index = u32_at(request, 20).filter(|_| !matches!(kind, 24 | 25));
    let mut dev = index.and_then(name_of_index);
    if !matches!(kind, 16 | 19) {
        return Request::with(call, dev, vec![]);
    }
    let (flags, change) = (
        u32_at(request, 24).unwrap_or(0),
        u32_at(request, 28).unwrap_or(0),
    );
    let mut settings: Vec<(String, String)> = vec![];
    for (attribute, value) in sys::netlink_attributes(request.get(32..).unwrap_or_default()) {
        match (attribute, u32_at(value, 0)) {
            (3, _) if index == Some(0) => dev = Some(name_of(value)),
            (3, _) => settings.push(("name".into(), name_of(value))),
            (4, Some(mtu)) => settings.push(("mtu".into(), mtu.to_string())),
            (13, Some(len)) => settings.push(("txqlen".into(), len.to_string())),
            (attribute, _) => settings.push(("attribute".into(), attribute.to_string())),
        }
    }
    let link_flags = [
        (IFF_UP, "up"),
        (IFF_PROMISC, "promisc"),
        (IFF_ALLMULTI, "allmulti"),
    ];
    for (flag, setting) in link_flags {
        if change & flag != 0 {
            settings.push((setting.into(), on_off(flags & flag)));
        }
    }
    let keys: Vec<Key> = match &dev {
        Some(dev) => settings
            .iter()
            .map(|(setting, _)| Key::Link {
                dev: dev.clone(),
                setting: setting.clone(),
            })
            .collect(),
        None => vec![],
    };
    Request::with(call, dev, settings).asking(keys)
}

/// The interface an ethtool request's header names, as the kernel takes it: by the last index,
/// or else by the last name
fn header_device(header: &[u8], name_of_index: &dyn Fn(u32) -> Option<String>) -> Option<String> {
    let attributes = sys::netlink_attributes(header);
    let last = |wanted| {
        attributes
            .iter()
            .rev()
            .find_map(|&(kind, value)| (kind == wanted).then_some(value))
    };
    match last(1) {
        Some(index) => u32_at(index, 0).and_then(name_of_index),
        None => last(2).map(name_of),
    }
}

/// An ethtool request of generic netlink; its settings, as ethtool's queries name them
fn ethtool(request: &[u8], name_of_index: &dyn Fn(u32) -> Option<String>) -> Request {
    let cmd = request.get(16).copied().unwrap_or_default();
    let attributes = sys::netlink_attributes(request.get(20..).unwrap_or_default());
    let dev = attributes
        .iter()
        .find(|(kind, _)| *kind == 1)
        .and_then(|(_, header)| header_device(header, name_of_index));
    let number = |value: &[u8]| u32_at(value, 0).map(|n| n.to_string()).unwrap_or_default();
    let switch = |value: &[u8]| on_off(value.first().copied().unwrap_or(0) as u32);
    // settings by attribute: of the attributes from `first`, the names, and those that switch
    let settings = |group: Ethtool, first: u16, names: &[&str], switches: &[u16]| {
        let settings: Vec<(String, String)> = attributes
            .iter()
            .filter(|(kind, _)| *kind >= first && ((kind - first) as usize) < names.len())
            .map(|(kind, value)| {
                let name = names[(kind - first) as usize].to_owned();
                let value = match switches.contains(kind) {
                    true => switch(value),
                    false => number(value),
                };
                (name, value)
            })
            .collect();
        let keys: Vec<Key> = settings
            .iter()
            .filter_map(|(setting, _)| {
                Some(Key::Ethtool {
                    dev: dev.clone()?,
                    group,
                    setting: setting.clone(),
                })
            })
            .collect();
        (settings, keys)
    };
    use Ethtool::*;
    let (call, (shown, keys), all) = match cmd {
        16 => (
            "ETHTOOL_MSG_RINGS_SET",
            settings(Rings, 6, &RINGS, &[]),
            None,
        ),
        18 => (
            "ETHTOOL_MSG_CHANNELS_SET",
            settings(Channels, 6, &CHANNELS, &[]),
            None,
        ),
        20 => (
            "ETHTOOL_MSG_COALESCE_SET",
            settings(Coalesce, 2, &COALESCING, &[11, 12]),
            None,
        ),
        22 => (
            "ETHTOOL_MSG_PAUSE_SET",
            settings(Pause, 2, &PAUSE, &[2, 3, 4]),
            None,
        ),
        12 => ("ETHTOOL_MSG_FEATURES_SET", (vec![], vec![]), Some(Features)),
        14 => (
            "ETHTOOL_MSG_PRIVFLAGS_SET",
            (vec![], vec![]),
            Some(Privflags),
        ),
        30 => ("ETHTOOL_MSG_FEC_SET", (vec![], vec![]), Some(Fec)),
        cmd => return Request::unknown(format!("ethtool netlink message {cmd}")),
    };
    let mut request = Request::with(call, dev, shown).asking(keys);
    request.asked_all = all;
    request
}

/// A request of the netdev family of generic netlink: `napi-set`, with the interface of its NAPI
/// among `napis`
fn netdev(request: &[u8], napis: &HashMap<u32, String>) -> Request {
    const NAPI_SET: u8 = 14;
    const ID: u16 = 2;
    let cmd = request.get(16).copied().unwrap_or_default();
    if cmd != NAPI_SET {
        return Request::unknown(format!("netdev netlink message {cmd}"));
    }
    let attributes = sys::netlink_attributes(request.get(20..).unwrap_or_default());
    // the kernel takes the last of repeated attributes
    let id = attributes
        .iter()
        .rev()
        .find_map(|&(kind, value)| (kind == ID).then(|| u32_at(value, 0)).flatten());
    let settings: Vec<(String, String)> = attributes
        .iter()
        .filter_map(|(kind, value)| {
            let &(name, ..) = napi::SETTINGS.iter().find(|(_, k, ..)| k == kind)?;
            let value = napi::number(value).map(|n| n.to_string());
            Some((name.to_owned(), value.unwrap_or_default()))
        })
        .collect();
    let dev = id.and_then(|id| napis.get(&id)).cloned();
    let keys = settings.iter().filter_map(|(setting, _)| {
        Some(Key::Napi {
            dev: dev.clone()?,
            id: id?,
            setting: setting.clone(),
        })
    });
    let keys: Vec<Key> = keys.collect();
    let shown = id.map(|id| ("napi".to_owned(), id.to_string()));
    let shown = shown.into_iter().chain(settings).collect();
    Request::with("NETDEV_CMD_NAPI_SET", dev, shown).asking(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend([5u8, 0]);
        bytes.extend([0u8; 8]);
        bytes.extend(payload);
        bytes
    }

    fn names(index: u32) -> Option<String> {
        (index == 2).then(|| "eth2".to_owned())
    }

    fn decode(protocol: u16, request: Vec<u8>) -> Request {
        let families = Families {
            ethtool: Some(20),
            netdev: Some(21),
            napis: HashMap::from([(33, "eth2".into())]),
        };
        Request::decode_with(protocol, &request, &families, &names)
    }

    fn link(dev: &str, setting: &str) -> Key {
        Key::Link {
            dev: dev.into(),
            setting: setting.into(),
        }
    }

    #[test]
    fn decodes_link_requests() {
        let mut ifinfo = vec![0u8; 4];
        ifinfo.extend(2i32.to_ne_bytes());
        ifinfo.extend((IFF_UP | IFF_PROMISC).to_ne_bytes());
        ifinfo.extend((IFF_UP | IFF_PROMISC).to_ne_bytes());
        ifinfo.extend(attribute(4, &9000u32.to_ne_bytes()));
        let request = decode(NETLINK_ROUTE, message(19, &ifinfo));
        assert_eq!(request.call, "RTM_SETLINK eth2: mtu 9000 up on promisc on");
        assert_eq!(
            request.asked,
            [
                link("eth2", "mtu"),
                link("eth2", "up"),
                link("eth2", "promisc")
            ]
        );
        let mut address = vec![10u8, 32, 0, 0];
        address.extend(2u32.to_ne_bytes());
        assert_eq!(
            decode(NETLINK_ROUTE, message(20, &address)).call,
            "RTM_NEWADDR eth2"
        );
    }

    #[test]
    fn decodes_ethtool_requests() {
        let header = attribute(1 | 0x8000, &attribute(2, b"eth2\0"));
        let mut payload = vec![16u8, 1, 0, 0];
        payload.extend(header);
        payload.extend(attribute(6, &4096u32.to_ne_bytes()));
        let request = decode(NETLINK_GENERIC, message(20, &payload));
        assert_eq!(request.call, "ETHTOOL_MSG_RINGS_SET eth2: rx 4096");
        assert_eq!(
            request.asked,
            [Key::Ethtool {
                dev: "eth2".into(),
                group: Ethtool::Rings,
                setting: "rx".into()
            }]
        );
        // the kernel takes the last of repeated attributes, and an index before a name
        let mut header = attribute(1, &3u32.to_ne_bytes());
        header.extend(attribute(1, &2u32.to_ne_bytes()));
        header.extend(attribute(2, b"eth9\0"));
        let mut payload = vec![16u8, 1, 0, 0];
        payload.extend(attribute(1 | 0x8000, &header));
        payload.extend(attribute(6, &4096u32.to_ne_bytes()));
        let request = decode(NETLINK_GENERIC, message(20, &payload));
        assert_eq!(request.call, "ETHTOOL_MSG_RINGS_SET eth2: rx 4096");
    }

    #[test]
    fn decodes_napi_requests() {
        let mut payload = vec![14u8, 1, 0, 0];
        payload.extend(attribute(2, &33u32.to_ne_bytes()));
        payload.extend(attribute(5, &2u32.to_ne_bytes()));
        payload.extend(attribute(7, &20_000_000u64.to_ne_bytes()));
        let request = decode(NETLINK_GENERIC, message(21, &payload));
        assert_eq!(
            request.call,
            "NETDEV_CMD_NAPI_SET eth2: napi 33 defer-hard-irqs 2 irq-suspend-timeout 20000000"
        );
        let napi = |setting: &str| Key::Napi {
            dev: "eth2".into(),
            id: 33,
            setting: setting.into(),
        };
        assert_eq!(
            request.asked,
            [napi("defer-hard-irqs"), napi("irq-suspend-timeout")]
        );
        // a NAPI of no interface the guardian knows
        let mut payload = vec![14u8, 1, 0, 0];
        payload.extend(attribute(2, &34u32.to_ne_bytes()));
        let request = decode(NETLINK_GENERIC, message(21, &payload));
        assert_eq!(request.call, "NETDEV_CMD_NAPI_SET: napi 34");
        assert!(request.asked.is_empty());
    }
}
