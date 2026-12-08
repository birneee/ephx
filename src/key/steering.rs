//! Where received packets go: ntuple rules, which netlink has no request for, and RSS, read and
//! written by ethtool's ioctl, in the `struct ethtool_rxnfc` and `struct ethtool_rxfh` it takes

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

use crate::sys;

pub const ETHTOOL_SRXCLSRLDEL: u32 = 0x31;
pub const ETHTOOL_SRXCLSRLINS: u32 = 0x32;
pub const ETHTOOL_SRXFHINDIR: u32 = 0x39;
pub const ETHTOOL_SRSSH: u32 = 0x47;
const ETHTOOL_GRXRINGS: u32 = 0x2d;
const ETHTOOL_GRXCLSRLCNT: u32 = 0x2e;
const ETHTOOL_GRXCLSRULE: u32 = 0x2f;
const ETHTOOL_GRXCLSRLALL: u32 = 0x30;
const ETHTOOL_GRSSH: u32 = 0x46;

/// The size of `struct ethtool_rxnfc`, and where its rule, `struct ethtool_rx_flow_spec`, is
pub const RXNFC: usize = 192;
pub const RULE: usize = 16;
pub const RULE_LEN: usize = 168;
const DATA: usize = 8;
const RULE_COUNT: usize = 184;
const RULE_LOCATIONS: usize = 188;
/// In a rule
const FLOW_TYPE: usize = 0;
const HEADER: usize = 4;
const MASK: usize = 76;
const RING_COOKIE: usize = 152;
pub const LOCATION: usize = 160;
/// A location the driver picks, as `RX_CLS_LOC_ANY`, `_FIRST` and `_LAST`
const LOCATION_SPECIAL: u32 = 0x8000_0000;
const LOCATION_LAST: u32 = 0xffff_fffd;

/// The size of `struct ethtool_rxfh` before its table and key
pub const RXFH: usize = 24;
pub const INDIR_NO_CHANGE: u32 = u32::MAX;
pub const XFRM_NO_CHANGE: u8 = 0xff;
/// The largest table and key ephx copies, beyond what any driver has
pub const MAX_INDIR: u32 = 1 << 16;
pub const MAX_KEY: u32 = 1 << 10;

/// The value of a rule's key while there is none
pub const ABSENT: &str = "absent";
/// The value of the RSS table while it is the kernel's default
pub const DEFAULT: &str = "default";
const HASH_FUNCTIONS: [&str; 3] = ["toeplitz", "xor", "crc32"];
const TRANSFORMS: [&str; 3] = ["none", "symmetric-xor", "symmetric-or-xor"];

pub fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..][..4].try_into().unwrap())
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..][..4].copy_from_slice(&value.to_ne_bytes());
}

/// `bytes` in hex, as ethtool shows a hash key
pub fn colons(bytes: &[u8]) -> String {
    let pairs: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    pairs.join(":")
}

pub fn unhex(text: &str) -> io::Result<Vec<u8>> {
    text.split(':')
        .map(|pair| {
            u8::from_str_radix(pair, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("not hex: {text}"))
            })
        })
        .collect()
}

fn command(cmd: u32, len: usize) -> Vec<u8> {
    let mut command = vec![0; len];
    put_u32(&mut command, 0, cmd);
    command
}

fn gone_or_none(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINVAL))
}

/// The rule of `dev` at `location`, as its driver shows it
pub fn rule(dev: &str, location: u32) -> io::Result<Option<Vec<u8>>> {
    let mut rxnfc = command(ETHTOOL_GRXCLSRULE, RXNFC);
    put_u32(&mut rxnfc, RULE + LOCATION, location);
    match sys::ethtool(dev, &mut rxnfc) {
        Ok(()) => Ok(Some(rxnfc[RULE..][..RULE_LEN].to_vec())),
        Err(e) if gone_or_none(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sets the rule of `dev` at `location` to `value`, a rule in hex or `ABSENT`; deleting one that
/// is gone, as with ntuple turned off, is no error
pub fn write_rule(dev: &str, location: u32, value: &str) -> io::Result<()> {
    let cmd = match value {
        ABSENT => ETHTOOL_SRXCLSRLDEL,
        _ => ETHTOOL_SRXCLSRLINS,
    };
    let mut rxnfc = command(cmd, RXNFC);
    if value != ABSENT {
        let rule = unhex(value)?;
        if rule.len() != RULE_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a rule"));
        }
        rxnfc[RULE..][..RULE_LEN].copy_from_slice(&rule);
    }
    put_u32(&mut rxnfc, RULE + LOCATION, location);
    match sys::ethtool(dev, &mut rxnfc) {
        Err(e) if cmd == ETHTOOL_SRXCLSRLDEL && gone_or_none(&e) => Ok(()),
        written => written,
    }
}

/// The locations of the rules of `dev`, and how many it holds; none where it has no rules
pub fn rule_locations(dev: &str) -> io::Result<(Vec<u32>, u32)> {
    let mut count = command(ETHTOOL_GRXCLSRLCNT, RXNFC);
    if let Err(e) = sys::ethtool(dev, &mut count) {
        return match e.raw_os_error() {
            Some(libc::EOPNOTSUPP) => Ok((vec![], 0)),
            _ => Err(e),
        };
    }
    let rules = u32_at(&count, RULE_COUNT);
    let size = u32_at(&count, DATA) & !LOCATION_SPECIAL;
    let mut all = command(ETHTOOL_GRXCLSRLALL, RULE_LOCATIONS + 4 * rules as usize);
    put_u32(&mut all, RULE_COUNT, rules);
    sys::ethtool(dev, &mut all)?;
    let locations = (0..rules as usize).map(|i| u32_at(&all, RULE_LOCATIONS + 4 * i));
    Ok((locations.collect(), size))
}

/// The free location for a rule asked for at `location`, a special one picked here as ethtool
/// does where the driver can't: the last free for `RX_CLS_LOC_LAST`, else the first
pub fn free_location(dev: &str, location: u32) -> io::Result<Option<u32>> {
    if location & LOCATION_SPECIAL == 0 {
        return Ok(Some(location));
    }
    let (taken, size) = rule_locations(dev)?;
    let mut free = (0..size).filter(|location| !taken.contains(location));
    Ok(match location {
        LOCATION_LAST => free.next_back(),
        _ => free.next(),
    })
}

/// A rule as ethtool -N takes it: its flow type, addresses and ports, action and location;
/// none for flow types ethtool names by more fields, like ether
pub fn describe_rule(rule: &[u8]) -> Option<String> {
    // the flow type, the size of its addresses, and whether ports follow them
    let (name, address, ports) = match u32_at(rule, FLOW_TYPE) & 0xff {
        1 => ("tcp4", 4, true),
        2 => ("udp4", 4, true),
        3 => ("sctp4", 4, true),
        5 => ("tcp6", 16, true),
        6 => ("udp6", 16, true),
        7 => ("sctp6", 16, true),
        0x0d => ("ip4", 4, false),
        0x0e => ("ip6", 16, false),
        _ => return None,
    };
    let mut words = vec![format!("flow-type {name}")];
    let fields = [
        ("src-ip", 0, address),
        ("dst-ip", address, address),
        ("src-port", 2 * address, 2),
        ("dst-port", 2 * address + 2, 2),
    ];
    let fields = &fields[..if ports { 4 } else { 2 }];
    for &(field, offset, len) in fields {
        if rule[MASK + offset..][..len].iter().all(|&b| b == 0) {
            continue;
        }
        let value = &rule[HEADER + offset..][..len];
        let value = match len {
            2 => u16::from_be_bytes([value[0], value[1]]).to_string(),
            4 => Ipv4Addr::from(<[u8; 4]>::try_from(value).unwrap()).to_string(),
            _ => Ipv6Addr::from(<[u8; 16]>::try_from(value).unwrap()).to_string(),
        };
        words.push(format!("{field} {value}"));
    }
    let cookie = u64::from_ne_bytes(rule[RING_COOKIE..][..8].try_into().unwrap());
    words.push(match cookie {
        u64::MAX => "action -1".into(),
        cookie if cookie >> 32 != 0 => format!("ring-cookie {cookie:#x}"),
        queue => format!("action {queue}"),
    });
    // a special location is the driver's choice
    let location = u32_at(rule, LOCATION);
    if location & LOCATION_SPECIAL == 0 {
        words.push(format!("loc {location}"));
    }
    Some(words.join(" "))
}

/// The command that sets rule `location` of `dev` to `value`, as written to the history
pub fn rule_command(dev: &str, location: u32, value: &str) -> String {
    let rule = unhex(value).ok().filter(|rule| rule.len() == RULE_LEN);
    match rule.map(|rule| describe_rule(&rule)) {
        Some(Some(rule)) => format!("ethtool -N {dev} {rule}"),
        Some(None) => format!("(add the ntuple rule {value} at location {location} of {dev})"),
        None => format!("ethtool -N {dev} delete {location}"),
    }
}

/// The RSS settings of a device, as `ETHTOOL_GRSSH` shows them
pub struct Rss {
    indir: Vec<u32>,
    hkey: Vec<u8>,
    hfunc: u8,
    xfrm: u8,
    rings: u32,
}

impl Rss {
    pub fn read(dev: &str) -> io::Result<Rss> {
        let mut sizes = command(ETHTOOL_GRSSH, RXFH);
        sys::ethtool(dev, &mut sizes)?;
        let (indir, key) = (u32_at(&sizes, 8) as usize, u32_at(&sizes, 12) as usize);
        let mut rxfh = command(ETHTOOL_GRSSH, RXFH + 4 * indir + key);
        rxfh[8..16].copy_from_slice(&sizes[8..16]);
        sys::ethtool(dev, &mut rxfh)?;
        let mut rings = command(ETHTOOL_GRXRINGS, RXNFC);
        sys::ethtool(dev, &mut rings)?;
        Ok(Rss {
            indir: (0..indir).map(|i| u32_at(&rxfh, RXFH + 4 * i)).collect(),
            hkey: rxfh[RXFH + 4 * indir..].to_vec(),
            hfunc: rxfh[16],
            xfrm: rxfh[17],
            rings: u64::from_ne_bytes(rings[DATA..][..8].try_into().unwrap()) as u32,
        })
    }

    /// Its settings and their values, named like ethtool -X's words, the table as `indir`: the
    /// key and hash function where the driver shows them
    pub fn settings(&self) -> Vec<(String, String)> {
        let settings = [
            ("indir", Some(indir_value(&self.indir, self.rings))),
            ("hkey", (!self.hkey.is_empty()).then(|| colons(&self.hkey))),
            (
                "hfunc",
                (self.hfunc != 0).then(|| hash_function(self.hfunc)),
            ),
            ("xfrm", Some(transform(self.xfrm))),
        ];
        let shown = settings
            .into_iter()
            .filter_map(|(name, value)| Some((name.into(), value?)));
        shown.collect()
    }
}

/// An RSS table as its key holds it: `default` where it is empty or entry `i` is `i % rings`,
/// else its entries
pub fn indir_value(indir: &[u32], rings: u32) -> String {
    let default = (0..).zip(indir).all(|(i, &e)| rings > 0 && e == i % rings);
    match default {
        true => DEFAULT.into(),
        false => indir
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// An RSS table as the history shows it, runs of equal entries as `ENTRY×COUNT`, as a driver's
/// table has thousands of entries
pub fn runs(table: &str) -> String {
    let mut runs: Vec<(&str, usize)> = vec![];
    for entry in table.split_whitespace() {
        match runs.last_mut() {
            Some((last, count)) if *last == entry => *count += 1,
            _ => runs.push((entry, 1)),
        }
    }
    let shown = runs.iter().map(|&(entry, count)| match count {
        1 => entry.to_owned(),
        _ => format!("{entry}×{count}"),
    });
    shown.collect::<Vec<_>>().join(" ")
}

/// A hash function by the bit it is, `ETH_RSS_HASH_*`
pub fn hash_function(bits: u8) -> String {
    let name = bits
        .is_power_of_two()
        .then(|| HASH_FUNCTIONS.get(bits.trailing_zeros() as usize));
    match name {
        Some(Some(name)) => (*name).to_owned(),
        _ => format!("{bits:#x}"),
    }
}

pub fn transform(xfrm: u8) -> String {
    TRANSFORMS
        .get(xfrm as usize)
        .map_or_else(|| xfrm.to_string(), |name| (*name).to_owned())
}

/// Sets the RSS `setting` of `dev` to `value`, alone
pub fn set_rss(dev: &str, setting: &str, value: &str) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RSS {setting} {value}"),
        )
    };
    let mut rxfh = command(ETHTOOL_SRSSH, RXFH);
    put_u32(&mut rxfh, 8, INDIR_NO_CHANGE);
    // the current transform, not XFRM_NO_CHANGE, which kernels before 6.8 refuse: they reserve
    // its byte and show it as 0
    rxfh[17] = Rss::read(dev)?.xfrm;
    match setting {
        "indir" if value == DEFAULT => put_u32(&mut rxfh, 8, 0),
        "indir" => {
            let entries: Vec<u32> = value
                .split_whitespace()
                .map(|e| e.parse().map_err(|_| invalid()))
                .collect::<io::Result<_>>()?;
            put_u32(&mut rxfh, 8, entries.len() as u32);
            rxfh.extend(entries.iter().flat_map(|e| e.to_ne_bytes()));
        }
        "hkey" => {
            let key = unhex(value)?;
            put_u32(&mut rxfh, 12, key.len() as u32);
            rxfh.extend(key);
        }
        "hfunc" => {
            let bit = HASH_FUNCTIONS.iter().position(|name| *name == value);
            rxfh[16] = 1 << bit.ok_or_else(invalid)?;
        }
        "xfrm" => {
            let xfrm = TRANSFORMS.iter().position(|name| *name == value);
            rxfh[17] = xfrm.ok_or_else(invalid)? as u8;
        }
        _ => return Err(invalid()),
    }
    sys::ethtool(dev, &mut rxfh)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp4_rule(port: u16, queue: u64, location: u32) -> Vec<u8> {
        let mut rule = vec![0u8; RULE_LEN];
        put_u32(&mut rule, FLOW_TYPE, 2);
        rule[HEADER + 10..][..2].copy_from_slice(&port.to_be_bytes());
        rule[MASK + 10..][..2].copy_from_slice(&[0xff, 0xff]);
        rule[RING_COOKIE..][..8].copy_from_slice(&queue.to_ne_bytes());
        put_u32(&mut rule, LOCATION, location);
        rule
    }

    #[test]
    fn describes_rules_as_ethtool_takes_them() {
        let rule = udp4_rule(9999, 1, 5);
        assert_eq!(
            rule_command("enp1s0", 5, &colons(&rule)),
            "ethtool -N enp1s0 flow-type udp4 dst-port 9999 action 1 loc 5"
        );
        assert_eq!(
            rule_command("enp1s0", 5, ABSENT),
            "ethtool -N enp1s0 delete 5"
        );
        let dropped = udp4_rule(53, u64::MAX, 0);
        assert!(
            describe_rule(&dropped)
                .unwrap()
                .ends_with("action -1 loc 0")
        );
        assert_eq!(unhex(&colons(&rule)).unwrap(), rule);
        let mut ether = rule.clone();
        put_u32(&mut ether, FLOW_TYPE, 0x12);
        assert!(rule_command("enp1s0", 5, &colons(&ether)).starts_with("(add the ntuple rule"));
    }

    #[test]
    fn names_rss_settings() {
        assert_eq!(indir_value(&[0, 1, 2, 3, 0, 1, 2, 3], 4), DEFAULT);
        assert_eq!(indir_value(&[], 0), DEFAULT);
        assert_eq!(indir_value(&[0, 0, 1, 1], 2), "0 0 1 1");
        assert_eq!(runs("0 0 0 2 3 3"), "0×3 2 3×2");
        assert_eq!(runs(DEFAULT), DEFAULT);
        assert_eq!(hash_function(1), "toeplitz");
        assert_eq!(hash_function(4), "crc32");
        assert_eq!(hash_function(3), "0x3");
        assert_eq!(transform(1), "symmetric-xor");
        assert_eq!(unhex("6d:5a").unwrap(), [0x6d, 0x5a]);
    }
}
