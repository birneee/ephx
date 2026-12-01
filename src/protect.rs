//! The interfaces nobody may change, so that nobody locks themselves out

use std::{env, fs, net::IpAddr};

use crate::{config::Config, sys};

/// The port of sshd, besides one the caller's `SSH_CONNECTION` names
const SSH_PORT: u16 = 22;

/// The configured interfaces, those of default routes, and those of ssh connections
pub fn interfaces(config: &Config) -> Vec<String> {
    let mut interfaces = config.protected_interfaces.clone();
    let ipv4 = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let ipv6 = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    interfaces.extend(default_routes(&ipv4, &ipv6));
    // the environment may add a port, but not hide the connections of others
    let mut ports = vec![SSH_PORT];
    let connection = env::var("SSH_CONNECTION").unwrap_or_default();
    ports.extend(
        connection
            .split_whitespace()
            .nth(3)
            .and_then(|p| p.parse::<u16>().ok()),
    );
    let connections = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .flat_map(|table| established(&fs::read_to_string(table).unwrap_or_default()));
    let servers: Vec<IpAddr> = connections
        .filter(|(_, port)| ports.contains(port))
        .map(|(address, _)| address)
        .collect();
    let addresses = sys::interface_addresses().unwrap_or_default();
    interfaces.extend(
        addresses
            .into_iter()
            .filter(|(_, address)| servers.contains(address))
            .map(|(name, _)| name),
    );
    interfaces.sort();
    interfaces.dedup();
    interfaces
}

/// The local addresses and ports of the established connections in /proc/net/tcp or tcp6,
/// whose addresses are hex words in host order
fn established(table: &str) -> Vec<(IpAddr, u16)> {
    let parse = |local: &str| -> Option<(IpAddr, u16)> {
        let (address, port) = local.split_once(':')?;
        let words: Vec<u32> = (0..address.len() / 8)
            .map(|i| u32::from_str_radix(&address[i * 8..i * 8 + 8], 16).ok())
            .collect::<Option<_>>()?;
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let address = match bytes.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
            16 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
            _ => return None,
        };
        Some((address.to_canonical(), u16::from_str_radix(port, 16).ok()?))
    };
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // sl local_address rem_address st, 01 is ESTABLISHED
            (fields.get(3) == Some(&"01")).then(|| parse(fields.get(1)?))?
        })
        .collect()
}

/// The interfaces of default routes in /proc/net/route and /proc/net/ipv6_route
fn default_routes(ipv4: &str, ipv6: &str) -> Vec<String> {
    let ipv4 = ipv4.lines().skip(1).filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask
        (fields.len() > 7 && fields[1] == "00000000" && fields[7] == "00000000")
            .then(|| fields[0].to_owned())
    });
    let ipv6 = ipv6.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        // destination, its prefix length, …, the interface last
        let default =
            fields.len() == 10 && fields[0].bytes().all(|b| b == b'0') && fields[1] == "00";
        (default && fields[9] != "lo").then(|| fields[9].to_owned())
    });
    ipv4.chain(ipv6).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_established_connections() {
        let ipv4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                    0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n\
                    1: 0100320A:0016 0200320A:D431 01 00000000:00000000 02:000A7D9C 00000000     0        0 2 4\n";
        assert_eq!(established(ipv4), [("10.50.0.1".parse().unwrap(), 22)]);
        let ipv6 = "  sl  local_address                         remote_address                        st\n\
                    0: 0000000000000000FFFF00000100320A:0016 0000000000000000FFFF00000200320A:D432 01 0\n";
        assert_eq!(established(ipv6), [("10.50.0.1".parse().unwrap(), 22)]);
    }

    #[test]
    fn finds_default_routes() {
        let ipv4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eno1\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    ens1f0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let ipv6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eno2\n\
                    00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
                    fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ens1f0\n";
        assert_eq!(default_routes(ipv4, ipv6), ["eno1", "eno2"]);
    }
}
