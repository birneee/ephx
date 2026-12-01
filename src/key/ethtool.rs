//! Parsing ethtool's output: the settings a query shows, in the form its option sets them

/// The long names `ethtool -k` shows for the short names `ethtool -K` accepts
const FEATURE_ALIASES: [(&str, &str); 12] = [
    ("rx", "rx-checksumming"),
    ("tx", "tx-checksumming"),
    ("sg", "scatter-gather"),
    ("tso", "tcp-segmentation-offload"),
    ("ufo", "udp-fragmentation-offload"),
    ("gso", "generic-segmentation-offload"),
    ("gro", "generic-receive-offload"),
    ("lro", "large-receive-offload"),
    ("rxvlan", "rx-vlan-offload"),
    ("txvlan", "tx-vlan-offload"),
    ("ntuple", "ntuple-filters"),
    ("rxhash", "receive-hashing"),
];

/// The long name `ethtool -k` shows for a feature, which `ethtool -K` accepts too
pub fn feature_name(setting: &str) -> &str {
    FEATURE_ALIASES
        .iter()
        .find(|(short, _)| *short == setting)
        .map_or(setting, |(_, long)| long)
}

/// The ethtool option of a letter: a capital sets what its small letter shows. `F` and `P`
/// stand for FEC and private flags, which have long options only.
pub fn ethtool_option(letter: char) -> String {
    match letter {
        'F' => "--set-fec".into(),
        'f' => "--show-fec".into(),
        'P' => "--set-priv-flags".into(),
        'p' => "--show-priv-flags".into(),
        letter => format!("-{letter}"),
    }
}

/// The FEC encoding a link is set to, as `--set-fec` takes it, from the FEC modes `ethtool DEV`
/// shows it advertising: one for `rs` and `baser`, both for `auto`, none for `off`, as ice
/// configures them
pub fn advertised_fec_encoding(output: &str) -> Option<String> {
    let modes = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Advertised FEC modes:"))?;
    let advertises = |mode: &str| modes.split_whitespace().any(|m| m == mode);
    let encoding = match (advertises("RS"), advertises("BASER")) {
        (true, true) => "auto",
        (true, false) => "rs",
        (false, true) => "baser",
        (false, false) if advertises("None") => "off",
        (false, false) => return None,
    };
    Some(encoding.into())
}

/// The FEC encodings a link may use, as `--set-fec` takes them. Drivers show all they pick
/// from for `auto`, which they don't take back as a list.
fn fec_encodings(shown: &str) -> String {
    let encodings: Vec<String> = shown
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    match encodings.as_slice() {
        encodings if encodings.iter().any(|encoding| encoding == "auto") => "auto".into(),
        [none] if none == "none" => "off".into(),
        encodings => encodings.join(" "),
    }
}

/// The settings and values in the output of the query matching the ethtool option of `flag`,
/// without those it can't change: unavailable ones, fixed features and negotiated results
pub fn parse_ethtool(flag: char, output: &str) -> Vec<(String, String)> {
    let lines: Box<dyn Iterator<Item = &str>> = match flag {
        // -g and -l show the maximums first, then the current values
        'G' | 'L' => Box::new(
            output
                .lines()
                .skip_while(|l| !l.starts_with("Current"))
                .skip(1),
        ),
        _ => Box::new(output.lines().skip(1)),
    };
    let mut settings = vec![];
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase().replace(' ', "-");
        let value = value.trim();
        // -c shows `Adaptive RX: on  TX: on`
        if flag == 'C' && name == "adaptive-rx" {
            let (rx, tx) = value.split_once("TX:").unwrap_or((value, ""));
            settings.push(("adaptive-rx".into(), rx.trim().into()));
            settings.push(("adaptive-tx".into(), tx.trim().into()));
            continue;
        }
        let name = match (flag, name.as_str()) {
            // --show-fec shows `Configured FEC encodings: Auto RS`, which `encoding` sets
            ('F', shown) if shown.ends_with("configured-fec-encodings") => {
                settings.push(("encoding".into(), fec_encodings(value)));
                continue;
            }
            ('F', _) => continue,
            // -a shows `RX negotiated: off`
            ('A', result) if result.ends_with("negotiated") => continue,
            ('A', "autonegotiate") => "autoneg".into(),
            _ => name,
        };
        // -k shows `on [fixed]` and `off [requested on]`
        let fixed = value.contains("[fixed]");
        match value.split_whitespace().next() {
            Some(value) if !fixed && value != "n/a" => settings.push((name, value.into())),
            _ => {}
        }
    }
    settings
}

/// The coalescing settings `ethtool -c` shows that stay as they are set: not those of a
/// direction the driver adapts by itself. The adaptive modes are last, to be restored first.
pub fn steady_coalescing(output: &str) -> Vec<String> {
    let settings = parse_ethtool('C', output);
    let adapts = |direction: &str| {
        let mode = format!("adaptive-{direction}");
        settings.contains(&(mode, "on".into()))
    };
    let (modes, others): (Vec<_>, Vec<_>) = settings
        .iter()
        .map(|(setting, _)| setting.clone())
        .partition(|setting| setting.starts_with("adaptive-"));
    others
        .into_iter()
        .filter(|setting| {
            let direction = setting.split('-').next().unwrap_or_default();
            !adapts(direction)
        })
        .chain(modes)
        .collect()
}

/// Whether the RSS indirection table `ethtool -x` shows is the kernel's default, entry `i`
/// pointing to queue `i % queues`
pub fn rss_table_is_default(output: &str) -> bool {
    let queues = output
        .lines()
        .find_map(|line| line.split(" with ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<usize>().ok());
    let Some(queues) = queues.filter(|&q| q > 0) else {
        return true;
    };
    output
        .lines()
        .skip_while(|line| !line.contains("indirection table"))
        .skip(1)
        .take_while(|line| line.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .flat_map(|line| {
            line.split_once(':')
                .map_or("", |(_, e)| e)
                .split_whitespace()
        })
        .enumerate()
        .all(|(i, entry)| entry.parse::<usize>() == Ok(i % queues))
}

/// The number of rules `ethtool -n` shows, as `Total 2 rules`
pub fn ntuple_rule_count(output: &str) -> usize {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Total "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_ethtool_queries() {
        let rings = "Ring parameters for ens1f0:\nPre-set maximums:\nRX:\t\t8160\nTX:\t\t8160\nCurrent hardware settings:\nRX:\t\t2048\nRX Mini:\tn/a\nTX:\t\t1024\n";
        assert_eq!(
            parse_ethtool('G', rings),
            settings(&[("rx", "2048"), ("tx", "1024")])
        );
        let coalesce = "Coalesce parameters for ens1f0:\nAdaptive RX: on  TX: off\nrx-usecs: 50\ntx-frames: n/a\n";
        assert_eq!(
            parse_ethtool('C', coalesce),
            settings(&[
                ("adaptive-rx", "on"),
                ("adaptive-tx", "off"),
                ("rx-usecs", "50")
            ])
        );
        assert_eq!(steady_coalescing(coalesce), ["adaptive-rx", "adaptive-tx"]);
        let fixed = "Coalesce parameters for ens1f0:\nAdaptive RX: off  TX: on\nrx-usecs: 50\nrx-usecs-high: 0\ntx-usecs: 50\n";
        assert_eq!(
            steady_coalescing(fixed),
            ["rx-usecs", "rx-usecs-high", "adaptive-rx", "adaptive-tx"]
        );
        let pause = "Pause parameters for ens1f0:\nAutonegotiate:\ton\nRX:\t\toff\nTX:\t\ton\nRX negotiated: off\nTX negotiated: off\n";
        assert_eq!(
            parse_ethtool('A', pause),
            settings(&[("autoneg", "on"), ("rx", "off"), ("tx", "on")])
        );
        let fec = |encodings: &str| {
            let shown = format!(
                "FEC parameters for ens1f0:\nSupported/Configured FEC encodings: {encodings}\nActive FEC encoding: RS\n"
            );
            parse_ethtool('F', &shown)
        };
        assert_eq!(fec("Auto RS BaseR"), settings(&[("encoding", "auto")]));
        assert_eq!(fec("RS BaseR"), settings(&[("encoding", "rs baser")]));
        assert_eq!(fec("None"), settings(&[("encoding", "off")]));
        let advertised = |modes: &str| {
            let shown = format!(
                "Settings for enp1s0:\n\tSupported FEC modes: None\t RS\t BASER\n\tAdvertised FEC modes: {modes}\n\tSpeed: 100000Mb/s\n"
            );
            advertised_fec_encoding(&shown)
        };
        assert_eq!(advertised("None\t RS\t BASER").as_deref(), Some("auto"));
        assert_eq!(advertised("None\t RS").as_deref(), Some("rs"));
        assert_eq!(advertised("None\t BASER").as_deref(), Some("baser"));
        assert_eq!(advertised("None").as_deref(), Some("off"));
        assert_eq!(advertised("Not reported"), None);
        let private = "Private flags for ens1f0:\nlink-down-on-close     : off\nfw-lldp-agent          : on\n";
        assert_eq!(
            parse_ethtool('P', private),
            settings(&[("link-down-on-close", "off"), ("fw-lldp-agent", "on")])
        );
        let features = "Features for ens1f0:\ngeneric-receive-offload: on\nlarge-receive-offload: off [fixed]\ntcp-segmentation-offload: off\n\ttx-tcp-segmentation: off [requested on]\n";
        assert_eq!(
            parse_ethtool('K', features),
            settings(&[
                ("generic-receive-offload", "on"),
                ("tcp-segmentation-offload", "off"),
                ("tx-tcp-segmentation", "off")
            ])
        );
        assert_eq!(feature_name("gro"), "generic-receive-offload");
    }

    #[test]
    fn counts_ntuple_rules() {
        assert_eq!(
            ntuple_rule_count("4 RX rings available\nTotal 2 rules\n"),
            2
        );
        assert_eq!(
            ntuple_rule_count("rxclass: Cannot get RX class rule count"),
            0
        );
    }

    #[test]
    fn recognizes_default_rss_tables() {
        let default = "RX flow hash indirection table for ens1f0 with 4 RX ring(s):\n    0:      0     1     2     3     0     1     2     3\nRSS hash key:\n6d:5a\n";
        assert!(rss_table_is_default(default));
        let configured = default.replace("0     1     2     3     0", "0     0     0     0     0");
        assert!(!rss_table_is_default(&configured));
    }
}
