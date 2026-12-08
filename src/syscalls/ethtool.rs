//! ethtool's ioctl, `SIOCETHTOOL`: the commands that set ntuple rules and RSS are emulated by
//! the `ethtool` shim from a copy of their arguments, which no other thread of the caller can
//! change once copied; all others continue, and the kernel refuses those that set something, as
//! the session's capability is refused for ioctls (see `crate::lsm`)

use std::io;

use super::{Decision, ShimRun, Then};
use crate::{key::steering::*, shim::ShimTool, sys};

const ETHTOOL_SRXNTUPLE: u32 = 0x35;
/// The size of `struct ifreq`, and where its pointer to the command is
const IFREQ: usize = 40;
const IFREQ_DATA: usize = 16;
/// The size of `struct ethtool_rxfh_indir` before its table
const RXFH_INDIR: usize = 8;

fn read(pid: libc::pid_t, address: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    sys::read_memory(pid, address, &mut bytes)?;
    Ok(bytes)
}

/// `ioctl(fd, SIOCETHTOOL, request)` of process `pid`
pub fn ioctl(pid: libc::pid_t, request: u64) -> io::Result<Decision> {
    let ifreq = read(pid, request, IFREQ)?;
    let end = ifreq[..IFREQ_DATA]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFREQ_DATA);
    let dev = String::from_utf8_lossy(&ifreq[..end]).into_owned();
    let data = u64::from_ne_bytes(ifreq[IFREQ_DATA..][..8].try_into().unwrap());
    // the command, what it asks for, the shim's arguments after the device, and what it returns
    let (command, asked, args, then) = match u32_at(&read(pid, data, 4)?, 0) {
        ETHTOOL_SRXCLSRLINS => {
            let rule = read(pid, data + RULE as u64, RULE_LEN)?;
            let asked = describe_rule(&rule).unwrap_or_else(|| colons(&rule));
            let args = vec!["insert".into(), colons(&rule)];
            // the location the rule got, which ethtool shows
            let address = data + (RULE + LOCATION) as u64;
            let then = Then::Location { pid, address };
            ("ETHTOOL_SRXCLSRLINS", asked, args, then)
        }
        ETHTOOL_SRXCLSRLDEL => {
            let location = u32_at(&read(pid, data + (RULE + LOCATION) as u64, 4)?, 0);
            let args = vec!["delete".into(), location.to_string()];
            ("ETHTOOL_SRXCLSRLDEL", args.join(" "), args, Then::Return(0))
        }
        cmd @ (ETHTOOL_SRSSH | ETHTOOL_SRXFHINDIR) => {
            let (name, settings) = match cmd {
                ETHTOOL_SRSSH => ("ETHTOOL_SRSSH", rss_settings(pid, data)?),
                _ => ("ETHTOOL_SRXFHINDIR", indir_settings(pid, data)?),
            };
            let Some(settings) = settings else {
                return Ok(Decision::Continue);
            };
            let asked: Vec<String> = settings
                .chunks(2)
                .map(|pair| match pair {
                    [setting, table] if setting == "indir" => format!("indir {}", runs(table)),
                    pair => pair.join(" "),
                })
                .collect();
            let args = [vec!["rss".into()], settings].concat();
            (name, asked.join(" "), args, Then::Return(0))
        }
        // the legacy ntuple command ethtool tries first, which no kernel has had since 3.0 and
        // fails for root alike; refused, it makes ethtool print an error before trying the
        // command it uses
        ETHTOOL_SRXNTUPLE => return Ok(Decision::Fail(libc::EOPNOTSUPP)),
        _ => return Ok(Decision::Continue),
    };
    let run = ShimRun {
        invoked: format!("ioctl(SIOCETHTOOL, {command}) {dev}: {asked}"),
        tool: ShimTool::Ethtool,
        args: [vec![dev], args].concat(),
        input: vec![],
    };
    Ok(Decision::Emulate(run, then))
}

/// The table of `struct ethtool_rxfh(_indir)`, as the RSS key holds it: none for the default
fn table(indir: &[u8]) -> String {
    let entries: Vec<u32> = indir.chunks(4).map(|e| u32_at(e, 0)).collect();
    indir_value(&entries, 0)
}

/// The table `struct ethtool_rxfh_indir` at `data` sets, as the shim's arguments; none for a
/// larger one than ephx copies, which it leaves to the kernel to refuse
fn indir_settings(pid: libc::pid_t, data: u64) -> io::Result<Option<Vec<String>>> {
    let size = u32_at(&read(pid, data, RXFH_INDIR)?, 4);
    if size > MAX_INDIR {
        return Ok(None);
    }
    let indir = read(pid, data + RXFH_INDIR as u64, 4 * size as usize)?;
    Ok(Some(vec!["indir".into(), table(&indir)]))
}

/// The settings `struct ethtool_rxfh` at `data` sets, as the shim's arguments; none for
/// another RSS context than the device's, which ephx leaves to the kernel to refuse
fn rss_settings(pid: libc::pid_t, data: u64) -> io::Result<Option<Vec<String>>> {
    let header = read(pid, data, RXFH)?;
    let (context, indir, key) = (u32_at(&header, 4), u32_at(&header, 8), u32_at(&header, 12));
    let (hfunc, xfrm) = (header[16], header[17]);
    if context != 0 {
        return Ok(None);
    }
    let entries = if indir == INDIR_NO_CHANGE { 0 } else { indir };
    if entries > MAX_INDIR || key > MAX_KEY {
        return Ok(None);
    }
    let config = read(pid, data + RXFH as u64, (4 * entries + key) as usize)?;
    let (table_bytes, key_bytes) = config.split_at(4 * entries as usize);
    let mut settings = vec![];
    if indir != INDIR_NO_CHANGE {
        settings.extend(["indir".into(), self::table(table_bytes)]);
    }
    if key > 0 {
        settings.extend(["hkey".into(), colons(key_bytes)]);
    }
    if hfunc != 0 {
        settings.extend(["hfunc".into(), hash_function(hfunc)]);
    }
    if xfrm != XFRM_NO_CHANGE {
        settings.extend(["xfrm".into(), transform(xfrm)]);
    }
    Ok(Some(settings))
}
