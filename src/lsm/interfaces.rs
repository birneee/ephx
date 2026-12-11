//! The allowed interfaces in the programs' maps, kept at their current indexes: a module the
//! session replaces gives its interfaces new ones, by which requests like `ip`'s name them,
//! and udev may rename an interface after it appeared

use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

use super::{delete, kernel_name, update};
use crate::{config, sys};

/// An interface the session may change by netlink
pub struct Interface {
    pub index: u32,
    pub name: String,
    /// What the policy lets change of it
    pub netdev: config::Netdev,
    /// What changing it may cost that ephx couldn't restore
    pub limits: Limits,
}

/// What of an interface can change without losing what ephx couldn't restore
pub struct Limits {
    /// Whether its channels may change: they recreate its queues, losing rules ephx couldn't
    /// restore, if it has any
    pub channels: bool,
    /// Whether it may go down, which drops addresses and routes the kernel doesn't add again
    pub down: bool,
    /// The lowest MTU it may get, below which the kernel drops routes' MTUs or the IPv6
    /// configuration
    pub lowest_mtu: u32,
    /// Whether its FEC encoding may change: where the driver shows it, so that it can be
    /// restored
    pub fec: bool,
    /// Whether its features may change: turning ntuple off drops ntuple rules ephx couldn't
    /// restore, if it has any
    pub features: bool,
}

/// The flags of `struct device` of bpf/session.bpf.c
const DEVICE_UP: u32 = 1;
const DEVICE_DOWN: u32 = 2;
const DEVICE_PROMISC: u32 = 4;
const DEVICE_ALLMULTI: u32 = 8;
const DEVICE_CHANNELS: u32 = 16;
const DEVICE_COALESCE: u32 = 32;
const DEVICE_PAUSE: u32 = 64;
const DEVICE_FEATURES: u32 = 128;
const DEVICE_PRIVFLAGS: u32 = 256;
const DEVICE_FEC: u32 = 512;
const DEVICE_AF_XDP: u32 = 1024;
const DEVICE_XDP: u32 = 2048;
/// A range nothing is in
const NOTHING: [u32; 2] = [1, 0];

/// The devices map's value, `struct device` of bpf/session.bpf.c
#[repr(C)]
#[derive(Debug, PartialEq)]
pub(super) struct Allowed {
    flags: u32,
    mtu: [u32; 2],
    txqlen: [u32; 2],
    /// rx, rx-mini, rx-jumbo and tx
    rings: [[u32; 2]; 4],
}

impl Allowed {
    /// What the programs let change of `interface`: what its policy allows, within its limits
    fn of(interface: &Interface) -> Allowed {
        let (settings, limits) = (&interface.netdev.settings, &interface.limits);
        let link = &settings.link;
        let flags = [
            (link.up, DEVICE_UP),
            (link.up && limits.down, DEVICE_DOWN),
            (link.promisc, DEVICE_PROMISC),
            (link.allmulti, DEVICE_ALLMULTI),
            (settings.channels && limits.channels, DEVICE_CHANNELS),
            (settings.coalesce, DEVICE_COALESCE),
            (settings.pause, DEVICE_PAUSE),
            (settings.features && limits.features, DEVICE_FEATURES),
            (settings.privflags, DEVICE_PRIVFLAGS),
            (settings.fec && limits.fec, DEVICE_FEC),
            (interface.netdev.af_xdp, DEVICE_AF_XDP),
            (interface.netdev.xdp, DEVICE_XDP),
        ]
        .iter()
        .filter(|(set, _)| *set)
        .fold(0, |flags, (_, flag)| flags | flag);
        let mtu = match link.mtu.0 {
            Some([min, max]) => [min.max(limits.lowest_mtu), max],
            None => NOTHING,
        };
        let rings = ["rx", "rx-mini", "rx-jumbo", "tx"];
        let rings = rings.map(|ring| settings.ring(ring).0.unwrap_or(NOTHING));
        Allowed {
            flags,
            mtu,
            txqlen: link.txqlen.0.unwrap_or(NOTHING),
            rings,
        }
    }
}

/// An allowed interface, by its name, with what it may change and the index it is in the maps by
struct Entry {
    name: String,
    allowed: Allowed,
    index: u32,
}

pub struct Interfaces {
    devices: OwnedFd,
    names: OwnedFd,
    entries: Vec<Entry>,
    /// rtnetlink's link events, after which an interface may have another index
    events: OwnedFd,
}

impl Interfaces {
    /// Puts what the programs let change of `interfaces`, by name and index, in the maps
    pub(super) fn new(
        devices: OwnedFd,
        names: OwnedFd,
        interfaces: &[Interface],
    ) -> io::Result<Interfaces> {
        let entries = interfaces
            .iter()
            .map(|interface| Entry {
                name: interface.name.clone(),
                allowed: Allowed::of(interface),
                index: interface.index,
            })
            .collect();
        let interfaces = Interfaces {
            devices,
            names,
            entries,
            events: sys::link_events()?,
        };
        for entry in &interfaces.entries {
            interfaces.put(entry, entry.index)?;
        }
        Ok(interfaces)
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.events.as_fd()
    }

    /// Moves the interfaces that got another index since to it, after link events
    pub fn refresh(&mut self) -> io::Result<()> {
        sys::drain(self.events.as_fd())?;
        let moved: Vec<(usize, u32)> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| Some((i, sys::interface_index(&entry.name)?)))
            .filter(|&(i, index)| index != self.entries[i].index)
            .collect();
        // all old indexes first, as one interface may get the index another had; one that is
        // gone from the map already is no error
        for &(i, _) in &moved {
            let _ = delete(&self.devices, &self.entries[i].index);
        }
        for (i, index) in moved {
            self.put(&self.entries[i], index)?;
            self.entries[i].index = index;
        }
        Ok(())
    }

    fn put(&self, entry: &Entry, index: u32) -> io::Result<()> {
        update(&self.devices, &index, &entry.allowed)?;
        update(&self.names, &kernel_name(&entry.name), &index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_what_the_policy_does_within_the_limits() {
        let netdev: config::Netdev = toml::from_str(
            "settings = { link = { mtu = [1000, 9000], up = true }, rings = { rx = [64, 4096] }, channels = true, features = true, fec = true }\naf_xdp = true",
        )
        .unwrap();
        let interface = Interface {
            index: 2,
            name: "eth2".into(),
            netdev,
            limits: Limits {
                channels: false,
                down: false,
                lowest_mtu: 1280,
                fec: true,
                features: false,
            },
        };
        assert_eq!(
            Allowed::of(&interface),
            Allowed {
                flags: DEVICE_UP | DEVICE_FEC | DEVICE_AF_XDP,
                mtu: [1280, 9000],
                txqlen: NOTHING,
                rings: [[64, 4096], NOTHING, NOTHING, NOTHING],
            }
        );
    }
}
