//! Interrupts by what outlives their numbers: a driver that is loaded again, or recreates its
//! queues, gets new interrupts, often under other numbers, but under the same names, like
//! `ice-enp1s0-TxRx-0`, and on the same MSI vectors of its device. Drivers name their
//! interrupts when they request them, as the interface goes up.

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
};

use crate::key::Key;

const IRQS: &str = "/sys/kernel/irq";
/// The vectors a PCI device can have, numbered in the low bits of a hwirq; see
/// `pci_msi_domain_calc_hwirq` in the kernel, whose newer per-device domains use the vector
/// alone
const VECTORS: u64 = 2048;

/// The names of all interrupts that have one, by number
fn names() -> HashMap<String, String> {
    let entries = fs::read_dir(IRQS).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| {
            let actions = fs::read_to_string(entry.path().join("actions")).ok()?;
            let name = actions.trim();
            let irq = entry.file_name().to_string_lossy().into_owned();
            (!name.is_empty()).then(|| (irq, name.to_owned()))
        })
        .collect()
}

/// Whether `name` belongs to one interrupt alone
fn is_unique(names: &HashMap<String, String>, name: &str) -> bool {
    names.values().filter(|other| *other == name).count() == 1
}

/// The file holding the affinity of the interrupt named `name`
pub fn affinity_path(name: &str) -> io::Result<String> {
    let names = names();
    let mut irqs = names.iter().filter(|(_, other)| *other == name);
    match (irqs.next(), irqs.next()) {
        (Some((irq, _)), None) => Ok(format!("/proc/irq/{irq}/smp_affinity_list")),
        (None, _) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no interrupt is named {name}"),
        )),
        (Some(_), Some(_)) => Err(io::Error::other(format!(
            "several interrupts are named {name}"
        ))),
    }
}

/// The device below /sys/devices of the interface `dev`
fn interface_device(dev: &str) -> PathBuf {
    Path::new("/sys/class/net").join(dev).join("device")
}

/// The numbers of the MSI interrupts of the device at `device`
fn msi_irqs(device: &Path) -> Vec<String> {
    let entries = fs::read_dir(device.join("msi_irqs"));
    entries
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// The affinity of the interrupt `irq` by its name, if it has one of its own
fn named_key(names: &HashMap<String, String>, irq: &str) -> Option<Key> {
    let name = names.get(irq).filter(|name| is_unique(names, name))?;
    Some(Key::IrqAffinity { name: name.clone() })
}

/// The vector of the MSI interrupt `irq` within its device
fn vector(irq: &str) -> Option<u64> {
    let hwirq = fs::read_to_string(Path::new(IRQS).join(irq).join("hwirq")).ok()?;
    Some(hwirq.trim().parse::<u64>().ok()? % VECTORS)
}

/// The file holding the affinity of MSI vector `vector` of `dev`, which exists once a driver
/// requested its interrupt, and stays when the driver frees it, as the affinity does
pub fn vector_affinity_path(dev: &str, vector: u64) -> io::Result<String> {
    let irq = msi_irqs(&interface_device(dev))
        .into_iter()
        .find(|irq| self::vector(irq) == Some(vector))
        .ok_or_else(|| {
            let error = format!("{dev} has no vector {vector}");
            io::Error::new(io::ErrorKind::NotFound, error)
        })?;
    Ok(format!("/proc/irq/{irq}/smp_affinity_list"))
}

/// The affinity of MSI vector `vector` of `dev`, or the one its interrupt gets once a driver
/// requests it
pub fn read_vector_affinity(dev: &str, vector: u64) -> io::Result<String> {
    match fs::read_to_string(vector_affinity_path(dev, vector)?) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let default = fs::read_to_string("/proc/irq/default_smp_affinity")?;
            cpu_list(default.trim()).ok_or_else(|| io::Error::other("parsing the default affinity"))
        }
        affinity => affinity,
    }
}

/// The affinities of the interrupts of `dev`: by name where they have one of their own, by
/// vector where a driver requested them before, which only then can have an affinity set
pub fn affinity_keys(dev: &str) -> Vec<Key> {
    let names = names();
    let device = interface_device(dev);
    let mut keys: Vec<Key> = msi_irqs(&device)
        .iter()
        .filter_map(|irq| {
            named_key(&names, irq).or_else(|| {
                let requested = Path::new("/proc/irq").join(irq).exists();
                requested.then_some(())?;
                let dev = dev.to_owned();
                Some(Key::VectorAffinity {
                    dev,
                    vector: vector(irq)?,
                })
            })
        })
        .collect();
    // a legacy interrupt keeps its number, and affinity, when its driver is loaded again
    let legacy = fs::read_to_string(device.join("irq")).map(|irq| irq.trim().to_owned());
    keys.extend(legacy.ok().and_then(|irq| named_key(&names, &irq)));
    keys.sort_by_key(|key| format!("{key:?}"));
    keys.dedup();
    keys
}

/// The affinities of the named interrupts of the devices `module` drives: of the device
/// itself, or of the one above for an auxiliary device, like irdma's on ice's PCI function
pub fn module_affinity_keys(module: &str) -> Vec<Key> {
    let names = names();
    let drivers = fs::read_dir(Path::new("/sys/module").join(module).join("drivers"));
    let bound = drivers
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|driver| fs::read_dir(driver.path()).into_iter().flatten().flatten());
    let mut keys: Vec<Key> = bound
        .filter_map(|entry| fs::canonicalize(entry.path()).ok())
        .filter(|device| device.starts_with("/sys/devices"))
        .flat_map(|device| match msi_irqs(&device) {
            irqs if irqs.is_empty() => device.parent().map(msi_irqs).unwrap_or_default(),
            irqs => irqs,
        })
        .filter_map(|irq| named_key(&names, &irq))
        .collect();
    keys.sort_by_key(|key| format!("{key:?}"));
    keys.dedup();
    keys
}

/// The interface whose MSI interrupt `irq` is
fn interface_of(irq: &str) -> Option<String> {
    let devs = fs::read_dir("/sys/class/net").ok()?.flatten();
    devs.map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|dev| {
            msi_irqs(&interface_device(dev))
                .iter()
                .any(|other| other == irq)
        })
}

/// Whether irqbalance runs, which moves interrupts by itself, so that their affinities
/// changing outside a session is expected
pub fn irqbalance_runs() -> bool {
    let processes = fs::read_dir("/proc").into_iter().flatten().flatten();
    processes
        .filter_map(|entry| fs::read_to_string(entry.path().join("comm")).ok())
        .any(|command| command.trim() == "irqbalance")
}

pub fn is_affinity(key: &Key) -> bool {
    matches!(key, Key::IrqAffinity { .. } | Key::VectorAffinity { .. })
}

/// A write to `/proc/irq/N/smp_affinity` or `smp_affinity_list` as a write to the affinity of
/// the interrupt by its name or vector, which outlive its number; other writes as they are
pub fn stable(key: Key, value: String) -> (Key, String) {
    let Key::File { path } = &key else {
        return (key, value);
    };
    let parts: Vec<&str> = path.split('/').collect();
    let ["", "proc", "irq", irq, file] = parts[..] else {
        return (key, value);
    };
    let list = match file {
        "smp_affinity_list" => Some(value.clone()),
        "smp_affinity" => cpu_list(&value),
        _ => None,
    };
    let Some(list) = list else {
        return (key, value);
    };
    let names = names();
    if let Some(name) = names.get(irq).filter(|name| is_unique(&names, name)) {
        let name = name.clone();
        return (Key::IrqAffinity { name }, list);
    }
    match (interface_of(irq), vector(irq)) {
        (Some(dev), Some(vector)) => (Key::VectorAffinity { dev, vector }, list),
        _ => (key, value),
    }
}

/// The cpus of a mask like `00000000,0000000e` as the kernel lists them, `1-3`
fn cpu_list(mask: &str) -> Option<String> {
    let digits: Vec<u32> = mask
        .chars()
        .filter(|&c| c != ',')
        .map(|c| c.to_digit(16))
        .collect::<Option<_>>()?;
    let cpus: Vec<usize> = digits
        .iter()
        .rev()
        .enumerate()
        .flat_map(|(position, digit)| {
            (0..4)
                .filter(move |bit| digit & (1 << bit) != 0)
                .map(move |bit| position * 4 + bit)
        })
        .collect();
    let mut ranges: Vec<(usize, usize)> = vec![];
    for cpu in cpus {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == cpu => *last = cpu,
            _ => ranges.push((cpu, cpu)),
        }
    }
    let ranges: Vec<String> = ranges
        .into_iter()
        .map(|(first, last)| match first == last {
            true => first.to_string(),
            false => format!("{first}-{last}"),
        })
        .collect();
    Some(ranges.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_the_cpus_of_masks() {
        assert_eq!(cpu_list("00000000,0000000a").as_deref(), Some("1,3"));
        assert_eq!(cpu_list("00000000,0000003b").as_deref(), Some("0-1,3-5"));
        assert_eq!(cpu_list("1,00000001").as_deref(), Some("0,32"));
        assert_eq!(cpu_list("0").as_deref(), Some(""));
        assert_eq!(cpu_list("x"), None);
    }

    #[test]
    fn leaves_other_writes() {
        let rps = Key::File {
            path: "/sys/class/net/lo/queues/rx-0/rps_cpus".into(),
        };
        assert_eq!(stable(rps.clone(), "f".into()), (rps, "f".into()));
        let hint = Key::File {
            path: "/proc/irq/1/affinity_hint".into(),
        };
        assert_eq!(stable(hint.clone(), "f".into()), (hint, "f".into()));
    }
}
