//! `modprobe`, `insmod` and `rmmod`, for the modules the policy names

use std::fs;

use super::{Error, Result, Shim, ethtool, refuse};
use crate::{
    irq,
    key::{self, BUILTIN, Host, Key, LOADED, UNLOADED},
    sys,
};

pub fn run(shim: &Shim, tool: &str, args: &[String]) -> Result<i32> {
    let (options, operands): (Vec<_>, Vec<_>) = args.iter().partition(|a| a.starts_with('-'));
    let mut remove = tool == "rmmod";
    let (mut all, mut show) = (false, false);
    for option in options {
        match (tool, option.as_str()) {
            (_, "-q" | "--quiet" | "-v" | "--verbose" | "-s" | "--syslog") => {}
            ("modprobe", "-b" | "--use-blacklist") => {}
            ("modprobe", "-r" | "--remove") => remove = true,
            ("modprobe", "-a" | "--all") => all = true,
            ("modprobe", "-n" | "--dry-run" | "--show-depends" | "-c" | "--showconfig") => {
                show = true
            }
            _ => return refuse(format!("{tool} {option} is not supported by ephx")),
        }
    }
    // only now, as an option after the showing one may be one ephx refuses
    if show {
        return shim.passthrough(tool, args);
    }
    let Some((module, params)) = operands.split_first() else {
        return refuse(format!("{tool} needs a module"));
    };
    if !remove && !all {
        params.iter().try_for_each(|p| check_parameter(p))?;
    }
    match (tool, remove || all) {
        ("insmod", _) => {
            // resolved as the caller, allowed and a plain file, before root opens it
            shim.session()?;
            let path = sys::as_caller(|| fs::canonicalize(module))?;
            let path = path.to_string_lossy().into_owned();
            shim.rules
                .allows_module(&key::module_name(&path), Some(&path))
                .or_else(refuse)?;
            if !sys::as_caller(|| fs::metadata(&path))?.is_file() {
                return refuse(format!("{path} is not a file"));
            }
            let mut load = vec!["insmod".to_owned(), path.clone()];
            load.extend(params.iter().map(|p| p.to_string()));
            let name = Host::new(&shim.config).module_file_name(&path)?;
            self::load(shim, &name, Some(&path), load)?;
        }
        (_, true) => {
            for module in &operands {
                let name = key::module_name(module);
                match remove {
                    true => unload(shim, &name)?,
                    false => load(shim, &name, None, vec!["modprobe".into(), name.clone()])?,
                }
            }
        }
        (_, false) => {
            let name = key::module_name(module);
            let mut load = vec!["modprobe".to_owned(), name.clone()];
            load.extend(params.iter().map(|p| p.to_string()));
            self::load(shim, &name, None, load)?;
        }
    }
    Ok(0)
}

/// Refuses a module parameter that isn't `name=value` in plain characters: kmod hands
/// parameters to a shell in the `install` commands of its configuration
fn check_parameter(parameter: &str) -> Result<()> {
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let value_char = |c: char| c.is_ascii_alphanumeric() || "_.,:+-".contains(c);
    match parameter.split_once('=') {
        Some((name, value))
            if !name.is_empty() && name.chars().all(name_char) && value.chars().all(value_char) =>
        {
            Ok(())
        }
        _ => refuse(format!(
            "module parameter {parameter} is not name=value in plain characters"
        )),
    }
}

fn load(shim: &Shim, name: &str, path: Option<&str>, load: Vec<String>) -> Result<()> {
    shim.rules.allows_module(name, path).or_else(refuse)?;
    if key::module_state(name) != UNLOADED {
        return Ok(());
    }
    // modprobe loads dependencies too, which the rollback unloads after the module
    let dependencies = match path {
        Some(_) => vec![],
        None => Host::new(&shim.config)
            .module_dependencies(name)
            .map_err(|e| Error::Failed(e.to_string()))?,
    };
    let observed = dependencies
        .into_iter()
        .map(|dependency| Key::Module {
            load: vec!["modprobe".into(), dependency.clone()],
            name: dependency,
        })
        .collect();
    let key = Key::Module {
        name: name.into(),
        load,
    };
    shim.apply(vec![(key, LOADED.into())], observed)
}

fn unload(shim: &Shim, name: &str) -> Result<()> {
    shim.rules.allows_module(name, None).or_else(refuse)?;
    // the modules using it are unloaded with it
    let users = key::module_users(name);
    for interface in &shim.protected {
        let driver = key::driver_module(interface);
        if driver.as_deref() == Some(name) || driver.is_some_and(|d| users.contains(&d)) {
            return refuse(format!(
                "unloading {name} would take the driver of the protected interface {interface} along"
            ));
        }
    }
    match key::module_state(name) {
        LOADED => {}
        BUILTIN => return refuse(format!("{name} is built into the kernel")),
        _ => return Ok(()),
    }
    let mut host = Host::new(&shim.config);
    // a module the session loaded is unloaded under the key it was loaded with, so that the
    // rollback, undoing this first, loads it the same way
    let loaded_by_session = shim
        .session()?
        .changes
        .into_iter()
        .rev()
        .find_map(|change| {
            let loaded = matches!(&change.key, Key::Module { name: module, .. } if module == name)
                && change.old == UNLOADED;
            loaded.then_some(change.key)
        });
    let (key, observed) = match loaded_by_session {
        Some(key) => (key, vec![]),
        None => (
            loaded(&host, name),
            lost_with(shim, &mut host, name, &users)?,
        ),
    };
    shim.apply(vec![(key, UNLOADED.into())], observed)
}

/// The key of the loaded module `name`, which the rollback loads again with the parameters
/// it has now
fn loaded(host: &Host, name: &str) -> Key {
    let mut load = vec!["modprobe".to_owned(), name.to_owned()];
    load.extend(host.module_parameters(name));
    Key::Module {
        name: name.into(),
        load,
    }
}

/// What unloading `name`, loaded before the session, takes along and loading it again
/// doesn't bring back: the modules using it and the configuration of its interfaces. The
/// rollback restores them in reverse order: it waits for the interfaces, writes their settings
/// back, which may take the link down for a moment, waits for the host's network
/// configuration, loads the modules using it, and then pins the interrupts of all of them.
fn lost_with(shim: &Shim, host: &mut Host, name: &str, users: &[String]) -> Result<Vec<Key>> {
    if !shim.rules.reload.iter().any(|module| module == name) {
        return refuse(format!(
            "{name} was loaded before the session, and loading it again would lose the configuration of its devices; the policy's `reload` doesn't list it"
        ));
    }
    let interfaces = key::module_interfaces(name);
    // first, so restored last, once the modules are back and their interfaces configured
    let mut lost: Vec<Key> = vec![];
    let modules = std::iter::once(name).chain(users.iter().map(String::as_str));
    let affinities = modules
        .flat_map(irq::module_affinity_keys)
        .chain(interfaces.iter().flat_map(|dev| irq::affinity_keys(dev)));
    for key in affinities {
        if !lost.contains(&key) {
            lost.push(key);
        }
    }
    // the rollback goes backwards, so loads a module before those using it, each with its
    // parameters instead of as another's dependency
    lost.extend(users.iter().rev().map(|user| loaded(host, user)));
    if !interfaces.is_empty() {
        lost.push(Key::Network {
            devs: interfaces.clone(),
        });
    }
    for interface in &interfaces {
        let mut unrestorable = ethtool::lost_rules(host, interface);
        unrestorable.extend(lost_devices(host, interface)?);
        if !unrestorable.is_empty() {
            return refuse(format!(
                "unloading {name} loses the {} of {interface}, which ephx couldn't restore",
                unrestorable.join(" and ")
            ));
        }
        lost.extend(ethtool::device_keys(host, interface)?);
    }
    if !interfaces.is_empty() {
        lost.push(Key::Interfaces { devs: interfaces });
    }
    Ok(lost)
}

/// What `interface` loses with its driver beyond its settings: virtual functions, an
/// address someone set, and queueing disciplines someone attached
fn lost_devices(host: &Host, interface: &str) -> Result<Vec<String>> {
    let read = |file: &str| {
        let path = format!("/sys/class/net/{interface}/{file}");
        fs::read_to_string(path).map(|value| value.trim().to_owned())
    };
    let mut lost = vec![];
    if read("device/sriov_numvfs").is_ok_and(|vfs| vfs != "0") {
        lost.push("virtual functions".to_owned());
    }
    // NET_ADDR_SET
    if read("addr_assign_type").is_ok_and(|kind| kind == "3") {
        lost.push("MAC address set by hand".to_owned());
    }
    let qdiscs = host.run("tc", &["-j", "qdisc", "show", "dev", interface])?;
    if key::has_attached_qdisc(&qdiscs) {
        lost.push("queueing disciplines".to_owned());
    }
    Ok(lost)
}
