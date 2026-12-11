//! `insmod PATH PARAMS` and `rmmod NAME`, which the guardian runs for a program's
//! `finit_module`, `init_module` (`insmod -`, the image on stdin) and `delete_module`, like
//! those of modprobe, insmod and rmmod, for the modules the policy names

use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use super::{Error, Result, Shim, refuse};
use crate::{
    config, irq,
    key::{self, BUILTIN, Ethtool, Host, Key, LOADED, UNLOADED},
    netdev, sys,
};

/// Where the copies of module files the policy names by hash are loaded from
const MODULE_COPIES: &str = "/run/ephx/modules";

pub fn run(shim: &Shim, tool: &str, args: &[String]) -> Result<i32> {
    let Some((module, params)) = args.split_first() else {
        return refuse(format!("{tool} needs a module"));
    };
    if tool == "rmmod" {
        unload_module(shim, &key::module_name(module))?;
        return Ok(0);
    }
    params.iter().try_for_each(|p| check_parameter(p))?;
    shim.session()?;
    let path = match module.as_str() {
        key::MODULE_ON_STDIN => {
            let image = key::read_module(io::stdin())?;
            allowed_copy(shim, "module.ko", &image, |hash| {
                format!(
                    "the module image of init_module, which has no file the policy could name, is allowed only by its hash {hash} or `modules.load.\"*\"`"
                )
            })?
        }
        module => {
            // resolved as the caller, allowed and a plain file, before root opens it
            let path = sys::with_real_ids(|| fs::canonicalize(module))?;
            let path = path.to_string_lossy().into_owned();
            // a file modprobe loads for a listed module, or one it depends on, is loaded by
            // name
            if let Some(name) = listed_module_at(shim, &path) {
                let mut command = vec!["modprobe".to_owned(), name.clone()];
                command.extend(params.iter().cloned());
                load_module(shim, &name, None, command)?;
                return Ok(0);
            }
            if !sys::with_real_ids(|| fs::metadata(&path))?.is_file() {
                return refuse(format!("{path} is not a file"));
            }
            loadable(shim, &path)?
        }
    };
    let mut command = vec!["insmod".to_owned(), path.clone()];
    command.extend(params.iter().cloned());
    let name = shim.host().module_file_name(&path)?;
    if shim.rules.modules.refuses(&[&name]) {
        return refuse(format!("module {name} is not allowed"));
    }
    load_module(shim, &name, Some(&path), command)?;
    Ok(0)
}

/// The file to load for the file `path`, unless the policy refuses it: itself with
/// `modules.load."*"`, or where the policy names it and root alone can replace it, as then
/// the path tells what is loaded; else, where the policy names the hash of its decompressed
/// contents, a copy of them
fn loadable(shim: &Shim, path: &str) -> Result<String> {
    let modules = &shim.rules.modules;
    if modules.refuses(&[path]) {
        return refuse(format!("module {path} is not allowed"));
    }
    if modules.any() {
        return Ok(path.into());
    }
    let listed = modules.lists(path);
    let replaceable = match listed {
        true => replaceable_through(path)?,
        false => None,
    };
    if listed && replaceable.is_none() {
        return Ok(path.into());
    }
    let module = key::read_module(sys::with_real_ids(|| fs::File::open(path))?)?;
    let name = format!("{}.ko", key::module_name(path));
    allowed_copy(shim, &name, &module, |hash| match replaceable {
        Some(through) => format!(
            "{path} could be replaced by someone but root through {}; the policy's `modules.load` names only files that root alone can replace, or the hash of a module, {hash} here, and `modules.load.\"*\"` allows any",
            through.display()
        ),
        None => format!("module {path} is not allowed, by its file or its hash {hash}"),
    })
}

/// A copy of the decompressed `module`, named `name`, where `modules.load."*"` or the hash of it in
/// `modules.load` allows it, else the refusal `refused` makes of the hash: below
/// `MODULE_COPIES`, in a directory named by the hash, where only root can replace it, so that
/// what is loaded is what was hashed, and which keeps it for the rollback to load again; one
/// that exists has these contents, as only root writes there
fn allowed_copy(
    shim: &Shim,
    name: &str,
    module: &[u8],
    refused: impl FnOnce(&str) -> String,
) -> Result<String> {
    let modules = &shim.rules.modules;
    let hash = config::module_hash(module);
    if modules.refuses(&[&hash]) || !(modules.lists(&hash) || modules.any()) {
        return refuse(refused(&hash));
    }
    let dir = Path::new(MODULE_COPIES).join(hash.replace(':', "-"));
    let copy = dir.join(name);
    if !copy.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        // written whole before it gets its name, so that no load reads a part of it
        let partial = dir.join(format!(".partial-{}", std::process::id()));
        fs::write(&partial, module)?;
        fs::rename(&partial, &copy)?;
    }
    Ok(copy.to_string_lossy().into_owned())
}

/// The module whose file modprobe loads is `path`, of those the policy names and those they
/// depend on, so that loading that file is loading the module by name, like
/// `insmod $(modinfo -n dummy)`, modprobe's dependencies, or a program's finit_module.
/// modinfo runs as root on the policy's names only, never on the caller's file.
fn listed_module_at(shim: &Shim, path: &str) -> Option<String> {
    let host = shim.host();
    // modprobe's files are named after their module
    let named = key::module_name(path);
    let listed = shim
        .rules
        .modules
        .names_and_files()
        .filter(|m| !m.contains('/'));
    let mut names = listed
        .flat_map(|m| {
            let name = key::module_name(m);
            let dependencies = host.module_dependencies(&name).unwrap_or_default();
            std::iter::once(name).chain(dependencies)
        })
        .filter(|name| key::module_name(name) == named);
    names.find(|name| {
        host.run("modinfo", &["-n", name])
            .and_then(|file| fs::canonicalize(file.trim()))
            .is_ok_and(|file| file.to_string_lossy() == path)
    })
}

/// Where someone but root could replace the file `path`, if anywhere: the file and every
/// directory above it must be root's and writable by root alone, or be sticky directories,
/// like `/nix/store`, where nobody may replace root's entries
fn replaceable_through(path: &str) -> io::Result<Option<PathBuf>> {
    for file in Path::new(path).ancestors() {
        let metadata = sys::with_real_ids(|| fs::metadata(file))?;
        let sticky = metadata.is_dir() && metadata.mode() & libc::S_ISVTX != 0;
        if metadata.uid() != 0 || (metadata.mode() & 0o022 != 0 && !sticky) {
            return Ok(Some(file.to_owned()));
        }
    }
    Ok(None)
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

/// Loads `name`, which the policy allows, by `command`
fn load_module(shim: &Shim, name: &str, path: Option<&str>, command: Vec<String>) -> Result<()> {
    if key::module_state(name) != UNLOADED {
        return Ok(());
    }
    // modprobe loads dependencies too, which the rollback unloads after the module
    let dependencies = match path {
        Some(_) => vec![],
        None => shim
            .host()
            .module_dependencies(name)
            .map_err(|e| Error::Failed(e.to_string()))?,
    };
    let observed = dependencies
        .into_iter()
        .map(|dependency| Key::modprobe(&dependency, vec![]))
        .collect();
    let key = Key::Module {
        name: name.into(),
        load: command,
    };
    shim.apply(vec![(key, LOADED.into())], observed)
}

fn unload_module(shim: &Shim, name: &str) -> Result<()> {
    // a module the session loaded is unloaded under the key it was loaded with, so that the
    // rollback, undoing this first, loads it the same way; also one loaded by its hash,
    // which names no module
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
    if loaded_by_session.is_none() {
        shim.rules.allows_module(name).or_else(refuse)?;
    }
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
    let mut host = shim.host();
    let (key, observed) = match loaded_by_session {
        Some(key) => (key, vec![]),
        None => (
            reload_key(&host, name),
            keys_lost_on_unload(shim, &mut host, name, &users)?,
        ),
    };
    shim.apply(vec![(key, UNLOADED.into())], observed)
}

/// The key of the loaded module `name`, which the rollback loads again with the parameters
/// it has now
fn reload_key(host: &Host, name: &str) -> Key {
    Key::modprobe(name, host.module_parameters(name))
}

/// What unloading `name`, loaded before the session, takes along and loading it again
/// doesn't bring back: the modules using it and the configuration of its interfaces. The
/// rollback restores them in reverse order: it waits for the interfaces, writes their settings
/// back, which may take the link down for a moment, waits for the host's network
/// configuration, loads the modules using it, and then pins the interrupts of all of them.
fn keys_lost_on_unload(
    shim: &Shim,
    host: &mut Host,
    name: &str,
    users: &[String],
) -> Result<Vec<Key>> {
    if !shim.rules.modules.allows_unload(name) {
        return refuse(format!(
            "{name} was loaded before the session, and loading it again would lose the configuration of its devices; the policy's `modules.unload` doesn't allow it"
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
    lost.extend(users.iter().rev().map(|user| reload_key(host, user)));
    if !interfaces.is_empty() {
        lost.push(Key::Network {
            devs: interfaces.clone(),
        });
    }
    let changes = shim.session()?.changes;
    for interface in &interfaces {
        let mut unrestorable = netdev::lost_with(host, interface, Ethtool::Channels, &changes);
        unrestorable.extend(lost_devices(host, interface)?);
        if !unrestorable.is_empty() {
            return refuse(format!(
                "unloading {name} loses the {} of {interface}, which ephx couldn't restore",
                unrestorable.join(" and ")
            ));
        }
        lost.extend(netdev::device_keys(host, interface)?);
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
