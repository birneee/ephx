//! Kernel modules: their state, users and interfaces

use std::{fs, path::Path};

use super::{BUILTIN, Key, LOADED, UNLOADED};

/// The module name of a name or path, as the kernel knows it: `ice` for `/x/ice.ko.xz`
pub fn module_name(module: &str) -> String {
    let file = module.rsplit('/').next().unwrap_or(module);
    let name = [".ko.xz", ".ko.zst", ".ko.gz", ".ko"]
        .iter()
        .find_map(|ext| file.strip_suffix(ext))
        .unwrap_or(file);
    name.replace('-', "_")
}

/// `loaded`, `unloaded`, or `builtin` for modules compiled into the kernel
pub fn module_state(name: &str) -> &'static str {
    let dir = Path::new("/sys/module").join(name);
    match fs::read_to_string(dir.join("initstate")) {
        Ok(state) if state.trim() == "live" => LOADED,
        Ok(_) => UNLOADED,
        // builtin modules have a directory, for their parameters, but no initstate
        Err(_) if dir.exists() && !dir.join("refcnt").exists() => BUILTIN,
        Err(_) => UNLOADED,
    }
}

/// Whether the module of `key` is loaded because it uses one of `modules`, like the driver
/// udev loads for a device one of them created
pub fn is_loaded_as_user(key: &Key, modules: &[&str]) -> bool {
    let Key::Module { name, .. } = key else {
        return false;
    };
    module_state(name) == LOADED
        && modules
            .iter()
            .any(|module| module_users(module).contains(name))
}

/// The interfaces `module` drives
pub fn module_interfaces(module: &str) -> Vec<String> {
    let mut interfaces: Vec<String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            fs::read_link(entry.path().join("device/driver/module"))
                .is_ok_and(|link| link.file_name().is_some_and(|name| name == module))
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    interfaces.sort();
    interfaces
}

/// The names of all loaded modules
pub fn loaded_modules() -> Vec<String> {
    let modules = fs::read_to_string("/proc/modules").unwrap_or_default();
    modules
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// The loaded modules `name` uses directly
pub(super) fn modules_used_by(name: &str) -> Vec<String> {
    loaded_modules()
        .into_iter()
        .filter(|module| module_holders(module).iter().any(|holder| holder == name))
        .collect()
}

/// The loaded modules that use `name` or one using it, each after those it uses
pub fn module_users(name: &str) -> Vec<String> {
    let mut users = vec![];
    for holder in module_holders(name) {
        if !users.contains(&holder) {
            users.push(holder.clone());
        }
        for user in module_users(&holder) {
            if !users.contains(&user) {
                users.push(user);
            }
        }
    }
    users
}

/// The loaded modules that use `name` directly
fn module_holders(name: &str) -> Vec<String> {
    let holders = Path::new("/sys/module").join(name).join("holders");
    fs::read_dir(holders)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_modules() {
        assert_eq!(module_name("/lib/modules/x/ice.ko.xz"), "ice");
        assert_eq!(module_name("mlx5-core"), "mlx5_core");
    }
}
