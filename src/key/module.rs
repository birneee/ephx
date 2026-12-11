//! Kernel modules: their state, users and interfaces

use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use super::{BUILTIN, Key, LOADED, UNLOADED};

/// The largest module ephx loads, decompressed, far beyond any driver
pub const MAX_MODULE_SIZE: u64 = 256 << 20;
/// `insmod`'s argument for a module image on stdin, as `init_module` passes one
pub const MODULE_ON_STDIN: &str = "-";

/// The module `file` holds, without the compression kmod reads; refused beyond
/// `MAX_MODULE_SIZE`
pub fn read_module(mut file: impl io::Read) -> io::Result<Vec<u8>> {
    let mut contents = Bounded(vec![]);
    io::copy(&mut file, &mut contents)?;
    decompressed(contents.0)
}

/// A module file's `contents` without the compression kmod reads, xz, zstd or gzip, told by
/// its magic number
fn decompressed(contents: Vec<u8>) -> io::Result<Vec<u8>> {
    let invalid = |format: &str, e: &dyn std::fmt::Display| {
        io::Error::new(io::ErrorKind::InvalidData, format!("{format}: {e}"))
    };
    let mut module = Bounded(vec![]);
    match contents.as_slice() {
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => {
            lzma_rs::xz_decompress(&mut &contents[..], &mut module)
                .map_err(|e| invalid("xz", &e))?
        }
        [0x28, 0xb5, 0x2f, 0xfd, ..] => {
            let mut zstd = ruzstd::decoding::StreamingDecoder::new(&contents[..])
                .map_err(|e| invalid("zstd", &e))?;
            io::copy(&mut zstd, &mut module)?;
        }
        [0x1f, 0x8b, ..] => {
            io::copy(
                &mut flate2::read::GzDecoder::new(&contents[..]),
                &mut module,
            )?;
        }
        _ => return Ok(contents),
    }
    Ok(module.0)
}

/// A buffer that refuses to grow beyond `MAX_MODULE_SIZE`, as a small file can decompress to
/// far more
struct Bounded(Vec<u8>);

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if (self.0.len() + bytes.len()) as u64 > MAX_MODULE_SIZE {
            let error = format!("a module larger than {MAX_MODULE_SIZE} bytes");
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, error));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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
    fn reads_modules_in_each_compression() {
        let module = b"\x7fELF module".repeat(100);
        let mut xz = vec![];
        lzma_rs::xz_compress(&mut &module[..], &mut xz).unwrap();
        let zstd = ruzstd::encoding::compress_to_vec(
            &module[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let mut gzip = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
        gzip.write_all(&module).unwrap();
        let gzip = gzip.finish().unwrap();
        for file in [&module, &xz, &zstd, &gzip] {
            assert_eq!(read_module(&file[..]).unwrap(), module);
        }
    }

    #[test]
    fn names_modules() {
        assert_eq!(module_name("/lib/modules/x/ice.ko.xz"), "ice");
        assert_eq!(module_name("mlx5-core"), "mlx5_core");
    }
}
