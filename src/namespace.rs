//! The session's mount namespace, in which `sudo` and the commands the policy gives
//! capabilities are ephx, by whatever path a program calls them: `sudo` is ephx without its
//! setuid bit, which runs the command as if called without it, and a command with
//! capabilities is ephx setuid, which runs the command, kept below `PROGRAMS`, as the caller
//! with them. Nothing of it reaches the host, and it ends with the session's processes.
//! Where the caller's `NIX_REMOTE` names a chroot store, as of a tool that runs Nix programs
//! without a daemon, the session gets a root of its own that shows its store paths at
//! `/nix/store` too.

use std::{
    ffi::OsStr,
    fs, io,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink},
    },
    path::{Path, PathBuf},
};

use crate::{
    config::{Config, Rules},
    sys::{self, Caller},
};

/// Where the session's programs are, on a tmpfs mounted in the session only
pub const PROGRAMS: &str = "/run/ephx/programs";

/// Where `sudo` may be; those that exist are replaced
const SUDO: [&str; 5] = [
    "/run/wrappers/bin/sudo",
    "/usr/bin/sudo",
    "/usr/local/bin/sudo",
    "/usr/sbin/sudo",
    "/bin/sudo",
];

/// The store directory of Nix, where a chroot store is mounted
const NIX_STORE: &str = "/nix/store";

/// Where the session's own root is built, with a chroot store
const ROOT: &str = "/run/ephx/root";

/// What the session's mount namespace replaces
pub struct Mounts {
    /// The caller's group, the only one that may run the copy of ephx
    gid: u32,
    sudo: Vec<PathBuf>,
    /// The commands with capabilities
    programs: Vec<Held>,
    nix_store: Option<ChrootStore>,
}

/// The caller's chroot store of Nix, `local?root=…` in `NIX_REMOTE`, whose store paths the
/// session sees below the host's at `/nix/store`, as `nix shell` shows them: its root, and its
/// store directory, held open as found by the caller
pub struct ChrootStore {
    pub root: PathBuf,
    directory: Held,
}

/// A path, and the file found there as the caller, held open so that what the session mounts
/// is that file, whatever the caller puts at the path since
struct Held {
    path: PathBuf,
    file: fs::File,
}

impl Held {
    /// The program of a command with capabilities
    fn program(config: &Config, caller: &Caller, command: &str) -> io::Result<Held> {
        let program = Held::resolved(caller, resolve_program(config, caller, command)?)?;
        match program.file.metadata()?.is_file() {
            true => Ok(program),
            false => Err(io::Error::other(format!(
                "{} is no file",
                program.path.display()
            ))),
        }
    }

    /// The file at the canonical `path`, opened as `caller`
    fn resolved(caller: &Caller, path: PathBuf) -> io::Result<Held> {
        let file = caller.with_ids(|| open_path(&path, libc::O_NOFOLLOW))?;
        let program = Held { path, file };
        // a component swapped in since the path was resolved leads elsewhere
        match fs::read_link(sys::proc_path(&program.file))? == program.path {
            true => Ok(program),
            false => Err(io::Error::other(format!(
                "{} changed while it was resolved",
                program.path.display()
            ))),
        }
    }

    /// The file in the calling process's mount namespace, which `file` is not of once the
    /// process entered its own: the one at the path, if it is the same file
    fn in_namespace(&self) -> io::Result<fs::File> {
        let here = open_path(&self.path, libc::O_NOFOLLOW)?;
        match sys::same_file(&here.metadata()?, &self.file.metadata()?) {
            true => Ok(here),
            false => Err(io::Error::other(format!(
                "{} changed since it was resolved",
                self.path.display()
            ))),
        }
    }
}

impl ChrootStore {
    /// The chroot store `nix_remote` names, opened as `caller`; none for another kind of store
    fn open(caller: &Caller, nix_remote: &OsStr) -> io::Result<Option<ChrootStore>> {
        let Some(root) = chroot_store_root(nix_remote).map_err(io::Error::other)? else {
            return Ok(None);
        };
        let store = caller.with_ids(|| fs::canonicalize(root.join("nix/store")))?;
        let directory = Held::resolved(caller, store)?;
        let metadata = directory.file.metadata()?;
        match metadata.is_dir() && metadata.uid() == caller.uid {
            true => Ok(Some(ChrootStore { root, directory })),
            false => Err(io::Error::other(format!(
                "the Nix store of NIX_REMOTE, {}, is no directory of yours",
                directory.path.display()
            ))),
        }
    }

    /// Gives the calling process a root of its own: the host's top-level directories and files,
    /// and at `/nix/store` the store, below the host's where it has one, as there may be no
    /// `/nix` to mount it on. By `pivot_root`, so the guardian sees the paths of the session's
    /// processes as they are on the host. Before, takes away the rights of every setuid and
    /// file-capability program in the session: below a store path the host has too, the
    /// overlay shows the files of the caller's one, like a library such a program would load.
    fn enter_root(&self) -> io::Result<()> {
        let directory = self.directory.in_namespace()?;
        sys::set_nosuid_recursive(Path::new("/"))?;
        let root = Path::new(ROOT);
        let tmpfs = Some(Path::new("ephx"));
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        sys::mount(tmpfs, root, Some("tmpfs"), flags, Some("mode=0755"))?;
        for entry in fs::read_dir("/")? {
            let entry = entry?;
            let (source, target) = (entry.path(), root.join(entry.file_name()));
            let kind = entry.file_type()?;
            if source == Path::new("/nix") {
                continue;
            } else if kind.is_symlink() {
                symlink(fs::read_link(&source)?, &target)?;
            } else if kind.is_dir() {
                fs::create_dir(&target)?;
                let flags = libc::MS_BIND | libc::MS_REC;
                sys::mount(Some(&source), &target, None, flags, None)?;
            } else if kind.is_file() {
                fs::File::create(&target)?;
                sys::mount(Some(&source), &target, None, libc::MS_BIND, None)?;
            }
        }
        let store = root.join(NIX_STORE.trim_start_matches('/'));
        fs::create_dir_all(&store)?;
        let own = sys::proc_path(&directory);
        let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        if Path::new(NIX_STORE).is_dir() {
            let layers = format!("lowerdir={NIX_STORE}:{}", own.display());
            let overlay = Some(Path::new("ephx-nix-store"));
            sys::mount(overlay, &store, Some("overlay"), flags, Some(&layers))?;
        } else {
            sys::mount(Some(&own), &store, None, libc::MS_BIND, None)?;
            let flags = libc::MS_REMOUNT | libc::MS_BIND | flags;
            sys::mount(None, &store, None, flags, None)?;
        }
        sys::pivot_root(root)?;
        // its copy in the new root's /run
        sys::detach(root)
    }
}

/// Where the file at `path` in a session with the chroot store at `store_root` is on the host:
/// at `/nix/store` the session shows the host's files, and the store's where the host has none
pub fn host_path(store_root: &Path, path: &Path) -> PathBuf {
    match path.strip_prefix(NIX_STORE) {
        Ok(rest) if Path::new(NIX_STORE).join(rest).symlink_metadata().is_err() => store_root
            .join(NIX_STORE.trim_start_matches('/'))
            .join(rest),
        _ => path.to_owned(),
    }
}

/// The root of the chroot store that the store URL `nix_remote` names, as Nix reads it:
/// `local?root=DIR` or an absolute path; none for the store at `/`, the daemon's or a remote
/// one. Refuses settings that move the store elsewhere.
fn chroot_store_root(nix_remote: &OsStr) -> Result<Option<PathBuf>, String> {
    let url = nix_remote.to_str().ok_or("NIX_REMOTE is no UTF-8")?;
    let (store, settings) = url.split_once('?').unwrap_or((url, ""));
    let mut root = match store {
        "local" => None,
        path if path.starts_with('/') => Some(path.to_owned()),
        _ => return Ok(None),
    };
    for setting in settings.split('&').filter(|setting| !setting.is_empty()) {
        match setting.split_once('=').unwrap_or((setting, "")) {
            ("root", value) => root = Some(percent_decoded(value)?),
            (moving @ ("store" | "real"), _) => {
                return Err(format!(
                    "NIX_REMOTE sets the store's `{moving}`, which ephx doesn't support"
                ));
            }
            _ => {}
        }
    }
    match root.as_deref() {
        None | Some("" | "/") => Ok(None),
        Some(root) if root.starts_with('/') => Ok(Some(PathBuf::from(root))),
        Some(root) => Err(format!("NIX_REMOTE's root {root} isn't absolute")),
    }
}

fn percent_decoded(text: &str) -> Result<String, String> {
    let invalid = || format!("NIX_REMOTE's {text} is not percent-encoded");
    let mut decoded = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != b'%' {
            decoded.push(byte);
            continue;
        }
        let hex = rest.get(..2).and_then(|hex| std::str::from_utf8(hex).ok());
        decoded.push(
            hex.and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or_else(invalid)?,
        );
        rest = &rest[2..];
    }
    String::from_utf8(decoded).map_err(|_| invalid())
}

impl Mounts {
    /// What the session of `caller`, with `rules` and the caller's `NIX_REMOTE`, replaces; as
    /// root
    pub fn new(
        config: &Config,
        rules: &Rules,
        caller: &Caller,
        nix_remote: Option<&OsStr>,
    ) -> io::Result<Mounts> {
        fs::create_dir_all(PROGRAMS)?;
        let mut sudo: Vec<PathBuf> = SUDO
            .iter()
            .filter_map(|path| fs::canonicalize(path).ok())
            .collect();
        sudo.sort();
        sudo.dedup();
        let mut programs: Vec<Held> = rules
            .capabilities
            .keys()
            .filter_map(|command| Held::program(config, caller, command).ok())
            .collect();
        programs.sort_by(|a, b| a.path.cmp(&b.path));
        programs.dedup_by(|a, b| a.path == b.path);
        let nix_store = match nix_remote {
            Some(store) => ChrootStore::open(caller, store)?,
            None => None,
        };
        if nix_store.is_some() {
            fs::create_dir_all(ROOT)?;
        }
        Ok(Mounts {
            gid: caller.gid,
            sudo,
            programs,
            nix_store,
        })
    }

    pub fn nix_store(&self) -> Option<&ChrootStore> {
        self.nix_store.as_ref()
    }

    /// Moves the calling process into a mount namespace of its own with them; in the
    /// experiment's child, as root
    pub fn enter(&self) -> io::Result<()> {
        sys::unshare_mount_namespace()?;
        // the host's mounts still reach the session, the session's never the host
        let root = Path::new("/");
        sys::mount(None, root, None, libc::MS_REC | libc::MS_SLAVE, None)?;
        if let Some(store) = &self.nix_store {
            store.enter_root()?;
        }
        let dir = Path::new(PROGRAMS);
        let tmpfs = Some(Path::new("ephx"));
        sys::mount(tmpfs, dir, Some("tmpfs"), libc::MS_NODEV, Some("mode=0755"))?;
        // the guardian's own program, also once its file was replaced by a newer one
        let ephx = dir.join("ephx");
        fs::copy("/proc/self/exe", &ephx)?;
        chown(&ephx, Some(0), Some(self.gid))?;
        fs::set_permissions(&ephx, fs::Permissions::from_mode(0o4750))?;
        for sudo in &self.sudo {
            sys::bind_over(&ephx, open_path(sudo, 0)?.as_fd(), sys::MOUNT_NOSUID)?;
        }
        for program in &self.programs {
            // the host's store paths precede the caller's in the session's store, which shows
            // them by other inodes
            let file = match self.nix_store.is_some() && program.path.starts_with(NIX_STORE) {
                true => open_path(&program.path, 0)?,
                false => program.in_namespace()?,
            };
            let kept = kept_path(&program.path);
            fs::File::create(&kept)?;
            sys::mount(
                Some(&sys::proc_path(&file)),
                &kept,
                None,
                libc::MS_BIND,
                None,
            )?;
            sys::bind_over(&ephx, file.as_fd(), 0)?;
        }
        Ok(())
    }
}

/// The file at `path`, opened with `O_PATH` and `flags`: to name it, not to read it
fn open_path(path: &Path, flags: libc::c_int) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | flags)
        .open(path)
}

/// The program `command` of the policy's capabilities names, resolved as `caller`: a path as
/// configured, or a name where the system's tools are, never a program of that name the
/// caller put first in PATH
pub fn resolve_program(config: &Config, caller: &Caller, command: &str) -> io::Result<PathBuf> {
    let program = match command.contains('/') {
        true => PathBuf::from(command),
        false => config.tool(command),
    };
    let (program, metadata) = caller.with_ids(|| {
        let program = fs::canonicalize(&program)?;
        let metadata = fs::metadata(&program)?;
        Ok((program, metadata))
    })?;
    match metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
        true => Ok(program),
        false => Err(io::Error::other(format!(
            "{command} is not an executable at {}",
            program.display()
        ))),
    }
}

/// Whether the running program is the session's setuid copy of ephx, which only replaces
/// programs: root running tools in the session's mount namespace would load what a chroot
/// store added below the host's store paths
pub fn runs_copy() -> bool {
    match (
        fs::metadata("/proc/self/exe"),
        fs::metadata(Path::new(PROGRAMS).join("ephx")),
    ) {
        (Ok(running), Ok(copy)) => sys::same_file(&running, &copy),
        _ => false,
    }
}

/// Where the session keeps `program`, which ephx replaces
pub fn kept_path(program: &Path) -> PathBuf {
    let name = program.to_string_lossy();
    Path::new(PROGRAMS).join(name.replace('%', "%25").replace('/', "%2F"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_programs_under_their_paths() {
        assert_eq!(
            kept_path(Path::new("/nix/store/x-perf/bin/perf")),
            Path::new("/run/ephx/programs/%2Fnix%2Fstore%2Fx-perf%2Fbin%2Fperf")
        );
        assert_ne!(kept_path(Path::new("/a%2Fb")), kept_path(Path::new("/a/b")));
    }

    #[test]
    fn finds_store_paths_on_the_host() {
        let root = Path::new("/home/alice/root");
        let missing = Path::new("/nix/store/0000-missing/x.ko");
        let in_root = Path::new("/home/alice/root/nix/store/0000-missing/x.ko");
        assert_eq!(host_path(root, missing), in_root);
        let elsewhere = Path::new("/home/alice/x.ko");
        assert_eq!(host_path(root, elsewhere), elsewhere);
        // the host's own store paths, where it has some, are its own
        if let Some(Ok(path)) = fs::read_dir(NIX_STORE).ok().and_then(|mut dir| dir.next()) {
            assert_eq!(host_path(root, &path.path()), path.path());
        }
    }

    #[test]
    fn reads_chroot_stores_from_nix_remote() {
        let root = |url: &str| chroot_store_root(OsStr::new(url));
        let at = |path: &str| Ok(Some(PathBuf::from(path)));
        assert_eq!(root("local?root=/home/u/r"), at("/home/u/r"));
        assert_eq!(
            root("local?root=%2Fhome%2Fu%2F%2Elocal%2Fr"),
            at("/home/u/.local/r")
        );
        assert_eq!(root("/home/u/r"), at("/home/u/r"));
        assert_eq!(root("/home/u/r?require-sigs=false"), at("/home/u/r"));
        for other in [
            "",
            "daemon",
            "auto",
            "local",
            "local?root=/",
            "unix:///s",
            "ssh://h",
        ] {
            assert_eq!(root(other), Ok(None), "{other}");
        }
        for refused in [
            "local?root=/r&store=/s",
            "local?real=/r",
            "local?root=r",
            "local?root=%2",
            "local?root=%zz",
        ] {
            assert!(root(refused).is_err(), "{refused}");
        }
    }
}
