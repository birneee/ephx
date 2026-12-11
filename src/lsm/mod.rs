//! BPF LSM programs that confine the `CAP_NET_ADMIN` a session's processes get to the netlink
//! requests the policy allows, so that `ip`, `ethtool` and any program
//! change the allowed interfaces without a shim, and without a hook on the path of other
//! sockets. The guardian journals the interfaces' settings before, reads them back after each
//! request the programs report, and restores them when the session ends.

mod btf;
mod elf;
mod interfaces;
mod reports;
mod request;

pub use interfaces::{Interface, Interfaces, Limits};
pub use reports::{Outcome, Reports};
pub use request::Request;

use request::Families;

use std::{
    fs, io,
    os::{
        fd::{AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt},
    },
    path::Path,
};

use btf::Btf;
use interfaces::Allowed;
use reports::Record;

use crate::{
    key::napi,
    sys::{
        self, BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_UPDATE_ELEM, BPF_OBJ_PIN, BPF_PROG_LOAD,
        BPF_RAW_TRACEPOINT_OPEN, bpf,
    },
};

/// The programs, compiled by build.rs from bpf/session.bpf.c
const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/session.bpf.o"));

/// Where the programs' links are pinned, so that they confine the session's processes also
/// after its guardian died, until the next ephx stopped them
pub const PINS: &str = "/sys/fs/bpf/ephx";

pub const CAP_NET_ADMIN: u32 = 12;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_PROG_TYPE_LSM: u32 = 29;
const BPF_TRACE_FENTRY: u32 = 24;
const BPF_TRACE_FEXIT: u32 = 25;
const BPF_LSM_MAC: u32 = 27;
const BPF_PSEUDO_MAP_FD: u8 = 1;
/// Of the AF_XDP sockets a session hands out
const MAX_AF_XDP_SOCKETS: u32 = 4096;
/// Of the NAPIs of the allowed interfaces, one per queue
const MAX_NAPIS: u32 = 4096;
/// Of the reports, far more than a session's requests fill before the guardian reads them
const REPORTS_SIZE: u32 = 1 << 18;

/// Whether ephx was built with the programs, and the kernel runs BPF LSM programs
pub fn available() -> bool {
    !OBJECT.is_empty()
        && fs::read_to_string("/sys/kernel/security/lsm")
            .is_ok_and(|lsms| lsms.trim().split(',').any(|lsm| lsm == "bpf"))
}

/// What the guardian serves of the confined session
pub struct Confined {
    /// The requests of the session's processes
    pub reports: Reports,
    /// The allowed interfaces, which it keeps at their indexes
    pub interfaces: Interfaces,
    /// The AF_XDP sockets the session hands out, which bind only where the policy allows
    pub af_xdp: AfXdp,
}

/// The AF_XDP sockets of the session, by their cookies
pub struct AfXdp(OwnedFd);

impl AfXdp {
    /// Confines `socket`, an AF_XDP socket the session hands out, to the interfaces whose rule
    /// allows `af_xdp`
    pub fn confine(&self, socket: BorrowedFd) -> io::Result<()> {
        update(&self.0, &sys::socket_cookie(socket)?, &1u8)
    }

    pub fn try_clone(&self) -> io::Result<AfXdp> {
        self.0.try_clone().map(AfXdp)
    }
}

/// Loads and attaches the programs for the processes of `cgroup`, of the session of `uid`, and
/// pins them
pub fn confine(cgroup: &Path, uid: u32, interfaces: &[Interface]) -> io::Result<Confined> {
    let btf = Btf::vmlinux()?;
    let maps = Maps::create()?;
    // the NAPIs of the interfaces whose rule allows `napi` as they are now, which the session's
    // journal holds, not those of queues added later; all by their interface, for the reports
    let napis = napi::napis(None);
    let allows_napi = |index| {
        interfaces
            .iter()
            .any(|i| i.index == index && i.netdev.settings.napi)
    };
    for napi in napis.iter().filter(|napi| allows_napi(napi.ifindex)) {
        update(&maps.napis, &napi.id, &1u8)?;
    }
    let families = Families {
        ethtool: sys::generic_netlink_family("ethtool")?,
        netdev: sys::generic_netlink_family("netdev")?,
        napis: napis
            .iter()
            .filter_map(|napi| Some((napi.id, sys::interface_name(napi.ifindex)?)))
            .collect(),
    };
    let config = Config {
        cgroup: fs::metadata(cgroup)?.ino(),
        skb_data: btf.offset("sk_buff", "data")?,
        skb_len: btf.offset("sk_buff", "len")?,
        sk_protocol: btf.offset("sock", "sk_protocol")?,
        ns_level: btf.offset("user_namespace", "level")?,
        cred_euid: btf.offset("cred", "euid")?,
        ethtool_family: families.ethtool.unwrap_or(0) as u32,
        netdev_family: families.netdev.unwrap_or(0) as u32,
        uid,
        host_net: sys::network_namespace("self")?.1 as u32,
        cred_caps: btf.offset("cred", "cap_effective")?,
        cred_user_ns: btf.offset("cred", "user_ns")?,
        sk_net: btf.offset("sock", "__sk_common")? + btf.offset("sock_common", "skc_net")?,
        net_inum: btf.offset("net", "ns")? + btf.offset("ns_common", "inum")?,
        socket_sk: btf.offset("socket", "sk")?,
        sk_cookie: btf.offset("sock", "__sk_common")? + btf.offset("sock_common", "skc_cookie")?,
        task_nsproxy: btf.offset("task_struct", "nsproxy")?,
        nsproxy_net: btf.offset("nsproxy", "net_ns")?,
    };
    update(&maps.config, &0u32, &config)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(PINS)?;
    for program in elf::programs(OBJECT)? {
        let pin_name = program.section.replace('/', "_");
        let link = attach(&btf, &maps, program)?;
        pin(&link, &Path::new(PINS).join(pin_name))?;
    }
    Ok(Confined {
        interfaces: Interfaces::new(maps.devices, maps.names, interfaces)?,
        reports: Reports::new(maps.reports, REPORTS_SIZE as usize, families)?,
        af_xdp: AfXdp(maps.xsks),
    })
}

/// Detaches the programs, once no process of the session is left that has the capability
pub fn release() -> io::Result<()> {
    match fs::remove_dir_all(PINS) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The config map's value, as bpf/session.bpf.c reads it
#[repr(C)]
struct Config {
    cgroup: u64,
    skb_data: u32,
    skb_len: u32,
    sk_protocol: u32,
    ns_level: u32,
    cred_euid: u32,
    ethtool_family: u32,
    netdev_family: u32,
    uid: u32,
    host_net: u32,
    cred_caps: u32,
    cred_user_ns: u32,
    sk_net: u32,
    net_inum: u32,
    socket_sk: u32,
    sk_cookie: u32,
    task_nsproxy: u32,
    nsproxy_net: u32,
}

/// The maps of bpf/session.bpf.c
struct Maps<Fd = OwnedFd> {
    config: Fd,
    devices: Fd,
    names: Fd,
    requests: Fd,
    empty: Fd,
    reports: Fd,
    xsks: Fd,
    napis: Fd,
}

impl<Fd> Maps<Fd> {
    /// The map the programs name `name`
    fn get(&self, name: &str) -> Option<&Fd> {
        match name {
            "config" => Some(&self.config),
            "devices" => Some(&self.devices),
            "names" => Some(&self.names),
            "requests" => Some(&self.requests),
            "empty" => Some(&self.empty),
            "reports" => Some(&self.reports),
            "xsks" => Some(&self.xsks),
            "napis" => Some(&self.napis),
            _ => None,
        }
    }
}

impl Maps {
    fn create() -> io::Result<Maps> {
        let record = size_of::<Record>() as u32;
        Ok(Maps {
            config: map(BPF_MAP_TYPE_ARRAY, 4, size_of::<Config>() as u32, 1)?,
            devices: map(BPF_MAP_TYPE_HASH, 4, size_of::<Allowed>() as u32, 64)?,
            names: map(BPF_MAP_TYPE_HASH, 16, 4, 64)?,
            requests: map(BPF_MAP_TYPE_HASH, 8, record, 4096)?,
            empty: map(BPF_MAP_TYPE_ARRAY, 4, record, 1)?,
            reports: map(BPF_MAP_TYPE_RINGBUF, 0, 0, REPORTS_SIZE)?,
            xsks: map(BPF_MAP_TYPE_HASH, 8, 1, MAX_AF_XDP_SOCKETS)?,
            napis: map(BPF_MAP_TYPE_HASH, 4, 1, MAX_NAPIS)?,
        })
    }
}

/// `name` as the kernel keeps the name of an interface or a program: NUL-padded, at most 15
/// bytes
fn kernel_name(name: &str) -> [u8; 16] {
    let mut padded = [0u8; 16];
    let len = name.len().min(15);
    padded[..len].copy_from_slice(&name.as_bytes()[..len]);
    padded
}

/// The `N` bytes at `offset` of `data`, if it holds them
fn bytes_at<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn map(kind: u32, key_size: u32, value_size: u32, max_entries: u32) -> io::Result<OwnedFd> {
    #[repr(C)]
    #[derive(Default)]
    struct MapCreate {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        rest: [u32; 14],
    }
    let attr = MapCreate {
        map_type: kind,
        key_size,
        value_size,
        max_entries,
        ..Default::default()
    };
    bpf(BPF_MAP_CREATE, &attr).and_then(sys::owned)
}

fn update<K, V>(map: &OwnedFd, key: &K, value: &V) -> io::Result<()> {
    #[repr(C)]
    struct MapUpdate {
        map_fd: u32,
        padding: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let attr = MapUpdate {
        map_fd: map.as_raw_fd() as u32,
        padding: 0,
        key: key as *const K as u64,
        value: value as *const V as u64,
        flags: 0,
    };
    bpf(BPF_MAP_UPDATE_ELEM, &attr).map(drop)
}

fn delete<K>(map: &OwnedFd, key: &K) -> io::Result<()> {
    #[repr(C)]
    struct MapDelete {
        map_fd: u32,
        padding: u32,
        key: u64,
    }
    let attr = MapDelete {
        map_fd: map.as_raw_fd() as u32,
        padding: 0,
        key: key as *const K as u64,
    };
    bpf(BPF_MAP_DELETE_ELEM, &attr).map(drop)
}

/// Loads `program`, with the maps put in place of its symbols, and attaches it to the
/// function its section names: `lsm/HOOK` to the hook, `fentry/FUNCTION` to the function's
/// start, `fexit/FUNCTION` to its end; returns the link
fn attach(btf: &Btf, maps: &Maps, mut program: elf::Program) -> io::Result<OwnedFd> {
    for (offset, map) in &program.maps {
        let instruction = &mut program.instructions[*offset..*offset + 8];
        instruction[1] = (instruction[1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
        let fd = maps
            .get(map)
            .ok_or_else(|| io::Error::other(format!("BPF object: unknown map {map}")))?;
        instruction[4..8].copy_from_slice(&fd.as_raw_fd().to_le_bytes());
    }
    let (kind, attach_type, function) = match program.section.split_once('/') {
        Some(("lsm", hook)) => (BPF_PROG_TYPE_LSM, BPF_LSM_MAC, format!("bpf_lsm_{hook}")),
        Some(("fentry", function)) => {
            (BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, function.to_owned())
        }
        Some(("fexit", function)) => (BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT, function.to_owned()),
        _ => {
            return Err(io::Error::other(format!(
                "BPF object: unknown section {}",
                program.section
            )));
        }
    };
    #[repr(C)]
    #[derive(Default)]
    struct ProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
        prog_btf_fd: u32,
        func_info_rec_size: u32,
        func_info: u64,
        func_info_cnt: u32,
        line_info_rec_size: u32,
        line_info: u64,
        line_info_cnt: u32,
        attach_btf_id: u32,
        attach_prog_fd: u32,
        padding: u32,
    }
    let license = c"Dual MIT/GPL";
    let name = program.section.rsplit('/').next().unwrap_or_default();
    let attr = ProgLoad {
        prog_type: kind,
        insn_cnt: (program.instructions.len() / 8) as u32,
        insns: program.instructions.as_ptr() as u64,
        license: license.as_ptr() as u64,
        prog_name: kernel_name(name),
        expected_attach_type: attach_type,
        attach_btf_id: btf.function(&function)?,
        ..Default::default()
    };
    // without the verifier's log, which only an error needs, and which can outgrow any buffer
    let loaded = bpf(BPF_PROG_LOAD, &attr)
        .and_then(sys::owned)
        .map_err(|e| {
            let mut log = vec![0u8; 1 << 24];
            let logged = ProgLoad {
                log_level: 1,
                log_size: log.len() as u32,
                log_buf: log.as_mut_ptr() as u64,
                ..attr
            };
            let _ = bpf(BPF_PROG_LOAD, &logged);
            let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
            let log = String::from_utf8_lossy(&log[end.saturating_sub(2000)..end]);
            io::Error::new(e.kind(), format!("loading {}: {e}\n{log}", program.section))
        })?;
    #[repr(C)]
    struct RawTracepointOpen {
        name: u64,
        prog_fd: u32,
        padding: u32,
    }
    let open = RawTracepointOpen {
        name: 0,
        prog_fd: loaded.as_raw_fd() as u32,
        padding: 0,
    };
    bpf(BPF_RAW_TRACEPOINT_OPEN, &open).and_then(sys::owned)
}

fn pin(fd: &OwnedFd, path: &Path) -> io::Result<()> {
    #[repr(C)]
    struct ObjPin {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    let path = sys::c_path(path)?;
    let attr = ObjPin {
        pathname: path.as_ptr() as u64,
        bpf_fd: fd.as_raw_fd() as u32,
        file_flags: 0,
    };
    bpf(BPF_OBJ_PIN, &attr).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_has_the_programs_and_only_known_maps() {
        let programs = elf::programs(OBJECT).unwrap();
        let sections: Vec<&str> = programs.iter().map(|p| p.section.as_str()).collect();
        assert_eq!(
            sections,
            [
                "lsm/netlink_send",
                "fentry/netlink_ack",
                "fexit/netlink_sendmsg",
                "lsm/capable",
                "lsm/uring_override_creds",
                "lsm/socket_bind",
                "lsm/bpf"
            ]
        );
        let names = Maps {
            config: (),
            devices: (),
            names: (),
            requests: (),
            empty: (),
            reports: (),
            xsks: (),
            napis: (),
        };
        for program in &programs {
            assert!(program.instructions.len().is_multiple_of(8));
            for (offset, map) in &program.maps {
                assert!(names.get(map).is_some(), "{map}");
                // the first half of a 64-bit immediate load
                assert_eq!(program.instructions[*offset], 0x18);
            }
        }
    }

    #[test]
    fn maps_match_the_programs_structs() {
        assert_eq!(size_of::<Config>(), 80);
        assert_eq!(size_of::<Record>(), 272);
        assert_eq!(size_of::<Allowed>(), 52);
    }
}
