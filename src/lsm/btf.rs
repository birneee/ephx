//! The running kernel's BTF, for the ids of the functions BPF programs attach to and the offsets
//! of the struct members they read

use std::{fs, io};

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

/// A type: its kind, name, number of members, and where its members start
struct Type {
    kind: u32,
    name: u32,
    vlen: usize,
    bitfields: bool,
    members: usize,
}

pub struct Btf {
    data: Vec<u8>,
    strings: usize,
    /// by id, from 1
    types: Vec<Type>,
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    super::bytes_at(data, offset).map(u32::from_le_bytes)
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("kernel BTF: {what}"))
}

impl Btf {
    pub fn vmlinux() -> io::Result<Btf> {
        Btf::parse(fs::read("/sys/kernel/btf/vmlinux")?)
    }

    fn parse(data: Vec<u8>) -> io::Result<Btf> {
        let u32_at = |offset| u32_at(&data, offset).ok_or_else(|| invalid("truncated"));
        if data.get(..2) != Some(&[0x9f, 0xeb]) {
            return Err(invalid("bad magic"));
        }
        // magic, version, flags, then the header's length and where types and strings are
        let header = u32_at(4)? as usize;
        let (type_off, type_len) = (u32_at(8)? as usize, u32_at(12)? as usize);
        let strings = header + u32_at(16)? as usize;
        let mut types = vec![];
        let (mut offset, end) = (header + type_off, header + type_off + type_len);
        while offset < end {
            let (name, info) = (u32_at(offset)?, u32_at(offset + 4)?);
            let (kind, vlen) = ((info >> 24) & 0x1f, (info & 0xffff) as usize);
            let members = offset + 12;
            let extra = match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
                _ => 0,
            };
            types.push(Type {
                kind,
                name,
                vlen,
                bitfields: info >> 31 == 1,
                members,
            });
            offset = members + extra;
        }
        Ok(Btf {
            data,
            strings,
            types,
        })
    }

    fn name(&self, offset: u32) -> &[u8] {
        let rest = &self.data[self.strings + offset as usize..];
        &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())]
    }

    fn find(&self, kind: u32, name: &str) -> Option<usize> {
        let index = self
            .types
            .iter()
            .position(|t| t.kind == kind && self.name(t.name) == name.as_bytes())?;
        Some(index + 1)
    }

    /// The id of function `name`
    pub fn function(&self, name: &str) -> io::Result<u32> {
        self.find(KIND_FUNC, name)
            .map(|id| id as u32)
            .ok_or_else(|| invalid(&format!("no function {name}")))
    }

    /// The byte offset of `member` in struct `name`, also inside its anonymous structs and
    /// unions
    pub fn offset(&self, name: &str, member: &str) -> io::Result<u32> {
        let id = self
            .find(KIND_STRUCT, name)
            .ok_or_else(|| invalid(&format!("no struct {name}")))?;
        self.member_offset(id, member)
            .map(|bits| bits / 8)
            .ok_or_else(|| invalid(&format!("no {name}.{member}")))
    }

    /// The bit offset of `member` in the struct or union of id `id`
    fn member_offset(&self, id: usize, member: &str) -> Option<u32> {
        let t = self.types.get(id - 1)?;
        if t.kind != KIND_STRUCT && t.kind != KIND_UNION {
            return None;
        }
        for i in 0..t.vlen {
            let at = t.members + 12 * i;
            let field = |offset| u32_at(&self.data, at + offset);
            let (name, kind, offset) = (field(0)?, field(4)?, field(8)?);
            let offset = if t.bitfields {
                offset & 0xff_ffff
            } else {
                offset
            };
            if self.name(name) == member.as_bytes() {
                return Some(offset);
            }
            if name == 0
                && let Some(inner) = self.member_offset(kind as usize, member)
            {
                return Some(offset + inner);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_hooks_and_members_in_the_running_kernel() {
        // only where the kernel has BTF, and it may be read
        let Ok(btf) = Btf::vmlinux() else {
            return;
        };
        for function in [
            "bpf_lsm_netlink_send",
            "bpf_lsm_capable",
            "netlink_sendmsg",
            "netlink_ack",
            "bpf_lsm_uring_override_creds",
            "bpf_lsm_socket_bind",
            "bpf_lsm_bpf",
        ] {
            assert!(btf.function(function).is_ok(), "{function}");
        }
        for (name, member) in [
            ("sk_buff", "data"),
            ("sk_buff", "len"),
            ("sock", "sk_protocol"),
            ("user_namespace", "level"),
            ("cred", "euid"),
            ("cred", "cap_effective"),
            ("cred", "user_ns"),
            ("sock", "__sk_common"),
            ("sock_common", "skc_net"),
            ("sock_common", "skc_cookie"),
            ("net", "ns"),
            ("ns_common", "inum"),
            ("socket", "sk"),
            ("task_struct", "nsproxy"),
            ("nsproxy", "net_ns"),
        ] {
            assert!(btf.offset(name, member).is_ok(), "{name}.{member}");
        }
        assert!(btf.offset("sk_buff", "nothing").is_err());
    }
}
