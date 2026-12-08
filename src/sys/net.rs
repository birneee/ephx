//! Sockets and network interfaces: unix socket peers and the descriptors passed over them,
//! netlink, AF_XDP, and interface names, indexes and addresses

use std::{
    ffi::CStr,
    fs::File,
    io::{self, Read, Write},
    mem::zeroed,
    net::IpAddr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
    ptr,
};

use super::{c_string, check, owned};

const SO_PEERPIDFD: libc::c_int = 77;
const AF_XDP: libc::c_int = 44;

/// The index of interface `name`, if there is one
pub fn interface_index(name: &str) -> Option<u32> {
    let name = c_string(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// The name of the interface of index `index`, if there is one
pub fn interface_name(index: u32) -> Option<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    // SAFETY: if_indextoname wrote a NUL-terminated name
    (!found.is_null()).then(|| {
        unsafe { CStr::from_ptr(found) }
            .to_string_lossy()
            .into_owned()
    })
}

/// The names and addresses of all network interfaces
pub fn interface_addresses() -> io::Result<Vec<(String, IpAddr)>> {
    let mut list = ptr::null_mut();
    check(unsafe { libc::getifaddrs(&mut list) })?;
    let mut result = vec![];
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: getifaddrs returned a valid list
        let ifa = unsafe { &*entry };
        entry = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let address = match unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int {
            libc::AF_INET => {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                IpAddr::from(u32::from_be(sin.sin_addr.s_addr).to_be_bytes())
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                IpAddr::from(sin6.sin6_addr.s6_addr)
            }
            _ => continue,
        };
        result.push((name, address));
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(result)
}

/// The attributes of a netlink message's payload `bytes`, by type
pub fn netlink_attributes(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    const NLA_TYPE_MASK: u16 = 0x3fff;
    let mut attributes = vec![];
    while let Some(&[l0, l1, k0, k1]) = bytes.get(..4) {
        let len = u16::from_ne_bytes([l0, l1]) as usize;
        if len < 4 || len > bytes.len() {
            break;
        }
        attributes.push((u16::from_ne_bytes([k0, k1]) & NLA_TYPE_MASK, &bytes[4..len]));
        bytes = &bytes[len.next_multiple_of(4).min(bytes.len())..];
    }
    attributes
}

/// The id of the generic netlink family `name`, from the kernel's controller; none where the
/// kernel has no such family
pub fn generic_netlink_family(name: &str) -> io::Result<Option<u16>> {
    const GENL_ID_CTRL: u16 = 0x10;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    let name = c_string(name)?;
    let attribute = (CTRL_ATTR_FAMILY_NAME, name.as_bytes_with_nul());
    let replies = match generic_netlink(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, false, &[attribute]) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        replies => replies?,
    };
    let id = replies.iter().find_map(|reply| {
        netlink_attributes(reply)
            .into_iter()
            .find_map(|(kind, value)| match (kind, value) {
                (CTRL_ATTR_FAMILY_ID, &[i0, i1, ..]) => Some(u16::from_ne_bytes([i0, i1])),
                _ => None,
            })
    });
    Ok(id)
}

/// The command `command` of the generic netlink family `family` with `attributes`, or a dump
/// of it: the attributes of each answer, after its headers; the kernel's error as an error
pub fn generic_netlink(
    family: u16,
    command: u8,
    dump: bool,
    attributes: &[(u16, &[u8])],
) -> io::Result<Vec<Vec<u8>>> {
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    let flags = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
    let socket = owned(unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_GENERIC) })?;
    let mut socket = File::from(socket);
    let mut payload = vec![command, 1, 0, 0];
    for (kind, value) in attributes {
        payload.extend(((4 + value.len()) as u16).to_ne_bytes());
        payload.extend(kind.to_ne_bytes());
        payload.extend(*value);
        payload.resize(payload.len().next_multiple_of(4), 0);
    }
    let flags = NLM_F_REQUEST | NLM_F_ACK | if dump { NLM_F_DUMP } else { 0 };
    let mut request = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
    request.extend(family.to_ne_bytes());
    request.extend(flags.to_ne_bytes());
    request.extend([0u8; 8]);
    request.extend(payload);
    socket.write_all(&request)?;
    let mut answers = vec![];
    let mut buffer = vec![0u8; 65536];
    loop {
        let len = socket.read(&mut buffer)?;
        let mut messages = &buffer[..len];
        while messages.len() >= 16 {
            let size = (u32::from_ne_bytes(messages[..4].try_into().unwrap()) as usize)
                .clamp(16, messages.len());
            let message = &messages[..size];
            match u16::from_ne_bytes([message[4], message[5]]) {
                NLMSG_DONE => return Ok(answers),
                NLMSG_ERROR => {
                    let error = message
                        .get(16..20)
                        .map_or(0, |e| i32::from_ne_bytes(e.try_into().unwrap()));
                    return match error {
                        0 => Ok(answers),
                        error => Err(io::Error::from_raw_os_error(-error)),
                    };
                }
                _ => answers.push(message.get(20..).unwrap_or_default().to_vec()),
            }
            messages = &messages[size.next_multiple_of(4).min(messages.len())..];
        }
    }
}

/// A non-blocking rtnetlink socket that receives the events of links: new, changed, renamed
/// and removed ones
pub fn link_events() -> io::Result<OwnedFd> {
    let flags = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    let socket = owned(unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_ROUTE) })?;
    // SAFETY: plain data
    let mut address: libc::sockaddr_nl = unsafe { zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_groups = libc::RTMGRP_LINK as u32;
    check(unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_nl>() as u32,
        )
    })?;
    Ok(socket)
}

/// Reads all that waits on the non-blocking `socket`, which then is no longer readable
pub fn drain(socket: BorrowedFd) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    loop {
        let read = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if read < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock => Ok(()),
                // events were lost, which the caller's refresh covers
                _ if error.raw_os_error() == Some(libc::ENOBUFS) => Ok(()),
                _ => Err(error),
            };
        }
    }
}

/// ethtool's ioctl on interface `dev`: `command`, a struct starting with its `ETHTOOL_*` number,
/// which the kernel may write results into
pub fn ethtool(dev: &str, command: &mut [u8]) -> io::Result<()> {
    let socket =
        owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: plain data
    let mut request: libc::ifreq = unsafe { zeroed() };
    if dev.len() >= request.ifr_name.len() {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    for (to, from) in request.ifr_name.iter_mut().zip(dev.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_data = command.as_mut_ptr().cast();
    let address = (&raw mut request) as libc::c_ulong;
    super::ioctl(socket.as_fd(), libc::SIOCETHTOOL as libc::Ioctl, address).map(drop)
}

pub fn af_xdp_socket() -> io::Result<OwnedFd> {
    owned(unsafe { libc::socket(AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) })
}

/// The value of the socket option `option` of `socket`
fn socket_option<T>(socket: BorrowedFd, option: libc::c_int, mut value: T) -> io::Result<T> {
    let mut len = size_of::<T>() as libc::socklen_t;
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &mut len,
        )
    })?;
    Ok(value)
}

fn set_socket_option(
    socket: BorrowedFd,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let len = size_of::<libc::c_int>() as libc::socklen_t;
    let value = (&raw const value).cast();
    check(unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, option, value, len) })
        .map(drop)
}

/// Lets busy polling on `socket` handle up to `budget` packets per poll, and prefer it over
/// the device's interrupts; both need CAP_NET_ADMIN, and end with the socket
pub fn prefer_busy_poll(socket: BorrowedFd, budget: u16) -> io::Result<()> {
    set_socket_option(socket, libc::SO_PREFER_BUSY_POLL, 1)?;
    set_socket_option(socket, libc::SO_BUSY_POLL_BUDGET, budget.into())
}

/// The cookie of `socket`, which the kernel keeps for it until it is closed
pub fn socket_cookie(socket: BorrowedFd) -> io::Result<u64> {
    socket_option(socket, libc::SO_COOKIE, 0u64)
}

/// The credentials of the peer of a unix socket when it connected
pub fn peer_cred(socket: BorrowedFd) -> io::Result<libc::ucred> {
    // SAFETY: plain data
    socket_option(socket, libc::SO_PEERCRED, unsafe { zeroed() })
}

/// A pidfd of the peer of a unix socket, which can't be confused with a later process of the same
/// pid
pub fn peer_pidfd(socket: BorrowedFd) -> io::Result<OwnedFd> {
    let fd: libc::c_int = socket_option(socket, SO_PEERPIDFD, -1)?;
    owned(fd)
}

/// Sends `message`, with `fd` attached if given
pub fn send_with_fd(socket: BorrowedFd, message: &[u8], fd: Option<BorrowedFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: message.as_ptr() as *mut _,
        iov_len: message.len(),
    };
    // SAFETY: plain data
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u8; 64];
    if let Some(fd) = fd {
        let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as _) } as usize;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `control` has room for one header with one descriptor
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd.as_raw_fd());
        }
    }
    check(unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) }).map(drop)
}

/// Receives a message of up to `buf.len()` bytes and the descriptor attached to it, if any
pub fn recv_with_fd(socket: BorrowedFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u8; 64];
    // SAFETY: plain data
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    let len = check(unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) })?
        as usize;
    let mut fd = None;
    // SAFETY: the kernel filled `control` up to `msg_controllen`
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let raw = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
                fd = Some(OwnedFd::from_raw_fd(raw));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((len, fd))
}
