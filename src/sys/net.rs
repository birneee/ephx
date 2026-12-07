//! Sockets and network interfaces: unix socket peers and the descriptors passed over them,
//! netlink, AF_XDP, and interface names, indexes and addresses

use std::{
    ffi::CStr,
    fs::File,
    io::{self, Read, Write},
    mem::zeroed,
    net::IpAddr,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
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

/// The id of the generic netlink family `name`, from the kernel's controller
pub fn generic_netlink_family(name: &str) -> io::Result<Option<u16>> {
    const GENL_ID_CTRL: u16 = 0x10;
    const NLM_F_REQUEST: u16 = 1;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    let flags = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
    let socket = owned(unsafe { libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_GENERIC) })?;
    let mut socket = File::from(socket);
    let name = c_string(name)?;
    let name = name.as_bytes_with_nul();
    let attribute = 4 + name.len();
    let len = 16 + 4 + attribute.next_multiple_of(4);
    let mut request = Vec::with_capacity(len);
    request.extend((len as u32).to_ne_bytes());
    request.extend(GENL_ID_CTRL.to_ne_bytes());
    request.extend(NLM_F_REQUEST.to_ne_bytes());
    request.extend([0u8; 8]);
    request.extend([CTRL_CMD_GETFAMILY, 1, 0, 0]);
    request.extend((attribute as u16).to_ne_bytes());
    request.extend(CTRL_ATTR_FAMILY_NAME.to_ne_bytes());
    request.extend(name);
    request.resize(len, 0);
    socket.write_all(&request)?;
    let mut reply = vec![0u8; 8192];
    let len = socket.read(&mut reply)?;
    let reply = &reply[..len];
    if reply.len() < 20 || u16::from_ne_bytes([reply[4], reply[5]]) != GENL_ID_CTRL {
        return Ok(None);
    }
    // the attributes after the netlink and generic netlink headers
    let id = netlink_attributes(&reply[20..])
        .into_iter()
        .find_map(|(kind, value)| match (kind, value) {
            (CTRL_ATTR_FAMILY_ID, &[i0, i1, ..]) => Some(u16::from_ne_bytes([i0, i1])),
            _ => None,
        });
    Ok(id)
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
