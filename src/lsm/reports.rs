//! The reports of the programs' requests, read from their ring buffer and decoded

use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use super::Request;

/// A record's flags in its header: still being written, or given up
const BUSY: u32 = 1 << 31;
const DISCARDED: u32 = 1 << 30;
const HEADER: usize = 8;
// todo: these mirror bpf/session.bpf.c by hand; check them against the object's BTF at build time
/// `REPORT_*` of bpf/session.bpf.c
const REPORT_DONE: u32 = 1;
const REPORT_REFUSED: u32 = 2;
const MAX_REQUEST: usize = 256;

/// `struct record` of bpf/session.bpf.c
#[repr(C)]
pub(super) struct Record {
    outcome: u32,
    len: u32,
    protocol: u16,
    _allowed: u8,
    _padding: u8,
    error: i32,
    message: [u8; MAX_REQUEST],
}

/// What a request of a session's program came to
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// It returned, with the kernel's answer, 0 or an errno
    Done(i32),
    /// The capability it needs was refused
    Refused,
}

impl Record {
    fn read(bytes: &[u8]) -> Option<Record> {
        if bytes.len() < size_of::<Record>() {
            return None;
        }
        // SAFETY: the bytes hold a record, a struct of plain integers
        Some(unsafe { ptr::read_unaligned(bytes.as_ptr().cast()) })
    }

    fn outcome(&self) -> Option<Outcome> {
        match self.outcome {
            REPORT_DONE => Some(Outcome::Done(-self.error)),
            REPORT_REFUSED => Some(Outcome::Refused),
            _ => None,
        }
    }

    /// The netlink message the program sent
    fn message(&self) -> &[u8] {
        &self.message[..(self.len as usize).min(MAX_REQUEST)]
    }
}

/// The ring buffer, mapped: the consumer's page, then the producer's page and the data, twice,
/// so that a record that wraps around is contiguous
pub struct Reports {
    map: OwnedFd,
    consumer: *mut u8,
    producer: *const u8,
    page: usize,
    size: usize,
    /// The id of ethtool's generic netlink family, for decoding its requests
    ethtool_family: Option<u16>,
}

impl Reports {
    pub(super) fn new(
        map: OwnedFd,
        size: usize,
        ethtool_family: Option<u16>,
    ) -> io::Result<Reports> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let fd = map.as_raw_fd();
        let mapped = |len: usize, protection: libc::c_int, offset: usize| {
            let address = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    protection,
                    libc::MAP_SHARED,
                    fd,
                    offset as libc::off_t,
                )
            };
            match address {
                libc::MAP_FAILED => Err(io::Error::last_os_error()),
                address => Ok(address.cast::<u8>()),
            }
        };
        let consumer = mapped(page, libc::PROT_READ | libc::PROT_WRITE, 0)?;
        let producer = match mapped(page + 2 * size, libc::PROT_READ, page) {
            Ok(producer) => producer,
            Err(e) => {
                unsafe { libc::munmap(consumer.cast(), page) };
                return Err(e);
            }
        };
        Ok(Reports {
            map,
            consumer,
            producer,
            page,
            size,
            ethtool_family,
        })
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.map.as_fd()
    }

    /// The requests reported since the last call, decoded, at most `room`; and how many more
    /// there were, which are dropped undecoded
    pub fn take(&mut self, room: usize) -> (Vec<(Outcome, Request)>, usize) {
        // SAFETY: the positions are the first words of their pages, the data follows the
        // producer's page, mapped twice
        let (consumed, produced) = unsafe {
            (
                AtomicU64::from_ptr(self.consumer.cast()),
                AtomicU64::from_ptr(self.producer.cast_mut().cast()),
            )
        };
        let data = unsafe { self.producer.add(self.page) };
        let (mut reports, mut dropped) = (vec![], 0);
        let mut position = consumed.load(Ordering::Acquire);
        while position < produced.load(Ordering::Acquire) {
            let record = unsafe { data.add(position as usize & (self.size - 1)) };
            let header =
                unsafe { AtomicU32::from_ptr(record.cast_mut().cast()) }.load(Ordering::Acquire);
            if header & BUSY != 0 {
                break;
            }
            let len = (header & !(BUSY | DISCARDED)) as usize;
            let bytes = unsafe { std::slice::from_raw_parts(record.add(HEADER), len) };
            if header & DISCARDED == 0
                && let Some(record) = Record::read(bytes)
                && let Some(outcome) = record.outcome()
            {
                if reports.len() < room {
                    let message = record.message();
                    let request = Request::decode(record.protocol, message, self.ethtool_family);
                    reports.push((outcome, request));
                } else {
                    dropped += 1;
                }
            }
            position += (HEADER + len).next_multiple_of(8) as u64;
            consumed.store(position, Ordering::Release);
        }
        (reports, dropped)
    }
}

impl Drop for Reports {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.consumer.cast(), self.page);
            libc::munmap(self.producer.cast_mut().cast(), self.page + 2 * self.size);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_what_the_programs_write() {
        let mut record = vec![0u8; size_of::<Record>()];
        record[0] = 1;
        record[4] = 3;
        record[8..10].copy_from_slice(&16u16.to_ne_bytes());
        record[12..16].copy_from_slice(&(-22i32).to_ne_bytes());
        record[16..19].copy_from_slice(b"abc");
        let parsed = Record::read(&record).unwrap();
        assert_eq!(parsed.outcome(), Some(Outcome::Done(22)));
        assert_eq!(parsed.protocol, 16);
        assert_eq!(parsed.message(), b"abc");
        record[0] = 2;
        assert_eq!(
            Record::read(&record).unwrap().outcome(),
            Some(Outcome::Refused)
        );
        assert!(Record::read(&record[..20]).is_none());
    }
}
