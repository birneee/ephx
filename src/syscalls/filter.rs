//! The seccomp filter that hands the emulated system calls to the guardian

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// Offsets into `struct seccomp_data`; an argument's low half, on little endian
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(index: u32) -> u32 {
    16 + 8 * index
}

/// A step of a filter program, which jumps to labels
enum Step {
    Label(&'static str),
    Load(u32),
    /// Jumps to the first label if the accumulator compared by `BPF_JEQ` or `BPF_JSET` with
    /// the value is true, to the second otherwise
    Jump(u32, u32, &'static str, &'static str),
    Return(u32),
}

/// The label of the next step
const NEXT: &str = "";

use Step::*;

/// Hands the emulated system calls to the listener and allows all others: module loading,
/// opening a file for writing, which may be one below /proc or /sys, and ethtool's ioctl. Only
/// these calls, rare where a benchmark measures, depend on their arguments; every other call is
/// decided by its number, which the kernel caches, so the program never runs for it. Another
/// architecture's calls, like i386's, are allowed: the kernel still refuses the caller what it
/// may not do, interception is a convenience.
pub fn program() -> Vec<libc::sock_filter> {
    let nr = |call: libc::c_long| call as u32;
    let mut steps = vec![
        Load(ARCH),
        Jump(libc::BPF_JEQ, AUDIT_ARCH, NEXT, "allow"),
        Load(NR),
        Jump(libc::BPF_JEQ, nr(libc::SYS_openat), "openat", NEXT),
        Jump(libc::BPF_JEQ, nr(libc::SYS_ioctl), "ioctl", NEXT),
        Jump(libc::BPF_JEQ, nr(libc::SYS_finit_module), "notify", NEXT),
        Jump(libc::BPF_JEQ, nr(libc::SYS_init_module), "notify", NEXT),
        Jump(libc::BPF_JEQ, nr(libc::SYS_delete_module), "notify", NEXT),
    ];
    // musl opens files by these
    #[cfg(target_arch = "x86_64")]
    steps.extend([
        Jump(libc::BPF_JEQ, nr(libc::SYS_open), "open", NEXT),
        Jump(libc::BPF_JEQ, nr(libc::SYS_creat), "notify", NEXT),
    ]);
    steps.extend([
        Return(libc::SECCOMP_RET_ALLOW),
        Label("openat"),
        Load(arg(2)),
        Jump(libc::BPF_JSET, libc::O_ACCMODE as u32, "notify", "allow"),
        Label("ioctl"),
        Load(arg(1)),
        Jump(libc::BPF_JEQ, libc::SIOCETHTOOL as u32, "notify", "allow"),
    ]);
    #[cfg(target_arch = "x86_64")]
    steps.extend([
        Label("open"),
        Load(arg(1)),
        Jump(libc::BPF_JSET, libc::O_ACCMODE as u32, "notify", "allow"),
    ]);
    steps.extend([
        Label("allow"),
        Return(libc::SECCOMP_RET_ALLOW),
        Label("notify"),
        Return(libc::SECCOMP_RET_USER_NOTIF),
    ]);
    assemble(&steps)
}

/// The instructions of `steps`, with their labels resolved to jump offsets
fn assemble(steps: &[Step]) -> Vec<libc::sock_filter> {
    let mut labels = std::collections::HashMap::new();
    let mut position = 0;
    for step in steps {
        match step {
            Label(label) => {
                labels.insert(*label, position);
            }
            _ => position += 1,
        }
    }
    let mut program = vec![];
    for step in steps {
        let next = program.len() + 1;
        let offset = |label: &str| match label {
            NEXT => 0,
            label => u8::try_from(labels[label] - next).expect("a jump of at most 255"),
        };
        let (code, jt, jf, k) = match *step {
            Label(_) => continue,
            Load(offset) => (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, offset),
            Jump(op, k, yes, no) => (libc::BPF_JMP | op | libc::BPF_K, offset(yes), offset(no), k),
            Return(value) => (libc::BPF_RET | libc::BPF_K, 0, 0, value),
        };
        program.push(libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        });
    }
    program
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the program on a system call, as the kernel would
    fn verdict(arch: u32, nr: libc::c_long, args: [u64; 3]) -> u32 {
        let mut data = [0u32; 16];
        data[(ARCH / 4) as usize] = arch;
        data[(NR / 4) as usize] = nr as u32;
        for (i, value) in args.into_iter().enumerate() {
            let low = (arg(i as u32) / 4) as usize;
            data[low] = value as u32;
            data[low + 1] = (value >> 32) as u32;
        }
        let program = program();
        let (mut pc, mut accumulator) = (0, 0);
        loop {
            let instruction = program[pc];
            let code = instruction.code as u32;
            // the class in the low 3 bits, the operation in the high 4
            let condition = match code & 0xf0 {
                _ if code & 0x07 != libc::BPF_JMP => None,
                op if op == libc::BPF_JEQ => Some(accumulator == instruction.k),
                op if op == libc::BPF_JSET => Some(accumulator & instruction.k != 0),
                op => panic!("unknown jump {op:#x}"),
            };
            match condition {
                Some(true) => pc += 1 + instruction.jt as usize,
                Some(false) => pc += 1 + instruction.jf as usize,
                None if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    accumulator = data[(instruction.k / 4) as usize];
                    pc += 1;
                }
                None if code == libc::BPF_RET | libc::BPF_K => return instruction.k,
                None => panic!("unknown instruction {code:#x}"),
            }
        }
    }

    #[test]
    fn hands_over_only_the_emulated_calls() {
        let notify = libc::SECCOMP_RET_USER_NOTIF;
        let allow = libc::SECCOMP_RET_ALLOW;
        let write_only = libc::O_WRONLY as u64 | libc::O_CREAT as u64;
        let cases = [
            (libc::SYS_finit_module, [0, 0, 0], notify),
            (libc::SYS_init_module, [0, 0, 0], notify),
            (libc::SYS_delete_module, [0, 0, 0], notify),
            // ethtool's ioctl, SIOCETHTOOL, alone, not another like FIONREAD
            (libc::SYS_ioctl, [3, 0x8946, 0], notify),
            (libc::SYS_ioctl, [3, 0x541b, 0], allow),
            (libc::SYS_openat, [0, 0, libc::O_RDONLY as u64], allow),
            (libc::SYS_openat, [0, 0, write_only], notify),
            (libc::SYS_openat, [0, 0, libc::O_RDWR as u64], notify),
        ];
        for (nr, args, expected) in cases {
            assert_eq!(verdict(AUDIT_ARCH, nr, args), expected, "{nr} {args:x?}");
        }
        assert_eq!(verdict(0x4000_0003, libc::SYS_finit_module, [0; 3]), allow);
    }

    /// what a benchmark calls while it measures is allowed whatever its arguments, so that the
    /// kernel caches the verdict and never runs the program for it
    #[test]
    fn allows_the_hot_calls_by_their_number() {
        let hot = [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_writev,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_socket,
            libc::SYS_epoll_pwait,
            libc::SYS_futex,
            libc::SYS_io_uring_enter,
        ];
        let arguments = [[0; 3], [3, 0x8946, 1], [1000, 16, 3], [u64::MAX; 3]];
        for nr in hot {
            for args in arguments {
                assert_eq!(
                    verdict(AUDIT_ARCH, nr, args),
                    libc::SECCOMP_RET_ALLOW,
                    "{nr} {args:x?}"
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn hands_over_musl_opens_for_writing() {
        let notify = libc::SECCOMP_RET_USER_NOTIF;
        let allow = libc::SECCOMP_RET_ALLOW;
        assert_eq!(
            verdict(AUDIT_ARCH, libc::SYS_open, [0, libc::O_WRONLY as u64, 0]),
            notify
        );
        assert_eq!(
            verdict(AUDIT_ARCH, libc::SYS_open, [0, libc::O_RDONLY as u64, 0]),
            allow
        );
        assert_eq!(verdict(AUDIT_ARCH, libc::SYS_creat, [0, 0, 0]), notify);
    }
}
