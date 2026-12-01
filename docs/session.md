# What works in a session

The session's `PATH` starts with shims for `sudo`, `sysctl`, `ethtool`, `ip`, `modprobe`,
`insmod`, `rmmod`, and every command the policy grants capabilities. A shim never runs
your command line as root. It takes one of three paths:

1. **A change** is split into single settings. For each one, ephx checks it against the
   policy, reads the old value, journals both, and then makes the change itself as root. It
   writes sysctls and files directly. For ethtool, ip and modules it runs the real tool, with
   arguments ephx builds and an empty environment, one setting at a time
   (`ethtool -G ens1f0 rx 4096`, `modprobe ice`). `sudo sh -c 'echo 1 > /proc/sys/…'`
   therefore never starts a root shell: ephx extracts the value and the path, and writes
   the file.
2. **A read-only command**, from a fixed list of queries, runs the real tool as the user,
   also under `sudo`: it shows what the user could see without ephx, and nothing a tool
   reads or writes as root.
3. **A command with capabilities**, like `perf`, runs as the user, with only the policy's
   ambient capabilities and never as root.

| Command | Supported |
|---|---|
| `sysctl` | `-w`, `k=v`, `-p [FILE]`, `--load=FILE`, `-q`, `-n`, `-e`. Combined flags like `-qp` count as their parts, long options only in full. Files are read with the user's permissions. Reads such as `sysctl -a` and `sysctl -n k` go to the real sysctl. |
| `sudo` | Dispatches to the shims. Accepts `-E -H -n -S -P -A`, `-u root`, `--preserve-env`, and `-v`/`-k` alone. Refuses `-i -s -e -l` and other users. |
| `sudo tee FILE…` | Writes to `/proc/sys/…`, `/sys/…` and `/proc/…`. An interrupt's `smp_affinity` and `smp_affinity_list` are journaled by the interrupt's name, so they are restored even if its driver gives it a new number. |
| `sudo sh -c 'echo V > FILE'` | The same writes, as statements joined by `;` or `&&`; also with `bash` or `dash`. No expansions, pipes or other commands. |
| `ip` | `ip link set [dev] DEV` with `mtu`, `up`/`down`, `txqueuelen`, `promisc` and `allmulticast`, in order. `down` and lowering the MTU are refused where the kernel would drop state it doesn't bring back (see [rollback.md](rollback.md)). Queries such as `ip a`, `ip -br link` and `ip route get` go to the real ip; addresses, routes and everything else are refused. |
| `ethtool` | `-G` rings, `-L` channels, `-C` coalescing, `-K` features, `-A` pause, `--set-fec`, `--set-priv-flags` (`DEV SETTING VALUE…`). The queues' RPS and XPS settings, the interrupts' affinities and the coalescing are restored too. ice's `--show-fec` shows the encodings it supports, so ephx reads its encoding from the FEC modes it advertises; `--set-fec` works only on drivers whose encoding ephx can read back, so far ice; others show only the encodings they support, so it is refused there. Queries such as `-g`, `-k`, `-S` and `-i` go to the real ethtool. |
| `modprobe` | Loads a module with its parameters; `-r` unloads; `-a`, `-q`, `-v`. `-n` and `--show-depends` only show. |
| `insmod FILE [PARAMS]` | For files the policy lists |
| `rmmod MODULE…` | Without `-f`, only modules the session loaded or the policy's `reload` lists. Modules using it, like a driver udev loaded for one of its devices, are unloaded first. |
| commands with capabilities | Commands the policy names, e.g. `perf` with `perfmon`, run as the user with those ambient capabilities |

All writes of one command are checked before any is applied. Anything ephx does not
understand is refused with a message, and the refusal is logged. A tool called by its
absolute path bypasses the shims and fails as it would without ephx.

## BPF hooks and AF_XDP sockets

An experiment can load BPF programs and attach them to hooks, such as XDP on an interface,
and open AF_XDP sockets. Both need capabilities ephx doesn't grant to commands, because a
process could change the system with them without ephx knowing. A session hands out
narrower rights instead, at `/run/ephx/socket`, to processes of the session's user:

- `token`: a BPF token, with which the process may use exactly the BPF commands, program
  types, attach types and map types the policy's `bpf` lists. The process must be in a user
  namespace of its own, `unshare(CLONE_NEWUSER)`.
- `af_xdp`: a new AF_XDP socket, which it binds itself

No token is handed out while the user could write to a bpffs of the host, where a BPF
object could be pinned and outlive the session.

`ephx check` asks for both and shows what the session grants. A program uses the functions
of `ephx::client`, or speaks the protocol itself: it sends the line `token` or `af_xdp` and
receives `ok` with the file descriptor attached, or `error: ` and a reason.

**Cleanup.** What a process attaches with its token lives only as long as a file descriptor
holds it. Asking moves the process into the session, so ephx stops it when the session ends,
and its programs, links, maps and sockets end with it. The process may therefore run outside
the session, for example in a user namespace of a remote-execution tool, where the setuid
`ephx` and capabilities don't work. It also gets the session's `memlock`. A process outside
the session the descriptors were passed on to is killed when the session ends: any process
but root's that holds the AF_XDP socket, the bpffs or a token made from it, and any process
of the session's user that holds a BPF object where unprivileged BPF is off, which only such
a token creates then. Other users' BPF objects, like those of a VM, are left alone.
