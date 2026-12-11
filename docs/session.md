# What works in a session

In the session, `sudo` changes nothing: `sudo X` runs `X` as you, with the capabilities the
session gives you. A command the policy grants capabilities, like `perf`, runs as you, with
only the policy's ambient capabilities and never as root. Both hold by any path, like
`/usr/bin/sudo`: ephx replaces them in the session's mount namespace, which nothing outside
the session sees.

Every other tool is the real one, run as you. What it changes goes through the policy and
the journal as the system calls it makes: writes of files below `/proc/sys`, `/sys` and
`/proc`, like `sysctl -w`, `echo 1 > /proc/sys/…` or `| tee FILE`, and module loads and
unloads, like `modprobe`, `insmod` and `rmmod`, see
[below](#programs-that-make-the-system-calls-themselves). The real `ip` and `ethtool`
change the listed interfaces, see [below](#interfaces). The same holds for any program.

| Command | Supported |
|---|---|
| `sysctl` | Its writes to `/proc/sys`, each value checked on its own; reads show what you may read. |
| `sudo` | Runs the command as you, with the capabilities the session gave you. Accepts `-E -H -n -S -P -A`, `-u root`, `--preserve-env`, and `-v`/`-k` alone. Refuses `-i -s -e -l` and other users. |
| `modprobe` | Loads the modules the policy names, with their dependencies, and their parameters (`name=value`); `-r` unloads. Queries such as `-n`, `-c` and `--show-depends` show what you may read. |
| `insmod FILE [PARAMS]` | For files the policy lists that root alone can replace, files whose hash it lists (loaded from a copy only root can replace), the files of the modules it names, and any file with `modules.load."*"` |
| `rmmod MODULE…` | Without `-f`, only modules the session loaded or the policy's `modules.unload` lists. A module others use is refused as without ephx (`rmmod: ERROR: Module … is in use`); unload those first, or use `modprobe -r --remove-holders`. |
| commands with capabilities | Commands the policy names, e.g. `perf` with `perfmon`, run as the user with those ambient capabilities |

Anything ephx does not understand is refused with a message, and the refusal is logged.

## Programs that make the system calls themselves

A tool or program, in C, Rust, Go, Python or the shell, that writes a sysctl or loads a
module makes these system calls. ephx intercepts them with seccomp and runs a shim, as
the user, so they go through the policy and the journal:

| System call | Runs |
|---|---|
| `open`, `openat` or `creat` of a file below `/proc/sys`, `/sys` or `/proc` for writing | a check that the policy allows writing the file; the program gets a file through which each `write` waits for ephx, which checks the value, journals it and writes it as root, like `sysctl -w` or `sudo tee` did. Its reads show the file as you may read it. An interrupt's `smp_affinity` and `smp_affinity_list` are journaled by the interrupt's name, so they are restored even if its driver gives it a new number. Below `/proc/self` and other processes' directories, writes go to the kernel. |
| `finit_module(fd, params, flags)` | `insmod PATH PARAMS`, with the path of the opened file. A file modprobe loads for a module the policy names, or one it depends on, is loaded as `modprobe NAME PARAMS`. Forcing flags, memfds and deleted files fail with `EPERM`. |
| `init_module(image, len, params)`, as kmod makes it for a module compressed in another format than the kernel's | `insmod - PARAMS` with the image; allowed only by its hash or `modules.load."*"`, never by the name inside it |
| `delete_module(name, flags)` | `rmmod NAME`; forced (`O_TRUNC`) fails with `EPERM` |
| `ioctl(fd, SIOCETHTOOL, …)` adding or deleting an ntuple rule, or setting RSS (`ETHTOOL_SRXCLSRLINS`, `_SRXCLSRLDEL`, `_SRSSH`, `_SRXFHINDIR`), as `ethtool -N/-U/-X` makes it | the rule or the RSS settings, checked against the device's `ntuple` or `rss` and journaled; a rule asked for at no location gets the first free one, which the program reads back. The other ethtool commands go to the kernel, see [Interfaces](#interfaces). |

The call succeeds if the shim does, and fails with `EPERM` otherwise; the shim's messages
go to the program's stderr. The history shows the call, like
`write(/proc/sys/net/core/rmem_max, 8388608)`. Calls by root, by another user, and from
another network namespace, where a sysctl means another one, go to the kernel. A file opened this way and passed to
a process outside the session can't be written from there, and none can be after the
session.

## Interfaces

Where the policy's `netdev` names network devices, the session's processes have
`CAP_NET_ADMIN`, which BPF LSM programs confine to these requests on those that aren't
protected, as far as the device's rule allows each (see [policy.md](policy.md)):

- `RTM_NEWLINK` or `RTM_SETLINK` of an existing link setting only its `mtu`, `txqlen`, and
  the up, promisc and allmulti flags, as `ip link set` sends it; down only where that drops
  no addresses, neighbours or routes the kernel doesn't add again, and no MTU below what
  keeps routes' MTUs and the IPv6 configuration (see [rollback.md](rollback.md))
- ethtool's `RINGS_SET`, `CHANNELS_SET`, `COALESCE_SET`, `PAUSE_SET`, `FEATURES_SET`,
  `PRIVFLAGS_SET` and `FEC_SET`, as `ethtool -G/-L/-C/-A/-K/--set-priv-flags/--set-fec`
  sends them. Channels only on interfaces
  without an RSS table or ntuple rules they would lose, features only on those without ntuple
  rules, which turning ntuple off drops; the session's own table and rules don't count, its
  rollback restores them. FEC only on drivers whose encoding
  ephx can read back, so far ice: its `--show-fec` shows the encodings it supports, so ephx
  reads its encoding from the FEC modes it advertises; others show only the encodings they
  support.
- the netdev family's `NAPI_SET` of `defer-hard-irqs`, `gro-flush-timeout` and
  `irq-suspend-timeout`, as `ynl --family netdev --do napi-set` sends it, of a NAPI the
  interface had when the session started; not of a queue added later, whose settings ephx
  didn't journal.

So the real `ip` and `ethtool`, pyroute2 or a program's own netlink change these settings
directly. Queries go to the kernel as without ephx. Everything else the capability would
allow, like addresses, routes, queueing disciplines, new links or `SO_RCVBUFFORCE`, fails
with `EPERM` as without it.

**Settings are changed by netlink, ntuple rules and RSS also by ioctl.** ethtool's older
interface, the `SIOCETHTOOL` ioctl, sets nothing else in a session and fails with `EPERM`,
as without ephx: the kernel reads an ioctl's arguments again after every check, so a
program's second thread could swap in a request ephx never saw. ntuple rules have no netlink
request, and ethtool sets RSS by ioctl too, as 6.19 still does, so ephx emulates those
commands from a copy of their arguments, see
[above](#programs-that-make-the-system-calls-themselves). The rest needs an `ethtool` that
speaks netlink, which it does since 5.6 (2020); older ones, like Ubuntu 20.04's 5.4, and
libraries that still use the ioctl can query but not set.

The settings of these devices are journaled when the session starts and restored
when it ends. After each request, ephx reads the interface's settings back and journals what
changed: the history shows the request, like `RTM_NEWLINK eth2: mtu 9000` or
`ETHTOOL_MSG_RINGS_SET eth2: rx 1024`, with the settings it changed, those it
changed along folded as for the commands, and a refused request with the reason, like
`eth1 is protected` or `the policy's netdev rule for eth2 doesn't allow rings rx 4096`. The queues' RPS and XPS settings, the interrupts' affinities and the
coalescing are restored too.

Nothing of this is on the path of other sockets: the programs run only for netlink sends
and checks of the capability. ephx needs the BPF LSM (`bpf` in
`/sys/kernel/security/lsm`, see [install.md](install.md)); without it, the session's
processes get no capability and can't change interfaces.

## Programs from a Nix store of your own

Tools that run Nix programs on hosts without a Nix daemon, like `nix shell --store DIR` or
nix-run-remote, keep the store below a directory of yours and mount it at `/nix/store` in a
user namespace. A setuid program like ephx loses its rights there, so it runs outside, where
the store isn't. Where `NIX_REMOTE` names such a store, as Nix reads it (`local?root=DIR` or
the path `DIR`), the session shows its store paths at `/nix/store` too, so
`NIX_REMOTE=local?root=DIR ephx -c /nix/store/…/bin/tool` runs the tool. `DIR/nix/store` must
be your own directory. Other stores in `NIX_REMOTE`, like `daemon`, change nothing.

As a host may have no `/nix` to mount the store on, such a session gets a root of its own,
with the host's top-level directories and files bound in and `nix/store` added: your store
below the host's where the host has one, or yours alone. Everything else is the host's, at
the same paths. The host's `/nix/var` and other directories in `/nix` aren't in the session.

Below a store path the host has too, the session would show the files of yours with the same
name, like a library its programs load. So in such a session no other program runs setuid or
with file capabilities, as with `nosuid` mounts: only ephx's `sudo` and the commands with
capabilities work as above. They are a setuid copy of ephx, which run by its own path
(`/run/ephx/programs/ephx`) does nothing else, so root never runs a tool there. Not yet: commands with capabilities from your store, like a
`perf` of nixpkgs.

A module from your store, like `insmod /nix/store/…-driver/driver.ko`, is loaded from where it
is on the host, `DIR/nix/store/…`, as the history shows. As you can replace that file, this
needs its hash in the policy's `modules.load`, or `"*"` there.

## BPF hooks and AF_XDP sockets

An experiment can load BPF programs and attach them to hooks, such as XDP on an interface,
and open AF_XDP sockets. Both need capabilities ephx doesn't grant to commands, because a
process could change the system with them without ephx knowing. A session hands out
narrower rights instead, at `/run/ephx/socket`, to processes of the session's user:

- `token`: a BPF token, with which the process may use exactly the BPF commands, program
  types, attach types and map types the policy's `bpf_token` lists. The process must be in a user
  namespace of its own, `unshare(CLONE_NEWUSER)`. XDP programs attach only to the interfaces
  whose `netdev` rule allows `xdp`.
- `af_xdp`: a new AF_XDP socket, which it binds itself, only to an interface whose `netdev`
  rule allows `af_xdp`. `af_xdp busy_poll_budget=N` (N from 1 to 65535) asks for one that
  prefers busy polling (`SO_PREFER_BUSY_POLL`) and handles up to N packets per poll
  (`SO_BUSY_POLL_BUDGET`), options that need CAP_NET_ADMIN; `SO_BUSY_POLL` the process sets
  itself.

Both only where the BPF LSM confines them, see [Interfaces](#interfaces): with the BPF LSM
and a `netdev` rule. While a session runs, io_uring refuses its user personalities with
`CAP_NET_ADMIN`, which a ring passed out of the session would run requests with.
No token is handed out while the user could write to a bpffs of the host, where a BPF
object could be pinned and outlive the session. A process a debugger traces can't ask: ephx traces it
while it moves it into the session.

`ephx check` asks for both and shows what the session grants. A program uses the functions
of `ephx::client`, or speaks the protocol itself: it sends the line `token` or `af_xdp`, with
its option, and receives `ok` with the file descriptor attached, or `error: ` and a reason.

**Cleanup.** What a process attaches with its token lives only as long as a file descriptor
holds it. Asking moves the process into the session, so ephx stops it when the session ends,
and its programs, links, maps and sockets end with it. The process may therefore run outside
the session, for example in a user namespace of a remote-execution tool, where the setuid
`ephx` and capabilities don't work. It also gets the session's `rlimits.memlock`. A process outside
the session the descriptors were passed on to is killed when the session ends: any process
but root's that holds the AF_XDP socket, the bpffs or a token made from it, and any process
of the session's user that holds a BPF object where unprivileged BPF is off, which only such
a token creates then. Other users' BPF objects, like those of a VM, are left alone.
