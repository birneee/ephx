# ephx: design

*ephx: ephemeral exec. Experiment with system settings, rolled back when you're done.* (Pronounced "EF-ex"; named in the spirit of `npx`/`uvx`/`pipx`.)

## Context
Several users ssh into the same bench machine. They are in the `ephx` group, not in sudoers.
Some experiments need root-level changes: sysctls, ethtool, kernel-mode perf, and (opt-in) modules or eBPF.
ephx runs an experiment in an environment where its **scripts work unchanged**, including their `sudo …` calls.
- Each change is checked against a policy and recorded in a journal.
- Changes are undone when the experiment ends.
- Processes left behind are stopped.
- Only one experiment may run per machine. A second `ephx` fails immediately and says who holds the machine.

ephx prevents accidents; it is not a security tool.

## CLI
```
ephx                     # bash in the session; leaving it ends the session
ephx -c COMMAND [ARG...] # runs COMMAND with its ARGs inside the session, like `nix develop -c`, without a shell; its end ends the session
ephx status              # who holds the machine, since when, which command, the changes so far
ephx history [-a] [-v] [-n N] # your last N sessions (10), -a: all users, -v: every setting a command changed along
ephx check               # what the running session grants at its socket
```
If the machine is busy, ephx exits with code 75 (`EX_TEMPFAIL`):
`ephx: machine in use by alice since 14:02 (37m12s): ./bench.sh`

## Design
**Guardian** (`src/guardian.rs`). The setuid `ephx` process:
1. Takes the machine lock (`/run/ephx/lock`, an OFD lock without waiting). If that fails, it prints the holder from `session.json` and exits with 75.
2. Garbage-collects a leftover session, if any (see below).
3. Calls `setresuid(0,0,0)` so the user can't signal it, and marks inherited fds close-on-exec. The terminal's SIGINT/SIGQUIT reach the experiment; the guardian blocks them. SIGHUP/SIGTERM are forwarded.
4. Creates the cgroup `<paths.cgroup_root>/<id>` and writes `session.json`: user, uid, guardian pid, boot_id, start time, command, cgroup, empty journal.
5. Forks bash or the command into the cgroup as the user, with the user's environment, `EPHX_SESSION=<id>`, and a mount namespace of its own (see the namespace below).
6. Waits until it exits, then ends the session:
   1. freezes the cgroup, sends `SIGTERM` and `SIGCONT` to every process left, and thaws it
   2. after `session.stop_timeout`, runs `cgroup.kill`
   3. checks every journaled key: if the current value isn't the one the session set last, even if it is the original again, the key is left alone and the session is `failed`
   4. restores the other keys in reverse order
   5. appends to the history, removes `session.json` and the cgroup
   6. exits with the experiment's exit code, or 1 if it was 0 but the session failed

**Files.**
| Path | Mode | Lifetime | Content |
|---|---|---|---|
| `/etc/ephx.toml` | root, 0644 | config (NixOS store) | policy; read on every call |
| `/run/ephx/lock` | root, 0600 | tmpfs, gone on reboot | machine lock, held by the guardian |
| `/run/ephx/session.json` | root, 0600 | tmpfs | **authority for undo**: the session and its journal of `{key, old, new}` |
| `/run/ephx/journal.lock` | root, 0600 | tmpfs | serializes writes to `session.json` and the history (shims and guardian) |
| `/var/log/ephx/history.jsonl` (+ `history.1.jsonl` …) | root, 0600 | persistent | event log for audit and `ephx history` |

A reboot resets the kernel config and empties `/run` at the same moment, so the state can't drift from reality.

The locks are OFD locks (`F_OFD_SETLK`): like `flock`, the kernel releases them when the holder dies, and `F_OFD_GETLK` tests one without taking it, so `status` and the shims can check liveness without racing a starting session.

**Keys** (`src/key/`). Everything ephx changes is a typed key that can be read, written, and rendered as the command that writes it:
`Sysctl{name}`, `File{path}` (below /sys and /proc), `Ethtool{dev, group, setting}` (a group of ethtool settings, named like the kernel's `ETHTOOL_MSG_*_SET`, like `rings`; read back with the matching query, e.g. `ethtool -g` for rings), `Link{dev, setting}` (`mtu`, `txqlen`, `up`, `promisc`, `allmulti`, named like the kernel's `IFLA_*` and `IFF_*`, read back with `ip -j link show` and set with `ip link set`), `Module{name, load}` with the values `loaded`/`unloaded`, `Interfaces{devs}` and `Network{devs}` of a replaced module's interfaces, `IrqAffinity{name}` (`smp_affinity_list` of the interrupt named so in `/sys/kernel/irq/*/actions`, as drivers give their interrupts new numbers when they recreate them, but the same names), `VectorAffinity{dev, vector}` for an interrupt without a name, as its interface is down (found by the MSI vector in the low bits of its `hwirq`; the kernel creates `/proc/irq/N` only once a driver requests the interrupt, so writing it takes the interface up for a moment, and the kernel keeps the affinity when the driver frees the interrupt again).
The history's `applied` and `rollback` commands are these renderings, so what is logged is exactly what runs.

**History events** (`src/history.rs`). One JSON line per event, appended when it happens. A crash mid-session therefore loses nothing.
| Event | Fields |
|---|---|
| `start` | boot_id, pid, cwd, command |
| `change` | `invoked` (argv as the script wrote it), `applied`, `rollback`, `side_effect` if the command changed it along, error if applying failed |
| `refused` | `invoked`, reason |
| `exec` | `invoked`, granted caps, exit code |
| `grant` | the request (`token` or `af_xdp`), pid and name of the process that asked at the socket |
| `stop` | processes left over, whether they had to be killed |
| `changed_outside` | the applied command of a key that held something else before the rollback, and what it held |
| `rollback` | the rollback command, its outcome: `ok`, `already undone` (the old state was back already, or the change never applied), `failed: …` |
| `end` | result `ok`, `failed` or `crashed`, duration, events dropped |

Each record also carries the time, the session id and the user. Read-only passthrough calls are not logged.
`ephx history` groups the events by session, and without `-v` sums up what one command changed along and the rollback. A `start` with no `end`, from another boot, shows as `interrupted (reboot)`.

**Log management.** ephx rotates its own logs, with no logrotate:
- Every write happens under `journal.lock`, so there is one writer and rotation can't race.
- When `history.jsonl` would exceed `log.max_size`, it becomes `history.1.jsonl`, older files move up, and anything beyond `log.keep` is deleted. The total stays at most `max_size × (keep + 1)`.
- `log.max_session_events`: after that many change, refused, exec and rollback events, a session's events are only counted (`events_dropped` in its `end`). Failed rollbacks are always logged. The undo journal is not limited.

**Liveness and cleanup.** "Session alive" means the guardian holds the machine lock; the pid is stored for display only.
- If the guardian died (OOM, `kill -9` by root), the next `ephx` gets the lock, finds `session.json`, stops what is left in its cgroup, rolls back the journal and records `crashed`.
- `ephx status` shows such a session as stale.

**Namespace** (`src/namespace.rs`). The experiment's child enters a mount namespace of its own in `pre_exec`, as root, whose mounts are slaves of the host's: the host's mounts reach the session, the session's never the host, and the namespace ends with the session's processes. In it, a tmpfs at `/run/ephx/programs` holds a copy of the guardian's program, setuid root and executable only by the caller's group (on NixOS, the guardian runs the store's program, which the wrapper execs). Run by its own path, the copy refuses everything but these two roles: in a session with a chroot store, root running a tool there would load the libraries the store adds below the host's store paths. That copy is mounted, read-only, over:
- **`sudo`**, wherever it is of a fixed list of system paths, with `nosuid`: it runs as the caller with the capabilities the experiment has, recognises itself by the name of `/proc/self/exe`, strips sudo's options, gives up whatever a setuid bit gave it (none there, but a hard link named `sudo` to the setuid program would have it), and execs the command, so `sudo X` behaves exactly like `X`, also by an absolute path. `sudo -v`/`-k` succeed without a command. `-i`, `-s`, `-e`, `-l` and `-u` someone other than root are refused. Nothing ever runs as real root.
- **commands with capabilities** (`perf`, or anything the policy names): a name resolves where the system's tools are (`paths.tools`, then the system's bin directories), never through the user's PATH; a path must be listed exactly; both resolved as the caller, to an executable file, which the guardian holds open: in its namespace the child mounts over the path only if it still is that file, by its descriptor (`open_tree`, `move_mount`), so a path the caller swaps meanwhile is never mounted over. The original is first mounted at `/run/ephx/programs/<its path, escaped>`. Run by any path, the setuid copy finds `/proc/self/exe`, the original's path, kept there, checks that the caller is in the session's cgroup with the session's uid and the guardian alive, and runs the kept original as the user with the policy's ambient caps, logging an `exec` event. A wrapper script works too, as the caps are ambient.

Nothing goes through `PATH`, and no file outside the namespace changes.

**Shims** (`src/shim/`). The guardian runs the internal shims (`open`, `tee`, `insmod`, `rmmod`, `netlink`) for the system calls and requests of the session's programs, see below: they check the policy, journal and apply under `journal.lock`. Each refuses to run unless the guardian started it, with the session's secret in `EPHX_GUARDIAN`. Every other tool, like `sysctl`, `modprobe`, `ip` or `ethtool`, is the real one, run as the user.

**Socket** (`src/grants.rs`). Where the policy has `bpf_token` or a device rule with `af_xdp`, the guardian listens on `/run/ephx/socket`, owned by the session's user with mode 0600, while it waits for the experiment, with a line protocol (`src/client.rs` is the experiment's side). For a peer with the session's uid it:
1. moves the peer into the session's cgroup, so it is stopped with the session, by its pid, as the kernel takes no pidfd there: it traces the peer meanwhile (`PTRACE_SEIZE`), so the peer's parent can't reap it and no other process take its pid, and checks by the pidfd that the traced process is the peer; it may have been started outside, as in a user namespace of a remote-execution tool, where setuid and ambient capabilities don't work
2. hands it a bpffs with the policy's delegation options, mounted for its user namespace, or a new AF_XDP socket, whose cookie it puts in the map `xsks`, and raises its memlock limit to the session's. Both only where the BPF programs below confine them to the policy's devices: without the BPF LSM or a netdev rule it hands out neither
3. logs a `grant` event, or `refused`

Only the BPF commands whose objects end with their descriptors can be delegated (`map_create`, `prog_load`, `btf_load`, `link_create`), so stopping the processes is the rollback. Descriptors can be passed on to processes outside the session, which nothing in Linux prevents (`SCM_RIGHTS` is beyond seccomp), so the session notes the device and inode of what it hands out (`Session.granted`). At its end, `grants::sweep` kills every process but root's that holds one of them, and every process of the session's user that holds a BPF object (`anon_inode:bpf*`) where unprivileged BPF is off, which only a token creates then; other users' BPF objects, like a VM's, stay; the kernel then detaches and frees the rest. It kills through pidfds, so a reused pid hits nobody.

**Syscall emulation** (`src/syscalls/`). <a id="syscall-emulation"></a>The experiment's child installs a seccomp filter in `pre_exec`, as root before it drops privileges, so it needs no `no_new_privs` and setuid (the shims) keeps working; everything the experiment starts inherits it. It is installed last but for the ids and the working directory, as the guardian answers only once the child exec'd. The filter (`filter.rs`, assembled from labelled steps) hands `finit_module`, `init_module`, `delete_module`, `openat` (`open`, `creat` on x86_64) with write access and `ioctl` with `SIOCETHTOOL` of the native architecture to a listener (`SECCOMP_RET_USER_NOTIF`) and allows everything else. Only those calls depend on their arguments; every other one is decided by its number, which the kernel caches (since 5.11), so the program never runs for a benchmark's reads, writes, sends and receives. A filter alone still sends every system call through the kernel's slower entry, about 7 ns each on a laptop. The child sends the listener to the guardian over a socketpair, which polls it next to the signals and the socket, and never blocks on it:
1. Calls by root (ephx's shims and the tools they run, which went through the policy), by another user than the session's, or from another network namespace, continue to the kernel (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`), which decides with the caller's privileges. So do opens of files outside `/proc` and `/sys`.
2. Otherwise the guardian copies the arguments (`process_vm_readv`, so also `init_module`'s module image, the file of `finit_module`'s fd by `/proc/PID/fd`, the directory of `openat`'s fd), checks that the notification is still valid, so the pid was still the caller's, and decides on the copy. It never continues because of argument contents for what the policy decides: another thread could change them after the check.
3. It emulates by running a shim as the caller in the session's cgroup: its own program, `/proc/self/exe --shim TOOL`, with the real ids the caller's and the effective root's, as a setuid exec leaves them, stderr the caller's fd 2, `EPHX_INVOKED` describing the call for the history, and the session's secret (`Session::secret`, random, in the root-only session.json) in `EPHX_GUARDIAN`: the `open` shim, which opens as root by the descriptor and name it gets, and `EPHX_INVOKED` work only with it, which a process the experiment starts never has, and can't read from a shim, as a process a setuid exec made shows nobody its environment. It doesn't wait: the shim's pidfd joins the poll set, and its exit answers the call. Waiting could deadlock: a shim holding the journal lock writes a file, whose open waits for the guardian, which would wait for its own shim, which waits for the lock.

**Files** (`files.rs`, `fuse.rs`). A file below `/proc` or `/sys` opened for writing can't be handed to the program writable as root: writes would bypass the value checks and the journal, and some files check the writer's capabilities at write time, like the queues' `rps_cpus` (`capable(CAP_NET_ADMIN)`). Trapping `write` on the descriptor doesn't work either: a shell's redirect `dup2`s it to stdout, whose writes can't all trap. So the guardian serves a FUSE filesystem, created by `fsopen`/`fsmount` and mounted nowhere, so only the guardian and the shims it passes the mount reach it, and gone with the guardian:
1. For the open, the guardian registers the path as the program named it under a name in the filesystem's root and runs the `open` shim, which checks that the policy allows writing the file at all, opens it by that name on the mount it got as fd 3, and sends it back over its stdout. The guardian installs it in the program (`SECCOMP_IOCTL_NOTIF_ADDFD`) as the call's result. The guardian can't open it itself: it would wait for its own answer.
2. Each `write`, through whatever descriptor, is a FUSE request (direct I/O, at most a page). The guardian answers writes of the session's user from inside the session by the `tee` shim, which checks the value, journals and writes it as root, with the bytes written or `EPERM`; others fail, so a descriptor passed outside the session is useless, and with the guardian all are. Reads are served from the file, read as the caller.

**ethtool's ioctl** (`ethtool.rs`, `key::steering`). ntuple rules have no netlink request, and ethtool sets RSS by `SIOCETHTOOL` too (6.19 does), so the guardian copies `ETHTOOL_SRXCLSRLINS`, `_SRXCLSRLDEL`, `_SRSSH` and `_SRXFHINDIR` from the caller's memory and runs the `ethtool` shim with what they set: a rule (`struct ethtool_rx_flow_spec`, in hex) or RSS settings. Emulating on the copy is safe where continuing isn't: the kernel would read the arguments again, after any check. The shim checks the device's `ntuple` or `rss`, picks the first free location for a rule asked for at none, as ethtool does for drivers that can't, refuses a location holding a rule from before the session, and journals and applies the keys: `Key::NtupleRule` by device and location, `absent` before and after the rollback, which deletes it, and RSS as `Key::Ethtool` of the group `rss` per setting, written alone by `ETHTOOL_SRSSH`. An insert prints the location; the guardian writes it into the caller's rule (`process_vm_writev`) before answering, so ethtool shows the rule's ID. Every other ethtool command continues: queries need no privilege, and the kernel refuses the rest, as the BPF programs refuse the capability for ioctls (see [netlink](#netlink)).

**Modules** (`modules.rs`, `shim::module`). kmod makes `finit_module` for a module that is plain or compressed in the kernel's format (`/sys/module/compression`), and decompresses one in another format itself for `init_module`. The guardian maps `finit_module` to `insmod PATH`, and `init_module` to `insmod -` with the image it copied on the shim's stdin, which is a memfd, so filling it never waits. An image has no path, so only `modules.load."*"` or its hash allows it, never its name, which whoever built it chose. A hash covers the decompressed module, so it is the same whatever the format: the shim decompresses a file itself (xz, zstd, gzip), up to 256 MiB, and loads what it hashed from a copy only root can replace in `/run/ephx/modules`.

Interception is a convenience, not a boundary: whatever continues, the kernel still refuses what the caller may not do. Other architectures' calls (i386 compat) are allowed for that reason.

Not emulated:
- `openat2`, whose flags are behind a pointer.

**Interfaces** (`src/lsm/`, `bpf/session.bpf.c`). <a id="netlink"></a>An eBPF program can't grant a privilege: BPF LSM programs can only refuse, after the `capability` LSM, and `fmod_ret` and `bpf_override_return` can only make a call fail. Netlink also can't be emulated without inspecting `sendmsg` and `sendto`, the benchmark's hottest calls: a proxy socket isn't transparent, as iproute2 and libnl drop replies not from netlink port 0, the kernel. So the session's processes get `CAP_NET_ADMIN` as an ambient capability, and BPF LSM programs confine it, attached for the session's cgroup before the experiment starts, and pinned below `/sys/fs/bpf/ephx`, so that they outlive a guardian that dies, until the next ephx stopped the processes:
1. `lsm/netlink_send` runs for each netlink message a session process sends, copies it into the thread's own entry of the map `requests`, inserted from the zeros of the map `empty`, and parses it there: a program may be preempted, so a buffer per CPU could be overwritten by another thread in between. Only a request on a socket of the host's network namespace is allowed, where the devices are known by their indexes and names. An allowed request is a `RTM_NEWLINK`/`RTM_SETLINK` of a device in the map `devices` with only mtu, txqlen and the up, promisc and allmulti flags, or an ethtool `*_SET` of rings, channels, coalescing, pause, features, private flags or FEC, by index or name in its header, with only the attributes of its settings; each as far as the device's `struct device` allows: a flag per kind of setting, and ranges for the mtu, the txqlen and each ring. The guardian fills it in from the policy's `netdev` rule (`lsm::interfaces::Allowed::of`), within what the device can change without losing what ephx couldn't restore (`lsm::Limits`): a link may go down only where that drops no addresses, neighbours or routes the kernel doesn't add again, and get no MTU below what keeps routes' MTUs and the IPv6 configuration, which the guardian computes at the session's start (`netdev::limits`), as the session's user can't add addresses or routes; channels need a device without an RSS table or ntuple rules, features one without ntuple rules, which turning ntuple off drops, FEC a driver whose encoding ephx can read back; the session's own rules and table don't count, the rollback restores them, and the check for changes from outside accepts them back at their start when a driver drops or resets them with its queues. A netdev `NAPI_SET` of `defer-hard-irqs`, `gro-flush-timeout` and `irq-suspend-timeout` is allowed for a NAPI in the map `napis`, where the guardian puts the NAPIs of the devices whose rule allows `napi` at the session's start, whose settings it journals (`key::napi`, by `napi-get`): a NAPI is named by its id alone, which since 6.13 a queue keeps when the driver recreates its queues; a queue added later has a NAPI the journal doesn't hold. A NAPI gone with its driver reads as what a new one gets, the device's `napi_defer_hard_irqs` and `gro_flush_timeout`. Not `threaded`: pinning the kernel thread it starts can't be journaled.
2. `lsm/capable` refuses `CAP_NET_ADMIN` in the initial user namespace to the session's processes but root's (the shims) unless the thread's request is allowed, and reports the first refusal of a request. The kernel processes the request synchronously in the same `sendmsg`, where it checks the capability, and every capability check goes through this hook. In a user namespace of its own, as for a BPF token, a process has every capability anyway.
3. `fentry/netlink_ack` notes the kernel's answer; `fexit/netlink_sendmsg` reports an allowed request with it to a ring buffer (map `reports`), and drops the thread's request.
4. `lsm/uring_override_creds` refuses io_uring a personality with the credentials of the session's user and `CAP_NET_ADMIN` in the initial user namespace: io_uring runs a request with them also for a process outside the session's cgroup, which the ring was passed to, where `capable` doesn't look. While a session runs, no process of its user uses such a personality, inside the session or out.
5. `lsm/socket_bind` lets an AF_XDP socket the session handed out, known by its cookie, bind only to a device whose `struct device` allows `af_xdp`, also where the socket was passed to a process outside the session.
6. `lsm/bpf` lets the session's user attach, with `BPF_LINK_CREATE` or `BPF_PROG_ATTACH`, in the host's network namespace, only XDP programs, and only to devices that allow `xdp`; tcx and netkit attachments to devices are refused. A token is the only way the user loads such programs, but a token passed on works outside the session, so this goes by the user, not the cgroup.

Netlink alone: the kernel copies a netlink message before the hook sees it, so what is checked is what is processed. An ioctl's arguments it reads from the program's memory again after every hook, in functions no program attaches to reliably, so a second thread could swap in another device or command once the check passed. ethtool's `SIOCETHTOOL` therefore sets nothing in a session by itself: no thread is marked for it, and the capability is refused; ntuple rules and RSS it sets through the emulation above.

The guardian keeps the allowed interfaces in the maps at their current indexes: it follows rtnetlink's link events on a socket of its own, outside the session's cgroup, and moves an interface that got another index, as from a module the session replaced or a rename by udev, by its name (`lsm::Interfaces`).

The programs read kernel structs by offsets the loader takes from the running kernel's BTF and passes in a map, so one object fits every kernel without CO-RE; the loader (`elf.rs`, `btf.rs`, `mod.rs`) creates the maps, puts their descriptors in the instructions, loads, attaches and pins, with `libc` alone. The programs run only for netlink sends, netlink acknowledgements, capability checks, io_uring personalities, binds and BPF commands, none of which a socket's data path makes, so they cost other sockets nothing; a bind or BPF command that isn't an AF_XDP bind or an attachment returns after one comparison.

The programs can't journal before a request is applied, so the guardian journals all settings of the allowed interfaces as pending when the session starts (`netdev::interface_keys`), and the rollback restores what differs. A pending setting the session left alone isn't logged at its rollback, and `ephx status` doesn't show pending settings. The guardian polls the ring buffer next to the seccomp listener and runs the `netlink` shim for each report, one at a time, in order, without waiting for it: decoded (`lsm::request`), the request is the history's call, like `RTM_NEWLINK eth2: mtu 9000`; the shim reads the interface's settings back and journals those that differ from the journal, the ones the request asked for as changes, the others as changed along, but those a request reported after it asked for, which its own run journals. A setting a later request changed before the read-back shows as changed along with the earlier one; a request that changed nothing is logged as such. A refused request is logged with the reason the policy gives. When the experiment exits, the guardian journals the remaining reports before it rolls back. Without BPF LSM, the experiment gets no capability.

**Replacing a module** (`shim/module.rs`). Unloading a module loaded before the session is refused, unless the policy's `modules.unload` lists it. Then the unload journals, as side effects, the modules using it, its interfaces' ethtool, link and queue settings and interrupt affinities, and two keys that are restored by waiting: `Interfaces` (the interfaces exist under their names) and `Network` (their carrier, addresses, routes and stacked devices, which the host's network configuration must bring back). The rollback loads the module, waits for the interfaces, writes the settings, waits for the network, then pins the interrupts, which drivers request once the interface is up; a timeout fails the session.

**Values.** Exact values only: one session at a time means no conflicting requests. Setting a key to its current value journals nothing. The undo runs LIFO through repeated changes of a key.

**Safety rules** (`src/protect.rs` and `Shim::check_*`).
- Protected interfaces: the default routes' interfaces (IPv4 and IPv6), the interfaces with established connections to sshd's port 22 (from `/proc/net/tcp*`, also another port `$SSH_CONNECTION` names, which can add to them but not hide them), plus `protected_netdevs` in the config. ephx refuses ethtool and `ip link set` calls on them, their `net.ipv{4,6}.{conf,neigh}.<if>.*` sysctls, files below `…/net/<if>/`, and unloading their driver module.
- Changes with side effects ephx can't restore are refused: forwarding, `disable_ipv6`, cpu online, governors, `ip link set down` on links with addresses or routes, `ethtool -L` with an RSS table or ntuple rules from before the session, and unloading modules loaded before the session that the policy's `modules.unload` doesn't list.
- Sysctls, files, network devices, modules and capabilities must be allowed by the merged rules.

## Policy: `/etc/ephx.toml` (generated by the NixOS module, or written from `policy.toml` on the first run)
```toml
version = 2
protected_netdevs = ["eno1"]
session = { stop_timeout = "10s", log = { max_size = "10M", keep = 5, max_session_events = 10000 } }
# paths = { tools = { ethtool = "/nix/store/…/bin/ethtool", … } } are set by the NixOS module;
# paths.cgroup_root defaults to "/sys/fs/cgroup/ephx"

[groups.ephx]                            # the members of the group ephx
sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.core.wmem_max" = [4096, 268435456] }
sysfs = { "/sys/class/net/ens1f0/queues/rx-*/rps_cpus" = true }   # `*` matches within one component
capabilities = { perf = ["perfmon"] }

[groups.ephx.netdev."ens1f*".settings]   # network devices, by name or pattern
link = { mtu = [1280, 9000], txqlen = true, up = true, promisc = true, allmulti = true }
rings = { rx = [64, 8192], tx = [64, 8192] }
channels = true
coalesce = true

[groups.ephx-drivers]                    # opt-in: effectively root
modules = { load = { ice = true, "/opt/drivers/ice.ko" = true }, unload = { ice = true } }   # names, or files
capabilities = { "/home/alice/xdp-bench" = ["net_raw"] }   # only perfmon and net_raw, see CONTRIBUTING.md
rlimits = { memlock = "1G" }             # RLIMIT_MEMLOCK of the session's processes

[users.bob]
sysctl = { "net.core.rmem_max" = false } # takes back what groups.ephx allows
```
Every rule maps a name or pattern to `true`, `false` or a limit: for sysctls a range (applied to every number of a value like `4096 131072 6291456`) or a list of values. Rules merge the user's groups in name order, then the user; a later entry replaces an earlier one with the same key, and the matching pattern with the fewest `*` decides.

## Layout
One crate with its own flake, a static (musl) build, and dependencies kept small (`libc`, `serde`, `serde_json`, `toml`).
- `src/main.rs`: CLI, `--shim TOOL` dispatches to the internal shims, `/proc/self/exe` to `sudo` and the commands with capabilities
- `src/guardian.rs`: lock, gc, cgroup, spawn, stop, rollback
- `src/state.rs`: `/run/ephx`, the locks, the cgroup check
- `src/journal.rs`: `session.json` and the rollback
- `src/key/`: typed keys, read, write and rendered as commands; parsing of ethtool, ip and tc output, kernel modules
- `src/history.rs`: events, appending, rotation, grouping by session
- `src/config.rs`: the TOML, merging rules
- `src/report.rs`: `status` and `history`
- `src/protect.rs`: protected interfaces
- `src/grants.rs`: the session's socket for BPF tokens and AF_XDP sockets
- `src/client.rs`: how an experiment asks there, also behind `ephx check`
- `src/syscalls/`: the seccomp filter and listener, the emulation of system calls by the shims, and the FUSE filesystem programs write files below /proc and /sys through
- `src/lsm/`, `bpf/session.bpf.c`: the BPF LSM programs that confine the session's `CAP_NET_ADMIN` to the allowed netlink requests, their loader, and the decoding of their reports
- `src/namespace.rs`: the session's mount namespace, which replaces `sudo` and the commands with capabilities by ephx
- `src/shim/{sudo,write,module,netlink,caps}.rs`: one handler per tool
- `src/netdev.rs`: which settings of an interface ephx journals, and what changing them loses
- `src/sys/`: the system calls std lacks, by topic: bpf(2) (`bpf`), ids and capabilities (`ids`), mounts and namespaces (`mount`), sockets, netlink and interfaces (`net`), pidfds and other processes (`process`), signals (`signals`); file locks, descriptors, typed `prctl`/`ioctl`, waiting (`WaitSet`) and time in `mod.rs`
- `nixos.nix`: `programs.ephx` with `security.wrappers.ephx` (setuid root, executable by everyone, whom the policy alone allows; the group `ephx`), `/etc/ephx.toml`, `/var/log/ephx`
- `install.sh`, `uninstall.sh`: for hosts without NixOS
- `test.nix`: the NixOS VM test

Future work, recorded as todo comments where the code will change:
- a queue instead of failing immediately
- `min_tasktime`: after it, another user may end the task with `SIGTERM`, then kill after a timeout
- parallel sessions with `eq|min|max` constraints
- eBPF detection of changes from outside, while they happen

## Verification
- `cargo test`: the seccomp filter's verdicts and that it decides hot calls by their number, the BPF object's programs and maps, the decoding of their reports and the ring buffer's records, hooks and struct members in the running kernel's BTF, policy parsing and merging, value ranges, file patterns, sysctl names, rendering keys as commands, ethtool output parsing, LIFO rollback, the check for outside changes, the event limit, log rotation, results of sessions without an end, sudo parsing, which paths a program's writes are emulated for, the FUSE structs' sizes, default routes.
- `nix build .#checks.x86_64-linux.vm`, on the default kernel, and `vm-lts-6_6` and `vm-latest` on Linux 6.6 LTS, where tokens are refused, and the newest; with a second VM, `client`, for nix-run-remote; users alice, bob (in `ephx`) and eve (not):
  - an unchanged script using `sudo -v`, `sudo sysctl -w`, `sysctl -w`, `| sudo tee /proc/sys/…`, `sudo sh -c 'echo … > /proc/sys/…'`, `sudo perf stat -a` and a background `sleep`: all values restored, the `sleep` gone, the history shows the commands
  - eve, with no rules, is refused before anything runs; carol, in no group but with a `[users.carol]` section, starts a session
  - bob's `ephx` fails with 75 and names alice
  - root `kill -9` of the guardian: the next `ephx` restores, kills the leftovers, records `crashed`
  - a root `sysctl -w` during the session: `failed`, the key is kept
  - keys outside the policy, the protected interface, `sudo sh -c "cat …"` and `sudo -i` are refused and logged
  - `tests/syscalls.c` making `finit_module`, `delete_module`, writes to a sysctl and to `rps_cpus` itself, also from a thread that isn't the process's first, and a plain shell redirect: the same change, history rollback and final state as the commands; a module or a sysctl outside the policy, or a value outside its range, fails with `EPERM`; RSS set by `ethtool -X` over the ioctl on a hot-plugged virtio-net device, rolled back, and deleting an ntuple rule the session didn't add refused (no device of the VM has ntuple rules, which the hardware check covers); a NAPI's `gro-flush-timeout` set by `napi-set`, journaled and rolled back, and refused on a protected interface (Linux 6.13 and newer)
  - the session's `CAP_NET_ADMIN` refused with `EPERM` for a protected interface, one the policy doesn't list, addresses, routes, renames, new links, qdiscs, an allowed request with an address in it, FEC, and `SO_RCVBUFFORCE`; the programs gone after the session
  - a script calling `sysctl -w` in a loop: the log stays within `max_size × (keep + 1)`, events are dropped, the undo is still correct
  - a reboot during a session: `interrupted (reboot)`, and the machine is free
