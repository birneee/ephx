# The policy: `/etc/ephx.toml`

On its first run ephx writes [the default policy](../policy.toml) there if there is none:
the group `ephx` may set socket buffer limits and `kernel.perf_event_paranoid`, and run
`perf` with `CAP_PERFMON`. On NixOS the module writes the file from `programs.ephx.settings`
instead. Unknown keys are refused, so a typo can't silently allow nothing. Keys are named as
Linux names what they allow, not after the tools that change it: a setting is allowed
however a program reaches it, by a command, a system call or netlink. A fuller
example:

```toml
version = 1
stop_timeout = "10s"
protected_netdevs = ["eno1"]
log = { max_size = "10M", keep = 5, max_session_events = 10000 }

[groups.ephx]                  # the members of the group ephx
sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.ipv4.tcp_rmem" = [4096, 268435456] }
sysfs = ["/sys/class/net/ens1f*/queues/rx-*/rps_cpus"]
procfs = ["/proc/irq/*/smp_affinity_list"]
capabilities = { perf = ["perfmon"] }

[groups.ephx.netdev."ens1f*"]  # network devices, by name or pattern
link = { mtu = [1280, 9000], txqlen = true, up = true, promisc = true, allmulti = true }
rings = { rx = [64, 8192], tx = [64, 8192] }
channels = true
coalesce = true
pause = true
features = true

[groups.ephx-drivers]          # opt-in, effectively root
modules = { load = ["ice", "/opt/drivers/ice.ko", "sha256:<hex of sha256sum quic.ko>"], unload = ["ice"], any = true }
capabilities = { "/home/alice/xdp-bench" = ["net_raw"] }
rlimits = { memlock = "1G" }
bpf_token = { cmds = ["map_create", "prog_load", "link_create"], maps = ["xskmap"], progs = ["xdp"], attachs = ["xdp"] }

[groups.ephx-drivers.netdev."ens1f*"]
af_xdp = true                  # AF_XDP sockets may bind here
xdp = true                     # XDP programs may attach here

[users.bob]
sysctl = { "net.core.rmem_max" = false }
```

## Global

- **`version`:** the policy's format, required. ephx refuses a policy of another version, or
  one without, rather than read it as something it doesn't mean; a new format is described
  here, and an older policy must be rewritten for it. This ephx reads version 1.
- **`stop_timeout`:** how long processes left at the session's end get after `SIGTERM`
  before `SIGKILL`; default `10s`. Durations take `ms`, `s`, `m` or `min`, and `h`.
- **`protected_netdevs`:** network devices nobody may change, in addition to those of the
  default routes and of ssh connections, see [rollback.md](rollback.md).
- **`log`:** the history in `/var/log/ephx`: `max_size` of a file before it is rotated
  (default `10M`; sizes take `K`, `M` and `G`, or plain bytes), `keep` rotated files (5),
  and `max_session_events` logged per session (10000), beyond which a runaway script's
  events are only counted.
- **Paths**, set by the NixOS module and rarely needed elsewhere: `cgroup_root` (default
  `/sys/fs/cgroup/ephx`, which must lie below `/sys/fs/cgroup`) and `tools`, the absolute
  paths of the real `sysctl`, `ethtool`, `ip`, `tc`, `modprobe`, `insmod`, `rmmod`, `modinfo`
  and of programs with `capabilities`, which ephx otherwise looks up in
  `/run/current-system/sw/bin`, `/usr/sbin`, `/sbin`, `/usr/bin` and `/bin`.

## Rules, per group and user

Rules come from the user's groups in name order, then the user's own. Only users with a
`[users.<name>]` section, or in a group with a `[groups.<name>]` section, even an empty one,
and root may run ephx; ephx refuses everyone else first, with `ephx: USER has no rules in
/etc/ephx.toml`. `[groups.ephx]` applies to the members of the group `ephx`, which
install.sh and the NixOS module create. Lists are joined, and later entries override earlier
ones with the same key, like a sysctl's name or a network device's pattern. Nothing is
allowed unless a rule allows it.

Numbers take a range, `[min, max]` inclusive, `true` for any value, or `false` for none.

- **`sysctl`:** below `/proc/sys`, by name like `net.core.rmem_max`, which map to
  `[min, max]` (applied to every number of a value like `4096 131072 6291456`), a list of
  allowed values, `true` for any value, or `false` to take back what an earlier rule
  allowed. `*` matches one component of a name; of several matching patterns the one with
  the fewest `*` decides.
- **`sysfs`**, **`procfs`:** writable files below `/sys`, and below `/proc` but `/proc/sys`,
  whose files are sysctls. `*` matches within one path component. A path whose symlinks
  lead outside `/sys` and `/proc` is refused.
- **`netdev`:** network devices by name, or a pattern in which `*` matches anything; of
  several matching patterns the one with the fewest `*` decides, as a whole. What may
  change of a device, named like the kernel's link attributes and flags and ethtool's
  netlink messages, each for the netlink requests of any program (ethtool's older ioctl
  sets only ntuple rules and RSS, see [session.md](session.md#interfaces)):
  - `link`: `mtu` and `txqlen`, numbers, and the flags `up`, `promisc` and `allmulti`,
    `true` or `false`. Going down and lowering the MTU are refused where the kernel would
    drop state it doesn't bring back, whatever the policy allows, see
    [rollback.md](rollback.md).
  - `rings`: the sizes `rx`, `rx_mini`, `rx_jumbo` and `tx`, numbers.
  - `channels`, `coalesce`, `pause`, `features`, `privflags` and `fec`: `true` or
    `false`. Channels only on devices without an RSS table or ntuple rules, which recreating
    the queues would lose; features only on devices without ntuple rules, which turning
    ntuple off drops on drivers like ice, ixgbe and mlx5; FEC only on drivers whose encoding
    ephx can read back, so far ice.
  - `af_xdp`: whether the AF_XDP sockets the session's socket hands out may bind to the
    device, and `xdp`: whether XDP programs the session's user loads with its BPF token may
    attach to it; `true` or `false`. The session hands out AF_XDP sockets where a rule
    allows `af_xdp`, also preferring busy polling with any budget, options that need
    CAP_NET_ADMIN and end with the socket.
  - `ntuple`: whether ntuple rules (`ethtool -N`/`-U`) may be added, not at the location of
    one from before the session; the session deletes only its own, and the rollback deletes
    them all. Channels and features may change while the only rules are the session's.
  - `rss`: whether the RSS indirection table, hash key, function and input transformation
    (`ethtool -X`) of the device's own context may change, if the table was the default at
    the session's start; the rollback restores the default table and the rest.
  - `napi`: whether the settings of the NAPIs the device has at the session's start
    (netlink `napi-set`: `defer-hard-irqs`, `gro-flush-timeout`, `irq-suspend-timeout`)
    may change, Linux 6.13 and newer; the rollback writes back what they were.

  These take no limits on their values: a rule names devices that aren't protected, where
  taking the link down or replacing the driver is already allowed, and each change is rolled
  back.
- **`modules`:** kernel modules. `load` names those that may be loaded, and unloaded again,
  in three ways:
  - by name, for `modprobe`; the modules a listed one depends on may be loaded with it
  - by file, for `insmod`, if root alone can replace it: it and every directory above it
    are root's and writable by nobody else, or sticky like `/nix/store`. Otherwise the path
    wouldn't tell what is loaded.
  - by the hash of the decompressed module, `sha256:` and the hex of `sha256sum x.ko`, or
    of `xz -dc x.ko.xz | sha256sum` (`zstd -dc`, `gzip -dc`), the same whatever the
    compression, for a module anywhere with these contents, like your own build or one from
    your own Nix store, and for the image a program passes to `init_module`, which only a
    hash allows. ephx reads the module once, checks the hash and loads a copy only root can
    replace, from `/run/ephx/modules`, so that replacing the file afterwards changes
    nothing.

  A session may always unload a module it loaded. `any = true` allows any module, by name
  or by any file: effectively root, as is loading a module at all. `unload` names modules
  loaded before the session that may be unloaded, though their devices lose their
  configuration, see [rollback.md](rollback.md): only for hosts that
  configure the devices again when the module is loaded again.
- **`capabilities`:** programs, by name or path, and the capabilities they run with. A name
  means the program of that name where the system's tools are (see `tools`), never one the
  user put first in `PATH`; a path means only that file. Inside the session, ephx replaces
  the program, so it gets them by any path. The capabilities are ambient, so every process
  the program starts has them too: a grant is for the user as much as for the program. Only
  `perfmon` and `net_raw` are accepted: their effects end with the process. A policy
  granting others, such as `net_admin`, `bpf` or `ipc_lock`, is refused, because what a
  process changes with them couldn't be rolled back.
- **`rlimits`:** resource limits of the session's processes: `memlock`, `RLIMIT_MEMLOCK`,
  e.g. for AF_XDP's UMEM, instead of `CAP_IPC_LOCK`.
- **`bpf_token`:** the hooks an experiment may use, as what a BPF token of the session
  allows: `progs` the program types, `attachs` the attach types, `maps` the map types and
  `cmds` the BPF commands, in the values of the kernel's bpffs options `delegate_progs`,
  `delegate_attachs`, `delegate_maps` and `delegate_cmds`. Of the commands only
  `map_create`, `prog_load`, `btf_load` and `link_create` are accepted: what they create
  lives as long as a process holds it. XDP programs attach only to devices whose rule allows
  `xdp`, and tcx and netkit programs to none.

Tokens and AF_XDP sockets reach network devices, so the session hands them out only where the
BPF LSM confines them to the policy's, as for `netdev`: with the BPF LSM and a `netdev` rule.
