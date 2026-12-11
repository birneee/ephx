# The policy: `/etc/ephx.toml`

On its first run ephx writes [the default policy](../policy.toml) there if there is none:
the group `ephx` may set socket buffer limits and `kernel.perf_event_paranoid`, and run
`perf` with `CAP_PERFMON`. On NixOS the module writes the file from `programs.ephx.settings`
instead. Unknown keys are refused, so a typo can't silently allow nothing. Keys are named as
Linux names what they allow, not after the tools that change it: a setting is allowed
however a program reaches it, by a command, a system call or netlink. A fuller
example:

```toml
version = 2
protected_netdevs = ["eno1"]

[session]
stop_timeout = "10s"
log = { max_size = "10M", keep = 5, max_session_events = 10000 }

[groups.ephx]                  # the members of the group ephx
sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.ipv4.tcp_rmem" = [4096, 268435456] }
sysfs = { "/sys/class/net/ens1f*/queues/rx-*/rps_cpus" = true }
procfs = { "/proc/irq/*/smp_affinity_list" = true }
capabilities = { perf = ["perfmon"] }

[groups.ephx.netdev."ens1f*".settings]  # network devices, by name or pattern
link = { mtu = [1280, 9000], txqlen = true, up = true, promisc = true, allmulti = true }
rings = { rx = [64, 8192], tx = [64, 8192] }
channels = true
coalesce = true
pause = true
features = true

[groups.ephx-drivers]          # opt-in, effectively root
capabilities = { "/home/alice/xdp-bench" = ["net_raw"] }
rlimits = { memlock = "1G" }
bpf_token = { cmds = ["map_create", "prog_load", "link_create"], maps = ["xskmap"], progs = ["xdp"], attachs = ["xdp"] }

[groups.ephx-drivers.netdev."ens1f*"]
settings = true                # every setting, with any value
af_xdp = true                  # AF_XDP sockets may bind here
xdp = true                     # XDP programs may attach here

[groups.ephx-drivers.modules]
load = { ice = true, "/opt/drivers/ice.ko" = true, "sha256:<hex of sha256sum quic.ko>" = true }
unload = { ice = true }

[users.bob]                    # takes back what the groups allow
sysctl = { "net.core.rmem_max" = false }
procfs = { "/proc/irq/*/smp_affinity_list" = false }
```

## Global

- **`version`:** the policy's format, required. ephx refuses a policy of another version, or
  one without, rather than read it as something it doesn't mean; a new format is described
  here, and an older policy must be rewritten for it. This ephx reads version 2. From
  version 1:
  - move `stop_timeout` and `log` into `[session]`, and `cgroup_root` and `tools` into
    `[paths]`
  - write the lists `sysfs`, `procfs`, `modules.load` and `modules.unload` as maps, each
    entry `= true`, and `modules.any = true` as `modules.load."*" = true`
  - move each netdev rule's settings below its `settings`, keeping `af_xdp` and `xdp`
    where they are
  - `bpf_token`'s lists of several groups are no longer joined: a later group's list
    replaces an earlier one, so give the whole list where it applies
- **`protected_netdevs`:** network devices nobody may change, in addition to those of the
  default routes and of ssh connections, see [rollback.md](rollback.md).
- **`[session]`:** `stop_timeout`, how long processes left at the session's end get after
  `SIGTERM` before `SIGKILL`; default `10s`. Durations take `ms`, `s`, `m` or `min`, and
  `h`. `log`, the history in `/var/log/ephx`: `max_size` of a file before it is rotated
  (default `10M`; sizes take `K`, `M` and `G`, or plain bytes), `keep` rotated files (5),
  and `max_session_events` logged per session (10000), beyond which a runaway script's
  events are only counted.
- **`[paths]`**, set by the NixOS module and rarely needed elsewhere: `cgroup_root` (default
  `/sys/fs/cgroup/ephx`, which must lie below `/sys/fs/cgroup`) and `tools`, the absolute
  paths of the real `sysctl`, `ethtool`, `ip`, `tc`, `modprobe`, `insmod`, `rmmod`, `modinfo`
  and of programs with `capabilities`, which ephx otherwise looks up in
  `/run/current-system/sw/bin`, `/usr/sbin`, `/sbin`, `/usr/bin` and `/bin`.

## Rules, per group and user

Rules come from the user's groups in name order, then the user's own. Only users with a
`[users.<name>]` section, or in a group with a `[groups.<name>]` section, even an empty one,
and root may run ephx; ephx refuses everyone else first, with `ephx: USER has no rules in
/etc/ephx.toml`. `[groups.ephx]` applies to the members of the group `ephx`, which
install.sh and the NixOS module create. Nothing is allowed unless a rule allows it.

Every rule maps a name or pattern to what it allows, which is `true` for anything, `false`
for nothing, or a limit: a range of numbers `[min, max]`, inclusive, a list of values, or a
table of rules of the same kind. A later section's entry replaces an earlier one with the
same key, so `false` takes back what a group allowed, and of several patterns matching a
name the one with the fewest `*` decides, as a whole.

- **`sysctl`:** below `/proc/sys`, by name like `net.core.rmem_max`, which map to
  `[min, max]` (applied to every number of a value like `4096 131072 6291456`), a list of
  allowed values, `true` for any value, or `false`. `*` matches one component of a name.
- **`sysfs`**, **`procfs`:** files below `/sys`, and below `/proc` but `/proc/sys`, whose
  files are sysctls, which map to whether they may be written, `true` or `false`. `*`
  matches within one path component. A path whose symlinks lead outside `/sys` and `/proc`
  is refused.
- **`netdev`:** network devices by name, or a pattern in which `*` matches anything, so `{}`
  takes back an earlier rule. A rule has three keys:
  - `settings`: what may change of the device, each rolled back: `true` for all of them,
    with any value, `false` for none (the default), or a table of those that may. A setting
    ephx adds later joins `true` only if it is rolled back like these.
  - `af_xdp`: whether the AF_XDP sockets the session's socket hands out may bind to the
    device, also preferring busy polling with any budget, options that need CAP_NET_ADMIN
    and end with the socket; `true` or `false`.
  - `xdp`: whether XDP programs the session's user loads with its BPF token may attach to
    it; `true` or `false`.

  `af_xdp` and `xdp` hand out sockets and programs, which end with the processes holding
  them, rather than change settings, so `settings = true` doesn't include them. The
  settings are named like the kernel's link attributes and flags and ethtool's netlink
  messages, each for the netlink requests of any program (ethtool's older ioctl sets only
  ntuple rules and RSS, see [session.md](session.md#interfaces)):
  - `link`: `mtu` and `txqlen`, numbers, and the flags `up`, `promisc` and `allmulti`,
    `true` or `false`; or `link = true` for any of them, `false` for none. Going down and
    lowering the MTU are refused where the kernel would drop state it doesn't bring back,
    whatever the policy allows, see [rollback.md](rollback.md).
  - `rings`: the sizes `rx`, `rx_mini`, `rx_jumbo` and `tx`, numbers; or `rings = true`
    for any, `false` for none.
  - `channels`, `coalesce`, `pause`, `features`, `privflags` and `fec`: `true` or
    `false`. Channels only on devices without an RSS table or ntuple rules, which recreating
    the queues would lose; features only on devices without ntuple rules, which turning
    ntuple off drops on drivers like ice, ixgbe and mlx5; FEC only on drivers whose encoding
    ephx can read back, so far ice.
  - `ntuple`: whether ntuple rules (`ethtool -N`/`-U`) may be added, not at the location of
    one from before the session; the session deletes only its own, and the rollback deletes
    them all. Channels and features may change while the only rules are the session's.
  - `rss`: whether the RSS indirection table, hash key, function and input transformation
    (`ethtool -X`) of the device's own context may change, if the table was the default at
    the session's start; the rollback restores the default table and the rest.
  - `napi`: whether the settings of the NAPIs the device has at the session's start
    (netlink `napi-set`: `defer-hard-irqs`, `gro-flush-timeout`, `irq-suspend-timeout`)
    may change, Linux 6.13 and newer; the rollback writes back what they were.

  These take no limits on their values but the numbers': a rule names devices that aren't
  protected, where taking the link down or replacing the driver is already allowed, and
  each change is rolled back. To leave out a setting, list the others: `true` is all of
  them, a table only what it lists.
- **`modules`:** kernel modules. `load` maps those that may be loaded, and unloaded again,
  to `true`, and those that may not to `false`, in four ways:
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
  - `"*"`, any module, by name or by any file: effectively root, as is loading a module at
    all. No other patterns: one of files would allow paths the caller can replace.

  `false` for a module's name, file or hash refuses it, whichever way it is loaded and
  whatever else allows it, so `ice = false` takes back one module from `"*"`.

  A session may always unload a module it loaded. `unload` maps modules loaded before the
  session, by name or `"*"`, to whether they may be unloaded, though their devices lose
  their configuration, see [rollback.md](rollback.md): only for hosts that configure the
  devices again when the module is loaded again.
- **`capabilities`:** programs, by name or path, and the capabilities they run with. A name
  means the program of that name where the system's tools are (see `paths.tools`), never one the
  user put first in `PATH`; a path means only that file. Inside the session, ephx replaces
  the program, so it gets them by any path. The capabilities are ambient, so every process
  the program starts has them too: a grant is for the user as much as for the program. Only
  `perfmon` and `net_raw` are accepted: their effects end with the process. A policy
  granting others, such as `net_admin`, `bpf` or `ipc_lock`, is refused, because what a
  process changes with them couldn't be rolled back. `[]` takes back an earlier grant.
- **`rlimits`:** resource limits of the session's processes: `memlock`, `RLIMIT_MEMLOCK`,
  e.g. for AF_XDP's UMEM, instead of `CAP_IPC_LOCK`.
- **`bpf_token`:** the hooks an experiment may use, as what a BPF token of the session
  allows: `progs` the program types, `attachs` the attach types, `maps` the map types and
  `cmds` the BPF commands, in the values of the kernel's bpffs options `delegate_progs`,
  `delegate_attachs`, `delegate_maps` and `delegate_cmds`. Each list replaces an earlier
  section's, so `progs = []` takes them back. Of the commands only
  `map_create`, `prog_load`, `btf_load` and `link_create` are accepted: what they create
  lives as long as a process holds it. XDP programs attach only to devices whose rule allows
  `xdp`, and tcx and netkit programs to none.

Tokens and AF_XDP sockets reach network devices, so the session hands them out only where the
BPF LSM confines them to the policy's, as for `netdev`: with the BPF LSM and a `netdev` rule.
