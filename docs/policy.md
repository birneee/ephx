# The policy: `/etc/ephx.toml`

On its first run ephx writes [the default policy](../policy.toml) there if there is none:
the group `ephx` may set socket buffer limits and `kernel.perf_event_paranoid`, and run
`perf` with `CAP_PERFMON`. On NixOS the module writes the file from `programs.ephx.settings`
instead. Unknown keys are refused, so a typo can't silently allow nothing. A fuller example:

```toml
stop_timeout = "10s"
protected_interfaces = ["eno1"]
log = { max_size = "10M", keep = 5, max_session_events = 10000 }

[groups.ephx]                  # everyone allowed to run ephx
sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.ipv4.tcp_rmem" = [4096, 268435456] }
files = ["/sys/class/net/ens1f0/queues/rx-*/rps_cpus"]
interfaces = ["ens1f0", "ens1f1"]
caps = { perf = ["perfmon"] }

[groups.thesis]                # opt-in, effectively root
modules = ["ice", "/home/alice/ice.ko"]
reload = ["ice"]               # the host's network configuration restores its interfaces
caps = { "/home/alice/xdp-bench" = ["net_raw"] }
memlock = "1G"                 # RLIMIT_MEMLOCK of the session, e.g. for AF_XDP's UMEM
bpf = { cmds = ["map_create", "prog_load", "link_create"], maps = ["xskmap"], progs = ["xdp"], attachs = ["xdp"] }
af_xdp = true

[users.bob]
sysctl = { "net.core.rmem_max" = false }
```

- **`stop_timeout`:** how long processes left at the session's end get after `SIGTERM`
  before `SIGKILL`; default `10s`. Durations take `ms`, `s`, `m` or `min`, and `h`.
- **`protected_interfaces`:** interfaces nobody may change, in addition to those of the
  default routes and of ssh connections, see [rollback.md](rollback.md).
- **`log`:** the history in `/var/log/ephx`: `max_size` of a file before it is rotated
  (default `10M`; sizes take `K`, `M` and `G`, or plain bytes), `keep` rotated files (5),
  and `max_session_events` logged per session (10000), beyond which a runaway script's
  events are only counted.
- **Merging:** rules from the user's groups in name order, then the user's own. Only
  members of the group `ephx` may run ephx, so `[groups.ephx]` applies to everyone (to
  the group the NixOS module's `group` names, if renamed). Lists are joined, and later
  entries override earlier ones with the same key.
- **`sysctl`:** names map to `[min, max]` (applied to every number of a value like
  `4096 131072 6291456`), a list of allowed values, `true` for any value, or `false` to take
  back what an earlier rule allowed. `*` matches one component of a name; of several
  matching patterns the one with the fewest `*` decides.
- **`files`:** writable paths below `/sys` and `/proc`. `*` matches within one path
  component. A path whose symlinks lead outside `/sys` and `/proc` is refused, and writes
  below `/proc/sys` are sysctls, checked against `sysctl`.
- **`interfaces`:** interfaces ethtool and `ip link set` may change.
- **`modules`:** names for `modprobe`/`rmmod`, files for `insmod`.
- **`reload`:** modules a session may unload although they were loaded before it, see
  [rollback.md](rollback.md). Only for hosts that configure the modules' devices again
  when they appear.
- **`caps`:** commands, by name or path, and the capabilities they run with. A name means
  the tool of that name where the system's tools are (see `tools`), never one the user put
  first in `PATH`; a path means only that file. The capabilities are ambient, so every
  process the command starts has them too: a grant is for the user as much as for the tool.
  A command by path gets no shim; it gets its capabilities as `sudo /path/to/command`. Only
  `perfmon` and `net_raw` are accepted: their effects end with the process. A policy
  granting others, such as `net_admin`, `bpf` or `ipc_lock`, is refused, because what a
  process changes with them couldn't be rolled back.
- **`memlock`:** the locked memory limit of the session's processes, instead of
  `ipc_lock`.
- **`bpf`:** the hooks an experiment may use, as what a BPF token of the session allows:
  `progs` the program types, `attachs` the attach types, `maps` the map types and `cmds`
  the BPF commands, in the values of the kernel's bpffs options `delegate_progs`,
  `delegate_attachs`, `delegate_maps` and `delegate_cmds`. Of the commands only
  `map_create`, `prog_load`, `btf_load` and `link_create` are accepted: what they create
  lives as long as a process holds it.
- **`af_xdp`:** whether the session's socket hands out AF_XDP sockets.
- **Paths**, set by the NixOS module and rarely needed elsewhere: `shim_dir` (default
  `/usr/lib/ephx/shims`), `cgroup_root` (default `/sys/fs/cgroup/ephx`, which must lie below
  `/sys/fs/cgroup`) and `tools`, the absolute paths of the real `sysctl`, `ethtool`, `ip`,
  `tc`, `modprobe`, `insmod`, `rmmod`, `modinfo` and of commands with `caps`, which ephx
  otherwise looks up in `/run/current-system/sw/bin`, `/usr/sbin`, `/sbin`, `/usr/bin` and
  `/bin`.
