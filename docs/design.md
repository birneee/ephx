# ephx: design

*ephx: ephemeral exec. Temporarily configure the system, roll back without side effects.* (Pronounced "EF-ex"; named in the spirit of `npx`/`uvx`/`pipx`.)

## Context
Several students ssh into the same bench machine. They are in the `ephx` group, not in sudoers.
Some experiments need root-level changes: sysctls, ethtool, kernel-mode perf, and (opt-in) modules or eBPF.
ephx runs an experiment in an environment where its **scripts work unchanged**, including their `sudo …` calls.
- Each change is checked against a policy and recorded in a journal.
- Changes are undone when the experiment ends.
- Processes left behind are stopped.
- Only one experiment may run per machine. A second `ephx` fails immediately and says who holds the machine.

ephx prevents accidents; it is not a security tool.

## CLI
```
ephx                     # bash with the shims first in PATH; leaving it ends the session
ephx -c COMMAND [ARG...] # runs COMMAND with its ARGs inside the session, like `nix develop -c`, without a shell; its end ends the session
ephx status              # who holds the machine, since when, which command, the changes so far
ephx history [-a] [-v] [-n N] # your last N sessions (10), -a: all users, -v: every setting a command changed along
ephx check               # what the running session grants at its socket
ephx shims DIR           # as root: writes the shims the policy needs, for install.sh
```
If the machine is busy, ephx exits with code 75 (`EX_TEMPFAIL`):
`ephx: machine in use by alice since 14:02 (37m12s): ./bench.sh`

## Design
**Guardian** (`src/guardian.rs`). The setuid `ephx` process:
1. Takes the machine lock (`/run/ephx/lock`, an OFD lock without waiting). If that fails, it prints the holder from `session.json` and exits with 75.
2. Garbage-collects a leftover session, if any (see below).
3. Calls `setresuid(0,0,0)` so the student can't signal it, and marks inherited fds close-on-exec. The terminal's SIGINT/SIGQUIT reach the experiment; the guardian blocks them. SIGHUP/SIGTERM are forwarded.
4. Creates the cgroup `<cgroup_root>/<id>` and writes `session.json`: user, uid, guardian pid, boot_id, start time, command, cgroup, empty journal.
5. Forks bash or the command into the cgroup as the student, with the student's environment, `PATH=<shim_dir>:$PATH` and `EPHX_SESSION=<id>`.
6. Waits until it exits, then ends the session:
   1. freezes the cgroup, sends `SIGTERM` and `SIGCONT` to every process left, and thaws it
   2. after `stop_timeout`, runs `cgroup.kill`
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
`Sysctl{name}`, `File{path}` (below /sys and /proc), `Ethtool{dev, flag, setting}` (read back with the matching query, e.g. `ethtool -g` for `-G`), `Link{dev, setting}` (`ip link set` of `mtu`, `state`, `txqueuelen`, `promisc`, `allmulticast`, read back with `ip -j link show`), `Module{name, load}` with the values `loaded`/`unloaded`, `Interfaces{devs}` and `Network{devs}` of a replaced module's interfaces, `IrqAffinity{name}` (`smp_affinity_list` of the interrupt named so in `/sys/kernel/irq/*/actions`, as drivers give their interrupts new numbers when they recreate them, but the same names), `VectorAffinity{dev, vector}` for an interrupt without a name, as its interface is down (found by the MSI vector in the low bits of its `hwirq`; the kernel creates `/proc/irq/N` only once a driver requests the interrupt, so writing it takes the interface up for a moment, and the kernel keeps the affinity when the driver frees the interrupt again).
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
| `rollback` | the rollback command, its outcome: `ok`, `unchanged`, `failed: …` |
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

**Shims** (`src/shim/`). One-line scripts named `sudo`, `sysctl`, `ethtool`, `ip`, `modprobe`, `insmod`, `rmmod` and every command configured with capabilities, each running `exec EPHX --shim TOOL -- "$@"` with the setuid binary, `/usr/local/bin/ephx` from `install.sh` or `/run/wrappers/bin/ephx` on NixOS. (Symlinks dispatched on `argv[0]` don't work: the NixOS wrapper doesn't keep `argv[0]`.) A shim:
1. Checks that the caller is in the session's cgroup (`/proc/self/cgroup`), has the session's uid, and that the guardian is alive.
2. Parses the command:
   - **`sudo`**: strips sudo's options and dispatches on the command. `sudo -v`/`-k` succeed without a command. `-i`, `-s`, `-e`, `-l` and `-u` someone other than root are refused. `tee FILE…` and `sh -c 'echo V > FILE; …'` (a small tokenizer, no expansions) become file writes. Anything else is refused. Nothing ever runs as real root.
   - **change** (`sysctl [-w] k=v`, `sysctl -p [FILE]`, writes to `/proc/sys`, `/sys` and `/proc`, `ethtool -G/-L/-C/-K/-A/--set-fec/--set-priv-flags DEV SETTING VALUE…`, `ip link set DEV mtu|up|down|txqueuelen|promisc|allmulticast …`, module load and unload): all writes of one command are checked against the policy before any is applied. Each is then journaled and applied under `journal.lock`.
   - **read-only** (`sysctl -a`, `ethtool -g`, `modprobe -n`, …): runs the real tool as the student, also under sudo, so whatever options it reads, it can do nothing the student couldn't without ephx. The queries still come from allowlists, so a change can't hide behind leading options.
   - **commands with caps** (`perf`, or anything the policy names): only inside a session. A name resolves where the system's tools are (`tools`, then the system's bin directories), never through the student's PATH; a path must be listed exactly. It runs as the student with the policy's ambient caps.
3. The real tools are called by absolute path (`tools` in the config, Nix store paths on NixOS) with an empty environment.

Calls by absolute path (`/run/wrappers/bin/sudo …`) bypass the shims and reach the real sudo, which refuses because students aren't sudoers. That is acceptable.

**Socket** (`src/grants.rs`). Where the policy has `bpf` or `af_xdp`, the guardian listens on `/run/ephx/socket`, owned by the session's user with mode 0600, while it waits for the experiment, with a line protocol (`src/client.rs` is the experiment's side). For a peer with the session's uid it:
1. moves the peer into the session's cgroup, so it is stopped with the session; it may have been started outside, as in a user namespace of a remote-execution tool, where setuid and ambient capabilities don't work
2. hands it a bpffs with the policy's delegation options, mounted for its user namespace, or a new AF_XDP socket, and raises its memlock limit to the session's
3. logs a `grant` event, or `refused`

Only the BPF commands whose objects end with their descriptors can be delegated (`map_create`, `prog_load`, `btf_load`, `link_create`), so stopping the processes is the rollback. Descriptors can be passed on to processes outside the session, which nothing in Linux prevents (`SCM_RIGHTS` is beyond seccomp), so the session notes the device and inode of what it hands out (`Session.granted`). At its end, `grants::sweep` kills every process but root's that holds one of them, and every process of the session's user that holds a BPF object (`anon_inode:bpf*`) where unprivileged BPF is off, which only a token creates then; other users' BPF objects, like a VM's, stay; the kernel then detaches and frees the rest. It kills through pidfds, so a reused pid hits nobody.

**Replacing a module** (`shim/module.rs`). Unloading a module loaded before the session is refused, unless the policy's `reload` lists it. Then the unload journals, as side effects, the modules using it, its interfaces' ethtool, link and queue settings and interrupt affinities, and two keys that are restored by waiting: `Interfaces` (the interfaces exist under their names) and `Network` (their carrier, addresses, routes and stacked devices, which the host's network configuration must bring back). The rollback loads the module, waits for the interfaces, writes the settings, waits for the network, then pins the interrupts, which drivers request once the interface is up; a timeout fails the session.

**Values.** Exact values only: one session at a time means no conflicting requests. Setting a key to its current value journals nothing. The undo runs LIFO through repeated changes of a key.

**Safety rules** (`src/protect.rs` and `Shim::check_*`).
- Protected interfaces: the default routes' interfaces (IPv4 and IPv6), the interfaces with established connections to sshd's port 22 (from `/proc/net/tcp*`, also another port `$SSH_CONNECTION` names, which can add to them but not hide them), plus `protected_interfaces` in the config. ephx refuses ethtool and `ip link set` calls on them, their `net.ipv{4,6}.{conf,neigh}.<if>.*` sysctls, files below `…/net/<if>/`, and unloading their driver module.
- Changes with side effects ephx can't restore are refused: forwarding, `disable_ipv6`, cpu online, governors, `ip link set down` on links with addresses or routes, `ethtool -L` with a configured RSS table or ntuple rules, and unloading modules loaded before the session that the policy's `reload` doesn't list.
- Sysctls, files, NICs, modules and capabilities must be allowed by the merged rules.

## Policy: `/etc/ephx.toml` (generated by the NixOS module, or written from `policy.toml` on the first run)
```toml
stop_timeout = "10s"
protected_interfaces = ["eno1"]
log = { max_size = "10M", keep = 5, max_session_events = 10000 }
# shim_dir and tools = { ethtool = "/nix/store/…/bin/ethtool", … } are set by the NixOS module;
# cgroup_root defaults to "/sys/fs/cgroup/ephx"

[groups.ephx]                            # every member of the ephx group
sysctl = { "net.core.rmem_max" = [4096, 268435456], "net.core.wmem_max" = [4096, 268435456] }
files = ["/sys/class/net/ens1f0/queues/rx-*/rps_cpus"]   # `*` matches within one component
interfaces = ["ens1f0", "ens1f1"]   # for ethtool and ip link set
caps = { perf = ["perfmon"] }

[groups.thesis]                          # opt-in: effectively root
modules = ["ice", "/home/alice/ice.ko"]  # names for modprobe/rmmod, paths for insmod
caps = { "/home/alice/xdp-bench" = ["net_raw"] }   # only perfmon and net_raw, see CONTRIBUTING.md
memlock = "1G"                           # RLIMIT_MEMLOCK of the session's processes

[users.bob]
sysctl = { "net.core.rmem_max" = false } # takes back what groups.ephx allows
```
Sysctl values are allowed by a range (applied to every number of a value like `4096 131072 6291456`), a list of values, or `true` for any. Rules merge the user's groups in name order, then the user.

## Layout
One crate with its own flake, a static (musl) build, and dependencies kept small (`libc`, `serde`, `serde_json`, `toml`).
- `src/main.rs`: CLI, `--shim TOOL` dispatches to the shims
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
- `src/shim/{sudo,sysctl,write,ethtool,ip,module,caps}.rs`: one handler per tool
- `src/sys.rs`: OFD locks, ids, ambient caps, signals, interfaces, time
- `nixos.nix`: `programs.ephx` with `security.wrappers.ephx` (setuid root, `group = "ephx"`, `u+rx,g+x`), the shim directory, `/etc/ephx.toml`, `/var/log/ephx`
- `install.sh`, `uninstall.sh`: for hosts without NixOS; `ephx shims DIR` writes their shims from the policy
- `test.nix`: the NixOS VM test

Future work, recorded as todo comments where the code will change:
- a queue instead of failing immediately
- `min_tasktime`: after it, another user may end the task with `SIGTERM`, then kill after a timeout
- parallel sessions with `eq|min|max` constraints
- eBPF detection of changes from outside, while they happen

## Verification
- `cargo test`: policy parsing and merging, value ranges, file patterns, sysctl names, rendering keys as commands, ethtool output parsing, LIFO rollback, the check for outside changes, the event limit, log rotation, results of sessions without an end, sudo/sysctl/sh parsing, default routes.
- `nix build .#checks.x86_64-linux.vm`, users alice, bob (in `ephx`) and eve (not):
  - an unchanged script using `sudo -v`, `sudo sysctl -w`, `sysctl -w`, `| sudo tee /proc/sys/…`, `sudo sh -c 'echo … > /proc/sys/…'`, `sudo perf stat -a` and a background `sleep`: all values restored, the `sleep` gone, the history shows the commands
  - eve can't run ephx
  - bob's `ephx` fails with 75 and names alice
  - root `kill -9` of the guardian: the next `ephx` restores, kills the leftovers, records `crashed`
  - a root `sysctl -w` during the session: `failed`, the key is kept
  - keys outside the policy, the protected interface, `sudo sh -c "cat …"` and `sudo -i` are refused and logged
  - a script calling `sysctl -w` in a loop: the log stays within `max_size × (keep + 1)`, events are dropped, the undo is still correct
  - a reboot during a session: `interrupted (reboot)`, and the machine is free
