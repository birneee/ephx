# Rollback, safety rules and limits

## At the end of a session

When the session's main process ends, ephx:

1. sends `SIGTERM` to every process left in the session's cgroup, and `SIGKILL` after
   `stop_timeout`, so nothing keeps running on the restored configuration, and kills the
   processes outside it that hold what the session's socket handed out
2. checks that every key still holds what the session set last. A key someone changed
   outside ephx in the meantime is reported, shown as `outside` in the history and left
   as it is, and the session ends as `failed`: its measurements ran on settings it did
   not choose. Interrupt affinities are exempt while irqbalance runs, which moves
   interrupts by itself
3. undoes the other changes in reverse order: repeated changes of a key unwind step by
   step, and a module is unloaded again, with the modules that came with the session and
   that only it used
4. waits until the interfaces it restored settings of have kept their carrier for a second,
   if they had one at the start: restoring pause renegotiates the link, on ice 20 ms after
   the command returns

If the guardian process dies, for example from the OOM killer or a root `kill -9`, the
next `ephx` call stops what is left of the session, rolls it back, and records it as
`crashed`. A reboot resets the kernel and ephx's state together.

## Safety rules

- **Protected interfaces** can't be changed: ethtool, `ip link set`, their `net.ipv{4,6}.{conf,neigh}.<if>`
  sysctls, files below `…/net/<if>/`, and unloading their driver are all refused. They are
  the interfaces of the default routes, those carrying ssh connections, and
  `protected_interfaces` from the config.
- **Side effects ephx can't restore** are refused, whatever the policy allows:
  - sysctls and files that change more than themselves: `net.ipv4.ip_forward`, the `all`
    forwarding sysctls, `disable_ipv6`, `addr_gen_mode`, cpu `online`, `smt/control`,
    `scaling_governor` and `intel_pstate/status`
  - `ip link set down` on a link with IPv6 addresses other than link-local, routes other
    than the kernel's own, or permanent neighbours; an MTU below 1280 on a link with IPv6;
    a lower MTU on a link whose routes have their own MTU
  - `ethtool -L` on a NIC with a configured RSS table or ntuple rules
  - `modprobe -r` and `rmmod` of a module loaded before the session: loading it again
    would lose the configuration of its devices. The policy's `reload` lifts this for
    modules whose devices the host configures itself, see "Replacing a loaded module".
- **Modules the kernel loads for a sysctl**, like `tcp_bbr` for
  `net.ipv4.tcp_congestion_control = bbr` or `sch_fq` for `net.core.default_qdisc`, are
  journaled and unloaded again.
- Sysctls, files, NICs, modules and capabilities must be allowed by the policy. Sysctl
  values must be within the configured range or list.

## Replacing a loaded module

A session can swap a driver for a build of its own, `sudo rmmod ice && sudo insmod ./ice.ko`,
if the policy lists the module in `reload`. Unloading it then journals what loading it again
doesn't bring back, and the rollback, after unloading the session's build and loading the
module again:

1. waits for its interfaces to appear under their names
2. writes back their rings, channels, features, link settings (`ip link set`) and queue
   settings, and loads the modules that used it
3. waits until the interfaces have their carrier, addresses, routes and stacked devices
   (VLANs) back. ephx doesn't create those itself: the host's network configuration must,
   like systemd-networkd does when a device appears. If they aren't back after a minute, the
   session ends as `failed` and names what is missing.

The unload is refused if one of its interfaces has what ephx couldn't restore: a configured
RSS indirection table, ntuple rules, virtual functions, a MAC address set by hand, or a
queueing discipline someone attached. It is
also refused if a module using it drives a protected interface.

## Limits

- **`insmod` of your own module** is the one exception to the rollback promise. ephx
  unloads the module again, but can't know what its code changed while it was loaded.
- **Processes started outside the session's cgroup**, through `systemd-run --user` or a
  tmux server that was already running, keep running after the session. They can't change
  anything through ephx, which refuses callers outside the session's cgroup, unless they
  join the session by asking at its socket.
- **A replaced module** doesn't get back anything neither ephx nor the host's network
  configuration sets again. Of its coalescing settings, those of a direction the driver
  adapts by itself are not restored, only that it adapts.
- **A BPF token for XDP** lets its process attach programs to any interface, the protected
  ones included, until the session ends.

## History

Every event is appended to `/var/log/ephx/history.jsonl`, which users read with `ephx history`, as it
happens: start, change, refusal, exec, leftover processes, rollback, end. Each change
records what the script invoked, what ephx applied, and the command that undoes it, as
`ephx history -v` shows it:

```
2026-11-24 14:02  alice  41s  ok  ./bench.sh  [3f9a1c2e]
    change    sudo sysctl -w net.core.rmem_max=67108864
              applied:  sysctl -w net.core.rmem_max=67108864
              rollback: sysctl -w net.core.rmem_max=4194304
    change    sudo sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max'
              applied:  sysctl -w net.core.rmem_max=8388608
              rollback: sysctl -w net.core.rmem_max=67108864
    exec      sudo perf stat -a -e cpu-clock true (with perfmon), exit 0
    stop      1 left: 849 sleep
    rollback  sysctl -w net.core.rmem_max=67108864: ok
    rollback  sysctl -w net.core.rmem_max=4194304: ok
```

A session's result is `ok`, `failed`, `crashed`, `running` or `interrupted (reboot)`.
ephx rotates the log by size itself (`log.max_size`, `log.keep`). A session logs at most
`log.max_session_events` events, so a runaway script can't push others' history out; the
end line counts what was dropped, and failed rollbacks are always logged.
