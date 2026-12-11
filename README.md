<p align="center">
  <img src="assets/logo.svg" width="120" alt="">
</p>

<h1 align="center">ephx</h1>

<p align="center">
  <em>Ephemeral exec: experiment with system settings, rolled back when you're done.</em>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#use">Use</a> ·
  <a href="docs/session.md">Supported commands</a> ·
  <a href="docs/rollback.md">Rollback</a> ·
  <a href="docs/policy.md">Policy</a>
</p>

---

Experiments on shared Linux machines need root: bigger socket buffers, other NIC rings, a
patched driver, system-wide `perf`, an XDP program. Each change outlives the experiment
unless someone remembers to undo it. The machine drifts into an unknown state, and the next
measurement can no longer be trusted.

ephx lets unprivileged users change the system configuration temporarily. Run your
experiment in an ephx session: its scripts run **unchanged**. ephx records every change and,
when the session ends, puts the machine back exactly as it found it.

```console
$ ephx -c ./bench.sh
ephx: session 3f9a1c2e started, its changes are rolled back when it ends
net.core.rmem_max = 67108864
…
ephx: session ended, all changes rolled back

$ ephx -c ./other.sh            # as bob, while alice's session runs
ephx: machine in use by alice since 14:02 (37m12s): ./bench.sh
$ echo $?
75
```

## How a session works

1. **Start**: ephx takes the machine lock, so experiments don't influence each other, and
   puts the experiment in its own cgroup.
2. **Run**: every root-level command goes through ephx. It checks the change against the
   policy, records the old value in a journal, and applies the change itself.
3. **End**: ephx stops leftover processes, checks that nothing outside the session changed
   the same settings, undoes the journal in reverse order, including what changed along
   the way, and waits until the links it touched are up again.

ephx protects against accidents and lets users coordinate. It is not a security boundary:
anyone allowed to load modules effectively has root.

## What a session can change

| | |
|---|---|
| sysctls and files below `/sys` and `/proc` | `sudo sysctl -w`, `sudo tee`, `echo … > …` in a shell, a program's own `write` |
| NIC settings | the real `ethtool -G/-L/-C/-K/-A`, `--set-fec`, `--set-priv-flags` and `ip link set`, confined by BPF LSM |
| kernel modules | `modprobe`, `insmod`, `rmmod`, also replacing a loaded driver with your own build |
| capabilities for a command | `perf` with `CAP_PERFMON`, without running it as root |
| BPF hooks and AF_XDP sockets | a BPF token for the program and attach types the policy lists, AF_XDP sockets that prefer busy polling with any budget |
| the same from programs, in any language | writes to those files, `finit_module`, `init_module`, `delete_module`, the netlink requests the tools make, `napi-set`, and ethtool's older ioctl for ntuple rules and RSS |

Nothing runs as root on the user's word: ephx parses each command and refuses what it
doesn't understand or couldn't undo. [docs/session.md](docs/session.md) has the details.

## Install

ephx is one setuid binary for Linux 5.14 or newer with cgroup v2 and the BPF LSM, which
stock Ubuntu kernels need `lsm=…,bpf` for. Build it with `cargo build --release` (Rust
1.88 or newer, and clang) or, for a static binary, with `nix build`.
Then, as root:

```sh
./install.sh target/release/ephx    # binary and default policy
usermod -aG ephx alice              # the group of the default policy
```

The default policy in `/etc/ephx.toml` lets the group `ephx` set socket buffer limits and
`kernel.perf_event_paranoid`, and run `perf`; extend it as below. `./uninstall.sh` removes
ephx again. [docs/install.md](docs/install.md) has the requirements, the installed paths,
updating, and the NixOS module.

## Use

```
ephx                     a shell; leaving it ends the session
ephx -c COMMAND [ARG...] runs COMMAND with its ARGs, like nix develop -c; its end ends
                         the session. For shell syntax: ephx -c bash -c 'a && b'
ephx status              who holds the machine, since when, and the changes so far
ephx check               what the running session grants at its socket
ephx history [-a] [-v] [-n N]
                         your last N sessions (10), with -a everyone's, with -v every
                         setting a command changed along
```

`ephx` exits with the experiment's exit code (128 plus the signal if one killed it), with
75 if the machine is busy, with 1 if the experiment succeeded but a change could not be
rolled back or ephx itself failed, and with 2 for a wrong command line. `ephx check` exits
with the number of requests the session refused.

A policy says who may change what:

```toml
version = 2
protected_netdevs = ["eno1"]

[groups.ephx]                  # the members of the group ephx
sysctl = { "net.core.rmem_max" = [4096, 268435456] }
capabilities = { perf = ["perfmon"] }

[groups.ephx.netdev.ens1f0.settings]
link = { mtu = [1280, 9000], up = true }
rings = { rx = [64, 8192], tx = [64, 8192] }
```

[docs/policy.md](docs/policy.md) describes every key.

With [nix-run-remote](https://github.com/birneee/nix-run-remote), a session runs tools of
nixpkgs or your flake on a host without Nix, here iperf3 with a buffer beyond the host's limit,
against `iperf3 -s` started the same way on `peer`:

```console
$ nrr --host-setuid alice@server nixpkgs#iperf3 -c ephx -c bash -c 'sysctl -w net.core.{r,w}mem_max=268435456 && iperf3 -c peer -w 128M'
```

## Limits

ephx only allows what it can roll back, and says where that ends
([docs/rollback.md](docs/rollback.md)):

- A module you load with `insmod` is unloaded again, but ephx can't know what its code
  changed meanwhile.
- A replaced driver gets its interfaces' ethtool and link settings and interrupt
  affinities back from ephx, and its addresses, routes and VLANs from the host's network
  configuration.
- A BPF program may attach to any interface while the session runs. A process outside
  the session that holds what its socket handed out, passed on by the session, is killed
  when the session ends.
- Real NICs: only Intel E810 (ice) was tried, with rings, channels, coalescing, pause,
  FEC, features, private flags and replacing the driver.

Not there yet: a queue instead of failing while the machine is busy, ending someone's
overlong session, parallel sessions whose settings agree, and noticing changes from outside
while they happen.

## Documentation

| | |
|---|---|
| [docs/session.md](docs/session.md) | the supported commands, BPF hooks and AF_XDP sockets |
| [docs/rollback.md](docs/rollback.md) | the rollback, safety rules, replacing a driver, limits, the history |
| [docs/policy.md](docs/policy.md) | `/etc/ephx.toml` |
| [docs/install.md](docs/install.md) | building, installing, uninstalling, NixOS |
| [docs/design.md](docs/design.md) | how it works inside |
| [CONTRIBUTING.md](CONTRIBUTING.md) | the rule for adding a setting or tool, and how to test |

## Development

```sh
cargo test                                # parsing, policy, rollback, rotation
nix build .#checks.x86_64-linux.vm -L     # whole sessions in a NixOS VM
nix flake check -L                        # also on an older LTS and the newest kernel
```
