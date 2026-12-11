# Installing and uninstalling

## Requirements

- Linux 5.14 or newer, with cgroup v2 as the only hierarchy, mounted at `/sys/fs/cgroup`.
  The session's socket for BPF tokens needs Linux 6.11 and unprivileged user namespaces,
  which Ubuntu 23.10 and newer restrict (`kernel.apparmor_restrict_unprivileged_userns`).
- FUSE (`/dev/fuse`), through which programs write files below `/proc` and `/sys`.
- The BPF LSM, which confines the capability through which a session changes interfaces:
  `bpf` in `/sys/kernel/security/lsm`, the kernel's BTF at `/sys/kernel/btf/vmlinux`, and a
  bpffs at `/sys/fs/bpf`. NixOS, Fedora, RHEL and openSUSE activate it; Ubuntu's stock
  kernels build it but don't, so add `bpf` to the kernel's `lsm=` parameter, after the
  modules `/sys/kernel/security/lsm` lists, e.g. in `GRUB_CMDLINE_LINUX`.
  `install.sh` refuses to install without it.
- For interface settings, tools that set them by netlink: iproute2, and `ethtool` 5.6
  (2020) or newer. Setting by the older `SIOCETHTOOL` ioctl, as `ethtool` before that and
  some libraries do, is refused in a session, see [session.md](session.md#interfaces).
- To build, clang, which compiles the BPF programs (`CLANG` names another).
- The tools ephx runs for the user: `bash`, `ethtool`, iproute2 (`ip`, `tc`), kmod
  (`modprobe`, `insmod`, `rmmod`, `modinfo`) and procps (`sysctl`).
- x86_64 or aarch64 for the Nix build, and x86_64 for the VM test; Cargo builds for any
  architecture.
- To build with Cargo, Rust 1.88 or newer, from [rustup](https://rustup.rs) where the
  distribution's is older.

## Building

```sh
cargo build --release --locked             # target/release/ephx
```

Or with Nix, which gives a static binary that runs on hosts without Nix, and the two
scripts next to it:

```sh
nix build                                  # result/bin/ephx, result/share/ephx/*.sh
```

## Installing

On the host itself, as root, optionally with a policy you wrote (see [policy.md](policy.md)):

```sh
sudo ./install.sh target/release/ephx policy.toml
sudo usermod -aG ephx alice
```

Or from another machine, with a Nix build:

```sh
ssh host mkdir -p ephx
scp -r result/bin result/share policy.toml host:ephx/
ssh -t host sudo ephx/share/ephx/install.sh ephx/bin/ephx ephx/policy.toml
ssh -t host sudo usermod -aG ephx alice
```

`install.sh EPHX_BINARY [POLICY]` creates the group `ephx`, which the default policy names, and
installs:

| Path | |
|---|---|
| `/usr/local/bin/ephx` | the binary, setuid root, executable by everyone |
| `/etc/ephx.toml` | the policy, the default one unless you pass one |

As with sudo, the policy alone decides who may use ephx: a user with a `[users.<name>]`
section, or in a group with a `[groups.<name>]` section, and root. ephx refuses anyone else
before anything else, with `ephx: USER has no rules in /etc/ephx.toml`.

ephx creates `/run/ephx`, `/var/log/ephx` and its cgroup itself. Run `install.sh` again to
update the binary; without a policy argument it keeps the installed one.

## Uninstalling

`uninstall.sh` removes all of it and the group. It refuses while a session is not rolled
back, and keeps the policy and the history unless called with `--purge`:

```sh
sudo ./uninstall.sh --purge
```

## NixOS

```nix
{
  inputs.ephx.url = "github:birneee/ephx";

  outputs = { nixpkgs, ephx, ... }: {
    nixosConfigurations.bench = nixpkgs.lib.nixosSystem {
      modules = [
        ephx.nixosModules.default
        {
          programs.ephx = {
            enable = true;
            settings = { version = 1; /* the policy, see policy.md, as Nix */ };
          };
          users.users.alice.extraGroups = [ "ephx" ];
        }
      ];
    };
  };
}
```

The module installs ephx as a setuid wrapper, which the policy alone lets users use, as
above, `/etc/ephx.toml` from `settings`, the group `ephx`, and `/var/log/ephx`. It writes
no default policy: with empty `settings`, nobody may use ephx. `programs.ephx.group` renames
the group, whose rules then go under `[groups.<name>]`. Removing the module removes the wrapper and the
policy; `/var/log/ephx` and the cgroup `/sys/fs/cgroup/ephx` stay until you
delete them.
