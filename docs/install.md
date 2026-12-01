# Installing and uninstalling

## Requirements

- Linux 5.14 or newer, with cgroup v2 as the only hierarchy, mounted at `/sys/fs/cgroup`.
  The session's socket for BPF tokens needs Linux 6.11 and unprivileged user namespaces,
  which Ubuntu 23.10 and newer restrict (`kernel.apparmor_restrict_unprivileged_userns`).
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

`install.sh EPHX_BINARY [POLICY]` creates the group `ephx` and installs:

| Path | |
|---|---|
| `/usr/local/bin/ephx` | the binary, setuid root, executable only by the group |
| `/etc/ephx.toml` | the policy, the default one unless you pass one |
| `/usr/lib/ephx/shims/` | the shims of the tools and of the commands the policy gives capabilities, written by `ephx shims` |

ephx creates `/run/ephx`, `/var/log/ephx` and its cgroup itself. Run `install.sh` again to
update the binary, or after changing which commands the policy gives capabilities; without
a policy argument it keeps the installed one.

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
            settings = { /* the policy, see policy.md, as Nix */ };
          };
          users.users.alice.extraGroups = [ "ephx" ];
        }
      ];
    };
  };
}
```

The module installs ephx as a setuid wrapper that only the group may execute, the shims,
`/etc/ephx.toml` from `settings`, and `/var/log/ephx`. It writes no default policy: with
empty `settings`, sessions may change nothing. `programs.ephx.group` renames the group,
whose rules then go under `[groups.<name>]`. Removing the module removes the wrapper, the
shims and the policy; `/var/log/ephx` and the cgroup `/sys/fs/cgroup/ephx` stay until you
delete them.
