# Contributing to ephx

## The rule: only what can be rolled back

ephx promises that a session leaves no side effects. Everything it allows must therefore be
rolled back exactly when the session ends, however the session ends: normally, by a crash
of the guardian, or by a crash of ephx while it rolls back.

**If ephx can't roll a change back, it must refuse it.** Refusing means failing before
anything changes, with a message saying why. Applying a change and hoping for the best is
never acceptable. A user can work around a refusal. A machine that is quietly left changed
corrupts the next user's measurements without anyone noticing.

Before supporting a new command, setting or option, answer these questions. If any answer
is no, ephx refuses it.

1. **Can the old value be read before the change?** Settings that can only be written,
   like `vm.drop_caches`, `net.ipv4.route.flush` or `/proc/sysrq-trigger`, are actions, not
   state. They are refused.
2. **Does writing back what was read restore the old state?** Watch for files whose read
   format differs from their write format: padded bitmasks, `always [madvise] never`
   selections, values that are rounded or clamped. Compare canonical values, the ones read
   back after a write, never the strings the user typed.
3. **Is every side effect captured?** If a change alters more than the setting named (one
   ethtool feature switching others, channels resetting the RSS table, a module pulling in
   dependencies), snapshot all affected state before the change and restore all of it. If
   the side effects can't be enumerated, refuse the change. The kernel is full of them:
   - sysctls that set others (`net.ipv4.ip_forward`) or drop state (`disable_ipv6`) are in
     `shim::SIDE_EFFECTS` and refused
   - sysctls that make the kernel load a module (`tcp_congestion_control`) observe the
     module, see `shim::autoloaded_module`
   - `ip link set down` drops addresses, routes and neighbours, so it is refused where
     they exist (`ip::lost_state`)
   - drivers recreate queues and interrupts for ethtool changes, so the queues' settings
     and the interrupts' affinities (by name, `Key::IrqAffinity`) are observed, and `-L`
     is refused where RSS tables or ntuple rules exist
   - reloading a module loses its devices' configuration, so only modules the session
     loaded may be unloaded, or those of the policy's `reload`, whose interfaces' settings
     are journaled (`module::lost_with`) and whose addresses, routes and stacked devices the
     host must bring back, which the rollback waits for and checks (`Key::Network`)

   An observed key that disappears with the change, like the queue of a NIC, is journaled
   as `(gone)`. The rollback writes its old value back once it exists again.
4. **Is the rollback idempotent?** A crash in the middle of a rollback makes the next
   `ephx` run it again from the start. Restoring an already restored key must do nothing.
5. **Does the change die with the session, or can it be undone after the session's
   processes are killed?** Leftover processes are killed before the rollback. Anything a
   killed process leaves behind, such as pinned BPF objects or netlink-attached XDP
   programs, must be journaled and undone, or the command that creates it refused.

The same holds for options of tools that are already supported. An option ephx doesn't
understand is refused, never passed through to a tool running as root. Only queries on a
fixed list go to the real tool, and they run as the user. A value passed to a tool as root
is checked to be plain (`shim::check_plain`), and paths the user names are opened or
resolved with the user's permissions (`sys::as_caller`).

A setuid program also inherits signal dispositions, limits, umask and its OOM score from
its caller: the guardian and the shims replace them with init's (`sys::reset_inherited`),
and the processes ephx starts as the user get the user's back (`Caller::drop_privileges`).
The guardian takes the machine lock only as root, so the caller can't stop it, writes to
stderr without blocking, and never waits without limit for a lock or a process the caller
controls.

Every attack that was found is a subtest of the VM test, "attacks by a member of the group"
and "a member keeps no machine locked"; add yours there.

Capabilities (`caps`) are the same: a capability belongs to a process and ends with it, so
the question is only what the process can change with it. ephx grants only capabilities
whose effects end with the process (`config::PROCESS_CAPS`: `perfmon`, `net_raw`), and
refuses a policy granting any other. `net_admin`, `sys_admin` or `bpf` would let a process
change the system without asking ephx, `sys_nice` would let it change other processes, and
`ipc_lock` would let it lock SysV shared memory that outlives it. What they would be needed
for goes through a shim (like `ip link set`), a process-scoped setting (like `memlock`,
which raises `RLIMIT_MEMLOCK` instead of granting `ipc_lock`), or the session's socket
(`src/grants.rs`): instead of `bpf` and `net_admin` it hands out a BPF token restricted to
`config::TOKEN_CMDS`, whose programs, maps and links end with the descriptors holding them,
and an AF_XDP socket for processes that can't get `net_raw` from a shim, like those in a user
namespace. Whoever asks there is moved into the session's
cgroup first, so it is stopped before the rollback like every other process.

## How changes flow

A shim parses a command into **keys** (`src/key/`) with new values. All values are
checked against the policy before any is applied. `Shim::apply` (`src/shim/mod.rs`) then
gets the requested keys and the **observed** keys, the others the change may alter: all
settings of the ethtool query, or the modules modprobe loads along. Under the journal lock
it:

1. reads all of them; a key that can't be read is refused, because it couldn't be
   rolled back
2. journals all of them as pending, so that a rollback after a crash from here on, or
   after the shim was killed, restores them whatever they hold then
3. writes the new values
4. reads all of them again and replaces the pending entries with every key that
   changed, holding the values read back, side effects before the requested keys
5. logs each change to the history

`read` returns canonical values: whitespace normalized, and only the selected `[value]`
of selection files.

Before the rollback, `journal::changed_outside` reads every key the session changed. One
that no longer holds what its last change set was changed outside ephx: it is logged, left
alone, and fails the session.

The rollback (`journal::rollback`) then reads each other key in reverse order and:
- does nothing if it is already at the old value
- otherwise writes the old value back and reads it again: a write the kernel accepts
  without restoring the value fails the session

## Adding a setting or a tool

1. **A new kind of state** gets a `Key` variant, read and written in `impl System for Host`
   and shown by `Key::command`. The
   command is the shell command that sets it, as shown in the history. `read` must return
   the canonical form that `write` accepts and that comparisons work on.
2. **A new tool** gets a shim in `src/shim/`. It parses the tool's arguments strictly, maps
   them to keys, refuses everything else, and passes only listed queries through. Register
   it in `Shim::run_tool` and add its name to `src/shim/tools`, the list of shims the NixOS
   module reads too.
3. **The policy** gets an allowlist entry in `config::Rules` if the setting needs one.
   Nothing is allowed by default.
4. **Safety rules** (`Shim::check_*`) apply where a change could lock users out: protected
   interfaces.
5. **Tests:**
   - unit tests for parsing (accepted and refused forms), for rendering the key as a
     command, and for reading its value back
   - a subtest in `test.nix` that changes it inside a session and checks it is restored,
     including after a `kill -9` of the guardian, if the VM can exercise it

## Development

With Rust 1.88 or newer, or in `nix develop`:

```sh
cargo test
cargo clippy --all-targets
cargo fmt
nix build .#checks.x86_64-linux.vm -L
```

The code keeps to small functions with descriptive names, comments only where the code
can't say it, and `todo:` comments for known gaps. A gap in the rollback is marked
`todo(rollback):`; fix it before adding features that depend on the same mechanism.
