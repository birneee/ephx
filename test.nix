# the VM test, on the kernel of `kernelPackages`
{
  pkgs,
  module,
  nrr,
  kernelPackages,
}:
let
  inherit (kernelPackages) kernel;
  # a module of the experiment's own, built out of tree, as a driver under development is
  ownModule = pkgs.stdenv.mkDerivation {
    name = "ephx-own-module";
    src = pkgs.writeTextDir "own.c" ''
      #include <linux/module.h>
      MODULE_LICENSE("GPL");
      static int __init own_init(void) { return 0; }
      static void __exit own_exit(void) {}
      module_init(own_init);
      module_exit(own_exit);
    '';
    nativeBuildInputs = kernel.moduleBuildDependencies;
    makeFlags = kernelPackages.kernelModuleMakeFlags ++ [
      "-C"
      "${kernel.dev}/lib/modules/${kernel.modDirVersion}/build"
      "M=$(PWD)"
      "modules"
    ];
    preBuild = "echo 'obj-m := own.o' > Kbuild";
    installPhase = "install -D own.ko $out/own.ko";
  };
  inherit (import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs) snakeOilPrivateKey snakeOilPublicKey;
  # an experiment as users write it, with sudo, unchanged
  bench = pkgs.writeShellScript "bench" ''
    set -e
    # its arguments, from ephx -c
    test "$#" = 2 && test "$2" = "two words"
    sudo -v
    sudo sysctl -w net.core.rmem_max=67108864
    sysctl -w net.core.wmem_max=33554432
    echo 16777216 | sudo tee /proc/sys/net/core/rmem_max > /dev/null
    sudo sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max'
    test "$(sysctl -n net.core.rmem_max)" = 8388608
    sudo perf stat -a -e cpu-clock true
    test "$(ulimit -l)" = 65536
    sleep 1000 &
  '';
  # asks the session's socket for a token and an AF_XDP socket, from a user namespace
  ask = "ephx check";
  # outside the session: takes the descriptors a session's process passes it, and keeps them
  receiver = pkgs.writeScript "receiver" ''
    #!${pkgs.python3}/bin/python3
    import socket, time
    inbox = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    inbox.bind("\0ephx-receiver")
    _, fds, _, _ = socket.recv_fds(inbox, 16, 4)
    print("received", len(fds), flush=True)
    time.sleep(300)
  '';
  # in the session: asks its socket for an AF_XDP socket and passes it to the receiver
  passer = pkgs.writeScript "passer" ''
    #!${pkgs.python3}/bin/python3
    import socket
    conn = socket.socket(socket.AF_UNIX)
    conn.connect("/run/ephx/socket")
    conn.sendall(b"af_xdp\n")
    reply, fds, _, _ = socket.recv_fds(conn, 512, 1)
    assert reply == b"ok" and fds, reply
    out = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    out.connect("\0ephx-receiver")
    socket.send_fds(out, [b"x"], fds)
  '';
  # RTM_SETLINK of lo without a change mask, which the kernel takes as all flags changing:
  # up, and noarp
  allflags = pkgs.writeScript "allflags" ''
    #!${pkgs.python3}/bin/python3
    import socket, struct, sys
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    ifinfo = struct.pack("BxHiII", 0, 0, socket.if_nametoindex("lo"), 0x1 | 0x80, 0)
    netlink.send(struct.pack("IHHII", 16 + len(ifinfo), 19, 0x1 | 0x4, 1, 0) + ifinfo)
    error = struct.unpack("i", netlink.recv(4096)[16:20])[0]
    print("netlink error", error, "Operation not permitted" if error == -1 else "")
    sys.exit(error != 0)
  '';
  # SETTING of the first NAPI of DEV, by the netdev family's napi-get; with VALUE, sets it by
  # napi-set, as `ynl --family netdev --do napi-set` does
  napi = pkgs.writeScript "napi" ''
    #!${pkgs.python3}/bin/python3
    import socket, struct, sys
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
    def attribute(kind, value):
        data = struct.pack("HH", 4 + len(value), kind) + value
        return data + bytes(-len(data) % 4)
    def send(family, cmd, attributes, flags):
        payload = struct.pack("BBH", cmd, 1, 0) + attributes
        netlink.send(struct.pack("IHHII", 16 + len(payload), family, flags, 1, 0) + payload)
    def messages():
        while True:
            data = netlink.recv(65536)
            while data:
                length, kind = struct.unpack("IH", data[:6])
                yield kind, data[16:length]
                data = data[(length + 3) & ~3:]
    def attributes(payload):
        found, payload = {}, payload[4:]
        while len(payload) >= 4:
            length, kind = struct.unpack("HH", payload[:4])
            found[kind & 0x3fff] = payload[4:length]
            payload = payload[(length + 3) & ~3:]
        return found
    def number(value):
        return struct.unpack("I" if len(value) == 4 else "Q", value)[0]
    send(0x10, 3, attribute(2, b"netdev\0"), 0x1)
    family = struct.unpack("H", attributes(next(messages())[1])[1][:2])[0]
    dev, setting = sys.argv[1], {"defer-hard-irqs": 5, "gro-flush-timeout": 6, "irq-suspend-timeout": 7}[sys.argv[2]]
    send(family, 11, attribute(1, struct.pack("I", socket.if_nametoindex(dev))), 0x301)
    first = None
    for kind, payload in messages():
        if kind in (2, 3):
            break
        first = first or attributes(payload)
    id = number(first[2])
    if len(sys.argv) == 3:
        print(number(first[setting]))
        sys.exit(0)
    value = struct.pack("I" if setting == 5 else "Q", int(sys.argv[3]))
    send(family, 14, attribute(2, struct.pack("I", id)) + attribute(setting, value), 0x1 | 0x4)
    error = struct.unpack("i", next(messages())[1][:4])[0]
    print("napi", id, "netlink error", error, "Operation not permitted" if error == -1 else "")
    sys.exit(error != 0)
  '';
  # in the session: takes a netlink socket of another network namespace, and sets the MTU of
  # its lo, whose index and name are those of an allowed device of the host
  foreign = pkgs.writeScript "foreign" ''
    #!${pkgs.python3}/bin/python3
    import socket, struct
    inbox = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    inbox.bind("\0ephx-foreign")
    _, fds, _, _ = socket.recv_fds(inbox, 16, 1)
    netlink = socket.socket(fileno=fds[0])
    ifinfo = struct.pack("BxHiII", 0, 0, 1, 0, 0) + struct.pack("HHI", 8, 4, 1300)
    netlink.send(struct.pack("IHHII", 16 + len(ifinfo), 19, 0x1 | 0x4, 1, 0) + ifinfo)
    print("netlink error", struct.unpack("i", netlink.recv(4096)[16:20])[0], flush=True)
  '';
  # as root: passes a netlink socket of the network namespace `other` to `foreign`
  sender = pkgs.writeScript "sender" ''
    #!${pkgs.python3}/bin/python3
    import os, socket
    out = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    out.connect("\0ephx-foreign")
    os.setns(os.open("/run/netns/other", os.O_RDONLY), os.CLONE_NEWNET)
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    socket.send_fds(out, [b"x"], [netlink.fileno()])
  '';
  # makes the system calls behind the shims itself, as programs in other languages do
  syscalls = pkgs.runCommandCC "ephx-syscalls" { } "$CC -O2 -Wall -Werror -pthread -o $out ${./tests/syscalls.c}";
  # starts ephx with SIGCHLD ignored, which a setuid program inherits
  ignoring = pkgs.writeScript "ignoring" ''
    #!${pkgs.python3}/bin/python3
    import os, signal
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    os.execvp("ephx", ["ephx", "-c", "true"])
  '';
  # starts ephx with a full pipe as stderr, which nobody reads
  stuck = pkgs.writeScript "stuck" ''
    #!${pkgs.python3}/bin/python3
    import fcntl, os, subprocess
    read, write = os.pipe()
    fcntl.fcntl(write, 1031, 4096)  # F_SETPIPE_SZ
    os.set_blocking(write, False)
    try:
        while True:
            os.write(write, b"x" * 4096)
    except BlockingIOError:
        pass
    os.set_blocking(write, True)
    print("exit", subprocess.run(["ephx", "-c", "true"], stderr=write).returncode, flush=True)
  '';
  # a process started outside the session that keeps its AF_XDP socket
  holder = pkgs.writeScript "holder" ''
    #!${pkgs.python3}/bin/python3
    import socket, time
    conn = socket.socket(socket.AF_UNIX)
    conn.connect("/run/ephx/socket")
    conn.sendall(b"af_xdp\n")
    reply, fds, _, _ = socket.recv_fds(conn, 512, 1)
    assert reply == b"ok" and fds, reply
    print("granted", flush=True)
    time.sleep(300)
  '';
in
pkgs.testers.runNixOSTest {
  name = "ephx";

  nodes.machine =
    { ... }:
    {
      imports = [ module ];
      boot.kernelPackages = kernelPackages;
      programs.ephx = {
        enable = true;
        settings = {
          version = 2;
          protected_netdevs = [ "eth1" ];
          session = {
            stop_timeout = "2s";
            log = {
              max_size = "8K";
              keep = 1;
              max_session_events = 30;
            };
          };
          groups.ephx = {
            sysctl = {
              "net.core.rmem_max" = [
                4096
                268435456
              ];
              "net.core.wmem_max" = [
                4096
                268435456
              ];
              # any value, so also by a program writing its file
              "net.core.netdev_max_backlog" = true;
              # allowed, but an action or with side effects, which ephx refuses anyway
              "vm.drop_caches" = true;
              "net.ipv4.ip_forward" = true;
              "net.ipv4.tcp_congestion_control" = [
                "bbr"
                "cubic"
              ];
            };
            modules = {
              load = {
                dummy = true;
                e1000e = true;
                "/opt/drivers/patched.ko.xz" = true;
                # allowed, but alice could replace it
                "/home/alice/own.ko.xz" = true;
                # the out-of-tree module, wherever it is
                "sha256:${builtins.hashFile "sha256" "${ownModule}/own.ko"}" = true;
              };
              unload.e1000e = true;
            };
            sysfs = {
              "/sys/class/net/lo/queues/rx-0/rps_cpus" = true;
              # allowed, but an alias of a file with side effects
              "/sys/bus/cpu/devices/cpu*/online" = true;
              "/sys/kernel/mm/transparent_hugepage/enabled" = true;
            };
            procfs = {
              "/proc/irq/*/smp_affinity_list" = true;
              # allowed, but a path out of /proc
              "/proc/*/root/tmp/ephx-target" = true;
            };
            netdev =
              let
                everything = {
                  settings = true;
                  af_xdp = true;
                  xdp = true;
                };
              in
              {
                # protected, so nothing anyway
                eth1 = everything;
                lo = everything;
                # no XDP, which only lo takes
                "dummy*".settings = true;
                rss0.settings = true;
                # rx rings only up to 2048, which e1000e would take up to 4096
                eth2.settings = {
                  link = true;
                  rings = {
                    rx = [
                      64
                      2048
                    ];
                    tx = true;
                  };
                  channels = true;
                  coalesce = true;
                  pause = true;
                  features = true;
                  privflags = true;
                  fec = true;
                  ntuple = true;
                  rss = true;
                  napi = true;
                };
              };
            capabilities.perf = [ "perfmon" ];
            rlimits.memlock = "64M";
            bpf_token = {
              cmds = [
                "map_create"
                "prog_load"
                "link_create"
              ];
              maps = [ "xskmap" ];
              progs = [ "xdp" ];
              attachs = [ "xdp" ];
            };
          };
          users.bob.modules.load."*" = true;
          users.carol = {
            sysctl."net.core.rmem_max" = [
              4096
              268435456
            ];
            # any module but dummy, however it is loaded
            modules.load = {
              "*" = true;
              dummy = false;
            };
          };
        };
      };
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "ephx" ];
        openssh.authorizedKeys.keys = [ snakeOilPublicKey ];
      };
      # for nix-run-remote from `client`, which copies programs into alice's own store
      services.openssh.enable = true;
      virtualisation.diskSize = 4096;
      users.users.bob = {
        isNormalUser = true;
        extraGroups = [ "ephx" ];
      };
      # carol has rules only of a [users.carol] section, eve none
      users.users.carol.isNormalUser = true;
      users.users.eve.isNormalUser = true;
      # a NIC with a driver that can be unloaded, configured by systemd-networkd whenever it
      # appears, with a VLAN on top, and with interrupts to pin to either cpu; and one with
      # the same driver that nobody configures, down
      virtualisation.cores = 2;
      virtualisation.qemu.options = [
        "-netdev user,id=reloaded"
        "-device e1000e,netdev=reloaded"
        "-netdev user,id=unconfigured"
        "-device e1000e,netdev=unconfigured"
        # where the test plugs in a NIC with RSS, as q35's root bus takes none
        "-device pcie-root-port,id=port9,chassis=9"
      ];
      # a NIC with RSS the test plugs in later, so that the others keep their names
      systemd.network.links."10-rss0" = {
        matchConfig.MACAddress = "52:54:00:12:35:99";
        linkConfig.Name = "rss0";
      };
      # networkd configures the NICs of the test, nothing else
      networking.useDHCP = false;
      systemd.network = {
        enable = true;
        wait-online.enable = false;
        netdevs."10-vlan7" = {
          netdevConfig = {
            Name = "vlan7";
            Kind = "vlan";
          };
          vlanConfig.Id = 7;
        };
        networks."10-e1000e" = {
          matchConfig.Name = "eth2";
          address = [ "10.9.0.1/24" ];
          vlan = [ "vlan7" ];
          # a default route from QEMU's router advertisements would protect the interface
          networkConfig.IPv6AcceptRA = false;
        };
        networks."10-vlan7" = {
          matchConfig.Name = "vlan7";
          address = [ "10.9.7.1/24" ];
        };
      };
      environment.systemPackages = [
        pkgs.perf
        pkgs.ethtool
      ];
    };

  # nix-run-remote's client, which starts sessions on `machine` over ssh
  nodes.client = {
    environment.systemPackages = [ nrr ];
    # no network in the VM: the installable evaluates to a preloaded store path
    virtualisation.additionalPaths = [
      pkgs.path
      pkgs.bash
    ];
    virtualisation.memorySize = 3072;
    virtualisation.diskSize = 8192;
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    programs.ssh.extraConfig = ''
      BatchMode yes
      StrictHostKeyChecking no
      UserKnownHostsFile /dev/null
    '';
  };

  testScript =
    { nodes, ... }:
    let
      package = nodes.machine.programs.ephx.package;
    in
    ''
    import json, shlex

    # BPF tokens are of Linux 6.9 and newer
    tokens = ${if pkgs.lib.versionAtLeast kernel.version "6.9" then "True" else "False"}
    # napi-set's settings are of Linux 6.13 and newer
    napis = ${if pkgs.lib.versionAtLeast kernel.version "6.13" then "True" else "False"}

    def as_user(user, command):
        return f"su - {user} -c {shlex.quote(command)}"

    def sysctl(name):
        return machine.succeed(f"sysctl -n {name}").strip()

    def session():
        return json.loads(machine.succeed("cat /run/ephx/session.json"))

    def wait_session_gone():
        machine.wait_until_fails("test -e /run/ephx/session.json", timeout=30)

    machine.wait_for_unit("multi-user.target")
    rmem, wmem = sysctl("net.core.rmem_max"), sysctl("net.core.wmem_max")

    with subtest("an unchanged script runs, and everything is rolled back"):
        out = machine.succeed(as_user("alice", "ephx -c ${bench} one 'two words' 2>&1"))
        print(out)
        assert sysctl("net.core.rmem_max") == rmem
        assert sysctl("net.core.wmem_max") == wmem
        machine.fail("pgrep -u alice sleep")
        history = machine.succeed(as_user("alice", "ephx history"))
        print(history)
        # sudo is no part of what ran; tee and the shell write the file themselves
        assert "write(/proc/sys/net/core/rmem_max, 67108864)" in history
        assert "write(/proc/sys/net/core/rmem_max, 16777216)" in history
        assert "write(/proc/sys/net/core/rmem_max, 8388608)" in history
        assert "rollback  4 ok" in history
        verbose = machine.succeed(as_user("alice", "ephx history -v"))
        assert "rollback  sysctl -w net.core.rmem_max=" in verbose
        assert "perf stat" in history and "exit 0" in history
        assert "stop      1 left" in history

    with subtest("only users the policy has rules for run ephx, which everyone may execute"):
        for args in ["-c true", "--help", "history -a", "bogus"]:
            status, out = machine.execute(as_user("eve", f"ephx {args} 2>&1"))
            assert status == 1 and out.strip() == "ephx: eve has no rules in /etc/ephx.toml", out
        machine.succeed("! test -e /run/ephx/session.json && ! grep -rqsF '\"user\":\"eve\"' /var/log/ephx")
        out = machine.succeed(as_user("carol", "ephx -c sh -c 'echo 8388608 > /proc/sys/net/core/rmem_max && cat /proc/sys/net/core/rmem_max'"))
        assert out.split()[-1] == "8388608", out
        assert sysctl("net.core.rmem_max") == rmem
        assert "write(/proc/sys/net/core/rmem_max, 8388608)" in machine.succeed(as_user("carol", "ephx history -n 1"))

    with subtest("sudo and perf are ephx in the session only, by any path"):
        perf = machine.succeed("readlink -f $(command -v perf)").strip()
        sudo = "/run/wrappers/bin/sudo"
        script = f"{sudo} id -u; {perf} stat -a -e cpu-clock true 2>&1 | grep -c cpu-clock; {sudo} grep CapAmb /proc/self/status"
        out = machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)}")).split()
        uid = machine.succeed("id -u alice").strip()
        assert out[:2] == [uid, "1"] and out[3] == "0000000000001000", out
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        assert "perf stat -a -e cpu-clock true" in history, history
        # nothing of it on the host, while a session runs or after
        machine.succeed("test -u /run/wrappers/bin/sudo && ! grep -q /run/ephx/programs /proc/self/mountinfo")
        experiment = shlex.quote(as_user("alice", "ephx -c sleep 10"))
        machine.succeed(f"setsid -f sh -c {experiment} >/dev/null 2>&1")
        machine.wait_until_succeeds("test -e /run/ephx/session.json", timeout=30)
        machine.succeed(f"! grep -q -e /run/ephx/programs -e {perf} /proc/self/mountinfo")
        machine.fail(as_user("alice", "sudo -n true"))
        wait_session_gone()

    with subtest("NIX_REMOTE's chroot store is at /nix/store in the session, without setuid programs"):
        hello = "/nix/store/" + "a" * 32 + "-hello/bin/hello"
        machine.succeed(as_user("alice", f"mkdir -p ~/root{hello.rsplit('/', 1)[0]} && printf '#!/bin/sh\\necho hello\\n' > ~/root{hello} && chmod 755 ~/root{hello}"))
        perf = machine.succeed("readlink -f $(command -v perf)").strip()
        # the guardian resolves a relative write by the process's directory, in the session's own root
        script = f"{hello}; findmnt -no OPTIONS /run/wrappers | grep -c nosuid; sudo id -u; {perf} stat -a -e cpu-clock true 2>&1 | grep -c cpu-clock; cd /proc/sys/net/core && echo 8388608 > rmem_max && cat rmem_max"
        nix_remote = "local?root=%2Fhome%2Falice%2Froot"
        out = machine.succeed(as_user("alice", f"NIX_REMOTE={shlex.quote(nix_remote)} ephx -c bash -c {shlex.quote(script)}"))
        uid = machine.succeed("id -u alice").strip()
        assert out.split() == ["hello", "1", uid, "1", "8388608"], out
        assert sysctl("net.core.rmem_max") == rmem
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        assert "write(/proc/sys/net/core/rmem_max, 8388608)" in history, history
        machine.succeed("! grep -q /run/ephx/root /proc/self/mountinfo")
        machine.fail(f"test -e {hello}")
        # a module of the store is loaded from where it is on the host, which the user could
        # replace, so only with `modules.load."*"`
        host_module = machine.succeed("modinfo -n dummy").strip()
        module = "/nix/store/" + "b" * 32 + "-dummy/" + host_module.rsplit("/", 1)[1]
        script = f"insmod {module} && grep -c '^dummy ' /proc/modules"
        def load_store_module(user):
            machine.succeed(as_user(user, f"mkdir -p ~/root{module.rsplit('/', 1)[0]}"))
            machine.succeed(f"install -o {user} {host_module} /home/{user}/root{module}")
            command = f"NIX_REMOTE=/home/{user}/root ephx -c bash -c {shlex.quote(script)} 2>&1"
            status, out = machine.execute(as_user(user, command))
            machine.fail("grep -q '^dummy ' /proc/modules")
            return status, out
        status, out = load_store_module("alice")
        assert status != 0 and "is not allowed" in out, out
        machine.succeed(f"cp {host_module} /home/alice/own.ko.xz")
        out = machine.fail(as_user("alice", "ephx -c insmod /home/alice/own.ko.xz 2>&1"))
        assert "could be replaced by someone but root through /home/alice;" in out, out
        status, out = load_store_module("bob")
        assert status == 0 and "1" in out.splitlines(), out
        history = machine.succeed(as_user("bob", "ephx history -n 1"))
        assert f"finit_module: insmod /home/bob/root{module}" in history, history
        # the setuid copy of ephx, which replaces programs, runs nothing else as root, where
        # the store could add libraries below the host's store paths
        command = f"NIX_REMOTE={shlex.quote(nix_remote)} ephx -c /run/ephx/programs/ephx --shim insmod /etc/hostname 2>&1"
        out = machine.fail(as_user("alice", command))
        assert "run ephx's commands outside it" in out, out
        # a store that isn't the caller's is refused
        machine.succeed("mkdir -p /var/lib/other/nix/store")
        out = machine.fail(as_user("alice", "NIX_REMOTE=/var/lib/other ephx -c true 2>&1"))
        assert "no directory of yours" in out, out

    with subtest("nix-run-remote starts a session with a program of its store"):
        client.succeed("install -D -m 600 ${snakeOilPrivateKey} /root/.ssh/id_ecdsa")
        machine.wait_for_open_port(22)
        client.wait_until_succeeds("ssh alice@machine true", timeout=60)
        before = machine.succeed("ethtool -g eth2 | grep -A4 Current")
        def nrr(command):
            return f"nrr --host-setuid alice@machine path:${pkgs.path}#bash -c ephx -c {command} < /dev/null"
        rings = shlex.quote("ethtool -G eth2 rx 1024 && ethtool -g eth2 | grep -A1 Current | tail -1")
        # without a timeout, as the driver runs those in the background, where reading the
        # console stops nrr
        out = client.succeed(nrr(f"sh -c {rings}"))
        assert out.split() == ["RX:", "1024"], out
        assert machine.succeed("ethtool -g eth2 | grep -A4 Current") == before
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        assert " ok " in history.splitlines()[0] and "ETHTOOL_MSG_RINGS_SET eth2: rx 1024" in history, history
        # a lost connection stops the session's programs, so the session ends and rolls back
        client.succeed(nrr("sleep 600") + " > /dev/null 2>&1 &")
        machine.wait_until_succeeds("pgrep -u alice -x sleep", timeout=120)
        client.succeed("pkill -KILL -x nrr; pkill -KILL -x ssh")
        machine.wait_until_fails("pgrep -u alice -x sleep", timeout=60)
        machine.wait_until_succeeds(as_user("alice", "ephx history -n 1 | grep -v running | grep -q sleep"), timeout=30)

    with subtest("a chroot store on a host without /nix is bound at /nix/store"):
        # /nix hidden in a mount namespace of its own, where only static programs run
        bare = "/opt/bare"
        machine.succeed(f"install -D -m 755 ${pkgs.pkgsStatic.busybox}/bin/busybox {bare}/busybox && ln -s busybox {bare}/sh")
        machine.succeed(f"install -o root -g root -m 4755 ${package}/bin/ephx {bare}/ephx")
        policy = 'version = 2\n[groups.ephx]\nsysctl = { "net.core.rmem_max" = [4096, 268435456] }\n'
        machine.succeed(f"printf %s {shlex.quote(policy)} > {bare}/ephx.toml")
        busybox = "/nix/store/" + "c" * 32 + "-busybox/bin/busybox"
        machine.succeed(as_user("alice", f"mkdir -p ~/bare{busybox.rsplit('/', 1)[0]}"))
        machine.succeed(f"install -o alice -m 755 {bare}/busybox /home/alice/bare{busybox}")
        script = f"{busybox} ls /nix/store; {busybox} grep -c ' /nix/store .* overlay ' /proc/self/mountinfo; echo 8388608 > /proc/sys/net/core/rmem_max && {busybox} cat /proc/sys/net/core/rmem_max"
        bare_session = f"NIX_REMOTE=/home/alice/bare {bare}/ephx -c {busybox} sh -c {shlex.quote(script)}"
        b = f"{bare}/busybox"
        setup = (
            f"{b} mkdir /tmp/bare-etc && {b} cp -L /etc/passwd /etc/group /etc/shadow {bare}/ephx.toml /tmp/bare-etc && "
            f"{b} mount --bind /tmp/bare-etc /etc && {b} mount -t tmpfs none /nix && "
            f"{b} su -s {bare}/sh alice -c {shlex.quote(bare_session)}"
        )
        out = machine.succeed(f"unshare -m {bare}/sh -c {shlex.quote(setup)}")
        assert out.split() == ["c" * 32 + "-busybox", "0", "8388608"], out
        assert sysctl("net.core.rmem_max") == rmem
        assert "write(/proc/sys/net/core/rmem_max, 8388608)" in machine.succeed(as_user("alice", "ephx history -n 1"))

    with subtest("a module built out of tree loads where any module may, and is unloaded again"):
        machine.succeed("install -o bob ${ownModule}/own.ko /home/bob/own.ko")
        out = machine.succeed(as_user("bob", "ephx -c sh -c 'insmod ~/own.ko && grep -c \"^own \" /proc/modules'"))
        assert out.strip() == "1", out
        machine.fail("grep -q '^own ' /proc/modules")
        assert "finit_module: insmod /home/bob/own.ko" in machine.succeed(as_user("bob", "ephx history -n 1"))
        # its own false refuses dummy, by the name its file holds, also copied elsewhere
        machine.succeed("install -o carol $(modinfo -n dummy) /home/carol/renamed.ko.xz")
        for module in ["$(modinfo -n dummy)", "~/renamed.ko.xz"]:
            status, out = machine.execute(as_user("carol", f"ephx -c insmod {module} 2>&1"))
            assert status != 0 and "module dummy is not allowed" in out, out
        # without it, a file must be listed, also one only root could have put there, as in the
        # sticky /tmp
        machine.succeed("install $(modinfo -n dummy) /tmp/dummy.ko.xz")
        status, out = machine.execute(as_user("alice", "ephx -c insmod /tmp/dummy.ko.xz 2>&1"))
        assert status != 0 and "module /tmp/dummy.ko.xz is not allowed, by its file or its hash sha256:" in out, out
        # or its hash: loaded from root's copy, also where alice could replace the file, and
        # unloaded by alice, as the session loaded it
        machine.succeed("install -o alice ${ownModule}/own.ko /home/alice/own.ko")
        script = "insmod ~/own.ko && grep -c '^own ' /proc/modules && sudo rmmod own"
        out = machine.succeed(as_user("alice", f"ephx -c sh -c {shlex.quote(script)}"))
        assert out.strip() == "1", out
        machine.fail("grep -q '^own ' /proc/modules")
        history = machine.succeed(as_user("alice", "ephx history -v -n 1"))
        assert " ok " in history.splitlines()[0] and "applied:  insmod /run/ephx/modules/sha256-" in history, history
        # the hash is the decompressed module's: in the kernel's format, xz here, kmod makes
        # finit_module, in another it decompresses the module itself and makes init_module
        assert machine.succeed("cat /sys/module/compression").strip() == "xz"
        machine.succeed(as_user("alice", "mkdir ~/c && ${pkgs.xz}/bin/xz -c ~/own.ko > ~/c/own.ko.xz && ${pkgs.zstd}/bin/zstd -q ~/own.ko -o ~/c/own.ko.zst"))
        for compressed, call in [("c/own.ko.xz", "finit_module: insmod /home/alice/c/own.ko.xz"), ("c/own.ko.zst", "init_module: insmod -")]:
            out = machine.succeed(as_user("alice", f"ephx -c sh -c 'insmod ~/{compressed} && grep -c \"^own \" /proc/modules'"))
            assert out.strip() == "1", out
            machine.fail("grep -q '^own ' /proc/modules")
            history = machine.succeed(as_user("alice", "ephx history -n 1"))
            assert " ok " in history.splitlines()[0] and call in history and "rmmod own: ok" in history, history
        # an image is never allowed by its name, which whoever built it chose
        machine.succeed("${pkgs.xz}/bin/xz -dc $(modinfo -n dummy) | ${pkgs.zstd}/bin/zstd -q -o /tmp/dummy.ko.zst")
        status, out = machine.execute(as_user("alice", "ephx -c insmod /tmp/dummy.ko.zst 2>&1"))
        assert status != 0 and "the module image of init_module, which has no file the policy could name, is allowed only by its hash sha256:" in out, out

    with subtest("a second user gets told who holds the machine"):
        machine.execute(as_user("alice", "ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=67108864; sleep 300'") + " >/dev/null 2>&1 &")
        machine.wait_until_succeeds("grep -q '\"new\": \"67108864\"' /run/ephx/session.json", timeout=30)
        status, out = machine.execute(as_user("bob", "ephx -c true 2>&1"))
        print(out)
        assert status == 75, status
        assert "in use by alice" in out
        print(machine.succeed(as_user("bob", "ephx status")))

    with subtest("a killed guardian is cleaned up by the next ephx"):
        machine.succeed(f"kill -9 {session()['pid']}")
        assert "stale" in machine.succeed(as_user("bob", "ephx status"))
        machine.succeed(as_user("bob", "ephx -c true"))
        assert sysctl("net.core.rmem_max") == rmem
        machine.fail("pgrep -u alice sleep")
        assert "crashed" in machine.succeed(as_user("bob", "ephx history -a"))

    def change_outside(value):
        experiment = as_user("alice", "ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=67108864; sleep 3'")
        background = shlex.quote(f"{experiment} >/tmp/outside 2>&1; echo exit=$? >> /tmp/outside")
        machine.succeed(f"setsid -f sh -c {background} >/dev/null 2>&1")
        machine.wait_until_succeeds("grep -q '\"new\": \"67108864\"' /run/ephx/session.json", timeout=30)
        machine.succeed(f"sysctl -w net.core.rmem_max={value}")
        wait_session_gone()
        machine.wait_until_succeeds("grep -q exit= /tmp/outside", timeout=30)
        out = machine.succeed("cat /tmp/outside")
        print(out)
        assert "exit=0" not in out and f"changed outside ephx to {value}" in out
        assert sysctl("net.core.rmem_max") == value
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        print(history)
        assert "failed" in history and f"changed outside ephx to {value}" in history

    with subtest("a change from outside fails the session and is kept"):
        change_outside("1234567")
        machine.succeed(f"sysctl -w net.core.rmem_max={rmem}")

    with subtest("a change from outside back to the old value fails the session too"):
        change_outside(rmem)

    with subtest("what the policy forbids is refused"):
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo sysctl -w kernel.panic=1'"))
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=1'"))
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo ethtool -G eth1 rx 128'"))
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo sh -c \"cat /etc/shadow\"'"))
        # nothing reaches a tool running as root, or a file read as root, unchecked
        for command in [
            "sudo sysctl -p /dev/null net/../../etc/shadow",
            "sudo sysctl net/../../etc/shadow",
            "sudo sysctl -f /etc/shadow",
        ]:
            status, out = machine.execute(as_user("alice", f"ephx -c bash -c {shlex.quote(command)} 2>&1"))
            assert status != 0 and "root:" not in out, out
        assert "root:" not in machine.execute(as_user("alice", "ephx --shim sysctl -- -p /dev/null net/../../etc/shadow 2>&1"))[1]
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo -i'"))
        history = machine.succeed(as_user("alice", "ephx history"))
        assert "refused   ETHTOOL_MSG_RINGS_SET eth1: rx 128: eth1 is protected" in history
        assert "kernel.panic is not allowed" in history

    with subtest("attacks by a member of the group get no root and change nothing"):
        core_pattern, ip_forward = sysctl("kernel.core_pattern"), sysctl("net.ipv4.ip_forward")
        fastopen_key = sysctl("net.ipv4.tcp_fastopen_key")
        machine.succeed("echo 'kernel.core_pattern=|/tmp/pwn' > /tmp/evil.conf && chmod 644 /tmp/evil.conf")
        machine.succeed("echo 'net.ipv4.conf.//.ip_forward=1' > /tmp/dots.conf && chmod 644 /tmp/dots.conf")
        machine.succeed("ln -sf /etc/shadow /tmp/shadow.conf && echo root > /tmp/ephx-target")
        # a perf of alice's own, first in PATH, which reports the capabilities it runs with
        machine.succeed("mkdir -p /home/alice/bin && printf '#!/bin/sh\\necho fake perf; grep CapAmb /proc/self/status\\n' > /home/alice/bin/perf && chmod 755 /home/alice/bin/perf && chown -R alice /home/alice/bin")
        for command in [
            # options that make the real tool write or read as root, combined or abbreviated
            "sudo sysctl -qp /tmp/evil.conf",
            "sudo sysctl -ep /tmp/evil.conf",
            "sudo sysctl --lo=/tmp/evil.conf",
            "sudo ethtool -d eth1 raw on file /etc/shadow",
            "sudo modprobe -c -C /etc/shadow",
            # files read as root
            "sudo sysctl -p /tmp/shadow.conf",
            # sysctl names and paths that leave /proc/sys, or reach a file with side effects
            "sudo sysctl -w net.ipv4.conf.//.ip_forward=1",
            "sudo sysctl -p /tmp/dots.conf",
            "echo 1 | sudo tee /proc/sys/net/ipv4/conf/./../ip_forward",
            "echo 0 | sudo tee /sys/bus/cpu/devices/cpu1/online",
            "echo pwned | sudo tee /proc/self/root/tmp/ephx-target",
            # values that aren't what ephx checks
            "sudo sh -c 'echo -e \"\\x31\" > /sys/class/net/lo/queues/rx-0/rps_cpus'",
            "sudo ip link set dev lo mtu -1",
            "sudo ethtool -K dummy0 gro -x",
            # an FEC encoding e1000e couldn't show it is set to
            "sudo ethtool --set-fec eth2 encoding rs",
            # capabilities for a program of the same name
            "sudo ~/bin/perf",
            "PATH=$HOME/bin:$PATH ephx --shim perf --",
            # values of sysctls only root may read
            "sudo sysctl -w net.core.rmem_max=8192 net.ipv4.tcp_fastopen_key",
        ]:
            status, out = machine.execute(as_user("alice", f"ephx -c bash -c {shlex.quote(command)} 2>&1"))
            print(command, "->", status, out)
            # alice's own perf may run, as alice, but never with capabilities
            assert "root:" not in out, out
            # perfmon (38) only for the policy's perf, the confined CAP_NET_ADMIN for all of the session
            ambient = [int(line.split()[1], 16) for line in out.splitlines() if line.startswith("CapAmb")]
            assert all(not caps & 1 << 38 for caps in ambient), out
            assert not fastopen_key or fastopen_key not in out, out
        assert sysctl("kernel.core_pattern") == core_pattern
        assert sysctl("net.ipv4.ip_forward") == ip_forward
        assert machine.succeed("cat /sys/devices/system/cpu/cpu1/online").strip() == "1"
        assert machine.succeed("cat /tmp/ephx-target").strip() == "root"
        assert "root:" not in machine.succeed("cat /var/log/ephx/history*.jsonl")
        # another member, outside the session, is refused without blocking it
        experiment = shlex.quote(as_user("alice", "ephx -c bash -c 'sleep 10'"))
        machine.succeed(f"setsid -f sh -c {experiment} >/dev/null 2>&1")
        machine.wait_until_succeeds("test -e /run/ephx/session.json", timeout=30)
        machine.fail(as_user("bob", "echo 8192 | ephx --shim tee -- /proc/sys/net/core/rmem_max"), timeout=10)
        wait_session_gone()
        # control characters in a command line reach no terminal raw
        machine.execute(as_user("alice", "ephx -c bash -c " + shlex.quote("sudo sysctl -w kernel.panic\x1b[2J=1")))
        assert "\x1b" not in machine.succeed(as_user("alice", "ephx history -n 1"))

    with subtest("a member keeps no machine locked, and sees nothing only root may"):
        # what a setuid program inherits: an ignored SIGCHLD, a full pipe as stderr, a limit
        machine.succeed(as_user("alice", "${ignoring}"), timeout=60)
        assert "exit 0" in machine.succeed(as_user("alice", "${stuck}"), timeout=60)
        machine.succeed(as_user("alice", "ulimit -f 1; ephx -c sudo sysctl -w net.core.rmem_max=8192"), timeout=60)
        assert sysctl("net.core.rmem_max") == rmem
        assert "machine free" in machine.succeed(as_user("alice", "ephx status"))
        assert " ok " in machine.succeed(as_user("alice", "ephx history -n 1")).splitlines()[0]
        # paths only root may follow are refused without what lies behind them
        for command in ["echo | ephx --shim sudo -- tee /proc/1/cwd/x", "ephx --shim insmod -- /root/x.ko"]:
            status, out = machine.execute(as_user("alice", command + " 2>&1"))
            assert status != 0 and "leads to" not in out and "is not a file" not in out, out
        out = machine.execute(as_user("alice", "ephx -c bash -c 'sudo modprobe dummy \"numdummies=1;id\"' 2>&1"))[1]
        assert "not name=value" in out, out
        assert machine.succeed("stat -c %a /var/log/ephx/history.jsonl").strip() == "600"

    with subtest("values that read back unlike they are written are rolled back"):
        rps = "/sys/class/net/lo/queues/rx-0/rps_cpus"
        thp = "/sys/kernel/mm/transparent_hugepage/enabled"
        before = machine.succeed(f"cat {rps} {thp}")
        # written as 01, read as 1; written as never, read as `always madvise [never]`
        script = f"echo 01 | sudo tee {rps} && echo never | sudo tee {thp} && grep -q '\\[never\\]' {thp}"
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)}"))
        assert machine.succeed(f"cat {rps} {thp}") == before
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        print(history)
        assert " ok " in history.splitlines()[0]

    with subtest("ip link settings are rolled back, other ip changes refused"):
        before = machine.succeed("ip -j link show dev lo")
        script = "sudo ip link set dev lo mtu 1400 promisc on && ip link set lo txqlen 500 && ip link show lo | grep -q 'mtu 1400'"
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)}"))
        assert machine.succeed("ip -j link show dev lo") == before
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo ip addr add 10.9.9.9/32 dev lo'"))
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo ip link set dev eth1 mtu 1400'"))
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo ip link s lo name foo'"))
        history = machine.succeed(as_user("alice", "ephx history -v -n 4"))
        print(history)
        assert "rollback  ip link set dev lo mtu 65536: ok" in history
        assert "RTM_NEWLINK lo: mtu 1400 promisc on" in history
        assert "eth1 is protected" in history

    with subtest("the session's socket grants a token and AF_XDP sockets, and stops who asked"):
        machine.fail(as_user("alice", "${ask}"))
        experiment = shlex.quote(as_user("alice", "ephx -c bash -c 'sleep 20'"))
        machine.succeed(f"setsid -f sh -c {experiment} >/dev/null 2>&1")
        machine.wait_until_succeeds("test -S /run/ephx/socket", timeout=30)
        status, out = machine.execute(as_user("alice", "${ask}"))
        print(out)
        assert "af_xdp: granted" in out and ("token: granted" in out) == tokens and status == (not tokens), out
        # another user can't even connect, so asks cost the session nothing
        machine.fail(as_user("bob", "${ask}"))
        assert machine.succeed("stat -c '%U %a' /run/ephx/socket").strip() == "alice 600"
        # no token while alice could pin what it creates where it would outlive the session
        machine.succeed("mkdir -p /tmp/bpffs && mount -t bpf bpf /tmp/bpffs && chmod 1777 /tmp/bpffs")
        status, out = machine.execute(as_user("alice", "${ask}"))
        assert status == 1 and "could be pinned" in out and "af_xdp: granted" in out, out
        machine.succeed("umount /tmp/bpffs")
        asking = shlex.quote(as_user("alice", "${holder}"))
        machine.succeed(f"setsid -f sh -c {asking} >/tmp/holder 2>&1")
        machine.wait_until_succeeds("grep -q granted /tmp/holder", timeout=30)
        machine.succeed("pgrep -u alice -f holder")
        wait_session_gone()
        machine.fail("pgrep -u alice -f holder")
        machine.fail("test -e /run/ephx/socket")
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        print(history)
        assert ("grant     token to" in history) == tokens and "grant     af_xdp to" in history, history
        assert "bob" not in history
        assert " ok " in history.splitlines()[0]

    with subtest("what the socket handed out ends with the session, also passed on outside it"):
        receiving = shlex.quote(as_user("alice", "${receiver}"))
        machine.succeed(f"setsid -f sh -c {receiving} >/tmp/receiver 2>&1")
        machine.wait_until_succeeds("grep -q ephx-receiver /proc/net/unix", timeout=30)
        machine.succeed(as_user("alice", "ephx -c ${passer}"), timeout=60)
        assert "received 1" in machine.succeed("cat /tmp/receiver")
        machine.fail("pgrep -u alice -f receiver")
        history = machine.succeed(as_user("alice", "ephx history -v -n 1"))
        print(history)
        assert "(socket:[" in history and " ok " in history.splitlines()[0], history

    with subtest("the session's capability and what the socket hands out reach only the policy's devices"):
        # the protected eth1 is none of them
        script = "${syscalls} xsk-bind lo && ! ${syscalls} xsk-bind eth1"
        if tokens:
            script += " && ${syscalls} xdp-link lo && ! ${syscalls} xdp-link eth1"
        out = machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)} 2>&1"))
        assert "bind: Operation not permitted" in out, out
        assert ("BPF_LINK_CREATE: Operation not permitted" in out) == tokens, out
        # busy poll options, which need CAP_NET_ADMIN, set by the guardian on the socket it hands out
        script = "${syscalls} busy-poll 64 && ! ${syscalls} busy-poll 70000"
        out = machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)} 2>&1"))
        assert "budget 64 prefer 1" in out and "N from 1 to 65535" in out, out
        # ephx traces who asks while it acts on it by pid, which a debugger's tracing prevents
        traced = "${pkgs.strace}/bin/strace -o /dev/null ${syscalls} xsk-bind lo"
        status, out = machine.execute(as_user("alice", f"ephx -c {traced} 2>&1"))
        assert status != 0 and "a debugger holds that" in out, out
        # credentials with the capability, registered as an io_uring personality, would carry it
        # out of the session
        machine.succeed(as_user("alice", "${syscalls} personality"))
        status, out = machine.execute(as_user("alice", "ephx -c ${syscalls} personality 2>&1"))
        assert status != 0 and "personality: Operation not permitted" in out, out
        # a request on a netlink socket of another network namespace, to its lo
        machine.succeed("ip netns add other")
        receiving = shlex.quote(as_user("alice", "ephx -c ${foreign}"))
        machine.succeed(f"setsid -f sh -c {receiving} >/tmp/foreign 2>&1")
        machine.wait_until_succeeds("grep -q ephx-foreign /proc/net/unix", timeout=30)
        machine.succeed("${sender}")
        machine.wait_until_succeeds("grep -q 'netlink error' /tmp/foreign", timeout=30)
        wait_session_gone()
        assert "netlink error -1" in machine.succeed("cat /tmp/foreign")
        assert "mtu 65536" in machine.succeed("ip netns exec other ip link show lo")
        machine.succeed("ip netns del other")

    with subtest("a module loaded before is replaced for the session and put back as it was"):
        def affinity(name):
            return f"/proc/irq/$(grep -lx {name} /sys/kernel/irq/*/actions | cut -d/ -f5)/smp_affinity_list"
        def vector_affinity(dev, vector):
            irq = f"for i in $(ls /sys/class/net/{dev}/device/msi_irqs); do [ $(($(cat /sys/kernel/irq/$i/hwirq) % 2048)) = {vector} ] && echo $i; done"
            return f"/proc/irq/$({irq})/smp_affinity_list"
        configured = f"ip -br addr show | grep -E '^(eth2|vlan7)' | grep 10.9.0.1/24 | wc -l; ip -4 -br addr show dev vlan7; ip route show dev vlan7; ethtool -g eth2 | grep -A4 Current; ethtool -k eth2 | grep generic-receive; ethtool -a eth2 | grep -E '^(RX|TX):'; ip -br link show dev eth3 | cut -c-30; cat {affinity('eth2-rx-0')} {affinity('eth2-tx-0')} {vector_affinity('eth3', 0)}; cat /sys/class/net/eth2/tx_queue_len"
        machine.wait_until_succeeds("ip -4 addr show dev vlan7 | grep -q 10.9.7.1", timeout=60)
        machine.succeed(f"ethtool -G eth2 rx 512 && ethtool -K eth2 gro off && ethtool -A eth2 rx off && echo 1 > {affinity('eth2-rx-0')}")
        # pinned while it was up, so the interrupt has no name now
        machine.succeed(f"ip link set eth3 up && echo 1 > {vector_affinity('eth3', 0)} && ip link set eth3 down")
        machine.wait_until_succeeds("ip route show dev vlan7 | grep -q 10.9.7.0/24", timeout=60)
        before = machine.succeed(configured)
        print(before)
        # a build of the session's own, in a file not named like the module
        machine.succeed("install -D $(modinfo -n e1000e) /opt/drivers/patched.ko.xz")
        script = "sudo rmmod e1000e && test ! -e /sys/class/net/eth2 && sudo insmod /opt/drivers/patched.ko.xz &&sleep 3 && sudo ethtool -G eth2 rx 1024 && sudo ethtool -A eth2 tx off && sudo ip link set eth2 txqueuelen 500"
        # pinned by the interrupt's name, as the hand-pinned one the swap loses
        pin = f" && sudo sh -c \"echo 1 > {affinity('eth2-tx-0')}\" && ephx status > ~/status"
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script + pin)}"))
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        print(history)
        after = machine.succeed(configured)
        assert after == before, after
        assert " ok " in history.splitlines()[0]
        assert "settings changed along" in history and "ethtool -K eth2" not in history
        assert "ethtool -K eth2" in machine.succeed(as_user("alice", "ephx history -v -n 1"))
        status = machine.succeed("cat /home/alice/status")
        for pinned in ["the interrupt eth2-rx-0", "the interrupt eth2-tx-0", "vector 0 of eth3"]:
            assert f"pin {pinned} to cpus 1" in status, status
        # a script that unloads its own build again and forgets the host's driver
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script + ' && sudo rmmod e1000e')}"))
        after = machine.succeed(configured)
        assert after == before, after
        assert " ok " in machine.succeed(as_user("alice", "ephx history -n 1")).splitlines()[0]
        # the kernel kept the affinity ephx restored while eth3 was down
        machine.succeed("ip link set eth3 up")
        assert machine.succeed(f"cat {vector_affinity('eth3', 0)}").strip() == "1"
        machine.succeed("ip link set eth3 down")

    with subtest("actions are refused even when allowed"):
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo sysctl -w vm.drop_caches=3'"))
        assert "is an action" in machine.succeed(as_user("alice", "ephx history -n 1"))

    with subtest("programs that make the syscalls themselves get what the commands get"):
        machine.fail("grep -q '^dummy ' /proc/modules")
        state = "ethtool -g eth2 | grep -A4 Current; ethtool -a eth2; grep -c '^dummy ' /proc/modules || true; cat /proc/sys/net/core/netdev_max_backlog /sys/class/net/lo/queues/rx-0/rps_cpus; ip link show lo | head -1"
        def rollbacks(history):
            return [line for line in history.splitlines() if line.startswith("    rollback  ")]
        for bash, program, inside, call in [
            ("sudo sysctl -w net.core.netdev_max_backlog=2000", "${syscalls} write /proc/sys/net/core/netdev_max_backlog 2000",
             "test $(sysctl -n net.core.netdev_max_backlog) = 2000",
             "write(/proc/sys/net/core/netdev_max_backlog, 2000)"),
            # rps_cpus checks the writer's capabilities, which the guardian has
            ("echo 1 > /sys/class/net/lo/queues/rx-0/rps_cpus", "${syscalls} write /sys/class/net/lo/queues/rx-0/rps_cpus 1",
             "grep -q 1 /sys/class/net/lo/queues/rx-0/rps_cpus",
             "write(/sys/class/net/lo/queues/rx-0/rps_cpus, 1)"),
            # from a thread that isn't the process's first
            ("sudo sysctl -w net.core.netdev_max_backlog=2000", "${syscalls} thread-write /proc/sys/net/core/netdev_max_backlog 2000",
             "test $(sysctl -n net.core.netdev_max_backlog) = 2000",
             "write(/proc/sys/net/core/netdev_max_backlog, 2000)"),
            ("sudo modprobe dummy", "${syscalls} load $(modinfo -n dummy)",
             "grep -q '^dummy ' /proc/modules",
             "finit_module: insmod /nix/store/"),
            ("sudo modprobe dummy && sudo rmmod dummy", "sudo modprobe dummy && ${syscalls} unload dummy",
             "! grep -q '^dummy ' /proc/modules",
             "delete_module: rmmod dummy"),
        ]:
            before = machine.succeed(state)
            histories = []
            for command in [bash, program]:
                machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(command + ' && ' + inside)}"))
                assert machine.succeed(state) == before, command
                history = machine.succeed(as_user("alice", "ephx history -v -n 1"))
                print(history)
                assert " ok " in history.splitlines()[0], history
                histories.append(history)
            assert rollbacks(histories[0]) == rollbacks(histories[1]), histories
            assert call in histories[1], histories[1]
        for command in ["sudo modprobe nbd", "${syscalls} load $(modinfo -n nbd)"]:
            status, out = machine.execute(as_user("alice", f"ephx -c bash -c {shlex.quote(command)} 2>&1"))
            print(out)
            assert status != 0, out
            assert "refused" in machine.succeed(as_user("alice", "ephx history -n 1"))
        # the shim's refusal shows in the program's stderr, then its EPERM
        assert "not allowed" in out and "errno 1)" in out, out
        machine.fail("grep -q '^nbd ' /proc/modules")
        # a file the policy doesn't allow can't be opened, a value it doesn't allow not written
        panic = sysctl("kernel.panic")
        status, out = machine.execute(as_user("alice", "ephx -c ${syscalls} write /proc/sys/kernel/panic 1 2>&1"))
        assert status != 0 and "open: Operation not permitted" in out, out
        assert "refused   open(/proc/sys/kernel/panic): kernel.panic is not allowed" in machine.succeed(as_user("alice", "ephx history -n 1"))
        assert sysctl("kernel.panic") == panic
        status, out = machine.execute(as_user("alice", "ephx -c bash -c 'echo 1 > /proc/sys/net/core/rmem_max' 2>&1"))
        assert status != 0 and "write error: Operation not permitted" in out, out
        assert "refused   write(/proc/sys/net/core/rmem_max, 1)" in machine.succeed(as_user("alice", "ephx history -n 1"))
        assert sysctl("net.core.rmem_max") == rmem
        # files elsewhere are written as always
        machine.succeed(as_user("alice", "ephx -c bash -c 'echo log > /tmp/alice-log'"))
        assert machine.succeed("cat /tmp/alice-log").strip() == "log"

    # virtio-net has RSS, no device of the VM ntuple rules: the hardware check covers adding them
    with subtest("RSS set by ethtool's ioctl is rolled back, and only the session's ntuple rules deleted"):
        machine.send_monitor_command("netdev_add user,id=rss")
        machine.send_monitor_command("device_add virtio-net-pci,id=rss0,bus=port9,netdev=rss,mac=52:54:00:12:35:99,rss=on")
        machine.wait_until_succeeds("ip link show rss0", timeout=30)
        rss_key = "ethtool -x rss0 | grep -A1 'RSS hash key' | tail -1"
        before = machine.succeed(rss_key).strip()
        changed = ":".join(["5a"] * len(before.split(":")))
        # ethtool sets RSS by ioctl, also 7.2
        script = f"sudo ethtool -X rss0 hkey {changed} && test $({rss_key}) = {changed}"
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)}"))
        assert machine.succeed(rss_key).strip() == before
        history = machine.succeed(as_user("alice", "ephx history -v -n 1"))
        assert " ok " in history.splitlines()[0] and f"ioctl(SIOCETHTOOL, ETHTOOL_SRSSH) rss0: hkey {changed}" in history, history
        assert f"rollback  ethtool -X rss0 hkey {before}: ok" in history, history
        status, out = machine.execute(as_user("alice", "ephx -c sudo ethtool -N rss0 delete 3 2>&1"))
        assert status != 0, out
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        assert "ioctl(SIOCETHTOOL, ETHTOOL_SRXCLSRLDEL) rss0: delete 3: the session didn't add" in history, history
        # unplugged, so that it can't take another NIC's name at the reboot
        machine.send_monitor_command("device_del rss0")
        machine.wait_until_fails("ip link show rss0")

    with subtest("the session's CAP_NET_ADMIN does nothing but the allowed netlink requests"):
        ip, tc = "/run/current-system/sw/bin/ip", "/run/current-system/sw/bin/tc"
        out = machine.succeed(as_user("alice", "ephx -c grep CapAmb /proc/self/status"))
        assert "CapAmb:\t0000000000001000" in out, out
        # sudo changes nothing, also not the capabilities
        out = machine.succeed(as_user("alice", "ephx -c sudo grep CapAmb /proc/self/status"))
        assert "CapAmb:\t0000000000001000" in out, out
        # only the guardian puts a system call in the history
        machine.succeed(as_user("alice", "ephx -c env EPHX_INVOKED=forged sudo sysctl -w net.core.rmem_max=8192"))
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        assert "change    write(/proc/sys/net/core/rmem_max, 8192)" in history and "change    forged" not in history, history
        before = machine.succeed("ip -j addr; ip -j link; tc -j qdisc; ethtool -k eth2")
        for command in [
            # a protected interface, one the policy doesn't list
            f"{ip} link set dev eth1 mtu 1400",
            f"{ip} link set dev eth3 mtu 1400",
            # addresses, routes, renames, new links, queueing disciplines
            f"{ip} addr add 10.9.9.9/32 dev lo",
            f"{ip} route add 10.9.9.0/24 dev lo",
            f"{ip} link set dev lo name foo",
            f"{ip} link add evil type dummy",
            f"{tc} qdisc add dev lo root fq",
            # an allowed request with something more in it, or without a change mask
            f"{ip} link set dev lo mtu 1400 address 02:00:00:00:00:01",
            "${allflags}",
            # a ring setting ethtool -g may not show, so not journaled
            "/run/current-system/sw/bin/ethtool -G eth2 rx-buf-len 2048",
            # more rx ring than the policy allows on eth2
            "/run/current-system/sw/bin/ethtool -G eth2 rx 4096",
            # ethtool's ioctl, also for what netlink may set: the kernel reads its arguments
            # again after any check
            "${syscalls} rings eth2 1024",
            # the guardian's shim for opens, by a descriptor that isn't its filesystem
            "bash -c 'ephx --shim open /proc/sys/net/core/netdev_max_backlog w 1 3</etc'",
            # also as the experiment's own process, whose parent is the guardian
            "bash -c 'exec ephx --shim open /proc/sys/net/core/netdev_max_backlog w 1 3</etc'",
            # FEC, whose setting ephx can't read back on e1000e
            "/run/current-system/sw/bin/ethtool --set-fec eth2 encoding rs",
            # privileges of the capability beyond netlink
            "${pkgs.python3}/bin/python3 -c 'import socket; socket.socket().setsockopt(socket.SOL_SOCKET, 33, 1 << 24)'",  # SO_RCVBUFFORCE
        ]:
            status, out = machine.execute(as_user("alice", f"ephx -c {command} 2>&1"))
            print(command, "->", status, out)
            refusals = ["not permitted", "PermissionError", "open is the guardian's"]
            assert status != 0 and any(refusal in out for refusal in refusals), (command, out)
        assert machine.succeed("ip -j addr; ip -j link; tc -j qdisc; ethtool -k eth2") == before
        # the history says which rule refused
        for command, reason in [
            ("ethtool -G eth2 rx 4096", "the policy's netdev rule for eth2 doesn't allow rings rx 4096"),
            ("ethtool --set-fec eth2 encoding rs", "ephx can't read back the FEC encoding of eth2"),
            ("ip link set dev eth3 mtu 1400", "the policy's netdev names no rule for eth3"),
        ]:
            machine.execute(as_user("alice", f"ephx -c {command}"))
            history = machine.succeed(as_user("alice", "ephx history -n 1"))
            assert reason in history, (reason, history)
        if napis:
            # a NAPI of an allowed interface, journaled and rolled back; not of a protected one
            before = machine.succeed("${napi} eth2 gro-flush-timeout").strip()
            out = machine.succeed(as_user("alice", "ephx -c sh -c '${napi} eth2 gro-flush-timeout 20000 && ${napi} eth2 gro-flush-timeout'"))
            assert out.split()[-1] == "20000", out
            napi_id = out.split()[1]
            history = machine.succeed(as_user("alice", "ephx history -v -n 1"))
            assert f"NETDEV_CMD_NAPI_SET eth2: napi {napi_id} gro-flush-timeout 20000" in history, history
            assert f"""rollback  ynl --family netdev --do napi-set --json '{{"id": {napi_id}, "gro-flush-timeout": {before}}}': ok""" in history, history
            assert machine.succeed("${napi} eth2 gro-flush-timeout").strip() == before
            status, out = machine.execute(as_user("alice", "ephx -c ${napi} eth1 gro-flush-timeout 20000 2>&1"))
            assert status != 0 and "Operation not permitted" in out, out
            history = machine.succeed(as_user("alice", "ephx history -n 1"))
            assert "eth1 is protected" in history, history
        # the programs end with the session
        machine.fail("test -e /sys/fs/bpf/ephx")
        assert "CapAmb:\t0000000000000000" in machine.succeed(as_user("alice", "grep CapAmb /proc/self/status"))

    with subtest("changes the kernel couldn't undo are refused"):
        machine.succeed("ip link add dummy0 type dummy && ip addr add fd00::1/64 dev dummy0 && ip link set dummy0 up")
        # udev gives the interface its address a moment after it appears
        machine.succeed("udevadm settle")
        before = machine.succeed("ip -j link show dev dummy0")
        for command, reason in [
            ("sudo sysctl -w net.ipv4.ip_forward=1", "sets the forwarding of every interface"),
            ("sudo ip link set dummy0 down", "address fd00::1/64"),
            ("sudo ip link set dummy0 mtu 1200", "the IPv6 configuration"),
            ("sudo rmmod dummy", "was loaded before the session"),
        ]:
            machine.fail(as_user("alice", f"ephx -c bash -c {shlex.quote(command)}"))
            history = machine.succeed(as_user("alice", "ephx history -n 1"))
            assert reason in history, history
        machine.succeed(as_user("alice", "ephx -c bash -c 'sudo ip link set dummy0 mtu 1300'"))
        after = machine.succeed("ip -j link show dev dummy0")
        assert after == before, (before, after)

    with subtest("a module a sysctl loads is unloaded again"):
        machine.fail("grep -q '^tcp_bbr ' /proc/modules")
        script = "sudo sysctl -w net.ipv4.tcp_congestion_control=bbr && grep -q '^tcp_bbr ' /proc/modules"
        machine.succeed(as_user("alice", f"ephx -c bash -c {shlex.quote(script)}"))
        assert sysctl("net.ipv4.tcp_congestion_control") == "cubic"
        machine.fail("grep -q '^tcp_bbr ' /proc/modules")

    with subtest("a runaway script cannot flood the log"):
        machine.succeed(as_user("alice", "ephx -c bash -c 'for i in $(seq 100); do sysctl -q -w net.core.rmem_max=$((4096 + i)); done'"))
        assert sysctl("net.core.rmem_max") == rmem
        assert "events over the limit" in machine.succeed(as_user("alice", "ephx history -n 1"))
        size = int(machine.succeed("cat /var/log/ephx/history*.jsonl | wc -c"))
        assert size <= 2 * 8192, size

    with subtest("a session cut short by a reboot shows so"):
        machine.execute(as_user("alice", "ephx -c bash -c 'sleep 300'") + " >/dev/null 2>&1 &")
        machine.wait_until_succeeds("test -e /run/ephx/session.json", timeout=30)
        machine.crash()
        machine.start()
        machine.wait_for_unit("multi-user.target")
        history = machine.succeed(as_user("alice", "ephx history -n 1"))
        print(history)
        assert "interrupted (reboot)" in history
        assert "machine free" in machine.succeed(as_user("alice", "ephx status"))

    # before the last, which replaces the policy anyway
    with subtest("without a netdev rule, which confines what it hands out, the socket hands out nothing"):
        policy = 'version = 2\n[groups.ephx]\nbpf_token = { cmds = ["prog_load"], progs = ["xdp"] }\n'
        machine.succeed(f"rm /etc/ephx.toml && printf %s {shlex.quote(policy)} > /etc/ephx.toml")
        status, out = machine.execute(as_user("alice", "ephx -c ephx check 2>&1"))
        assert status != 0 and "needs the kernel's BPF LSM and a netdev rule" in out, out

    # last, as uninstalling removes the group ephx
    with subtest("install.sh without a policy, ephx writes the default one, uninstall.sh removes ephx"):
        machine.succeed("rm /etc/ephx.toml")
        machine.succeed("${package}/share/ephx/install.sh ${package}/bin/ephx")
        assert machine.succeed("stat -c '%U:%G %a' /usr/local/bin/ephx").strip() == "root:root 4755"
        out = machine.succeed(as_user("alice", "PATH=/usr/local/bin:$PATH ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=67108864 && sudo perf stat -a -e cpu-clock true' 2>&1"))
        assert "wrote the default policy to /etc/ephx.toml" in out, out
        assert machine.succeed("stat -c '%U:%G %a' /etc/ephx.toml").strip() == "root:root 644"
        assert "[groups.ephx]" in machine.succeed("cat /etc/ephx.toml")
        assert sysctl("net.core.rmem_max") == rmem
        assert "perf stat -a" in machine.succeed(as_user("alice", "PATH=/usr/local/bin:$PATH ephx history -n 1"))
        machine.succeed("${package}/share/ephx/uninstall.sh --purge")
        machine.fail("test -e /usr/local/bin/ephx || test -e /usr/lib/ephx || test -e /etc/ephx.toml || getent group ephx")
  '';
}
