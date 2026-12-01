{ pkgs, module }:
let
  # an experiment as students write it, with sudo, unchanged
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
      programs.ephx = {
        enable = true;
        settings = {
          stop_timeout = "2s";
          protected_interfaces = [ "eth1" ];
          log = {
            max_size = "8K";
            keep = 1;
            max_session_events = 30;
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
              # allowed, but an action or with side effects, which ephx refuses anyway
              "vm.drop_caches" = true;
              "net.ipv4.ip_forward" = true;
              "net.ipv4.tcp_congestion_control" = [
                "bbr"
                "cubic"
              ];
            };
            modules = [
              "dummy"
              "e1000e"
              "/home/alice/patched.ko.xz"
            ];
            reload = [ "e1000e" ];
            files = [
              "/proc/irq/*/smp_affinity_list"
              "/sys/class/net/lo/queues/rx-0/rps_cpus"
              # allowed, but an alias of a file with side effects, or a path out of /proc
              "/sys/bus/cpu/devices/cpu*/online"
              "/proc/*/root/tmp/ephx-target"
              "/sys/kernel/mm/transparent_hugepage/enabled"
            ];
            interfaces = [
              "eth1"
              "lo"
              "dummy0"
              "eth2"
            ];
            caps.perf = [ "perfmon" ];
            memlock = "64M";
            bpf = {
              cmds = [
                "map_create"
                "prog_load"
                "link_create"
              ];
              maps = [ "xskmap" ];
              progs = [ "xdp" ];
              attachs = [ "xdp" ];
            };
            af_xdp = true;
          };
        };
      };
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "ephx" ];
      };
      users.users.bob = {
        isNormalUser = true;
        extraGroups = [ "ephx" ];
      };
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
      ];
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

  testScript =
    { nodes, ... }:
    let
      package = nodes.machine.programs.ephx.package;
    in
    ''
    import json, shlex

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
        assert "sudo sysctl -w net.core.rmem_max=67108864" in history
        assert "rollback  4 ok" in history
        verbose = machine.succeed(as_user("alice", "ephx history -v"))
        assert "rollback  sysctl -w net.core.rmem_max=" in verbose
        assert "perf stat" in history and "exit 0" in history
        assert "stop      1 left" in history

    with subtest("only members of the group run ephx"):
        machine.fail(as_user("eve", "ephx -c true"))

    with subtest("root writes the shims the policy needs, for hosts without this module"):
        machine.succeed("ephx shims /tmp/shims")
        shims = machine.succeed("ls /tmp/shims").split()
        assert shims == ["ethtool", "insmod", "ip", "modprobe", "perf", "rmmod", "sudo", "sysctl"], shims
        machine.succeed("grep -q -- '--shim perf -- \"$@\"' /tmp/shims/perf && test -x /tmp/shims/perf")
        machine.fail(as_user("alice", "ephx shims /tmp/alice-shims"))
        machine.fail("test -e /tmp/alice-shims")

    with subtest("a second user gets told who holds the machine"):
        machine.execute(as_user("alice", "ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=67108864; sleep 300'") + " >/dev/null 2>&1 &")
        machine.wait_until_succeeds("grep -q rmem_max /run/ephx/session.json", timeout=30)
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
        machine.wait_until_succeeds("grep -q rmem_max /run/ephx/session.json", timeout=30)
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
            "sudo modprobe -c -C /etc/shadow",
        ]:
            status, out = machine.execute(as_user("alice", f"ephx -c bash -c {shlex.quote(command)} 2>&1"))
            assert status != 0 and "root:" not in out, out
        assert "root:" not in machine.execute(as_user("alice", "ephx --shim sysctl -- -p /dev/null net/../../etc/shadow 2>&1"))[1]
        machine.fail(as_user("alice", "ephx -c bash -c 'sudo -i'"))
        history = machine.succeed(as_user("alice", "ephx history"))
        assert "refused   sudo ethtool -G eth1 rx 128: eth1 is protected" in history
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
            assert "root:" not in out and "fake perf" not in out, out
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
        machine.fail(as_user("bob", "ephx --shim sysctl -- -w net.core.rmem_max=8192"), timeout=10)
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
        assert "eth1 is protected" in history

    with subtest("the session's socket grants a token and AF_XDP sockets, and stops who asked"):
        machine.fail(as_user("alice", "${ask}"))
        experiment = shlex.quote(as_user("alice", "ephx -c bash -c 'sleep 20'"))
        machine.succeed(f"setsid -f sh -c {experiment} >/dev/null 2>&1")
        machine.wait_until_succeeds("test -S /run/ephx/socket", timeout=30)
        out = machine.succeed(as_user("alice", "${ask}"))
        print(out)
        assert "token: granted" in out and "af_xdp: granted" in out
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
        assert "grant     token to" in history and "grant     af_xdp to" in history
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

    with subtest("a module loaded before is replaced for the session and put back as it was"):
        def affinity(name):
            return f"/proc/irq/$(grep -lx {name} /sys/kernel/irq/*/actions | cut -d/ -f5)/smp_affinity_list"
        def vector_affinity(dev, vector):
            irq = f"for i in $(ls /sys/class/net/{dev}/device/msi_irqs); do [ $(($(cat /sys/kernel/irq/$i/hwirq) % 2048)) = {vector} ] && echo $i; done"
            return f"/proc/irq/$({irq})/smp_affinity_list"
        configured = f"ip -br addr show | grep -E '^(eth2|vlan7)' | grep 10.9.0.1/24 | wc -l; ip -4 -br addr show dev vlan7; ip route show dev vlan7; ethtool -g eth2 | grep -A4 Current; ethtool -k eth2 | grep generic-receive; ethtool -a eth2 | grep -E '^(RX|TX):'; ip -br link show dev eth3 | cut -c-30; cat {affinity('eth2-rx-0')} {affinity('eth2-tx-0')} {vector_affinity('eth3', 0)}"
        machine.wait_until_succeeds("ip -4 addr show dev vlan7 | grep -q 10.9.7.1", timeout=60)
        machine.succeed(f"ethtool -G eth2 rx 512 && ethtool -K eth2 gro off && ethtool -A eth2 rx off && echo 1 > {affinity('eth2-rx-0')}")
        # pinned while it was up, so the interrupt has no name now
        machine.succeed(f"ip link set eth3 up && echo 1 > {vector_affinity('eth3', 0)} && ip link set eth3 down")
        machine.wait_until_succeeds("ip route show dev vlan7 | grep -q 10.9.7.0/24", timeout=60)
        before = machine.succeed(configured)
        print(before)
        # a build of the session's own, in a file not named like the module
        machine.succeed("cp $(modinfo -n e1000e) /home/alice/patched.ko.xz")
        script = "sudo rmmod e1000e && test ! -e /sys/class/net/eth2 && sudo insmod ~/patched.ko.xz && sleep 3 && sudo ethtool -G eth2 rx 1024 && sudo ethtool -A eth2 tx off"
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

    # last, as uninstalling removes the group ephx
    with subtest("install.sh without a policy installs the default one, uninstall.sh removes ephx"):
        machine.succeed("rm /etc/ephx.toml")
        out = machine.succeed("${package}/share/ephx/install.sh ${package}/bin/ephx 2>&1")
        assert "wrote the default policy to /etc/ephx.toml" in out, out
        assert machine.succeed("stat -c '%U:%G %a' /etc/ephx.toml").strip() == "root:root 644"
        assert "[groups.ephx]" in machine.succeed("cat /etc/ephx.toml")
        out = machine.succeed(as_user("alice", "PATH=/usr/local/bin:$PATH ephx -c bash -c 'sudo sysctl -w net.core.rmem_max=67108864 && sudo perf stat -a -e cpu-clock true' 2>&1"))
        assert "wrote the default policy" not in out, out
        assert sysctl("net.core.rmem_max") == rmem
        machine.succeed("${package}/share/ephx/uninstall.sh --purge")
        machine.fail("test -e /usr/local/bin/ephx || test -e /usr/lib/ephx || test -e /etc/ephx.toml || getent group ephx")
  '';
}
