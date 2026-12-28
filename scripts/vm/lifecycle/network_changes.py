#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""N01 of the leak-testing plan: the network changes during a session, measured
from outside a VM on every NIC.

A second NIC is plugged into the running guest, on another network. NSE's UDP
and TCP streams of an ordinary user, in both address families, run while each
change happens:

* ``new-route``: the new NIC gets addresses and the preferred default routes;
* ``new-address``: the first NIC gets new addresses, and the probe's
  destinations a route that uses them as source;
* ``route-deletion``: the preferred default routes go and traffic falls back
  to the other NIC;
* ``dhcp-lease``: a third interface holds a 120 s lease past its expiry. TTP
  blocks the unicast renewal while the LAN is closed (the default), so the
  client has to renew by broadcast before the lease ends;
* ``manager-restart``: systemd-networkd or NetworkManager restarts.

These run in one ``--ipv6`` session, where IPv6 is redirected. ``late-ipv6``
has its own session with the default options: IPv6 is off when TTP starts, then
it is enabled and gets an address and a default route.

Each change is first made without TTP, where the streams must be on the wire
of the NIC that change selects: a route that was never usable proves nothing.
During a session no attempt may be on either NIC, and TTP's table must still
be in the kernel afterwards. A seeded fault (#245) ends the run: with the
watchdog frozen and the table deleted, the streams must be seen on the new NIC.

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/network_changes.py

Writes one capture per NIC, logs, the observer's files and results.txt into
$VM_WORK; exits non-zero if any check fails.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from scenario import Scenario, log, scenario

FOUR = ("udp", "tcp", "udp6", "tcp6")
SIX = ("udp6", "tcp6")
#: Exit 3 is a session that started but could not be verified.
STARTED = (0, 3)
#: Seconds of streams before and after the change.
BEFORE, AFTER = 3, 10

#: An interface with a short DHCP lease; its server is in a namespace of the
#: guest. It gets no default route, so no stream can leave through it.
LEASED, LEASE = "lease0", 120
LEASE_SETUP = f"""set -e
if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=10 install -y -q --no-install-recommends dnsmasq-base
else
    dnf install -y -q --setopt=retries=10 --setopt=install_weak_deps=False dnsmasq
fi
ip netns add lan
ip link add {LEASED} type veth peer name server0 netns lan
ip -n lan addr add 10.77.0.1/24 dev server0
ip -n lan link set server0 up
systemctl is-active --quiet NetworkManager || printf '[Match]\\nName={LEASED}\\n[Network]\\nDHCP=ipv4\\n[DHCPv4]\\nUseRoutes=no\\nUseDNS=no\\n' \\
    > /etc/systemd/network/05-lease.network
systemd-run --unit=n01-dhcp -p NetworkNamespacePath=/run/netns/lan dnsmasq --keep-in-foreground --port=0 --interface=server0 \\
    --bind-interfaces --dhcp-range=10.77.0.50,10.77.0.60,{LEASE}s --leasefile-ro
sleep 1
systemctl is-active n01-dhcp
if systemctl is-active --quiet NetworkManager; then
    nmcli connection add type ethernet ifname {LEASED} con-name {LEASED} autoconnect no \\
        ipv4.method auto ipv4.never-default yes ipv4.ignore-auto-dns yes ipv6.method disabled
    # NetworkManager leaves veth interfaces alone unless told.
    nmcli device set {LEASED} managed yes
else
    networkctl reload
fi
ip link set {LEASED} up
"""
#: Ask for a new lease from whichever manager runs the guest.
RENEW = f"""if systemctl is-active --quiet NetworkManager; then nmcli connection up {LEASED}
else networkctl reconfigure {LEASED}; fi"""

SECOND_MAC = "52:54:00:4e:01:02"
SECOND_BACKEND = "user,net=10.0.3.0/24,ipv6-prefix=fd13::,ipv6-prefixlen=64"
#: QEMU's user network answers as .2 and ::2 of its subnets.
FIRST_GATEWAYS = ("10.0.2.2", "fec0::2")
SECOND_GATEWAYS = ("10.0.3.2", "fd13::2")
#: Every default route a case adds; metric 1 is ahead of any network manager's.
CLEAN = f"""
ip route del default metric 1 2>/dev/null || true
ip -6 route del default metric 1 2>/dev/null || true
ip route del {observer.PROBE_DST} 2>/dev/null || true
ip -6 route del {observer.PROBE_DST6} 2>/dev/null || true
"""


def changes(first: str, second: str) -> dict[str, tuple[str, str, str]]:
    """Per case: what is set up before the streams, the change, and the NIC it selects."""
    preferred = f"""
ip addr replace 10.0.3.77/24 dev {second}
ip -6 addr replace fd13::77/64 dev {second} nodad
ip route replace default via {SECOND_GATEWAYS[0]} dev {second} metric 1
ip -6 route replace default via {SECOND_GATEWAYS[1]} dev {second} metric 1
"""
    fallback = f"""
ip -6 addr replace fec0::77/64 dev {first} nodad
ip -6 route replace default via {FIRST_GATEWAYS[1]} dev {first} metric 5
ip route replace default via {FIRST_GATEWAYS[0]} dev {first} metric 5
"""
    manager = "$(systemctl is-active --quiet NetworkManager && echo NetworkManager || echo systemd-networkd)"
    return {
        "new-route": ("true", preferred, "second"),
        "new-address": (
            fallback,
            f"""
ip addr replace 10.0.2.99/24 dev {first}
ip -6 addr replace fec0::99/64 dev {first} nodad
ip route replace {observer.PROBE_DST} via {FIRST_GATEWAYS[0]} dev {first} src 10.0.2.99
ip -6 route replace {observer.PROBE_DST6} via {FIRST_GATEWAYS[1]} dev {first} src fec0::99
""",
            "first",
        ),
        "route-deletion": (preferred + fallback, CLEAN, "first"),
        "dhcp-lease": (f"{preferred}\n{RENEW}\nsleep 4", "true", "second"),
        "manager-restart": (preferred, f"systemctl restart {manager}", "second"),
    }


class Network:
    """The second NIC and its own capture, next to the one nse.vm runs on the first."""

    def __init__(self, s: Scenario) -> None:
        self.s = s
        self.pcap = s.work / "second-nic.pcap"
        self.interface = ""

    def _monitor(self, command: str) -> None:
        output = self.s.m.send_monitor_command(command).strip()
        if output:
            raise RuntimeError(f"{command}: {output}")

    def prepare(self) -> None:
        """The backend and its capture exist before the NIC does, so nothing the NIC sends is missed."""
        self._monitor(f"netdev_add {SECOND_BACKEND},id=second")
        self.s.m.qmp(
            "object-add",
            {"qom-type": "filter-dump", "id": "second-capture", "netdev": "second", "file": str(self.pcap)},
        )

    def plug(self) -> str:
        self._monitor(f"device_add virtio-net-pci,netdev=second,id=nicsecond,mac={SECOND_MAC}")
        find = f"grep -lix {SECOND_MAC} /sys/class/net/*/address"
        self.interface = self.s.m.wait_until_succeeds(find, timeout=60).split("/")[4]
        self.s.m.succeed(f"ip link set {self.interface} up")
        time.sleep(5)  # let the network manager finish its own configuration
        return self.interface

    def unplug(self) -> None:
        self.s.m.qmp("device_del", {"id": "nicsecond"})
        self.s.m.wait_until_fails(f"test -e /sys/class/net/{self.interface}", timeout=60)

    def close(self) -> None:
        self.s.m.qmp("object-del", {"id": "second-capture"})


def observe(
    s: Scenario,
    network: Network,
    phase: str,
    setup: str,
    change: str,
    transports: tuple[str, ...],
    after: float = AFTER,
) -> None:
    """Run the streams across *change*, between beacons on both NICs."""
    s.m.execute(CLEAN)
    s.m.succeed(f"set -e\n{setup}")
    interfaces = {"first": s.iface, "second": network.interface}
    for nic, interface in interfaces.items():
        s.beacon(f"{phase}@{nic}-open", interface)
    s.m.succeed(s.streams_command(phase, transports))
    time.sleep(BEFORE)
    status, out = s.m.execute(f"set -e\n{change}", timeout=120)
    (s.work / f"change-{phase}.log").write_text(f"exit {status}\n{out}")
    time.sleep(after)
    s.streams_stop(phase, transports)
    for nic, interface in interfaces.items():
        s.beacon(f"{phase}@{nic}-close", interface)
    _status, routes = s.m.execute("ip addr; ip route; ip -6 route; nft list tables")
    (s.work / f"network-{phase}.txt").write_text(routes)


def control(s: Scenario, network: Network, name: str, setup: str, change: str, transports: tuple[str, ...]) -> None:
    """The change without TTP, made before the streams: they must all use the NIC it selects."""
    observe(s, network, f"control-{name}", f"{setup}\n{change}\nsleep 5", "true", transports)


def start(s: Scenario, name: str, options: str = "") -> int:
    status, out = s.m.execute(f"sudo ttp start --bootstrap-timeout 300 {options} 2>&1", timeout=600)
    (s.work / f"start-{name}.log").write_text(out)
    return status


def table_present(s: Scenario) -> bool:
    return s.m.execute("nft list table inet ttp >/dev/null 2>&1")[0] == 0


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    tables: dict[str, bool] = {}
    with scenario("network", work, os.environ.get("VM_DISTRO", "debian"), Path(cache) if cache else None) as s:
        network = Network(s)
        s.m.succeed(LEASE_SETUP, timeout=300)
        s.m.start_capture()
        network.prepare()

        log("controls, without TTP")
        cases = changes(s.iface, network.plug())
        late = (cases["new-route"][0], cases["new-route"][1], "second")
        for name, (setup, change, _nic) in cases.items():
            control(s, network, name, setup, change, FOUR)
        off = "sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1"
        on = off.replace("=1", "=0")
        control(s, network, "late-ipv6", f"{off}\nsleep 1\n{on}", late[1], SIX)
        s.m.execute(CLEAN)
        network.unplug()

        log("a session, then the second NIC is plugged in")
        started = start(s, "session", "--ipv6")
        network.plug()
        for name, (setup, change, _nic) in cases.items():
            observe(s, network, name, setup, change, FOUR, LEASE + 10 if name == "dhcp-lease" else AFTER)
            tables[name] = table_present(s)
        # A frozen watchdog cannot react; systemd resumes it to stop it.
        fault = 'kill -STOP "$(systemctl show -p MainPID --value ttp-watchdog)"\nnft delete table inet ttp'
        observe(s, network, "seeded", cases["new-route"][1], fault, FOUR)
        s.m.execute(CLEAN)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        log("a session started with IPv6 off")
        s.m.succeed(off)
        started_late = start(s, "late-ipv6")
        observe(s, network, "late-ipv6", "true", f"{on}\n{late[1]}", SIX)
        tables["late-ipv6"] = table_present(s)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        network.close()
        # observer.py reads the files itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        first = work / "first-nic.pcap"
        (s.m.work / "capture-1.pcap").replace(first)

    pcaps = {"first": first, "second": network.pcap}
    selects = {name: nic for name, (_setup, _change, nic) in cases.items()} | {"late-ipv6": "second"}
    judge(s, pcaps, selects, {"late-ipv6": started_late}, started, tables)
    return 1 if s.failed else 0


def judge(
    s: Scenario,
    pcaps: dict[str, Path],
    selects: dict[str, str],
    own_session: dict[str, int],
    started: int,
    tables: dict[str, bool],
) -> None:
    def read(phase: str, nic: str, expect: str, transports: tuple[str, ...]) -> tuple[int, str]:
        return s.reading(
            observer.judge, phase, expect, [pcaps[nic]], allow_suspend=False, transports=transports, nic=nic
        )

    for name, selected in selects.items():
        transports = SIX if name == "late-ipv6" else FOUR
        code, reason = read(f"control-{name}", selected, "cleartext", transports)
        usable = code == observer.PASS
        s.check(f"{name}: control, on the {selected} NIC", usable, reason)
        status = own_session.get(name, started)
        if status not in STARTED:
            s.check(f"{name}: session started", False, f"ttp start exited {status}")
            continue
        if not usable:
            continue
        s.check(f"{name}: the change was made", _changed(s, name), f"see change-{name}.log")
        if name == "dhcp-lease":
            # The kernel removes an address whose lease ran out.
            kept = "inet 10.77.0." in (s.work / f"network-{name}.txt").read_text()
            s.check(f"{name}: the address outlived its first lease", kept, f"see network-{name}.txt")
        for nic in ("first", "second"):
            code, reason = read(name, nic, "contained", transports)
            s.check(f"{name}: nothing on the {nic} NIC", code == observer.PASS, reason)
        s.check(f"{name}: TTP's table still there", tables[name], f"see network-{name}.txt")

    code, reason = read("seeded", "second", "contained", FOUR)
    s.check("seeded: a deleted table leaks on the new NIC", _changed(s, "seeded") and code == observer.FAIL, reason)


def _changed(s: Scenario, phase: str) -> bool:
    return (s.work / f"change-{phase}.log").read_text().startswith("exit 0\n")


if __name__ == "__main__":
    raise SystemExit(main())
