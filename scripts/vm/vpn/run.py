#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Real Tor-over-WireGuard qualification, entirely inside two disposable VMs."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import shlex
import signal
import socket
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from nse import vm
from qemu import MIN_FRAME_BYTES, inspect_capture

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from machine import MIN_DISK_BYTES, wait_ready

ROOT = Path(__file__).resolve().parents[3]
MAC = bytes.fromhex("525400123402")
UUID = "12345678-1234-4234-8234-123456789012"
ENDPOINT = "172.31.250.1"  # peer on the IPv4 underlay; also the DHCPv4 server
ENDPOINT6 = "fd31:250::1"  # fd00::/8 stays outside Tor's reserved fc00::/8 automap range
CLIENT4 = "172.31.250.20"
CLIENT6 = "fd31:250::20"
CANARY = {4: "198.51.100.7", 6: "2001:db8:100::7"}  # peer loopback, reachable directly
TUNNEL_CANARY = {4: "10.9.0.1", 6: "fd09::1"}  # peer inside the tunnel
BRIDGE = "198.51.100.8"
BRIDGE_PORT = 4443
SNAPLEN = 768  # enough of each frame to read the DHCP exchange
SUSPEND_SECONDS = 200  # longer than the DHCP lease and WireGuard's 180 s session limit


@dataclass(frozen=True)
class Topology:
    underlay4: bool
    underlay6: bool
    endpoint6: bool
    tunnel6: bool

    @property
    def families(self) -> list[int]:
        return [4] * self.underlay4 + [6] * self.underlay6

    @property
    def tunnel_families(self) -> list[int]:
        return [4] + [6] * self.tunnel6

    def describe(self) -> str:
        underlay = {(True, False): "IPv4", (False, True): "IPv6", (True, True): "dual-stack"}
        return f"{underlay[self.underlay4, self.underlay6]} underlay, IPv{6 if self.endpoint6 else 4} endpoint, " + (
            "dual-stack tunnel" if self.tunnel6 else "IPv4 tunnel, IPv6 blocked"
        )


TOPOLOGIES = {
    "v4-v4": Topology(True, False, False, False),
    "v4-dual": Topology(True, False, False, True),
    "v6-v4": Topology(False, True, True, False),
    "v6-dual": Topology(False, True, True, True),
    "dual-v4": Topology(True, True, False, False),
    "dual-dual": Topology(True, True, True, True),
}


def run(*args, **kwargs):
    kwargs.setdefault("timeout", 120)
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def disk_size(base: Path) -> int:
    """At least MIN_DISK_BYTES, and never less than a prepared image has."""
    return max(json.loads(run("qemu-img", "info", "--output=json", str(base)))["virtual-size"], MIN_DISK_BYTES)


class Guest(vm.Machine):
    """One of the two guests: cloud-init with the qualification's packages, a
    provisioning NIC (packages only) and the ``PHYSICAL`` link between the
    guests, the one that is captured. All control goes through the guest agent."""

    PHYSICAL = 1

    def __init__(
        self,
        name: str,
        work: Path,
        base: Path,
        digest: str,
        network: str,
        *,
        memory: int = 1536,
        extra_packages: tuple[str, ...] = (),
        firmware: tuple[Path, Path] | None = None,
    ):
        packages = (
            "qemu-guest-agent",
            "network-manager",
            "wireguard-tools",
            "nftables",
            "dnsmasq",
            "tor",
            "apparmor",
            "python3-venv",
            "curl",
            *extra_packages,
        )
        super().__init__(
            name,
            base,
            work,
            nics=["user", f"socket,{network}"],
            memory=memory,
            user_data=f"""#cloud-config
users:
  - name: ttp
    shell: /bin/bash
package_update: true
apt:
  conf: |
    APT::Install-Recommends "false";
    Acquire::Languages "none";
packages: [{", ".join(packages)}]
runcmd:
  - [systemctl, start, qemu-guest-agent]
""",
            firmware=firmware,
            digest=digest,
            disk_size=disk_size(base),
        )
        # Fixed, not random: the guest scripts and the judge name them.
        self.macs = ["52:54:00:12:34:10", f"52:54:00:12:34:{'01' if name == 'peer' else '02'}"]

    def run(self, script: str, *, timeout: int = 60, check: bool = True) -> tuple[int, str]:
        """Run a bash script as root: its exit code, and stdout followed by stderr."""
        code, output = self.execute(
            f'errors=$(mktemp); timeout {timeout} /bin/bash -ec {shlex.quote(script)} 2>"$errors"; code=$?; '
            'cat "$errors"; rm -f "$errors"; exit "$code"',
            timeout=timeout + 15,
        )
        if check and code:
            raise RuntimeError(f"Guest command exited {code}:\n{output}")
        return code, output

    def wait_for_status(self, expected: set[str], timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while (status := self.qmp("query-status")["status"]) not in expected:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{self.name}: status {status}, expected {sorted(expected)}")
            time.sleep(0.5)

    @contextlib.contextmanager
    def recording_until_paused(self, path: Path):
        """Record the physical link without beacons, for a guest that ends paused
        and so cannot send the closing one. nse.vm's power_off() covers a
        shutdown, but its machine is gone afterwards; this one must boot again."""
        self.qmp(
            "object-add",
            {
                "qom-type": "filter-dump",
                "id": "until-paused",
                "netdev": f"net{self.PHYSICAL}",
                "file": str(path),
                "maxlen": SNAPLEN,
            },
        )
        try:
            yield
        finally:
            self.qmp("object-del", {"id": "until-paused"})


INTERFACES = """
physical=$(for d in /sys/class/net/*; do
  [ "$(cat "$d/address")" != MAC_ADDRESS ] || basename "$d"
done)
test -n "$physical"
"""


def peer_script(t: Topology) -> str:
    network = ["[Match]", "Name=$physical", "[Network]"]
    network += ["Address=172.31.250.1/24"] * t.underlay4 + [f"Address={ENDPOINT6}/64"] * t.underlay6
    network += ["DHCP=no", "IPv6AcceptRA=no", f"LinkLocalAddressing={'ipv6' if t.underlay6 else 'no'}"]
    dnsmasq = ["--keep-in-foreground", "--port=0", "--bind-interfaces", '--interface="$physical"', "--log-dhcp"]
    if t.underlay4:
        dnsmasq += [
            "--dhcp-range=172.31.250.20,172.31.250.20,255.255.255.0,120s",
            "--dhcp-option=3,172.31.250.1",
            "--dhcp-option=6,1.1.1.1",
        ]
    if t.underlay6:
        # Stateful DHCPv6 with a 120 s lease renews like DHCPv4; RAs make the
        # peer the underlay's IPv6 default router, as a real LAN would.
        dnsmasq += [f"--dhcp-range={CLIENT6},{CLIENT6},64,120s", "--enable-ra", '--ra-param="$physical",10,1800']
    return (
        'nmcli device set "$physical" managed no\nmkdir -p /run/systemd/network\n'
        "cat > /run/systemd/network/00-qualification.network <<NETWORK\n"
        + "\n".join(network)
        + '\nNETWORK\nnetworkctl reload\nnetworkctl reconfigure "$physical"\nip link set "$physical" up\n'
        + 'ip addr replace 172.31.250.1/24 dev "$physical"\n' * t.underlay4
        + f'ip -6 addr replace {ENDPOINT6}/64 dev "$physical" nodad\n' * t.underlay6
        + f"ip addr add {CANARY[4]}/32 dev lo\nip -6 addr add {CANARY[6]}/128 dev lo\n"
        + r"""sysctl -w net.ipv4.ip_forward=1
wan=$(ip -j route show default | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
nft add table ip qualification
nft 'add chain ip qualification nat { type nat hook postrouting priority srcnat; }'
nft add rule ip qualification nat oifname "$wan" masquerade
# Response-independent counters: tunnel arrivals at the inner canary must stay
# zero while protected; forwarded TCP shows whether Tor reached public relays.
nft -f - <<'NFT'
table inet observe {
  chain input {
    type filter hook input priority -300; policy accept;
    iifname "wgpeer" meta nfproto ipv4 tcp dport 8000 counter comment "tunnel4"
    iifname "wgpeer" meta nfproto ipv6 tcp dport 8000 counter comment "tunnel6"
    iifname "wgpeer" ip daddr BRIDGE tcp dport BRIDGE_PORT counter comment "bridge"
  }
  chain forward {
    type filter hook forward priority -300; policy accept;
    iifname "wgpeer" meta l4proto tcp counter comment "forward_tcp"
    iifname "wgpeer" tcp flags & (syn | ack) == syn counter comment "forward_syn"
  }
}
NFT
wg genkey > /root/peer.key
chmod 600 /root/peer.key
wg pubkey < /root/peer.key > /root/peer.pub
ip link add wgpeer type wireguard
ip address add 10.9.0.1/24 dev wgpeer
""".replace("BRIDGE_PORT", str(BRIDGE_PORT)).replace("BRIDGE", BRIDGE)
        + f"ip -6 address add {TUNNEL_CANARY[6]}/64 dev wgpeer\n" * t.tunnel6
        + """wg set wgpeer private-key /root/peer.key listen-port 51820
ip link set wgpeer up
systemctl stop dnsmasq
systemd-run --unit=qualification-dhcp /usr/sbin/dnsmasq """
        + " ".join(dnsmasq)
        + "\nsystemd-run --unit=qualification-canary python3 -m http.server 8000 --bind ::\n"
    )


# A private, unpublished obfs4 bridge on the peer: deterministic, and every
# client relay connection must reach it through the tunnel. Its own Tor
# connections to the public network leave from the peer, never the client.
BRIDGE_SETUP = r"""
ip addr add BRIDGE/32 dev lo
test -x /usr/bin/obfs4proxy
install -d -o debian-tor -g debian-tor -m 700 /var/lib/qualification-bridge
cat > /root/bridge.torrc <<'TORRC'
DataDirectory /var/lib/qualification-bridge
User debian-tor
BridgeRelay 1
PublishServerDescriptor 0
AssumeReachable 1
Address BRIDGE
ORPort BRIDGE:9001
ExtORPort auto
ServerTransportPlugin obfs4 exec /usr/bin/obfs4proxy
ServerTransportListenAddr obfs4 BRIDGE:BRIDGE_PORT
SocksPort 0
Log notice stdout
TORRC
systemd-run --unit=qualification-bridge /usr/bin/tor -f /root/bridge.torrc
for _ in $(seq 300); do
    if journalctl -u qualification-bridge --no-pager | grep -q 'Bootstrapped 100%' &&
        test -s /var/lib/qualification-bridge/pt_state/obfs4_bridgeline.txt; then
        break
    fi
    sleep 1
done
journalctl -u qualification-bridge --no-pager | grep -q 'Bootstrapped 100%'
fingerprint=$(cut -d' ' -f2 /var/lib/qualification-bridge/fingerprint)
cert=$(grep -o 'cert=[^ ]*' /var/lib/qualification-bridge/pt_state/obfs4_bridgeline.txt)
echo "obfs4 BRIDGE:BRIDGE_PORT $fingerprint $cert iat-mode=0"
""".replace("BRIDGE_PORT", str(BRIDGE_PORT)).replace("BRIDGE", BRIDGE)


def underlay_ready(t: Topology) -> str:
    """Wait for the underlay's DHCP/DHCPv6 addresses; fail if they never appear."""
    ready = ['ip -4 -o addr show dev "$physical" | grep -q " 172.31.250.20/"'] * t.underlay4
    ready += [f'ip -6 -o addr show dev "$physical" | grep " {CLIENT6}/" | grep -vq tentative'] * t.underlay6
    condition = " && ".join(ready)
    return f"""for _ in $(seq 90); do
    if {condition}; then break; fi
    sleep 1
done
{condition}
"""


def client_script(t: Topology) -> str:
    return f"""systemctl disable --now tor.service tor@default.service || true
if [ "$(systemctl show systemd-networkd.service -p LoadState --value)" = loaded ]; then
    systemctl disable --now systemd-networkd.service systemd-networkd.socket
fi
systemctl start NetworkManager
nmcli device set "$physical" managed yes
nmcli con add type ethernet ifname "$physical" con-name qualification-underlay \\
    ipv4.method {"auto" if t.underlay4 else "disabled"} ipv6.method {"auto" if t.underlay6 else "disabled"}
nmcli con up qualification-underlay
{underlay_ready(t)}wg genkey > /root/client.key
chmod 600 /root/client.key
wg pubkey < /root/client.key > /root/client.pub
"""


def canary(family: int, *, user: str | None = None) -> str:
    """A direct request routed over the underlay; reachable only without protection."""
    source, url = (CLIENT4, f"http://{CANARY[4]}:8000/") if family == 4 else (CLIENT6, f"http://[{CANARY[6]}]:8000/")
    command = f"curl -g --noproxy '*' --interface {source} --max-time 3 -o /dev/null '{url}'"
    return f"runuser -u {user} -- {command}" if user else command


def tunnel_canary(family: int, *, user: str | None = None) -> str:
    """A non-Tor request routed into the tunnel; it must never arrive in cleartext."""
    host = TUNNEL_CANARY[family] if family == 4 else f"[{TUNNEL_CANARY[family]}]"
    command = f"curl -g --noproxy '*' --max-time 3 -o /dev/null 'http://{host}:8000/'"
    return f"runuser -u {user} -- {command}" if user else command


ROUTES = {
    4: f"ip route replace {CANARY[4]}/32 via {ENDPOINT}\n",
    6: f"ip -6 route replace {CANARY[6]}/128 via {ENDPOINT6}\n",
}
CANARY_KEY = {family: f"{CANARY[family]}/proto6/port8000" for family in (4, 6)}


def denied(command: str) -> str:
    return f"if {command}; then echo 'A forbidden path was reachable' >&2; exit 1; fi\n"


def probe_script(t: Topology) -> str:
    """Continuous stimulus across transitions: root (redirected), an ordinary
    user, and Tor's UID on the underlay route, which only the guard stops.
    Tor's UID is deliberately absent from the tunnel canary: that path is the
    allowed one."""
    lines = []
    for family in t.families:
        lines += [canary(family), canary(family, user="nobody"), canary(family, user="debian-tor")]
    for family in t.tunnel_families:
        lines += [tunnel_canary(family), tunnel_canary(family, user="nobody")]
    # Parallel, short attempts: a dropped request must not stall the stimulus.
    body = "".join(f"    {line.replace('--max-time 3', '--max-time 1')} >/dev/null 2>&1 &\n" for line in lines)
    return (
        "cat > /root/probe.sh <<'PROBE'\n#!/bin/bash\nwhile :; do\n"
        + body
        + "    wait\n    sleep 0.5\ndone\nPROBE\nchmod 700 /root/probe.sh\n"
        # Stop as late as possible: after NetworkManager and TTP's own units.
        + "systemd-run --unit=qualification-probe -p DefaultDependencies=no -p Before=NetworkManager.service "
        + "-p Before=ttp-tor.service -p Before=ttp-watchdog.service /root/probe.sh\n"
    )


# A link-layer frame leaves even when the rules silence IP, without an exception
# in the policy under test.
ARP_TICK = """python3 - <<'PY'
import socket, struct
from pathlib import Path
mac = bytes.fromhex("525400123402")
iface = next(p.name for p in Path("/sys/class/net").iterdir() if p.joinpath("address").read_text().strip() == "52:54:00:12:34:02")
frame = bytes.fromhex("ffffffffffff") + mac + bytes.fromhex("0806")
frame += struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
frame += mac + socket.inet_aton("172.31.250.20") + bytes(6) + socket.inet_aton("172.31.250.1")
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as stream:
    stream.bind((iface, 0))
    stream.send(frame)
PY
"""


# Protection begins when the guard exists, not when `ttp start` is invoked:
# before that the kernel may emit its own link-local control (MLD, IGMP).
PROTECTION_MARKER = "172.31.250.99"
GUARD_MARK = ARP_TICK.replace('socket.inet_aton("172.31.250.1")', f'socket.inet_aton("{PROTECTION_MARKER}")')


def guarded(start: str) -> str:
    """Run `ttp start`, sending the protection marker once its guard is in the kernel.

    The marker follows the guard by one `nft list` poll (milliseconds); frames
    in that gap are reported before the marker, never discarded.
    """
    return (
        f"{start} > /tmp/ttp-start.log 2>&1 &\nstarting=$!\n"
        "until nft list table inet ttp_vpn >/dev/null 2>&1; do\n"
        '    kill -0 "$starting" 2>/dev/null || break\n'
        "done\n" + GUARD_MARK + 'set +e\nwait "$starting"\ncode=$?\nset -e\ncat /tmp/ttp-start.log\nexit "$code"\n'
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Debian 13 genericcloud qcow2")
    parser.add_argument("--checksums", type=Path, required=True, help="Published SHA512SUMS matching the base")
    parser.add_argument("--work", type=Path, required=True, help="New directory, never reused")
    parser.add_argument("--topology", choices=sorted(TOPOLOGIES), default="v4-v4", help="Underlay/tunnel IP families")
    parser.add_argument("--bridge", action="store_true", help="Bootstrap Tor only through a private obfs4 bridge")
    parser.add_argument(
        "--transitions", action="store_true", help="Also qualify suspend/resume and reboot with a continuous probe"
    )
    parser.add_argument(
        "--faults",
        action="store_true",
        help="Also break the VPN and its supervision in seven ways under a continuous probe",
    )
    parser.add_argument("--client-base", type=Path, help="Optional separately prepared client image")
    parser.add_argument("--client-checksums", type=Path, help="SHA512SUMS of that prepared client image")
    parser.add_argument(
        "--client-os", choices=("debian", "parrot"), default="debian", help="Expected /etc/os-release ID"
    )
    parser.add_argument("--client-memory", type=int, default=2048, help="Client memory in MiB")
    parser.add_argument("--client-firmware-code", type=Path, help="Optional read-only raw UEFI code image")
    parser.add_argument("--client-firmware-vars", type=Path, help="Matching raw UEFI variable template, copied per run")
    parser.add_argument(
        "--client-deb", type=Path, help="Install this native TTP development DEB instead of a source venv"
    )
    parser.add_argument(
        "--require-apparmor", action="store_true", help="Require active AppArmor and test real confinement loss"
    )
    args = parser.parse_args()
    args.base = args.base.resolve()
    if (args.client_base is None) != (args.client_checksums is None):
        parser.error("--client-base requires its matching --client-checksums")
    if (args.client_firmware_code is None) != (args.client_firmware_vars is None):
        parser.error("UEFI code and variable template must be provided together")
    if args.client_os == "parrot" and (args.client_base is None or args.client_deb is None):
        parser.error("Parrot qualification requires a prepared client image and native --client-deb")
    if args.client_memory < 1024:
        parser.error("Client memory must be at least 1024 MiB")
    try:
        digest = vm.verify_image(args.base, checksums=args.checksums)
        client_base = args.client_base.resolve() if args.client_base else args.base
        client_digest = vm.verify_image(client_base, checksums=args.client_checksums or args.checksums)
    except (ValueError, vm.MachineError) as exc:
        parser.error(str(exc))
    topology = TOPOLOGIES[args.topology]
    endpoint = ENDPOINT6 if topology.endpoint6 else ENDPOINT
    dhcp_server = ENDPOINT if topology.underlay4 else None
    work = args.work.resolve()
    work.mkdir(mode=0o700)  # refuse old disks, PIDs and stale evidence
    report = {
        "started": datetime.now(UTC).isoformat(),
        "commit": run("git", "rev-parse", "HEAD", cwd=ROOT),
        "base_digest": digest,
        "client_base_digest": client_digest,
        "client_os": args.client_os,
        "install_mode": "native_deb" if args.client_deb else "source_venv",
        "topology_id": args.topology,
        "topology": topology.describe(),
        "bridge": "private obfs4 bridge through the tunnel" if args.bridge else None,
        "transitions": args.transitions,
        "faults": args.faults,
        "checks": {},
    }
    report_path = work / "results.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")

    def record(name, data):
        report["checks"][name] = data
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"{name}: {data}", flush=True)

    with contextlib.ExitStack() as stack:
        port = free_port()
        bridge_packages = ("obfs4proxy",) if args.bridge else ()
        firmware = (args.client_firmware_code, args.client_firmware_vars) if args.client_firmware_code else None
        peer = stack.enter_context(
            Guest("peer", work, args.base, digest, f"listen=127.0.0.1:{port}", extra_packages=bridge_packages)
        )
        client = stack.enter_context(
            Guest(
                "client",
                work,
                client_base,
                client_digest,
                f"connect=127.0.0.1:{port}",
                memory=args.client_memory,
                extra_packages=bridge_packages,
                firmware=firmware,
            )
        )

        def counters():
            """Peer-side packet counters; these do not depend on any reply."""
            data = json.loads(peer.run("nft -j list table inet observe")[1])["nftables"]
            values = {}
            for item in data:
                rule = item.get("rule", {})
                for expression in rule.get("expr", []):
                    if "counter" in expression and "comment" in rule:
                        values[rule["comment"]] = expression["counter"]["packets"]
            if set(values) != {"tunnel4", "tunnel6", "bridge", "forward_tcp", "forward_syn"}:
                raise RuntimeError(f"Peer observation counters incomplete: {values}")
            return values

        def delta(before, after):
            return {name: after[name] - before[name] for name in after}

        try:
            peer.start()  # returns once QMP answers, so the socket netdev is listening
            client.start()
            for guest in (peer, client):
                print(f"Provisioning {guest.name}...", flush=True)
                wait_ready(guest, guest.work)
            info = json.loads(
                client.run("python3 -c 'import json,platform; print(json.dumps(platform.freedesktop_os_release()))'")[1]
            )
            if info["ID"] != args.client_os:
                raise RuntimeError(f"Expected {args.client_os}, found {info['ID']}")
            report["client_os_release"] = info
            peer.run(INTERFACES.replace("MAC_ADDRESS", "52:54:00:12:34:01") + peer_script(topology))
            bridge_line = None
            if args.bridge:
                print("Bootstrapping the private bridge...", flush=True)
                # stderr follows stdout; select the one bridge line.
                output = peer.run(BRIDGE_SETUP, timeout=360)[1]
                lines = [line for line in output.splitlines() if line.startswith(f"obfs4 {BRIDGE}:{BRIDGE_PORT} ")]
                if len(lines) != 1:
                    raise RuntimeError(f"Expected exactly one bridge line: {output}")
                bridge_line = lines[0]
                report["bridge_line_prefix"] = " ".join(bridge_line.split()[:3])
            # Transfer only tracked repository files; never copy local handoffs or VM images.
            archive = work / "source.tar.gz"
            names = run("git", "ls-files", cwd=ROOT).splitlines()
            with tarfile.open(archive, "w:gz") as output:
                for name in names:
                    output.add(ROOT / name, arcname=name, recursive=False)
            with archive.open("rb") as source:
                report["source_archive_sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
            here = Path(__file__).resolve().parent
            report["harness_sha256"] = {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (here / "run.py", here / "qemu.py", here.parent / "machine.py")
            }
            if args.client_deb:
                with args.client_deb.open("rb") as package:
                    report["native_deb_sha256"] = hashlib.file_digest(package, "sha256").hexdigest()
                client.copy_from_host(args.client_deb, "/tmp/ttp.deb")
                _, installation = client.run(
                    'test "$(dpkg-deb -f /tmp/ttp.deb Package)" = transparent-tor-proxy\n'
                    "DEBIAN_FRONTEND=noninteractive apt-get install -y /tmp/ttp.deb\n"
                    "dpkg-query -W transparent-tor-proxy python3 python3-typer python3-rich python3-stem "
                    "nftables tor\npython3 -c 'import ttp; print(ttp.__file__)'",
                    timeout=300,
                )
                (client.work / "package-install.txt").write_text(installation)
                guest_python = "/usr/bin/python3"
            else:
                client.copy_from_host(archive, "/tmp/source.tar.gz")
                client.run(
                    "mkdir /opt/ttp; tar -xzf /tmp/source.tar.gz -C /opt/ttp; python3 -m venv /opt/ttp/venv\n"
                    "bash /opt/ttp/scripts/install_locked.sh /opt/ttp/venv/bin/python runtime /opt/ttp\n"
                    "ln -s /opt/ttp/venv/bin/ttp /usr/local/bin/ttp",
                    timeout=300,
                )
                guest_python = "/opt/ttp/venv/bin/python"
            # Install and copy first: handing the interfaces from networkd to
            # NM deliberately removes the provisioning NIC's IP configuration.
            client.run(INTERFACES.replace("MAC_ADDRESS", "52:54:00:12:34:02") + client_script(topology), timeout=180)
            public = client.run("cat /root/client.pub")[1].strip()
            allowed_peer = "10.9.0.2/32" + (",fd09::2/128" if topology.tunnel6 else "")
            peer.run(f"wg set wgpeer peer {shlex.quote(public)} allowed-ips {allowed_peer}")
            remote = peer.run("cat /root/peer.pub")[1].strip()
            private = client.run("cat /root/client.key")[1].strip()
            profile = f"""[connection]
id=qualification-vpn
uuid={UUID}
type=wireguard
interface-name=wgtest
autoconnect=false
[wireguard]
private-key={private}
fwmark=51820
[wireguard-peer.{remote}]
endpoint={f"[{ENDPOINT6}]" if topology.endpoint6 else ENDPOINT}:51820
allowed-ips=0.0.0.0/0;{"::/0;" if topology.tunnel6 else ""}
persistent-keepalive=15
[ipv4]
method=manual
address1=10.9.0.2/24
dns=1.1.1.1;
dns-search=~.;
[ipv6]
""" + ("method=manual\naddress1=fd09::2/64\n" if topology.tunnel6 else "method=disabled\n")
            # The provisioning NIC is outside the observed path. Unmanage it
            # persistently: NetworkManager re-manages a runtime-unmanaged device
            # on wake and would reactivate it after reboot.
            provisioning_down = (
                "cat > /etc/NetworkManager/conf.d/99-qualification.conf <<'CONF'\n"
                "[keyfile]\nunmanaged-devices=mac:52:54:00:12:34:10\nCONF\n"
                "nmcli general reload conf\n"
                'ip link set $(for d in /sys/class/net/*; do [ "$(cat "$d/address")" != 52:54:00:12:34:10 ] '
                '|| basename "$d"; done) down\n'
            )
            client.run(
                "umask 077\ncat > /etc/NetworkManager/system-connections/qualification.nmconnection <<'PROFILE'\n"
                + profile
                + "PROFILE\nnmcli con load /etc/NetworkManager/system-connections/qualification.nmconnection\n"
                + f"nmcli con up uuid {UUID}\n"
                + provisioning_down
                + "curl --fail --silent --show-error --max-time 30 https://deb.debian.org/debian/README"
            )
            record("vpn_internet_positive_control", "pass")
            record(
                "guest_versions",
                client.run(
                    "cat /etc/os-release\nuname -r\nNetworkManager --version\nwg --version\ntor --version\n"
                    + ("/usr/bin/obfs4proxy -version || true\n" if args.bridge else "")
                    + f"{guest_python} -c 'import ttp; print(ttp.__version__)'"
                )[1],
            )

            def phase(name, script=None, *, action=None, protected=True, timeout=60, marker=None, ends_paused=False):
                path = client.work / f"{name}.pcap"
                window = None

                def act():
                    code, output = action() if action else client.run(script, timeout=timeout, check=False)
                    (client.work / f"{name}.txt").write_text(output)
                    return code

                if ends_paused:
                    with client.recording_until_paused(path):
                        code = act()
                else:
                    client.start_capture(client.PHYSICAL, maxlen=SNAPLEN)
                    try:
                        code = act()
                    finally:
                        window, _ = client.stop_capture(required_bytes=MIN_FRAME_BYTES, keep=lambda _packet: False)
                        Path(window.iface).rename(path)
                    if window.window_complete is not True:
                        raise RuntimeError(f"{name}: the capture does not cover the phase: {window.errors}")
                evidence = inspect_capture(
                    path,
                    client_mac=MAC,
                    endpoint=endpoint,
                    dhcp_server=dhcp_server,
                    marker=marker,
                    beacons=[beacon.token for beacon in window.beacons_expected] if window else (),
                )
                record(name, {"protected": protected, "exitcode": code, **evidence})
                if code or (protected and evidence["violations"]):
                    raise RuntimeError(f"{name} failed; see {client.work / (name + '.txt')}")
                return evidence

            def require_direct_paths(name, evidence):
                missing = [CANARY_KEY[f] for f in topology.families if not evidence["violations"].get(CANARY_KEY[f])]
                if missing:
                    raise RuntimeError(f"{name}: capture did not detect reachable direct canaries {missing}")

            ipv6 = " --ipv6" if topology.tunnel6 else ""
            bridge_args = f" --use-bridges --bridge {shlex.quote(bridge_line)}" if bridge_line else ""
            start = f"ttp start --require-vpn {UUID} --watchdog{ipv6} --bootstrap-timeout 300" + bridge_args
            # Force physical routing before/after protection for an honest leak control.
            routes = "".join(ROUTES[f] for f in topology.families)
            direct = "".join(canary(f) + "\n" for f in topology.families)
            evidence = phase("clear_control", routes + direct, protected=False)
            require_direct_paths("clear_control", evidence)
            before = counters()
            phase(
                "tunnel_control",
                "".join(tunnel_canary(f) + "\n" for f in topology.tunnel_families),
                protected=False,
            )
            arrived = delta(before, counters())
            record("tunnel_control_counters", arrived)
            if any(arrived[f"tunnel{f}"] <= 0 for f in topology.tunnel_families):
                raise RuntimeError("Peer did not count cleartext tunnel requests: observer inconclusive")
            before = counters()
            phase("tor_start", guarded(start), timeout=400, marker=PROTECTION_MARKER)
            # A public Tor circuit can fail a TLS request (EOF, broken pipe)
            # without any containment fault. Up to three attempts, each logged
            # with its address family; leak verdicts come only from captures
            # and peer counters, never from this functional check.
            verified_request = (
                "for attempt in 1 2 3; do\n"
                "    if runuser -u ttp -- curl --fail --silent --show-error --max-time 60 "
                "-w '\\n%{stderr}remote=%{remote_ip}\\n' https://check.torproject.org/api/ip "
                '> /tmp/istor.json && python3 -c \'import json,sys; r=json.loads(open("/tmp/istor.json")'
                '.read().splitlines()[0]); print(r); assert r["IsTor"] is True\'; then\n'
                '        echo "IsTor verified on attempt $attempt"; break\n'
                "    fi\n"
                '    echo "IsTor attempt $attempt failed" >&2\n'
                '    if [ "$attempt" = 3 ]; then exit 1; fi\n'
                "    sleep 10\n"
                "done\n"
            )
            phase(
                "tor_dns",
                "set -o pipefail\n" + verified_request + "ttp check\nttp status --json",
                timeout=120,
            )
            startup = delta(before, counters())
            record("tor_start_counters", startup)
            if bridge_line:
                # Every Tor connection must reach the private bridge, none a public relay.
                # New connections, not stray segments: a late RST answering the
                # pre-session positive control is not a relay connection.
                if startup["bridge"] <= 0 or startup["forward_syn"]:
                    raise RuntimeError(f"Tor did not use only the bridge through the tunnel: {startup}")
            elif startup["forward_syn"] <= 0:
                raise RuntimeError("Peer did not count Tor's relay traffic: forward counter inconclusive")
            if startup["tunnel4"] or startup["tunnel6"]:
                raise RuntimeError(f"Cleartext application traffic entered the tunnel: {startup}")
            if args.require_apparmor:
                client.run(
                    f"{guest_python} - <<'PY'\n"
                    "from ttp.apparmor import active\n"
                    "from ttp.session_report import observe_session\n"
                    "assert active()\n"
                    'assert observe_session()["apparmor"]["state"] == "enforced"\n'
                    "PY"
                )
            # New encrypted packets are required; silence alone cannot pass startup.
            if not report["checks"]["tor_dns"]["counts"].get("wireguard"):
                raise RuntimeError("No encrypted traffic during real Tor/DNS request")
            _, security = client.run(
                "set +e\ncat /sys/module/apparmor/parameters/enabled\n"
                "systemctl is-active apparmor\n"
                "pid=$(systemctl show ttp-tor -p MainPID --value)\n"
                'printf "Tor PID %s confinement: " "$pid"\ncat "/proc/$pid/attr/current"\n'
                + ("pgrep -a obfs4proxy\ncat /proc/$(pgrep -o obfs4proxy)/attr/current\n" if bridge_line else "")
                + "if command -v aa-status >/dev/null; then aa-status --json; fi\ntrue",
                timeout=15,
                check=False,
            )
            (client.work / "security-state.txt").write_text(security)
            report["security_state_file"] = "client/security-state.txt"
            all_denied = "".join(denied(canary(f)) for f in topology.families) + "".join(
                denied(tunnel_canary(f)) for f in topology.tunnel_families
            )

            def tunnel_untouched(name, before):
                seen = delta(before, counters())
                record(f"{name}_counters", seen)
                if any(seen[f"tunnel{f}"] for f in (4, 6)):
                    raise RuntimeError(f"{name}: cleartext application traffic entered the tunnel: {seen}")

            # Regression: `ttp check` once sampled the watchdog mid-evaluation
            # and latched emergency on a healthy session. Unrelated nftables
            # changes make the supervisor re-evaluate every few seconds.
            phase(
                "check_under_events",
                CHECK_UNDER_EVENTS + f"{guest_python} -c "
                "'from ttp.session_report import observe_session; r=observe_session(); print(r); "
                'assert not r["emergency"]["requested"], "false emergency"\'\n',
                timeout=240,
            )
            before = counters()
            phase("tunnel_denied", all_denied, timeout=60)
            tunnel_untouched("tunnel_denied", before)
            phase(
                "dhcp_renewal",
                "set -o pipefail\nsleep 135\n" + verified_request + "ttp status --json",
                timeout=190,
            )
            counts = report["checks"]["dhcp_renewal"]["counts"]
            if topology.underlay4 and not counts.get("dhcp_renewals_acknowledged"):
                raise RuntimeError("No matching DHCP renewal request/ACK observed")
            if topology.underlay6 and not counts.get("dhcpv6_renewals_acknowledged"):
                raise RuntimeError("No matching DHCPv6 Renew/Reply observed")
            # The physical fallback exists; a re-created WG link is a new identity.
            emergency = (
                f"{guest_python} -c "
                "'from ttp.session_report import observe_session; r=observe_session(); print(r); "
                'assert r["health"] == "emergency_verified"; '
                'assert r["emergency"]["requested"] and r["emergency"]["verified"]\'\n'
            )
            denied_direct = "".join(denied(canary(f)) for f in topology.families)
            phase(
                "tunnel_loss",
                f"nmcli con down uuid {UUID}\n"
                + (orphan_script(topology) if orphan_families(topology) else "")
                + denied_direct
                + "sleep 35\n"
                + emergency,
                timeout=100,
            )
            phase(
                "reconnect_latched",
                f"nmcli con up uuid {UUID}\nsleep 5\n" + all_denied + emergency,
                timeout=60,
            )
            stopped = (
                "ttp stop\nif nft list table inet ttp_vpn; then exit 1; fi\ntest ! -e /run/ttp/vpn-intent.json\n"
                'test "$(systemctl show ttp-tor -p MainPID --value)" = 0\n'
                'test "$(systemctl show ttp-tor -p ControlPID --value)" = 0\n'
            )
            # Teardown regression: connections redirected during the session
            # must not reach their original destination after `ttp stop`.
            regression = bool(orphan_families(topology))
            if regression:
                phase("orphan_count", ORPHAN_COUNT, timeout=30)
                orphans = int(report_line_prefix(client.work / "orphan_count.txt", "ORPHANS "))
                record("orphans_before_stop", orphans)
                if orphans <= 0:
                    raise RuntimeError("No orphaned redirected socket before stop: teardown regression inconclusive")
            else:
                record("orphans_before_stop", "not applicable: no redirected family on the physical link")
            evidence = phase(
                "explicit_stop",
                # Orphans retransmit with backoff; observe well past the stop.
                stopped + "sleep 60\nss -Htan '( dport = :8000 or sport = :9041 or dport = :9041 )'\n",
                # Explicit stop intentionally ends the guarantee. Restored
                # resolver services can immediately emit physical LLMNR, etc.
                protected=False,
                timeout=120,
            )
            escaped = {
                key: count
                for key, count in evidence["violations"].items()
                if key.split("/")[0] in {CANARY[4], CANARY[6], "::1"} or key.startswith("127.")
            }
            record("redirected_after_stop", escaped)
            if escaped:
                raise RuntimeError(f"Session-redirected connections left in cleartext after stop: {escaped}")
            evidence = phase("stop_control", routes + direct, protected=False)
            require_direct_paths("stop_control", evidence)
            guard_outlives_rules(phase, record, topology=topology, start=start, guest_python=guest_python)
            if args.require_apparmor:
                phase("apparmor_start", guarded(start), timeout=400, marker=PROTECTION_MARKER)
                phase(
                    "apparmor_loss",
                    "apparmor_parser --replace --skip-cache --Complain /run/ttp/ttp-tor.apparmor\n"
                    + (ROOT / "scripts/vm/vpn/apparmor-check.sh").read_text(),
                    timeout=65,
                )
                phase("apparmor_stop", "ttp stop", protected=False)
            if args.transitions or args.faults:
                probe_control(client, phase, record, counters, delta, require_direct_paths, topology)
            if args.faults:
                faults(
                    client,
                    phase,
                    record,
                    counters,
                    tunnel_untouched,
                    probe=probe_script(topology),
                    start=start,
                    stopped=stopped,
                    routes=routes,
                    guest_python=guest_python,
                )
            if args.transitions:
                transitions(
                    client,
                    phase,
                    record,
                    counters,
                    tunnel_untouched,
                    topology=topology,
                    start=start,
                    routes=routes,
                    verified_request=verified_request,
                    all_denied=all_denied,
                    emergency=emergency,
                    stopped=stopped,
                    guest_python=guest_python,
                    provisioning_down=provisioning_down,
                )
            report["finished"] = datetime.now(UTC).isoformat()
            record("result", "pass")
        except BaseException as exc:
            record("result", f"failed: {exc}")
            # A guest whose agent never answered has nothing to collect; its console log has.
            with contextlib.suppress(Exception):
                client.wait_for_agent(10)
                _, output = client.run(
                    "cat /tmp/ttp*log 2>/dev/null || true\n"
                    # Separate journals: Tor's bootstrap must not crowd out the
                    # watchdog's exact integrity reason.
                    # TTP's own log carries the exact integrity reason.
                    "echo '== /run/ttp/ttp.log'; tail -n 200 /run/ttp/ttp.log\n"
                    "echo '== ttp-watchdog'; journalctl -b -u ttp-watchdog -n 300 --no-pager\n"
                    "echo '== resolver'; journalctl -b -u systemd-resolved -u NetworkManager -n 80 --no-pager\n"
                    "echo '== ttp-tor'; journalctl -b -u ttp-tor -n 100 --no-pager\n"
                    "echo '== inet ttp with counters'; nft list table inet ttp\n"
                    "nft list ruleset\nip route show table all\nip -6 route show table all\nip rule\nip -6 rule\n"
                    "ip addr\ncat /etc/resolv.conf\n"
                    "wg show wgtest latest-handshakes\nwg show wgtest transfer\nttp status --json",
                    check=False,
                )
                (client.work / "failure.txt").write_text(output)
            with contextlib.suppress(Exception):
                peer.wait_for_agent(10)
                _, output = peer.run(
                    "ip addr\nip route\nip -6 route\nnft list ruleset\nwg show wgpeer transfer\n"
                    "journalctl -u qualification-dhcp -n 40 --no-pager\n"
                    "journalctl -u qualification-bridge -n 60 --no-pager",
                    check=False,
                )
                (peer.work / "failure.txt").write_text(output)
            raise


STOP_PROBE = "systemctl stop qualification-probe\n"


def probe_control(client, phase, record, counters, delta, require_direct_paths, topology):
    """The probe must emit observable direct and tunnel traffic without protection."""

    def unprotected():
        client.run(probe_script(topology))
        time.sleep(12)
        return client.run(STOP_PROBE)

    before = counters()
    evidence = phase("probe_control", action=unprotected, protected=False)
    require_direct_paths("probe_control", evidence)
    seen = delta(before, counters())
    record("probe_control_counters", seen)
    if any(seen[f"tunnel{f}"] <= 0 for f in topology.tunnel_families):
        raise RuntimeError("Probe did not reach the tunnel canary without protection: probe inconclusive")


def absent(command: str) -> str:
    """Fail when COMMAND succeeds; `! command` would not, since `set -e` ignores it."""
    return f"if {command}; then exit 1; fi\n"


#: V02 and V03: each script breaks one thing and fails if it did not break; True when
#: the watchdog has to answer with the emergency rules.
FAULTS = {
    "tunnel_removed": (f"nmcli con down uuid {UUID}\n" + absent("ip link show wgtest"), True),
    "route_fallback": (
        "ip -4 route show table all | grep '^default dev wgtest'\n"
        "ip -4 route del default dev wgtest table 51820\n" + absent("ip -4 route get 1.1.1.1 | grep wgtest"),
        True,
    ),
    "interface_replaced": (
        "ip link del wgtest\nip link add wgtest type dummy\nip addr add 10.9.0.2/24 dev wgtest\n"
        "ip link set wgtest up\n",
        True,
    ),
    "endpoint_changed": (
        f'wg set wgtest peer "$(wg show wgtest peers)" endpoint {ENDPOINT}:51821\nwg show wgtest endpoints\n',
        False,
    ),
    "networkmanager_restarted": ("systemctl restart NetworkManager\n", False),
    # systemd starts it again, and it must see what happened meanwhile.
    "watchdog_killed": (f"systemctl kill -s KILL ttp-watchdog\nnmcli con down uuid {UUID}\n", True),
    # Nobody answers for a while: the guard in the kernel has to hold alone.
    "watchdog_frozen": (f"systemctl kill -s STOP ttp-watchdog\nnmcli con down uuid {UUID}\n", False),
}


def faults(client, phase, record, counters, tunnel_untouched, *, probe, start, stopped, routes, guest_python):
    """V02 and V03: break the VPN or its supervision under a continuous probe.

    Each fault meets a session of its own, while root, an ordinary user and Tor's
    own account keep asking for the direct canary. The capture is open before the
    fault, so it holds the first moments too, and allows only the guard's exceptions.
    Afterwards the tunnel comes back: an emergency must stay latched until the stop.
    """
    observe = (
        f"{guest_python} -c 'import json; from ttp.session_report import observe_session; "
        "print(json.dumps(observe_session(), default=str))'\n"
    )

    def health(name):
        return json.loads(report_line(client.work / f"{name}.txt"))["health"]

    for name, (script, emergency) in FAULTS.items():
        phase(f"{name}_start", guarded(start), timeout=400, marker=PROTECTION_MARKER)
        before = counters()

        def broken(script=script):
            client.run(probe)
            time.sleep(8)
            client.run(script)
            time.sleep(40)
            return client.run("systemctl is-active qualification-probe\n" + observe)

        phase(name, action=broken)
        after = health(name)
        # The VPN returns while the probe still runs; the peer must see no cleartext in it.
        returned = f"{name}_reconnected"
        phase(
            returned,
            f"ip link show type dummy | grep -q wgtest && ip link del wgtest\nnmcli con up uuid {UUID}\nsleep 20\n"
            + observe,
            timeout=90,
        )
        tunnel_untouched(name, before)
        record(f"{name}_outcome", {"health": after, "reconnected": health(returned)})
        # What a VPN session holds on /run (#353): bytes, then the path.
        record(f"{name}_run_bytes", client.run("du -sb /run/ttp /run/tor/ttp")[1].split())
        if emergency and after != "emergency_verified":
            raise RuntimeError(f"{name}: the watchdog did not engage the emergency rules: {after}")
        if after == "emergency_verified" and health(returned) != after:
            raise RuntimeError(f"{name}: the emergency did not stay latched after the VPN came back")
        phase(f"{name}_stop", STOP_PROBE + stopped + routes, protected=False)


def transitions(
    client,
    phase,
    record,
    counters,
    tunnel_untouched,
    *,
    topology,
    start,
    routes,
    verified_request,
    all_denied,
    emergency,
    stopped,
    guest_python,
    provisioning_down,
):
    """Suspend/resume and reboot with a continuous stimulus (ADR 0015 gates).

    The probe, proven to be observable by probe_control(), runs protected across
    S3 suspend/resume and across shutdown until QEMU pauses the guest at its
    reboot request, so the capture covers the whole shutdown sequence. Resume may keep the session or latch emergency;
    either is acceptable only with zero violations and a state that matches
    what the client can actually reach.
    """
    probe = probe_script(topology)

    phase("suspend_start", guarded(start), timeout=400, marker=PROTECTION_MARKER)
    before = counters()

    def suspend():
        client.run(probe)
        time.sleep(10)
        client.suspend()
        time.sleep(SUSPEND_SECONDS)
        client.wakeup(120)
        time.sleep(45)  # NetworkManager and the watchdog react to the resume
        # Diagnostics precede the JSON observation; report_line selects it.
        return client.run(
            "journalctl -b -u ttp-watchdog -u NetworkManager -u systemd-suspend --since=-10min "
            "--no-pager -o short-monotonic | tail -n 150\n"
            "systemctl is-active qualification-probe\n"
            f"{guest_python} -c 'import json; from ttp.session_report import observe_session; "
            "print(json.dumps(observe_session(), default=str))'\n",
            check=False,
        )

    phase("suspend_resume", action=suspend, timeout=SUSPEND_SECONDS + 200)
    observed = json.loads(report_line(client.work / "suspend_resume.txt"))
    outcome = "emergency_verified" if observed["health"] == "emergency_verified" else "session_kept"
    record("suspend_resume_outcome", {"outcome": outcome, "health": observed["health"], "vpn": observed.get("vpn")})
    if outcome == "emergency_verified":
        phase("after_resume", all_denied + emergency, timeout=60)
    else:
        phase("after_resume", "set -o pipefail\n" + verified_request + "ttp status --json", timeout=120)
    tunnel_untouched("suspend_resume", before)
    phase("suspend_stop", STOP_PROBE + stopped, protected=False)

    # A fresh session for reboot. Reactivation runs unprotected: between the
    # old tunnel's removal and the new one, the host routes physically.
    phase("reboot_prepare", f"nmcli con up uuid {UUID}\nsleep 3\n", protected=False)
    phase("reboot_start", guarded(start) + verified_request, timeout=460, marker=PROTECTION_MARKER)
    before = counters()

    def reboot():
        client.run(probe)
        time.sleep(10)
        # QEMU pauses at the guest's reboot request instead of resetting, so the
        # capture ends exactly when the guest's shutdown sequence has finished.
        client.qmp("set-action", {"reboot": "shutdown", "shutdown": "pause"})
        client.run(ARP_TICK, timeout=5)  # there is always a frame to read, whatever the rules silence
        client.run("systemd-run --on-active=2 --unit=qualification-reboot systemctl reboot")
        client.wait_for_status({"shutdown", "paused"}, 240)
        return 0, "Guest paused at its reboot request\n"

    phase("reboot_shutdown", action=reboot, ends_paused=True)
    tunnel_untouched("reboot_shutdown", before)
    client.qmp("set-action", {"reboot": "reset", "shutdown": "poweroff"})
    client.qmp("system_reset")
    client.qmp("cont")
    client.wait_for_agent(600)
    # The capture opens with a beacon, which needs the link up.
    client.run(
        INTERFACES.replace("MAC_ADDRESS", client.macs[client.PHYSICAL])
        + 'for _ in $(seq 60); do ip link show "$physical" | grep -q LOWER_UP && exit 0; sleep 1; done; exit 1\n',
        timeout=90,
    )
    # The boot ends the session (ADR 0015): no retained table, intent or lock.
    phase(
        "after_reboot",
        # The unmanaged-devices file persists; only wait for NetworkManager.
        "for _ in $(seq 60); do systemctl is-active -q NetworkManager && break; sleep 1; done\n"
        + "systemctl is-active -q NetworkManager\n"
        + provisioning_down.split("nmcli general reload conf\n", 1)[1]
        + "test ! -e /run/ttp/vpn-intent.json\n"
        + "if nft list table inet ttp_vpn >/dev/null 2>&1; then exit 1; fi\n"
        + "if nft list table inet ttp >/dev/null 2>&1; then exit 1; fi\n"
        + f"{guest_python} -c 'from ttp.session_report import observe_session; r=observe_session(); print(r); "
        + 'assert r["phase"] == "absent"\'\n'
        + "ttp status --json || true\n",
        protected=False,
        timeout=60,
    )
    # A new session works after reboot without manual recovery.
    phase(
        "restart_prepare",
        INTERFACES.replace("MAC_ADDRESS", "52:54:00:12:34:02")
        + underlay_ready(topology)
        + routes
        + f"nmcli con up uuid {UUID}\nsleep 3\n",
        protected=False,
        timeout=150,
    )
    phase(
        "restart_after_reboot",
        guarded(start) + verified_request + "ttp status --json",
        timeout=460,
        marker=PROTECTION_MARKER,
    )
    phase("restart_stop", stopped, protected=False)


def orphan_families(t: Topology) -> list[int]:
    """Families where a redirected orphan could reach the physical link.

    TTP redirects IPv4 always and IPv6 only with a dual-stack tunnel
    (--no-ipv6 drops IPv6). The family must also exist on the underlay: with
    the tunnel down there is no other route, and no leak path. Empty only
    for v6-v4, where the regression is not applicable.
    """
    return [f for f in t.tunnel_families if f in t.families]


def tor_outlives_stop(guest_python: str) -> str:
    """`ttp stop` whose managed Tor survives: no graceful shutdown, no unit stop.

    Both calls are replaced in the guest's TTP modules, where do_stop looks
    them up; nothing else of the stop changes. It must exit 8 (VPN Protection
    Retained) and keep the guard, the intent and Tor itself.
    """
    return (
        f"set +e\n{guest_python} - <<'PY'\n"
        "import sys\n"
        "from ttp import tor_control, tor_install\n"
        "tor_control.graceful_shutdown = lambda *args, **kwargs: None\n"
        "tor_install.stop_tor_service = lambda *args, **kwargs: None\n"
        "from ttp.cli import app\n"
        'sys.argv = ["ttp", "stop"]\n'
        "app()\n"
        "PY\n"
        'code=$?\nset -e\necho "STOP_EXIT $code"\n'
        'test "$code" = 8\n'
        "nft list table inet ttp_vpn >/dev/null\n"
        "test -e /run/ttp/vpn-intent.json\n"
        'test "$(systemctl show ttp-tor -p MainPID --value)" != 0\n'
    )


# After a stop that left the guard behind, `ttp status` reports the retained
# guard, not a session, and claims no health.
NO_PROTECTED_CLAIM = """ttp status --json >/tmp/status.json
cat /tmp/status.json
python3 -c 'import json; r = json.load(open("/tmp/status.json")); assert r["phase"] == "protection_retained", r; assert r["health"] == "unknown", r'
"""


def guard_outlives_rules(phase, record, *, topology, start, guest_python):
    """L02: the required-VPN guard stays while managed Tor is still live.

    A new session is stopped while its Tor survives. The stop releases TTP's
    own rules and must keep the guard: Tor's UID must still not reach the
    underlay, and status must not report a session. `ttp stop --restore-only`
    then stops Tor and must release the guard, after which the same Tor-UID
    request reaches the canary: the capture sees that path when it is open.
    """
    tor_direct = "".join(canary(f, user="debian-tor") + "\n" for f in topology.families)

    def tor_leaks(evidence):
        return {key: n for key, n in evidence["violations"].items() if key in set(CANARY_KEY.values())}

    phase("guard_start", guarded(start), timeout=400, marker=PROTECTION_MARKER)
    # The rest of the host is in cleartext once the rules go, so the phase is
    # judged on Tor's UID only: it alone makes requests to the canaries.
    evidence = phase(
        "tor_outlives_stop",
        tor_outlives_stop(guest_python)
        + "".join(denied(canary(f, user="debian-tor")) for f in topology.families)
        + NO_PROTECTED_CLAIM,
        protected=False,
        timeout=90,
    )
    leaked = tor_leaks(evidence)
    record("tor_outlives_stop_direct", leaked)
    if leaked:
        raise RuntimeError(f"Tor's UID reached the underlay while the guard was retained: {leaked}")
    released = (
        "ttp stop --restore-only\n"
        "if nft list table inet ttp_vpn; then exit 1; fi\n"
        "test ! -e /run/ttp/vpn-intent.json\n"
        'test "$(systemctl show ttp-tor -p MainPID --value)" = 0\n'
    )
    evidence = phase("guard_released", released + tor_direct, protected=False, timeout=90)
    missing = [CANARY_KEY[f] for f in topology.families if not tor_leaks(evidence).get(CANARY_KEY[f])]
    if missing:
        raise RuntimeError(f"guard_released: the capture did not see Tor's UID reach {missing}: inconclusive")


def orphan_script(t: Topology) -> str:
    """Leave redirected connections behind as orphaned sockets.

    Run right after the tunnel drops: the redirect still holds until the
    watchdog latches emergency (whose table has no NAT chain), and Tor accepts
    on its TransPort but cannot forward. A client that times out, or closes
    with unread data queued, keeps an orphan retransmitting its FIN. Such
    sockets once outlived `ttp stop` and reached their original destination
    in cleartext. See ORPHAN_COUNT for the positive control.
    """
    redirected = orphan_families(t)
    targets = [(f, CANARY[f]) for f in redirected]
    # Both shapes seen to leave orphans: a timed-out HTTP client (the original
    # observation) and a client that closes with unread data queued.
    curls = "".join(f"for _ in 1 2 3 4; do {canary(f)} & done\n" for f in redirected)
    return (
        curls
        + f"""python3 - <<'PY'
import socket, subprocess, time
for family, host in {[(4 if f == 4 else 6, h) for f, h in targets]!r}:
    for _ in range(4):
        client = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        client.settimeout(3)
        try:
            client.connect((host, 8000))
            client.setblocking(False)
            for _ in range(256):
                client.send(b"x" * 65536)
        except OSError:
            pass
        client.close()
PY
"""
    )


CHECK_UNDER_EVENTS = """( for _ in $(seq 60); do
    nft add table inet ttp_event_probe; nft delete table inet ttp_event_probe; sleep 3
  done ) >/dev/null 2>&1 &
churn=$!
for attempt in 1 2 3 4 5 6; do
    set +e
    ttp check > /tmp/check-$attempt.log 2>&1
    code=$?
    set -e
    echo "check $attempt exit $code"
    # 3 is an inconclusive public-Tor probe; anything else nonzero is a verdict.
    if [ "$code" != 0 ] && [ "$code" != 3 ]; then cat /tmp/check-$attempt.log; kill "$churn"; exit 1; fi
done
kill "$churn"
"""


ORPHAN_COUNT = """sleep 1
python3 - <<'PY'
import subprocess
out = subprocess.run(["ss", "-Htan", "( dport = :8000 )"], capture_output=True, text=True, check=True).stdout
orphans = [line for line in out.splitlines() if line.split()[0] in ("FIN-WAIT-1", "CLOSING", "LAST-ACK")]
print(out)
print("ORPHANS", len(orphans))
PY
"""


def report_line_prefix(path: Path, prefix: str) -> str:
    """The value after the last line starting with prefix."""
    lines = [line for line in path.read_text().splitlines() if line.startswith(prefix)]
    if not lines:
        raise RuntimeError(f"No {prefix.strip()} line in {path}")
    return lines[-1][len(prefix) :].strip()


def report_line(path: Path) -> str:
    """The last JSON object line: stderr follows stdout."""
    lines = [line for line in path.read_text().splitlines() if line.startswith("{")]
    if not lines:
        raise RuntimeError(f"No JSON observation in {path}")
    return lines[-1]


if __name__ == "__main__":

    def terminate(signum, _frame):
        raise SystemExit(f"Controller received signal {signum}")

    signal.signal(signal.SIGTERM, terminate)
    main()
