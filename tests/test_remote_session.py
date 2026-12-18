# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""The remote sessions and inbound connections `ttp start` would cut (#329)."""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

import pytest

from ttp import remote_session
from ttp.remote_session import RemotePeer, inbound_connections, refusal, remote_peer, survives

pytestmark = pytest.mark.real_remote_session


def _process(proc: Path, pid: int, name: str, parent: int, environ: dict[str, str] | None = None) -> None:
    directory = proc / str(pid)
    directory.mkdir(parents=True)
    (directory / "status").write_text(f"Name:\t{name}\nPid:\t{pid}\nPPid:\t{parent}\n")
    entries = [f"{key}={value}".encode() for key, value in (environ or {}).items()]
    (directory / "environ").write_bytes(b"\0".join(entries) + b"\0")


class TestRemotePeer:
    def test_ssh_connection_in_the_environment(self, tmp_path):
        peer = remote_peer({"SSH_CONNECTION": "203.0.113.7 51022 192.0.2.10 22"}, pid=1, proc=tmp_path)
        assert peer == RemotePeer("203.0.113.7", "SSH_CONNECTION")

    def test_sudo_dropped_it_but_an_ancestor_kept_it(self, tmp_path):
        _process(tmp_path, 300, "sudo", 200)
        _process(tmp_path, 200, "bash", 100, {"SSH_CONNECTION": "fe80::1%eth0 51022 fe80::2 22"})
        _process(tmp_path, 100, "sshd-session", 1)
        assert remote_peer({}, pid=300, proc=tmp_path) == RemotePeer("fe80::1", "SSH_CONNECTION of an ancestor")

    def test_an_sshd_ancestor_without_the_variable_has_an_unknown_peer(self, tmp_path):
        _process(tmp_path, 300, "sudo", 200)
        _process(tmp_path, 200, "sshd", 1)
        assert remote_peer({}, pid=300, proc=tmp_path) == RemotePeer(None, "sshd ancestor process")

    def test_a_local_console_has_no_peer(self, tmp_path):
        _process(tmp_path, 300, "sudo", 200)
        _process(tmp_path, 200, "bash", 100)
        _process(tmp_path, 100, "login", 1)
        assert remote_peer({}, pid=300, proc=tmp_path) is None

    def test_an_unreadable_process_ends_the_walk(self, tmp_path):
        assert remote_peer({}, pid=4242, proc=tmp_path) is None


@pytest.mark.parametrize(
    "address,lan_bypass,ipv6_blocked,kept",
    [
        ("127.0.0.1", False, True, True),
        ("::1", False, True, True),
        ("192.168.1.5", False, True, False),
        ("192.168.1.5", True, True, True),
        ("203.0.113.7", True, False, False),
        ("fe80::1", True, True, False),
        ("fe80::1", True, False, True),
        ("2001:db8::1", True, False, False),
    ],
)
def test_survives(address, lan_bypass, ipv6_blocked, kept):
    assert survives(address, lan_bypass=lan_bypass, ipv6_blocked=ipv6_blocked) is kept


class TestRefusal:
    def test_a_kept_lan_session_goes_on(self):
        assert refusal(RemotePeer("10.0.0.4", "x"), lan_bypass=True, ipv6_blocked=True) is None

    def test_a_lan_session_names_the_option_that_keeps_it(self):
        reason = refusal(RemotePeer("10.0.0.4", "x"), lan_bypass=False, ipv6_blocked=True)
        assert "on the local network" in reason and "--lan-bypass" in reason

    def test_an_ipv6_lan_session_also_needs_ipv6(self):
        reason = refusal(RemotePeer("fe80::1", "x"), lan_bypass=False, ipv6_blocked=True)
        assert "--lan-bypass" in reason and "--ipv6" in reason

    def test_a_public_session_cannot_be_kept(self):
        reason = refusal(RemotePeer("203.0.113.7", "x"), lan_bypass=True, ipv6_blocked=False)
        assert "public address" in reason and "--lan-bypass" not in reason

    def test_an_unknown_peer_is_refused(self):
        reason = refusal(RemotePeer(None, "sshd ancestor process"), lan_bypass=True, ipv6_blocked=False)
        assert "unknown" in reason


def _hex(address: str) -> str:
    """Encode an address as /proc/net/tcp{,6} prints it: 32-bit words in host order."""
    raw = ipaddress.ip_address(address).packed
    if sys.byteorder == "little":
        raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    return raw.hex().upper()


def _table(path: Path, rows: list[tuple[str, int, str, int, str]]) -> None:
    lines = ["  sl  local_address rem_address   st tx_queue rx_queue"]
    for n, (local, lport, remote, rport, st) in enumerate(rows):
        lines.append(f"{n}: {_hex(local)}:{lport:04X} {_hex(remote)}:{rport:04X} {st} 00000000:00000000")
    path.write_text("\n".join(lines) + "\n")


def test_inbound_connections(tmp_path):
    net = tmp_path / "net"
    net.mkdir()
    _table(
        net / "tcp",
        [
            ("0.0.0.0", 22, "0.0.0.0", 0, "0A"),
            ("192.168.1.2", 22, "192.168.1.9", 50000, "01"),  # inbound SSH
            ("127.0.0.1", 22, "127.0.0.1", 50001, "01"),  # loopback: never cut
            ("192.168.1.2", 41000, "203.0.113.7", 443, "01"),  # outbound: not ours to report
        ],
    )
    _table(
        net / "tcp6",
        [
            ("::", 8080, "::", 0, "0A"),
            ("::ffff:192.168.1.2", 8080, "::ffff:203.0.113.7", 50002, "01"),
            ("2001:db8::2", 8080, "2001:db8::9", 50003, "01"),
        ],
    )
    assert inbound_connections(tmp_path) == [
        (22, "192.168.1.9", 50000),
        (8080, "2001:db8::9", 50003),
        (8080, "203.0.113.7", 50002),
    ]


def test_inbound_connections_without_proc(tmp_path):
    assert inbound_connections(tmp_path) == []


def test_the_lan_networks_match_the_bypass_rule():
    """The preflight's LAN is the one the firewall's bypass rule exempts."""
    source = Path(remote_session.__file__).with_name("firewall").joinpath("builder.py").read_text()
    for network in remote_session.LAN_NETWORKS:
        assert str(network) in source
