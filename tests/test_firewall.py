# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for ttp.firewall - Stateless nftables management.

All tests mock subprocess.run so no real firewall rules are ever touched.
"""

from __future__ import annotations

import importlib
import json
import logging
import re
import subprocess
from collections import Counter
from unittest.mock import MagicMock, patch

import pytest

from ttp.exceptions import FirewallError
from ttp.firewall import apply_rules, destroy_rules, emergency, read_counters
from ttp.firewall.builder import BYPASS_MATCH
from ttp.paths import resolve


@pytest.fixture(autouse=True)
def mock_cgroup_support():
    with (
        patch("ttp.firewall.runner._has_cgroup_bypass_support", return_value=True),
        patch("ttp.firewall.builder._has_cgroup_bypass_support", return_value=True),
    ):
        yield


# apply_rules


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.LOCK_DIR")
@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner.subprocess.run")
def test_apply_rules_is_a_single_atomic_transaction(mock_run, mock_pwd, mock_lock_dir, mock_rules_path):
    """The table reset must ride in the same nft script as the ruleset.

    Issuing `add table` and `flush table` as separate nft invocations would leave a
    window in which the table exists but is empty - no redirect and no drop - during
    which traffic egresses in cleartext. The whole swap must be one transaction.
    """
    mock_run.return_value = MagicMock(returncode=0)
    mock_pwd.return_value = MagicMock(pw_uid=123)

    apply_rules(tor_user="debian-tor")

    # Exactly one nft invocation touches the rules, and it is a script-driven (atomic) one;
    # the other only zeroes the counters. The script goes in on stdin: a fixed file under
    # /run/ttp would be a name nft resolves a second time, after TTP has already written it.
    load, counters = mock_run.call_args_list
    assert load.args[0] == [resolve("nft"), "-f", "-"]
    assert counters.args[0][1:3] == ["reset", "counters"]

    # The script itself carries the reset, ahead of the table definition.
    script = load.kwargs["input"]
    reset_pos = script.index("delete table inet ttp")
    assert script.index("add table inet ttp") < reset_pos
    assert reset_pos < script.index("table inet ttp {")


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.LOCK_DIR")
@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner.subprocess.run")
def test_apply_rules_failure_triggers_destroy(mock_run, mock_pwd, mock_lock_dir, mock_rules_path):
    """If rule injection fails, it must attempt to destroy the table."""
    mock_pwd.return_value = MagicMock(pw_uid=123)
    # The single injection call fails; the rollback calls that follow succeed.
    mock_run.side_effect = [
        subprocess.CalledProcessError(1, "nft", stderr="syntax error"),  # inject
        MagicMock(returncode=0),  # destroy: flush (rollback)
        MagicMock(returncode=0),  # destroy: delete (rollback)
    ]

    with pytest.raises(FirewallError):
        apply_rules(tor_user="debian-tor")

    # Check that rollback attempted deletion through the trusted binary path.
    assert any(c.args[0] == [resolve("nft"), "delete", "table", "inet", "ttp"] for c in mock_run.call_args_list)


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_ruleset_logic_content(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify the generated ruleset string contains critical safety rules in order."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor", lan_bypass=True)

    # Capture the ruleset string passed to _run_nft_string
    ruleset = mock_run_string.call_args[0][0]

    # 1. Check for the Kill-Switch and forwarding filter chains
    assert "chain filter_out" in ruleset
    assert "chain filter_forward" in ruleset

    # 2. Check for UID exemptions in the NAT output chain (Order is critical)
    output_block = ruleset.split("chain output")[1].split("chain filter_out")[0]
    # Tor exemption must be first
    assert "meta skuid 110 accept" in output_block
    assert output_block.find("meta skuid 110 accept") < output_block.find("dnat")
    # Verify the cgroup bypass rule
    assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" ip daddr != 127.0.0.1 accept' in output_block

    # 3. Check for exemptions in the filter_out chain
    filter_block = ruleset.split("chain filter_out")[1].split("chain filter_forward")[0]
    assert "meta skuid 110 accept" in filter_block
    assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept' in filter_block
    # By default, root is NOT exempted (allow_root=False)
    assert "meta skuid 0 accept" not in filter_block
    assert "ip daddr 127.0.0.0/8 accept" in filter_block

    # Default LAN bypass should be present
    lan_bypass_rule = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
    assert lan_bypass_rule in output_block
    assert lan_bypass_rule in filter_block

    # A new TCP connection that was not redirected is an alarm, whatever its destination,
    # and only once every exemption has had its say.
    assert filter_block.index(UNREDIRECTED_TCP) > filter_block.index("fib daddr type local accept")
    assert "1.1.1.1" not in ruleset

    # 4. DNAT targets match shifted TTP ports (9041 TransPort, 9054 DNSPort)
    assert "127.0.0.1:9041" in ruleset
    assert "127.0.0.1:9054" in ruleset

    # 5. DNS redirect MUST appear before LAN bypass in the output chain.
    #    Browsers often use the LAN gateway (e.g. 192.168.1.1) as DNS resolver.
    #    If LAN bypass came first, those queries would escape to the real ISP.
    dns_pos = output_block.find("dnat ip to 127.0.0.1:9054")
    lan_pos = output_block.find(lan_bypass_rule)
    assert dns_pos != -1, "DNS redirect rule not found in output chain"
    assert lan_pos != -1, "LAN bypass rule not found in output chain"
    assert dns_pos < lan_pos, (
        "DNS redirect must appear BEFORE LAN bypass in the output chain "
        "(LAN gateway DNS queries would otherwise bypass Tor)"
    )

    # 6. Check for IPv6 drop and final reject
    assert "meta nfproto ipv6 drop" in filter_block
    assert "reject" in filter_block
    # Reject must be the last rule
    clean_filter = filter_block.strip()
    while clean_filter.endswith("}"):
        clean_filter = clean_filter[:-1].strip()
    assert clean_filter.endswith("reject")


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
def test_ruleset_logic_content_ipv6(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify the generated ruleset string contains IPv6 redirection rules."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor", lan_bypass=True)

    # Capture the ruleset string passed to _run_nft_string
    ruleset = mock_run_string.call_args[0][0]

    # 1. Check loopback IPv6
    assert "ip6 daddr ::1 accept" in ruleset

    # 2. Check LAN bypass IPv6
    assert "ip6 daddr { fc00::/7, fe80::/10 } accept" in ruleset

    # 3. Check redirection targets
    assert 'udp dport 53 counter name "dns_redirected" dnat ip6 to [::1]:9054' in ruleset
    assert 'meta l4proto tcp counter name "tcp_redirected" dnat ip6 to [::1]:9041' in ruleset

    # 4. Ensure IPv6 is NOT dropped in filter_out
    assert "meta nfproto ipv6 drop" not in ruleset

    # 5. The un-redirected TCP alarm covers both families in one rule
    assert ruleset.count(UNREDIRECTED_TCP) == 1


UNREDIRECTED_TCP = (
    'meta l4proto tcp ct state new ct direction original counter name "tcp_unredirected_rejected" reject with tcp reset'
)
UNREDIRECTED_DNS_V4 = (
    "meta l4proto { tcp, udp } ct state new ct direction original ct original proto-dst 53 ip daddr != 127.0.0.0/8 "
    'counter name "dns_unredirected_rejected" reject'
)
UNREDIRECTED_DNS_V6 = (
    "meta l4proto { tcp, udp } ct state new ct direction original ct original proto-dst 53 ip6 daddr != ::1 "
    'counter name "dns_unredirected_rejected" reject'
)


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4-only", "dual-stack"])
def test_filter_out_rejects_dns_that_nat_output_did_not_redirect(ipv6: bool) -> None:
    """#29: a foreign nat chain ahead of TTP's can take DNS before TTP's redirect does.

    The kernel accepts nat base chains at priority -199 to -151, all of which run
    before TTP's `nat output` at -150; the first nat chain to bind a connection
    ends NAT evaluation for it, so TTP's redirect never runs. A foreign DNAT to a
    WAN resolver then dies at the catch-all reject, but one to a LAN resolver is
    accepted by the LAN bypass and leaves in cleartext. The guard must therefore
    sit ahead of the LAN bypass, and it keys on the *original* destination port
    so a rewrite to another port does not slip past it.
    """
    with (
        patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110)),
        patch("ttp.firewall.runner._run_nft"),
        patch("ttp.firewall.runner._run_nft_string") as mock_run_string,
        patch("ttp.tor_detect.is_ipv6_supported", return_value=ipv6),
    ):
        apply_rules(tor_user="debian-tor", lan_bypass=True)
    ruleset = mock_run_string.call_args[0][0]
    filter_block = ruleset.split("chain filter_out")[1].split("chain filter_forward")[0]

    assert "counter dns_unredirected_rejected" in ruleset
    lan_v4 = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
    assert filter_block.index(UNREDIRECTED_DNS_V4) < filter_block.index(lan_v4)

    if ipv6:
        lan_v6 = "ip6 daddr { fc00::/7, fe80::/10 } accept"
        assert filter_block.index(UNREDIRECTED_DNS_V6) < filter_block.index(lan_v6)
    else:
        # Without IPv6, filter_out drops every IPv6 packet at 1a already.
        assert UNREDIRECTED_DNS_V6 not in filter_block


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_ruleset_allow_root(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """--allow-root exempts root in both chains: in filter_out alone its TCP was still redirected."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor", allow_root=True)

    ruleset = mock_run_string.call_args[0][0]
    nat_block = ruleset.split("chain output")[1].split("chain filter_out")[0]
    filter_block = ruleset.split("chain filter_out")[1]
    assert "meta skuid 0 accept" in filter_block
    root_exemption = nat_block.index("meta skuid 0 ip daddr != 127.0.0.1 accept")
    assert root_exemption < nat_block.index("udp dport 53") < nat_block.index("ip protocol tcp counter")


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_root_is_redirected_without_allow_root(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor")
    assert "skuid 0" not in mock_run_string.call_args[0][0]


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_ruleset_no_lan_bypass(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """The LAN has no exemption unless it is asked for: that is the default (#329)."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor")

    ruleset = mock_run_string.call_args[0][0]
    lan_bypass_rule = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
    assert lan_bypass_rule not in ruleset


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_ruleset_custom_ports(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify that custom ports are correctly injected in the ruleset."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor", transport_port=9060, dns_port=9070)

    # Capture the ruleset string passed to _run_nft_string
    ruleset = mock_run_string.call_args[0][0]

    # Verify our custom ports are used
    assert "127.0.0.1:9060" in ruleset
    assert "127.0.0.1:9070" in ruleset
    assert "127.0.0.1:9041" not in ruleset
    assert "127.0.0.1:9054" not in ruleset


# destroy_rules


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.subprocess.run")
def test_destroy_rules(mock_run, mock_rules_path):
    """destroy_rules calls 'nft flush' and then 'nft delete table inet ttp'."""
    mock_run.return_value = MagicMock(returncode=0)

    destroy_rules()

    # Verify both flush and compatible deletion are called
    calls = [c.args[0] for c in mock_run.call_args_list]
    assert [resolve("nft"), "flush", "table", "inet", "ttp"] in calls
    assert [resolve("nft"), "delete", "table", "inet", "ttp"] in calls
    mock_rules_path.unlink.assert_called_once_with(missing_ok=True)


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.subprocess.run")
def test_destroy_rules_idempotent(mock_run, _mock_rules_path):
    """destroy_rules does not raise if nft returns non-zero (table missing)."""
    mock_run.return_value = MagicMock(returncode=1, stderr="Error: No such file")

    # Should not raise exception
    destroy_rules()
    assert mock_run.called


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_ruleset_bypass_rules(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify that generating rules with bypass_uids and bypass_gids adds skuid/skgid rules."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(
        tor_user="debian-tor",
        bypass_uids=[1001, 1002],
        bypass_gids=[2001],
    )

    ruleset = mock_run_string.call_args[0][0]

    # Verify output chain contains bypass rules
    output_block = ruleset.split("chain output")[1].split("chain filter_out")[0]
    assert "meta skuid 1001 ip daddr != 127.0.0.1 accept" in output_block
    assert "meta skuid 1002 ip daddr != 127.0.0.1 accept" in output_block
    assert "meta skgid 2001 ip daddr != 127.0.0.1 accept" in output_block

    # Verify filter_out chain contains bypass rules
    filter_block = ruleset.split("chain filter_out")[1]
    assert "meta skuid 1001 accept" in filter_block
    assert "meta skuid 1002 accept" in filter_block
    assert "meta skgid 2001 accept" in filter_block


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
def test_ruleset_logic_disable_ipv6(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify that disable_ipv6=True drops all IPv6 and avoids IPv6 redirects even if system supports it."""
    mock_pwd.return_value = MagicMock(pw_uid=110)
    apply_rules(tor_user="debian-tor", disable_ipv6=True)

    # Capture the ruleset string passed to _run_nft_string
    ruleset = mock_run_string.call_args[0][0]

    # Ensure IPv6 is dropped in filter_out
    assert "meta nfproto ipv6 drop" in ruleset
    # Ensure no IPv6 redirect
    assert "udp dport 53 dnat ip6 to" not in ruleset
    assert "meta l4proto tcp dnat ip6 to" not in ruleset
    # Ensure no IPv6 LAN bypass
    assert "ip6 daddr { fc00::/7, fe80::/10 } accept" not in ruleset


@patch("ttp.firewall.emergency._run_nft")
def test_apply_teardown_lockdown(mock_run_nft):
    """Verify that apply_teardown_lockdown constructs and executes the correct nft command."""
    from ttp.firewall import apply_teardown_lockdown

    # Test with a specific UID
    apply_teardown_lockdown(123)
    mock_run_nft.assert_called_once_with(
        [
            "insert",
            "rule",
            "inet",
            "ttp",
            "filter_out",
            "meta",
            "skuid",
            "!=",
            "123",
            "oifname",
            "!=",
            "lo",
            "drop",
        ]
    )

    mock_run_nft.reset_mock()

    # Test with None (no UID)
    apply_teardown_lockdown(None)
    mock_run_nft.assert_called_once_with(
        [
            "insert",
            "rule",
            "inet",
            "ttp",
            "filter_out",
            "oifname",
            "!=",
            "lo",
            "drop",
        ]
    )


@patch("ttp.firewall.emergency._run_nft")
def test_apply_active_socket_slaughter(mock_run_nft):
    """Verify that apply_active_socket_slaughter constructs and executes the correct nft reject rules."""
    from ttp.firewall import apply_active_socket_slaughter

    apply_active_socket_slaughter()

    assert mock_run_nft.call_count == 2
    calls = mock_run_nft.call_args_list
    assert calls[0].args[0] == [
        "insert",
        "rule",
        "inet",
        "ttp",
        "filter_out",
        "meta",
        "l4proto",
        "udp",
        "counter",
        "reject",
    ]
    assert calls[1].args[0] == [
        "insert",
        "rule",
        "inet",
        "ttp",
        "filter_out",
        "meta",
        "l4proto",
        "tcp",
        "counter",
        "reject",
        "with",
        "tcp",
        "reset",
    ]


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
def test_ruleset_systemd_resolved_rules(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify that systemd-resolved drop rules are injected when the system user exists."""

    def mock_getpwnam(name):
        mock_user = MagicMock()
        if name == "debian-tor":
            mock_user.pw_uid = 110
        elif name == "systemd-resolve":
            mock_user.pw_uid = 105
        else:
            raise KeyError("User not found")
        return mock_user

    mock_pwd.side_effect = mock_getpwnam

    # 1. Test with IPv6 active
    apply_rules(tor_user="debian-tor", disable_ipv6=False)
    ruleset = mock_run_string.call_args[0][0]

    assert "meta skuid 105 ip daddr != 127.0.0.1 drop" in ruleset
    assert "meta skuid 105 ip6 daddr != ::1 drop" in ruleset

    # 2. Test with IPv6 disabled
    apply_rules(tor_user="debian-tor", disable_ipv6=True)
    ruleset_no_ipv6 = mock_run_string.call_args[0][0]

    assert "meta skuid 105 ip daddr != 127.0.0.1 drop" in ruleset_no_ipv6
    assert "meta skuid 105 ip6 daddr != ::1 drop" not in ruleset_no_ipv6


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
def test_ruleset_systemd_resolved_rules_missing_user(mock_ipv6, mock_run_nft, mock_run_string, mock_pwd):
    """Verify that systemd-resolved drop rules are NOT injected if the user does not exist on the system."""

    def mock_getpwnam(name):
        if name == "debian-tor":
            mock_user = MagicMock()
            mock_user.pw_uid = 110
            return mock_user
        raise KeyError("User not found")

    mock_pwd.side_effect = mock_getpwnam

    apply_rules(tor_user="debian-tor")
    ruleset = mock_run_string.call_args[0][0]

    assert "meta skuid 105" not in ruleset


# ---------------------------------------------------------------------------
# _build_ruleset — pure function tests (no subprocess, no root required)
# ---------------------------------------------------------------------------


from ttp.firewall import _build_ruleset  # noqa: E402


def _base_kwargs(**overrides) -> dict:
    """Return a baseline set of arguments for _build_ruleset."""
    defaults = dict(
        tor_uid=1000,
        transport_port=9041,
        dns_port=9054,
        ipv6_avail=False,
        allow_root=False,
        lan_bypass=True,
        bypass_uids=None,
        bypass_gids=None,
        resolved_uid=None,
        cgroup_bypass=False,
    )
    defaults.update(overrides)
    return defaults


LAN_RULES = ["ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"]


def _rules(**options) -> Counter[str]:
    """The ruleset's lines without comments, and how often each one occurs."""
    lines = (line.strip() for line in _build_ruleset(**_base_kwargs(**{"lan_bypass": False, **options})).splitlines())
    return Counter(line for line in lines if line and not line.startswith("#"))


@pytest.mark.parametrize(
    ("option", "added"),
    [
        ({"allow_root": True}, ["meta skuid 0 ip daddr != 127.0.0.1 accept", "meta skuid 0 accept"]),
        ({"bypass_uids": [1001]}, ["meta skuid 1001 ip daddr != 127.0.0.1 accept", "meta skuid 1001 accept"]),
        ({"bypass_gids": [1002]}, ["meta skgid 1002 ip daddr != 127.0.0.1 accept", "meta skgid 1002 accept"]),
        ({"cgroup_bypass": True}, [f"{BYPASS_MATCH} ip daddr != 127.0.0.1 accept", f"{BYPASS_MATCH} accept"]),
        ({"resolved_uid": 105}, ["meta skuid 105 ip daddr != 127.0.0.1 drop"]),
        ({"vpn_transport": "meta oif 2 accept"}, ["meta oif 2 accept"]),
        ({"lan_bypass": True}, LAN_RULES * 3),  # prerouting, nat output, filter_out
    ],
    ids=lambda value: next(iter(value)) if isinstance(value, dict) else "",
)
def test_an_option_adds_its_own_rules_and_nothing_else(option: dict, added: list[str]) -> None:
    assert _rules(**option) - _rules() == Counter(added)
    assert not _rules() - _rules(**option), "a rule is there only while the option is off"


def test_the_lan_bypass_covers_ipv6_only_when_ipv6_is_on() -> None:
    added = _rules(lan_bypass=True, ipv6_avail=True) - _rules(ipv6_avail=True)
    assert set(added) == {*LAN_RULES, "ip6 daddr { fc00::/7, fe80::/10 } accept"}


def test_ipv6_replaces_one_drop_with_rules_that_are_all_about_ipv6() -> None:
    off, on = _rules(ipv6_avail=False), _rules(ipv6_avail=True)
    assert off - on == Counter(["meta nfproto ipv6 drop"])
    assert [rule for rule in on - off if not re.search(r"\bip6\b|\bicmpv6\b", rule)] == []


class TestBuildRuleset:
    """Verify _build_ruleset() returns correct nftables rule strings."""

    def test_returns_string(self):
        result = _build_ruleset(**_base_kwargs())
        assert isinstance(result, str)
        assert len(result) > 0

    def test_contains_ttp_table(self):
        result = _build_ruleset(**_base_kwargs())
        assert "table inet ttp" in result

    def test_tor_uid_exempt(self):
        result = _build_ruleset(**_base_kwargs(tor_uid=555))
        assert "meta skuid 555 accept" in result

    def test_transport_port_in_redirect(self):
        result = _build_ruleset(**_base_kwargs(transport_port=19041))
        assert "127.0.0.1:19041" in result

    def test_dns_port_in_redirect(self):
        result = _build_ruleset(**_base_kwargs(dns_port=19054))
        assert "127.0.0.1:19054" in result

    def test_ipv4_only_no_ipv6_rules(self):
        result = _build_ruleset(**_base_kwargs(ipv6_avail=False))
        assert "::1" not in result
        assert "ip6" not in result

    def test_ipv6_avail_adds_ipv6_rules(self):
        result = _build_ruleset(**_base_kwargs(ipv6_avail=True))
        assert "ip6" in result
        assert "::1" in result

    def test_ipv6_leak_prevention_when_disabled(self):
        result = _build_ruleset(**_base_kwargs(ipv6_avail=False))
        assert "meta nfproto ipv6 drop" in result

    def test_no_ipv6_leak_prevention_when_enabled(self):
        result = _build_ruleset(**_base_kwargs(ipv6_avail=True))
        assert "meta nfproto ipv6 drop" not in result

    def test_neighbour_discovery_is_the_kernel_s_and_only_with_ipv6(self):
        """Order matters: a program's own message is refused before the kernel's is accepted (#406)."""
        messages = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert }"
        rules = [line.strip() for line in _build_ruleset(**_base_kwargs(ipv6_avail=True)).splitlines()]
        assert [rule for rule in rules if "icmpv6" in rule] == [
            f'{messages} meta skuid != 4294967295 counter name "cleartext_rejected" reject',
            f"ip6 hoplimit 255 {messages} accept",
            "ip6 hoplimit 255 ip6 daddr ff02::2 icmpv6 type nd-router-solicit accept",
        ]
        assert "icmpv6" not in _build_ruleset(**_base_kwargs(ipv6_avail=False))

    def test_allow_root_adds_root_rule(self):
        result = _build_ruleset(**_base_kwargs(allow_root=True))
        assert "meta skuid 0 accept" in result

    def test_disallow_root_no_root_rule(self):
        result = _build_ruleset(**_base_kwargs(allow_root=False))
        assert "meta skuid 0 accept" not in result

    def test_lan_bypass_adds_rfc1918_rules(self):
        result = _build_ruleset(**_base_kwargs(lan_bypass=True))
        assert "10.0.0.0/8" in result
        assert "192.168.0.0/16" in result

    def test_no_lan_bypass_omits_rfc1918_rules(self):
        result = _build_ruleset(**_base_kwargs(lan_bypass=False))
        assert "10.0.0.0/8" not in result
        assert "192.168.0.0/16" not in result

    def test_bypass_uid_nat_and_filter(self):
        result = _build_ruleset(**_base_kwargs(bypass_uids=[1001, 1002]))
        assert "meta skuid 1001 ip daddr != 127.0.0.1 accept" in result
        assert "meta skuid 1002 ip daddr != 127.0.0.1 accept" in result
        assert "meta skuid 1001 accept" in result

    def test_bypass_gid_nat_and_filter(self):
        result = _build_ruleset(**_base_kwargs(bypass_gids=[2001]))
        assert "meta skgid 2001 ip daddr != 127.0.0.1 accept" in result
        assert "meta skgid 2001 accept" in result

    def test_bypass_uid_ipv6_rules_when_ipv6_enabled(self):
        result = _build_ruleset(**_base_kwargs(bypass_uids=[1001], ipv6_avail=True))
        assert "meta skuid 1001 ip6 daddr != ::1 accept" in result

    def test_no_bypass_uid_ipv6_rules_when_ipv6_disabled(self):
        result = _build_ruleset(**_base_kwargs(bypass_uids=[1001], ipv6_avail=False))
        assert "meta skuid 1001 ip6 daddr != ::1 accept" not in result

    def test_cgroup_bypass_rule_present(self):
        result = _build_ruleset(**_base_kwargs(cgroup_bypass=True))
        assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept' in _filter_out_block(result)

    def test_cgroup_bypass_leaves_loopback_dns_to_tor(self):
        """/etc/resolv.conf names 127.0.0.1 during a session, and only Tor answers there."""
        nat = _build_ruleset(**_base_kwargs(cgroup_bypass=True, ipv6_avail=True)).split("chain output")[1]
        nat = nat.split("chain filter_out")[0]
        assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" ip daddr != 127.0.0.1 accept' in nat
        assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" ip6 daddr != ::1 accept' in nat
        assert 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept' not in nat

    def test_no_cgroup_bypass_rule_absent(self):
        result = _build_ruleset(**_base_kwargs(cgroup_bypass=False))
        assert "ttp-bypass.slice" not in result

    def test_rendered_comments_contain_no_python_values(self):
        """A brace in the f-string template is evaluated: `{...}` rendered as
        `Ellipsis` in the ruleset an operator reads with `nft list table`."""
        result = _build_ruleset(**_base_kwargs(ipv6_avail=True, resolved_uid=999))
        for artefact in ("Ellipsis", "None", "True", "False"):
            assert artefact not in result

    def test_resolved_uid_drop_rule(self):
        result = _build_ruleset(**_base_kwargs(resolved_uid=999))
        assert "meta skuid 999 ip daddr != 127.0.0.1 drop" in result

    def test_no_resolved_uid_no_drop_rule(self):
        result = _build_ruleset(**_base_kwargs(resolved_uid=None))
        # No resolved drop rule should appear (there is no uid to reference)
        assert "ip daddr != 127.0.0.1 drop" not in result

    @pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4-only", "dual-stack"])
    def test_unredirected_tcp_alarm_always_present(self, ipv6):
        assert UNREDIRECTED_TCP in _build_ruleset(**_base_kwargs(ipv6_avail=ipv6))

    def test_catchall_reject_present(self):
        result = _build_ruleset(**_base_kwargs())
        # The catch-all reject must appear in filter_out, before filter_forward
        filter_out_idx = result.index("chain filter_out")
        filter_forward_idx = result.index("chain filter_forward")
        filter_out_block = result[filter_out_idx:filter_forward_idx]
        assert "reject" in filter_out_block

    def test_filter_forward_policy_drop(self):
        result = _build_ruleset(**_base_kwargs())
        assert "filter_forward" in result
        assert "policy drop" in result

    def test_prerouting_chain_present(self):
        result = _build_ruleset(**_base_kwargs())
        assert "chain prerouting" in result
        assert "hook prerouting" in result

    def test_nat_output_chain_present(self):
        result = _build_ruleset(**_base_kwargs())
        assert "chain output" in result
        assert "hook output" in result

    def test_pure_function_idempotent(self):
        """Same inputs must always produce identical output."""
        kwargs = _base_kwargs(tor_uid=42, bypass_uids=[100], bypass_gids=[200], ipv6_avail=True)
        assert _build_ruleset(**kwargs) == _build_ruleset(**kwargs)


# Emergency & teardown paths


class TestEmergencyTeardown:
    """The two paths whose failure mode would be fail-OPEN rather than fail-closed."""

    @patch("ttp.firewall.runner.RULES_TEMP_PATH")
    @patch("ttp.firewall.runner.LOCK_DIR")
    @patch("ttp.firewall.runner.subprocess.run")
    def test_killswitch_is_a_single_atomic_transaction(self, mock_run, mock_lock_dir, mock_rules_path):
        """The killswitch must never flush the table in a separate nft call.

        The killswitch fires when integrity is already lost. A separate flush would
        empty the table - removing the redirect before installing the drop - which is
        an open network at the worst possible moment.
        """
        from ttp.firewall import apply_emergency_killswitch

        mock_run.return_value = MagicMock(returncode=0)
        apply_emergency_killswitch()

        assert mock_run.call_count == 1
        assert mock_run.call_args.args[0] == [resolve("nft"), "-f", "-"]

        script = mock_run.call_args.kwargs["input"]
        assert "add table inet ttp" in script
        assert script.index("delete table inet ttp") < script.index("table inet ttp {")
        # And the resulting table really is the drop-all one.
        assert "policy drop" in script

    @patch("ttp.firewall.emergency._run_nft")
    def test_teardown_lockdown_missing_chain_stays_quiet(self, mock_run_nft, caplog):
        """An already-stopped session is the expected case: debug, not warning."""
        from ttp.firewall import apply_teardown_lockdown

        mock_run_nft.side_effect = subprocess.CalledProcessError(1, "nft", stderr="Error: No such file or directory")
        with caplog.at_level(logging.WARNING, logger="ttp"):
            apply_teardown_lockdown(tor_uid=123)

        assert caplog.records == []

    @pytest.mark.parametrize(
        ("stderr", "loud"),
        [
            ("Error: Could not process rule: No such file or directory", False),
            # nft starts every refusal of the kernel the same way.
            ("Error: Could not process rule: Device or resource busy", True),
            ("Error: Could not process rule: Operation not supported", True),
        ],
    )
    @patch("ttp.firewall.emergency._run_nft")
    def test_only_a_missing_object_is_quiet(self, mock_run_nft, caplog, stderr, loud):
        """A refused lockdown was once logged at debug level as a table that did not exist."""
        from ttp.firewall import apply_teardown_lockdown

        mock_run_nft.side_effect = subprocess.CalledProcessError(1, "nft", stderr=stderr)
        with caplog.at_level(logging.WARNING, logger="ttp"):
            apply_teardown_lockdown(tor_uid=123)

        assert ("Teardown lockdown FAILED" in caplog.text) is loud

    @patch("ttp.firewall.emergency._run_nft")
    def test_teardown_lockdown_real_failure_is_loud(self, mock_run_nft, caplog):
        """A genuine nft failure leaves a cleartext window and must be visible."""
        from ttp.firewall import apply_teardown_lockdown

        mock_run_nft.side_effect = subprocess.CalledProcessError(1, "nft", stderr="Operation not permitted")
        with caplog.at_level(logging.WARNING, logger="ttp"):
            apply_teardown_lockdown(tor_uid=123)

        assert any(r.levelno >= logging.WARNING for r in caplog.records)
        assert "Teardown lockdown FAILED" in caplog.text

    @patch("ttp.firewall.emergency._run_nft")
    def test_socket_slaughter_real_failure_is_loud(self, mock_run_nft, caplog):
        """Same contract for the socket slaughter step."""
        from ttp.firewall import apply_active_socket_slaughter

        mock_run_nft.side_effect = subprocess.CalledProcessError(1, "nft", stderr="Operation not permitted")
        with caplog.at_level(logging.WARNING, logger="ttp"):
            apply_active_socket_slaughter()

        assert "Active socket slaughter FAILED" in caplog.text

    # The killswitch's *own* error handler. Every other test in this class checks
    # what happens when a teardown step fails; these two check what happens when
    # the last resort fails.
    #
    # The killswitch fires when the watchdog has already concluded integrity is
    # lost, so the only remaining question is whether the caller finds out. A
    # swallowed exception here is the worst failure mode TTP has: the FSM would
    # transition to `killswitch` and report the network isolated while it is
    # still wide open. That is fail-OPEN reported as fail-closed.

    @patch("ttp.firewall.emergency._apply_table_atomically")
    def test_killswitch_failure_reaches_the_caller_unwrapped(self, mock_apply, caplog):
        """A FirewallError from the transaction propagates as itself.

        `_apply_table_atomically` already raises `FirewallError` with the nft
        stderr in it. Re-wrapping would bury that message one exception deeper
        for no gain, so the handler re-raises instead - and the operator, who is
        being told the network could not be isolated, gets the reason nft gave.
        """
        from ttp.firewall import apply_emergency_killswitch

        original = FirewallError("nft: Operation not permitted")
        mock_apply.side_effect = original

        with caplog.at_level(logging.ERROR, logger="ttp"), pytest.raises(FirewallError) as exc_info:
            apply_emergency_killswitch()

        # The same object, not a copy wrapping it.
        assert exc_info.value is original
        assert "Failed to apply emergency killswitch" in caplog.text
        assert "Operation not permitted" in caplog.text

    @patch("ttp.firewall.emergency._apply_table_atomically")
    def test_killswitch_never_swallows_an_unexpected_failure(self, mock_apply, caplog):
        """Anything the transaction did not anticipate is still raised, as FirewallError.

        An `OSError` - nft missing, /run unwritable, the tmpfs full - is not
        something `_apply_table_atomically` converts, so without the wrap it
        would escape as a bare OSError that callers catching `FirewallError`
        would miss entirely. The FSM is one such caller.

        The cause chain is preserved so the original is still diagnosable.
        """
        from ttp.firewall import apply_emergency_killswitch

        root_cause = OSError("[Errno 28] No space left on device")
        mock_apply.side_effect = root_cause

        with caplog.at_level(logging.ERROR, logger="ttp"), pytest.raises(FirewallError) as exc_info:
            apply_emergency_killswitch()

        assert exc_info.value.__cause__ is root_cause
        assert "No space left on device" in str(exc_info.value)
        assert "Failed to apply emergency killswitch" in caplog.text


# ---------------------------------------------------------------------------
# Teardown lockdown: the tor_uid reaching nft argv must be a plain integer.
#
# nft joins its non-option argv into one buffer and lexes it line-wise, so a
# newline or ';' inside a single argument begins another nft command. The value
# originates from the session lock, so a string there must never be formatted
# straight into the rule.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        pytest.param("0\ninsert rule inet ttp filter_out accept #", id="newline-injection"),
        pytest.param("0; insert rule inet ttp filter_out accept", id="semicolon-injection"),
        pytest.param("not-a-uid", id="not-a-number"),
        pytest.param("-1", id="negative"),
        pytest.param(["0"], id="wrong-type"),
    ],
)
def test_apply_teardown_lockdown_refuses_a_non_integer_tor_uid(hostile):
    """A crafted tor_uid must never reach nft's argv."""
    with patch("ttp.firewall.emergency._run_nft") as mock_nft:
        with pytest.raises(ValueError):
            emergency.apply_teardown_lockdown(hostile)
        mock_nft.assert_not_called()


def test_apply_teardown_lockdown_accepts_an_integer_uid():
    """The ordinary path still emits the skuid exemption."""
    with patch("ttp.firewall.emergency._run_nft") as mock_nft:
        emergency.apply_teardown_lockdown(107)

    args = mock_nft.call_args.args[0]
    assert args == [
        "insert",
        "rule",
        "inet",
        "ttp",
        "filter_out",
        "meta",
        "skuid",
        "!=",
        "107",
        "oifname",
        "!=",
        "lo",
        "drop",
    ]


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner.subprocess.run")
def test_apply_rules_never_stages_the_ruleset_in_a_file(mock_run, mock_pwd):
    """The ruleset must not be written to a path nft then reopens by name.

    /run/ttp holds files root creates by fixed name. Writing the ruleset there
    and passing nft the path resolves it twice: the write can follow a symlink
    and truncate an arbitrary file as root, and the second resolution can be
    steered at different content in between.
    """
    mock_run.return_value = MagicMock(returncode=0)
    mock_pwd.return_value = MagicMock(pw_uid=123)

    with patch("ttp.firewall.runner.RULES_TEMP_PATH") as mock_path:
        apply_rules(tor_user="debian-tor")
        mock_path.write_text.assert_not_called()

    load = next(call for call in mock_run.call_args_list if "-f" in call.args[0])
    assert load.args[0][1:] == ["-f", "-"]
    assert load.kwargs["input"].startswith("add table inet ttp")


# ---------------------------------------------------------------------------
# The IPv6 kill-switch must outrank every family-agnostic exemption.
#
# "meta skuid", "meta skgid" and "socket cgroupv2" match IPv4 and IPv6 alike,
# and per nft(8) `accept` terminates evaluation of the chain. An exemption
# placed ahead of the drop therefore hides it, and that principal's IPv6
# leaves in cleartext while README and the CLI banner both say all IPv6 is
# dropped.
# ---------------------------------------------------------------------------


def _filter_out_block(ruleset: str) -> str:
    start = ruleset.index("chain filter_out")
    return ruleset[start : ruleset.index("chain filter_forward", start)]


@pytest.mark.parametrize(
    ("kwargs", "exemption"),
    [
        pytest.param({"allow_root": True}, "meta skuid 0 accept", id="allow-root"),
        pytest.param({"bypass_uids": [9999]}, "meta skuid 9999 accept", id="bypass-uid"),
        pytest.param({"bypass_gids": [8888]}, "meta skgid 8888 accept", id="bypass-gid"),
        pytest.param(
            {"cgroup_bypass": True},
            'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept',
            id="cgroup-bypass",
        ),
    ],
)
def test_ipv6_killswitch_precedes_every_family_agnostic_exemption(kwargs, exemption):
    block = _filter_out_block(_build_ruleset(**_base_kwargs(ipv6_avail=False, **kwargs)))

    drop = block.index("meta nfproto ipv6 drop")
    assert exemption in block, "test fixture no longer emits the exemption it checks"
    assert drop < block.index(exemption), (
        f"{exemption!r} is evaluated before the IPv6 drop, so that principal's IPv6 escapes"
    )


def test_ipv6_killswitch_still_follows_the_tor_daemon_exemption():
    """Tor keeps its exemption ahead of the drop.

    In --external-daemon mode TTP never writes the torrc, so an externally
    managed Tor may legitimately reach an IPv6 guard or bridge. Putting the
    drop first would strand it.
    """
    block = _filter_out_block(_build_ruleset(**_base_kwargs(ipv6_avail=False, tor_uid=110)))
    assert block.index("meta skuid 110 accept") < block.index("meta nfproto ipv6 drop")


def test_apply_rules_refuses_an_unknown_tor_user():
    """An unresolvable account must fail closed, not become a stray uid."""
    with patch("ttp.firewall.runner.pwd.getpwnam", side_effect=KeyError("ghost")):
        with pytest.raises(FirewallError, match="not found on system"):
            apply_rules(tor_user="ghost")


@patch("ttp.firewall.runner.pwd.getpwnam")
@patch("ttp.firewall.runner.subprocess.run")
def test_apply_rules_tears_down_when_the_ruleset_is_rejected(mock_run, mock_pwd):
    """A half-applied table is an open network; the failure path must destroy it."""
    mock_pwd.return_value = MagicMock(pw_uid=123)
    mock_run.side_effect = subprocess.CalledProcessError(1, ["nft"], stderr="syntax error")

    with (
        patch("ttp.firewall.runner.destroy_rules") as destroy,
        pytest.raises(FirewallError),
    ):
        apply_rules(tor_user="debian-tor")

    destroy.assert_called_once()


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.subprocess.run")
def test_destroy_rules_raises_when_the_table_is_still_there(mock_run, _mock_rules_path):
    """ "destroy failed" and "already gone" must not be confused.

    Reporting success while the table stands would leave the operator believing
    the network was restored.
    """
    mock_run.side_effect = [
        MagicMock(returncode=0),  # nft flush table
        MagicMock(returncode=1, stderr=b"permission denied"),  # nft delete
        MagicMock(returncode=0),  # nft list table -> still present
    ]

    with pytest.raises(FirewallError, match="Failed to destroy"):
        destroy_rules()


@patch("ttp.firewall.runner.RULES_TEMP_PATH")
@patch("ttp.firewall.runner.subprocess.run")
def test_destroy_rules_treats_an_absent_table_as_success(mock_run, _mock_rules_path):
    """Tearing down twice is not an error."""
    mock_run.side_effect = [
        MagicMock(returncode=0),  # nft flush table
        MagicMock(returncode=1, stderr=b"No such file or directory"),  # nft delete
        MagicMock(returncode=1),  # nft list table -> gone
    ]

    assert destroy_rules() is True


def test_the_unit_suite_never_touches_the_real_runtime_directory():
    """No test may reach into /run/ttp.

    A host that has run TTP keeps /run/ttp (root-owned 0750): a test reading it
    as a normal user fails with PermissionError, and one run as root would
    delete a real session's artifacts (destroy_rules() unlinks a stale ruleset
    file on every exit path). conftest's autouse fixture redirects every
    module-level runtime path; this asserts that no module under ``ttp`` still
    holds one it missed, so a new constant cannot silently reach the host.
    """
    import pkgutil
    from pathlib import PurePath

    import ttp

    leaked = []
    for info in pkgutil.walk_packages(ttp.__path__, prefix="ttp."):
        module = importlib.import_module(info.name)
        for attribute, value in vars(module).items():
            if isinstance(value, PurePath) and str(value).startswith("/run/ttp"):
                leaked.append(f"{info.name}.{attribute} = {value}")

    assert not leaked, "runtime paths not redirected by conftest.runtime_paths: " + ", ".join(leaked)


# ---------------------------------------------------------------------------
# Named counters. A counter answers a question an absence cannot: whether a
# rule that should be unreachable ever fired, and whether the redirect a probe
# relies on actually matched.
# ---------------------------------------------------------------------------


def test_the_ruleset_declares_every_counter_it_references():
    """A rule naming a counter that was never declared makes nft reject the load."""
    import re

    ruleset = _build_ruleset(**_base_kwargs(ipv6_avail=True, cgroup_bypass=True))

    declared = set(re.findall(r"^\s*counter (\w+) \{ \}", ruleset, re.M))
    referenced = set(re.findall(r'counter name "(\w+)"', ruleset))

    assert referenced, "no counters are referenced; the test fixture has drifted"
    assert referenced <= declared, f"undeclared counters referenced: {referenced - declared}"


def test_the_catch_all_reject_is_counted():
    """This is the number `ttp status` reports as blocked cleartext."""
    block = _filter_out_block(_build_ruleset(**_base_kwargs()))
    assert 'counter name "cleartext_rejected" reject' in block


# ---------------------------------------------------------------------------
# #36: a connection open before `ttp start` must be told, not left hanging.
#
# The catch-all rejects such a connection's packets, but the error the kernel
# generates for a locally originated packet - ICMP, or a TCP reset - is itself
# a packet addressed to the host's own address. On a public address it matched
# neither the loopback nor the LAN rule and the catch-all rejected it too, so
# the socket never heard and sat in retransmission until its own timeout.
# ---------------------------------------------------------------------------

LOCAL_DESTINATION_ACCEPT = "fib daddr type local accept"
TCP_RESET_CATCH_ALL = 'meta l4proto tcp counter name "cleartext_rejected" reject with tcp reset'


def test_traffic_to_the_hosts_own_addresses_is_accepted_before_the_catch_all():
    block = _filter_out_block(_build_ruleset(**_base_kwargs()))
    assert block.index(LOCAL_DESTINATION_ACCEPT) < block.index(TCP_RESET_CATCH_ALL)


def test_the_catch_all_answers_tcp_with_a_reset_and_everything_else_as_before():
    """A reset ends an established socket; the ICMP error alone leaves a receiver waiting."""
    block = _filter_out_block(_build_ruleset(**_base_kwargs()))
    reset = block.index(TCP_RESET_CATCH_ALL)
    rest = block[reset + len(TCP_RESET_CATCH_ALL) :]
    assert '\n            counter name "cleartext_rejected" reject\n' in rest


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4-only", "dual-stack"])
def test_the_local_destination_accept_comes_after_every_reject_that_must_see_it(ipv6: bool):
    """Must not shadow the IPv6 kill-switch or the un-redirected DNS guard.

    Both key on packets that could otherwise match `fib daddr type local`: IPv6 to
    one of the host's own v6 addresses, and DNS DNATed to one of its own
    addresses by a foreign chain (#29). Placing the accept above either would
    turn a reject into an accept for exactly those packets.
    """
    block = _filter_out_block(_build_ruleset(**_base_kwargs(ipv6_avail=ipv6)))
    local = block.index(LOCAL_DESTINATION_ACCEPT)
    assert block.index("ct original proto-dst 53") < local
    if not ipv6:
        assert block.index("meta nfproto ipv6 drop") < local


@patch("ttp.firewall.runner.subprocess.run")
def test_read_counters_parses_nft_json(mock_run):
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout=json.dumps(
            {
                "nftables": [
                    {"metainfo": {"version": "1.1.0"}},
                    {"counter": {"family": "inet", "name": "tcp_unredirected_rejected", "packets": 7, "bytes": 420}},
                    {"counter": {"family": "inet", "name": "cleartext_rejected", "packets": 0, "bytes": 0}},
                ]
            }
        ),
    )

    assert read_counters() == {"tcp_unredirected_rejected": 7, "cleartext_rejected": 0}


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(OSError("no nft"), id="binary-missing"),
        pytest.param(subprocess.CalledProcessError(1, ["nft"]), id="table-absent"),
        pytest.param(subprocess.TimeoutExpired(["nft"], 10), id="timeout"),
    ],
)
@patch("ttp.firewall.runner.subprocess.run")
def test_read_counters_returns_empty_when_it_cannot_measure(mock_run, failure):
    """An unreadable counter must not be handed back as a zero.

    A caller that reads 0 as "nothing fired" would treat "I could not look" as
    evidence of health -- the defect class this project has been removing
    everywhere else.
    """
    mock_run.side_effect = failure
    assert read_counters() == {}


@patch("ttp.firewall.runner.subprocess.run")
def test_read_counters_survives_unparseable_output(mock_run):
    mock_run.return_value = MagicMock(returncode=0, stdout="not json at all")
    assert read_counters() == {}


@patch("ttp.firewall.runner.subprocess.run")
def test_a_malformed_counter_entry_does_not_lose_the_readable_ones(mock_run):
    """One unusable entry must not cost the caller every other counter.

    `read_counters` feeds a security decision - the watchdog treats a non-zero
    un-redirected TCP reject as an integrity failure - so dropping the whole reading because
    one entry is unparseable would turn a measurable state into an unmeasured
    one, silently.
    """
    mock_run.return_value = MagicMock(
        returncode=0,
        stdout=json.dumps(
            {
                "nftables": [
                    {"counter": {"name": "dns_redirected", "packets": "not-a-number"}},
                    {"counter": {"name": "tcp_unredirected_rejected", "packets": 7}},
                    {"counter": {"packets": 3}},
                    {"metainfo": {"version": "1.0.9"}},
                ]
            }
        ),
    )

    counters = read_counters()

    assert counters == {"tcp_unredirected_rejected": 7}


# ---------------------------------------------------------------------------
# #80: the table's fingerprint is what the watchdog compares, not chain names.
# ---------------------------------------------------------------------------


def test_the_table_fingerprint_is_the_stateless_listing_hashed() -> None:
    """`-s` leaves counter values out: they change with every packet, the rules do not."""
    import hashlib

    from ttp.firewall import table_fingerprint

    listing = "table inet ttp {\n\tchain filter_out {\n\t}\n}\n"
    with patch("ttp.firewall.runner.subprocess.run", return_value=MagicMock(returncode=0, stdout=listing)) as run:
        assert table_fingerprint() == hashlib.sha256(listing.encode()).hexdigest()
    assert run.call_args.args[0][1:] == ["-s", "list", "table", "inet", "ttp"]


@pytest.mark.parametrize(
    "outcome",
    [
        pytest.param(MagicMock(returncode=1, stdout=""), id="table-absent"),
        pytest.param(OSError("nft missing"), id="nft-unrunnable"),
    ],
)
def test_no_table_has_no_fingerprint(outcome) -> None:
    from ttp.firewall import table_fingerprint

    kwargs = {"side_effect": outcome} if isinstance(outcome, Exception) else {"return_value": outcome}
    with patch("ttp.firewall.runner.subprocess.run", **kwargs):
        assert table_fingerprint() is None


def test_alarm_counters_count_only_new_outbound_connections():
    """A flow from before `ttp start`, or a reply to an inbound packet, is no alarm."""
    result = _build_ruleset(**_base_kwargs(tor_uid=110, ipv6_avail=True))
    for line in result.splitlines():
        if "counter name" in line and any(n in line for n in ("tcp_unredirected", "dns_unredirected")):
            assert "ct state new ct direction original" in line, line
            # Unanswered, such a flow is still `new`: it must meet a refusal off the alarm first.
            earlier = result[: result.index(line)]
            assert "ct direction original ct status confirmed" in earlier, line
    # UDP is never redirected, so refusing it is no alarm: only the catch-all may count it.
    assert "udp dport 443" not in result


@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
def test_counters_start_from_zero_after_the_table_is_loaded(_pwd):
    """A packet between two chains while the table loads meets the alarm and not the redirect."""
    calls = MagicMock()
    with (
        patch("ttp.firewall.runner._run_nft_string", calls.load),
        patch("ttp.firewall.runner._run_nft", calls.run),
        patch("ttp.firewall.runner._has_cgroup_bypass_support", return_value=False),
    ):
        apply_rules(tor_user="debian-tor")
    assert [name for name, _, _ in calls.mock_calls] == ["load", "run"]
    calls.run.assert_called_once_with(["reset", "counters", "table", "inet", "ttp"])


def test_only_tor_answers_from_its_ports_and_tcp_dns_port_is_refused():
    """Tor's ports are unprivileged: another listener there gets nothing through."""
    result = _build_ruleset(**_base_kwargs(tor_uid=110, ipv6_avail=True))
    filter_out = result[result.index("chain filter_out") :]
    guard = 'oifname "lo" meta l4proto { tcp, udp } th sport { 9041, 9054 } meta skuid != 110 drop'
    tcp_dns = 'oifname "lo" tcp dport 9054 reject with tcp reset'
    assert guard in filter_out
    assert tcp_dns in filter_out
    loopback = filter_out.index("ip daddr 127.0.0.0/8 accept")
    assert filter_out.index(guard) < loopback
    assert filter_out.index(tcp_dns) < loopback


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4-only", "dual-stack"])
def test_only_lo_reaches_loopback_so_ttp_is_no_gateway(ipv6: bool):
    """prerouting DNATs every interface to Tor's loopback ports; input keeps them local."""
    result = _build_ruleset(**_base_kwargs(ipv6_avail=ipv6))
    chain = result[result.index("chain filter_in") :]
    assert "type filter hook input priority filter; policy accept;" in chain
    assert 'iifname != "lo" ip daddr 127.0.0.0/8 drop' in chain
    assert ('iifname != "lo" ip6 daddr ::1 drop' in chain) is ipv6


# Tor's ports, blocked while Tor does not hold them


def _nft_echo(handle: int | None) -> MagicMock:
    """What `nft --echo --handle insert rule` prints."""
    rule = 'insert rule inet ttp filter_out oifname "lo" udp dport { 9041, 9054 } reject'
    return MagicMock(stdout=f"{rule} # handle {handle}\n# new generation 6\n" if handle else "", returncode=0)


def _block_rule(proto: str, *verdict: str) -> list[str]:
    rule = ["insert", "rule", "inet", "ttp", "filter_out", "oifname", "lo", "meta", "l4proto", proto]
    return [resolve("nft"), "--echo", "--handle", *rule, "th", "dport", "{", "9080, 9090", "}", *verdict]


class TestTorPortBlock:
    """Any local user can bind Tor's ports while Tor is down; the redirect still points there."""

    @patch("ttp.firewall.runner.subprocess.run")
    def test_both_protocols_are_rejected_and_their_handles_returned(self, mock_run, caplog):
        mock_run.side_effect = [_nft_echo(5), _nft_echo(16)]
        with caplog.at_level(logging.WARNING, logger="ttp"):
            assert emergency.block_tor_ports(9080, 9090) == [5, 16]
        assert [call.args[0] for call in mock_run.call_args_list] == [
            _block_rule("udp", "reject"),
            _block_rule("tcp", "reject", "with", "tcp", "reset"),
        ]
        for call in mock_run.call_args_list:
            assert call.kwargs == {"capture_output": True, "text": True, "check": True, "timeout": 10}
        assert "Tor's ports are blocked" in caplog.text and "FAILED" not in caplog.text

    @patch("ttp.firewall.runner.subprocess.run")
    def test_a_rule_whose_handle_nft_does_not_print_is_not_returned(self, mock_run):
        mock_run.side_effect = [_nft_echo(None), _nft_echo(16)]
        assert emergency.block_tor_ports(9080, 9090) == [16]

    @patch("ttp.firewall.runner.subprocess.run")
    def test_a_refused_rule_is_loud_and_the_one_in_place_is_still_returned(self, mock_run, caplog):
        refused = subprocess.CalledProcessError(
            1, "nft", stderr="Error: Could not process rule: Device or resource busy"
        )
        mock_run.side_effect = [_nft_echo(5), refused]
        with caplog.at_level(logging.WARNING, logger="ttp"):
            assert emergency.block_tor_ports(9080, 9090) == [5]
        assert "Tor port block FAILED" in caplog.text and "busy" not in caplog.text.split("FAILED")[0]
        assert "ports are blocked" not in caplog.text

    @pytest.mark.parametrize("ports", [(0, 9054), (9041, 65536), (-1, 9054), ("9041; flush ruleset", 9054)])
    @patch("ttp.firewall.runner.subprocess.run")
    def test_a_value_that_is_not_a_port_never_reaches_nft(self, mock_run, ports):
        with pytest.raises(ValueError):
            emergency.block_tor_ports(*ports)
        mock_run.assert_not_called()

    @patch("ttp.firewall.runner.subprocess.run")
    def test_the_lowest_and_highest_ports_are_accepted(self, mock_run):
        mock_run.return_value = _nft_echo(5)
        emergency.block_tor_ports(1, 65535)
        assert "1, 65535" in mock_run.call_args.args[0]

    @patch("ttp.firewall.runner.subprocess.run")
    def test_unblocking_deletes_exactly_the_given_rules(self, mock_run):
        emergency.unblock_tor_ports([5, 16])
        delete = [resolve("nft"), "delete", "rule", "inet", "ttp", "filter_out", "handle"]
        assert [call.args[0] for call in mock_run.call_args_list] == [[*delete, "5"], [*delete, "16"]]


@pytest.mark.parametrize(
    ("cgroup", "match"),
    [
        ("ttp.slice/ttp-tor.slice", 'level 2 != "ttp.slice/ttp-tor.slice"'),
        ("system.slice", 'level 1 != "system.slice"'),
    ],
)
def test_only_tors_cgroup_receives_dns_on_the_dns_port(cgroup: str, match: str):
    """A UDP query is delivered before any answer can be refused."""
    result = _build_ruleset(**_base_kwargs(tor_cgroup=cgroup))
    rule = f'iifname "lo" udp dport 9054 socket cgroupv2 {match} drop'
    assert rule in result[result.index("chain filter_in") :]
    assert "socket cgroupv2 level" not in _build_ruleset(**_base_kwargs())


@pytest.mark.parametrize(
    ("processes", "expected"),
    [
        ({"1": (110, "/ttp.slice/ttp-tor.slice/ttp-tor.service")}, "ttp.slice/ttp-tor.slice"),
        (
            {"1": (110, "/system.slice/tor.service"), "2": (110, "/ttp.slice/ttp-tor.slice/ttp-tor.service")},
            "ttp.slice/ttp-tor.slice",
        ),
        ({"1": (110, "/system.slice/system-tor.slice/tor@default.service")}, "system.slice"),
        ({"1": (110, "/system.slice/tor.service"), "2": (110, "/user.slice/user-0.slice/session-1.scope")}, ""),
        ({"1": (0, "/system.slice/tor.service")}, ""),
        ({}, ""),
    ],
    ids=["managed", "managed-and-distribution", "external-service", "also-by-hand", "other-account", "none"],
)
def test_tors_cgroup_is_named_only_when_it_holds_every_tor(tmp_path, processes, expected):
    from ttp.firewall import builder

    # Another account's process and one that has ended come first: the search goes on after both.
    for pid, (uid, cgroup) in {"01": (1000, "/user.slice/user-1000.slice/a.scope"), **processes}.items():
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "status").write_text(f"Name:\ttor\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (tmp_path / pid / "cgroup").write_text(f"0::{cgroup}\n")
    (tmp_path / "00").mkdir()
    listing = MagicMock(**{"glob.return_value": sorted(tmp_path.iterdir())})
    with patch("pathlib.Path", return_value=listing) as path:
        assert builder._tor_cgroup(110) == expected
    path.assert_called_once_with("/proc")
    listing.glob.assert_called_once_with("[0-9]*")


@pytest.mark.parametrize("supported", [True, False])
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
def test_the_dns_port_rule_needs_the_kernels_support(_pwd, supported):
    with (
        patch("ttp.firewall.runner._run_nft"),
        patch("ttp.firewall.runner._run_nft_string") as load,
        patch("ttp.firewall.runner._tor_cgroup", return_value="system.slice") as find,
        patch("ttp.firewall.runner._has_cgroup_bypass_support", return_value=supported) as probe,
    ):
        apply_rules(tor_user="debian-tor")
    find.assert_called_once_with(110)
    assert ("system.slice",) in [asked.args for asked in probe.call_args_list]
    ruleset = load.call_args.args[0]
    assert ('udp dport 9054 socket cgroupv2 level 1 != "system.slice" drop' in ruleset) is supported
    assert ("udp dport 9054 socket cgroupv2" in ruleset) is supported
