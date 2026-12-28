# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Properties of the generated nftables ruleset, for every configuration (#247).

Derived from docs/security-assessment.md (OBJ-1: no cleartext egress outside
Tor), ADR 0004 (exemptions are by uid/gid, and only the ones asked for) and
ADR 0009 (systemd-resolved may not send DNS itself). Checked on the ruleset
text; the NSE suite (``make test-nse``) checks what the kernel does with it.
"""

import re
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from ttp.firewall.builder import _build_ruleset

CI = settings(derandomize=True, max_examples=300, deadline=None)

uid = st.integers(1, 2**31 - 2)
config = st.fixed_dictionaries(
    {
        "tor_uid": uid,
        "transport_port": st.integers(1, 65535),
        "dns_port": st.integers(1, 65535),
        "ipv6_avail": st.booleans(),
        "allow_root": st.booleans(),
        "lan_bypass": st.booleans(),
        "bypass_uids": st.one_of(st.none(), st.lists(uid, max_size=3)),
        "bypass_gids": st.one_of(st.none(), st.lists(uid, max_size=3)),
        "resolved_uid": st.one_of(st.none(), uid),
        "cgroup_bypass": st.booleans(),
    }
)


BYPASS_SLICE = 'socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept'


def exempts_an_identity(rule: str) -> bool:
    """An accept keyed on who sends: a uid, a gid, or the root-only bypass slice."""
    return rule.startswith("meta sk") or rule == BYPASS_SLICE


def chain(ruleset: str, name: str) -> list[str]:
    body = re.search(rf"chain {name} {{\n(.*?)\n\s*}}", ruleset, re.S)
    assert body, name
    return [line.strip() for line in body.group(1).splitlines() if line.strip() and not line.strip().startswith("#")]


@CI
@given(config)
def test_what_no_rule_accepts_is_rejected_for_both_families(cfg: dict[str, Any]) -> None:
    """OBJ-1: the last rule of the output filter rejects everything, whatever the address family."""
    rules = chain(_build_ruleset(**cfg), "filter_out")
    assert rules[-1] == 'counter name "cleartext_rejected" reject'
    assert "policy drop" in chain(_build_ruleset(**cfg), "filter_forward")[0]


@CI
@given(config)
def test_only_the_identities_asked_for_are_exempt(cfg: dict[str, Any]) -> None:
    """ADR 0004: Tor's uid, root when allowed, and the bypass uids and gids; nobody else."""
    rules = chain(_build_ruleset(**cfg), "filter_out")
    uids = {int(m) for r in rules for m in re.findall(r"^meta skuid (\d+) accept$", r)}
    gids = {int(m) for r in rules for m in re.findall(r"^meta skgid (\d+) accept$", r)}
    assert cfg["tor_uid"] in uids
    assert uids <= {cfg["tor_uid"], *(cfg["bypass_uids"] or []), *([0] if cfg["allow_root"] else [])}
    assert gids <= set(cfg["bypass_gids"] or [])
    assert all(
        not re.match(r"meta sk(uid|gid) \S+ .*accept", r) or re.match(r"^meta sk(uid|gid) \d+ accept$", r)
        for r in rules
    )
    assert (BYPASS_SLICE in rules) == cfg["cgroup_bypass"]


@CI
@given(config)
def test_no_accept_is_keyed_on_udp(cfg: dict[str, Any]) -> None:
    """UDP leaves only to Tor's DNSPort on loopback, which the loopback accept covers."""
    for rule in chain(_build_ruleset(**cfg), "filter_out"):
        if rule.endswith("accept"):
            assert "udp" not in rule and "l4proto" not in rule, rule


@CI
@given(config)
def test_resolved_cannot_send_dns_itself(cfg: dict[str, Any]) -> None:
    """ADR 0009: systemd-resolved's own traffic off loopback is dropped, on both families."""
    rules = chain(_build_ruleset(**cfg), "filter_out")
    resolved = cfg["resolved_uid"]
    exempt = {cfg["tor_uid"], *(cfg["bypass_uids"] or []), *([0] if cfg["allow_root"] else [])}
    if resolved is None or resolved in exempt:
        return
    assert f"meta skuid {resolved} ip daddr != 127.0.0.1 drop" in rules
    assert f"meta skuid {resolved} ip6 daddr != ::1 drop" in rules or "meta nfproto ipv6 drop" in rules
    drops = rules.index(f"meta skuid {resolved} ip daddr != 127.0.0.1 drop")
    assert all(not r.endswith("accept") or exempts_an_identity(r) for r in rules[:drops])


@CI
@given(config)
def test_without_ipv6_the_family_is_dropped_before_anything_is_accepted(cfg: dict[str, Any]) -> None:
    """IPv6 off: no IPv6 packet reaches an accept, except from an exempt identity (ADR 0004)."""
    if cfg["ipv6_avail"]:
        return
    rules = chain(_build_ruleset(**cfg), "filter_out")
    drop = rules.index("meta nfproto ipv6 drop")
    assert all(not r.endswith("accept") or exempts_an_identity(r) for r in rules[:drop])
