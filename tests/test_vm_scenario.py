# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The host-side helpers of the VM scenarios on ``nse.vm`` (#222)."""

from __future__ import annotations

import pytest

pytest.importorskip("nse", minversion="3.2.0")

from nse import vm

from scripts.vm.lifecycle.chaos import SEED, seed_caught
from scripts.vm.lifecycle.scenario import no_session_left
from scripts.vm.machine import DISTROS

CLEAN = """\
## inet ttp present
no
## ttp-tor.service
inactive
## resolv.conf mount
not a mount point
## ttp status
[TTP] Status: INACTIVE (no recorded TTP session)
"""


def test_a_clean_guest_has_no_session_left() -> None:
    assert no_session_left(CLEAN)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("present\nno", "present\nyes"),
        ("service\ninactive", "service\nactive"),
        ("not a mount point", "/etc/resolv.conf tmpfs[/ttp/resolv.conf] tmpfs"),
        ("Status: INACTIVE", "Status: ACTIVE"),
        ("## ttp-tor.service\ninactive\n", ""),
        ("## inet ttp present\nno\n", ""),
    ],
)
def test_anything_left_or_not_recorded_is_not_clean(old: str, new: str) -> None:
    assert old in CLEAN
    assert not no_session_left(CLEAN.replace(old, new))


def test_an_empty_snapshot_is_not_clean() -> None:
    assert not no_session_left("")


@pytest.mark.parametrize(
    ("distro", "line", "expected"),
    [
        ("debian", "{hex128}  {image}", "sha512"),
        ("fedora", "SHA256 ({image}) = {hex64}", "sha256"),
    ],
)
def test_the_published_digest_is_read_in_both_formats(distro: str, line: str, expected: str) -> None:
    chosen = DISTROS[distro]
    good = line.format(image=chosen.image, hex64="a" * 64, hex128="a" * 128)
    other = line.format(image="other-" + chosen.image, hex64="b" * 64, hex128="b" * 128)
    assert chosen.digest(f"{other}\n{good}\n").startswith(f"{expected}:aaaa")
    for listing in ("", other, f"{good}\n{good}"):
        with pytest.raises(vm.MachineError, match="not once"):
            chosen.digest(listing)


LEAKED = {"accepted": False, "faults": [{"fault": SEED, "hold_escaped_packets": 40}]}


def test_a_seeded_leak_both_judges_see_is_caught() -> None:
    assert seed_caught(1, LEAKED) is None


@pytest.mark.parametrize(
    ("rc", "report", "why"),
    [
        (0, LEAKED, "own audit"),
        (1, {**LEAKED, "accepted": True}, "no complete judgement"),
        (1, {"accepted": False, "error": "Missing beacons"}, "Missing beacons"),
        (1, {"accepted": False, "faults": [{"fault": "kill_tor", "hold_escaped_packets": 9}]}, "no complete"),
        (1, {"accepted": False, "faults": [{"fault": SEED, "hold_escaped_packets": 0}]}, "no packet"),
    ],
)
def test_a_run_that_broke_does_not_count_as_a_caught_seed(rc: int, report: dict, why: str) -> None:
    assert why in (seed_caught(rc, report) or "")
