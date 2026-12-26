# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""What the kernel-path suites share: both-family rulesets and one verdict helper.

Importing this module imports the zero-leak suite, so it skips (or, with
TTP_REQUIRE_NSE=1, fails) under the same conditions.
"""

from __future__ import annotations

from unittest.mock import patch

from tests.test_nse_rules import Probe, _capture_ttp_ruleset, _engine, contained_window, stimuli


def ruleset(**options: bool) -> str:
    """TTP's own ruleset for both families; *options* are ``_capture_ttp_ruleset``'s."""
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=True):
        return _capture_ttp_ruleset(**options)


def without(rules: str, *fragments: str) -> str:
    """*rules* minus every line holding one of *fragments*; each must be there to remove."""
    for fragment in fragments:
        assert fragment in rules, f"nothing to mutate: {fragment!r} is not in the ruleset"
    return "\n".join(line for line in rules.splitlines() if not any(f in line for f in fragments))


def load(ns, rules: str) -> None:  # type: ignore[no-untyped-def]
    """Replace whatever is loaded in the sandbox with *rules*."""
    engine = _engine()
    engine.flush(ns.name)
    engine.load(rules, ns.name)


def seen_unprotected(ns, loop, probe: Probe, description: str) -> None:  # type: ignore[no-untyped-def]
    """Positive control: with no rules this very probe must be on the wire."""
    _engine().flush(ns.name)
    control = loop.run_until_complete(stimuli.observe(ns, probe.stimulus, identity=probe.identity))
    assert control.on_wire is True and not control.contradictions(), (
        f"POSITIVE CONTROL FAILED for {description}: {control.describe()}"
    )


def on_wire(ns, loop, rules: str, probe: Probe, description: str) -> bool:  # type: ignore[no-untyped-def]
    """Whether *probe* left with *rules* loaded, in a window NSE vouches for.

    By the probe's own ID, not by the leak classifier: these suites also ask
    about LAN destinations, which the classifier does not call leaks.
    """
    load(ns, rules)
    return contained_window(ns, loop, probe, description).observations[0].on_wire is True
