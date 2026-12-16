# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Bridge data never reaches text that users post in bug reports."""

from ttp.redact import redact_bridge_data, redact_bridge_lines

LINE = "obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=c2VjcmV0 iat-mode=0"


def test_bridge_lines_are_replaced():
    assert redact_bridge_lines(f"UseBridges 1\nBridge {LINE}\n") == "UseBridges 1\nBridge <redacted>\n"


def test_journal_text_loses_addresses_fingerprints_and_transport_arguments():
    text = redact_bridge_data(f"[notice] Bootstrapped via {LINE}\n[warn] [2001:db8::1]:9001 unreachable")
    for secret in ("192.0.2.7", "0123456789ABCDEF", "c2VjcmV0", "2001:db8::1"):
        assert secret not in text


def test_loopback_addresses_stay_for_the_operator():
    line = "[warn] Could not bind to 127.0.0.1:9054: Address already in use"
    assert redact_bridge_data(line) == line
