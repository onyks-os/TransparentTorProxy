# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Remove bridge data from text that users are asked to post in bug reports."""

from __future__ import annotations

import re

_BRIDGE_LINE = re.compile(r"^(\s*Bridge\s).*$", re.IGNORECASE | re.MULTILINE)
# A relay or bridge address: IPv4 outside loopback, or bracketed IPv6, with a port.
_ADDRESS = re.compile(r"\b(?!127\.)(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b|\[[0-9A-Fa-f:.]+\]:\d{1,5}")
_FINGERPRINT = re.compile(r"\$?\b[0-9A-Fa-f]{40}\b")
_TRANSPORT_ARG = re.compile(r"\b(cert|iat-mode|url|front|fronts|ice|utls-imitate)=\S+", re.IGNORECASE)


def redact_bridge_lines(text: str) -> str:
    """Replace the content of every torrc ``Bridge`` line."""
    return _BRIDGE_LINE.sub(r"\1<redacted>", text)


def redact_bridge_data(text: str) -> str:
    """Replace bridge lines, relay addresses, fingerprints and transport arguments."""
    text = redact_bridge_lines(text)
    text = _ADDRESS.sub("<address>", text)
    text = _FINGERPRINT.sub("<fingerprint>", text)
    return _TRANSPORT_ARG.sub(r"\1=<redacted>", text)
