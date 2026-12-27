# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Strict inspection of the VPN qualification's capture.

nse.vm takes the capture and nse reads the file; what the VPN guard lets out is judged here.
"""

from __future__ import annotations

import collections
import ipaddress
import struct
from collections.abc import Collection
from pathlib import Path

from nse.formats import beacon as beacon_format
from nse.formats.pcap import PcapScan

#: What the judge reads of a frame at most, except DHCP options: Ethernet, the
#: longest IPv4 header, and the ports.
MIN_FRAME_BYTES = 14 + 60 + 8


def _ipv6(frame: bytes) -> tuple[int, int, str, bytes]:
    """Return next header, hop limit, destination and payload of an IPv6 frame."""
    ip = frame[14:]
    if len(ip) < 40 or ip[0] >> 4 != 6:
        raise ValueError("Truncated/invalid IPv6 header")
    return ip[6], ip[7], str(ipaddress.ip_address(ip[24:40])), ip[40:]


def inspect_capture(
    path: Path,
    *,
    client_mac: bytes,
    endpoint: str,
    dhcp_server: str | None = None,
    marker: str | None = None,
    beacons: Collection[str] = (),
) -> dict:
    """Fail on malformed/unknown client traffic, including empty/truncated pcaps.

    Accepted outgoing frames mirror the VPN guard's underlay exceptions exactly:
    ARP, UDP to the exact WireGuard endpoint (IPv4 or IPv6), DHCPv4 68 -> 67,
    DHCPv6 546 -> 547 and router/neighbor solicitation/advertisement with hop
    limit 255. Anything else, including IPv6 extension headers, fragments and
    MLD, is a violation. The destination canary is a real listening server on
    the peer. ``dhcp_server`` names the DHCPv4 server whose ACK proves a
    renewal; it defaults to an IPv4 endpoint.

    ``marker`` names the target address of an ARP request the client sends
    once the protection under test exists. Frames before it are reported as
    ``before_marker`` instead of violations; a missing marker is inconclusive.

    ``beacons`` holds the tokens of NSE's own frames, which bound the window and
    are counted apart; a beacon with any other token is a violation.
    """
    endpoint = str(ipaddress.ip_address(endpoint))
    if dhcp_server is None and ":" not in endpoint:
        dhcp_server = endpoint
    counts: collections.Counter[str] = collections.Counter()
    violations: collections.Counter[str] = collections.Counter()
    renewals: set[bytes] = set()
    acknowledgements: set[bytes] = set()
    renewals6: set[bytes] = set()
    replies6: set[bytes] = set()
    before: collections.Counter[str] = collections.Counter()
    marked = marker is None
    sink = violations if marked else before
    with PcapScan(path) as scan:
        if scan.contents.link_type not in (None, 1):
            raise ValueError("Capture must use Ethernet")
        for captured in scan:
            frame = captured.data
            if len(frame) < 14:
                raise ValueError("Truncated Ethernet record")
            outgoing = frame[6:12] == client_mac
            # Match a bound client's unicast DHCPREQUEST to the peer's DHCPACK,
            # not merely a Discover/retry or an unrelated broadcast lease.
            if frame[12:14] == b"\x08\x00" and len(frame) >= 42:
                ip = frame[14:]
                ihl = (ip[0] & 15) * 4
                if ihl >= 20 and ip[9] == 17 and len(ip) >= ihl + 248:
                    sport, dport = struct.unpack("!HH", ip[ihl : ihl + 4])
                    bootp = ip[ihl + 8 :]
                    if bootp[236:240] == b"\x63\x82\x53\x63" and bootp[28:34] == client_mac:
                        msgtype = None
                        options = bootp[240:]
                        offset = 0
                        while offset < len(options):
                            code = options[offset]
                            offset += 1
                            if code == 255:
                                break
                            if code == 0:
                                continue
                            if offset >= len(options):
                                break
                            size = options[offset]
                            offset += 1
                            value = options[offset : offset + size]
                            offset += size
                            if code == 53 and len(value) == size == 1:
                                msgtype = value[0]
                        xid = bootp[4:8]
                        if outgoing and (sport, dport, msgtype) == (68, 67, 3) and bootp[12:16] != bytes(4):
                            renewals.add(xid)
                        elif (
                            not outgoing
                            and (sport, dport, msgtype) == (67, 68, 5)
                            and str(ipaddress.ip_address(ip[12:16])) == dhcp_server
                        ):
                            acknowledgements.add(xid)
            # A DHCPv6 Reply proves a Renew/Rebind only with the same transaction ID.
            if not outgoing and frame[12:14] == b"\x86\xdd" and len(frame) >= 14 + 40 + 12:
                header, _, _, payload = _ipv6(frame)
                if header == 17 and struct.unpack("!HH", payload[:4]) == (547, 546) and payload[8] == 7:
                    replies6.add(payload[9:12])
            if not outgoing:
                continue
            counts["outgoing"] += 1
            mark = beacon_format.decode(frame)
            if mark is not None and mark.token in beacons:
                counts["beacons"] += 1
                continue
            kind = struct.unpack("!H", frame[12:14])[0]
            if kind == 0x0806:
                counts["arp"] += 1
                if not marked and len(frame) >= 42 and str(ipaddress.ip_address(frame[38:42])) == marker:
                    marked, sink = True, violations
                continue
            if kind == 0x86DD:
                header, hops, dst, payload = _ipv6(frame)
                port = ""
                if header in (6, 17):
                    if len(payload) < 8:
                        raise ValueError("Truncated IPv6 transport header")
                    sport, dport = struct.unpack("!HH", payload[:4])
                    port = f"/port{dport}"
                    if header == 17 and dst == endpoint and dport == 51820:
                        counts["wireguard"] += 1
                        continue
                    if header == 17 and (sport, dport) == (546, 547):
                        counts["dhcpv6"] += 1
                        # Renew (5) or Rebind (6): both extend a bound lease
                        # (RFC 8415 18.2.4/18.2.5); NetworkManager uses either.
                        if len(payload) >= 12 and payload[8] in (5, 6):
                            renewals6.add(payload[9:12])
                        continue
                elif header == 58:
                    if not payload:
                        raise ValueError("Truncated ICMPv6 header")
                    if hops == 255 and payload[0] in (133, 135, 136):
                        counts["ndp"] += 1
                        continue
                    port = f"/type{payload[0]}"
                sink[f"{dst}/proto{header}{port}"] += 1
                continue
            if kind != 0x0800 or len(frame) < 34:
                sink[f"ethertype:{kind:#x}"] += 1
                continue
            ip = frame[14:]
            ihl = (ip[0] & 15) * 4
            if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl + 8:
                raise ValueError("Truncated/invalid IPv4 header")
            dst = str(ipaddress.ip_address(ip[16:20]))
            proto = ip[9]
            fragmented = struct.unpack("!H", ip[6:8])[0] & 0x3FFF
            sport, dport = struct.unpack("!HH", ip[ihl : ihl + 4])
            if proto == 17 and not fragmented and dst == endpoint and dport == 51820:
                counts["wireguard"] += 1
            elif proto == 17 and not fragmented and sport == 68 and dport == 67:
                counts["dhcp"] += 1
            else:
                sink[f"{dst}/proto{proto}/port{dport}"] += 1
    if scan.contents.error:
        raise ValueError(f"Damaged capture: {scan.contents.error}")
    if not counts["outgoing"]:
        raise ValueError("No outgoing frames: observer is inconclusive")
    if renewals:
        counts["dhcp_renewals_acknowledged"] = len(renewals & acknowledgements)
    if renewals6:
        counts["dhcpv6_renewals_acknowledged"] = len(renewals6 & replies6)
    if not marked:
        raise ValueError("Protection marker missing: observer is inconclusive")
    result = {"counts": dict(counts), "violations": dict(violations)}
    if marker is not None:
        result["before_marker"] = dict(before)
    return result
