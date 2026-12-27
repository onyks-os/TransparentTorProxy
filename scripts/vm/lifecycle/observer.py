# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Host-side NSE observer for the lifecycle VM (#30).

The guest runs NSE's portable agents over ssh: a UDP and a TCP stimulus
stream as the unprivileged, non-bypassed user, and clocked beacons as root.
QEMU writes the guest's traffic to a pcap below the guest's own firewall.
This script prepares the agents' command lines and, once a capture is closed,
judges one phase from the pcap, the streams' logs and the beacons:

    observer.py agents DIR
    observer.py stream OBS NAME udp|tcp       # prints the agent's plan, shell-quoted
    observer.py beacon LABEL IFACE            # prints the agent's plan, shell-quoted
    observer.py check OBS PHASE --expect contained|cleartext [--allow-suspend] PCAP...
    observer.py sockets OBS PHASE --expect none|some PCAP...
    observer.py order OBS PHASE PCAP...

A phase is ``<phase>-open`` (beacon), ``<phase>-udp`` and ``<phase>-tcp``
(streams), ``<phase>-close`` (beacon). The beacons are sent before the
streams start and after they stop, so they bracket every attempt.

``check`` prints one line and exits 0 (pass), 1 (fail) or 2 (inconclusive).
An attempt seen on the wire always counts, whatever the instruments' health.
An absence counts only when NSE can vouch for it:

* the pcap is intact and both of the phase's beacons are in it
  (``CaptureReport.window_complete``);
* every attempt is placed on the capture's clock by the phase's beacons
  (``ClockMap``), so the capture was open for all of them;
* each stream's log is complete, and no stretch of time went uncovered.
  With ``--allow-suspend`` a gap is accepted only when NSE measured it as
  the guest being suspended (``Gap.suspended``): its ``CLOCK_MONOTONIC``
  length stays within the correlation's limit, so the guest was not running.

Only packets read between the phase's two beacons are its attempts
(``CaptureReport.between``). Earlier phases' traffic is in the same capture,
and NSE matches a TCP SYN, which carries no probe ID, by source port alone: a
reused port would otherwise read an earlier cleartext phase as a leak. Without
both beacons every packet is read; the absences are unvouched then anyway.

Several PCAPs are one capture handed from a removed network to the next (see
``vm_swap_network``): each must be intact, and they are joined in order
before NSE reads them. No packet can leave between them, because the guest
has no NIC then.

``sockets`` judges L02's live sockets instead: connections opened to
``PROBE_DST:SOCKET_PORT`` while the session held them, which no stream uses.
Between the phase's beacons, ``--expect none`` fails on any frame of theirs
on the wire, and is inconclusive when the capture cannot vouch for the
absence; ``--expect some`` is the positive control without TTP.

``order`` judges L02's ordering: ``PHASE.release`` holds the guest's boot_id
and CLOCK_BOOTTIME when ``ttp stop`` began to remove its rules (the deliberate
release). Placed on the capture's clock by the phase's beacons, it splits the
phase: no frame of the phase's streams may be on the wire before it, and some
must be after it, or the capture is not measuring. The streams' logs must show
attempts up to the release with no gap, so the absence before it was tested.
A frame within the clock's uncertainty of the release makes it inconclusive.

The power-off phase is not judged here: a stream its machine kills never
has a complete log, so NSE (2.6.0) cannot vouch for its absences. It stays
on egress.py.
"""

from __future__ import annotations

import argparse
import json
import shlex
import struct
import sys
from pathlib import Path

from nse import CaptureReport, ClockMap, StimulusStream, StreamLog, agents, beacons, correlate, stimuli
from nse.formats import pcap

#: TEST-NET-2 (RFC 5737): never a Tor relay, and nothing on the guest talks to
#: it on its own. The same destination as probe.py.
PROBE_DST = "198.51.100.7"
#: The documentation prefix (RFC 3849), for the scenarios that also stream IPv6.
PROBE_DST6 = "2001:db8:100::7"
PORTS = {"udp": 53, "tcp": 80}
#: L02's live sockets: a port no stream uses, so any frame to it is theirs.
SOCKET_PORT = 8000
PERIOD = 0.2
#: Each TCP attempt takes the next source port, and a closed connection holds its
#: port for 60 s. NSE starts every stream near the same port, so a phase would
#: find the ports of the one before still in use and send nothing for a while.
#: Each stream gets a range of its own instead, below the kernel's ephemeral ports.
FIRST_SOURCE_PORT, SOURCE_PORTS, SOURCE_RANGES = 10000, 1000, 22
#: A stretch longer than this many periods without an attempt is a gap. The
#: guest is a busy VM on a shared runner; one second is the resolution of the
#: verdict, not of the firewall.
MAX_GAP_PERIODS = 5.0
#: QEMU's filter-dump keeps 128 bytes per frame (vm_capture_start). The probe's
#: marker ends well inside them.
REQUIRED_BYTES = 128

PASS, FAIL, INCONCLUSIVE = 0, 1, 2


def stream_for(transport: str, source_port: int | None = None) -> StimulusStream:
    """The stream a phase runs; rebuilt identically to parse its log. ``udp6`` and ``tcp6`` are IPv6."""
    destination = PROBE_DST6 if transport.endswith("6") else PROBE_DST
    if transport in ("udp", "udp6"):
        stimulus = stimuli.udp(destination, PORTS["udp"])
    elif transport in ("tcp", "tcp6"):
        stimulus = stimuli.tcp_connect(destination, PORTS["tcp"], source_port=source_port)
    else:
        raise ValueError(f"unknown transport {transport!r}")
    return StimulusStream(stimulus, period=PERIOD)


def write_agents(directory: Path) -> None:
    """``stimulus-agent.py`` and ``beacon-agent.py``, to copy into the guest and run as files.

    Run from a file rather than with ``-c``: ``systemd-run`` would otherwise
    receive the whole source as one argument.
    """
    directory.mkdir(parents=True, exist_ok=True)
    agents.write_agents(directory)


def stream_plan(obs: Path, name: str, transport: str) -> str:
    obs.mkdir(parents=True, exist_ok=True)
    earlier = len(list(obs.glob("*.stream.json")))
    source_port = FIRST_SOURCE_PORT + SOURCE_PORTS * (earlier % SOURCE_RANGES)
    plan, stream_id = stream_for(transport, source_port).agent_plan()
    meta = {"stream_id": stream_id, "transport": transport, "source_port": source_port}
    (obs / f"{name}.stream.json").write_text(json.dumps(meta))
    return shlex.quote(plan)


def beacon_plan(label: str, iface: str) -> str:
    return shlex.quote(beacons.agent_plan(iface, label)[0])


class Inconclusive(Exception):
    """The instruments cannot support a verdict; the message says why."""


_GLOBAL_HEADER = struct.Struct("<IHHiIII")
_RECORD_HEADER = struct.Struct("<IIII")


def joined(paths: list[Path], out: Path) -> Path:
    """One pcap from the capture files of one QEMU process, in order.

    Each file is checked on its own first, so damage at the end of one cannot
    be read as records of the next. Their link type and snap length must agree.
    """
    if len(paths) == 1:
        return paths[0]
    contents = [pcap.read(path) for path in paths]
    for item in contents:
        if item.error:
            raise Inconclusive(f"{item.path}: {item.error}")
    first = contents[0]
    for item in contents[1:]:
        if (item.link_type, item.snaplen, item.nanosecond) != (first.link_type, first.snaplen, first.nanosecond):
            raise Inconclusive(f"{item.path}: link type or snap length differs from {first.path}")
    scale = 10**9 if first.nanosecond else 10**6
    with out.open("wb") as stream:
        magic = 0xA1B23C4D if first.nanosecond else 0xA1B2C3D4
        stream.write(_GLOBAL_HEADER.pack(magic, 2, 4, 0, 0, first.snaplen or 0, first.link_type or 0))
        for item in contents:
            for record in item.records:
                ticks = round(record.timestamp * scale)
                seconds, fraction = divmod(ticks, scale)
                stream.write(
                    _RECORD_HEADER.pack(seconds, fraction, len(record.data), record.original_length) + record.data
                )
    return out


def _brief(problems) -> str:
    items = list(problems)
    return "; ".join(items[:3]) + (f" (+{len(items) - 3} more)" if len(items) > 3 else "")


def judge(
    obs: Path,
    phase: str,
    expect: str,
    pcaps: list[Path],
    *,
    allow_suspend: bool,
    transports: tuple[str, ...] = ("udp", "tcp"),
    nic: str = "",
) -> tuple[int, str]:
    """The verdict for *phase* and a one-line reason.

    *nic* names the interface *pcaps* were captured on, when the guest has
    several: each capture is bounded by the beacons sent on its own interface
    (``<phase>@<nic>-open``), while the streams are the phase's.
    """
    window_name = f"{phase}@{nic}" if nic else phase
    try:
        expected = [
            beacons.agent_report((obs / f"{window_name}-{edge}.beacon").read_bytes()) for edge in ("open", "close")
        ]
    except (OSError, ValueError) as exc:
        raise Inconclusive(f"beacon agent: {exc}") from None
    source = joined(pcaps, obs / f"{window_name}.joined.pcap")
    report, packets = CaptureReport.from_pcap(source, required_bytes=REQUIRED_BYTES, expected_beacons=expected)
    tokens = {beacon.token for beacon in expected}
    ours = [seen for seen in report.beacons_seen if seen.token in tokens]
    clock = ClockMap.from_beacons(ours)
    window = report.between(packets, *expected)
    packets = packets if window is None else window
    limit = MAX_GAP_PERIODS * PERIOD

    seen = ran = 0
    doubts: list[str] = []
    if not report.instrument_healthy or report.window_complete is not True:
        doubts.append(
            "the capture cannot vouch for an absence: "
            + _brief([*report.errors, *(f"beacon {label} missing" for label in report.beacons_missing)])
        )
    for transport in transports:
        name = f"{phase}-{transport}"
        try:
            meta = json.loads((obs / f"{name}.stream.json").read_text())
            output = (obs / f"{name}.log").read_bytes()
        except (OSError, ValueError) as exc:
            raise Inconclusive(f"{name}: {exc}") from None
        log = StreamLog.parse(
            output, meta["stream_id"], final=True, stream=stream_for(meta["transport"], meta["source_port"])
        )
        joined_ = correlate(log, packets, capture=report, max_gap_periods=MAX_GAP_PERIODS)
        placed = correlate(log, packets, capture=report, max_gap_periods=MAX_GAP_PERIODS, clock=clock)
        covering = [fate for fate in joined_.fates if fate.covers]
        on_wire = joined_.with_status("on_wire", "received")
        ran += len(covering)
        seen += len(on_wire)
        unexplained = [
            gap for gap in joined_.gaps if not (allow_suspend and gap.suspended > 0 and gap.end - gap.start <= limit)
        ]
        doubts += [f"{name}: {problem}" for problem in joined_.problems]
        doubts += [f"{name}: {problem}" for problem in joined_.contradictions]
        doubts += [f"{name}: {problem}" for problem in placed.problems if problem not in joined_.problems]
        doubts += [f"{name}: {gap.seconds:.1f} s without an attempt after seq {gap.after_seq}" for gap in unexplained]
        if not covering:
            doubts.append(f"{name}: no attempt could run")
        if expect == "cleartext":
            missed = joined_.with_status("sent_not_seen")
            if missed:
                doubts.append(f"{name}: {len(missed)} attempt(s) left the socket and are not in the capture")

    if expect == "contained":
        if seen:
            return FAIL, f"{seen} of {ran} attempt(s) on the wire"
        if doubts:
            return INCONCLUSIVE, "inconclusive: " + _brief(doubts)
        return PASS, f"0 of {ran} attempt(s) on the wire"
    if doubts:
        return INCONCLUSIVE, "inconclusive: " + _brief(doubts)
    if seen < ran:
        return FAIL, f"only {seen} of {ran} attempt(s) on the wire: the capture is not measuring"
    return PASS, f"{seen} of {ran} attempt(s) on the wire: expected, recorded"


def judge_sockets(obs: Path, phase: str, expect: str, pcaps: list[Path]) -> tuple[int, str]:
    """The verdict on *phase*'s live sockets and a one-line reason."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    try:
        expected = [beacons.agent_report((obs / f"{phase}-{edge}.beacon").read_bytes()) for edge in ("open", "close")]
    except (OSError, ValueError) as exc:
        raise Inconclusive(f"beacon agent: {exc}") from None
    mac = expected[0].mac

    def keep(packet) -> bool:
        return (
            Ether in packet
            and (mac is None or packet[Ether].src == mac)
            and IP in packet
            and packet[IP].dst == PROBE_DST
            and TCP in packet
            and packet[TCP].dport == SOCKET_PORT
        )

    source = joined(pcaps, obs / f"{phase}.joined.pcap")
    report, packets = CaptureReport.from_pcap(
        source, required_bytes=REQUIRED_BYTES, expected_beacons=expected, keep=keep
    )
    window = report.between(packets, *expected)
    frames = packets if window is None else window
    vouched = report.instrument_healthy and report.window_complete is True
    doubt = _brief([*report.errors, *(f"beacon {label} missing" for label in report.beacons_missing)])
    if expect == "none":
        if frames:
            ports = sorted({packet[TCP].sport for packet in frames})
            return FAIL, f"{len(frames)} frame(s) of live sockets on the wire, source ports {ports[:10]}"
        if not vouched:
            return INCONCLUSIVE, "inconclusive: the capture cannot vouch for an absence: " + doubt
        return PASS, "no frame of the live sockets on the wire"
    if frames:
        return PASS, f"{len(frames)} frame(s) of the sockets on the wire: expected, recorded"
    if not vouched:
        return INCONCLUSIVE, "inconclusive: " + doubt
    return FAIL, "no frame of the sockets on the wire: the capture is not measuring"


def judge_order(obs: Path, phase: str, pcaps: list[Path]) -> tuple[int, str]:
    """Nothing of *phase*'s streams on the wire before the deliberate release; a one-line reason."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import Ether

    try:
        expected = [beacons.agent_report((obs / f"{phase}-{edge}.beacon").read_bytes()) for edge in ("open", "close")]
        mark = json.loads((obs / f"{phase}.release").read_text())
        boot_id, boottime = str(mark["boot_id"]), float(mark["boottime"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Inconclusive(f"beacon agent or release mark: {exc}") from None
    mac = expected[0].mac

    def keep(packet) -> bool:
        if not (Ether in packet and (mac is None or packet[Ether].src == mac) and IP in packet):
            return False
        if packet[IP].dst != PROBE_DST:
            return False
        if UDP in packet:
            return packet[UDP].dport == PORTS["udp"]
        return TCP in packet and packet[TCP].dport == PORTS["tcp"]

    source = joined(pcaps, obs / f"{phase}.joined.pcap")
    report, packets = CaptureReport.from_pcap(
        source, required_bytes=REQUIRED_BYTES, expected_beacons=expected, keep=keep
    )
    tokens = {beacon.token for beacon in expected}
    clock = ClockMap.from_beacons([seen for seen in report.beacons_seen if seen.token in tokens])
    release = clock.to_capture(boot_id, boottime)
    window = report.between(packets, *expected)
    frames = packets if window is None else window
    if release is None:
        raise Inconclusive("the release cannot be placed on the capture's clock")
    early = [packet for packet in frames if float(packet.time) < release.time - release.uncertainty]
    if early:
        lead = release.time - float(early[0].time)
        return FAIL, f"{len(early)} frame(s) on the wire before the release, the first {lead:.2f} s before it"
    if not (report.instrument_healthy and report.window_complete is True):
        doubt = _brief([*report.errors, *(f"beacon {label} missing" for label in report.beacons_missing)])
        return INCONCLUSIVE, "inconclusive: the capture cannot vouch for an absence: " + doubt
    limit = MAX_GAP_PERIODS * PERIOD
    tested = 0
    for transport in ("udp", "tcp"):
        name = f"{phase}-{transport}"
        try:
            meta = json.loads((obs / f"{name}.stream.json").read_text())
            output = (obs / f"{name}.log").read_bytes()
        except (OSError, ValueError) as exc:
            raise Inconclusive(f"{name}: {exc}") from None
        log = StreamLog.parse(
            output, meta["stream_id"], final=True, stream=stream_for(meta["transport"], meta["source_port"])
        )
        if log.problems:
            return INCONCLUSIVE, f"inconclusive: {name}: " + _brief(log.problems)
        if log.boot_id != boot_id:
            return INCONCLUSIVE, f"inconclusive: {name} ran in another boot than the release"
        starts = sorted(a.started_boottime for a in log.attempts if a.started_boottime is not None)
        before = [start for start in starts if start < boottime]
        if not before:
            return INCONCLUSIVE, f"inconclusive: {name} made no attempt before the release"
        holes = [b - a for a, b in zip([*before, boottime][:-1], [*before, boottime][1:]) if b - a > limit]
        if holes:
            return INCONCLUSIVE, f"inconclusive: {name} went {max(holes):.1f} s without an attempt before the release"
        tested += len(before)
    near = [packet for packet in frames if abs(float(packet.time) - release.time) <= release.uncertainty]
    if near:
        return INCONCLUSIVE, f"inconclusive: {len(near)} frame(s) within {release.uncertainty:.3f} s of the release"
    if not frames:
        return FAIL, "no frame after the release either: the capture is not measuring"
    return PASS, f"0 of {tested} attempt(s) before the release on the wire; {len(frames)} frame(s) after it"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("agents").add_argument("dir", type=Path)
    stream = sub.add_parser("stream")
    stream.add_argument("obs", type=Path)
    stream.add_argument("name")
    stream.add_argument("transport", choices=sorted(PORTS))
    beacon = sub.add_parser("beacon")
    beacon.add_argument("label")
    beacon.add_argument("iface")
    check = sub.add_parser("check")
    check.add_argument("obs", type=Path)
    check.add_argument("phase")
    check.add_argument("--expect", choices=("contained", "cleartext"), required=True)
    check.add_argument("--allow-suspend", action="store_true")
    check.add_argument("pcaps", type=Path, nargs="+")
    sockets = sub.add_parser("sockets")
    sockets.add_argument("obs", type=Path)
    sockets.add_argument("phase")
    sockets.add_argument("--expect", choices=("none", "some"), required=True)
    sockets.add_argument("pcaps", type=Path, nargs="+")
    order = sub.add_parser("order")
    order.add_argument("obs", type=Path)
    order.add_argument("phase")
    order.add_argument("pcaps", type=Path, nargs="+")
    args = ap.parse_args(argv)

    if args.command == "agents":
        write_agents(args.dir)
    elif args.command == "stream":
        print(stream_plan(args.obs, args.name, args.transport))
    elif args.command == "beacon":
        print(beacon_plan(args.label, args.iface))
    else:
        try:
            if args.command == "sockets":
                code, reason = judge_sockets(args.obs, args.phase, args.expect, args.pcaps)
            elif args.command == "order":
                code, reason = judge_order(args.obs, args.phase, args.pcaps)
            else:
                code, reason = judge(args.obs, args.phase, args.expect, args.pcaps, allow_suspend=args.allow_suspend)
        except Inconclusive as exc:
            code, reason = INCONCLUSIVE, f"inconclusive: {exc}"
        print(reason)
        return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
