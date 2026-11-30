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

Packets captured before the phase's opening beacon are not read as its
attempts: they predate the streams (see ``_from_opening``).

Several PCAPs are one capture handed from a removed network to the next (see
``vm_swap_network``): each must be intact, and they are joined in order
before NSE reads them. No packet can leave between them, because the guest
has no NIC then.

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

from nse import CaptureReport, ClockMap, StimulusStream, StreamLog, correlate, stimuli
from nse.core import beacons
from nse.formats import pcap

#: TEST-NET-2 (RFC 5737): never a Tor relay, and nothing on the guest talks to
#: it on its own. The same destination as probe.py.
PROBE_DST = "198.51.100.7"
PORTS = {"udp": 53, "tcp": 80}
PERIOD = 0.2
#: A stretch longer than this many periods without an attempt is a gap. The
#: guest is a busy VM on a shared runner; one second is the resolution of the
#: verdict, not of the firewall.
MAX_GAP_PERIODS = 5.0
#: QEMU's filter-dump keeps 128 bytes per frame (vm_capture_start). The probe's
#: marker ends well inside them.
REQUIRED_BYTES = 128

PASS, FAIL, INCONCLUSIVE = 0, 1, 2


def stream_for(transport: str) -> StimulusStream:
    """The stream a phase runs; rebuilt identically to parse its log."""
    if transport == "udp":
        stimulus = stimuli.udp(PROBE_DST, PORTS["udp"])
    elif transport == "tcp":
        stimulus = stimuli.tcp_connect(PROBE_DST, PORTS["tcp"])
    else:
        raise ValueError(f"unknown transport {transport!r}")
    return StimulusStream(stimulus, period=PERIOD)


def write_agents(directory: Path) -> None:
    """The agents' sources, to copy into the guest and run as files.

    Run from a file rather than with ``-c``: ``systemd-run`` would otherwise
    receive the whole source as one argument.
    """
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "stream-agent.py").write_text(stream_for("udp").command()[0][4])
    (directory / "beacon-agent.py").write_text(beacons.agent_command("eth0", "agent")[0][4])


def stream_plan(obs: Path, name: str, transport: str) -> str:
    argv, stream_id = stream_for(transport).command()
    obs.mkdir(parents=True, exist_ok=True)
    (obs / f"{name}.stream.json").write_text(json.dumps({"stream_id": stream_id, "transport": transport}))
    return shlex.quote(argv[5])


def beacon_plan(label: str, iface: str) -> str:
    return shlex.quote(beacons.agent_command(iface, label)[0][5])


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


def _from_opening(packets: list, seen: list, opening: str) -> list:
    """The packets captured from the phase's opening beacon on.

    The streams start after that beacon is on the wire, so nothing before it
    is one of their attempts. Earlier phases' traffic is in the same capture,
    and NSE matches a TCP SYN, which carries no probe ID, by source port
    alone: a reused port would otherwise read an earlier cleartext phase as a
    leak. (Without a clock map, 2.7.0's ClockMap.not_before does not apply.) Without the beacon
    in the capture nothing is dropped; the absences are unvouched then anyway.
    """
    start = next((sighting.seen_at for sighting in seen if sighting.token == opening), None)
    if start is None:
        return packets
    return [packet for packet in packets if float(packet.time) >= start]


def _brief(problems) -> str:
    items = list(problems)
    return "; ".join(items[:3]) + (f" (+{len(items) - 3} more)" if len(items) > 3 else "")


def judge(obs: Path, phase: str, expect: str, pcaps: list[Path], *, allow_suspend: bool) -> tuple[int, str]:
    """The verdict for *phase* and a one-line reason."""
    try:
        expected = [beacons.agent_report((obs / f"{phase}-{edge}.beacon").read_bytes()) for edge in ("open", "close")]
    except (OSError, ValueError) as exc:
        raise Inconclusive(f"beacon agent: {exc}") from None
    source = joined(pcaps, obs / f"{phase}.joined.pcap")
    report, packets = CaptureReport.from_pcap(source, required_bytes=REQUIRED_BYTES, expected_beacons=expected)
    tokens = {beacon.token for beacon in expected}
    ours = [seen for seen in report.beacons_seen if seen.token in tokens]
    clock = ClockMap.from_beacons(ours)
    packets = _from_opening(packets, ours, expected[0].token)
    limit = MAX_GAP_PERIODS * PERIOD

    seen = ran = 0
    doubts: list[str] = []
    if not report.instrument_healthy or report.window_complete is not True:
        doubts.append(
            "the capture cannot vouch for an absence: "
            + _brief([*report.errors, *(f"beacon {label} missing" for label in report.beacons_missing)])
        )
    for transport in ("udp", "tcp"):
        name = f"{phase}-{transport}"
        try:
            meta = json.loads((obs / f"{name}.stream.json").read_text())
            output = (obs / f"{name}.log").read_bytes()
        except (OSError, ValueError) as exc:
            raise Inconclusive(f"{name}: {exc}") from None
        log = StreamLog.parse(output, meta["stream_id"], final=True, stream=stream_for(meta["transport"]))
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
    args = ap.parse_args(argv)

    if args.command == "agents":
        write_agents(args.dir)
    elif args.command == "stream":
        print(stream_plan(args.obs, args.name, args.transport))
    elif args.command == "beacon":
        print(beacon_plan(args.label, args.iface))
    else:
        try:
            code, reason = judge(args.obs, args.phase, args.expect, args.pcaps, allow_suspend=args.allow_suspend)
        except Inconclusive as exc:
            code, reason = INCONCLUSIVE, f"inconclusive: {exc}"
        print(reason)
        return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
