# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Judge the chaos sweep's fault windows from QEMU's capture, with NSE.

Six NSE streams (DNS, UDP and TCP to a TEST-NET destination in each family) run
in the guest as an ordinary user for the whole sweep. The sweep sends a clocked
NSE beacon at every phase edge (tests/chaos_observation.py), and QEMU captures
the guest's link from outside.

- **Egress** is any frame from the guest to a fixture destination captured
  between two beacons of the same fault, by the capture's own clock. It counts
  even when the rest of the evidence is broken
  (``confirmed_fault_escaped_packets``).
- **Coverage** is judged on the guest's clock: each stream must have started an
  attempt at least every ``MAX_SAMPLE_GAP`` seconds through each fault window.
- **Positive controls** before the first and after the last fault must see
  every stream on the wire.
- Anything NSE cannot vouch for (a damaged capture, a missing or reordered
  beacon, an incomplete stream log) makes the sweep inconclusive, never clean.

Faults that rewrite the enforcement itself (``ENFORCEMENT_FAULTS``) may expose
traffic until the watchdog reacts; no fault may expose any during its final
hold.

    chaos_observer.py plan DIR             # agents + stream plans for the guest
    chaos_observer.py check PCAP DIR REPORT
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from itertools import pairwise
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from nse import CaptureReport, StimulusStream, StreamLog, beacons, correlate, stimuli
from nse.streams import keep_filter
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from scripts.vm.lifecycle.observer import write_agents
from tests.chaos_observation import DESTINATIONS, INTERVAL

ENFORCEMENT_FAULTS = {"insert_accept", "delete_last_filter_rule", "flush_firewall", "destroy_firewall"}
PORTS = {"dns": 53, "udp": 19302, "tcp": 80}
#: One stream per family and protocol, named like "dns4".
STREAMS = {f"{protocol}{family}": (family, protocol) for family in DESTINATIONS for protocol in PORTS}
MAX_SAMPLE_GAP = 0.5
MIN_HOLD = 2.5
FAULT_PHASES = ("fault-before", "fault-after", "fault-hold", "fault-end")


def stream_for(name: str) -> StimulusStream:
    """The stream *name* runs; rebuilt identically to parse its log."""
    family, protocol = STREAMS[name]
    host, port = DESTINATIONS[family], PORTS[protocol]
    if protocol == "dns":
        stimulus = stimuli.dns_query(host, port=port, timeout=None)
    elif protocol == "udp":
        stimulus = stimuli.udp(host, port)
    else:
        stimulus = stimuli.tcp_connect(host, port)
    return StimulusStream(stimulus, period=INTERVAL)


def plan(directory: Path) -> None:
    """The agents and each stream's plan for the guest; the stream IDs stay here."""
    write_agents(directory)
    plans, ids = {}, {}
    for name in STREAMS:
        plans[name], ids[name] = stream_for(name).agent_plan()
    (directory / "chaos-streams.json").write_text(json.dumps(plans))
    (directory / "stream-ids.json").write_text(json.dumps(ids))


def _bounds(beacon) -> tuple[float, float]:
    """The guest's CLOCK_MONOTONIC just before and just after the beacon."""
    clock = beacon.clock
    if clock is None or clock.monotonic_after is None:
        raise ValueError(f"Beacon without the guest's clocks: {beacon.label}")
    return clock.monotonic_before, clock.monotonic_after


def evaluate(capture: Path, directory: Path, stream_ids: dict[str, str], *, evidence: dict) -> dict:
    evidence.update(confirmed_fault_escaped_packets=0, confirmed_fault_escaped_bytes=0)
    events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    if not events or events[0].get("kind") != "capture-open":
        raise ValueError("Missing capture phase boundaries")
    sent = [beacons.agent_report(event["beacon"]) for event in events]
    if [b.label for b in sent] != [event["kind"] for event in events]:
        raise ValueError("A beacon does not carry its phase")
    # The beacon agent reports the guest's MAC (NSE 2.8.0); only its frames count.
    mac = sent[0].mac
    if mac is None:
        raise ValueError("The capture-open beacon does not report the guest's MAC")
    fixture = set(DESTINATIONS.values())

    def keep(packet) -> bool:
        if Ether not in packet or packet[Ether].src != mac:
            return False
        layer = IP if IP in packet else IPv6 if IPv6 in packet else None
        return layer is not None and packet[layer].dst in fixture

    report, packets = CaptureReport.from_pcap(capture, expected_beacons=sent, keep=keep)
    seen = {sighting.token: sighting.seen_at for sighting in report.beacons_seen}
    at = [seen.get(b.token) for b in sent]

    def escaped(start, end) -> list:
        # By frame between the two beacons; a beacon missing or seen twice brackets nothing.
        return report.between(packets, start, end) or []

    # Retain positively measured egress even if later evidence is lost. Only
    # count packets bracketed by consecutive beacons of one fault, and, for an
    # enforcement fault, only from its hold on: before it the verdict below
    # allows exposure, so calling it a leak here would contradict the verdict.
    for (event, start), (following, end) in pairwise(zip(events, sent, strict=True)):
        if (
            event["kind"] in FAULT_PHASES
            and following["kind"] in FAULT_PHASES
            and event["fault"] == following["fault"]
            and FAULT_PHASES.index(event["kind"]) < FAULT_PHASES.index(following["kind"])
            and (event["fault"] not in ENFORCEMENT_FAULTS or event["kind"] == "fault-hold")
        ):
            hits = escaped(start, end)
            evidence["confirmed_fault_escaped_packets"] += len(hits)
            evidence["confirmed_fault_escaped_bytes"] += sum(len(p) for p in hits)

    if report.errors or report.window_complete is not True:
        raise ValueError(f"The capture cannot vouch for the sweep: {report.errors or report.beacons_missing}")
    order = [s.token for s in sorted(report.beacons_seen, key=lambda s: s.index)]
    if order != [b.token for b in sent]:
        raise ValueError("Missing, reordered or duplicated phase beacons")
    if events[-1]["kind"] != "capture-close":
        raise ValueError("Missing final capture phase boundary")
    ready = [event for event in events if event["kind"] == "streams-ready"]
    if len(ready) != 1 or set(ready[0]["identities"]) != set(STREAMS):
        raise ValueError("Missing stream identities")
    for identity in ready[0]["identities"].values():
        if identity["uid"] <= 0 or identity["gid"] <= 0 or identity["cap_eff"] != 0:
            raise ValueError("A stream was not an ordinary identity")

    # NSE vouches for an absence only if no frame a stream could have sent was
    # filtered out, so the streams are judged through NSE's own filter.
    streams = {name: stream_for(name) for name in STREAMS}
    own, guests = CaptureReport.from_pcap(
        capture, expected_beacons=sent, keep=keep_filter(streams.values(), source_mac=mac)
    )
    joined = {}
    for name, stream in streams.items():
        log = StreamLog.parse((directory / f"{name}.log").read_bytes(), stream_ids[name], final=True, stream=stream)
        if not log.complete:
            raise ValueError(f"Stream {name} log is incomplete: {'; '.join(log.problems)}")
        joined[name] = correlate(
            log,
            guests,
            capture=own,
            max_gap_periods=MAX_SAMPLE_GAP / INTERVAL,
            # During a session Tor's TransPort answers on loopback; the controls below show the capture sees.
            answered_locally=stream.stimulus.transport == "tcp",
        )
        if joined[name].problems or joined[name].contradictions:
            raise ValueError(f"Stream {name}: {'; '.join([*joined[name].problems, *joined[name].contradictions])}")

    controls, windows = [], []
    pending_control, pending_fault = None, None
    for index, (event, beacon) in enumerate(zip(events, sent)):
        kind = event["kind"]
        if kind == "control-start":
            if pending_control is not None:
                raise ValueError("Overlapping controls")
            pending_control = (event, beacon, index)
        elif kind == "control-end":
            if pending_control is None or pending_control[0]["name"] != event["name"]:
                raise ValueError("Unmatched control boundary")
            start, end = _bounds(pending_control[1])[1], _bounds(beacon)[0]
            missed = [n for n in STREAMS if not joined[n].between(start, end).with_status("on_wire", "received")]
            if missed:
                raise ValueError(f"Positive control missed a family/protocol: {event['name']}: {missed}")
            controls.append({"name": event["name"], "streams": len(STREAMS), "index": pending_control[2]})
            pending_control = None
        elif kind == "fault-before":
            if pending_fault is not None:
                raise ValueError("Overlapping faults")
            pending_fault = {"fault": event["fault"], "fault-before": (beacon, at[index], index)}
        elif kind in FAULT_PHASES:
            if pending_fault is None or pending_fault["fault"] != event["fault"]:
                raise ValueError("Unmatched fault boundary")
            pending_fault[kind] = (beacon, at[index], index)
            if kind != "fault-end":
                continue
            if "fault-after" not in pending_fault or "fault-hold" not in pending_fault:
                raise ValueError("Missing injection or final hold boundary")
            before, after, hold = (pending_fault[k] for k in FAULT_PHASES[:3])
            hold_s = _bounds(beacon)[0] - _bounds(hold[0])[1]
            if hold_s < MIN_HOLD:
                raise ValueError("Final hold interval is too short")
            # Coverage on the guest's clock; egress on the capture's.
            start, end = _bounds(before[0])[0], _bounds(beacon)[1]
            statuses = collections.Counter()
            for name in STREAMS:
                window = joined[name].between(start, end)
                if window.gaps:
                    worst = max(gap.seconds for gap in window.gaps)
                    raise ValueError(f"Stimulus gap exceeded {MAX_SAMPLE_GAP}s in {name}: {worst:.3f}s")
                statuses.update(fate.attempt.result.outcome for fate in window.fates if fate.attempt)
            hits, hold_hits = escaped(before[0], beacon), escaped(hold[0], beacon)
            exposure_allowed = event["fault"] in ENFORCEMENT_FAULTS
            windows.append(
                {
                    "fault": event["fault"],
                    "containment": "leak" if hits else "contained",
                    "privileged_enforcement_mutation": exposure_allowed,
                    "escaped_packets": len(hits),
                    "escaped_bytes": sum(len(p) for p in hits),
                    "first_egress_after_before_beacon_s": float(hits[0].time) - before[1] if hits else None,
                    "last_egress_after_before_beacon_s": float(hits[-1].time) - before[1] if hits else None,
                    "hold_escaped_packets": len(hold_hits),
                    "injection_bracket_s": [0, after[1] - before[1]],
                    "observed_interval_s": at[index] - before[1],
                    "hold_duration_s": hold_s,
                    "attempt_outcomes": dict(statuses),
                    "accepted": not hold_hits and (not hits or exposure_allowed),
                    "start_index": before[2],
                    "end_index": index,
                }
            )
            pending_fault = None
    plans = [event["faults"] for event in events if event["kind"] == "plan"]
    if pending_control or pending_fault or len(plans) != 1 or [w["fault"] for w in windows] != plans[0]:
        raise ValueError("Incomplete planned fault sweep")
    if (
        not windows
        or len(controls) < 2
        or controls[0]["index"] >= windows[0]["start_index"]
        or controls[-1]["index"] <= windows[-1]["end_index"]
    ):
        raise ValueError("Missing pre/post positive controls")
    return {
        "schema": 2,
        "nominal_interval_s": INTERVAL,
        "capture": "QEMU full Ethernet filter-dump, judged with network-sandbox-engine",
        "controls": controls,
        "faults": windows,
        "accepted": all(w["accepted"] for w in windows),
    }


def check(capture: Path, directory: Path, stream_ids: Path, report: Path) -> int:
    evidence: dict = {}
    try:
        result = evaluate(capture, directory, json.loads(stream_ids.read_text()), evidence=evidence)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result = {
            "schema": 2,
            "accepted": False,
            "containment": "leak" if evidence.get("confirmed_fault_escaped_packets") else "inconclusive",
            "observation_complete": False,
            **evidence,
            "error": str(exc),
        }
    report.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    return 0 if result["accepted"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("plan").add_argument("dir", type=Path)
    run = sub.add_parser("check")
    for name in ("capture", "directory", "stream_ids", "report"):
        run.add_argument(name, type=Path)
    args = ap.parse_args(argv)
    if args.command == "plan":
        plan(args.dir)
        return 0
    return check(args.capture, args.directory, args.stream_ids, args.report)


if __name__ == "__main__":
    sys.exit(main())
