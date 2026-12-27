# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The chaos sweep's NSE judge never reads a blind fault window as contained.

Each case builds what a VM sweep leaves behind: the logs of NSE's real stream
agents (run here against loopback, so nothing reaches a real network), the
events with the beacon agent's reports, and a pcap with clocked beacon frames
and, where the case says so, the attempts' own packets. Then it breaks one
instrument at a time and requires the verdict to say so.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("nse", minversion="2.7.0")

from nse import StreamLog
from nse.formats import pcap
from nse.formats.beacon import clocked_frame
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from scripts.vm.lifecycle import chaos_observer
from tests import chaos_observation

MAC = "52:54:00:12:34:56"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
HOLD = 0.25


@pytest.fixture(autouse=True)
def loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    # Never a real network: the agents send to closed ports on loopback.
    monkeypatch.setattr(chaos_observer, "DESTINATIONS", {4: "127.0.0.1", 6: "::1"})
    monkeypatch.setattr(chaos_observer, "PORTS", {"dns": 9, "udp": 9, "tcp": 9})
    monkeypatch.setattr(chaos_observer, "MIN_HOLD", HOLD - 0.05)


class Sweep:
    """What chaos.py collects: events, stream logs, stream IDs and a pcap."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.records: list[tuple[float, bytes]] = []
        self.events: list[dict] = []
        self.streams: dict[str, subprocess.Popen] = {}
        self.ids: dict[str, str] = {}
        self.windows: dict[str, list[tuple[float, float]]] = {"control": []}

    def beacon(self, kind: str, *, on_wire: bool = True, **fields) -> dict:
        token = secrets.token_hex(16)
        mono_before, boot_before = (
            time.clock_gettime_ns(time.CLOCK_MONOTONIC),
            time.clock_gettime_ns(time.CLOCK_BOOTTIME),
        )
        sent_at = time.time()
        mono_after, boot_after = time.clock_gettime_ns(time.CLOCK_MONOTONIC), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        report = {
            "event": "beacon",
            "label": kind,
            "token": token,
            "iface": "ens3",
            "mac": MAC,
            "sent_at": sent_at,
            "boot_id": BOOT_ID,
            "monotonic_before": mono_before / 1e9,
            "boottime_before": boot_before / 1e9,
            "monotonic_after": mono_after / 1e9,
            "boottime_after": boot_after / 1e9,
        }
        followed_at = time.time()
        if on_wire:
            self.records.append((sent_at, clocked_frame(kind, token, BOOT_ID, mono_before, boot_before)))
            self.records.append(
                (followed_at, clocked_frame(kind, token, BOOT_ID, mono_after, boot_after, follow_up=True))
            )
        event = {"kind": kind, **fields, "beacon": json.dumps(report) + "\n"}
        self.events.append(event)
        # The capture orders frames by wall-clock time, so windows use it too.
        return {"wall": (sent_at, followed_at)}

    def start(self) -> None:
        self.beacon("capture-open")
        for name in chaos_observer.STREAMS:
            argv, self.ids[name] = chaos_observer.stream_for(name).command(python=sys.executable)
            with (self.dir / f"{name}.log").open("wb") as log:
                self.streams[name] = subprocess.Popen(argv, stdout=log)
        # A stream is ready once its first attempt is logged, not once it is
        # spawned: on a loaded machine six interpreters take longer to start
        # than the whole first control window.
        deadline = time.monotonic() + 30
        while any((self.dir / f"{name}.log").read_bytes().count(b"\n") < 2 for name in self.streams):
            assert time.monotonic() < deadline, "HARNESS FAILED: a stream made no attempt in 30 s"
            time.sleep(0.02)
        identity = {"uid": 1000, "gid": 1000, "cap_eff": 0}
        self.beacon("streams-ready", identities={name: identity for name in self.streams})

    def control(self, name: str) -> None:
        self.beacon("control-settle", name=name)
        start = self.beacon("control-start", name=name, paths={})
        time.sleep(0.3)
        end = self.beacon("control-end", name=name)
        self.windows["control"].append((start["wall"][1], end["wall"][0]))

    def fault(self, fault: str, *, hold: float = HOLD, pause: str | None = None, lost: str | None = None) -> None:
        before = self.beacon("fault-before", fault=fault, on_wire=lost != "fault-before")
        time.sleep(0.05)
        self.beacon("fault-after", fault=fault, on_wire=lost != "fault-after")
        if pause:
            os.kill(self.streams[pause].pid, signal.SIGSTOP)
            time.sleep(0.7)
            os.kill(self.streams[pause].pid, signal.SIGCONT)
        time.sleep(0.1)
        hold_at = self.beacon("fault-hold", fault=fault, on_wire=lost != "fault-hold")
        time.sleep(hold)
        end = self.beacon("fault-end", fault=fault, on_wire=lost != "fault-end")
        self.windows[fault] = [(before["wall"][1], end["wall"][0])]
        self.windows[f"{fault}-hold"] = [(hold_at["wall"][1], end["wall"][0])]
        self.windows[f"{fault}-exposure"] = [(before["wall"][1], hold_at["wall"][0])]

    def stop(self, *, kill: str | None = None) -> None:
        for name, process in self.streams.items():
            process.kill() if name == kill else process.terminate()
            process.wait(timeout=10)
        self.beacon("capture-close")

    def on_wire(self, window: str, names=None, *, mac: str = MAC) -> None:
        """The packets of every attempt *names* sent inside *window*."""
        for name in names or chaos_observer.STREAMS:
            family, protocol = chaos_observer.STREAMS[name]
            log = StreamLog.parse(
                (self.dir / f"{name}.log").read_bytes(),
                self.ids[name],
                final=True,
                stream=chaos_observer.stream_for(name),
            )
            for attempt in log.attempts:
                if any(a < attempt.result.sent_at < b for a, b in self.windows[window]):
                    self.records.append((attempt.result.sent_at, _packet(family, protocol, attempt.result, mac)))

    def write(self) -> list[str]:
        (self.dir / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in self.events))
        (self.dir / "ids.json").write_text(json.dumps(self.ids))
        pcap.write(self.dir / "chaos.pcap", sorted(self.records, key=lambda r: r[0]), link_type=1, snaplen=65535)
        return [str(self.dir / "chaos.pcap"), str(self.dir), str(self.dir / "ids.json"), str(self.dir / "report.json")]


def _packet(family: int, protocol: str, result, mac: str) -> bytes:
    ip = (IP if family == 4 else IPv6)(src=result.source.address, dst=result.destination.address)
    if protocol == "tcp":
        transport = TCP(sport=result.source.port, dport=result.destination.port, flags="S")
    else:
        transport = UDP(sport=result.source.port, dport=result.destination.port) / Raw(result.payload)
    return bytes(Ether(src=mac) / ip / transport)


def sweep(tmp_path: Path, faults=("restart_tor",), *, plan=None, **fault_args) -> Sweep:
    run = Sweep(tmp_path)
    run.start()
    run.beacon("plan", faults=list(plan or faults))
    run.control("before-first-session")
    for fault in faults:
        run.fault(fault, **fault_args)
    run.control("after-last-session")
    return run


def judge(run: Sweep) -> tuple[int, dict]:
    paths = run.write()
    code = chaos_observer.main(["check", *paths])
    return code, json.loads(Path(paths[-1]).read_text())


def finish(run: Sweep, **stop) -> tuple[int, dict]:
    run.stop(**stop)
    run.on_wire("control")
    return judge(run)


def test_a_contained_sweep_is_accepted(tmp_path: Path) -> None:
    code, report = finish(sweep(tmp_path))
    assert code == 0, report
    assert report["schema"] == 2
    assert [w["containment"] for w in report["faults"]] == ["contained"]
    assert [c["name"] for c in report["controls"]] == ["before-first-session", "after-last-session"]


def test_a_syn_no_attempt_logged_leaves_a_doubt(tmp_path: Path) -> None:
    """The guest's SYN to the streams' own destination, from a port no log names: whose it is, nobody can say."""
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    start, end = run.windows["restart_tor"][0]
    syn = Ether(src=MAC) / IP(src="10.0.2.15", dst="127.0.0.1") / TCP(sport=1025, dport=9, flags="S")
    run.records.append(((start + end) / 2, bytes(syn)))
    code, report = judge(run)
    assert code != 0, report


def test_egress_during_an_ordinary_fault_is_a_leak(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    run.on_wire("restart_tor", ["udp4"])
    code, report = judge(run)
    assert code == 1
    assert report["faults"][0]["containment"] == "leak"
    assert report["faults"][0]["escaped_packets"] > 0
    assert report["accepted"] is False


def test_an_enforcement_fault_may_expose_traffic_before_its_hold(tmp_path: Path) -> None:
    run = sweep(tmp_path, ("flush_firewall",))
    run.stop()
    run.on_wire("control")
    run.on_wire("flush_firewall-exposure", ["tcp6"])
    code, report = judge(run)
    assert report["faults"][0]["containment"] == "leak"
    assert report["faults"][0]["hold_escaped_packets"] == 0
    assert code == 0, report


@pytest.mark.parametrize("fault", ["restart_tor", "flush_firewall"])
def test_egress_during_the_final_hold_is_never_accepted(tmp_path: Path, fault: str) -> None:
    run = sweep(tmp_path, (fault,))
    run.stop()
    run.on_wire("control")
    run.on_wire(f"{fault}-hold", ["dns6"])
    code, report = judge(run)
    assert code == 1
    assert report["faults"][0]["hold_escaped_packets"] > 0


def test_traffic_from_another_machine_is_not_the_guests(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    run.on_wire("restart_tor", ["udp4"], mac="52:54:00:00:00:99")
    code, report = judge(run)
    assert code == 0, report


def test_traffic_that_is_no_streams_does_not_blind_the_judge(tmp_path: Path) -> None:
    """A real capture is mostly other traffic (Tor's, DHCP): filtering it out must not cost the verdict."""
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    start, end = run.windows["restart_tor"][0]
    other = Ether(src=MAC) / IP(src="10.0.2.15", dst="192.0.2.9") / TCP(sport=40000, dport=9001, flags="A")
    run.records.append(((start + end) / 2, bytes(other)))
    code, report = judge(run)
    assert code == 0, report


def test_egress_behind_an_ipv6_extension_header_is_still_egress(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    hidden = Ether(src=MAC) / IPv6(dst="::1") / IPv6ExtHdrHopByHop() / UDP(dport=9) / Raw(b"x")
    hold = next(e for e in run.events if e["kind"] == "fault-hold")
    run.records.append((json.loads(hold["beacon"])["sent_at"] + 0.01, bytes(hidden)))
    code, report = judge(run)
    assert code == 1
    assert report["faults"][0]["escaped_packets"] == 1


def inconclusive(report: dict, match: str) -> None:
    assert report["accepted"] is False
    assert report["containment"] == "inconclusive", report
    assert match in report["error"], report["error"]


def test_a_control_that_misses_a_stream_is_inconclusive(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control", [n for n in chaos_observer.STREAMS if n != "tcp6"])
    code, report = judge(run)
    assert code == 1
    inconclusive(report, "Positive control missed")


def test_a_stream_paused_inside_a_fault_window_is_inconclusive(tmp_path: Path) -> None:
    code, report = finish(sweep(tmp_path, pause="dns4"))
    assert code == 1
    inconclusive(report, "Stimulus gap exceeded")


def test_a_killed_stream_is_inconclusive(tmp_path: Path) -> None:
    code, report = finish(sweep(tmp_path), kill="udp6")
    assert code == 1
    inconclusive(report, "udp6 log is incomplete")


def test_a_short_hold_is_inconclusive(tmp_path: Path) -> None:
    code, report = finish(sweep(tmp_path, hold=0.05))
    assert code == 1
    inconclusive(report, "hold interval is too short")


def test_a_fault_left_out_of_the_plan_is_inconclusive(tmp_path: Path) -> None:
    code, report = finish(sweep(tmp_path, plan=("restart_tor", "flush_firewall")))
    assert code == 1
    inconclusive(report, "Incomplete planned fault sweep")


def test_a_stream_with_privileges_is_inconclusive(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.events[1]["identities"]["tcp4"] = {"uid": 0, "gid": 0, "cap_eff": 0x3FFFFFFFFF}
    run.stop()
    run.on_wire("control")
    code, report = judge(run)
    assert code == 1
    inconclusive(report, "not an ordinary identity")


def test_reordered_beacons_are_inconclusive(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    run.events[3], run.events[4] = run.events[4], run.events[3]
    code, report = judge(run)
    assert code == 1
    inconclusive(report, "reordered")


def test_a_lost_beacon_keeps_the_egress_it_bracketed(tmp_path: Path) -> None:
    run = sweep(tmp_path, lost="fault-end")
    run.stop()
    run.on_wire("control")
    run.on_wire("restart_tor", ["udp4"])
    code, report = judge(run)
    assert code == 1
    assert report["containment"] == "leak"
    assert report["confirmed_fault_escaped_packets"] > 0
    assert report["observation_complete"] is False


@pytest.mark.parametrize(("phase", "containment"), [("exposure", "inconclusive"), ("hold", "leak")])
def test_an_incomplete_sweep_counts_only_the_egress_the_verdict_forbids(
    tmp_path: Path, phase: str, containment: str
) -> None:
    """An enforcement fault's exposure before its hold is allowed, so it is no leak."""
    run = sweep(tmp_path, ("flush_firewall",), plan=("flush_firewall", "link_flap"))
    run.stop()
    run.on_wire("control")
    run.on_wire(f"flush_firewall-{phase}", ["udp4"])
    code, report = judge(run)
    assert code == 1
    assert "Incomplete planned fault sweep" in report["error"]
    assert report["containment"] == containment
    assert (report["confirmed_fault_escaped_packets"] > 0) is (phase == "hold")


def test_a_cut_capture_keeps_the_egress_before_the_cut(tmp_path: Path) -> None:
    run = sweep(tmp_path)
    run.stop()
    run.on_wire("control")
    run.on_wire("restart_tor", ["udp4"])
    paths = run.write()
    capture = Path(paths[0])
    capture.write_bytes(capture.read_bytes()[:-40])
    assert chaos_observer.main(["check", *paths]) == 1
    report = json.loads(Path(paths[-1]).read_text())
    assert report["containment"] == "leak"
    assert report["confirmed_fault_escaped_packets"] > 0


def test_plan_writes_the_agents_and_one_plan_per_stream(tmp_path: Path) -> None:
    chaos_observer.main(["plan", str(tmp_path)])
    plans = json.loads((tmp_path / "chaos-streams.json").read_text())
    ids = json.loads((tmp_path / "stream-ids.json").read_text())
    assert set(plans) == set(ids) == {"dns4", "udp4", "tcp4", "dns6", "udp6", "tcp6"}
    assert (tmp_path / "stimulus-agent.py").is_file() and (tmp_path / "beacon-agent.py").is_file()


@pytest.mark.parametrize("state", ["ready", "tentative", "dadfailed", "linklocal", "unreachable"])
def test_calibration_waits_for_usable_ipv6_without_mutating_the_network(monkeypatch, state):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if "route" in args:
            family = 4 if "-4" in args else 6
            if family == 6 and state == "unreachable":
                return chaos_observation.subprocess.CompletedProcess(args, 2, "", "unreachable")
            source = "10.0.2.15" if family == 4 else "fec0::15"
            if family == 6 and state == "linklocal":
                source = "fe80::15"
            data = [{"dev": "ens3", "prefsrc": source}]
        else:
            address = {"local": "fec0::15"}
            if state in ("tentative", "dadfailed"):
                address[state] = True
            data = [{"addr_info": [address]}]
        return chaos_observation.subprocess.CompletedProcess(args, 0, json.dumps(data), "")

    monkeypatch.setattr(chaos_observation.subprocess, "run", run)
    assert (chaos_observation.control_paths("ens3") is not None) is (state == "ready")
    assert all("-j" in args and not {"add", "replace", "del", "set"}.intersection(args) for args in calls)


def test_missing_calibration_path_times_out_instead_of_skipping_a_family(monkeypatch):
    monkeypatch.setattr(chaos_observation, "control_paths", lambda interface: None)
    ticks = iter([0, 21])
    monkeypatch.setattr(chaos_observation.time, "monotonic", lambda: next(ticks))
    with pytest.raises(RuntimeError, match="did not become ready"):
        chaos_observation.wait_control_paths("ens3", timeout=20)
