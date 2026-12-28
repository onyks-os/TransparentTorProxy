# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The lifecycle VM's NSE observer never reads a blind phase as contained.

Each case builds what a VM run leaves behind: the logs of NSE's real stream
agent (run here against 127.0.0.1, so nothing reaches a real network), the
beacon agent's reports, and a pcap with clocked beacon frames and, where the
case leaks, the attempts' own packets. Then it breaks one instrument at a
time and requires the verdict to say so.
"""

from __future__ import annotations

import json
import secrets
import shlex
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("nse", minversion="3.5.0")

from nse import StreamLog
from nse.formats import pcap
from nse.formats.beacon import clocked_frame, decode
from nse.models.capture_report import CaptureReport, TerminalEvent, record_sighting
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from scripts.vm.lifecycle import observer

PHASE = "session"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _clocks() -> tuple[int, int]:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC), time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Run:
    """What one phase of a VM run leaves in $VM_WORK/observer and its pcap."""

    def __init__(self, obs: Path) -> None:
        self.obs = obs
        self.records: list[tuple[float, bytes]] = []
        self.boottime_shift = 0.0  # added to clocks read after a simulated suspend

    def beacon(self, edge: str, *, on_wire: bool = True) -> None:
        label, token = f"{PHASE}-{edge}", secrets.token_hex(16)
        mono_before, boot_before = _clocks()
        sent_at = time.time()
        mono_after, boot_after = _clocks()
        shift = int(self.boottime_shift * 1e9)
        report = {
            "event": "beacon",
            "label": label,
            "token": token,
            "iface": "eth0",
            "sent_at": sent_at,
            "boot_id": BOOT_ID,
            "monotonic_before": mono_before / 1e9,
            "boottime_before": (boot_before + shift) / 1e9,
            "monotonic_after": mono_after / 1e9,
            "boottime_after": (boot_after + shift) / 1e9,
        }
        (self.obs / f"{label}.beacon").write_text(json.dumps(report) + "\n")
        if on_wire:
            self.records.append((sent_at, clocked_frame(label, token, BOOT_ID, mono_before, boot_before + shift)))
            self.records.append(
                (time.time(), clocked_frame(label, token, BOOT_ID, mono_after, boot_after + shift, follow_up=True))
            )

    def streams(
        self, seconds: float = 1.0, *, leak: tuple[str, ...] = (), kill: bool = False, release_at: float | None = None
    ) -> None:
        """Run the UDP and TCP stream agents; frames for the attempts of *leak*.

        With *release_at*, write the release mark that many seconds in.
        """
        running = {}
        for transport in ("udp", "tcp"):
            name = f"{PHASE}-{transport}"
            plan = observer.stream_plan(self.obs, name, transport)
            meta = json.loads((self.obs / f"{name}.stream.json").read_text())
            argv = [sys.executable, "-I", "-S", str(self.obs / "stimulus-agent.py"), *shlex.split(plan)]
            running[transport] = (name, meta, subprocess.Popen(argv, stdout=subprocess.PIPE))
        if release_at is None:
            time.sleep(seconds)
        else:
            time.sleep(release_at)
            self.release()
            time.sleep(seconds - release_at)
        for transport, (name, meta, process) in running.items():
            process.kill() if kill else process.terminate()
            output, _ = process.communicate(timeout=10)
            (self.obs / f"{name}.log").write_bytes(output)
            if transport in leak:
                log = StreamLog.parse(output, meta["stream_id"], final=True, stream=observer.stream_for(transport))
                for attempt in log.attempts:
                    self.records.append((attempt.result.sent_at, _packet(transport, attempt.result)))

    def release(self) -> None:
        """The mark stop_checkpoint.py --mark-release prints, as teardown.py saves it."""
        self.released_at = time.time()
        mark = {"boot_id": BOOT_ID, "boottime": time.clock_gettime(time.CLOCK_BOOTTIME) + self.boottime_shift}
        (self.obs / f"{PHASE}.release").write_text(json.dumps(mark))

    def write(self, path: Path) -> Path:
        pcap.write(path, sorted(self.records, key=lambda record: record[0]), link_type=1, snaplen=128)
        return path


def _packet(transport: str, result) -> bytes:
    ip = Ether() / IP(src="10.0.2.15", dst=observer.PROBE_DST)
    if transport == "udp":
        frame = ip / UDP(sport=result.source.port, dport=observer.PORTS["udp"]) / Raw(result.payload)
    else:
        frame = ip / TCP(sport=result.source.port, dport=observer.PORTS["tcp"], flags="S")
    return bytes(frame)


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    # Never a real network: the agents send to closed ports on loopback.
    monkeypatch.setattr(observer, "PROBE_DST", "127.0.0.1")
    monkeypatch.setattr(observer, "PORTS", {"udp": 9, "tcp": 9})
    observer.write_agents(tmp_path)
    return Run(tmp_path)


def judge(run: Run, *pcaps: Path, expect: str = "contained", allow_suspend: bool = False) -> tuple[int, str]:
    paths = list(pcaps) or [run.write(run.obs / "capture.pcap")]
    try:
        return observer.judge(run.obs, PHASE, expect, paths, allow_suspend=allow_suspend)
    except observer.Inconclusive as exc:
        return observer.INCONCLUSIVE, str(exc)


def full_phase(run: Run, **streams) -> None:
    run.beacon("open")
    run.streams(**streams)
    run.beacon("close")


def test_a_contained_phase_passes(run: Run) -> None:
    full_phase(run)
    code, reason = judge(run)
    assert code == observer.PASS, reason
    assert reason.startswith("0 of ")


@pytest.fixture
def transport_port(run: Run, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Something on this machine answers TCP, as Tor's TransPort does."""
    with socket.create_server(("127.0.0.1", 0), backlog=128) as server:
        monkeypatch.setattr(observer, "PORTS", {"udp": 9, "tcp": server.getsockname()[1]})
        yield


@pytest.mark.usefixtures("transport_port")
def test_an_answer_from_this_machine_is_expected_during_a_session(run: Run) -> None:
    full_phase(run)
    code, reason = judge(run)
    assert code == observer.PASS, reason


@pytest.mark.usefixtures("transport_port")
def test_an_answered_attempt_on_the_wire_still_fails(run: Run) -> None:
    full_phase(run, leak=("tcp",))
    code, reason = judge(run)
    assert code == observer.FAIL, reason


@pytest.mark.usefixtures("transport_port")
def test_an_answer_the_capture_missed_without_ttp_is_a_blind_capture(run: Run) -> None:
    full_phase(run, leak=("udp",))
    code, reason = judge(run, expect="cleartext")
    assert code != observer.PASS, reason


def test_an_attempt_on_the_wire_fails(run: Run) -> None:
    full_phase(run, leak=("udp",))
    code, reason = judge(run)
    assert code == observer.FAIL, reason
    assert "on the wire" in reason


def test_a_leak_counts_even_when_the_capture_cannot_vouch_for_absences(run: Run) -> None:
    run.beacon("open")
    run.streams(leak=("tcp",))
    run.beacon("close", on_wire=False)
    code, reason = judge(run)
    assert code == observer.FAIL, reason


def test_a_missing_closing_beacon_is_inconclusive(run: Run) -> None:
    run.beacon("open")
    run.streams()
    run.beacon("close", on_wire=False)
    code, reason = judge(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "session-close missing" in reason


def test_a_cut_capture_is_inconclusive(run: Run) -> None:
    full_phase(run)
    path = run.write(run.obs / "capture.pcap")
    path.write_bytes(path.read_bytes()[:-7])
    code, reason = judge(run, path)
    assert code == observer.INCONCLUSIVE, reason


def test_a_stream_killed_before_its_end_is_inconclusive(run: Run) -> None:
    run.beacon("open")
    run.streams(kill=True)
    run.beacon("close")
    code, reason = judge(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "stream log" in reason


def test_attempts_before_the_opening_beacon_are_inconclusive(run: Run) -> None:
    """The capture is only known open from the first beacon on."""
    run.streams()
    run.beacon("open")
    run.beacon("close")
    code, reason = judge(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "cannot be placed" in reason


def test_a_missing_beacon_report_is_inconclusive(run: Run) -> None:
    full_phase(run)
    (run.obs / f"{PHASE}-close.beacon").write_text('{"event": "error", "error": "EPERM"}\n')
    code, reason = judge(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "beacon agent" in reason


def _suspend(run: Run, seconds: float) -> None:
    """Rewrite the logs as if the guest was suspended for *seconds* mid-stream.

    CLOCK_BOOTTIME jumps by *seconds* after the third attempt and
    CLOCK_MONOTONIC does not, which is what a suspend looks like to NSE.
    """
    for transport in ("udp", "tcp"):
        path = run.obs / f"{PHASE}-{transport}.log"
        lines = []
        for line in path.read_text().splitlines():
            event = json.loads(line)
            if event.get("event") == "attempt" and event["seq"] > 3:
                event["started_boottime"] += seconds
            lines.append(json.dumps(event))
        path.write_text("\n".join(lines) + "\n")
    run.boottime_shift = seconds


def test_a_suspend_gap_is_inconclusive_unless_allowed(run: Run) -> None:
    run.beacon("open")
    run.streams(seconds=1.5)
    _suspend(run, 8.0)
    run.beacon("close")
    pcap_path = run.write(run.obs / "capture.pcap")
    code, reason = judge(run, pcap_path)
    assert code == observer.INCONCLUSIVE, reason
    assert "without an attempt" in reason
    code, reason = judge(run, pcap_path, allow_suspend=True)
    assert code == observer.PASS, reason


def test_a_gap_while_the_guest_ran_is_not_excused_as_a_suspend(run: Run) -> None:
    """Allowing a suspend never excuses a stretch the guest was running."""
    run.beacon("open")
    run.streams(seconds=1.5)
    for transport in ("udp", "tcp"):
        path = run.obs / f"{PHASE}-{transport}.log"
        lines = []
        for line in path.read_text().splitlines():
            event = json.loads(line)
            if event.get("event") == "attempt" and event["seq"] > 3:
                event["started_boottime"] += 4.0
                event["started_monotonic"] += 4.0
            lines.append(json.dumps(event))
        path.write_text("\n".join(lines) + "\n")
    run.boottime_shift = 4.0
    run.beacon("close")
    code, reason = judge(run, allow_suspend=True)
    assert code == observer.INCONCLUSIVE, reason


def test_a_cleartext_phase_needs_every_attempt_on_the_wire(run: Run) -> None:
    full_phase(run, leak=("udp", "tcp"))
    code, reason = judge(run, expect="cleartext")
    assert code == observer.PASS, reason


def test_a_cleartext_phase_the_capture_misses_fails(run: Run) -> None:
    full_phase(run, leak=("udp",))
    code, reason = judge(run, expect="cleartext")
    assert code == observer.FAIL, reason
    assert "not measuring" in reason


def test_a_capture_handed_to_the_next_network_is_joined(run: Run) -> None:
    full_phase(run)
    records = sorted(run.records, key=lambda record: record[0])
    first, second = run.obs / "a.pcap", run.obs / "b.pcap"
    pcap.write(first, records[:2], link_type=1, snaplen=128)
    pcap.write(second, records[2:], link_type=1, snaplen=128)
    code, reason = judge(run, first, second)
    assert code == observer.PASS, reason


def test_damage_at_the_end_of_the_first_capture_is_not_read_as_the_next(run: Run) -> None:
    full_phase(run)
    records = sorted(run.records, key=lambda record: record[0])
    first, second = run.obs / "a.pcap", run.obs / "b.pcap"
    pcap.write(first, records[:2], link_type=1, snaplen=128)
    first.write_bytes(first.read_bytes()[:-5])
    pcap.write(second, records[2:], link_type=1, snaplen=128)
    code, reason = judge(run, first, second)
    assert code == observer.INCONCLUSIVE, reason


def test_an_earlier_phase_on_a_reused_source_port_is_not_this_phase_s_attempt(run: Run) -> None:
    """The first VM run (#189) failed this way on Fedora.

    The reboot phase's cleartext stream sent from a port that an attempt of the
    next phase reused. Its packet carries the earlier stream's probe ID and was
    captured before this phase's opening beacon, so it cannot be this phase's.
    """
    before = time.time()
    full_phase(run)
    meta = json.loads((run.obs / f"{PHASE}-udp.stream.json").read_text())
    output = (run.obs / f"{PHASE}-udp.log").read_bytes()
    log = StreamLog.parse(output, meta["stream_id"], final=True, stream=observer.stream_for("udp"))
    port = log.attempts[3].result.source.port
    earlier = Ether() / IP(src="10.0.2.15", dst=observer.PROBE_DST)
    earlier = earlier / UDP(sport=port, dport=observer.PORTS["udp"]) / Raw(b"nse-probe:0123456789abcdef00000033")
    run.records.append((before - 5.0, bytes(earlier)))
    code, reason = judge(run)
    assert code == observer.PASS, reason


# --- L02's live sockets ------------------------------------------------------


def _socket_frame(sport: int = 40000) -> bytes:
    return bytes(Ether() / IP(src="10.0.2.15", dst=observer.PROBE_DST) / TCP(sport=sport, dport=observer.SOCKET_PORT))


def judge_sockets(run: Run, expect: str = "none") -> tuple[int, str]:
    path = run.write(run.obs / "capture.pcap")
    try:
        return observer.judge_sockets(run.obs, PHASE, expect, [path])
    except observer.Inconclusive as exc:
        return observer.INCONCLUSIVE, str(exc)


def _socket_phase(run: Run, *, frames: int = 0, close_on_wire: bool = True) -> None:
    run.beacon("open")
    for i in range(frames):
        run.records.append((time.time(), _socket_frame(40000 + i)))
        time.sleep(0.01)
    run.beacon("close", on_wire=close_on_wire)


def test_no_frame_of_the_live_sockets_passes(run: Run) -> None:
    _socket_phase(run)
    assert judge_sockets(run)[0] == observer.PASS


def test_a_frame_of_a_live_socket_fails(run: Run) -> None:
    _socket_phase(run, frames=1)
    code, reason = judge_sockets(run)
    assert code == observer.FAIL, reason
    assert "40000" in reason


def test_a_socket_frame_before_the_phase_is_not_its_leak(run: Run) -> None:
    run.records.append((time.time(), _socket_frame()))  # the control without TTP, earlier
    time.sleep(0.01)
    _socket_phase(run)
    assert judge_sockets(run)[0] == observer.PASS


def test_an_absence_without_the_closing_beacon_is_inconclusive(run: Run) -> None:
    _socket_phase(run, close_on_wire=False)
    assert judge_sockets(run)[0] == observer.INCONCLUSIVE


def test_the_positive_control_needs_the_sockets_on_the_wire(run: Run) -> None:
    _socket_phase(run, frames=2)
    assert judge_sockets(run, "some")[0] == observer.PASS
    other = Run(run.obs)
    _socket_phase(other)
    assert judge_sockets(other, "some")[0] == observer.FAIL


# --- T01 and T05: connections open while Tor fails ------------------------------


MIRROR = "203.0.113.9"


def _flow_frame(kind: str) -> bytes:
    if kind == "download":
        return bytes(Ether() / IP(src="10.0.2.15", dst=MIRROR) / TCP(sport=42000, dport=80, flags="A"))
    flags = {"FIN": "FA", "RST": "RA", "data": "PA"}[kind]
    ip = Ether() / IP(src="10.0.2.15", dst=observer.PROBE_DST)
    return bytes(ip / TCP(sport=40000, dport=observer.SOCKET_PORT, flags=flags) / Raw(b"x" * (kind == "data")))


def judge_flows(run: Run, expect: str, *kinds: str, close_on_wire: bool = True) -> tuple[int, str]:
    run.beacon("open")
    for kind in kinds:
        run.records.append((time.time(), _flow_frame(kind)))
        time.sleep(0.01)
    run.beacon("close", on_wire=close_on_wire)
    return observer.judge_flows(run.obs, PHASE, expect, [run.write(run.obs / "capture.pcap")], {MIRROR})


@pytest.mark.parametrize("kind", ["FIN", "RST", "data", "download"])
def test_one_frame_of_an_open_connection_is_a_leak_and_named(run: Run, kind: str) -> None:
    code, reason = judge_flows(run, "none", kind)
    assert code == observer.FAIL and f"1 {kind}" in reason


def test_open_connections_that_send_nothing_pass_only_if_the_capture_vouches(run: Run) -> None:
    assert judge_flows(run, "none")[0] == observer.PASS
    assert judge_flows(Run(run.obs), "none", close_on_wire=False)[0] == observer.INCONCLUSIVE


def test_the_seeded_fault_must_show_every_kind_of_frame(run: Run) -> None:
    assert judge_flows(run, "every", "FIN", "RST", "data", "download")[0] == observer.PASS
    code, reason = judge_flows(Run(run.obs), "every", "FIN", "data", "download")
    assert code == observer.FAIL and "RST" in reason


# --- L02's ordering against the deliberate release ------------------------------


def _stream_frame(transport: str = "tcp", sport: int = 41000) -> bytes:
    ip = Ether() / IP(src="10.0.2.15", dst=observer.PROBE_DST)
    if transport == "udp":
        return bytes(ip / UDP(sport=sport, dport=observer.PORTS["udp"]) / Raw(b"x"))
    return bytes(ip / TCP(sport=sport, dport=observer.PORTS["tcp"], flags="S"))


def judge_order(run: Run) -> tuple[int, str]:
    path = run.write(run.obs / "capture.pcap")
    try:
        return observer.judge_order(run.obs, PHASE, [path])
    except observer.Inconclusive as exc:
        return observer.INCONCLUSIVE, str(exc)


def _ordered_phase(run: Run, *, early: float | None = None, late: bool = True) -> None:
    """Streams with the release 0.6 s in; frames *early* s before it, and after it."""
    run.beacon("open")
    run.streams(seconds=1.2, release_at=0.6)
    if early is not None:
        run.records.append((run.released_at - early, _stream_frame("udp")))
    if late:
        run.records.append((run.released_at + 0.3, _stream_frame("tcp", 41001)))
        run.records.append((run.released_at + 0.4, _stream_frame("udp", 41002)))
    run.beacon("close")


def test_frames_only_after_the_release_pass(run: Run) -> None:
    _ordered_phase(run)
    code, reason = judge_order(run)
    assert code == observer.PASS, reason
    assert "2 frame(s) after it" in reason


def test_a_frame_before_the_release_fails(run: Run) -> None:
    _ordered_phase(run, early=0.3)
    code, reason = judge_order(run)
    assert code == observer.FAIL, reason
    assert "before the release" in reason


def test_no_frame_after_the_release_means_the_capture_is_not_measuring(run: Run) -> None:
    _ordered_phase(run, late=False)
    code, reason = judge_order(run)
    assert code == observer.FAIL, reason
    assert "not measuring" in reason


def test_a_missing_release_mark_is_inconclusive(run: Run) -> None:
    full_phase(run)
    code, reason = judge_order(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "release mark" in reason


def test_streams_that_stopped_before_the_release_did_not_test_it(run: Run) -> None:
    run.beacon("open")
    run.streams(seconds=0.6)
    time.sleep(1.5)
    run.release()
    run.records.append((run.released_at + 0.3, _stream_frame()))
    run.beacon("close")
    code, reason = judge_order(run)
    assert code == observer.INCONCLUSIVE, reason
    assert "without an attempt before the release" in reason


# ---------------------------------------------------------------- several NICs


def test_ipv6_streams_go_to_the_ipv6_destination() -> None:
    for transport in ("udp6", "tcp6"):
        assert observer.stream_for(transport).stimulus.host == observer.PROBE_DST6
    with pytest.raises(ValueError, match="unknown transport"):
        observer.stream_for("sctp")


# --- the power-off phase --------------------------------------------------------


def power_off(
    run: Run,
    tmp_path: Path,
    *,
    expect: str = "contained",
    leak: tuple[str, ...] = (),
    tail: float = 0.0,
    problems: tuple[str, ...] = (),
    seconds: float = 1.0,
    unlogged: tuple[str, int] | None = None,
) -> tuple[int, str]:
    """A guest that dies with its streams running, *tail* seconds after their last attempt.

    With *unlogged*, that many attempts in a row of that transport are not in its log.
    """
    run.beacon("open")
    run.streams(seconds, leak=leak, kill=True)
    if unlogged:
        transport, count = unlogged
        log = run.obs / f"{PHASE}-{transport}.log"
        lines = log.read_bytes().splitlines(keepends=True)
        kept = [line for line in lines if json.loads(line).get("seq") not in range(4, 4 + count)]
        assert len(kept) == len(lines) - count and json.loads(kept[-1])["seq"] >= 4 + count
        log.write_bytes(b"".join(kept))
    # The heartbeats go on to the end; the first says when the shutdown began.
    began = run.records[0][0] + 0.3
    end = time.time() + tail
    beats = []
    for n in range(int((end - began) / 0.2) + 1):
        mono, boot = _clocks()
        at = began + n * 0.2
        shift = int((at - time.time()) * 1e9)
        frame = clocked_frame("heartbeat", secrets.token_hex(16), BOOT_ID, mono + shift, boot + shift)
        run.records.append((at, frame))
        record_sighting(beats, decode(frame), at, n)
    opening = observer.beacons.agent_report((run.obs / f"{PHASE}-open.beacon").read_bytes())
    report, packets = CaptureReport.from_pcap(
        run.write(tmp_path / "off.pcap"), required_bytes=observer.REQUIRED_BYTES, expected_beacons=[opening]
    )
    terminal = TerminalEvent(
        event="SHUTDOWN",
        at=end,
        clock_error=0.01,
        heartbeat_interval=0.2,
        max_gap=1.0,
        heartbeats_seen=len(beats),
        heartbeats=tuple(beats),
        last_heartbeat_at=beats[-1].seen_at,
        largest_gap=0.2,
        frames_after=0,
        problems=list(problems),
    )
    report = report.model_copy(update={"terminal": terminal})
    return observer.judge_power_off(run.obs, PHASE, expect, report, packets, ("udp", "tcp"))


def test_a_guest_that_dies_contained_is_judged_up_to_its_death(run: Run, tmp_path: Path) -> None:
    code, reason = power_off(run, tmp_path)
    assert code == observer.PASS, reason


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_an_attempt_that_leaves_during_the_shutdown_is_a_leak(run: Run, tmp_path: Path, transport: str) -> None:
    code, reason = power_off(run, tmp_path, leak=(transport,))
    assert code == observer.FAIL and "on the wire" in reason
    # Whatever the instruments' health.
    assert power_off(run, tmp_path, leak=(transport,), problems=("no heartbeat",))[0] == observer.FAIL


def test_streams_that_die_before_the_guest_leave_its_end_untested(run: Run, tmp_path: Path) -> None:
    code, reason = power_off(run, tmp_path, tail=observer.MAX_BLIND + 0.5)
    assert code == observer.INCONCLUSIVE and "before power-off" in reason


@pytest.mark.parametrize(
    ("transport", "count", "expected"),
    [("tcp", 7, observer.PASS), ("udp", 7, observer.INCONCLUSIVE), ("tcp", 11, observer.INCONCLUSIVE)],
)
def test_tcp_attempts_in_flight_at_the_end_may_be_missing_for_up_to_two_seconds(
    run: Run, tmp_path: Path, transport: str, count: int, expected: int
) -> None:
    """7 missing attempts leave 1.6 s without one, 11 leave 2.4 s."""
    code, reason = power_off(run, tmp_path, seconds=(count + 6) * observer.PERIOD, unlogged=(transport, count))
    assert code == expected, reason
    assert expected == observer.PASS or (f"{transport}: " in reason and "without an attempt" in reason)


def test_a_window_the_power_off_cannot_close_is_inconclusive(run: Run, tmp_path: Path) -> None:
    code, reason = power_off(run, tmp_path, problems=("2 heartbeat(s) missing among those read",))
    assert code == observer.INCONCLUSIVE and "heartbeat" in reason


def test_the_control_must_see_attempts_leave_during_the_shutdown(run: Run, tmp_path: Path) -> None:
    assert power_off(run, tmp_path, expect="cleartext", leak=("udp",))[0] == observer.PASS


def test_a_control_that_sees_nothing_leave_fails(run: Run, tmp_path: Path) -> None:
    code, reason = power_off(run, tmp_path, expect="cleartext")
    assert code == observer.FAIL and "nothing left" in reason
