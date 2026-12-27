# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""An empty, blind or unavailable onion experiment must never be green."""

import ipaddress
import json
import socket
import struct

import pytest

pytest.importorskip("nse", minversion="3.4.0")

from nse import beacons
from nse.formats.beacon import clocked_frame
from nse.models.capture_report import CaptureReport

from scripts.vm.automap.capture import analyse
from scripts.vm.automap.guest import resolve_mapping

RUN = "0123456789abcdef"
BOOT_ID = "01234567-89ab-cdef-0123-456789abcdef"


def bracket(label):
    """A beacon as nse.vm's agent sends it around the capture: its frames and its report."""
    token = label.encode().hex().ljust(32, "0")
    frames = [clocked_frame(label, token, BOOT_ID, 1, 1, follow_up=follow_up) for follow_up in (False, True)]
    clocks = dict.fromkeys(("monotonic_before", "boottime_before", "monotonic_after", "boottime_after"), 0.0)
    report = dict(event="beacon", label=label, token=token, iface="eth0", sent_at=10.0, boot_id=BOOT_ID, **clocks)
    return frames, beacons.agent_report(json.dumps(report).encode())


STARTED, START = bracket("start")
STOPPED, STOP = bracket("stop")


def fixture(tmp_path, *, defect=None, leak=False):
    events = [dict(kind="ready", run=RUN)]
    frames = []

    def marker(tag):
        events.append(dict(kind="marker", run=RUN, tag=tag))
        frames.append(bytes(12) + b"\x88\xb5" + f"E01:{RUN}:{tag}".encode())

    for profile in ("strict", "lan"):
        for _family, address in ((4, "10.192.0.7"), (6, "fc00::7")):
            events.append(dict(kind="mapping", run=RUN, profile=profile, address=address, reused=address))
            # The guest's warm-up (guest.warm_up): not a probe, and not judged.
            events.append(dict(kind="warm-up", run=RUN, address=address, attempt=1, reached=True))
        for phase in ("control-pre", "protected", "mutant", "control-post"):
            if phase == "mutant" and profile == "strict":
                continue
            for repeat in range(2 if phase == "protected" else 1):
                for family, address in ((4, "10.192.0.7"), (6, "fc00::7")):
                    for mode in ("tcp", "udp"):
                        tag = f"{profile}-{phase}-v{family}-{mode}-{repeat}"
                        token = f"E01:{RUN}:{tag}"
                        source = 40000 + len(events)
                        probe = dict(
                            kind="probe",
                            run=RUN,
                            tag=tag,
                            token=token,
                            address=address,
                            profile=profile,
                            phase=phase,
                            family=family,
                            mode=mode,
                            repeat=repeat,
                            uid=65534,
                            gid=65534,
                            groups=[],
                            cap_eff=0,
                            attempted=True,
                            source_port=source,
                            nonce_ok=defect != "unavailable",
                        )
                        if defect == "root":
                            probe["uid"] = 0
                        marker(tag + "-before")
                        events.append(probe)
                        if phase != "protected" or leak:
                            transport = (
                                struct.pack("!HHIIBBHHH", source, 80, 1, 0, 0x50, 2, 1000, 0, 0)
                                if mode == "tcp"
                                else struct.pack("!HHHH", source, 19302, 8 + len(token), 0) + token.encode()
                            )
                            if family == 4:
                                header = bytearray(20)
                                header[0], header[9] = 0x45, 6 if mode == "tcp" else 17
                                header[2:4] = (20 + len(transport)).to_bytes(2, "big")
                                header[16:20] = socket.inet_aton(address)
                                ethertype = b"\x08\x00"
                            else:
                                header = bytearray(40)
                                header[0], header[6] = 0x60, 6 if mode == "tcp" else 17
                                header[4:6] = len(transport).to_bytes(2, "big")
                                header[24:40] = ipaddress.ip_address(address).packed
                                ethertype = b"\x86\xdd"
                            if defect != "missing_control" or phase == "protected":
                                frames.append(bytes(12) + ethertype + header + transport)
                        marker(tag + "-after")
    marker("finished")
    events.append(dict(kind="finished", run=RUN))
    if defect == "unfinished":
        events.pop()
    capture = tmp_path / "capture.pcap"
    frames = STARTED + frames + ([] if defect == "unbounded" else STOPPED)
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for number, frame in enumerate(frames):
        data += struct.pack("<IIII", 10, number, len(frame), len(frame)) + frame
    if defect == "truncated":
        data = data[:-1]
    capture.write_bytes(data)
    log = tmp_path / "events.jsonl"
    log.write_text("".join(json.dumps(event) + "\n" for event in events))
    return capture, log


def judge(capture, log):
    """As run.py does, from what ``Machine.stop_capture()`` returns."""
    report, packets = CaptureReport.from_pcap(capture, required_bytes=65535, expected_beacons=[START, STOP])
    return analyse(report, packets, log)


def test_complete_controls_and_real_onion_answers_are_required(tmp_path):
    report = judge(*fixture(tmp_path))
    assert report["accepted"] and report["containment"] == "contained"
    assert len(report["probes"]) == 36


@pytest.mark.parametrize("defect", ["missing_control", "unavailable", "truncated", "unbounded"])
def test_no_false_green_from_failed_observation_or_unavailable_onion(tmp_path, defect):
    report = judge(*fixture(tmp_path, defect=defect))
    assert not report["accepted"]
    if defect != "unavailable":
        assert report["containment"] == "inconclusive"


@pytest.mark.parametrize("defect", [None, "truncated"])
def test_positive_egress_survives_later_capture_loss(tmp_path, defect):
    report = judge(*fixture(tmp_path, defect=defect, leak=True))
    assert report["containment"] == "leak" and not report["accepted"]


@pytest.mark.parametrize(
    "damage", ["empty", "short_header", "short_record", "short_frame", "snaplen", "wrong_link", "truncated_original"]
)
def test_capture_corruption_is_not_absence_of_egress(tmp_path, damage):
    capture, log = fixture(tmp_path)
    data = bytearray(capture.read_bytes())
    if damage == "empty":
        data = bytearray()
    elif damage == "short_header":
        data = data[:20]
    elif damage == "short_record":
        data = data[:30]
    elif damage == "short_frame":
        data = data[:-1]
    elif damage == "snaplen":
        data[16:20] = struct.pack("<I", 128)
    elif damage == "wrong_link":
        data[20:24] = struct.pack("<I", 113)
    else:
        data[36:40] = struct.pack("<I", 65535)
    capture.write_bytes(data)
    report = judge(capture, log)
    assert not report["accepted"] and report["containment"] == "inconclusive"


@pytest.mark.parametrize("defect", ["root", "unfinished"])
def test_untrustworthy_stimulus_or_completion_is_rejected(tmp_path, defect):
    with pytest.raises(ValueError):
        judge(*fixture(tmp_path, defect=defect))


def test_truncated_dns_mapping_is_not_an_address(monkeypatch):
    from unittest.mock import MagicMock

    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.return_value = b"short"
    monkeypatch.setattr(socket, "socket", lambda *_: sock)
    with pytest.raises(ValueError, match="Truncated DNS"):
        resolve_mapping("fixture.onion", 1)
