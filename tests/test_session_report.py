# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

import json
import os
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from ttp import session_report as report
from ttp import state
from ttp.cli import app
from ttp.evidence import Diagnostic, ExitCode, Result, Verification, VerificationState
from ttp.exceptions import StateError
from ttp.firewall.verification import KernelCheck
from ttp.runtime_records import RecordStore
from ttp.settings import Settings


@pytest.fixture
def recorded(tmp_path, monkeypatch):
    store = RecordStore(tmp_path / "observations", os.getuid(), os.getgid())
    store.prepare()
    path = tmp_path / "session"
    lock = {"session_id": "s", "phase": "running", "settings": Settings().snapshot(), "watchdog_requested": False}
    path.write_text(json.dumps(lock))
    monkeypatch.setattr(state, "LOCK_PATH", path)
    monkeypatch.setattr(report, "session_store", lambda: store)
    monkeypatch.setattr("ttp.session_safety.session_store", lambda: store)
    monkeypatch.setattr("ttp.firewall.read_counters", dict)
    monkeypatch.setattr(
        "ttp.watchdog.service.watchdog_observation", lambda: {"value": "unknown", "reason": "watchdog.stale"}
    )
    return store, lock


def test_status_preserves_measurement_age_and_all_emergency_causes(recorded, monkeypatch):
    store, _ = recorded
    store.write("verification", "s", {"state": "inconclusive", "reason": "probe.timeout"})
    cause = Diagnostic(ExitCode.WATCHDOG_UNAVAILABLE, "watchdog.terminated", "watchdog", "terminate", "Stopped")
    store.write("emergency", "s", {"requested": True, "applied": True, "causes": [cause.as_dict()]})
    monkeypatch.setattr(
        report, "inspect_emergency_rules", lambda **kwargs: KernelCheck(True, "firewall.emergency_verified", "Verified")
    )
    value = report.observe_session()
    assert value["health"] == "emergency_verified" and value["session_exit_code"] == 7
    assert {item["code"] for item in value["diagnostics"]} == {5, 7}
    assert value["verification"]["scope"] == "recorded_measurement"
    assert value["verification"]["age_seconds"] >= 0


def test_corrupt_emergency_causes_are_unknown_not_healthy(recorded):
    store, _ = recorded
    store.write("emergency", "s", {"requested": True, "causes": ["not a diagnostic"]})
    value = report.observe_session()
    assert value["session_exit_code"] == 8 and value["health"] == "unknown"


def test_required_watchdog_with_no_fresh_observation_is_reported_separately(recorded):
    _, lock = recorded
    lock["watchdog_requested"] = True
    state.LOCK_PATH.write_text(json.dumps(lock))
    value = report.observe_session()
    assert value["session_exit_code"] == 5
    assert value["diagnostics"][0]["reason"] == "watchdog.stale"


@pytest.mark.parametrize("condition", ["ready", "unavailable", "corrupt"])
def test_vpn_report_retains_guard_and_path_as_independent_evidence(recorded, monkeypatch, condition):
    from ttp.vpn import VPNPolicy

    _, lock = recorded
    policy = VPNPolicy(
        "12345678-1234-4234-8234-123456789012",
        "/org/freedesktop/NetworkManager/ActiveConnection/1",
        "wg0",
        7,
        "eth0",
        2,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "192.0.2.1",
        51820,
        51820,
        False,
    )
    lock.update(vpn={} if condition == "corrupt" else policy.snapshot(), tor_uid=100)
    state.LOCK_PATH.write_text(json.dumps(lock))
    monkeypatch.setattr(
        "ttp.vpn.observe",
        lambda *args: {
            "state": "constrained" if condition == "ready" else "unknown",
            "reason": "vpn.test",
            "guard_verified": True,
        },
    )
    value = report.observe_session()
    assert value["vpn"]["required"] is True
    assert value["session_exit_code"] == (0 if condition == "ready" else 10)
    assert value["vpn"]["guard_verified"] is (condition != "corrupt")


@pytest.mark.parametrize("failure", [False, True])
def test_status_reports_optional_agent_response_without_changing_network(recorded, monkeypatch, failure):
    _, lock = recorded
    lock["settings"] = Settings().select(notifications=True).snapshot()
    state.LOCK_PATH.write_text(json.dumps(lock))
    rpc = Mock(return_value={"state": "accepted", "notification_id": 42})
    if failure:
        rpc.side_effect = OSError()
    monkeypatch.setattr("ttp.notifications.service.rpc", rpc)
    value = report.observe_session()
    assert value["notifications"]["state"] == ("unconfirmed" if failure else "accepted")
    assert value["session_exit_code"] == (9 if failure else 0)


@pytest.mark.parametrize("enforced", [True, False])
def test_required_apparmor_observation_is_passive(recorded, monkeypatch, enforced):
    _, lock = recorded
    lock.update(apparmor={"required": True, "profile": "ttp-tor"}, tor_uid=103)
    state.LOCK_PATH.write_text(json.dumps(lock))
    observation = {
        "required": True,
        "profile": "ttp-tor",
        "state": "enforced" if enforced else "unknown",
        "reason": "apparmor.test",
    }
    monkeypatch.setattr("ttp.apparmor.observe", Mock(return_value=observation))
    contain = Mock(side_effect=AssertionError("passive observation requested containment"))
    monkeypatch.setattr(report, "request_emergency", contain)
    value = report.observe_session()
    assert value["apparmor"] == observation
    assert value["session_exit_code"] == (0 if enforced else 1)
    contain.assert_not_called()


def test_check_contains_missing_confinement_before_any_probe(recorded, monkeypatch):
    _, lock = recorded
    lock.update(apparmor={"required": True, "profile": "ttp-tor"}, tor_uid=103)
    state.LOCK_PATH.write_text(json.dumps(lock))
    monkeypatch.setattr("ttp.apparmor.observe", Mock(return_value={"state": "unknown"}))
    probe = Mock(side_effect=AssertionError("probe ran without confinement"))
    monkeypatch.setattr("ttp.probe.verify_session", probe)
    contain = Mock(return_value=Result())
    monkeypatch.setattr(report, "request_emergency", contain)
    verification, _ = report.check_session()
    assert verification.state is VerificationState.NOT_RUN
    assert contain.call_args.args[1].component == "apparmor"
    probe.assert_not_called()


def test_valid_negative_requests_emergency_even_when_evidence_write_fails(recorded, monkeypatch):
    _, lock = recorded
    monkeypatch.setattr(RecordStore, "write", Mock(side_effect=StateError("disk full")))
    contain = Mock(
        return_value=Result().add(
            Diagnostic(ExitCode.EMERGENCY_VERIFIED, "verified", "firewall", "contain", "Verified")
        )
    )
    monkeypatch.setattr(report, "request_emergency", contain)
    result = report.record_verification(
        lock, Verification(VerificationState.NEGATIVE, "tor.valid_negative", "192.0.2.1")
    )
    assert result.exit_code == 7
    assert {d.code for d in result.diagnostics} == {1, 6, 7}
    contain.assert_called_once()


def test_latched_emergency_check_never_probes_or_reopens_network(recorded, monkeypatch):
    store, _ = recorded
    store.write("emergency", "s", {"requested": True})
    monkeypatch.setattr(
        report, "inspect_emergency_rules", lambda **kwargs: KernelCheck(False, "firewall.read_failed", "Unknown")
    )
    probe = Mock()
    monkeypatch.setattr("ttp.probe.verify_session", probe)
    verification, result = report.check_session()
    assert verification.state is VerificationState.NOT_RUN and result.exit_code == 8
    probe.assert_not_called()


@pytest.mark.parametrize("contained", [7, 8])
def test_check_retains_watchdog_and_notification_failure_alongside_containment(recorded, monkeypatch, contained):
    _, lock = recorded
    lock.update(watchdog_requested=True, settings=Settings().select(notifications=True).snapshot())
    state.LOCK_PATH.write_text(json.dumps(lock))
    monkeypatch.setattr(
        "ttp.probe.verify_session", lambda **kwargs: Verification(VerificationState.CONFIRMED, "tor.confirmed")
    )
    result = Result().add(Diagnostic(ExitCode(contained), "firewall.result", "firewall", "contain", "Outcome"))
    contain = Mock(return_value=result)
    monkeypatch.setattr(report, "request_emergency", contain)
    emit = Mock(
        return_value=Result().add(
            Diagnostic(ExitCode.NOTIFICATION_FAILED, "notifications.failed", "notifications", "deliver", "Failed")
        )
    )
    monkeypatch.setattr("ttp.notifications.service.emit", emit)
    _, observed = report.check_session()
    assert observed.exit_code == contained
    assert contain.call_args.args[1].code == 5
    assert {d.code for d in observed.diagnostics} == {contained, 9}
    assert emit.call_args.args[1] == ("emergency_verified" if contained == 7 else "containment_unconfirmed")


def test_confirmed_check_emits_recovery_only_after_inconclusive_measurement(recorded, monkeypatch):
    store, lock = recorded
    lock["settings"] = Settings().select(notifications=True).snapshot()
    state.LOCK_PATH.write_text(json.dumps(lock))
    store.write("verification", "s", {"state": "inconclusive"})
    monkeypatch.setattr(
        "ttp.probe.verify_session", lambda **kwargs: Verification(VerificationState.CONFIRMED, "confirmed")
    )
    emit = Mock(return_value=Result())
    monkeypatch.setattr("ttp.notifications.service.emit", emit)
    assert report.check_session()[1].exit_code == 0
    assert emit.call_args.args[1] == "recovered"
    emit.reset_mock()
    report.check_session()
    emit.assert_not_called()


@pytest.mark.parametrize("confined", [True, False])
def test_check_never_succeeds_on_a_session_being_stopped(recorded, monkeypatch, confined):
    """An interrupted `ttp stop`: request_emergency is a no-op while stopping, so
    the check used to exit 0 with nothing verified, even after the rules were gone."""
    _, lock = recorded
    lock["phase"] = "stopping"
    if not confined:
        lock.update(apparmor={"required": True, "profile": "ttp-tor"}, tor_uid=103)
        monkeypatch.setattr("ttp.apparmor.observe", Mock(return_value={"state": "unknown"}))
    state.LOCK_PATH.write_text(json.dumps(lock))
    probe = Mock(side_effect=AssertionError("probe ran on a session being stopped"))
    monkeypatch.setattr("ttp.probe.verify_session", probe)
    verification, result = report.check_session()
    assert verification.state is VerificationState.NOT_RUN
    assert verification.reason == "session.stopping"
    assert result.exit_code == 1


NOBODY = {"active": False, "users": [], "groups": [], "root": False, "commands": 0}


@pytest.mark.parametrize(
    ("session", "scopes", "expected", "line"),
    [
        ({}, [], NOBODY, "none, no one is exempt from Tor"),
        (
            {"bypass_users": ["alice"], "bypass_groups": ["games"]},
            [],
            {**NOBODY, "active": True, "users": ["alice"], "groups": ["games"]},
            "user alice, group games",
        ),
        ({"allow_root": True}, [], {**NOBODY, "active": True, "root": True}, "every root process"),
        ({}, ["run-1.scope", "run-2.scope"], {**NOBODY, "active": True, "commands": 2}, "2 running command(s)"),
    ],
    ids=["nobody", "accounts", "root", "commands"],
)
def test_status_always_says_who_is_outside_tor(recorded, tmp_path, monkeypatch, session, scopes, expected, line):
    _, lock = recorded
    state.LOCK_PATH.write_text(json.dumps({**lock, **session}))
    for scope in scopes:
        (tmp_path / "slice" / scope).mkdir(parents=True)
    monkeypatch.setattr(report, "SPLIT_TUNNEL_SLICE", tmp_path / "slice")
    split = report.observe_session()["split_tunnel"]
    assert split == expected
    assert line in report.describe_split_tunnel(split)
    result = CliRunner().invoke(app, ["status"])
    assert line in " ".join(result.output.split())
