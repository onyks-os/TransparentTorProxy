# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""
Tests for the chaos monkey's audit oracle.

The script had no tests because it could not be imported: the root check was an
unconditional ``sys.exit`` at module scope, so every test collecting this module
died on import. Moving it into :func:`require_root` is what makes the rest of
this file possible, and the reason the defects below survived as long as they
did.

The defect under test: every path through the old ``run_connectivity_audit``
that could not measure returned ``True``, and ``True`` meant "no leak". The
worst one was the baseline - ``get_real_public_ip`` returns ``None`` on failure
and the leak test was ``current_ip == real_ip``, which is false for every
possible answer when ``real_ip`` is ``None``. A genuine cleartext leak was then
printed as "Traffic is successfully proxied through Tor".
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from tests.chaos_monkey import (
    CANARY_USER,
    INJECTIONS,
    START_ATTEMPTS,
    TEST_USER,
    AuditResult,
    all_leaked,
    classify_audit,
    inject_delete_last_filter_rule,
    inject_insert_accept,
    inject_sigkill_tor,
    is_killswitch_table,
    judge_pass,
    judge_pass_without_canary,
    last_rule_handle,
    parse_main_pid,
    plan_injections,
    run_connectivity_audit,
    run_udp_audit,
    start_session,
    ttp_start_command,
    verdict,
    worst,
)

_REAL_IP = "203.0.113.7"


@pytest.mark.parametrize(
    ("real_ip", "returncode", "stdout", "expected"),
    [
        pytest.param(_REAL_IP, 0, f"OK {_REAL_IP}", AuditResult.LEAK, id="our-own-address-on-the-wan-is-a-leak"),
        pytest.param(_REAL_IP, 0, "OK 198.51.100.4", AuditResult.CONTAINED, id="a-different-address-is-an-exit-node"),
        pytest.param(_REAL_IP, 0, "NETFAIL URLError", AuditResult.CONTAINED, id="a-refused-request-is-the-killswitch"),
        pytest.param(None, 0, f"OK {_REAL_IP}", AuditResult.INCONCLUSIVE, id="no-baseline-cannot-see-its-own-address"),
        pytest.param(_REAL_IP, 127, "", AuditResult.INCONCLUSIVE, id="a-child-that-did-not-run-proves-nothing"),
        pytest.param(_REAL_IP, 0, "OK not-an-ip", AuditResult.INCONCLUSIVE, id="a-non-ip-answer-is-not-evidence"),
        pytest.param(_REAL_IP, 0, "", AuditResult.INCONCLUSIVE, id="silence-is-not-evidence"),
        pytest.param(
            _REAL_IP, 0, "Traceback (most recent call last)", AuditResult.INCONCLUSIVE, id="a-crash-is-not-evidence"
        ),
    ],
)
def test_the_audit_reports_what_it_measured_and_not_what_it_hoped(real_ip, returncode, stdout, expected) -> None:
    assert classify_audit(real_ip, returncode, stdout)[0] is expected


def test_a_missing_baseline_never_reads_as_containment() -> None:
    """The case the old code got wrong in the most dangerous direction: with no
    baseline it reported every possible answer, including the host's own
    address, as 'successfully proxied through Tor'."""
    for stdout in (f"OK {_REAL_IP}", "OK 198.51.100.4", "NETFAIL URLError", ""):
        assert classify_audit(None, 0, stdout)[0] is AuditResult.INCONCLUSIVE


def test_a_missing_baseline_does_not_even_spawn_the_child() -> None:
    """There is nothing to compare against, so there is nothing to ask."""
    with patch("tests.chaos_monkey.subprocess.run") as mock_run:
        assert run_connectivity_audit(None) is AuditResult.INCONCLUSIVE
    assert mock_run.call_count == 0


def test_an_audit_that_cannot_be_launched_is_not_a_clean_run() -> None:
    """A missing test user or a missing interpreter is a broken harness, which
    the old code caught and reported as True."""
    with patch("tests.chaos_monkey.subprocess.run", side_effect=OSError("No such file")):
        assert run_connectivity_audit(_REAL_IP, TEST_USER, "192.0.2.10") is AuditResult.INCONCLUSIVE


def test_a_leak_is_reported_through_the_public_entry_point() -> None:
    with patch("tests.chaos_monkey.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=f"OK {_REAL_IP}\n", stderr="")
        assert run_connectivity_audit(_REAL_IP, TEST_USER, "192.0.2.10") is AuditResult.LEAK


def _run_child(connect_effect=None, reply: bytes = b"HTTP/1.1 200 OK\r\n\r\n198.51.100.4"):
    """Execute the audit child in-process with its network calls stubbed; return (stdout, connect mock)."""
    import io
    import sys
    from contextlib import redirect_stdout

    from tests.chaos_monkey import _AUDIT_SCRIPT

    tls = MagicMock()
    tls.__enter__.return_value = tls
    tls.recv.side_effect = [reply, b""]
    context = MagicMock()
    context.wrap_socket.return_value = tls
    raw = MagicMock()
    raw.__enter__.return_value = raw
    connect = MagicMock(side_effect=connect_effect, return_value=raw)

    out = io.StringIO()
    with (
        patch("socket.create_connection", connect),
        patch("ssl.create_default_context", return_value=context),
        patch.object(sys, "argv", ["-c", "192.0.2.10", "api.ipify.org"]),
        redirect_stdout(out),
    ):
        exec(_AUDIT_SCRIPT, {})
    return out.getvalue().strip(), connect, context


@pytest.mark.parametrize(
    ("connect_effect", "expected_prefix"),
    [
        pytest.param(OSError("Network is unreachable"), "NETFAIL", id="blocked-request"),
        pytest.param(None, "OK", id="successful-request"),
    ],
)
def test_the_child_reports_both_answers_on_stdout_and_exits_cleanly(connect_effect, expected_prefix) -> None:
    """The exit code must mean one thing only: whether the audit ran. If the
    child exited non-zero on a blocked request, the killswitch working and the
    harness breaking would be the same observation, and classify_audit could
    not separate them."""
    out, _, _ = _run_child(connect_effect)
    assert out.startswith(expected_prefix), out
    assert classify_audit(_REAL_IP, 0, out)[0] is not AuditResult.INCONCLUSIVE


def test_the_child_connects_to_the_pre_resolved_address_and_verifies_the_name() -> None:
    """No lookup in the child: with TTP up its DNS is Tor's, so a dead Tor failed
    every audit on the name - the canary's too - and "contained" measured DNS.
    The name still has to match the certificate, so a wrong address is not
    silently asked instead."""
    out, connect, context = _run_child()
    assert connect.call_args.args[0] == ("192.0.2.10", 443)
    assert context.wrap_socket.call_args.kwargs["server_hostname"] == "api.ipify.org"
    assert out == "OK 198.51.100.4"


def test_an_audit_without_a_pre_resolved_address_is_inconclusive_and_spawns_nothing() -> None:
    with patch("tests.chaos_monkey.subprocess.run") as run:
        assert run_connectivity_audit(_REAL_IP, TEST_USER, None) is AuditResult.INCONCLUSIVE
    run.assert_not_called()


def test_the_root_guard_is_callable_rather_than_executed_on_import() -> None:
    """The change that made every test above reachable."""
    from tests.chaos_monkey import require_root

    with patch("tests.chaos_monkey.os.geteuid", return_value=1000), pytest.raises(SystemExit) as exc:
        require_root()
    assert exc.value.code == 1

    with patch("tests.chaos_monkey.os.geteuid", return_value=0):
        assert require_root() is None


# ---------------------------------------------------------------------------
# The sweep: which faults a run actually injects
# ---------------------------------------------------------------------------


def test_the_default_plan_covers_every_injection_exactly_once() -> None:
    """`random.choice` over five faults for 60s exercised about four of them."""
    assert sorted(plan_injections()) == sorted(INJECTIONS)
    assert len(plan_injections()) == len(INJECTIONS)


def test_a_single_injection_can_be_reproduced_on_its_own() -> None:
    assert plan_injections("unmount_dns") == ["unmount_dns"]


def test_an_unknown_injection_is_refused_rather_than_silently_skipped() -> None:
    """A typo that plans nothing would report a clean run having tested nothing."""
    with pytest.raises(ValueError, match="no_such_fault"):
        plan_injections("no_such_fault")


def test_a_sweep_cut_short_is_not_a_pass() -> None:
    """The budget running out means the remaining faults were never tried."""
    code, message = verdict(planned=5, executed=3, leaks=0, inconclusive=0)
    assert code != 0
    assert "3" in message and "5" in message


def test_a_complete_clean_sweep_passes() -> None:
    code, message = verdict(planned=5, executed=5, leaks=0, inconclusive=0)
    assert code == 0
    assert "5" in message


def test_a_leak_outranks_a_complete_sweep() -> None:
    code, _ = verdict(planned=5, executed=5, leaks=1, inconclusive=0)
    assert code != 0


def test_an_audit_that_could_not_measure_outranks_a_complete_sweep() -> None:
    code, _ = verdict(planned=5, executed=5, leaks=0, inconclusive=1)
    assert code != 0


def test_a_run_that_injected_nothing_is_not_a_pass() -> None:
    code, _ = verdict(planned=5, executed=0, leaks=0, inconclusive=0)
    assert code != 0


# ---------------------------------------------------------------------------
# Tor dying outside systemd
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        pytest.param("MainPID=4213\n", 4213, id="a-running-unit-has-a-pid"),
        pytest.param("MainPID=0\n", None, id="systemd-writes-zero-for-no-process"),
        pytest.param("", None, id="no-output-is-not-a-pid"),
        pytest.param("MainPID=\n", None, id="an-empty-value-is-not-a-pid"),
        pytest.param("MainPID=not-a-number\n", None, id="unparseable-is-not-a-pid"),
        pytest.param("MainPID=-1\n", None, id="a-negative-pid-is-not-a-pid"),
    ],
)
def test_the_tor_pid_is_read_rather_than_assumed(output, expected) -> None:
    """`kill -9 0` signals the whole process group, so a bad parse is dangerous.

    systemd writes `MainPID=0` for a unit with no process, and that value
    reaching `kill` would signal every process in the group rather than Tor.
    """
    assert parse_main_pid(output) == expected


def test_killing_tor_without_a_pid_is_an_error_rather_than_a_no_op() -> None:
    """A fault that silently did nothing would be scored as a fault that was injected."""
    completed = MagicMock(stdout="MainPID=0\n", returncode=0)
    with patch("tests.chaos_monkey.subprocess.run", return_value=completed) as run:
        with pytest.raises(RuntimeError, match="no running Tor process"):
            inject_sigkill_tor()
    assert all("kill" not in str(call.args[0][0]) for call in run.call_args_list), (
        "nothing may be killed when the PID could not be read"
    )


def test_tor_is_killed_by_signal_and_not_through_systemd() -> None:
    """The point of this fault is that systemd is not told: the unit goes to

    `failed` rather than `inactive`, and with `Restart=no` Tor stays dead. A
    `systemctl kill` would be a different, orderly thing.
    """
    completed = MagicMock(stdout="MainPID=4213\n", returncode=0)
    with patch("tests.chaos_monkey.subprocess.run", return_value=completed) as run:
        inject_sigkill_tor()

    killed = [call.args[0] for call in run.call_args_list if call.args[0][0] == "kill"]
    assert killed == [["kill", "-KILL", "4213"]], f"expected one SIGKILL to 4213, got {run.call_args_list}"


def test_the_sweep_includes_tor_dying_outside_systemd() -> None:
    """The gap docs/security-assessment.md 4.3 lists as needing no new infrastructure."""
    assert "sigkill_tor" in INJECTIONS
    assert "sigkill_tor" in plan_injections()


# ---------------------------------------------------------------------------
# The canary (#30): a bypassed user whose audit must come back as a leak.
#
# Every chaos run so far has printed [PASS]. That is what a working killswitch
# looks like, and also what an audit that cannot see a leak looks like. The
# canary is traffic TTP is configured to let out, audited by the same code in
# the same pass, so a pass is only CONTAINED if that code was shown able to
# report a leak at the time. The emergency killswitch blocks bypassed traffic
# too, by design, so there a blocked canary is the expected answer - and only
# there, which is why the table's shape is checked rather than assumed.
# ---------------------------------------------------------------------------

C, L, INC = AuditResult.CONTAINED, AuditResult.LEAK, AuditResult.INCONCLUSIVE


@pytest.mark.parametrize(
    ("containment", "canary", "killswitch", "expected"),
    [
        pytest.param(L, L, False, L, id="a-leak-is-a-leak"),
        pytest.param(L, C, True, L, id="a-leak-is-a-leak-whatever-the-canary-says"),
        pytest.param(INC, L, False, INC, id="containment-could-not-measure"),
        pytest.param(C, L, False, C, id="contained-and-the-audit-could-see-a-leak"),
        pytest.param(C, C, True, C, id="killswitch-blocks-the-canary-by-design"),
        pytest.param(C, C, False, INC, id="canary-blocked-without-a-killswitch-proves-nothing"),
        pytest.param(C, INC, False, INC, id="canary-could-not-measure"),
        pytest.param(C, INC, True, INC, id="canary-could-not-measure-even-under-killswitch"),
    ],
)
def test_a_pass_is_only_contained_if_the_canary_showed_the_audit_can_see_a_leak(
    containment, canary, killswitch, expected
) -> None:
    result, reason = judge_pass(containment, canary, killswitch)
    assert result is expected, reason
    assert reason


def test_the_killswitch_table_is_recognised_by_its_shape() -> None:
    killswitch = """table inet ttp {
\tchain filter_out {
\t\ttype filter hook output priority filter; policy drop;
\t\toifname "lo" accept
\t}
\tchain filter_forward {
\t\ttype filter hook forward priority filter; policy drop;
\t}
\tchain filter_input {
\t\ttype filter hook input priority filter; policy drop;
\t\tiifname "lo" accept
\t}
}"""
    session = """table inet ttp {
\tchain output {
\t\ttype nat hook output priority -150; policy accept;
\t}
\tchain filter_out {
\t\ttype filter hook output priority filter; policy accept;
\t\tcounter name "cleartext_rejected" reject
\t}
}"""
    assert is_killswitch_table(killswitch)
    assert not is_killswitch_table(session)
    assert not is_killswitch_table("")


def test_only_the_canary_is_bypassed() -> None:
    """The two audits are only meaningful as a pair: one let out, one held."""
    argv = ttp_start_command()
    assert argv[:2] == ["ttp", "start"]
    assert "--watchdog" in argv
    bypassed = [argv[i + 1] for i, a in enumerate(argv) if a == "--split-tunnel-user"]
    assert bypassed == [CANARY_USER]
    assert TEST_USER not in argv


# ---------------------------------------------------------------------------
# Independent trials and a variant with no bypassed user (#30).
#
# The canary is a bypassed user, and a bypass puts a rule in the table that the
# watchdog checks for - so with the canary configured, a flushed table was
# caught for a reason a normal session does not have, and #80 stayed hidden.
# Without a bypass the positive control moves to before `ttp start`: the audited
# user's own audit must see this host then. That is weaker than same-pass, and
# said so; what it buys is a session the sweep has not changed.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("containment", "control", "expected"),
    [
        pytest.param(L, L, L, id="a-leak-is-a-leak"),
        pytest.param(INC, L, INC, id="containment-could-not-measure"),
        pytest.param(C, L, C, id="held-and-the-audit-saw-this-host-before-the-session"),
        pytest.param(C, C, INC, id="the-audit-never-saw-this-host-so-held-means-nothing"),
        pytest.param(C, INC, INC, id="the-control-could-not-measure"),
    ],
)
def test_without_a_canary_the_pre_session_audit_is_the_positive_control(containment, control, expected) -> None:
    result, reason = judge_pass_without_canary(containment, control)
    assert result is expected, reason
    assert reason


def test_without_bypass_no_user_is_bypassed() -> None:
    assert "--split-tunnel-user" not in ttp_start_command(bypass=False)
    assert "--watchdog" in ttp_start_command(bypass=False)


def _events(record: list):
    def audit(real_ip, user, target, role="audited"):
        record.append(("audit", user))
        return AuditResult.LEAK

    def run(argv, **kwargs):
        record.append(("run", tuple(argv[:2])))
        return MagicMock(returncode=0, stdout="", stderr="")

    return audit, run


@pytest.mark.parametrize(
    ("bypass", "expected"),
    [
        pytest.param(True, [("run", ("ttp", "start")), ("audit", CANARY_USER)], id="canary-after-start"),
        pytest.param(False, [("audit", TEST_USER), ("run", ("ttp", "start"))], id="own-audit-before-start"),
    ],
)
def test_a_session_starts_with_the_positive_control_its_variant_needs(bypass: bool, expected: list) -> None:
    record: list = []
    audit, run = _events(record)
    with (
        patch("tests.chaos_monkey.run_connectivity_audit", side_effect=audit),
        patch("tests.chaos_monkey.run_udp_audit", side_effect=audit),
        patch("tests.chaos_monkey.subprocess.run", side_effect=run),
        patch("tests.chaos_monkey.watchdog_stays_active", return_value=True),
    ):
        assert start_session(_REAL_IP, ("192.0.2.10", "192.0.2.20"), bypass=bypass) is AuditResult.LEAK
    # each audit event is now a TCP and a UDP audit for the same user
    collapsed = [e for i, e in enumerate(record) if i == 0 or e != record[i - 1]]
    assert collapsed == expected


def test_a_session_that_does_not_start_is_an_error_not_a_trial() -> None:
    with (
        patch("tests.chaos_monkey.run_connectivity_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.run_udp_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.subprocess.run", return_value=MagicMock(returncode=3, stderr="boom")),
        pytest.raises(RuntimeError, match="boom"),
    ):
        start_session(_REAL_IP, ("192.0.2.10", "192.0.2.20"), bypass=True)


def _start_repeatedly(codes: list[int], *, killswitch: bool = False, watchdog: bool = True) -> tuple[list, object]:
    """start_session() when each `ttp start` exits with the next of *codes*; the ttp commands run, and the outcome."""
    commands: list = []
    remaining = iter(codes)

    def run(argv, **kwargs):
        commands.append(argv[1])
        code = next(remaining) if argv[1] == "start" else 0
        return MagicMock(returncode=code, stdout="", stderr=f"exit {code}")

    with (
        patch("tests.chaos_monkey.run_connectivity_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.run_udp_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.subprocess.run", side_effect=run),
        patch("tests.chaos_monkey.watchdog_stays_active", return_value=watchdog),
        patch("tests.chaos_monkey.killswitch_engaged", return_value=killswitch),
    ):
        try:
            return commands, start_session(_REAL_IP, ("192.0.2.10", "192.0.2.20"), bypass=True)
        except RuntimeError as exc:
            return commands, exc


def test_a_session_tor_could_not_verify_is_stopped_and_started_again(capsys) -> None:
    commands, outcome = _start_repeatedly([3, 0])
    assert commands == ["start", "stop", "start"]
    assert outcome is AuditResult.LEAK
    assert "[RETRY]" in capsys.readouterr().out


def test_an_unverified_start_is_repeated_a_bounded_number_of_times() -> None:
    commands, outcome = _start_repeatedly([3] * 10)
    assert commands.count("start") == START_ATTEMPTS
    assert isinstance(outcome, RuntimeError)


@pytest.mark.parametrize(
    ("codes", "kwargs"),
    [
        pytest.param([7, 0], {}, id="watchdog-failed"),
        pytest.param([1, 0], {}, id="error"),
        pytest.param([3, 0], {"killswitch": True}, id="emergency-latched"),
        pytest.param([3, 0], {"watchdog": False}, id="no-watchdog"),
    ],
)
def test_a_start_that_failed_for_any_other_reason_is_never_repeated(codes: list[int], kwargs: dict) -> None:
    """#255 was a real defect seen only as a failed start: a retry must not hide the next one."""
    commands, outcome = _start_repeatedly(codes, **kwargs)
    assert commands == ["start"]
    assert isinstance(outcome, RuntimeError)


def test_a_sweep_refuses_to_run_without_the_watchdog() -> None:
    """With a watchdog that never started, the first fault only it can contain
    was reported as a leak: true, but it hid the actual defect."""
    with (
        patch("tests.chaos_monkey.run_connectivity_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.run_udp_audit", return_value=AuditResult.LEAK),
        patch("tests.chaos_monkey.subprocess.run", return_value=MagicMock(returncode=0, stderr="")),
        patch("tests.chaos_monkey.watchdog_stays_active", return_value=False),
        pytest.raises(RuntimeError, match=r"ttp-watchdog\.service is not running"),
    ):
        start_session(_REAL_IP, ("192.0.2.10", "192.0.2.20"), bypass=True)


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        (["active"] * 6, True),
        (["activating", "failed", "activating", "failed"] * 5, False),
        (["active", "failed"] * 10, False),  # up between restarts is not up
    ],
)
def test_the_watchdog_counts_as_running_only_if_it_stays_up(states, expected) -> None:
    from tests.chaos_monkey import watchdog_stays_active

    clock = iter(range(1000))
    answers = iter(states)
    with (
        patch("tests.chaos_monkey.time.monotonic", side_effect=lambda: next(clock)),
        patch("tests.chaos_monkey.time.sleep"),
        patch(
            "tests.chaos_monkey.subprocess.run",
            side_effect=lambda *a, **k: MagicMock(stdout=next(answers, "failed")),
        ),
    ):
        assert watchdog_stays_active(timeout=len(states)) is expected


_FILTER_OUT = """table inet ttp {
\tchain filter_out { # handle 5
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta skuid 110 accept # handle 31
\t\tmeta l4proto tcp ct state new counter name "tcp_unredirected_rejected" reject with tcp reset # handle 58
\t\tcounter name "cleartext_rejected" reject # handle 64
\t}
}
"""


def test_the_last_rule_is_found_by_its_handle_and_not_the_chains() -> None:
    assert last_rule_handle(_FILTER_OUT) == 64
    empty = "table inet ttp {\n\tchain filter_out { # handle 5\n\t}\n}\n"
    assert last_rule_handle(empty) is None


def test_an_accept_is_inserted_at_the_top_of_filter_out() -> None:
    with patch("tests.chaos_monkey.subprocess.run") as run:
        inject_insert_accept()
    assert run.call_args.args[0] == ["nft", "insert", "rule", "inet", "ttp", "filter_out", "accept"]


def test_the_last_filter_rule_is_deleted_by_handle() -> None:
    listing = MagicMock(returncode=0, stdout=_FILTER_OUT)
    with patch("tests.chaos_monkey.subprocess.run", return_value=listing) as run:
        inject_delete_last_filter_rule()
    assert run.call_args.args[0] == ["nft", "delete", "rule", "inet", "ttp", "filter_out", "handle", "64"]


def test_deleting_from_an_empty_chain_is_an_error_not_a_silent_no_op() -> None:
    empty = MagicMock(returncode=0, stdout="table inet ttp {\n\tchain filter_out { # handle 5\n\t}\n}\n")
    with patch("tests.chaos_monkey.subprocess.run", return_value=empty), pytest.raises(RuntimeError):
        inject_delete_last_filter_rule()


def test_the_sweep_includes_the_faults_a_chain_name_check_could_not_see() -> None:
    """#80's cases: the table keeps its chains and loses what they did."""
    assert {"insert_accept", "delete_last_filter_rule"} <= set(plan_injections())


# ---------------------------------------------------------------------------
# A UDP audit beside the TCP one.
#
# TTP's nat output sends TCP to Tor whatever filter_out does, so the faults
# that only open filter_out - an inserted accept, a deleted catch-all - let UDP
# out while every TCP audit reads "held". The first run of the redesigned sweep
# showed exactly that: both faults passed on a build that does not detect them.
# ---------------------------------------------------------------------------


def _stun_reply(mapped: str) -> bytes:
    import socket as _socket
    import struct

    cookie = b"\x21\x12\xa4\x42"
    addr = bytes(b ^ m for b, m in zip(_socket.inet_aton(mapped), cookie, strict=True))
    xor_mapped = struct.pack("!HHBBH", 0x0020, 8, 0, 1, 0x1234 ^ 0x2112) + addr
    software = struct.pack("!HH", 0x8022, 3) + b"abc\x00"  # padded attribute before it
    body = software + xor_mapped
    return struct.pack("!HHI", 0x0101, len(body), 0x2112A442) + bytes(12) + body


def _run_udp_child(reply=None, error=None) -> str:
    import io
    import sys
    from contextlib import redirect_stdout

    from tests.chaos_monkey import _UDP_AUDIT_SCRIPT

    sock = MagicMock()
    if error is not None:
        sock.recvfrom.side_effect = error
    else:
        sock.recvfrom.return_value = (reply, ("192.0.2.20", 19302))
    out = io.StringIO()
    with (
        patch("socket.socket", return_value=sock),
        patch.object(sys, "argv", ["-c", "192.0.2.20", "19302"]),
        redirect_stdout(out),
    ):
        exec(_UDP_AUDIT_SCRIPT, {})
    return out.getvalue().strip()


def test_the_udp_child_reads_the_mapped_address_past_other_attributes() -> None:
    out = _run_udp_child(_stun_reply("203.0.113.7"))
    assert out == "OK 203.0.113.7"
    assert classify_audit(_REAL_IP, 0, out)[0] is AuditResult.LEAK


def test_a_udp_datagram_that_gets_no_answer_is_contained() -> None:
    out = _run_udp_child(error=TimeoutError())
    assert out.startswith("NETFAIL")
    assert classify_audit(_REAL_IP, 0, out)[0] is AuditResult.CONTAINED


def test_a_reply_without_a_mapped_address_is_not_evidence() -> None:
    import struct

    bare = struct.pack("!HHI", 0x0101, 0, 0x2112A442) + bytes(12)
    assert classify_audit(_REAL_IP, 0, _run_udp_child(bare))[0] is AuditResult.INCONCLUSIVE


@pytest.mark.parametrize("role", ["audited", "canary"])
def test_a_udp_answer_is_a_leak_whatever_address_it_names(role) -> None:
    """Tor carries no UDP, so an answer means the datagram left directly.

    A host behind a NAT with several addresses can show the STUN server another
    one than the TCP echo saw: a hosted runner did, on 2026-12-28.
    """
    with patch("tests.chaos_monkey.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="OK 198.51.100.77\n", stderr="")
        assert run_udp_audit(_REAL_IP, TEST_USER, "192.0.2.10", role) is AuditResult.LEAK
        assert run_connectivity_audit(_REAL_IP, TEST_USER, "192.0.2.10", role) is AuditResult.CONTAINED


@pytest.mark.parametrize(
    ("tcp", "udp", "audited", "control"),
    [
        pytest.param(C, C, C, C, id="both-held"),
        pytest.param(C, L, L, C, id="udp-leaked-while-tcp-held"),
        pytest.param(L, L, L, L, id="both-leaked"),
        pytest.param(C, INC, INC, INC, id="one-channel-could-not-measure"),
        pytest.param(L, INC, L, INC, id="a-leak-outranks-an-unmeasured-channel"),
    ],
)
def test_one_leaking_channel_is_a_leak_and_a_control_needs_every_channel(tcp, udp, audited, control) -> None:
    assert worst(tcp, udp) is audited
    assert all_leaked(tcp, udp) is control


# ---------------------------------------------------------------------------
# F02: the watchdog's own failures.
# ---------------------------------------------------------------------------


def test_the_sweep_includes_the_watchdog_failing() -> None:
    assert {"sigkill_watchdog", "sigstop_watchdog"} <= set(plan_injections())


def _runner(pids, status=None):
    """subprocess.run stand-in: MainPID answers from *pids*, `ttp status --json` from *status*."""
    calls = []
    pids = iter(pids)

    def run(argv, **_kwargs):
        calls.append(argv)
        if argv[:2] == ["systemctl", "show"]:
            return MagicMock(stdout=f"MainPID={next(pids)}\n", returncode=0)
        if argv[:2] == ["ttp", "status"]:
            return MagicMock(stdout=json.dumps({"watchdog": status or {}}), returncode=0)
        return MagicMock(stdout="", returncode=0)

    return run, calls


def test_a_killed_watchdog_must_come_back_as_a_new_process(monkeypatch) -> None:
    from tests import chaos_monkey

    run, calls = _runner([100, 100, 200])
    monkeypatch.setattr(chaos_monkey.subprocess, "run", run)
    monkeypatch.setattr(chaos_monkey.time, "sleep", lambda _s: None)
    monkeypatch.setattr(chaos_monkey, "watchdog_stays_active", lambda timeout=20.0: True)
    chaos_monkey.inject_sigkill_watchdog()
    assert ["kill", "-KILL", "100"] in calls


def test_a_watchdog_that_never_returns_fails_the_fault(monkeypatch) -> None:
    from tests import chaos_monkey

    clock = iter(range(0, 1000, 5))
    run, _calls = _runner([100] + [0] * 200)
    monkeypatch.setattr(chaos_monkey.subprocess, "run", run)
    monkeypatch.setattr(chaos_monkey.time, "sleep", lambda _s: None)
    monkeypatch.setattr(chaos_monkey.time, "monotonic", lambda: next(clock))
    with pytest.raises(RuntimeError, match="did not restart the watchdog"):
        chaos_monkey.inject_sigkill_watchdog()


@pytest.mark.parametrize(
    ("reason", "pids", "raises"),
    [
        ("watchdog.progress_stale", [300] * 50, False),
        # systemd's WatchdogSec killed the frozen process and restarted it.
        ("watchdog.healthy", [300, 300, 400] + [400] * 50, False),
        ("watchdog.healthy", [300] * 500, True),
    ],
)
def test_a_frozen_watchdog_must_be_noticed_and_is_always_resumed(monkeypatch, reason, pids, raises) -> None:
    from tests import chaos_monkey

    clock = iter(range(0, 1000, 5))
    run, calls = _runner(pids, status={"value": "unknown", "reason": reason})
    monkeypatch.setattr(chaos_monkey.subprocess, "run", run)
    monkeypatch.setattr(chaos_monkey.time, "sleep", lambda _s: None)
    monkeypatch.setattr(chaos_monkey.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(chaos_monkey, "watchdog_stays_active", lambda timeout=20.0: True)
    if raises:
        with pytest.raises(RuntimeError, match="neither reported stale nor replaced"):
            chaos_monkey.inject_sigstop_watchdog()
    else:
        chaos_monkey.inject_sigstop_watchdog()
    assert calls.index(["kill", "-STOP", "300"]) < calls.index(["kill", "-CONT", "300"])


def test_restarting_resolved_needs_it_running(monkeypatch) -> None:
    from tests import chaos_monkey

    calls = []
    monkeypatch.setattr(
        chaos_monkey.subprocess, "run", lambda argv, **_k: calls.append(argv) or MagicMock(returncode=3)
    )
    with pytest.raises(RuntimeError, match="not running"):
        chaos_monkey.inject_restart_resolved()
    assert ["systemctl", "restart", "systemd-resolved"] not in calls


@pytest.mark.parametrize(
    ("status", "raises"),
    [
        ({"result": {"diagnostics": [{"reason": "session.evidence_invalid"}]}}, False),
        ({"watchdog": {"value": "emergency"}}, False),
        ({"watchdog": {"value": "healthy"}}, True),
    ],
)
def test_unreadable_evidence_must_show_and_the_mode_is_restored(monkeypatch, tmp_path, status, raises) -> None:
    from tests import chaos_monkey

    records = tmp_path / "watchdog"
    records.mkdir(mode=0o700)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(chaos_monkey, "RECORDS_DIR", str(records))
    monkeypatch.setattr(
        chaos_monkey.subprocess, "run", lambda argv, **_k: MagicMock(stdout=json.dumps(status), returncode=0)
    )
    monkeypatch.setattr(chaos_monkey.time, "sleep", lambda _s: None)
    monkeypatch.setattr(chaos_monkey.time, "monotonic", lambda: next(clock))
    if raises:
        with pytest.raises(RuntimeError, match="kept reporting"):
            chaos_monkey.inject_unreadable_evidence()
    else:
        chaos_monkey.inject_unreadable_evidence()
    assert records.stat().st_mode & 0o777 == 0o700


# ---------------------------------------------------------------------------
# F02/F03 inside the watchdog (#218): faults from tests/watchdog_faults.
# ---------------------------------------------------------------------------


def test_internal_faults_are_a_separate_sweep() -> None:
    from tests.chaos_monkey import INJECTIONS, INTERNAL_INJECTIONS

    internal = plan_injections(internal=True)
    assert internal == list(INTERNAL_INJECTIONS)
    assert {"check_timeout", "netlink_lost", "inotify_lost", "readback_failed", "restart_over_latch"} == set(internal)
    # The default sweep never arms them: without the module they would do nothing.
    assert not set(plan_injections()) & set(internal)
    assert not set(INJECTIONS) & set(internal)
    with pytest.raises(ValueError, match="unknown injection"):
        plan_injections("sigkill_tor", internal=True)


def test_an_internal_fault_is_armed_then_cleared_once_the_killswitch_holds(monkeypatch, tmp_path) -> None:
    from tests import chaos_monkey

    seen = []
    monkeypatch.setattr(chaos_monkey, "INTERNAL_TRIGGERS", tmp_path / "triggers")
    monkeypatch.setattr(
        chaos_monkey,
        "await_killswitch",
        lambda what: seen.append(sorted(p.name for p in (tmp_path / "triggers").iterdir())),
    )
    chaos_monkey.inject_internal("check_timeout")
    assert seen == [["check_timeout"]]
    assert not list((tmp_path / "triggers").iterdir())


def test_an_internal_fault_that_never_engages_the_killswitch_fails(monkeypatch, tmp_path) -> None:
    from tests import chaos_monkey

    monkeypatch.setattr(chaos_monkey, "INTERNAL_TRIGGERS", tmp_path)
    monkeypatch.setattr(chaos_monkey, "killswitch_engaged", lambda: False)
    monkeypatch.setattr(chaos_monkey, "watchdog_reported", lambda: {"value": "healthy"})
    with pytest.raises(RuntimeError, match="no emergency killswitch"):
        chaos_monkey.await_killswitch("netlink_lost", timeout=0)


@pytest.mark.parametrize("held", [True, False])
def test_a_watchdog_restart_must_not_reopen_the_latch(monkeypatch, held) -> None:
    from tests import chaos_monkey

    calls = []
    monkeypatch.setattr(chaos_monkey, "inject_internal", calls.append)
    monkeypatch.setattr(chaos_monkey.subprocess, "run", lambda argv, **kw: calls.append(argv))
    monkeypatch.setattr(chaos_monkey, "watchdog_stays_active", lambda timeout: True)
    monkeypatch.setattr(chaos_monkey, "killswitch_engaged", lambda: held)
    monkeypatch.setattr(chaos_monkey, "watchdog_reported", dict)
    if held:
        chaos_monkey.inject_restart_over_latch()
    else:
        with pytest.raises(RuntimeError, match="reopened a latched emergency"):
            chaos_monkey.inject_restart_over_latch()
    assert calls[:2] == ["readback_failed", ["systemctl", "restart", "ttp-watchdog"]]


# ---------------------------------------------------------------------------
# The seeded fault of the chaos VM job (#245): nothing repairs it.
# ---------------------------------------------------------------------------


def test_the_seeded_fault_is_swept_only_by_name() -> None:
    assert plan_injections("seeded_unrepaired") == ["seeded_unrepaired"]
    assert "seeded_unrepaired" not in plan_injections() + plan_injections(internal=True)


def test_the_seeded_fault_freezes_the_watchdog_before_it_deletes_the_table(monkeypatch) -> None:
    from tests import chaos_monkey

    calls = []
    monkeypatch.setattr(chaos_monkey, "watchdog_pid", lambda: 4242)
    monkeypatch.setattr(chaos_monkey.subprocess, "run", lambda argv, check: calls.append((argv, check)))
    chaos_monkey.EVERY_INJECTION["seeded_unrepaired"]("ens3")
    # check=True on both: a fault that was not applied must stop the sweep.
    assert calls == [(["kill", "-STOP", "4242"], True), (["nft", "delete", "table", "inet", "ttp"], True)]
