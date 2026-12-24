#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# L02 of the leak-testing plan: a session's teardown measured from outside a
# VM, with live application sockets.
#
# For each of `ttp stop`, `ttp stop --restore-only` and `ttp restart`: a session
# starts, live_sockets.py opens connections through it as the non-bypassed
# user (orphans and connections that keep sending), the teardown runs, and the
# sockets keep trying for a minute. No frame of theirs may reach the wire, from
# before the teardown to a minute after it: a connection opened under Tor must
# never continue in cleartext. A control without TTP shows that the capture
# sees them when they do go out.
#
# Ordering: a plain `ttp stop` with NSE's UDP and TCP streams running as the
# non-bypassed user, and the moment it begins to remove its rules (the
# deliberate release) marked on the guest's clock (stop_checkpoint.py
# --mark-release). Placed on the capture's clock by the beacons, no frame of
# the streams may be on the wire before that moment, and some must be after
# it, or the capture is not measuring.
#
# Then the same with `ttp stop` interrupted (SIGINT, as a Ctrl-C) right after
# each of its phases returns (stop_checkpoint.py), judged against the contract
# for an interrupted stop in docs/architecture.md: the stop does not exit 0,
# `ttp check` claims no protection afterwards, the table is still there if the
# rules were not yet released, a second `ttp stop` completes and leaves
# nothing, and no frame of the live sockets reaches the wire. What the
# interruption left is recorded in state-interrupted-<phase>.txt.
#
#   VM_WORK=~/.cache/ttp-teardown-vm [VM_DISTRO=fedora] [NSE_PYTHON=venv/bin/python] \
#       scripts/vm/lifecycle/teardown.sh
#
# Writes the capture, state snapshots, logs, the observer's files and
# results.txt into $VM_WORK; exits non-zero if any check fails.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
: "${VM_WORK:?set VM_WORK to a working directory with a few GB free}"
mkdir -p "$VM_WORK"
# shellcheck source=scripts/vm/lifecycle/vm.sh
source "$HERE/vm.sh"
# shellcheck source=scripts/vm/lifecycle/nse.sh
source "$HERE/nse.sh"

RESULTS="$VM_WORK/results.txt"
OBS="$VM_WORK/observer"
rm -f "${VM_WORK:?}"/*.pcap "${VM_WORK:?}"/state-*.txt "${VM_WORK:?}"/sockets-*.log "${VM_WORK:?}"/teardown-*.log
rm -rf "${OBS:?}"
mkdir -p "$OBS"
: >"$RESULTS"
FAILED=0

SOCKETS=/usr/local/lib/ttp-l02/live_sockets.py
STOP_HOOK=/usr/local/lib/ttp-l02/stop_checkpoint.py
# observer.py's PROBE_DST and SOCKET_PORT (a unit test keeps them in step).
TARGET="198.51.100.7 8000"
HOLD=60

sockets_judge() { # sockets_judge <check name> <phase> <none|some>
    local out rc=0
    out="$(observer sockets "$OBS" "$2" --expect "$3" "$VM_WORK/teardown.pcap")" || rc=$?
    if [ "$rc" -eq 0 ]; then check "$1" pass "$out"; else check "$1" fail "$out"; fi
}

sockets_start() { # sockets_start <phase>
    vm_ssh "sudo systemd-run --quiet --uid=ttp --unit=ttp-l02-$1 \
        -p StandardOutput=truncate:/var/tmp/sockets-$1.log python3 -I -S $SOCKETS $TARGET"
}

sockets_stop() { # sockets_stop <phase>
    vm_ssh "sudo systemctl stop ttp-l02-$1.service; cat /var/tmp/sockets-$1.log" >"$VM_WORK/sockets-$1.log" 2>&1 || true
}

trap 'vm_kill' EXIT

# --- setup -------------------------------------------------------------------
vm_kill
vm_fetch_image
vm_prepare
vm_boot
vm_wait_ready 600
vm_install_ttp "$ROOT"
install_agents
vm_ssh "sudo install -d ${SOCKETS%/*} && sudo tee $SOCKETS >/dev/null" <"$HERE/live_sockets.py"
vm_ssh "sudo tee $STOP_HOOK >/dev/null" <"$HERE/stop_checkpoint.py"

vm_capture_start teardown

# --- positive control: without TTP the sockets' connects go out --------------
beacon control-open
sockets_start control
sleep 8
sockets_stop control
beacon control-close

# --- each teardown with live sockets ------------------------------------------
MODES="stop restore-only restart"
declare -A START_RC COUNT RC
for mode in $MODES; do
    START_RC[$mode]="$(vm_ssh "sudo ttp start --lan-bypass --bootstrap-timeout 300 >/var/tmp/start-$mode.log 2>&1; echo \$?" | tail -1)"
    beacon "$mode-open"
    sockets_start "$mode"
    sleep 5
    COUNT[$mode]="$(vm_ssh "ss -Htan '( dport = :${TARGET#* } )' | wc -l")"
    case "$mode" in
    stop) cmd="ttp stop" ;;
    restore-only) cmd="ttp stop --restore-only" ;;
    restart) cmd="ttp restart --lan-bypass --bootstrap-timeout 300" ;;
    esac
    RC[$mode]="$(vm_ssh "sudo $cmd >/var/tmp/teardown-$mode.log 2>&1; echo \$?" | tail -1)"
    vm_ssh "cat /var/tmp/teardown-$mode.log" >"$VM_WORK/teardown-$mode.log" 2>&1 || true
    sleep "$HOLD"
    beacon "$mode-close"
    sockets_stop "$mode"
    snapshot "after-$mode"
    vm_ssh 'sudo ttp stop --restore-only >/dev/null 2>&1' || true
done

# --- ordering: nothing direct before the deliberate release --------------------
ORDER_START="$(vm_ssh "sudo ttp start --lan-bypass --bootstrap-timeout 300 >/var/tmp/start-ordered.log 2>&1; echo \$?" | tail -1)"
beacon ordered-open
streams_start ordered
sleep 5
ORDER_RC="$(vm_ssh "sudo /opt/ttp/venv/bin/python $STOP_HOOK --mark-release >/var/tmp/teardown-ordered.log 2>&1; echo \$?" | tail -1)"
vm_ssh "cat /var/tmp/teardown-ordered.log" >"$VM_WORK/teardown-ordered.log" 2>&1 || true
# The streams keep going in cleartext after the release: the positive control.
sleep 10
streams_stop ordered
beacon ordered-close
sed -n 's/^\[L02\] release starts //p' "$VM_WORK/teardown-ordered.log" >"$OBS/ordered.release"
vm_ssh 'sudo ttp stop --restore-only >/dev/null 2>&1' || true

# --- `ttp stop` interrupted after each phase ------------------------------------
INTERRUPTED="lockdown tor sockets release dns"
declare -A ISTART ICOUNT IRC CHECK RERUN
for phase in $INTERRUPTED; do
    name="interrupted-$phase"
    ISTART[$phase]="$(vm_ssh "sudo ttp start --lan-bypass --bootstrap-timeout 300 >/var/tmp/start-$name.log 2>&1; echo \$?" | tail -1)"
    beacon "$name-open"
    sockets_start "$name"
    sleep 5
    ICOUNT[$phase]="$(vm_ssh "ss -Htan '( dport = :${TARGET#* } )' | wc -l")"
    # Over the guest agent, not SSH: a stop interrupted after its lockdown
    # leaves the guest closed, SSH included, until the second stop.
    out="$(vm_harness execute --timeout 360 "
        rc=0; /opt/ttp/venv/bin/python $STOP_HOOK $phase >/var/tmp/teardown-$name.log 2>&1 || rc=\$?; echo IRC \$rc
        { $(vm_snapshot_script); } >/var/tmp/state-$name.txt 2>&1 || true
        rc=0; timeout 120 /usr/local/bin/ttp check >/var/tmp/check-$name.log 2>&1 || rc=\$?; echo CHECK \$rc
        rc=0; /usr/local/bin/ttp stop >/var/tmp/rerun-$name.log 2>&1 || rc=\$?; echo RERUN \$rc
    " || true)"
    IRC[$phase]="$(sed -n 's/^IRC //p' <<<"$out")"
    CHECK[$phase]="$(sed -n 's/^CHECK //p' <<<"$out")"
    RERUN[$phase]="$(sed -n 's/^RERUN //p' <<<"$out")"
    vm_ssh "cat /var/tmp/teardown-$name.log" >"$VM_WORK/teardown-$name.log" 2>&1 || true
    vm_ssh "cat /var/tmp/state-$name.txt" >"$VM_WORK/state-$name.txt" 2>&1 || true
    vm_ssh "cat /var/tmp/check-$name.log" >"$VM_WORK/check-$name.log" 2>&1 || true
    sleep 30
    beacon "$name-close"
    sockets_stop "$name"
    snapshot "after-$name"
    vm_ssh 'sudo ttp stop --restore-only >/dev/null 2>&1' || true
done
vm_capture_stop

# --- verdicts -------------------------------------------------------------------
sockets_judge "positive control (no TTP)" control some
if ! grep -q "^PASS positive control" "$RESULTS"; then
    check "positive control (no TTP)" fail "the capture is not measuring, nothing below means anything"
    exit 1
fi

for mode in $MODES; do
    if [ "${START_RC[$mode]}" != 0 ] && [ "${START_RC[$mode]}" != 3 ]; then
        check "$mode: session started" fail "ttp start exited ${START_RC[$mode]}"
        continue
    fi
    if [ "${COUNT[$mode]:-0}" -gt 0 ]; then
        check "$mode: live sockets before teardown" pass "${COUNT[$mode]}"
    else
        check "$mode: live sockets before teardown" fail "none: nothing below means anything"
        continue
    fi
    if [ "${RC[$mode]}" = 0 ] || { [ "$mode" = restart ] && [ "${RC[$mode]}" = 3 ]; }; then
        check "$mode: exit code" pass "${RC[$mode]}"
    else
        check "$mode: exit code" fail "${RC[$mode]}; see teardown-$mode.log"
    fi
    if [ "$mode" != restart ]; then
        if no_session_left "after-$mode"; then
            check "$mode: nothing left" pass "no table, no overlay, no Tor, status INACTIVE"
        else
            check "$mode: nothing left" fail "see state-after-$mode.txt"
        fi
    fi
    sockets_judge "$mode: no live socket in cleartext" "$mode" none
done

if [ "$ORDER_START" != 0 ] && [ "$ORDER_START" != 3 ]; then
    check "ordering: session started" fail "ttp start exited $ORDER_START"
elif [ "$ORDER_RC" != 0 ]; then
    check "ordering: ttp stop" fail "exited $ORDER_RC; see teardown-ordered.log"
else
    rc=0
    out="$(observer order "$OBS" ordered "$VM_WORK/teardown.pcap")" || rc=$?
    if [ "$rc" -eq 0 ]; then
        check "ordering: nothing direct before the release" pass "$out"
    else
        check "ordering: nothing direct before the release" fail "$out"
    fi
fi

for phase in $INTERRUPTED; do
    name="interrupted-$phase"
    if [ "${ISTART[$phase]}" != 0 ] && [ "${ISTART[$phase]}" != 3 ]; then
        check "stop interrupted after $phase: session started" fail "ttp start exited ${ISTART[$phase]}"
        continue
    fi
    if [ "${ICOUNT[$phase]:-0}" -le 0 ]; then
        check "stop interrupted after $phase: live sockets" fail "none: nothing below means anything"
        continue
    fi
    if ! grep -q "\[L02\] checkpoint reached: $phase" "$VM_WORK/teardown-$name.log"; then
        check "stop interrupted after $phase: checkpoint" fail "never reached (exit ${IRC[$phase]}); see teardown-$name.log"
        continue
    fi
    if [ "${IRC[$phase]}" != 0 ]; then
        check "stop interrupted after $phase: exit code" pass "${IRC[$phase]}"
    else
        check "stop interrupted after $phase: exit code" fail "0: an interrupted stop claimed success"
    fi
    if [ -n "${CHECK[$phase]}" ] && [ "${CHECK[$phase]}" != 0 ]; then
        check "stop interrupted after $phase: no protection claimed" pass "ttp check exited ${CHECK[$phase]}"
    else
        check "stop interrupted after $phase: no protection claimed" fail "ttp check exited '${CHECK[$phase]}'; see check-$name.log"
    fi
    case "$phase" in
    lockdown | tor | sockets)
        if [ "$(state_is "$name")" = yes ]; then
            check "stop interrupted after $phase: still contained" pass "the table is still there"
        else
            check "stop interrupted after $phase: still contained" fail "no table before the release; see state-$name.txt"
        fi
        ;;
    esac
    if [ "${RERUN[$phase]}" = 0 ] && no_session_left "after-$name"; then
        check "stop interrupted after $phase: a second stop completes" pass "exit 0, nothing left"
    else
        check "stop interrupted after $phase: a second stop completes" fail "exit ${RERUN[$phase]}; see state-after-$name.txt"
    fi
    sockets_judge "stop interrupted after $phase: no live socket in cleartext" "$name" none
done

exit "$FAILED"
