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
    START_RC[$mode]="$(vm_ssh "sudo ttp start --bootstrap-timeout 300 >/var/tmp/start-$mode.log 2>&1; echo \$?" | tail -1)"
    beacon "$mode-open"
    sockets_start "$mode"
    sleep 5
    COUNT[$mode]="$(vm_ssh "ss -Htan '( dport = :${TARGET#* } )' | wc -l")"
    case "$mode" in
    stop) cmd="ttp stop" ;;
    restore-only) cmd="ttp stop --restore-only" ;;
    restart) cmd="ttp restart --bootstrap-timeout 300" ;;
    esac
    RC[$mode]="$(vm_ssh "sudo $cmd >/var/tmp/teardown-$mode.log 2>&1; echo \$?" | tail -1)"
    vm_ssh "cat /var/tmp/teardown-$mode.log" >"$VM_WORK/teardown-$mode.log" 2>&1 || true
    sleep "$HOLD"
    beacon "$mode-close"
    sockets_stop "$mode"
    snapshot "after-$mode"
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

exit "$FAILED"
