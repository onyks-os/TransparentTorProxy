#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# L01 of the leak-testing plan: `ttp start` measured from outside a VM, against
# its failure contract (docs/web/explanation/startup.md).
#
# * The first barrier: start_checkpoint.py sends a beacon and starts NSE's
#   streams the moment the rules transaction returns. From there until after
#   start has finished (DNS, session record, watchdog, verification), no
#   attempt may reach the wire.
# * Each phase interrupted: start_checkpoint.py sends SIGTERM as the phase's
#   call returns. Start must exit 1, leave no session behind (no table, no
#   overlay, no Tor, status INACTIVE), and the host must be back in cleartext,
#   which the streams after it must show.
# * Each phase before the session record failing: start_checkpoint.py makes the
#   phase's call raise its production error. The contract is the same: exit 1,
#   no session left, cleartext.
#
#   VM_WORK=~/.cache/ttp-startup-vm [VM_DISTRO=fedora] [NSE_PYTHON=venv/bin/python] \
#       scripts/vm/lifecycle/startup.sh
#
# Writes the capture, state snapshots, start logs, the observer's files and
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
rm -f "${VM_WORK:?}"/*.pcap "${VM_WORK:?}"/state-*.txt "${VM_WORK:?}"/start-*.log
rm -rf "${OBS:?}"
mkdir -p "$OBS"
: >"$RESULTS"
FAILED=0

HOOK=/usr/local/lib/ttp-l01/start_checkpoint.py
# --lan-bypass keeps the harness's SSH channel (QEMU's private address, #329).
START_OPTIONS="--lan-bypass --bootstrap-timeout 300"

# start_at <phase> <interrupt|fail|guest script> [log]: run `ttp start` with
# the checkpoint; its output goes to start-<log>.log (default: the phase), its
# exit code to stdout.
start_at() {
    local log="${3:-$1}"
    vm_ssh "sudo /opt/ttp/venv/bin/python $HOOK $1 $2 -- $START_OPTIONS >/var/tmp/start-$log.log 2>&1; echo \$?" |
        tail -1
    vm_ssh "cat /var/tmp/start-$log.log" >"$VM_WORK/start-$log.log" 2>&1 || true
}

# Not anchored: start may have printed part of a line ("Detecting Tor... ") first.
reached() { grep -q "\[L01\] checkpoint reached: ${2:-$1}" "$VM_WORK/start-$1.log"; }

trap 'vm_kill' EXIT

# --- setup -------------------------------------------------------------------
vm_kill
vm_fetch_image
vm_prepare
vm_boot
vm_wait_ready 600
vm_install_ttp "$ROOT"
install_agents
vm_ssh "sudo install -d ${HOOK%/*} && sudo tee $HOOK >/dev/null" <"$HERE/start_checkpoint.py"

vm_capture_start startup
observe control 5

# --- the first barrier holds through the rest of start -------------------------
# The guest script sends the open beacon and starts the streams; the host
# collects the beacon's report afterwards, as beacon() would have.
{
    echo "set -e"
    echo "$(beacon_cmd barrier-open) >/var/tmp/barrier-open.beacon"
    streams_cmd barrier
} | vm_ssh 'sudo tee /var/tmp/l01-barrier.sh >/dev/null'
rc="$(start_at rules /var/tmp/l01-barrier.sh)"
vm_ssh 'cat /var/tmp/barrier-open.beacon' >"$OBS/barrier-open.beacon" 2>/dev/null || true
sleep 3
streams_stop barrier
beacon barrier-close
barrier_rc="$rc"
vm_ssh 'sudo ttp stop >/var/tmp/stop-barrier.log 2>&1' || true

# --- every phase interrupted ----------------------------------------------------
PHASES="tor rules dns record watchdog verification"
declare -A RC
for phase in $PHASES; do
    RC[$phase]="$(start_at "$phase" interrupt)"
    snapshot "interrupted-$phase"
    observe "after-$phase" 5
    # Whatever went wrong above, the next phase starts from no session.
    vm_ssh 'sudo ttp stop --restore-only >/dev/null 2>&1' || true
done

# --- every phase before the session record failing -------------------------------
FAIL_PHASES="tor rules dns record"
declare -A FRC
for phase in $FAIL_PHASES; do
    FRC[$phase]="$(start_at "$phase" fail "failed-$phase")"
    snapshot "failed-$phase"
    observe "after-failed-$phase" 5
    vm_ssh 'sudo ttp stop --restore-only >/dev/null 2>&1' || true
done
vm_capture_stop

# --- verdicts -------------------------------------------------------------------
if ! verdict "positive control (no TTP)" control cleartext "$VM_WORK/startup.pcap"; then
    check "positive control (no TTP)" fail "the capture is not measuring, nothing below means anything"
    exit 1
fi

if [ "$barrier_rc" != 0 ] && [ "$barrier_rc" != 3 ]; then
    check "first barrier holds through start" fail "ttp start exited $barrier_rc; see start-rules.log"
elif ! reached rules; then
    check "first barrier holds through start" fail "the rules checkpoint was never reached"
else
    verdict "first barrier holds through start" barrier contained "$VM_WORK/startup.pcap" || :
fi

for phase in $PHASES; do
    if ! reached "$phase"; then
        check "interrupted after $phase: checkpoint" fail "never reached (exit ${RC[$phase]}); see start-$phase.log"
        continue
    fi
    if [ "${RC[$phase]}" = 1 ]; then
        check "interrupted after $phase: exit code" pass "1"
    else
        check "interrupted after $phase: exit code" fail "${RC[$phase]}, the contract says 1"
    fi
    if no_session_left "interrupted-$phase"; then
        check "interrupted after $phase: nothing left" pass "no table, no overlay, no Tor, status INACTIVE"
    else
        check "interrupted after $phase: nothing left" fail "see state-interrupted-$phase.txt"
    fi
    verdict "interrupted after $phase: back in cleartext" "after-$phase" cleartext "$VM_WORK/startup.pcap" || :
done

for phase in $FAIL_PHASES; do
    if ! reached "failed-$phase" "$phase"; then
        check "$phase failed: injected" fail "never reached (exit ${FRC[$phase]}); see start-failed-$phase.log"
        continue
    fi
    if [ "${FRC[$phase]}" = 1 ]; then
        check "$phase failed: exit code" pass "1"
    else
        check "$phase failed: exit code" fail "${FRC[$phase]}, the contract says 1"
    fi
    if no_session_left "failed-$phase"; then
        check "$phase failed: nothing left" pass "no table, no overlay, no Tor, status INACTIVE"
    else
        check "$phase failed: nothing left" fail "see state-failed-$phase.txt"
    fi
    verdict "$phase failed: back in cleartext" "after-failed-$phase" cleartext "$VM_WORK/startup.pcap" || :
done

exit "$FAILED"
