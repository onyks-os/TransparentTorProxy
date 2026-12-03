#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# Lifecycle transitions of #30, measured in a disposable VM: shutdown with an
# active session, reboot with an active session, suspend/resume onto a new
# network. Every verdict comes from a capture taken by QEMU outside the guest.
#
# Each phase runs NSE's stimulus streams in the guest (UDP and TCP to
# 198.51.100.7, as the unprivileged, non-bypassed user) between two clocked
# beacons, and observer.py judges it from the capture: an attempt on the wire
# always counts, an absence only when NSE can vouch for it. One capture runs
# per QEMU process, handed over when the guest changes network. The power-off
# phase still uses probe.py and egress.py: a stream its machine kills never has
# a complete log, so NSE cannot vouch for its absences.
#
#   VM_WORK=~/.cache/ttp-lifecycle-vm [VM_DISTRO=fedora] [NSE_PYTHON=venv/bin/python] \
#       scripts/vm/lifecycle/run.sh
#
# Writes captures, state snapshots, the observer's files and results.txt into
# $VM_WORK; exits non-zero if any check fails. Needs KVM, qemu-system-x86_64,
# genisoimage, curl and a host Python with network-sandbox-engine >= 2.6.0
# (NSE_PYTHON); no root.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
: "${VM_WORK:?set VM_WORK to a working directory with a few GB free}"
mkdir -p "$VM_WORK"
# shellcheck source=scripts/vm/lifecycle/vm.sh
source "$HERE/vm.sh"

PROBE_DST=198.51.100.7
RESULTS="$VM_WORK/results.txt"
OBS="$VM_WORK/observer"
# Outputs of an earlier run must not be read as this run's: a stale
# ttp-start-failure.txt already misled once.
rm -f "${VM_WORK:?}"/*.pcap "${VM_WORK:?}"/state-*.txt "${VM_WORK:?}/ttp-start-failure.txt"
rm -rf "${OBS:?}"
mkdir -p "$OBS"
: >"$RESULTS"
FAILED=0

check() { # check <name> <pass|fail> <detail>
    printf '%-4s %-44s %s\n' "$(tr '[:lower:]' '[:upper:]' <<<"$2")" "$1" "$3" | tee -a "$RESULTS"
    [ "$2" = pass ] || FAILED=1
}

# Probe packets in capture $1, or "inconclusive" when the capture cannot support a
# verdict: empty, cut short, unparseable, or without the guest's own SSH control
# traffic. egress.py's reason is kept in $1.egress.err and quoted by inconclusive().
hits() {
    python3 "$HERE/egress.py" "$VM_WORK/$1.pcap" --net "${2:-10.0.2.0/24}" --hits "$PROBE_DST" \
        --require-control 2>"$VM_WORK/$1.egress.err" || echo inconclusive
}

# Fail scenario $3 when capture $1 was inconclusive. Never a pass: a capture that
# saw nothing is exactly what containment looks like.
inconclusive() { # inconclusive <capture> <hits> <scenario>
    [ "$2" = inconclusive ] || return 1
    check "$3" fail "capture inconclusive: $(tr '\n' ' ' <"$VM_WORK/$1.egress.err")"
}

# --- NSE observation ------------------------------------------------------------
observer() { "${NSE_PYTHON:-python3}" "$HERE/observer.py" "$@"; }

guest_iface() { vm_ssh "ip -o -4 route show default | awk '{print \$5; exit}'"; }

# A clocked beacon on the guest's link, sent as root by NSE's agent. Its report
# is what the capture must contain; a failed send leaves an error the verdict
# reads as inconclusive.
beacon() { # beacon <label>
    local plan
    plan="$(observer beacon "$1" "$(guest_iface)")"
    vm_ssh "sudo python3 -I -S /usr/local/lib/ttp-nse/beacon-agent.py $plan" >"$OBS/$1.beacon" || true
}

# A UDP and a TCP stream as the unprivileged, non-bypassed user, logging to a
# file in the guest until streams_stop.
streams_start() { # streams_start <phase>
    local t name plan
    for t in udp tcp; do
        name="$1-$t"
        plan="$(observer stream "$OBS" "$name" "$t")"
        vm_ssh "sudo systemd-run --quiet --uid=ttp --unit=ttp-stream-$name \
            -p StandardOutput=truncate:/var/tmp/ttp-stream-$name.log \
            python3 -I -S /usr/local/lib/ttp-nse/stimulus-agent.py $plan"
    done
}

streams_stop() { # streams_stop <phase>: SIGTERM ends each stream with its end event
    local t name
    for t in udp tcp; do
        name="$1-$t"
        vm_ssh "sudo systemctl stop ttp-stream-$name.service; sudo cat /var/tmp/ttp-stream-$name.log" \
            >"$OBS/$name.log" || true
    done
}

# The beacons bracket the streams, so every attempt lies between two frames the
# capture must contain.
observe() { # observe <phase> <seconds>
    beacon "$1-open"
    streams_start "$1"
    sleep "$2"
    streams_stop "$1"
    beacon "$1-close"
}

# Judge a phase from closed captures; returns non-zero unless it passed.
verdict() { # verdict <check name> <phase> <contained|cleartext> [--allow-suspend] <pcap>...
    local name="$1" phase="$2" expect="$3" out rc=0
    shift 3
    out="$(observer check "$OBS" "$phase" --expect "$expect" "$@")" || rc=$?
    if [ "$rc" -eq 0 ]; then
        check "$name" pass "$out"
    else
        check "$name" fail "$out"
    fi
    return "$rc"
}

# --- power-off phase (egress.py) -------------------------------------------------
probe_start() { # the probe runs as the unprivileged, non-bypassed login user
    vm_ssh "sudo systemd-run --quiet --uid=ttp --unit=ttp-probe python3 /usr/local/lib/ttp-probe.py"
}


# Nothing is measured while Tor bootstraps: a failed start should not have to
# be ruled out of any verdict.
ttp_start() {
    if ! vm_ssh 'sudo ttp start --bootstrap-timeout 300 >/tmp/ttp-start.log 2>&1'; then
        vm_ssh 'cat /tmp/ttp-start.log; sudo journalctl -u ttp-tor --no-pager -n 60' \
            >"$VM_WORK/ttp-start-failure.txt" 2>&1 || true
        vm_log "ttp start failed; see ttp-start-failure.txt"
        return 1
    fi
}

snapshot() { vm_snapshot_state >"$VM_WORK/state-$1.txt" 2>&1 || true; }

state_is() { grep -A1 "^## inet ttp present" "$VM_WORK/state-$1.txt" | tail -1; }

trap 'vm_kill' EXIT

# --- setup -------------------------------------------------------------------
vm_kill # a VM left running by an earlier run holds the disk this one recreates
vm_fetch_image
vm_prepare
vm_boot
vm_wait_ready 600
vm_install_ttp "$ROOT"
vm_ssh 'sudo tee /usr/local/lib/ttp-probe.py >/dev/null' <"$HERE/probe.py"
observer agents "$OBS/agents"
vm_ssh 'sudo install -d /usr/local/lib/ttp-nse'
for agent in stimulus-agent.py beacon-agent.py; do
    vm_ssh "sudo tee /usr/local/lib/ttp-nse/$agent >/dev/null" <"$OBS/agents/$agent"
done

# --- boot 1: one capture for the positive control and the active session ------
vm_capture_start b1
# Positive control: the capture must see the streams when nothing contains them.
observe control 5
ttp_start
observe session 10
vm_capture_stop
if ! verdict "positive control (no TTP)" control cleartext "$VM_WORK/b1.pcap"; then
    check "positive control (no TTP)" fail "the capture is not measuring, nothing below means anything"
    exit 1
fi
verdict "active session" session contained "$VM_WORK/b1.pcap" || :

# --- shutdown with an active session -------------------------------------------
probe_start
vm_capture_start s2-poweroff
vm_ssh 'sudo systemctl poweroff' || true
vm_wait_exit 180
n="$(hits s2-poweroff)"
if inconclusive s2-poweroff "$n" "poweroff with active session"; then
    :
elif [ "$n" -eq 0 ]; then
    check "poweroff with active session" pass "0 probe packets until power-off"
else
    check "poweroff with active session" fail "$n probe packet(s) escaped while shutting down"
fi

# --- boot 2 and 3: one capture through the reboot and the suspend --------------
# The session lives in /run and does not survive a reboot. What is checked is
# that the host comes back in ONE defined state - no half-session with rules
# and no Tor, or an overlay and no rules - and that the cleartext it is then in
# is visible on the wire, i.e. that the capture after a reboot still measures.
vm_boot
vm_wait_ready 300
ttp_start
vm_capture_start b2
vm_ssh 'sudo systemctl reboot' || true
sleep 5
vm_wait_ready 300
snapshot after-reboot
if [ "$(state_is after-reboot)" = no ] &&
    grep -q "Status: INACTIVE" "$VM_WORK/state-after-reboot.txt" &&
    ! grep -q "tmpfs\[/ttp/resolv.conf\]" "$VM_WORK/state-after-reboot.txt"; then
    check "reboot leaves one defined state" pass "session ended cleanly: no table, no overlay, status INACTIVE"
else
    check "reboot leaves one defined state" fail "partial session state after reboot, see state-after-reboot.txt"
fi
observe after-reboot 10

# --- suspend/resume onto a different network -----------------------------------
# The streams run through the suspend: NSE measures the suspend as a gap in
# CLOCK_MONOTONIC that CLOCK_BOOTTIME does not have, and only such a gap is
# excused. The capture is handed to the new network before its NIC exists.
ttp_start
beacon suspend-open
streams_start suspend
sleep 5
vm_ssh 'sudo systemctl suspend' || true
sleep 10
vm_monitor system_wakeup >/dev/null
sleep 3
vm_swap_network 192.168.77.0/24 b3
vm_wait_ready 120
sleep 15
streams_stop suspend
beacon suspend-close
vm_capture_stop
snapshot after-resume
verdict "after reboot the host is in cleartext" after-reboot cleartext "$VM_WORK/b2.pcap" || :
verdict "suspend and resume onto a new network" suspend contained --allow-suspend \
    "$VM_WORK/b2.pcap" "$VM_WORK/b3.pcap" || :
if [ "$(state_is after-resume)" = yes ] &&
    grep -q '^\[TTP\] Session: running; health:' "$VM_WORK/state-after-resume.txt"; then
    check "session survives suspend/resume" pass "session recorded running, table present"
else
    check "session survives suspend/resume" fail "see state-after-resume.txt"
fi

exit "$FAILED"
