# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# Helpers shared by the lifecycle VM scripts (run.sh, teardown.sh): results,
# and NSE's beacons, stimulus streams and verdicts, judged by observer.py.
# Sourced after vm.sh; needs HERE, VM_WORK, OBS and RESULTS; check sets FAILED=1.
# shellcheck shell=bash

check() { # check <name> <pass|fail> <detail>
    printf '%-4s %-44s %s\n' "$(tr '[:lower:]' '[:upper:]' <<<"$2")" "$1" "$3" | tee -a "$RESULTS"
    # shellcheck disable=SC2034 # read by the sourcing script
    [ "$2" = pass ] || FAILED=1
}

# --- NSE observation ------------------------------------------------------------
observer() { "${NSE_PYTHON:-python3}" "$HERE/observer.py" "$@"; }

guest_iface() { vm_ssh "ip -o -4 route show default | awk '{print \$5; exit}'"; }

# A clocked beacon on the guest's link, sent as root by NSE's agent. Its report
# is what the capture must contain; a failed send leaves an error the verdict
# reads as inconclusive.
beacon_cmd() { # beacon_cmd <label>: the guest command line that sends it
    echo "sudo python3 -I -S /usr/local/lib/ttp-nse/beacon-agent.py $(observer beacon "$1" "$(guest_iface)")"
}

beacon() { # beacon <label>
    vm_ssh "$(beacon_cmd "$1")" >"$OBS/$1.beacon" || true
}

# A UDP and a TCP stream as the unprivileged, non-bypassed user, logging to a
# file in the guest until streams_stop.
streams_cmd() { # streams_cmd <phase>: the guest command lines that start them
    local t name
    for t in udp tcp; do
        name="$1-$t"
        echo "sudo systemd-run --quiet --uid=ttp --unit=ttp-stream-$name \
            -p StandardOutput=truncate:/var/tmp/ttp-stream-$name.log \
            python3 -I -S /usr/local/lib/ttp-nse/stimulus-agent.py $(observer stream "$OBS" "$name" "$t")"
    done
}

streams_start() { # streams_start <phase>
    vm_ssh "$(streams_cmd "$1")"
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

# The NSE agents, written by the host's NSE and copied into the guest.
install_agents() {
    observer agents "$OBS/agents"
    vm_ssh 'sudo install -d /usr/local/lib/ttp-nse'
    for agent in stimulus-agent.py beacon-agent.py; do
        vm_ssh "sudo tee /usr/local/lib/ttp-nse/$agent >/dev/null" <"$OBS/agents/$agent"
    done
}

snapshot() { vm_snapshot_state >"$VM_WORK/state-$1.txt" 2>&1 || true; }

state_is() { grep -A1 "^## inet ttp present" "$VM_WORK/state-$1.txt" | tail -1; }

# True when snapshot $1 shows no session left: no table, no overlay, status
# INACTIVE and TTP's Tor stopped.
no_session_left() { # no_session_left <snapshot>
    local f="$VM_WORK/state-$1.txt"
    [ "$(state_is "$1")" = no ] && grep -q "Status: INACTIVE" "$f" &&
        ! grep -q "tmpfs\[/ttp/resolv.conf\]" "$f" &&
        [ "$(grep -A1 '^## ttp-tor.service' "$f" | sed -n 2p)" != active ]
}
