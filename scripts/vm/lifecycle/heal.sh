#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# The watchdog heals Tor as the native package installs it.
#
# The other VM scenarios install TTP with pip, where no ttp-watchdog account
# exists and the watchdog runs as root. Every native package creates that
# account, so the packaged watchdog restarts ttp-tor.service as ttp-watchdog,
# which systemd allows only through polkit (50-ttp-watchdog.rules, read by
# polkitd). Up to 0.5.1 no package depended on polkit: without polkitd the
# restart is refused and the watchdog trips the emergency killswitch. The chaos
# sweep counts a killswitch as contained, so it cannot see this.
#
#   VM_WORK=~/.cache/ttp-heal-vm scripts/vm/lifecycle/heal.sh packaging/transparent-tor-proxy_*.deb
#
# 1. Install the .deb with apt (its dependencies included), start a session
#    with the watchdog, and require the watchdog unit to run as ttp-watchdog.
# 2. Stop ttp-tor. Pass when the watchdog restarted it and no killswitch is in
#    place, and when the watchdog's journal records the heal at INFO.
# 3. Control: mask polkit and stop ttp-tor again. The killswitch must engage
#    and the watchdog must log the refused restart. Otherwise step 2 could not
#    have failed, and the run is void.
#
# Writes results.txt and heal-watchdog.log into $VM_WORK. Needs what run.sh
# needs, a Debian guest (VM_DISTRO=debian) and no root.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
deb="$(cd "$(dirname "${1:?usage: heal.sh <package.deb>}")" && pwd)/$(basename "$1")"
[ -f "$deb" ] || { echo "no such package: $1" >&2; exit 2; }
: "${VM_WORK:?set VM_WORK to a working directory with a few GB free}"
[ "${VM_DISTRO:-debian}" = debian ] || { echo "heal.sh installs a .deb: VM_DISTRO must be debian" >&2; exit 2; }
mkdir -p "$VM_WORK"
# shellcheck source=scripts/vm/lifecycle/vm.sh
source "$HERE/vm.sh"

RESULTS="$VM_WORK/results.txt"
: >"$RESULTS"
failed=0
result() { # PASS|FAIL name reason
    printf '%-4s %-45s %s\n' "$1" "$2" "$3" | tee -a "$RESULTS"
    [ "$1" = PASS ] || failed=1
}

# Through QGA: the killswitch drops inbound traffic, SSH included.
killswitch() { vm_guest 'nft list table inet ttp 2>/dev/null' | grep -q 'chain filter_input'; }
tor_active() { [ "$(vm_guest 'systemctl is-active ttp-tor' || true)" = active ]; }
# Lines of ttp/watchdog/supervisor.py and integrity.py. The confined watchdog
# cannot open root's log file; its journal is the only place they appear.
watchdog_said() { vm_guest "journalctl -u ttp-watchdog -o cat --no-pager" | grep -cF "$1" || true; }
HEALING="Initiating auto-healing for failed component 'tor'"
REFUSED="Failed to restart Tor service"
UNHEALED="Local integrity failure in tor"
HEALED="Watchdog: Restarted Tor service successfully."
# INFO lines only, as journald recorded their priority.
watchdog_info() { vm_guest "journalctl -u ttp-watchdog -p info..info -o cat --no-pager" | grep -cxF "$1" || true; }
tor_starts() { vm_guest "journalctl -u ttp-tor -o cat --no-pager" | grep -c '^Started ttp-tor.service' || true; }

# shellcheck disable=SC2329 # collect runs from the EXIT trap
collect() {
    vm_guest "journalctl -u ttp-watchdog --no-pager" >"$VM_WORK/heal-watchdog.log" 2>&1 || true
    vm_guest "journalctl -u ttp-tor -u polkit --no-pager" >"$VM_WORK/heal-tor.log" 2>&1 || true
}
trap 'collect; vm_kill' EXIT

vm_kill
vm_fetch_image
vm_prepare
vm_boot
vm_wait_ready 600

vm_ssh 'cat >/tmp/ttp.deb' <"$deb"
vm_ssh 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /tmp/ttp.deb' \
    >"$VM_WORK/heal-install.log" 2>&1 || { tail -20 "$VM_WORK/heal-install.log"; exit 1; }
vm_log "installed $(basename "$deb"); account: $(vm_ssh 'getent passwd ttp-watchdog' || echo none)"
vm_ssh 'test -x /usr/lib/polkit-1/polkitd' || { result FAIL "polkitd installed with the package" "absent"; exit 1; }
result PASS "polkitd installed with the package" "/usr/lib/polkit-1/polkitd"

# --lan-bypass keeps the harness's SSH channel (QEMU's private address, #329).
vm_ssh 'sudo ttp start --lan-bypass --bootstrap-timeout 300' >"$VM_WORK/heal-start.log" 2>&1 ||
    { tail -20 "$VM_WORK/heal-start.log"; vm_log "ttp start failed"; exit 1; }
deadline=$((SECONDS + 60))
until [ "$(vm_ssh 'systemctl is-active ttp-watchdog' || true)" = active ]; do
    [ "$SECONDS" -lt "$deadline" ] || { result FAIL "watchdog runs as ttp-watchdog" "unit not active"; exit 1; }
    sleep 2
done
user="$(vm_ssh 'systemctl show ttp-watchdog -p User --value')"
if [ "$user" = ttp-watchdog ]; then
    result PASS "watchdog runs as ttp-watchdog" "User=$user"
else
    result FAIL "watchdog runs as ttp-watchdog" "User=${user:-root}: this scenario would not test polkit"
    exit 1
fi

# 2. A Tor stop the watchdog must heal: one check interval (15 s) plus the restart.
starts_before="$(tor_starts)"
vm_ssh 'sudo systemctl stop ttp-tor'
vm_log "ttp-tor stopped (started $starts_before times so far); waiting for the watchdog"
deadline=$((SECONDS + 90))
until [ "$(watchdog_said "$HEALING")" -ge 1 ] && [ "$(tor_starts)" -gt "$starts_before" ] && tor_active; do
    if killswitch; then
        result FAIL "watchdog heals a stopped Tor" "killswitch engaged instead"
        exit 1
    fi
    [ "$SECONDS" -lt "$deadline" ] || { result FAIL "watchdog heals a stopped Tor" "no heal and restart within 90 s"; exit 1; }
    sleep 3
done
sleep 20 # past the next 15 s check, which re-evaluates the healed session
if killswitch; then
    result FAIL "watchdog heals a stopped Tor" "restarted, then the killswitch engaged"
    exit 1
elif [ "$(watchdog_said "$REFUSED")" -gt 0 ] || [ "$(watchdog_said "$UNHEALED")" -gt 0 ]; then
    result FAIL "watchdog heals a stopped Tor" "Tor is up, but the watchdog logged a failed heal"
    exit 1
elif ! tor_active; then
    result FAIL "watchdog heals a stopped Tor" "ttp-tor went down again"
    exit 1
fi
result PASS "watchdog heals a stopped Tor" "ttp-tor restarted by ttp-watchdog, no killswitch"
# Up to 0.5.1 the confined watchdog logged nothing below WARNING, this line included.
if [ "$(watchdog_info "$HEALED")" -ge 1 ]; then
    result PASS "the heal is in the journal at INFO" "$HEALED"
else
    result FAIL "the heal is in the journal at INFO" "no INFO line '$HEALED' from ttp-watchdog"
fi

# 3. Control: the same fault without polkit must end in the killswitch.
vm_ssh 'sudo systemctl mask --now polkit.service && sudo systemctl stop ttp-tor'
vm_log "polkit masked and ttp-tor stopped again; waiting for the killswitch"
deadline=$((SECONDS + 90))
until killswitch; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 3
done
if killswitch && [ "$(watchdog_said "$REFUSED")" -gt 0 ]; then
    result PASS "control: without polkit the heal is refused" "killswitch engaged, restart refused"
else
    result FAIL "control: without polkit the heal is refused" "no killswitch or no refused restart: the check above proves nothing"
fi

exit "$failed"
