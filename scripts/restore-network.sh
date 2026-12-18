#!/bin/bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - Emergency Network Restore
#
# For when `sudo ttp stop --restore-only` cannot run (the Python environment is
# broken, the package was removed, ...). It undoes what a session changes, with
# plain shell tools and nothing from TTP itself:
#   1. Stops the notifier and the watchdog before touching the table, then
#      TTP's own Tor (ttp-notify, ttp-watchdog, ttp-tor), and removes the
#      unit files TTP wrote for them under /run/systemd/system.
#   1b. Closes the connections the session redirected to Tor, with `ss -K`,
#      while the rules still hold them: once the table is gone, a socket left
#      open would retransmit to its real destination outside Tor. If one cannot
#      be closed (a kernel without SOCK_DESTROY), the script stops here and
#      changes nothing else, as `ttp stop` keeps its rules.
#   2. Deletes TTP's nftables tables, `inet ttp` and the VPN guard's
#      `inet ttp_vpn`. Other tables are left alone.
#   3. Removes the SELinux port labels recorded in the lock.
#   4. Unmounts TTP's DNS overlay from /etc/resolv.conf (and from the file a
#      symlinked resolv.conf points to) and deletes its source in /run/ttp.
#      Removes its systemd-resolved drop-in and restarts systemd-resolved if it
#      is running.
#   5. Deletes the session lock, the VPN intent and an interrupted stop's record.
#
#
# Usage:
#   sudo ./scripts/restore-network.sh

if [ "$EUID" -ne 0 ]; then
  echo "Error: Please run as root (use: sudo ./scripts/restore-network.sh)"
  exit 1
fi

# Root runs only system binaries, whatever PATH the caller had (#295): the
# directories ttp.paths.TRUSTED_DIRS lists, minus any that a non-root user
# could write. tests/test_root_scripts_path.py keeps this block in step.
# shortcut: checks the directories, not each binary as resolve() does; a
# non-root file inside a root-only directory would still run.
TRUSTED_PATH=""
for dir in /usr/sbin /sbin /usr/bin /bin /usr/local/sbin /usr/local/bin; do
    [ -d "$dir" ] || continue
    read -r uid mode < <(/usr/bin/stat -Lc '%u %a' "$dir")
    if [ "$uid" = 0 ] && (( (8#$mode & 8#022) == 0 )); then
        TRUSTED_PATH="${TRUSTED_PATH:+$TRUSTED_PATH:}$dir"
    else
        echo "Warning: $dir can be written by a non-root user, so it is not used." >&2
    fi
done
export PATH="$TRUSTED_PATH"
# end trusted PATH

# errexit: off on purpose. Every step is tried even when one fails, so as
# much of the host as possible comes back; `failed` counts the failures.
echo "[TTP-Emergency] Starting network recovery..."
failed=0

# 0a. The supervisors stop first, as in `ttp stop`: a running watchdog would
# read the reject rules below as tampering and engage its killswitch, which
# takes Tor's ends of the redirected connections before 1b can find them.
if command -v systemctl >/dev/null 2>&1; then
    for unit in ttp-notify ttp-watchdog; do
        if systemctl is-active --quiet "$unit"; then
            if systemctl stop "$unit"; then
                echo "[TTP-Emergency] $unit stopped."
            else
                echo "[TTP-Emergency] Could not stop $unit."; failed=1
            fi
        fi
    done
fi

# 0. Tor's ports are unprivileged: once it stops, any local user can bind them
# and receive what the redirect still sends there. Reject every packet the
# table would redirect first, as `ttp stop` does; the rules go with the table.
if command -v nft >/dev/null 2>&1 && nft list table inet ttp >/dev/null 2>&1; then
    if nft insert rule inet ttp filter_out meta l4proto udp reject \
        && nft insert rule inet ttp filter_out meta l4proto tcp reject with tcp reset; then
        echo "[TTP-Emergency] Redirected traffic is rejected."
    else
        echo "[TTP-Emergency] Could not insert the reject rules."; failed=1
    fi
fi

# 1. Services. Tor stops before the table goes, so nothing new reaches it.
# A stopped unit's file goes too, as `ttp stop` removes it; a unit that would
# not stop keeps its file.
if command -v systemctl >/dev/null 2>&1; then
    unit_files=0
    for unit in ttp-notify ttp-watchdog ttp-tor; do
        if systemctl is-active --quiet "$unit"; then
            if systemctl stop "$unit"; then
                echo "[TTP-Emergency] $unit stopped."
            else
                echo "[TTP-Emergency] Could not stop $unit."; failed=1
                continue
            fi
        fi
        if [ -f "/run/systemd/system/$unit.service" ]; then
            rm -f "/run/systemd/system/$unit.service" && unit_files=1
        fi
    done
    if [ "$unit_files" -eq 1 ]; then
        systemctl daemon-reload || { echo "[TTP-Emergency] Could not reload systemd."; failed=1; }
    fi
    # A watchdog stopped while its session was still live exits as failed, and
    # systemd keeps listing a failed unit even without its file.
    for unit in ttp-notify ttp-watchdog ttp-tor; do systemctl reset-failed "$unit" >/dev/null 2>&1; done
fi

# 1b. Redirected connections, found as ttp.firewall.redirected finds them:
# every live socket on Tor's loopback TransPort is Tor's end of one, and its
# peer is the application's end. Conntrack, when installed, also names the
# application's end of a connection whose Tor end is already gone.
tport=9041
if [ -f /run/ttp/ttp.lock ]; then
    recorded=$(grep '"transport_port"' /run/ttp/ttp.lock | tr -cd '0-9')
    [ -n "$recorded" ] && tport=$recorded
fi
live='state established state syn-sent state syn-recv state fin-wait-1 state fin-wait-2 state close-wait state last-ack state closing'
redirected() {
    # shellcheck disable=SC2086 # $live is a list of ss state arguments
    ss -Htn $live "( sport = :$tport )" | awk '$(NF-1) ~ /^(127\.|\[::1\])/ { print $(NF-1); print $NF }'
    if command -v conntrack >/dev/null 2>&1; then
        for family in ipv4 ipv6; do
            conntrack -L -f "$family" -p tcp --reply-port-src "$tport" 2>/dev/null | awk '{
                src = ""; sport = ""
                for (i = 1; i <= NF; i++) {
                    if (src == "" && $i ~ /^src=/) src = substr($i, 5)
                    if (sport == "" && $i ~ /^sport=/) sport = substr($i, 7)
                }
                if (src != "") print (src ~ /:/ ? "[" src "]" : src) ":" sport
            }'
        done
    fi
}
still_open() {
    for end in $ends; do
        # shellcheck disable=SC2086
        [ -n "$(ss -Htn $live src "$end")" ] && echo "$end"
    done
}
if ! ss -Htn >/dev/null 2>&1; then
    echo "[TTP-Emergency] 'ss' (iproute2) is missing, so redirected connections cannot be"
    echo "[TTP-Emergency] closed. The rules are kept; install iproute2 and run this again."
    exit 1
fi
ends=$(redirected | sort -u)
if [ -n "$ends" ]; then
    for end in $ends; do
        # shellcheck disable=SC2086
        ss -K -Htn $live src "$end" >/dev/null 2>&1
    done
    # As ttp.firewall.redirected: a socket the kernel cannot destroy may still close by itself.
    for _ in $(seq 30); do
        remaining=$(still_open)
        [ -z "$remaining" ] && break
        sleep 0.5
    done
    if [ -n "$remaining" ]; then
        echo "[TTP-Emergency] These redirected connections could not be closed:"
        # shellcheck disable=SC2086 # one end per word
        printf '    %s\n' $remaining
        echo "[TTP-Emergency] The rules are kept, so they cannot leave outside Tor. Close the"
        echo "[TTP-Emergency] applications holding them, then run this script again."
        exit 1
    fi
    echo "[TTP-Emergency] Redirected connections closed: $(echo "$ends" | wc -l) socket end(s)."
fi

# 2. Firewall: TTP's own tables only.
if command -v nft >/dev/null 2>&1; then
    for table in ttp ttp_vpn; do
        if nft list table inet "$table" >/dev/null 2>&1; then
            if nft delete table inet "$table"; then
                echo "[TTP-Emergency] nftables 'inet $table' table removed."
            else
                echo "[TTP-Emergency] Could not remove 'inet $table'."; failed=1
            fi
        fi
    done
fi

# 3. SELinux port labels recorded in the lock.
if [ -f /run/ttp/ttp.lock ] && command -v semanage >/dev/null 2>&1; then
    tport=$(grep '"transport_port"' /run/ttp/ttp.lock | tr -cd '0-9')
    dport=$(grep '"dns_port"' /run/ttp/ttp.lock | tr -cd '0-9')
    if [ -n "$tport" ]; then
        semanage port -d -p tcp "$tport" >/dev/null 2>&1
        echo "[TTP-Emergency] Removed SELinux TCP port label for $tport."
    fi
    if [ -n "$dport" ]; then
        semanage port -d -p udp "$dport" >/dev/null 2>&1
        echo "[TTP-Emergency] Removed SELinux UDP port label for $dport."
    fi
fi

# 4. DNS. TTP bind-mounts a file from /run/ttp over the resolver file, so the
# mount's root names ttp (as ttp.dns._is_ttp_mount checks). Unmount each layer.
ttp_layer() { awk -v t="$1" '$5 == t && $4 ~ /ttp/ { found = 1 } END { exit !found }' /proc/self/mountinfo; }
for target in /etc/resolv.conf "$(readlink -f /etc/resolv.conf)"; do
    removed=0
    while [ "$removed" -lt 20 ] && ttp_layer "$target" && umount -l "$target"; do
        removed=$((removed + 1))
    done
    if ttp_layer "$target"; then
        echo "[TTP-Emergency] Could not unmount the DNS overlay on $target."
        failed=1
    elif [ "$removed" -gt 0 ]; then
        echo "[TTP-Emergency] DNS overlay removed from $target."
    fi
done
# The overlay's source, once nothing is mounted from it, as ttp.dns removes it.
if ! ttp_layer /etc/resolv.conf && ! ttp_layer "$(readlink -f /etc/resolv.conf)"; then
    rm -f /run/ttp/resolv.conf
fi
if [ -f /run/systemd/resolved.conf.d/ttp.conf ]; then
    rm -f /run/systemd/resolved.conf.d/ttp.conf
    echo "[TTP-Emergency] systemd-resolved drop-in removed."
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved; then
        systemctl restart systemd-resolved || { echo "[TTP-Emergency] Could not restart systemd-resolved."; failed=1; }
    fi
fi

# 5. State.
rm -f /run/ttp/ttp.lock /run/ttp/vpn-intent.json /run/ttp/stopping.json

if [ "$failed" -ne 0 ]; then
    echo "[TTP-Emergency] Recovery incomplete: see the messages above. Traffic may still be blocked."
    exit 1
fi
echo "[TTP-Emergency] Recovery complete. Traffic is in cleartext."
