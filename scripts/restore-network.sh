#!/bin/bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - Emergency Network Restore
#
# For when `sudo ttp stop --restore-only` cannot run (the Python environment is
# broken, the package was removed, ...). It undoes what a session changes, with
# plain shell tools and nothing from TTP itself:
#   1. Stops the watchdog, then TTP's own Tor (ttp-watchdog, ttp-tor).
#   2. Deletes TTP's nftables tables, `inet ttp` and the VPN guard's
#      `inet ttp_vpn`. Other tables are left alone.
#   3. Removes the SELinux port labels recorded in the lock.
#   4. Unmounts TTP's DNS overlay from /etc/resolv.conf (and from the file a
#      symlinked resolv.conf points to), removes its systemd-resolved drop-in
#      and restarts systemd-resolved if it is running.
#   5. Deletes the session lock and the VPN intent.
#
# Unlike `ttp stop`, it does not close the connections the session redirected
# to Tor before deleting the table: one still open may retransmit outside Tor.
# Close applications first, as for `ttp stop`.
#
# Usage:
#   sudo ./scripts/restore-network.sh

if [ "$EUID" -ne 0 ]; then
  echo "Error: Please run as root (use: sudo ./scripts/restore-network.sh)"
  exit 1
fi

echo "[TTP-Emergency] Starting network recovery..."
failed=0

# 1. Services. Tor stops before the table goes, so nothing new reaches it.
if command -v systemctl >/dev/null 2>&1; then
    for unit in ttp-watchdog ttp-tor; do
        if systemctl is-active --quiet "$unit"; then
            if systemctl stop "$unit"; then
                echo "[TTP-Emergency] $unit stopped."
            else
                echo "[TTP-Emergency] Could not stop $unit."; failed=1
            fi
        fi
    done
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
if [ -f /run/systemd/resolved.conf.d/ttp.conf ]; then
    rm -f /run/systemd/resolved.conf.d/ttp.conf
    echo "[TTP-Emergency] systemd-resolved drop-in removed."
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved; then
        systemctl restart systemd-resolved || { echo "[TTP-Emergency] Could not restart systemd-resolved."; failed=1; }
    fi
fi

# 5. State.
rm -f /run/ttp/ttp.lock /run/ttp/vpn-intent.json

if [ "$failed" -ne 0 ]; then
    echo "[TTP-Emergency] Recovery incomplete: see the messages above. Traffic may still be blocked."
    exit 1
fi
echo "[TTP-Emergency] Recovery complete. Traffic is in cleartext."
