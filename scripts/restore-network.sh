#!/bin/bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - Emergency Network Restore
#
# This script is a safety net. Use it ONLY when `sudo ttp stop`
# doesn't work (e.g., the Python venv is broken, the binary was
# deleted, or the system is in a deeply corrupted state).
#
# What it does:
#   1. Deletes the `inet ttp` nftables table (other tables are left alone),
#      and the SELinux port labels recorded in the lock.
#   2. Reverts all DNS interfaces via resolvectl.
#   3. If /etc/resolv.conf is a regular file, overwrites it with
#      `nameserver 1.1.1.1` (Cloudflare): your own resolver settings are lost.
#   4. Deletes the TTP lock file so the next `ttp start` works cleanly.
#
# What it does NOT do: unmount TTP's DNS overlay on /etc/resolv.conf, remove
# its systemd-resolved drop-in in /run/systemd/resolved.conf.d, or stop
# ttp-tor and the watchdog. `sudo ttp stop --restore-only` does all of that;
# otherwise a reboot clears them, since they live in /run.
#
# Usage:
#   sudo ./scripts/restore-network.sh

if [ "$EUID" -ne 0 ]; then
  echo "Error: Please run as root (use: sudo ./scripts/restore-network.sh)"
  exit 1
fi

echo "[TTP-Emergency] Starting network recovery..."

# 1. Firewall Cleanup
# We target specifically the 'ttp' table to avoid destroying other custom firewall rules.
if command -v nft >/dev/null 2>&1; then
    if nft list table inet ttp >/dev/null 2>&1; then
        nft delete table inet ttp
        echo "[TTP-Emergency] nftables 'inet ttp' table removed."
    else
        echo "[TTP-Emergency] nftables 'inet ttp' table not present."
    fi
fi

# 1b. SELinux Port Cleanup
# If semanage is present, attempt to clean up any registered custom ports from the lock file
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

# 2. DNS Recovery (systemd-resolved)
# We attempt to revert every interface detected by the system to its 
# original DNS settings (usually DHCP).
if command -v resolvectl >/dev/null 2>&1; then
    for iface in $(ip -o link show | awk -F': ' '{print $2}'); do
        resolvectl revert "$iface" >/dev/null 2>&1
    done
    resolvectl flush-caches
    echo "[TTP-Emergency] systemd-resolved interfaces reverted."
fi

# 3. DNS Recovery (resolv.conf)
# If resolv.conf is a real file (not a symlink), overwrite it with a public
# resolver (Cloudflare), so names resolve again; the previous content is lost.
if [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
    echo "nameserver 1.1.1.1" > /etc/resolv.conf
    echo "[TTP-Emergency] /etc/resolv.conf reset to 1.1.1.1."
fi

# 4. State Cleanup
# Remove the lock file so that a subsequent 'ttp start' doesn't 
# think a session is still active.
rm -f /run/ttp/ttp.lock /var/lib/ttp/ttp.lock

echo "[TTP-Emergency] Recovery complete. Your network should be back to normal."
