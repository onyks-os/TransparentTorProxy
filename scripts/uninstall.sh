#!/bin/bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - Universal Uninstaller
#
# This script completely removes TTP from the system, reversing
# everything that install.sh did. It is safe to run even if TTP
# is currently active - it will stop the session first.
#
# Removal steps:
#   1. Stop any active TTP session (restores firewall and DNS).
#   2. Remove the SELinux policy module if it was installed.
#   3. Delete all files: /opt/ttp, /usr/local/bin/ttp, /var/lib/ttp.
#
# Usage:
#   sudo ./scripts/uninstall.sh

set -euo pipefail

# Ensure the script is run as root.
if [ "$EUID" -ne 0 ]; then
  echo "Error: Please run as root (use: sudo ./scripts/uninstall.sh)"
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

echo "[TTP] Starting system-wide removal..."

# 1. Stop any active sessions
# It's critical to stop the proxy before removing the files, as the 'stop' command
# is needed to restore the firewall and DNS settings.
# A session that cannot be stopped keeps TTP installed, so `ttp` is still there.
if [ -x /usr/local/bin/ttp ] && { [ -e /run/ttp/ttp.lock ] || [ -e /run/ttp/vpn-intent.json ] \
        || nft list table inet ttp >/dev/null 2>&1; }; then
    echo "[TTP] Stopping active session..."
    if ! /usr/local/bin/ttp stop --restore-only; then
        echo "[TTP] The session could not be stopped, so TTP was not removed. Run 'sudo ttp stop --restore-only' and retry." >&2
        exit 1
    fi
fi

# 2. SELinux Cleanup
# If the SELinux module was installed, we should remove it to keep the kernel clean.
if command -v semodule >/dev/null 2>&1; then
    if semodule -l | grep "ttp_tor_policy" >/dev/null; then
        echo "[TTP] Removing SELinux module 'ttp_tor_policy'..."
        semodule -r ttp_tor_policy
    fi
fi

# 3. File Removal
# Delete the binaries, assets, and state files.
echo "[TTP] Removing application files..."
rm -f /usr/local/bin/ttp
rm -rf /opt/ttp
rm -rf /var/lib/ttp  # Markers: the star sentinel and the SELinux policy revision.
rm -f /usr/share/polkit-1/rules.d/50-ttp-watchdog.rules

echo "[TTP] Uninstallation complete. The system has been restored."
