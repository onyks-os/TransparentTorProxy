#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - Debian Package Builder
#
# This script builds a native .deb package for Debian/Ubuntu systems.
#
# How Debian packaging works (simplified):
#   1. A .deb file is essentially a compressed archive containing two
#      things: the actual files to install (mirroring their target
#      locations on disk), and a DEBIAN/ metadata folder.
#   2. The DEBIAN/control file describes the package (name, version,
#      dependencies). When a user runs `apt install ./ttp.deb`, apt
#      reads this file and auto-installs any missing dependencies.
#   3. Optional scripts like DEBIAN/postinst run automatically after
#      the package files are copied to the system.
#   4. dpkg-deb compresses the entire directory tree into a .deb file.
#
# Output:
#   packaging/ttp_<version>_all.deb
#
# Usage:
#   ./packaging/build_deb.sh
#
# Prerequisites:
#   dpkg-deb (pre-installed on Debian/Ubuntu)

# Strict mode: exit on error (-e), error on undefined variables (-u),
# and propagate pipe failures (-o pipefail).
set -euo pipefail

# Package contents must not inherit the operator's umask: a hardened workstation
# (umask 027) produces group/other-unreadable directories, which dpkg-deb rejects
# outright ("control directory has bad permissions 750") and which would otherwise
# make the shipped file modes depend on who ran the build.
umask 022

# Change the current directory to the root of the project.
# $0 is the path to this script. `dirname` gets the folder it's in (packaging/).
# `/..` moves one level up to the root folder (TransparentTorProxy/).
cd "$(dirname "$0")/.."

# Reproducible builds: every timestamp inside every artifact is the commit's, so
# two builds of the same commit produce the same bytes. An explicit value wins,
# which is how the container builds and scripts/check-reproducible.sh pass it on.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || true)"
fi
if [ -z "$SOURCE_DATE_EPOCH" ]; then
    echo "Error: SOURCE_DATE_EPOCH is not set and this is not a git checkout." >&2
    exit 1
fi
export SOURCE_DATE_EPOCH

# Parse pyproject.toml for name and version
PROJECT_NAME=$(grep -m 1 '^name =' pyproject.toml | cut -d '"' -f 2)
VERSION=$(grep -m 1 '^version =' pyproject.toml | cut -d '"' -f 2)

# Define the package name using the Debian naming convention
PKG_NAME="transparent-tor-proxy_${VERSION}_all"

# Define a temporary working directory where we will construct the package file structure.
# A fresh mktemp directory, never a fixed /tmp name that another local user
# could create first and fill before dpkg-deb packs it.
BUILD_ROOT="$(mktemp -d)"
DEB_WHEEL_DIR=""
trap 'rm -rf "$BUILD_ROOT" ${DEB_WHEEL_DIR:+"$DEB_WHEEL_DIR"}' EXIT
BUILD_DIR="$BUILD_ROOT/${PKG_NAME}"

echo "==> Building $PKG_NAME.deb..."

# Create the specific directory structure that Debian packages require.
# /usr/bin is where executable commands go.
mkdir -p "$BUILD_DIR/usr/bin"
# /usr/lib/python3/dist-packages is the standard location for system-wide Python libraries on Debian.
mkdir -p "$BUILD_DIR/usr/lib/python3/dist-packages"
# /lib/systemd/system is where systemd service files live.
mkdir -p "$BUILD_DIR/lib/systemd/system"
# /DEBIAN is a special metadata folder used by dpkg (the underlying Debian package manager).
mkdir -p "$BUILD_DIR/DEBIAN"


# Build the Python project into a standard format called a 'wheel' (.whl).
# Same hash-pinned build environment as the release (packaging/build_python.sh).
# Native: the wheel is unpacked into the package, so its compression is not shipped.
# Into a directory of its own, not dist/: release.sh publishes dist/*.whl, and a
# native wheel written there replaced the one it had built in the pinned image
# under the same name - which scripts/check-reproducible.sh exposed.
DEB_WHEEL_DIR="$(mktemp -d)"
TTP_PY_NATIVE=1 packaging/build_python.sh "$DEB_WHEEL_DIR" --wheel >/dev/null

# Find the newly created wheel file.
# Note: Hatchling replaces dashes with underscores in the filename.
WHEEL_NAME=$(echo "$PROJECT_NAME" | tr '-' '_')
# The name is fully determined, so build the path directly instead of globbing
# through ls, and fail with a readable message if the wheel is not there.
WHEEL_FILE="${DEB_WHEEL_DIR}/${WHEEL_NAME}-${VERSION}-py3-none-any.whl"
if [ ! -f "$WHEEL_FILE" ]; then
    echo "ERROR: expected wheel not found: $WHEEL_FILE" >&2
    exit 1
fi

# Unzip the wheel file directly into the Debian dist-packages directory.
# This effectively "installs" the Python library files into the package structure.
unzip -q "$WHEEL_FILE" -d "$BUILD_DIR/usr/lib/python3/dist-packages/"

# Create the main executable script that the user will run (the 'ttp' command).
# This is a short Python script that imports our CLI app and runs it.
cat << 'EOF' > "$BUILD_DIR/usr/bin/ttp"
#!/usr/bin/python3
import sys
from ttp.cli import app

if __name__ == '__main__':
    sys.exit(app())
EOF

# Make the executable script runnable.
chmod +x "$BUILD_DIR/usr/bin/ttp"

# Copy the systemd service file from our repo into the package structure.
install -m 0644 packaging/ttp.service "$BUILD_DIR/lib/systemd/system/"

# Install Polkit rules
mkdir -p "$BUILD_DIR/usr/share/polkit-1/rules.d"
install -m 0644 ttp/resources/polkit/50-ttp-watchdog.rules "$BUILD_DIR/usr/share/polkit-1/rules.d/"

# Create the documentation folder to store the copyright (required by Debian standards)
mkdir -p "$BUILD_DIR/usr/share/doc/transparent-tor-proxy"
install -m 0644 LICENSE "$BUILD_DIR/usr/share/doc/transparent-tor-proxy/copyright"
install -m 0644 assets/ttp.conf.example "$BUILD_DIR/usr/share/doc/transparent-tor-proxy/ttp.conf.example"
mkdir -p "$BUILD_DIR/usr/share/man/man1"
# -n: no name or timestamp in the gzip header, so the build stays reproducible.
gzip -9n < packaging/ttp.1 > "$BUILD_DIR/usr/share/man/man1/ttp.1.gz"
install -m 0644 docs/web/how-to/session-observations.md "$BUILD_DIR/usr/share/doc/transparent-tor-proxy/session-observations.md"
install -m 0644 docs/web/how-to/vpn.md "$BUILD_DIR/usr/share/doc/transparent-tor-proxy/vpn.md"
install -m 0644 docs/web/how-to/apparmor.md "$BUILD_DIR/usr/share/doc/transparent-tor-proxy/apparmor.md"

# Create the 'control' file inside the DEBIAN folder.
# This is the most important metadata file. It tells apt what this package is,
# who made it, and most crucially, what other system packages it depends on.
# When a user runs 'apt install ./ttp.deb', apt reads 'Depends:' and installs tor and nftables automatically.
cat << EOF > "$BUILD_DIR/DEBIAN/control"
Package: transparent-tor-proxy
Version: $VERSION
Architecture: all
Maintainer: onyks <ttp.nzkav@aleeas.com>
Section: net
Priority: optional
Homepage: https://github.com/onyks-os/TransparentTorProxy
License: MIT
Depends: python3 (>= 3.12), python3-typer, python3-rich (>= 13.7.1), python3-stem, nftables, tor, apparmor, polkitd
Suggests: network-manager, wireguard-tools
Description: Transparent Tor Proxy
 A Linux CLI tool that transparently routes all system traffic through the Tor network.
EOF

# Create a 'postinst' (post-installation) script.
# Debian runs this bash script automatically right AFTER the package files are copied to the system.
cat << 'EOF' > "$BUILD_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
# If the package is being configured (installed/upgraded)...
if [ "$1" = "configure" ]; then
    # Create the ttp-watchdog system user/group if they do not exist
    getent group ttp-watchdog >/dev/null || groupadd -r ttp-watchdog
    getent passwd ttp-watchdog >/dev/null || useradd -r -g ttp-watchdog -d /run/ttp -s /sbin/nologin -c "TTP Watchdog Daemon" ttp-watchdog

    # Tell systemd to reload its configuration so it recognizes the new ttp.service file.
    systemctl daemon-reload || true
    echo "TTP installed. To enable on boot: sudo systemctl enable ttp"
fi
EOF

# Make the post-installation script executable.
chmod +x "$BUILD_DIR/DEBIAN/postinst"

# A 'prerm' runs before the files are removed: with "upgrade" on an upgrade
# (nothing to do then) and with "remove" when the package goes.
cat << 'EOF' > "$BUILD_DIR/DEBIAN/prerm"
#!/bin/sh
set -e
if [ "$1" = "remove" ]; then
    # Its ExecStop is `ttp stop`.
    systemctl stop ttp.service 2>/dev/null || true
    # Removing the package removes `ttp` itself: stop a session first, or it would
    # stay fail-closed with nothing left to stop it. A session that cannot be
    # stopped keeps the package, so that `ttp` is still there to retry.
    if [ -e /run/ttp/ttp.lock ] || [ -e /run/ttp/vpn-intent.json ] || nft list table inet ttp >/dev/null 2>&1; then
        echo "TTP: stopping the session before removal"
        if ! /usr/bin/ttp stop --restore-only; then
            echo "TTP: the session could not be stopped, so the package is not removed. Run 'sudo ttp stop --restore-only' and retry." >&2
            exit 1
        fi
    fi
fi
EOF
chmod +x "$BUILD_DIR/DEBIAN/prerm"

# Finally, use the dpkg-deb tool to compress the BUILD_DIR structure into a final .deb file.
# --root-owner-group ensures files inside the package are owned by root, which is required for system files.
# Every file in the package gets the commit's timestamp: the wheel's files carry
# their own, but the ones written above carry the time of this build. dpkg-deb
# reads SOURCE_DATE_EPOCH for the archive members' own timestamps.
find "$BUILD_DIR" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group --build "$BUILD_DIR" "packaging/${PKG_NAME}.deb"

echo "==> Done: packaging/${PKG_NAME}.deb"
