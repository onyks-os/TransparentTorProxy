#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# Install a native package in a clean container and check that what it installed
# can actually run.
#
# Nothing did this before. The release rehearsal built the .deb and the .rpm and
# checked they existed; no job installed one. So three defects shipped unseen:
# the .deb did not depend on `transitions`, which the watchdog needs and which
# `ttp stop` imported outside any `try`; the .rpm required python(abi) = 3.12,
# because it was built on Ubuntu, and a `transitions` and a `rich` no Fedora
# provides, so it could not be installed at all; and the PKGBUILD was rejected by
# makepkg before building anything.
#
# Usage:
#   packaging/smoke_test.sh <package.deb> [image]   default image: debian:13
#   packaging/smoke_test.sh <package.rpm> [image]   image follows fc44/fc45 suffix
#   packaging/smoke_test.sh arch [image]            builds packaging/PKGBUILD from
#                                                   this checkout, then installs it
# Needs podman or docker. Runs no systemd and touches no firewall: it checks the
# install and the imports, not a session. It then removes the package with a
# session lock in place, to check that removal tries to stop the session first.

set -euo pipefail

target="${1:?usage: $0 <package.deb|package.rpm|arch> [image]}"
engine="$(command -v podman || command -v docker || true)"
[ -n "$engine" ] || { echo "podman or docker is required" >&2; exit 2; }

# What must hold on an installed host. Each line fails the run on its own.
checks='
ttp --help > /dev/null
echo "ok: ttp --help"
python3 -c "from ttp.watchdog.subscriptions import EventSubscriptions; EventSubscriptions()"
echo "ok: the watchdog imports"
# And everything ttp stop imports must import even so.
python3 -c "import ttp.commands.lifecycle, ttp.commands.stop_restart, ttp.watchdog"
echo "ok: teardown modules import"
getent passwd ttp-watchdog > /dev/null || { echo "FAIL: no ttp-watchdog account"; exit 1; }
test -x /usr/lib/polkit-1/polkitd || { echo "FAIL: polkitd is not installed, so the watchdog cannot restart ttp-tor"; exit 1; }
test -r /usr/share/polkit-1/rules.d/50-ttp-watchdog.rules || { echo "FAIL: no readable 50-ttp-watchdog.rules"; exit 1; }
echo "ok: ttp-watchdog account, polkitd and its rule"
'

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

case "$target" in
    *.deb|*.rpm)
        [ -f "$target" ] || { echo "no such package: $target" >&2; exit 2; }
        cp "$target" "$stage/package.${target##*.}"
        if [ "${target##*.}" = deb ]; then
            image="${2:-docker.io/library/debian:13}"
            install='apt-get update -qq && apt-get install -y -qq /stage/package.deb'
            remove='dpkg -r transparent-tor-proxy'
        else
            case "$target" in
                *.fc44.noarch.rpm) default_image="registry.fedoraproject.org/fedora:44" ;;
                *.fc45.noarch.rpm) default_image="registry.fedoraproject.org/fedora:45" ;;
                *) echo "Cannot select a Fedora test image for $target" >&2; exit 2 ;;
            esac
            image="${2:-$default_image}"
            install='dnf install -y -q /stage/package.rpm'
            remove='rpm -e transparent-tor-proxy'
            if [ -n "${TTP_RPM_PUBLIC_KEY:-}" ]; then
                [ -f "$TTP_RPM_PUBLIC_KEY" ] || { echo "No RPM public key: $TTP_RPM_PUBLIC_KEY" >&2; exit 2; }
                cp "$TTP_RPM_PUBLIC_KEY" "$stage/rpm-key.asc"
                install='rpmkeys --import /stage/rpm-key.asc && rpmkeys -K /stage/package.rpm && dnf --setopt=localpkg_gpgcheck=1 install -y -q /stage/package.rpm'
            fi
        fi
        label="$(basename "$target")"
        ;;
    arch)
        image="${2:-docker.io/library/archlinux:latest}"
        # The PKGBUILD builds the checkout it sits in; give it only what the
        # build reads, so a local venv or cache is never mounted.
        repo="$(cd "$(dirname "$0")/.." && pwd)"
        mkdir "$stage/src"
        (cd "$repo" && cp -r ttp assets packaging docs pyproject.toml README.md LICENSE "$stage/src/")
        rm -f "$stage"/src/packaging/*.deb "$stage"/src/packaging/*.rpm "$stage"/src/packaging/*.pkg.tar.*
        install='
            pacman -Syu --noconfirm --needed base-devel python-build python-installer python-wheel python-hatchling
            useradd -m builder
            cp -r /stage/src /home/builder/ttp && chown -R builder /home/builder/ttp
            su builder -c "cd /home/builder/ttp/packaging && makepkg --noconfirm --nodeps --force"
            pacman -U --noconfirm /home/builder/ttp/packaging/transparent-tor-proxy-*.pkg.tar.zst'
        remove='pacman -R --noconfirm transparent-tor-proxy'
        label="packaging/PKGBUILD"
        ;;
    *)
        echo "not a .deb, an .rpm or 'arch': $target" >&2
        exit 2
        ;;
esac

# Removal with a session recorded must try to stop it before `ttp` goes. In
# this container the stop itself may fail (no systemd, no nftables): then the
# package must say so, and dpkg and rpm must keep it. (A path, not `command -v`:
# dash keeps reporting a hashed command after its file is gone.)
removal="
mkdir -p /run/ttp && echo '{}' > /run/ttp/ttp.lock
out=\$( ( $remove ) 2>&1 ) || true
echo \"\$out\" | grep -q 'TTP: stopping the session before removal' || { echo \"\$out\"; echo 'FAIL: removal did not stop the recorded session first'; exit 1; }
echo 'ok: removal stops a recorded session first'
echo \"\$out\" | grep -E 'TTP|scriptlet|error' | sed 's/^/    | /'
if [ -e /usr/bin/ttp ]; then
    echo \"\$out\" | grep -q 'the session could not be stopped' || { echo \"\$out\"; echo 'FAIL: the package stayed without saying why'; exit 1; }
    echo 'ok: a session that could not be stopped kept the package'
    rm -rf /run/ttp
    ( $remove ) > /tmp/remove.log 2>&1 || { tail -40 /tmp/remove.log; exit 1; }
fi
[ ! -e /usr/bin/ttp ] || { echo 'FAIL: ttp is still installed'; exit 1; }
echo 'ok: removed'
"

echo "==> Installing $label in $image"
"$engine" run --rm -v "$stage:/stage:z" "$image" sh -c \
    "set -eu; ( $install ) > /tmp/install.log 2>&1 || { tail -40 /tmp/install.log; exit 1; }; $checks $removal"
echo "==> $label: installed and runnable in $image"
