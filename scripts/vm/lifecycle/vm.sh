#!/usr/bin/env bash
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
#
# Lifecycle VM harness (#30): a disposable Debian VM under QEMU, driven from
# outside, so TTP can be taken through transitions a container cannot have -
# reboot, poweroff, suspend/resume - while every packet the guest sends is
# recorded where the guest cannot influence it.
#
# Why a VM and why this shape:
#   - `ttp start` routes its whole host through Tor. Inside a VM that host is
#     the guest; the machine running this script keeps its own network, which
#     is what a CI runner needs to survive the test.
#   - QEMU user networking needs no root on the host, and `filter-dump` writes
#     the guest's traffic to a pcap below the guest's own firewall - evidence
#     TTP cannot vouch for itself.
#   - The QEMU monitor socket gives suspend/wake and hard power-off from outside.
#
# Source this file; it defines functions and changes nothing on load.
#   VM_WORK   working directory (images, keys, logs, pcaps)   [required]
#   VM_SSH_PORT host port forwarded to the guest's sshd       [default 2222]
#   VM_MEM / VM_CPUS                                          [2048 / 2]
#   VM_DISTRO  debian (systemd-networkd) or fedora (NetworkManager)   [debian]

set -euo pipefail

VM_SSH_PORT="${VM_SSH_PORT:-2222}"
VM_MEM="${VM_MEM:-2048}"
VM_CPUS="${VM_CPUS:-2}"
VM_DISTRO="${VM_DISTRO:-debian}"

# One row per guest. The two bring the network up differently - Debian's cloud
# image with systemd-networkd, Fedora's with NetworkManager - and shutdown
# ordering is exactly where that can matter (#85). Each image is refused unless
# its checksum matches the distribution's published list; the lists' own
# signatures are not checked.
case "$VM_DISTRO" in
debian)
    VM_IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/20261103-2651"
    VM_IMAGE_NAME="debian-13-genericcloud-amd64-20261103-2651.qcow2"
    VM_SUMS_NAME="SHA512SUMS"
    VM_SUMS_TOOL="sha512sum"
    VM_SUMS_LINE=" $VM_IMAGE_NAME\$" # "<hash>  <name>"
    VM_PACKAGES="nftables, tor, apparmor, qemu-guest-agent, python3-venv, python3-pip, curl, rsync, iproute2"
    ;;
fedora)
    VM_IMAGE_URL="https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images"
    VM_IMAGE_NAME="Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2"
    VM_SUMS_NAME="Fedora-Cloud-44-1.7-x86_64-CHECKSUM"
    VM_SUMS_TOOL="sha256sum"
    VM_SUMS_LINE="^SHA256 \\($VM_IMAGE_NAME\\) = " # BSD-style, inside a PGP-signed file
    VM_PACKAGES="nftables, tor, qemu-guest-agent, python3, python3-pip, curl, rsync, iproute, NetworkManager"
    ;;
*)
    echo "VM_DISTRO must be debian or fedora, not '$VM_DISTRO'" >&2
    return 1
    ;;
esac

vm_log() { printf '[vm %s] %s\n' "$(date +%T)" "$*" >&2; }

# Download the base image once and refuse it unless its checksum matches the
# published list. -L matters: both URLs redirect to a mirror.
vm_fetch_image() {
    local base="$VM_WORK/$VM_IMAGE_NAME"
    curl --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 60 \
        -fsSL -o "$VM_WORK/$VM_SUMS_NAME" "$VM_IMAGE_URL/$VM_SUMS_NAME"
    if [ ! -f "$base" ] || ! vm_image_verified --status; then
        if [ -n "${VM_IMAGE_CACHE:-}" ]; then
            vm_log "copying cached image; published checksum verification still required"
            cp --reflink=auto -- "$VM_IMAGE_CACHE" "$base"
        else
            vm_log "downloading $VM_IMAGE_NAME"
            curl --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 900 \
                -fsSL -o "$base" "$VM_IMAGE_URL/$VM_IMAGE_NAME"
        fi
    fi
    vm_image_verified >&2
}

# Check the image against its one line in the checksum list. An empty match
# must fail rather than let `-c` read nothing and succeed.
vm_image_verified() {
    local line
    line="$(grep -E "$VM_SUMS_LINE" "$VM_WORK/$VM_SUMS_NAME" || true)"
    [ -n "$line" ] || { vm_log "$VM_IMAGE_NAME is not in $VM_SUMS_NAME"; return 1; }
    (cd "$VM_WORK" && printf '%s\n' "$line" | "$VM_SUMS_TOOL" -c "$@" -)
}

# A fresh copy-on-write disk and a cloud-init seed with a throwaway SSH key.
vm_prepare() {
    rm -f "${VM_WORK:?}/disk.qcow2" "${VM_WORK:?}/id_vm" "${VM_WORK:?}/id_vm.pub"
    qemu-img create -q -f qcow2 -F qcow2 -b "$VM_WORK/$VM_IMAGE_NAME" "$VM_WORK/disk.qcow2" 8G
    ssh-keygen -q -t ed25519 -N '' -f "$VM_WORK/id_vm"
    mkdir -p "$VM_WORK/seed"
    cat >"$VM_WORK/seed/meta-data" <<EOF
instance-id: ttp-lifecycle-$(date +%s)
EOF
    cat >"$VM_WORK/seed/user-data" <<EOF
#cloud-config
preserve_hostname: true
users:
  - name: ttp
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$VM_WORK/id_vm.pub")
package_update: true
packages: [$VM_PACKAGES]
runcmd:
  - [systemctl, start, qemu-guest-agent]
EOF
    genisoimage -quiet -output "$VM_WORK/seed.iso" -volid cidata -joliet -rock \
        "$VM_WORK/seed/user-data" "$VM_WORK/seed/meta-data"
}

# Boot in the background, with no capture: provisioning moves hundreds of MB
# (packages, the source tree) that no scenario needs, and a capture of it once
# grew to 9 GB. Capture only around a scenario, with vm_capture_start/stop.
vm_boot() {
    VM_NETDEV=n0
    VM_BOOTS=$((${VM_BOOTS:-0} + 1)) # one console log per boot of this run
    rm -f "${VM_WORK:?}/qemu.pid" "${VM_WORK:?}/monitor.sock" "${VM_WORK:?}/agent.sock"
    qemu-system-x86_64 \
        -machine pc,accel=kvm -cpu host -m "$VM_MEM" -smp "$VM_CPUS" \
        -global PIIX4_PM.disable_s3=0 \
        -drive file="$VM_WORK/disk.qcow2",if=virtio \
        -drive file="$VM_WORK/seed.iso",if=virtio,format=raw,readonly=on \
        -netdev user,id=n0,hostfwd=tcp:127.0.0.1:"$VM_SSH_PORT"-:22 \
        -device virtio-net-pci,netdev=n0,id=nic0 \
        -display none -serial file:"$VM_WORK/console-$VM_BOOTS.log" \
        -device virtio-serial \
        -chardev socket,path="$VM_WORK/agent.sock",server=on,wait=off,id=qga \
        -device virtserialport,chardev=qga,name=org.qemu.guest_agent.0 \
        -monitor unix:"$VM_WORK/monitor.sock",server,nowait \
        -daemonize -pidfile "$VM_WORK/qemu.pid"
    vm_log "booted"
}

vm_ssh() {
    ssh -q -i "$VM_WORK/id_vm" -p "$VM_SSH_PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        ttp@127.0.0.1 "$@"
}

# Control remains available when an injected fault deliberately blocks SSH.
# Reuse the bounded QGA implementation already used by the VPN qualification.
vm_guest() {
    local module_dir
    module_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../vpn" && pwd)
    python3 - "$module_dir" "$VM_WORK/agent.sock" "$1" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from qemu import Agent
code, output = Agent(Path(sys.argv[2])).run(sys.argv[3], timeout=30, check=False)
print(output, end='')
raise SystemExit(code)
PY
}

# Wait until the guest answers over SSH and cloud-init has finished.
vm_wait_ready() {
    local deadline=$((SECONDS + ${1:-300}))
    until vm_ssh true 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || { vm_log "no SSH within ${1:-300}s"; return 1; }
        sleep 3
    done
    # As root: on Fedora `cloud-init status` cannot read its own state as an
    # ordinary user and `--wait` then waits forever. Bounded all the same.
    local status_code=0 attempt last="$VM_WORK/cloud-init.last"
    vm_ssh 'sudo timeout 900 cloud-init status --wait --long' >"$last" 2>&1 || status_code=$?
    cat "$last" >"$VM_WORK/cloud-init.txt"
    # While cloud-init still reports itself running, `status` also asks systemd
    # about its units and calls any reply other than enabled/static, or failed,
    # a "systemd unit failure" (cloudinit/cmd/status.py, systemd_failed). A
    # daemon-reload from a package installed in the final stage can produce
    # such a reply for a moment. Ask again: once cloud-init has finished, its own
    # result decides. A unit that really failed keeps failing.
    for attempt in 1 2 3; do
        if [ "$status_code" != 1 ] || ! grep -q "Failed due to systemd unit failure" "$last"; then
            break
        fi
        vm_log "cloud-init reported a systemd unit failure while running; asking again ($attempt/3)"
        sleep 5
        status_code=0
        vm_ssh 'sudo timeout 900 cloud-init status --wait --long' >"$last" 2>&1 || status_code=$?
        cat "$last" >>"$VM_WORK/cloud-init.txt"
    done
    # cloud-init uses code 2 for recoverable warnings too. Only the known
    # hostname warning is harmless; verify completion and empty fatal errors.
    if [ "$status_code" = 2 ]; then
        local evidence_code=0
        vm_ssh 'sudo cloud-init status --format json' >"$VM_WORK/cloud-init.json" 2>&1 || evidence_code=$?
        if { [ "$evidence_code" = 0 ] || [ "$evidence_code" = 2 ]; } &&
            python3 "$(dirname "${BASH_SOURCE[0]}")/readiness.py" "$VM_WORK/cloud-init.json"; then
            status_code=0
        fi
    fi
    if [ "$status_code" != 0 ]; then
        vm_ssh 'sudo systemctl --failed --no-pager; sudo systemctl show --property=Id,ActiveState,SubState,UnitFileState \
            cloud-final cloud-config cloud-init-network cloud-init-local cloud-init-main
            sudo journalctl -u cloud-final --no-pager -n 100; sudo tail -100 /var/log/cloud-init-output.log' \
            >>"$VM_WORK/cloud-init.txt" 2>&1 || true
        vm_log "guest provisioning failed; see cloud-init.txt"
        return 1
    fi
    vm_log "guest ready"
}

# Send a command to the QEMU monitor (e.g. system_wakeup, system_powerdown, quit).
vm_monitor() {
    python3 - "$VM_WORK/monitor.sock" "$1" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2); s.recv(4096)
s.sendall(sys.argv[2].encode() + b"\n"); time.sleep(0.5)
print(s.recv(4096).decode(errors="replace"))
PY
}

# Record the guest's traffic into $VM_WORK/<name>.pcap from now until
# vm_capture_stop. Headers only (maxlen): enough to say where a packet went and
# on what port. Continuous fault evidence explicitly requests complete frames.
vm_capture_start() {
    vm_monitor "object_add filter-dump,id=cap,netdev=${VM_NETDEV:-n0},file=$VM_WORK/$1.pcap,maxlen=${VM_CAPTURE_MAXLEN:-128}" >/dev/null
    vm_log "capturing to $1.pcap"
}

vm_capture_stop() {
    vm_monitor "object_del cap" >/dev/null
    vm_log "capture stopped"
}

# Move the guest to a different network, as a laptop does between two places:
# unplug the NIC, and plug a new one into a user network on subnet $1 (e.g.
# 192.168.77.0/24). The guest sees a new link and must acquire a new lease.
# A capture is attached to one network. Without $2, stop it first. With $2,
# the running capture is handed over: it is stopped once the old NIC is gone
# and capture $2 starts on the new network before its NIC exists, so nothing
# the guest sends falls between the two files.
vm_swap_network() {
    local next="n$((${VM_NETDEV#n} + 1))"
    local deadline=$((SECONDS + 30))
    vm_monitor "device_del nic0" >/dev/null
    # The unplug is asynchronous: the guest has to release the device. Until
    # QEMU no longer lists it, the old network can still carry traffic.
    # A reply without the netdev listing proves nothing, so it is asked again.
    local listing
    while :; do
        listing="$(vm_monitor "info network")"
        if grep -q "type=user" <<<"$listing" && ! grep -q "nic0: index=" <<<"$listing"; then
            break
        fi
        [ "$SECONDS" -lt "$deadline" ] || { vm_log "nic0 still present 30 s after device_del"; return 1; }
        sleep 1
    done
    [ -z "${2:-}" ] || vm_capture_stop
    vm_monitor "netdev_del ${VM_NETDEV:-n0}" >/dev/null
    vm_monitor "netdev_add user,id=$next,net=$1,hostfwd=tcp:127.0.0.1:$VM_SSH_PORT-:22" >/dev/null
    [ -z "${2:-}" ] || VM_NETDEV="$next" vm_capture_start "$2"
    vm_monitor "device_add virtio-net-pci,netdev=$next,id=nic0" >/dev/null
    VM_NETDEV="$next"
    vm_log "guest moved to $1 ($next)"
}

# Block until the QEMU process has exited (guest poweroff, or `quit`).
vm_wait_exit() {
    local pid deadline=$((SECONDS + ${1:-120}))
    pid="$(cat "$VM_WORK/qemu.pid" 2>/dev/null || true)"
    [ -n "$pid" ] || return 0
    while kill -0 "$pid" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || { vm_log "QEMU still running after ${1:-120}s"; return 1; }
        sleep 1
    done
}

vm_kill() {
    local pid
    pid="$(cat "$VM_WORK/qemu.pid" 2>/dev/null || true)"
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
    fi
    vm_wait_exit 30 || true
}

# Copy the working tree into the guest and install TTP the way the integration
# containers do: a venv with the package installed from source.
vm_install_ttp() {
    local src="$1"
    # Only what git considers part of the tree (tracked, plus new files that are
    # not ignored): the ignored scripts/vms/ holds tens of GB of dev VM images.
    (cd "$src" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -czf -) |
        vm_ssh 'sudo rm -rf /opt/ttp && sudo mkdir -p /opt/ttp && sudo tar -C /opt/ttp -xzf -'
    vm_ssh 'sudo python3 -m venv /opt/ttp/venv && sudo /opt/ttp/venv/bin/pip install -q /opt/ttp \
        && sudo ln -sf /opt/ttp/venv/bin/ttp /usr/local/bin/ttp'
    vm_log "TTP installed: $(vm_ssh 'ttp --version 2>&1 | head -1')"
}

# Everything that says which state the guest is in, as one text report.
vm_snapshot_state() {
    vm_ssh 'sudo bash -s' <<'EOF'
echo "## nft tables";            nft list tables 2>&1
echo "## inet ttp present";      nft list table inet ttp >/dev/null 2>&1 && echo yes || echo no
echo "## /run/ttp";              ls -la /run/ttp 2>&1
echo "## ttp-tor.service";       systemctl is-active ttp-tor 2>&1; systemctl is-enabled ttp-tor 2>&1
echo "## watchdog units";        systemctl list-units --all --no-legend 'ttp*' 2>&1
echo "## resolv.conf mount";     findmnt /etc/resolv.conf 2>&1 || echo "not a mount point"
echo "## resolv.conf";           cat /etc/resolv.conf 2>&1
echo "## ttp status";            ttp status 2>&1 | tail -20
echo "## default route";         ip route show default 2>&1
EOF
}
