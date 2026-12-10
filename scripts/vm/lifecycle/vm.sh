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
#   - QMP gives suspend/wake and hard power-off from outside.
#
# QEMU itself is driven by scripts/vm/harness.py, the harness the VPN
# qualification uses too; this file keeps what is specific to these scenarios:
# the guest images, cloud-init, SSH and the TTP install.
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

VM_HARNESS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/harness.py"
vm_harness() { python3 "$VM_HARNESS" "$VM_WORK" "$@"; }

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
    vm_harness overlay "$VM_WORK/$VM_IMAGE_NAME"
    ssh-keygen -q -t ed25519 -N '' -f "$VM_WORK/id_vm"
    cat >"$VM_WORK/meta-data" <<EOF
instance-id: ttp-lifecycle-$(date +%s)
EOF
    cat >"$VM_WORK/user-data" <<EOF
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
    vm_harness seed
}

# Boot in the background, with no capture: provisioning moves hundreds of MB
# (packages, the source tree) that no scenario needs, and a capture of it once
# grew to 9 GB. Capture only around a scenario, with vm_capture_start/stop.
vm_boot() {
    vm_harness start --memory "$VM_MEM" --cpus "$VM_CPUS" \
        --netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$VM_SSH_PORT-:22" \
        --device virtio-net-pci,netdev=n0,id=nic0
    vm_log "booted"
}

vm_ssh() {
    ssh -q -i "$VM_WORK/id_vm" -p "$VM_SSH_PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        ttp@127.0.0.1 "$@"
}

# Control remains available when an injected fault deliberately blocks SSH.
vm_guest() { vm_harness execute "$1"; }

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

# One human monitor command (e.g. system_wakeup, system_powerdown, quit).
vm_monitor() { vm_harness monitor "$1"; }

# Record the guest's traffic into $VM_WORK/<name>.pcap from now until
# vm_capture_stop. Headers only (maxlen): enough to say where a packet went and
# on what port. Continuous fault evidence explicitly requests complete frames.
vm_capture_start() {
    vm_harness start-capture "$1" --maxlen "${VM_CAPTURE_MAXLEN:-128}"
    vm_log "capturing to $1.pcap"
}

vm_capture_stop() {
    vm_harness stop-capture
    vm_log "capture stopped"
}

# Move the guest to a user network on subnet $1 (e.g. 192.168.77.0/24) by
# replugging its NIC. Without $2, stop the capture first; with $2, the capture
# is handed over to $2.pcap with no gap (see Machine.swap_network).
vm_swap_network() {
    vm_harness swap-network "$1" --hostfwd "tcp:127.0.0.1:$VM_SSH_PORT-:22" \
        ${2:+--capture "$2"} --maxlen "${VM_CAPTURE_MAXLEN:-128}"
    vm_log "guest moved to $1"
}

# Block until the QEMU process has exited (guest poweroff, or `quit`).
vm_wait_exit() {
    vm_harness wait-for-shutdown --timeout "${1:-120}" || { vm_log "QEMU still running after ${1:-120}s"; return 1; }
}

vm_kill() { vm_harness release || true; }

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
# The snapshot as a script, for a guest that SSH cannot reach (vm_harness execute).
vm_snapshot_script() {
    cat <<'EOF'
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

vm_snapshot_state() { vm_snapshot_script | vm_ssh 'sudo bash -s'; }
