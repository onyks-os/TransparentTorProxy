# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""TTP's guests on NSE's QEMU machines (``nse.vm``), for the VM scenarios (#222).

``nse.vm.Machine`` boots, controls (over the guest agent, never the network
under test) and captures. This module adds what is TTP's own: the pinned base
images and their published checksums, the cloud-init that provisions a guest,
the wait for that provisioning, and installing the TTP under test from the
working tree. Each scenario is one Python process holding one machine in a
``with`` block, which kills QEMU and deletes its disks however the run ends.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from nse import vm

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent / "lifecycle"))
from readiness import hostname_warning_only  # noqa: E402

#: Guests get at least this much disk: the cloud images are about 3 GB, too
#: little for Tor, a venv, the packages a scenario installs and its logs.
#: cloud-init's growpart extends the root filesystem at first boot.
MIN_DISK_BYTES = 8 * 1024**3


@dataclass(frozen=True)
class Distro:
    """A pinned cloud image, where its checksum is published, and what to install."""

    url: str
    image: str
    sums: str
    packages: tuple[str, ...]
    selinux: bool = False

    def digest(self, sums_text: str) -> str:
        """The image's ``<algorithm>:<hex>`` from the published checksum list.

        Debian publishes ``<hex>  <name>`` lines; Fedora BSD-style
        ``SHA256 (<name>) = <hex>`` inside a PGP-signed file. Exactly one line
        must name the image, or there is nothing to check against.
        """
        name = re.escape(self.image)
        found = re.findall(rf"^([0-9a-f]{{64,128}})\s+\*?{name}$", sums_text, re.M)
        found += re.findall(rf"^SHA(?:256|512) \({name}\) = ([0-9a-f]{{64,128}})$", sums_text, re.M)
        if len(found) != 1:
            raise vm.MachineError(f"{self.sums} names {self.image} {len(found)} times, not once")
        return {64: "sha256", 128: "sha512"}[len(found[0])] + ":" + found[0]


DISTROS = {
    "debian": Distro(
        url="https://cloud.debian.org/images/cloud/trixie/20261103-2651",
        image="debian-13-genericcloud-amd64-20261103-2651.qcow2",
        sums="SHA512SUMS",
        packages=(
            "nftables",
            "tor",
            "apparmor",
            "qemu-guest-agent",
            "python3-venv",
            "python3-pip",
            "curl",
            "rsync",
            "iproute2",
        ),
    ),
    "fedora": Distro(
        url="https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images",
        image="Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
        sums="Fedora-Cloud-44-1.7-x86_64-CHECKSUM",
        packages=(
            "nftables",
            "tor",
            "qemu-guest-agent",
            "python3",
            "python3-pip",
            "curl",
            "rsync",
            "iproute",
            "NetworkManager",
        ),
        selinux=True,
    ),
}


def log(message: str) -> None:
    """Progress on stderr, timestamped like the bash harness did."""
    print(f"[vm {time.strftime('%T')}] {message}", file=sys.stderr, flush=True)


def _download(url: str, target: Path, timeout: float) -> None:
    # Both mirrors redirect; urllib follows. Three attempts for a dropped transfer.
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response, target.open("wb") as out:
                while block := response.read(1 << 20):
                    out.write(block)
            return
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2)


def base_image(work: Path, distro: Distro, cache: Path | None = None) -> Path:
    """The verified base image in *work*; ``MIN_DISK_BYTES`` is the machine's ``disk_size``.

    Downloaded once (or copied from *cache*), then checked against the
    published checksum on every run.
    """
    work.mkdir(parents=True, exist_ok=True)
    sums = work / distro.sums
    _download(f"{distro.url}/{distro.sums}", sums, timeout=60)
    digest = distro.digest(sums.read_text())
    base = work / distro.image
    try:
        vm.verify_image(base, digest=digest)
    except (OSError, vm.MachineError):
        if cache is not None:
            log("copying cached image; published checksum verification still required")
            subprocess.run(["cp", "--reflink=auto", "--", str(cache), str(base)], check=True)
        else:
            log(f"downloading {distro.image}")
            _download(f"{distro.url}/{distro.image}", base, timeout=900)
        vm.verify_image(base, digest=digest)
    log(f"{distro.image}: {digest}")
    return base


#: The policy confines the guest agent, and every command with it. SELinux stays
#: enforcing: the agent runs in the domain, and with the umask, of an administrator's
#: login, so `ttp` is measured as it is used. That domain cannot be entered through a
#: file with the agent's own label, hence the chcon. cloud-init runs this at every
#: boot: only the first may restart the agent, or a later one cuts a command short.
UNCONFINED_AGENT = """\
bootcmd:
  - |
    [ -e /etc/systemd/system/qemu-guest-agent.service.d/unconfined.conf ] && exit 0
    mkdir -p /etc/systemd/system/qemu-guest-agent.service.d
    printf '[Service]\\nSELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\\nUMask=0022\\n' \\
        > /etc/systemd/system/qemu-guest-agent.service.d/unconfined.conf
    chcon -t bin_t /usr/bin/qemu-ga
    systemctl daemon-reload
    systemctl try-restart qemu-guest-agent"""


def user_data(distro: Distro) -> str:
    """cloud-init: the packages, and the guest agent started (all control goes through it)."""
    return "\n".join(
        [
            "#cloud-config",
            *([UNCONFINED_AGENT] if distro.selinux else []),
            "preserve_hostname: true",
            # The ordinary, non-bypassed user the scenarios' streams run as.
            "users:",
            "  - name: ttp",
            "    shell: /bin/bash",
            "package_update: true",
            f"packages: [{', '.join(distro.packages)}]",
            "runcmd:",
            "  - [systemctl, start, qemu-guest-agent]",
            "",
        ]
    )


def _wait_for_commands(m: vm.Machine, timeout: float = 120) -> None:
    """Wait until the guest agent may run commands. On SELinux it answers before it
    may, and is restarted meanwhile (UNCONFINED_AGENT): a call then gets no reply."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            if m.execute("cloud-init --version", timeout=30)[0] == 0:
                return
        except (OSError, TimeoutError, vm.MachineError) as exc:
            log(f"the guest agent dropped a command: {exc}")
        if time.monotonic() > deadline:
            raise vm.MachineError(f"the guest agent runs no command after {timeout:g} s")
        time.sleep(1)


def wait_ready(m: vm.Machine, work: Path, timeout: float = 900) -> None:
    """Wait for the guest agent, then for cloud-init to finish without a real error.

    ``cloud-init status --wait`` exits 2 for recoverable warnings too; only the
    known hostname warning is accepted (readiness.py). While cloud-init still
    runs it reports any odd unit state as a "systemd unit failure", which a
    daemon-reload from a package installed in its final stage can cause for a
    moment: asked again up to three times (#235). A unit that really failed
    keeps failing.
    """
    m.wait_for_agent(timeout)
    _wait_for_commands(m)
    report = work / "cloud-init.txt"
    status, out = m.execute("timeout 900 cloud-init status --wait --long 2>&1", timeout=960)
    report.write_text(out)
    for attempt in range(1, 4):
        if status != 1 or "Failed due to systemd unit failure" not in out:
            break
        log(f"cloud-init reported a systemd unit failure while running; asking again ({attempt}/3)")
        time.sleep(5)
        status, out = m.execute("timeout 900 cloud-init status --wait --long 2>&1", timeout=960)
        with report.open("a") as stream:
            stream.write(out)
    if status == 2:
        code, evidence = m.execute("cloud-init status --format json")
        (work / "cloud-init.json").write_text(evidence)
        try:
            if code in (0, 2) and hostname_warning_only(json.loads(evidence)):
                status = 0
        except ValueError:
            pass
    if status != 0:
        _code, failed = m.execute(
            "systemctl --failed --no-pager; journalctl -u cloud-final --no-pager -n 100; "
            "tail -100 /var/log/cloud-init-output.log",
        )
        with report.open("a") as stream:
            stream.write(failed)
        raise vm.MachineError("guest provisioning failed; see cloud-init.txt")
    log("guest ready")


def copy_source(m: vm.Machine, source: Path = ROOT) -> None:
    """Copy the working tree under test to /opt/ttp.

    Only what git considers part of the tree (tracked, plus new files that are
    not ignored): the ignored scripts/vms/ holds tens of GB of dev VM images.
    """
    with tempfile.TemporaryDirectory() as scratch:
        tarball = Path(scratch) / "ttp.tar.gz"
        files = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=source,
            check=True,
            capture_output=True,
        ).stdout
        subprocess.run(["tar", "--null", "-T", "-", "-czf", str(tarball)], cwd=source, input=files, check=True)
        m.copy_from_host(tarball, "/var/tmp/ttp.tar.gz")
    m.succeed(
        "rm -rf /opt/ttp && mkdir -p /opt/ttp && tar -C /opt/ttp -xzf /var/tmp/ttp.tar.gz && rm /var/tmp/ttp.tar.gz"
    )


def install_ttp(m: vm.Machine, source: Path = ROOT) -> None:
    """Install the working tree under test in /opt/ttp, with its own venv."""
    copy_source(m, source)
    m.succeed(
        "python3 -m venv /opt/ttp/venv && /opt/ttp/venv/bin/pip install -q /opt/ttp && ln -sf /opt/ttp/venv/bin/ttp /usr/local/bin/ttp",
        timeout=900,
    )
    log("TTP installed: " + m.succeed("/opt/ttp/venv/bin/python -c 'import ttp; print(ttp.__version__)'").strip())


def install_package(m: vm.Machine, package: Path, work: Path) -> None:
    """Install a .deb with apt, so its dependencies and maintainer scripts apply."""
    m.copy_from_host(package, "/var/tmp/ttp.deb")
    status, out = m.execute(
        "apt-get update -qq 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /var/tmp/ttp.deb 2>&1",
        timeout=900,
    )
    (work / "install.log").write_text(out)
    if status != 0:
        raise vm.MachineError(f"{package.name} did not install; see install.log")
    log(f"installed {package.name}; account: {m.execute('getent passwd ttp-watchdog')[1].strip() or 'none'}")


def guest_file(m: vm.Machine, path: str, target: Path) -> None:
    """Copy a guest file to the host; a missing one leaves a note instead of failing the collection."""
    try:
        m.copy_from_machine(path, target)
    except vm.MachineError as exc:
        target.write_text(f"not collected: {exc}\n")
