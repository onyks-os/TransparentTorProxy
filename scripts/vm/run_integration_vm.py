#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""One distribution's integration suite, in a container inside a disposable Fedora kernel VM.

    VM_WORK=/path/to/new/dir [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/run_integration_vm.py debian|fedora|arch

Containers cannot load TTP's host AppArmor policy. Do not grant them the runner's
securityfs or disable its AppArmor protections: the VM gives them a kernel of
their own. This measures distribution userspaces on Fedora's kernel; native
AppArmor enforcement is exercised separately.

Exits with the suite's own status.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from machine import DISTROS, base_image, copy_source, guest_file, log, user_data, wait_ready
from nse import vm

PACKAGES = ("moby-engine", "docker-cli", "docker-buildx", "qemu-guest-agent", "rsync", "python3", "tar")
DISK_BYTES = 20 * 1024**3
DEADLINE = 3000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("userspace", choices=("debian", "fedora", "arch"))
    userspace = parser.parse_args().userspace
    work = Path(os.environ["VM_WORK"]).resolve()
    work.mkdir(mode=0o700)  # refuse the files of another run
    cache = os.environ.get("VM_IMAGE_CACHE")
    host = dataclasses.replace(DISTROS["fedora"], packages=PACKAGES)
    with vm.Machine(
        "integration",
        base_image(work, host, Path(cache) if cache else None),
        work,
        memory=int(os.environ.get("VM_MEM", "4096")),
        cpus=2,
        user_data=user_data(host),
        disk_size=DISK_BYTES,
    ) as m:
        m.start()
        log("booted")
        wait_ready(m, work)
        engine = m.succeed("systemctl start docker && docker info && uname -r && cat /sys/kernel/security/lsm")
        (work / "kernel-and-engine.txt").write_text(engine)
        copy_source(m)
        # In a file, not over the agent: the agent cuts a long output.
        log(f"running the {userspace} suite")
        try:
            code, _ = m.execute(
                "cd /opt/ttp && TTP_DISPOSABLE_VM=1 HOME=/root "
                f"scripts/vm/run_integration_tests.sh {userspace} >/var/tmp/integration.log 2>&1",
                timeout=DEADLINE,
            )
        except TimeoutError:
            log(f"no result within {DEADLINE} s")
            code = 1
        guest_file(m, "/var/tmp/integration.log", work / "integration.log")
        print((work / "integration.log").read_text(errors="replace"), end="", flush=True)
        status, out = m.execute("tar -C /var/tmp -czf /var/tmp/leak-boundary.tar.gz ttp-boundary 2>&1")
        (work / "leak-boundary-export.log").write_text(out)
        if status == 0:
            m.copy_from_machine("/var/tmp/leak-boundary.tar.gz", work / "leak-boundary.tar.gz")
        else:
            code = code or 1
    (work / "exit-code.txt").write_text(f"{code}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
