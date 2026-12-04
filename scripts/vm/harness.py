#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The one QEMU harness of the VM tests: boot, control, capture, network moves.

Every VM scenario (lifecycle, chaos, heal, automap, startup, integration and
the two-VM VPN qualification) drives its guests through this module, from
Python as :class:`Machine` or from bash through the command line at the bottom.
The method names follow the NixOS test driver's ``Machine`` (nixpkgs
``nixos/lib/test-driver``), so the API can move to NSE unchanged (#222).

A machine's state lives in files (``qemu.pid``, the sockets, ``netdev``), so a
bash script can boot a guest in one process and capture or move it in another.
The capture is QEMU's ``filter-dump``: it records the guest's frames below the
guest's own firewall, where the software under test cannot touch them. Guest
commands go over the QEMU guest agent on virtio-serial, never the network
under test. QGA synchronisation follows
https://www.qemu.org/docs/master/interop/qemu-ga-ref.html.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path


def create_overlay(base: Path, destination: Path) -> int:
    """Never shrink a prepared guest when creating its disposable disk."""
    response = subprocess.run(
        ["qemu-img", "info", "--output=json", str(base)],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    info = json.loads(response.stdout)
    size = info.get("virtual-size")
    if info.get("format") != "qcow2" or type(size) is not int or size <= 0:
        raise ValueError("Expected a QCOW2 base with a positive virtual size")
    size = max(size, 8 * 1024**3)
    subprocess.run(
        [
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            str(base.resolve()),
            str(destination),
            str(size),
        ],
        check=True,
        timeout=10,
    )
    return size


def write_seed(directory: Path) -> Path:
    """The cloud-init NoCloud seed from ``user-data`` and ``meta-data`` in ``directory``."""
    seed = directory / "seed.iso"
    subprocess.run(
        ["genisoimage", "-quiet", "-output", str(seed), "-volid", "cidata", "-joliet", "-rock"]
        + [str(directory / name) for name in ("user-data", "meta-data")],
        check=True,
        timeout=60,
    )
    return seed


class Agent:
    def __init__(self, path: Path):
        self.path = path

    def call(self, command: str, arguments: dict | None = None):
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(10)
            stream.connect(str(self.path))
            token = secrets.randbits(52)
            sync = {"execute": "guest-sync-delimited", "arguments": {"id": token}}
            stream.sendall(b"\xff" + json.dumps(sync).encode() + b"\n")
            data = bytearray()

            def receive():
                while b"\n" not in data:
                    block = stream.recv(65536)
                    if not block:
                        raise RuntimeError("QGA closed the control channel")
                    data.extend(block)
                    if len(data) > 16 * 1024 * 1024:
                        raise RuntimeError("QGA response too large")
                line, _, rest = data.partition(b"\n")
                data[:] = rest
                return line

            while True:
                line = receive()
                if b"\xff" not in line:
                    continue
                reply = json.loads(line.rsplit(b"\xff", 1)[1])
                if reply.get("return") == token:
                    break
            request = {"execute": command, "id": token}
            if arguments is not None:
                request["arguments"] = arguments
            stream.sendall(json.dumps(request).encode() + b"\n")
            while True:
                reply = json.loads(receive())
                if reply.get("id") != token:
                    continue
                if "error" in reply:
                    raise RuntimeError(f"{command}: {reply['error']}")
                return reply["return"]

    def run(self, script: str, *, timeout: int = 60, check: bool = True) -> tuple[int, str]:
        # Guest-side timeout also terminates commands if the host loses control.
        pid = self.call(
            "guest-exec",
            {
                "path": "/usr/bin/timeout",
                "arg": [str(timeout), "/bin/bash", "-se"],
                "input-data": base64.b64encode(script.encode()).decode(),
                "capture-output": True,
            },
        )["pid"]
        deadline = time.monotonic() + timeout + 15
        while time.monotonic() < deadline:
            result = self.call("guest-exec-status", {"pid": pid})
            if result.get("exited"):
                if result.get("out-truncated") or result.get("err-truncated"):
                    raise RuntimeError("QGA truncated command evidence")
                output = "".join(
                    base64.b64decode(result.get(key, ""), validate=True).decode(errors="replace")
                    for key in ("out-data", "err-data")
                )
                code = result.get("exitcode", 128 + result.get("signal", 0))
                if check and code:
                    raise RuntimeError(f"Guest command exited {code}:\n{output}")
                return code, output
            time.sleep(0.5)
        raise TimeoutError("Guest command did not finish")


def qmp(path: Path, command: str, arguments: dict | None = None):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(10)
        stream.connect(str(path))
        with stream.makefile("rb") as reader:
            json.loads(reader.readline())  # greeting
            for name, args in (("qmp_capabilities", {}), (command, arguments or {})):
                stream.sendall(json.dumps({"execute": name, "arguments": args, "id": name}).encode() + b"\n")
                while True:
                    reply = json.loads(reader.readline())
                    if reply.get("id") == name:
                        break
                if "error" in reply:
                    raise RuntimeError(f"{name}: {reply['error']}")
            return reply["return"]


class Machine:
    """One QEMU guest, addressed by its working directory.

    ``control`` holds the sockets; it defaults to ``work`` and exists because a
    Unix socket path is limited to 107 bytes, which a deep work directory can
    exceed.
    """

    def __init__(self, work: Path, control: Path | None = None):
        self.work = work
        self.control = control or work
        self.agent = Agent(self.control / "agent.sock")
        self.process: subprocess.Popen | None = None

    @property
    def name(self) -> str:
        return self.work.name

    @property
    def pid(self) -> int | None:
        try:
            return int((self.work / "qemu.pid").read_text())
        except (FileNotFoundError, ValueError):
            return None

    @property
    def netdev(self) -> str:
        """The netdev the guest's ``nic0`` is plugged into; it changes with :meth:`swap_network`."""
        return (self.work / "netdev").read_text().strip()

    def start(
        self,
        *,
        netdevs: Sequence[str],
        devices: Sequence[str],
        memory: int = 2048,
        cpus: int = 2,
        firmware: tuple[Path, Path] | None = None,
    ) -> None:
        """Boot from ``disk.qcow2`` and ``seed.iso`` in the work directory, and
        return once QMP answers. Each boot writes its own ``console-N.log``.

        QEMU runs in its own session, so it outlives a command-line caller.
        """
        boot = 1 + sum(1 for _ in self.work.glob("console-*.log"))
        for stale in ("qmp.sock", "agent.sock"):
            (self.control / stale).unlink(missing_ok=True)
        command = [
            "qemu-system-x86_64",
            "-machine", "pc,accel=kvm", "-cpu", "host", "-m", str(memory), "-smp", str(cpus),
            # S3 lets a scenario suspend the guest; QEMU disables it by default.
            "-global", "PIIX4_PM.disable_s3=0",
            "-display", "none",
            "-drive", f"file={self.work}/disk.qcow2,if=virtio",
            "-drive", f"file={self.work}/seed.iso,if=virtio,format=raw,readonly=on",
            "-serial", f"file:{self.work}/console-{boot}.log",
            "-device", "virtio-serial",
            "-chardev", f"socket,path={self.control}/agent.sock,server=on,wait=off,id=qga",
            "-device", "virtserialport,chardev=qga,name=org.qemu.guest_agent.0",
            "-qmp", f"unix:{self.control}/qmp.sock,server=on,wait=off",
        ]  # fmt: skip
        for netdev in netdevs:
            command += ["-netdev", netdev]
        for device in devices:
            command += ["-device", device]
        if firmware is not None:
            code, variables = firmware
            copy = self.work / "firmware-vars.fd"
            copy.write_bytes(variables.read_bytes())
            command += [
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,unit=1,file={copy}",
            ]  # fmt: skip
        (self.work / "netdev").write_text(netdevs[0].split("id=", 1)[1].split(",", 1)[0] + "\n")
        with (self.work / "qemu.log").open("a") as log:
            self.process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
            )
        (self.work / "qemu.pid").write_text(f"{self.process.pid}\n")
        deadline = time.monotonic() + 20
        while True:
            if not self.is_up():
                raise RuntimeError(f"{self.name}: QEMU exited:\n{(self.work / 'qemu.log').read_text()[-3000:]}")
            try:
                self.status()
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{self.name}: QMP did not answer") from None
                time.sleep(0.2)

    def is_up(self) -> bool:
        """Whether QEMU runs. A zombie (an exited child not yet reaped) does not."""
        if self.process is not None:
            return self.process.poll() is None
        pid = self.pid
        if pid is None:
            return False
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, IndexError):
            return False
        return state != "Z"

    def qmp(self, command: str, arguments: dict | None = None):
        return qmp(self.control / "qmp.sock", command, arguments)

    def send_monitor_command(self, command: str) -> str:
        """A human monitor (HMP) command, carried over QMP."""
        return str(self.qmp("human-monitor-command", {"command-line": command}))

    def status(self) -> str:
        return str(self.qmp("query-status")["status"])

    def wait_for_status(self, expected: set[str], timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while (status := self.status()) not in expected:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{self.name}: status {status}, expected {sorted(expected)}")
            time.sleep(0.5)

    def wait_for_agent(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            if not self.is_up():
                raise RuntimeError(f"{self.name}: QEMU exited; see console and qemu.log")
            try:
                self.agent.call("guest-ping")
                return
            except (OSError, RuntimeError, ValueError):
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{self.name}: QGA unavailable; see console log") from None
                time.sleep(2)

    def execute(self, script: str, *, timeout: int = 60) -> tuple[int, str]:
        """Run a bash script as root in the guest: exit code and stdout followed by stderr."""
        return self.agent.run(script, timeout=timeout, check=False)

    def succeed(self, script: str, *, timeout: int = 60) -> str:
        return self.agent.run(script, timeout=timeout)[1]

    def start_capture(self, name: str, *, netdev: str | None = None, maxlen: int = 128) -> Path:
        """Record ``netdev``'s frames (default: the guest's current network) into ``<name>.pcap``.

        ``maxlen`` keeps the headers only, which is enough to say where a
        packet went; a scenario that reads payloads asks for complete frames.
        """
        path = self.work / f"{name}.pcap"
        arguments = {"qom-type": "filter-dump", "id": "capture", "netdev": netdev or self.netdev}
        self.qmp("object-add", {**arguments, "file": str(path), "maxlen": maxlen})
        return path

    def stop_capture(self) -> None:
        self.qmp("object-del", {"id": "capture"})

    def swap_network(self, subnet: str, *, hostfwd: str, capture: str | None = None, maxlen: int = 128) -> None:
        """Move the guest to a new user network on ``subnet``, as a laptop does between two places.

        ``nic0`` is unplugged and a new one plugged into the new network; the
        guest sees a new link and must take a new lease. A capture belongs to
        one network: without ``capture``, stop it first. With ``capture``, the
        running one is stopped once the old NIC is gone and ``capture`` starts
        on the new network before its NIC exists, so nothing the guest sends
        falls between the two files.
        """
        old = self.netdev
        new = f"n{int(old.removeprefix('n')) + 1}"
        self.qmp("device_del", {"id": "nic0"})
        # The unplug is asynchronous: until QEMU no longer lists the NIC, the
        # old network can still carry traffic. A listing without the netdev
        # proves nothing, so it is asked again.
        deadline = time.monotonic() + 30
        while True:
            listing = self.send_monitor_command("info network")
            if "type=user" in listing and "nic0: index=" not in listing:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{self.name}: nic0 still present 30 s after device_del")
            time.sleep(1)
        if capture:
            self.stop_capture()
        self.send_monitor_command(f"netdev_del {old}")
        self.send_monitor_command(f"netdev_add user,id={new},net={subnet},hostfwd={hostfwd}")
        (self.work / "netdev").write_text(f"{new}\n")
        if capture:
            self.start_capture(capture, maxlen=maxlen)
        self.qmp("device_add", {"driver": "virtio-net-pci", "netdev": new, "id": "nic0"})

    def wait_for_shutdown(self, timeout: float = 120) -> None:
        deadline = time.monotonic() + timeout
        while self.is_up():
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{self.name}: QEMU still running after {timeout:g} s")
            time.sleep(1)

    def release(self) -> None:
        """Stop QEMU: SIGTERM, then SIGKILL if it is still there after 15 s."""
        pid = self.pid
        if pid is None or not self.is_up():
            return
        os.kill(pid, signal.SIGTERM)
        try:
            self.wait_for_shutdown(15)
        except TimeoutError:
            os.kill(pid, signal.SIGKILL)
            self.wait_for_shutdown(5)
        if self.process is not None:
            self.process.wait(timeout=5)


def main(argv: list[str] | None = None) -> int:
    """Command line for bash scenarios: ``harness.py WORK COMMAND [ARGS]``."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("start", help="boot from disk.qcow2 and seed.iso in WORK")
    start.add_argument("--memory", type=int, default=2048)
    start.add_argument("--cpus", type=int, default=2)
    start.add_argument("--netdev", action="append", required=True)
    start.add_argument("--device", action="append", required=True)
    commands.add_parser("overlay", help="WORK/disk.qcow2 over a base image").add_argument("base", type=Path)
    commands.add_parser("seed", help="WORK/seed.iso from WORK/user-data and WORK/meta-data")
    execute = commands.add_parser("execute", help="run a bash script as root over the guest agent")
    execute.add_argument("script")
    execute.add_argument("--timeout", type=int, default=30)
    commands.add_parser("monitor", help="one HMP command").add_argument("line")
    capture = commands.add_parser("start-capture")
    capture.add_argument("name")
    capture.add_argument("--maxlen", type=int, default=128)
    commands.add_parser("stop-capture")
    swap = commands.add_parser("swap-network")
    swap.add_argument("subnet")
    swap.add_argument("--hostfwd", required=True)
    swap.add_argument("--capture")
    swap.add_argument("--maxlen", type=int, default=128)
    commands.add_parser("wait-for-shutdown").add_argument("--timeout", type=float, default=120)
    commands.add_parser("release")
    args = parser.parse_args(argv)
    machine = Machine(args.work)
    if args.command == "start":
        machine.start(netdevs=args.netdev, devices=args.device, memory=args.memory, cpus=args.cpus)
    elif args.command == "overlay":
        create_overlay(args.base, args.work / "disk.qcow2")
    elif args.command == "seed":
        write_seed(args.work)
    elif args.command == "execute":
        code, output = machine.execute(args.script, timeout=args.timeout)
        print(output, end="")
        return code
    elif args.command == "monitor":
        print(machine.send_monitor_command(args.line), end="")
    elif args.command == "start-capture":
        machine.start_capture(args.name, maxlen=args.maxlen)
    elif args.command == "stop-capture":
        machine.stop_capture()
    elif args.command == "swap-network":
        machine.swap_network(args.subnet, hostfwd=args.hostfwd, capture=args.capture, maxlen=args.maxlen)
    elif args.command == "wait-for-shutdown":
        machine.wait_for_shutdown(args.timeout)
    elif args.command == "release":
        machine.release()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, TimeoutError, ValueError) as error:
        print(f"harness: {error}", file=sys.stderr)
        sys.exit(1)
