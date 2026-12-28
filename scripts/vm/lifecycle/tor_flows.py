# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The connections tor_loss.py keeps open while Tor fails (T01, T05). Runs in the guest.

    tor_flows.py download NAME PATH       one endless HTTP download
    tor_flows.py sockets HOST PORT        connections to end once Tor is gone

``download`` asks for NAME's address as any program's DNS query would and reads PATH
slowly (20 kB/s: the server is a public one). It starts again when the file ends or
the connection fails. Each second it prints the bytes so far.

``sockets`` opens six connections and sends nothing on four of them. On SIGUSR1 two of
those close normally (FIN) and two abort (RST); the other two keep sending, as an
upload that ignores errors. It prints each one's TCP state just before it ends it: a
connection the kernel had already closed tests nothing.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import sys
import time

STATES = {1: "ESTABLISHED", 4: "FIN-WAIT1", 5: "FIN-WAIT2", 6: "TIME-WAIT", 7: "CLOSED", 8: "CLOSE-WAIT"}


def emit(**fields: object) -> None:
    print(json.dumps({"boottime": time.clock_gettime(time.CLOCK_BOOTTIME), **fields}), flush=True)


def resolve(name: str) -> str:
    """NAME's IPv4 address, from a plain DNS query to a public resolver, which TTP redirects to Tor."""
    ident = os.urandom(2)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    query = ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.connect(("1.1.1.1", 53))
        sock.send(query)
        answer = sock.recv(4096)
    # The address is the last record: an alias comes before it, and nothing after.
    if answer[:2] != ident or answer[3] & 15 or answer[6:8] == b"\0\0" or answer[8:12] != bytes(4):
        raise OSError("no address in the DNS answer")
    return socket.inet_ntoa(answer[-4:])


def download(name: str, path: str) -> None:
    total, printed = 0, 0.0
    while True:
        try:
            address = resolve(name)
            emit(event="address", address=address)
            with socket.socket() as sock:
                # A small window, or the kernel would take the file faster than it is read.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                # Without a byte for this long the connection is dead to its program.
                sock.settimeout(30)
                sock.connect((address, 80))
                sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                head = sock.recv(2048)
                if b" 200 " not in head.split(b"\r\n", 1)[0]:
                    raise OSError(f"the server answered {head[:60]!r}")
                while block := sock.recv(2048):
                    total += len(block)
                    if time.monotonic() - printed >= 1:
                        printed = time.monotonic()
                        emit(event="bytes", total=total)
                    time.sleep(0.1)
                raise OSError("closed by the other side")
        except OSError as exc:
            emit(event="lost", error=str(exc))
            time.sleep(1)


def state(sock: socket.socket) -> str:
    code = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    return STATES.get(code, str(code))


def sockets(host: str, port: int) -> None:
    told: list[int] = []
    signal.signal(signal.SIGUSR1, lambda *_: told.append(1))
    opened = [socket.create_connection((host, port), timeout=20) for _ in range(6)]
    emit(event="open", ports=[sock.getsockname()[1] for sock in opened])
    closing, aborting, sending = opened[:2], opened[2:4], opened[4:]
    for sock in sending:
        sock.setblocking(False)
    while True:
        for sock in sending:
            try:
                sock.send(b"x" * 1024)
            except OSError:
                pass
        if told and closing:
            time.sleep(0.5)  # for Tor's own end of the connections to be gone
            for sock in closing:
                emit(event="close", state=state(sock))
                sock.close()
            for sock in aborting:
                emit(event="abort", state=state(sock))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock.close()
            closing = aborting = []
        time.sleep(0.2)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if sys.argv[1] == "download":
        download(sys.argv[2], sys.argv[3])
    else:
        sockets(sys.argv[2], int(sys.argv[3]))
