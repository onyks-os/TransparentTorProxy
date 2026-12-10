# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Hold application sockets open across a teardown (L02).

Runs in the guest as the unprivileged, non-bypassed user, until SIGTERM:

    live_sockets.py HOST PORT

Two shapes, both seen to outlive a teardown before 0.5.0 closed redirected
sockets (SOCK_DESTROY):

* orphans: a client that closes with unread data queued leaves the kernel
  retransmitting its FIN, with no process behind it;
* live connections: a client that keeps sending, a byte every half second,
  and ignores errors, as an application that does not notice would.

With TTP running, every connect is redirected to Tor's TransPort and succeeds
locally; nothing of them is on the wire. Without TTP the connects go out, and
that is the positive control. Each socket's local port is printed.
"""

from __future__ import annotations

import signal
import socket
import sys
import time


def main(host: str, port: int) -> None:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    for _ in range(4):
        orphan = socket.socket()
        orphan.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        orphan.settimeout(3)
        try:
            orphan.connect((host, port))
            print("orphan", orphan.getsockname()[1], flush=True)
            orphan.setblocking(False)
            for _ in range(256):
                orphan.send(b"x" * 65536)
        except OSError:
            pass
        orphan.close()
    live = []
    for _ in range(4):
        client = socket.socket()
        client.settimeout(3)
        try:
            client.connect((host, port))
            print("live", client.getsockname()[1], flush=True)
        except OSError as exc:
            print("connect", exc, flush=True)
        client.setblocking(False)
        live.append(client)
    while True:
        for client in live:
            try:
                client.send(b"x")
            except OSError:
                pass
        time.sleep(0.5)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
