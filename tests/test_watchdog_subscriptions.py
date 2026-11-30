# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""The watchdog's event subscriptions: setup, containment of a failed setup, cleanup."""

from unittest.mock import MagicMock, patch

import pytest

from ttp.watchdog.subscriptions import EventSubscriptions


@pytest.fixture
def mock_kernel():
    """Mock OS level dependencies (sockets, inotify, ctypes, and system calls)."""
    mock_sock = MagicMock()
    mock_libc = MagicMock()
    mock_libc.inotify_init.return_value = 99
    mock_libc.inotify_add_watch.return_value = 1
    mock_libc.inotify_rm_watch.return_value = 0

    with (
        patch("socket.socket", return_value=mock_sock),
        patch("ctypes.CDLL", return_value=mock_libc),
        patch("ctypes.util.find_library", return_value="libc.so.6"),
        patch("os.set_blocking"),
        patch("os.close"),
        patch("ttp.watchdog.subscriptions.trigger_emergency_killswitch") as mock_killswitch,
    ):
        yield {
            "sock": mock_sock,
            "libc": mock_libc,
            "killswitch": mock_killswitch,
        }


def test_initialize_success(mock_kernel):
    """open() subscribes to netlink and inotify."""
    events = EventSubscriptions()
    events.open()
    assert events.netlink_socket is not None
    assert events.inotify_fd == 99


def test_initialize_failure(mock_kernel):
    """A netlink failure engages the killswitch, then raises."""
    mock_kernel["sock"].bind.side_effect = OSError("mock bind error")

    events = EventSubscriptions()
    with pytest.raises(OSError, match="mock bind error"):
        events.open()
    # Verify emergency killswitch was triggered
    mock_kernel["killswitch"].assert_called_once_with("firewall", "Netlink setup failure: mock bind error")


def test_shutdown_releases_resources(mock_kernel):
    """close() releases the socket and the inotify descriptor."""
    events = EventSubscriptions()
    events.open()

    sock = events.netlink_socket
    events.close()
    sock.close.assert_called()
    assert events.netlink_socket is None
    assert events.inotify_fd == -1


# ---------------------------------------------------------------------------
# readd_watch and flush_event_buffers are the watchdog's contact with the kernel.
# Every failure here has to degrade quietly: the watchdog losing a watch must
# not take the session down with it, and a half-drained queue must not wedge
# the loop.
# ---------------------------------------------------------------------------


def test_readd_watch_drops_the_old_watches_first(mock_kernel):
    """Stale watch descriptors would leak on every re-add."""
    events = EventSubscriptions()
    events.open()
    libc = mock_kernel["libc"]
    events.wd_real, events.wd_link = 7, 8
    libc.inotify_rm_watch.reset_mock()

    events.readd_watch()

    removed = {c.args[1] for c in libc.inotify_rm_watch.call_args_list}
    assert {7, 8} <= removed


def test_readd_watch_survives_a_watch_that_cannot_be_added(mock_kernel):
    """A negative return is logged, not raised: the loop keeps running."""
    events = EventSubscriptions()
    events.open()
    mock_kernel["libc"].inotify_add_watch.return_value = -1

    events.readd_watch()

    assert events.wd_real == -1
    assert events.wd_link == -1


def test_readd_watch_survives_an_exception_from_the_kernel(mock_kernel):
    """inotify_add_watch raising must not escape into the monitoring loop."""
    events = EventSubscriptions()
    events.open()
    mock_kernel["libc"].inotify_add_watch.side_effect = OSError("ENOSPC")

    events.readd_watch()  # must not raise

    assert events.wd_real == -1


def test_initialize_fires_the_killswitch_when_inotify_cannot_start(mock_kernel):
    """Losing the DNS watch is a fail-closed event, not a silent degradation."""
    mock_kernel["libc"].inotify_init.return_value = -1
    events = EventSubscriptions()

    with pytest.raises(OSError):
        events.open()

    mock_kernel["killswitch"].assert_called_once()
    assert mock_kernel["killswitch"].call_args.args[0] == "dns"


def test_flush_event_buffers_drains_both_queues(mock_kernel):
    """A queue left full re-fires the same event on the next poll."""
    events = EventSubscriptions()
    events.open()
    sock = mock_kernel["sock"]
    sock.recv.side_effect = [b"event", b""]

    with patch("os.read", side_effect=[b"event", b""]) as read:
        events.flush_event_buffers([sock, events.inotify_fd])

    assert sock.recv.call_count == 2
    assert read.call_count == 2


def test_flush_event_buffers_stops_on_would_block(mock_kernel):
    """Non-blocking descriptors signal "empty" by raising, not by returning b''."""
    events = EventSubscriptions()
    events.open()
    sock = mock_kernel["sock"]
    sock.recv.side_effect = BlockingIOError()

    with patch("os.read", side_effect=BlockingIOError()):
        events.flush_event_buffers([sock, events.inotify_fd])  # must not raise


def test_flush_event_buffers_swallows_an_unexpected_read_error(mock_kernel):
    """An unexpected error must not kill the loop mid-drain."""
    events = EventSubscriptions()
    events.open()
    sock = mock_kernel["sock"]
    sock.recv.side_effect = OSError("ECONNRESET")

    with patch("os.read", side_effect=OSError("EBADF")):
        events.flush_event_buffers([sock, events.inotify_fd])  # must not raise


def test_flush_event_buffers_ignores_descriptors_that_are_not_ready(mock_kernel):
    """Only the descriptors select() reported are drained."""
    events = EventSubscriptions()
    events.open()
    sock = mock_kernel["sock"]
    sock.recv.reset_mock()

    with patch("os.read") as read:
        events.flush_event_buffers([])

    sock.recv.assert_not_called()
    read.assert_not_called()


def test_shutdown_releases_every_descriptor(mock_kernel):
    """A leaked watch or socket outlives the session it was monitoring."""
    events = EventSubscriptions()
    events.open()
    events.wd_real, events.wd_link = 3, 4
    libc = mock_kernel["libc"]
    libc.inotify_rm_watch.reset_mock()

    events.close()

    removed = {c.args[1] for c in libc.inotify_rm_watch.call_args_list}
    assert {3, 4} <= removed
    assert events.netlink_socket is None


def test_shutdown_survives_descriptors_that_refuse_to_close(mock_kernel):
    """Teardown is best effort; it must not raise out of the loop's finally."""
    events = EventSubscriptions()
    events.open()
    events.wd_real = 3
    mock_kernel["sock"].close.side_effect = OSError("EBADF")
    mock_kernel["libc"].inotify_rm_watch.side_effect = OSError("EINVAL")

    events.close()  # must not raise

    assert events.netlink_socket is None


def test_the_nftables_group_is_joined_after_bind_not_before(mock_kernel):
    """#81: bind() on a netlink socket sets the group bitmap to the mask it is
    given, so binding with 0 after joining NFNLGRP_NFTABLES undid the join and
    the watchdog never received an nftables event - every tampering was left
    to the 15 s periodic check. Measured in the lifecycle VM with a socket set
    up both ways."""
    events = EventSubscriptions()
    events.open()
    calls = [c for c in mock_kernel["sock"].mock_calls if c[0] in ("bind", "setsockopt")]
    names = [c[0] for c in calls]
    joins = [i for i, c in enumerate(calls) if c[0] == "setsockopt" and c.args[1:] == (1, 7)]
    assert joins, f"NFNLGRP_NFTABLES was never joined: {calls}"
    assert "bind" in names and names.index("bind") < joins[0], f"bind must come first: {names}"
