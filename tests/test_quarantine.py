# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A quarantined test cannot fail the run until its expiry date, and can after it (#249)."""

import datetime

import pytest

from tests import conftest


class Item:
    def __init__(self, *marks: pytest.MarkDecorator) -> None:
        self.marks = [m.mark for m in marks]

    def get_closest_marker(self, name: str) -> pytest.Mark | None:
        return next((m for m in reversed(self.marks) if m.name == name), None)

    def add_marker(self, marker: pytest.MarkDecorator) -> None:
        self.marks.append(marker.mark)


DAY = datetime.date(2026, 12, 9)


@pytest.mark.parametrize(("until", "xfail"), [("2026-12-09", True), ("2026-12-31", True), ("2026-12-08", False)])
def test_quarantine_lasts_until_its_expiry(until: str, xfail: bool) -> None:
    item = Item(pytest.mark.quarantine(until=until, issue=1))
    conftest.quarantine(item, DAY)  # type: ignore[arg-type]
    mark = item.get_closest_marker("xfail")
    assert (mark is not None) == xfail
    if mark:
        assert mark.kwargs == {"strict": False, "reason": f"quarantined until {until}, flaky issue #1"}


def test_a_quarantine_without_expiry_or_issue_is_an_error() -> None:
    with pytest.raises(KeyError):
        conftest.quarantine(Item(pytest.mark.quarantine(issue=1)), DAY)  # type: ignore[arg-type]
    with pytest.raises(KeyError):
        conftest.quarantine(Item(pytest.mark.quarantine(until="2026-12-31")), DAY)  # type: ignore[arg-type]


def test_an_unmarked_test_is_left_alone() -> None:
    item = Item()
    conftest.quarantine(item, DAY)  # type: ignore[arg-type]
    assert item.marks == []
