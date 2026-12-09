# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""An untrusted runtime record never fails without an error (#247).

The module docstring and docs/security-assessment.md (OBJ-5, the integrity of
session state): readers tell absence from corrupt evidence. Whatever bytes the
record holds, ``read`` returns nothing, a well-formed record for this session,
or raises ``StateError``; any other exception would crash ``ttp start``,
``ttp restart`` or the watchdog instead of reporting corrupt evidence.
"""

import json
import os
import uuid
from typing import Any

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from ttp import runtime_records as records
from ttp.exceptions import StateError

CI = settings(
    derandomize=True, max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=10), inner, max_size=4),
    max_leaves=20,
)
envelope_field = st.sampled_from(["schema", "session_id", "boot_id", "written_at", "data"])
contents = st.one_of(
    st.binary(max_size=2000),
    json_values.map(lambda v: json.dumps(v).encode()),
    st.integers(1, records.MAX_RECORD_BYTES).map(lambda n: b"[" * n),
    st.tuples(envelope_field, json_values),
)


@pytest.fixture
def store(tmp_path: Any) -> records.RecordStore:
    result = records.RecordStore(tmp_path / "observations", os.getuid(), os.getgid())
    result.prepare()
    return result


@CI
@given(content=contents)
@example(content=b"[" * 60000)  # escaped as RecursionError before #247
def test_any_record_content_is_a_record_absence_or_state_error(store: records.RecordStore, content: Any) -> None:
    path = store.directory / store._filename("emergency", "s")
    if isinstance(content, tuple):
        store.write("emergency", "s", {})
        payload = json.loads(path.read_bytes())
        payload[content[0]] = content[1]
        content = json.dumps(payload).encode()
    path.write_bytes(content)
    try:
        record = store.read("emergency", "s")
    except StateError:
        return
    if record is not None:
        assert record["schema"] == 1 and record["session_id"] == "s" and isinstance(record["data"], dict)
        uuid.UUID(record["boot_id"])
