# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""``@contextmanager`` functions are annotated ``-> Generator``, never ``-> Iterator`` (#345).

typeshed marks the ``Iterator`` overload of ``contextlib.contextmanager``
deprecated: the decorator calls ``throw()`` and ``close()`` on the generator,
which an ``Iterator`` does not promise. mypy's bundled typeshed does not report
it yet, so this test keeps the next one out of the tree until it does.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
#: Decorator name -> return annotations it must not carry.
FORBIDDEN = {
    "contextmanager": {"Iterator"},
    "asynccontextmanager": {"AsyncIterator"},
}


def _decorator_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _annotation_name(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Subscript):
        node = node.value
    return _decorator_name(node) if node is not None else None


def _violations(source: str, filename: str) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(source, filename)):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        returned = _annotation_name(node.returns)
        for decorator in node.decorator_list:
            name = _decorator_name(decorator)
            if name in FORBIDDEN and returned in FORBIDDEN[name]:
                found.append(f"{filename}:{node.lineno} {node.name}() -> {returned}")
    return found


def test_the_check_finds_an_iterator_annotation() -> None:
    source = "@contextlib.contextmanager\ndef f() -> Iterator[None]:\n    yield\n"
    assert _violations(source, "x.py") == ["x.py:2 f() -> Iterator"]
    assert _violations(source.replace("Iterator[None]", "Generator[None, None, None]"), "x.py") == []


@pytest.mark.parametrize("folder", ["ttp", "scripts", "tests"])
def test_no_contextmanager_is_annotated_as_an_iterator(folder: str) -> None:
    found = [
        violation
        for path in sorted((ROOT / folder).rglob("*.py"))
        for violation in _violations(path.read_text(), str(path.relative_to(ROOT)))
    ]
    assert found == [], "Annotate these -> Generator[T, None, None] (#345):\n" + "\n".join(found)
