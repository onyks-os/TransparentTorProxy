"""Check that every test or CI job cited as verification still exists (#254).

Usage: traceability.py [ROOT]

Scans docs/security-assessment.md and docs/decisions/*.md for references in
backticks: ``tests/x.py``, ``tests/x.py::test_name``, ``scripts/...`` and
``.github/workflows/x.yml#job-id``. Exits 1 when one points nowhere, and
reports the share of objectives (OBJ-n) and controls (CTL-n) whose
"Verified by" cell starts at system level or above.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REFERENCE = re.compile(r"`((?:tests|scripts)/[\w./-]+\.(?:py|sh)(?:::\w+)?|\.github/workflows/[\w.-]+\.ya?ml#[\w-]+)`")
ROW = re.compile(r"^\| ((?:OBJ|CTL)-\d+) \|.*\| ([^|]*) \|$", re.M)


def dangling(root: Path, reference: str) -> bool:
    """True when *reference* names a file, test function or job that is gone."""
    path, _, name = reference.replace("#", "::").partition("::")
    file = root / path
    if not file.is_file():
        return True
    if not name:
        return False
    if path.startswith(".github/"):
        return re.search(rf"^  {re.escape(name)}:\s*$", file.read_text(), re.M) is None
    return re.search(rf"^\s*(?:async )?def {re.escape(name)}\(", file.read_text(), re.M) is None


def main(argv: list[str]) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parents[1]
    documents = [root / "docs/security-assessment.md", *sorted((root / "docs/decisions").glob("*.md"))]
    broken = [
        f"{doc.relative_to(root)}: {ref}"
        for doc in documents
        for ref in sorted(set(REFERENCE.findall(doc.read_text())))
        if dangling(root, ref)
    ]
    for line in broken:
        print(f"Dangling reference: {line}")
    rows = ROW.findall(documents[0].read_text())
    high = [row for row, cell in rows if cell.startswith(("**system**", "**acceptance**"))]
    print(f"Verified at system level or above: {len(high)} of {len(rows)} objectives and controls")
    return int(bool(broken))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
