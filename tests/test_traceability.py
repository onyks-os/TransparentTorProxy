"""scripts/traceability.py: references to tests and CI jobs must exist (#254)."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("traceability", ROOT / "scripts/traceability.py")
assert _spec and _spec.loader
traceability = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(traceability)


def test_the_repository_has_no_dangling_reference(capsys: pytest.CaptureFixture[str]) -> None:
    assert traceability.main([str(ROOT)]) == 0, capsys.readouterr().out


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "docs/decisions").mkdir(parents=True)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_a.py").write_text("def test_present():\n    pass\n")
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/ci.yml").write_text("jobs:\n  present:\n    name: x\n")
    return tmp_path


@pytest.mark.parametrize(
    ("reference", "code"),
    [
        ("tests/test_a.py", 0),
        ("tests/test_a.py::test_present", 0),
        (".github/workflows/ci.yml#present", 0),
        ("tests/test_gone.py", 1),
        ("tests/test_a.py::test_gone", 1),
        (".github/workflows/ci.yml#gone", 1),
    ],
)
def test_a_reference_fails_only_when_its_target_is_gone(root: Path, reference: str, code: int) -> None:
    (root / "docs/security-assessment.md").write_text(f"| CTL-1 | x | **unit only**: `{reference}` |\n")
    assert traceability.main([str(root)]) == code


def test_the_share_counts_only_system_and_acceptance(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (root / "docs/security-assessment.md").write_text(
        "| OBJ-1 | a | **acceptance**: x |\n| CTL-1 | b | **system**: y |\n| CTL-2 | c | **unit only**: z |\n"
    )
    traceability.main([str(root)])
    assert "2 of 3" in capsys.readouterr().out
