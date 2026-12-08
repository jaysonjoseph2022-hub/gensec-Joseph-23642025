"""Scaffold checks for the planned IP validation component."""

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_validation_module_exists() -> None:
    assert (PROJECT_ROOT / "threatintel" / "validation.py").is_file()