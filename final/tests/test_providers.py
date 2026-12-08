"""Scaffold checks for the planned threat-intelligence providers."""

import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_provider_module_exists() -> None:
    assert (PROJECT_ROOT / "threatintel" / "providers.py").is_file()


def test_simulated_fixture_is_labeled_and_has_records() -> None:
    fixture_path = PROJECT_ROOT / "data" / "simulated_reputation.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))

    assert fixture["mode"] == "simulated"
    assert "fabricated" in fixture["notice"].lower()
    assert fixture["records"]