"""Scaffold checks for the planned agent, skill, and report components."""

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_agent_reporting_and_skill_files_exist() -> None:
    assert (PROJECT_ROOT / "threatintel" / "agent.py").is_file()
    assert (PROJECT_ROOT / "threatintel" / "reporting.py").is_file()
    assert (
        PROJECT_ROOT / "skills" / "threat_intelligence" / "SKILL.md"
    ).is_file()