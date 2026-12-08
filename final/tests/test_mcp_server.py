"""Scaffold checks for the planned MCP server and client components."""

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_mcp_components_exist() -> None:
    package = PROJECT_ROOT / "threatintel"

    assert (package / "mcp_server.py").is_file()
    assert (package / "mcp_client.py").is_file()