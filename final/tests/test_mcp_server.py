"""Protocol-level tests for the MCP server without external network access."""

from unittest.mock import Mock

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from threatintel.config import get_threat_intel_mode
from threatintel.mcp_server import (
    SERVER_NAME,
    TOOL_NAME,
    create_mcp_server,
)
from threatintel.models import ThreatIntelligenceResult
from threatintel.providers import ProviderTimeoutError, SimulatedProvider


def _result(ip_address: str = "8.8.8.8") -> ThreatIntelligenceResult:
    return ThreatIntelligenceResult(
        ip_address=ip_address,
        abuse_confidence_score=23,
        total_reports=6,
        country_code="US",
        isp="Example ISP",
        last_reported_at="2026-11-20T12:00:00+00:00",
        source="abuseipdb",
        is_simulated=False,
    )


async def _call_tool(server, ip_address: str):
    """Connect an in-memory SDK client and invoke the one server tool."""
    async with create_connected_server_and_client_session(server) as session:
        return await session.call_tool(TOOL_NAME, {"ip_address": ip_address})


def _error_text(result) -> str:
    return " ".join(
        item.text for item in result.content if hasattr(item, "text")
    )


@pytest.mark.asyncio
async def test_server_initializes_and_registers_named_tool() -> None:
    server = create_mcp_server(mode="simulated")

    assert server.name == SERVER_NAME
    async with create_connected_server_and_client_session(server) as session:
        listed = await session.list_tools()

    assert [tool.name for tool in listed.tools] == [TOOL_NAME]
    assert "defensive reputation" in listed.tools[0].description.lower()
    assert "IPv4 or IPv6" in (
        listed.tools[0].inputSchema["properties"]["ip_address"]["description"]
    )


@pytest.mark.asyncio
async def test_live_public_ipv4_returns_structured_provider_result() -> None:
    provider = Mock()
    provider.lookup_ip_reputation.return_value = _result()
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, "8.8.8.8")

    assert not result.isError
    assert result.structuredContent == {
        "ip_address": "8.8.8.8",
        "abuse_confidence_score": 23,
        "total_reports": 6,
        "country_code": "US",
        "isp": "Example ISP",
        "last_reported_at": "2026-11-20T12:00:00+00:00",
        "source": "abuseipdb",
        "is_simulated": False,
    }
    provider.lookup_ip_reputation.assert_called_once_with("8.8.8.8")


@pytest.mark.asyncio
async def test_environment_mode_selects_abuseipdb_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREAT_INTEL_MODE", "abuseipdb")
    provider = Mock()
    provider.lookup_ip_reputation.return_value = _result()
    server = create_mcp_server(abuseipdb_provider=provider)

    result = await _call_tool(server, "8.8.8.8")

    assert not result.isError
    assert result.structuredContent["source"] == "abuseipdb"
    provider.lookup_ip_reputation.assert_called_once_with("8.8.8.8")


@pytest.mark.asyncio
async def test_live_public_ipv6_is_supported() -> None:
    provider = Mock()
    provider.lookup_ip_reputation.return_value = _result("2001:4860:4860::8888")
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, "2001:4860:4860::8888")

    assert not result.isError
    assert result.structuredContent["ip_address"] == "2001:4860:4860::8888"
    provider.lookup_ip_reputation.assert_called_once_with("2001:4860:4860::8888")


@pytest.mark.asyncio
async def test_simulated_mode_returns_marked_fictional_record() -> None:
    server = create_mcp_server(
        mode="simulated", simulated_provider=SimulatedProvider()
    )

    result = await _call_tool(server, "198.51.100.23")

    assert not result.isError
    assert result.structuredContent["ip_address"] == "198.51.100.23"
    assert result.structuredContent["source"] == "simulated"
    assert result.structuredContent["is_simulated"] is True


@pytest.mark.asyncio
async def test_invalid_ip_is_rejected_before_provider_call() -> None:
    provider = Mock()
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, "not-an-ip")

    assert result.isError
    assert "valid IPv4 or IPv6" in _error_text(result)
    provider.lookup_ip_reputation.assert_not_called()


@pytest.mark.parametrize(
    "ip_address",
    ["192.168.1.1", "127.0.0.1", "240.0.0.1", "224.0.0.1", "fd00::1", "::1"],
)
@pytest.mark.asyncio
async def test_non_public_ip_is_rejected_for_live_provider(ip_address: str) -> None:
    provider = Mock()
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, ip_address)

    assert result.isError
    message = _error_text(result).lower()
    assert "live" in message and "look" in message
    provider.lookup_ip_reputation.assert_not_called()


@pytest.mark.asyncio
async def test_provider_error_is_returned_without_sensitive_details() -> None:
    provider = Mock()
    provider.lookup_ip_reputation.side_effect = ProviderTimeoutError(
        "The AbuseIPDB request timed out. Please try again later."
    )
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, "8.8.8.8")

    assert result.isError
    assert "timed out" in _error_text(result)
    assert "api key" not in _error_text(result).lower()


@pytest.mark.asyncio
async def test_unexpected_provider_error_details_are_withheld() -> None:
    provider = Mock()
    provider.lookup_ip_reputation.side_effect = RuntimeError("secret test detail")
    server = create_mcp_server(mode="abuseipdb", abuseipdb_provider=provider)

    result = await _call_tool(server, "8.8.8.8")

    assert result.isError
    assert "lookup failed" in _error_text(result)
    assert "secret test detail" not in _error_text(result)


def test_mode_defaults_to_simulated_and_rejects_unknown_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("THREAT_INTEL_MODE", raising=False)
    assert get_threat_intel_mode() == "simulated"

    monkeypatch.setenv("THREAT_INTEL_MODE", "invalid")
    with pytest.raises(ValueError, match="THREAT_INTEL_MODE"):
        get_threat_intel_mode()