"""Tests for the MCP client using in-memory and stdio SDK transports."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from threatintel.mcp_client import (
	MCPClientConnectionError,
	MCPClientNotConnectedError,
	MCPInvalidResponseError,
	MCPToolCallError,
	MCPToolNotFoundError,
	ThreatIntelligenceMCPClient,
)
from threatintel.mcp_server import create_mcp_server
from threatintel.providers import SimulatedProvider, ThreatIntelligenceProviderError


def _client_for_server(server: FastMCP) -> ThreatIntelligenceMCPClient:
	"""Use the official SDK's in-memory transport for a server instance."""
	return ThreatIntelligenceMCPClient(
		session_context_factory=lambda: create_connected_server_and_client_session(
			server
		)
	)


def _simulated_server() -> FastMCP:
	return create_mcp_server(mode="simulated", simulated_provider=SimulatedProvider())


@pytest.mark.asyncio
async def test_client_initializes_and_discovers_lookup_tool() -> None:
	client = _client_for_server(_simulated_server())

	async with client:
		assert client.is_connected
		assert "lookup_ip_reputation" in client.available_tools

	assert not client.is_connected


@pytest.mark.asyncio
async def test_client_calls_simulated_tool_and_returns_typed_result() -> None:
	client = _client_for_server(_simulated_server())

	async with client:
		result = await client.lookup_ip_reputation("198.51.100.23")

	assert result.ip_address == "198.51.100.23"
	assert result.abuse_confidence_score == 87
	assert result.total_reports == 14
	assert result.source == "simulated"
	assert result.is_simulated is True


@pytest.mark.asyncio
async def test_missing_tool_fails_initialization_and_closes_session() -> None:
	server = FastMCP("server-without-reputation-tool")
	closed: list[bool] = []

	@asynccontextmanager
	async def tracked_session() -> AsyncIterator:
		async with create_connected_server_and_client_session(server) as session:
			try:
				yield session
			finally:
				closed.append(True)

	client = ThreatIntelligenceMCPClient(session_context_factory=tracked_session)
	with pytest.raises(MCPToolNotFoundError, match="lookup_ip_reputation"):
		await client.__aenter__()

	assert closed == [True]
	assert not client.is_connected


@pytest.mark.asyncio
async def test_connection_failure_is_wrapped_without_internal_details() -> None:
	@asynccontextmanager
	async def failed_session() -> AsyncIterator:
		raise OSError("private subprocess launch details")
		yield

	client = ThreatIntelligenceMCPClient(session_context_factory=failed_session)
	with pytest.raises(MCPClientConnectionError) as error:
		await client.__aenter__()

	assert "private subprocess launch details" not in str(error.value)
	assert not client.is_connected


@pytest.mark.asyncio
async def test_tool_error_is_reported_without_server_error_details() -> None:
	class ErrorProvider:
		def lookup_ip_reputation(self, ip_address: str):
			raise ThreatIntelligenceProviderError("hidden provider details")

	server = create_mcp_server(mode="simulated", simulated_provider=ErrorProvider())
	client = _client_for_server(server)

	async with client:
		with pytest.raises(MCPToolCallError) as error:
			await client.lookup_ip_reputation("8.8.8.8")

	assert "hidden provider details" not in str(error.value)


@pytest.mark.asyncio
async def test_invalid_structured_result_is_rejected() -> None:
	server = FastMCP("server-with-invalid-result")

	@server.tool(name="lookup_ip_reputation", structured_output=True)
	def invalid_lookup(ip_address: str) -> dict[str, str]:
		return {"ip_address": ip_address}

	client = _client_for_server(server)
	async with client:
		with pytest.raises(MCPInvalidResponseError, match="confidence score"):
			await client.lookup_ip_reputation("8.8.8.8")


@pytest.mark.asyncio
async def test_lookup_requires_an_open_connection() -> None:
	client = ThreatIntelligenceMCPClient()

	with pytest.raises(MCPClientNotConnectedError, match="Connect"):
		await client.lookup_ip_reputation("198.51.100.23")


@pytest.mark.asyncio
async def test_context_exit_closes_in_memory_connection() -> None:
	server = _simulated_server()
	closed: list[bool] = []

	@asynccontextmanager
	async def tracked_session() -> AsyncIterator:
		async with create_connected_server_and_client_session(server) as session:
			try:
				yield session
			finally:
				closed.append(True)

	client = ThreatIntelligenceMCPClient(session_context_factory=tracked_session)
	async with client:
		assert client.is_connected
		await client.lookup_ip_reputation("203.0.113.42")

	assert closed == [True]
	assert not client.is_connected


@pytest.mark.asyncio
async def test_connection_closes_when_lookup_raises() -> None:
	class ErrorProvider:
		def lookup_ip_reputation(self, ip_address: str):
			raise ThreatIntelligenceProviderError("simulated provider failure")

	server = create_mcp_server(mode="simulated", simulated_provider=ErrorProvider())
	closed: list[bool] = []

	@asynccontextmanager
	async def tracked_session() -> AsyncIterator:
		async with create_connected_server_and_client_session(server) as session:
			try:
				yield session
			finally:
				closed.append(True)

	client = ThreatIntelligenceMCPClient(session_context_factory=tracked_session)
	with pytest.raises(MCPToolCallError):
		async with client:
			await client.lookup_ip_reputation("8.8.8.8")

	assert closed == [True]
	assert not client.is_connected


@pytest.mark.asyncio
async def test_stdio_integration_launches_real_simulated_server() -> None:
	"""Launch the actual module and communicate through SDK stdio transport."""
	client = ThreatIntelligenceMCPClient(
		server_env={"THREAT_INTEL_MODE": "simulated"}
	)

	async with client:
		result = await client.lookup_ip_reputation("198.51.100.23")

	assert result.ip_address == "198.51.100.23"
	assert result.abuse_confidence_score == 87
	assert result.is_simulated is True