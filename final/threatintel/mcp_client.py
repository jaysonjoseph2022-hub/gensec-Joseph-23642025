"""Asynchronous client for the project's stdio threat-intelligence MCP server."""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import (
	AbstractAsyncContextManager,
	AsyncExitStack,
	asynccontextmanager,
)
from pathlib import Path
from types import TracebackType
from typing import Self

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from threatintel.models import ThreatIntelligenceResult

SERVER_MODULE = "threatintel.mcp_server"
TOOL_NAME = "lookup_ip_reputation"
PROJECT_ROOT = Path(__file__).resolve().parents[1]

LOGGER = logging.getLogger(__name__)
if not LOGGER.handlers:
	_handler = logging.StreamHandler(sys.stderr)
	_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
	LOGGER.addHandler(_handler)
	LOGGER.setLevel(logging.INFO)
LOGGER.propagate = False


class MCPClientError(Exception):
	"""Base class for expected MCP client failures."""


class MCPClientConnectionError(MCPClientError):
	"""Raised when the client cannot launch or initialize the MCP server."""


class MCPClientNotConnectedError(MCPClientError):
	"""Raised when a tool is called before the client has connected."""


class MCPToolNotFoundError(MCPClientError):
	"""Raised when the connected server does not expose the expected tool."""


class MCPToolCallError(MCPClientError):
	"""Raised when the server reports a tool-call failure."""


class MCPInvalidResponseError(MCPClientError):
	"""Raised when the tool result is missing or has invalid structured fields."""


SessionContextFactory = Callable[
	[], AbstractAsyncContextManager[ClientSession]
]


@asynccontextmanager
async def _stdio_session(
	parameters: StdioServerParameters,
) -> AsyncIterator[ClientSession]:
	"""Own the stdio process and its ClientSession as one async context."""
	async with (
		stdio_client(parameters) as (read_stream, write_stream),
		ClientSession(read_stream, write_stream) as session,
	):
		yield session


class ThreatIntelligenceMCPClient:
	"""Reusable async client that launches and communicates with the MCP server.

	Use it with ``async with`` so the session and child process are always closed,
	including when initialization or a lookup raises an exception.
	"""

	def __init__(
		self,
		*,
		server_env: Mapping[str, str] | None = None,
		session_context_factory: SessionContextFactory | None = None,
	) -> None:
		"""Create a client.

		Args:
			server_env: Optional environment overrides for the launched server.
			session_context_factory: Optional SDK session context for tests. When
				omitted, the client launches ``python -m threatintel.mcp_server``.
		"""
		self._server_env = dict(server_env or {})
		self._session_context_factory = session_context_factory
		self._exit_stack: AsyncExitStack | None = None
		self._session: ClientSession | None = None
		self._available_tools: frozenset[str] = frozenset()

	@property
	def is_connected(self) -> bool:
		"""Whether this client currently owns an initialized MCP session."""
		return self._session is not None

	@property
	def available_tools(self) -> frozenset[str]:
		"""Tool names discovered during the most recent successful connection."""
		return self._available_tools

	async def __aenter__(self) -> Self:
		"""Launch/connect to the server, initialize MCP, and discover its tools."""
		if self._exit_stack is not None:
			raise MCPClientError("This MCP client is already connected.")

		self._exit_stack = AsyncExitStack()
		await self._exit_stack.__aenter__()
		try:
			factory = self._session_context_factory or self._create_stdio_context
			self._session = await self._exit_stack.enter_async_context(factory())
			await self._session.initialize()
			tool_list = await self._session.list_tools()
			self._available_tools = frozenset(tool.name for tool in tool_list.tools)
			if TOOL_NAME not in self._available_tools:
				raise MCPToolNotFoundError(
					f"The MCP server does not provide the required {TOOL_NAME} tool."
				)
		except MCPClientError:
			await self.aclose()
			raise
		except Exception:  # noqa: BLE001
			await self.aclose()
			LOGGER.warning("Could not connect to or initialize the MCP server.")
			raise MCPClientConnectionError(
				"Could not start or initialize the threat-intelligence MCP server."
			) from None

		LOGGER.info("Connected to MCP server; discovered %d tool(s).", len(self._available_tools))
		return self

	async def __aexit__(
		self,
		exc_type: type[BaseException] | None,
		exc: BaseException | None,
		traceback: TracebackType | None,
	) -> None:
		"""Close the MCP session and its stdio subprocess."""
		await self.aclose()

	async def aclose(self) -> None:
		"""Close resources safely; repeated calls are harmless."""
		exit_stack = self._exit_stack
		self._exit_stack = None
		self._session = None
		self._available_tools = frozenset()
		if exit_stack is None:
			return
		try:
			await exit_stack.aclose()
		except Exception:  # noqa: BLE001
			# Do not leak subprocess arguments or environment values in logs.
			LOGGER.warning("An error occurred while closing the MCP connection.")

	async def lookup_ip_reputation(
		self, ip_address: str
	) -> ThreatIntelligenceResult:
		"""Call the server tool and return its validated normalized result."""
		if self._session is None:
			raise MCPClientNotConnectedError(
				"Connect to the MCP server before requesting a lookup."
			)
		if TOOL_NAME not in self._available_tools:
			raise MCPToolNotFoundError(
				f"The MCP server does not provide the required {TOOL_NAME} tool."
			)

		try:
			tool_result = await self._session.call_tool(
				TOOL_NAME,
				{"ip_address": ip_address},
			)
		except Exception:  # noqa: BLE001
			LOGGER.warning("The MCP reputation tool call could not be completed.")
			raise MCPToolCallError(
				"The MCP server could not complete the reputation lookup."
			) from None

		if tool_result.isError:
			LOGGER.warning("The MCP reputation tool returned an error.")
			raise MCPToolCallError(
				"The MCP server reported that the reputation lookup failed."
			)
		return _parse_structured_result(tool_result.structuredContent)

	def _create_stdio_context(
		self,
	) -> AbstractAsyncContextManager[ClientSession]:
		"""Build the stdio launch parameters for the existing server module."""
		environment = os.environ.copy()
		environment.update(self._server_env)
		parameters = StdioServerParameters(
			command=sys.executable,
			args=["-m", SERVER_MODULE],
			cwd=str(PROJECT_ROOT),
			env=environment,
		)
		return _stdio_session(parameters)


def _parse_structured_result(value: object) -> ThreatIntelligenceResult:
	"""Validate the MCP result shape before exposing it as a Python model."""
	if not isinstance(value, Mapping):
		raise MCPInvalidResponseError(
			"The MCP tool did not return a structured reputation result."
		)

	ip_address = value.get("ip_address")
	score = value.get("abuse_confidence_score")
	reports = value.get("total_reports")
	country_code = value.get("country_code")
	isp = value.get("isp")
	last_reported_at = value.get("last_reported_at")
	source = value.get("source")
	is_simulated = value.get("is_simulated")

	if not isinstance(ip_address, str) or not ip_address:
		raise MCPInvalidResponseError("The MCP result contains an invalid IP address.")
	if type(score) is not int or not 0 <= score <= 100:
		raise MCPInvalidResponseError("The MCP result contains an invalid confidence score.")
	if type(reports) is not int or reports < 0:
		raise MCPInvalidResponseError("The MCP result contains an invalid report count.")
	if country_code is not None and not isinstance(country_code, str):
		raise MCPInvalidResponseError("The MCP result contains an invalid country code.")
	if isp is not None and not isinstance(isp, str):
		raise MCPInvalidResponseError("The MCP result contains an invalid ISP.")
	if last_reported_at is not None and not isinstance(last_reported_at, str):
		raise MCPInvalidResponseError("The MCP result contains an invalid report date.")
	if source not in ("abuseipdb", "simulated"):
		raise MCPInvalidResponseError("The MCP result contains an unknown data source.")
	if type(is_simulated) is not bool:
		raise MCPInvalidResponseError("The MCP result is missing its simulation marker.")
	if (source == "simulated") != is_simulated:
		raise MCPInvalidResponseError("The MCP result has inconsistent source markers.")

	return ThreatIntelligenceResult(
		ip_address=ip_address,
		abuse_confidence_score=score,
		total_reports=reports,
		country_code=country_code,
		isp=isp,
		last_reported_at=last_reported_at,
		source=source,
		is_simulated=is_simulated,
	)