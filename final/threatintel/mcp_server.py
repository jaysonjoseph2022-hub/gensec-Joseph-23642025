"""Official MCP server exposing a defensive IP reputation lookup tool."""

from dataclasses import asdict
from typing import Annotated, Protocol

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from threatintel.config import get_threat_intel_mode
from threatintel.models import ThreatIntelligenceResult
from threatintel.providers import (
	AbuseIPDBProvider,
	SimulatedProvider,
	ThreatIntelligenceProviderError,
)
from threatintel.validation import validate_ip_address

SERVER_NAME = "threat-intelligence-server"
"""Stable MCP server name presented during protocol initialization."""

TOOL_NAME = "lookup_ip_reputation"
TOOL_DESCRIPTION = (
	"Look up defensive reputation information for one IPv4 or IPv6 address "
	"using the configured AbuseIPDB or simulated provider. The result labels "
	"its source and marks fictional simulated data explicitly. This tool only "
	"retrieves and explains reputation data; it does not scan or modify hosts."
)


class ReputationProvider(Protocol):
	"""Small interface shared by the live and simulated lookup providers."""

	def lookup_ip_reputation(self, ip_address: str) -> ThreatIntelligenceResult:
		"""Return normalized reputation data for one IP address."""


def create_mcp_server(
	*,
	mode: str | None = None,
	abuseipdb_provider: ReputationProvider | None = None,
	simulated_provider: ReputationProvider | None = None,
) -> FastMCP:
	"""Create the MCP server with one provider selected for this run.

	Optional provider arguments make the server straightforward to test without
	credentials or network access. Production startup selects its mode from the
	``THREAT_INTEL_MODE`` environment variable.
	"""
	selected_mode = get_threat_intel_mode() if mode is None else mode.strip().lower()
	if selected_mode == "simulated":
		provider = simulated_provider or SimulatedProvider()
	elif selected_mode == "abuseipdb":
		provider = abuseipdb_provider or AbuseIPDBProvider()
	else:
		raise ValueError(
			"Threat intelligence mode must be either 'simulated' or 'abuseipdb'."
		)

	server = FastMCP(
		SERVER_NAME,
		instructions=(
			"Use the lookup tool only for defensive threat-intelligence research. "
			"Treat reputation scores as indicators, not proof of malicious activity."
		),
	)

	@server.tool(
		name=TOOL_NAME,
		description=TOOL_DESCRIPTION,
		structured_output=True,
	)
	def lookup_ip_reputation(
		ip_address: Annotated[
			str,
			Field(description="An IPv4 or IPv6 address to investigate."),
		],
	) -> dict[str, str | int | bool | None]:
		"""Return normalized IP reputation fields from the selected provider."""
		validation = validate_ip_address(ip_address)
		if not validation.is_valid:
			raise ValueError(validation.message)
		if selected_mode == "abuseipdb" and not validation.is_allowed_for_live_lookup:
			raise ValueError(validation.message)

		try:
			result = provider.lookup_ip_reputation(validation.address or "")
		except ThreatIntelligenceProviderError as error:
			# Provider exceptions contain only deliberate, user-safe messages.
			raise ValueError(str(error)) from None
		except Exception:  # noqa: BLE001
			# Do not pass unexpected exception text or secrets back to the client.
			raise ValueError(
				"The reputation lookup failed. Provider details were withheld."
			) from None

		return asdict(result)

	return server


mcp = create_mcp_server()


def main() -> None:
	"""Run the MCP server over stdio for a future MCP client to launch."""
	mcp.run(transport="stdio")


if __name__ == "__main__":
	main()