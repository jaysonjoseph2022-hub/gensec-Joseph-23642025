"""Interactive and one-shot command-line interface for IP investigations."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Callable, Sequence
from typing import Protocol

from threatintel.agent import (
	AgentConfigurationError,
	AgentInputError,
	AgentInvestigation,
	AgentMCPError,
	AgentModelError,
	MissingGoogleAPIKeyError,
	ThreatIntelligenceAgent,
)
from threatintel.config import get_abuseipdb_api_key, get_threat_intel_mode
from threatintel.reporting import format_report

APPLICATION_NAME = "AI-Powered Threat Intelligence Analyzer"
APPLICATION_DESCRIPTION = (
	"Investigate one IPv4 or IPv6 address using defensive threat intelligence. "
	"The application retrieves provider evidence through its MCP server and "
	"presents a cautious AI-assisted report."
)

LOGGER = logging.getLogger(__name__)
if not LOGGER.handlers:
	_handler = logging.StreamHandler(sys.stderr)
	_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
	LOGGER.addHandler(_handler)
	LOGGER.setLevel(logging.INFO)
LOGGER.propagate = False


class InvestigationAgent(Protocol):
	"""Subset of the AI agent needed by the CLI and its tests."""

	async def investigate_with_evidence(self, question: str) -> AgentInvestigation:
		"""Investigate a question through MCP and return evidence plus analysis."""


AgentFactory = Callable[[], InvestigationAgent]
OutputFunction = Callable[[str], None]
InputFunction = Callable[[str], str]


def _write_error(message: str) -> None:
	"""Write user-facing diagnostics to stderr, away from protocol stdout."""
	print(f"Error: {message}", file=sys.stderr)


async def run_cli(
	arguments: Sequence[str] | None = None,
	*,
	agent_factory: AgentFactory | None = None,
	input_fn: InputFunction = input,
	output_fn: OutputFunction = print,
	error_fn: OutputFunction = _write_error,
) -> int:
	"""Run one investigation or an interactive session.

	Args:
		arguments: Command-line question words. ``None`` starts interactive mode.
		agent_factory: Optional injected agent constructor for tests.
		input_fn: Input function used by interactive mode.
		output_fn: Function for welcome text and reports.
		error_fn: Function for safe user-facing errors.

	Returns:
		A process-style status code (0 for success or a clean interactive exit).
	"""
	output_fn(f"{APPLICATION_NAME}\n{APPLICATION_DESCRIPTION}")

	try:
		mode = get_threat_intel_mode()
	except ValueError:
		error_fn(
			"Invalid THREAT_INTEL_MODE. Set it to 'simulated' or 'abuseipdb' in .env."
		)
		return 2
	if mode == "abuseipdb" and get_abuseipdb_api_key() is None:
		error_fn(
			"Live mode requires ABUSEIPDB_API_KEY. Add it to your local .env file."
		)
		return 2

	try:
		agent = (agent_factory or ThreatIntelligenceAgent)()
	except MissingGoogleAPIKeyError:
		error_fn(
			"Gemini requires GOOGLE_API_KEY. Add it to your local .env file; "
			"simulated mode still requires this key for AI-generated analysis."
		)
		return 2
	except AgentConfigurationError as error:
		error_fn(str(error))
		return 2
	except Exception:  # noqa: BLE001
		LOGGER.warning("The threat intelligence agent could not be initialized.")
		error_fn("The application could not be initialized. Check your configuration.")
		return 2

	if arguments is not None:
		question = " ".join(arguments).strip()
		if not question:
			error_fn("Enter an IP address or an investigation question.")
			return 2
		return 0 if await _run_investigation(agent, question, output_fn, error_fn) else 1

	output_fn("\nEnter an IP address or question. Type 'quit' or 'exit' to finish.")
	while True:
		try:
			question = input_fn("\nInvestigation> ").strip()
		except (EOFError, KeyboardInterrupt):
			output_fn("\nGoodbye.")
			return 0
		if question.lower() in {"q", "quit", "exit"}:
			output_fn("Goodbye.")
			return 0
		if not question:
			error_fn("Enter an IP address or question, or type 'quit' to finish.")
			continue
		await _run_investigation(agent, question, output_fn, error_fn)


async def _run_investigation(
	agent: InvestigationAgent,
	question: str,
	output_fn: OutputFunction,
	error_fn: OutputFunction,
) -> bool:
	"""Run and render one investigation while keeping failures user-friendly."""
	try:
		investigation = await agent.investigate_with_evidence(question)
		report = format_report(investigation.reputation, investigation.assessment)
	except AgentInputError as error:
		error_fn(str(error))
		return False
	except AgentMCPError:
		error_fn("The MCP reputation lookup failed. Check the server configuration and try again.")
		return False
	except AgentModelError:
		error_fn("The AI assessment failed. Check Gemini configuration and try again.")
		return False
	except Exception:  # noqa: BLE001
		LOGGER.warning("An investigation failed; internal details were withheld.")
		error_fn("The investigation could not be completed. Internal details were withheld.")
		return False

	output_fn(report)
	return True


def main(argv: Sequence[str] | None = None) -> int:
	"""Parse command-line questions and start the application."""
	parser = argparse.ArgumentParser(
		prog="python -m threatintel.cli",
		description=APPLICATION_DESCRIPTION,
	)
	parser.add_argument(
		"question",
		nargs="*",
		help="one IP address or a natural-language investigation question",
	)
	parsed = parser.parse_args(argv)
	arguments = parsed.question if parsed.question else None
	return asyncio.run(run_cli(arguments))


if __name__ == "__main__":
	raise SystemExit(main())