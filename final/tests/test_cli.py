"""CLI unit and end-to-end tests using simulated data and mocked Gemini."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace

import pytest

from threatintel.agent import (
	AgentInputError,
	AgentInvestigation,
	AgentMCPError,
	AgentModelError,
	MissingGoogleAPIKeyError,
	ThreatIntelligenceAgent,
)
from threatintel.cli import run_cli
from threatintel.mcp_client import ThreatIntelligenceMCPClient
from threatintel.models import ThreatIntelligenceResult


def _investigation(ip_address: str = "198.51.100.23") -> AgentInvestigation:
	result = ThreatIntelligenceResult(
		ip_address=ip_address,
		abuse_confidence_score=87,
		total_reports=14,
		country_code="ZZ",
		isp="Example Provider",
		last_reported_at="2026-11-20T12:00:00+00:00",
		source="simulated",
		is_simulated=True,
	)
	return AgentInvestigation(
		question=f"Investigate {ip_address}",
		ip_address=ip_address,
		ip_version=6 if ":" in ip_address else 4,
		reputation=result,
		assessment="Fictional demo assessment; correlate with local evidence.",
	)


class FakeAgent:
	"""Agent fake recording questions and optionally raising an error."""

	def __init__(self, error: Exception | None = None) -> None:
		self.questions: list[str] = []
		self.error = error

	async def investigate_with_evidence(self, question: str) -> AgentInvestigation:
		self.questions.append(question)
		if self.error is not None:
			raise self.error
		return _investigation()


def _run(
	arguments: list[str] | None,
	*,
	agent: FakeAgent | None = None,
	inputs: list[str] | None = None,
	monkeypatch: pytest.MonkeyPatch,
) -> tuple[int, list[str], list[str], FakeAgent]:
	monkeypatch.setenv("THREAT_INTEL_MODE", "simulated")
	selected_agent = agent or FakeAgent()
	outputs: list[str] = []
	errors: list[str] = []
	input_iter: Iterator[str] = iter(inputs or [])

	async def invoke() -> int:
		return await run_cli(
			arguments,
			agent_factory=lambda: selected_agent,
			input_fn=lambda _prompt: next(input_iter),
			output_fn=outputs.append,
			error_fn=errors.append,
		)

	return asyncio.run(invoke()), outputs, errors, selected_agent


def test_single_investigation_uses_agent_and_prints_report(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	status, outputs, errors, agent = _run(
		["Investigate", "198.51.100.23"], monkeypatch=monkeypatch
	)

	assert status == 0
	assert not errors
	assert agent.questions == ["Investigate 198.51.100.23"]
	assert any("Threat Intelligence Investigation Report" in text for text in outputs)
	assert any("SIMULATED" in text for text in outputs)


def test_interactive_session_supports_multiple_investigations_and_exit(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	status, outputs, errors, agent = _run(
		None,
		inputs=["Investigate 198.51.100.23", "Assess 198.51.100.23", "quit"],
		monkeypatch=monkeypatch,
	)

	assert status == 0
	assert not errors
	assert len(agent.questions) == 2
	assert sum("Threat Intelligence Investigation Report" in text for text in outputs) == 2
	assert outputs[-1] == "Goodbye."


def test_interactive_empty_input_is_reported_then_session_continues(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	status, outputs, errors, agent = _run(
		None,
		inputs=["", "Investigate 198.51.100.23", "exit"],
		monkeypatch=monkeypatch,
	)

	assert status == 0
	assert any("Enter an IP address" in message for message in errors)
	assert len(agent.questions) == 1
	assert outputs[-1] == "Goodbye."


def test_invalid_input_and_agent_errors_are_handled(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	class InvalidAgent(FakeAgent):
		async def investigate_with_evidence(self, question: str) -> AgentInvestigation:
			raise AgentInputError("Invalid IP address. Enter a valid IPv4 or IPv6 address.")

	status, outputs, errors, _agent = _run(
		["Check 999.1.1.1"], agent=InvalidAgent(), monkeypatch=monkeypatch
	)

	assert status == 1
	assert not outputs[1:]
	assert "valid IPv4 or IPv6" in errors[0]


@pytest.mark.parametrize(
	("failure", "expected"),
	[
		(AgentMCPError("private token value"), "MCP reputation lookup failed"),
		(AgentModelError("private API details"), "AI assessment failed"),
	],
)
def test_mcp_and_gemini_failures_are_safe(
	failure: Exception,
	expected: str,
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	status, _outputs, errors, _agent = _run(
		["Investigate 198.51.100.23"],
		agent=FakeAgent(error=failure),
		monkeypatch=monkeypatch,
	)

	assert status == 1
	assert expected in errors[0]
	assert "private" not in errors[0]
	assert "token" not in errors[0]
	assert "API details" not in errors[0]


def test_live_mode_without_abuse_key_shows_configuration_instructions(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	monkeypatch.setenv("THREAT_INTEL_MODE", "abuseipdb")
	monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
	outputs: list[str] = []
	errors: list[str] = []

	async def invoke() -> int:
		return await run_cli(
			["Investigate 8.8.8.8"],
			agent_factory=FakeAgent,
			output_fn=outputs.append,
			error_fn=errors.append,
		)

	status = asyncio.run(invoke())

	assert status == 2
	assert "ABUSEIPDB_API_KEY" in errors[0]
	assert "local .env" in errors[0]


def test_missing_google_key_is_explained_without_secret(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	monkeypatch.setenv("THREAT_INTEL_MODE", "simulated")
	outputs: list[str] = []
	errors: list[str] = []

	async def invoke() -> int:
		return await run_cli(
			["Investigate 198.51.100.23"],
			agent_factory=lambda: (_raise_missing_google_key()),
			output_fn=outputs.append,
			error_fn=errors.append,
		)

	status = asyncio.run(invoke())

	assert status == 2
	assert "GOOGLE_API_KEY" in errors[0]
	assert "local .env" in errors[0]
	assert "secret" not in errors[0].lower()


def _raise_missing_google_key() -> FakeAgent:
	raise MissingGoogleAPIKeyError("GOOGLE_API_KEY is missing")


@pytest.mark.asyncio
@pytest.mark.parametrize(
	("ip_address", "confidence_score", "ip_version"),
	[
		("198.51.100.23", 87, "IPv4"),
		("2001:db8::25", 12, "IPv6"),
	],
)
async def test_end_to_end_simulated_server_with_mocked_gemini(
	monkeypatch: pytest.MonkeyPatch,
	ip_address: str,
	confidence_score: int,
	ip_version: str,
) -> None:
	"""Use the real CLI, agent, MCP client/server, and fixture with a fake model."""
	monkeypatch.setenv("THREAT_INTEL_MODE", "simulated")
	outputs: list[str] = []
	errors: list[str] = []

	class FakeGemini:
		async def ainvoke(self, _prompt: str) -> SimpleNamespace:
			return SimpleNamespace(
				content=(
					"The fixture is fictional and cannot establish real malicious activity. "
					"Correlate with local evidence before taking defensive action."
				)
			)

	agent = ThreatIntelligenceAgent(
		model=FakeGemini(),
		mcp_client_factory=lambda: ThreatIntelligenceMCPClient(
			server_env={"THREAT_INTEL_MODE": "simulated"}
		),
	)
	status = await run_cli(
		[f"Investigate {ip_address}"],
		agent_factory=lambda: agent,
		output_fn=outputs.append,
		error_fn=errors.append,
	)

	assert status == 0
	assert not errors
	report = outputs[-1]
	assert ip_address in report
	assert ip_version in report
	assert "fictional demonstration data" in report
	assert f"{confidence_score}/100" in report
	for heading in (
		"Overall threat assessment",
		"Supporting evidence",
		"Limitations and uncertainty",
		"Defensive recommendations",
	):
		assert report.count(f"## {heading}") == 1