"""Streamlit dashboard tests using a mocked agent and configuration."""

from dataclasses import replace
from pathlib import Path

import pytest

from threatintel.agent import (
	AgentConfigurationError,
	AgentInvestigation,
	AgentMCPError,
	AgentModelError,
	InvestigationProgress,
)
from threatintel.models import ThreatIntelligenceResult

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeAgent:
	"""Record dashboard calls and return one fake or raise a safe agent error."""

	def __init__(
		self,
		*,
		result: ThreatIntelligenceResult | None = None,
		error: Exception | None = None,
		assessment: str = (
			"Severity: Moderate\n"
			"The evidence warrants review; corroborate with local records."
		),
	) -> None:
		self.calls: list[str] = []
		self.result = result or _result()
		self.error = error
		self.assessment = assessment

	async def investigate_with_evidence(
		self,
		question: str,
		*,
		progress_callback=None,
	) -> AgentInvestigation:
		self.calls.append(question)
		if progress_callback is not None:
			progress_callback(
				InvestigationProgress(
					stage="mcp_connection",
					status="started",
					message="Starting the MCP client connection.",
				)
			)
		if self.error is not None:
			if progress_callback is not None:
				if isinstance(self.error, AgentModelError):
					progress_callback(
						InvestigationProgress(
							stage="mcp_connection",
							status="completed",
							message="Connected to the MCP server.",
						)
					)
					progress_callback(
						InvestigationProgress(
							stage="mcp_tool",
							status="started",
							message="Calling lookup_ip_reputation.",
						)
					)
					progress_callback(
						InvestigationProgress(
							stage="mcp_tool",
							status="completed",
							message="lookup_ip_reputation returned normalized simulated data.",
						)
					)
					progress_callback(
						InvestigationProgress(
							stage="gemini_assessment",
							status="started",
							message="Asking Gemini to assess the returned evidence.",
						)
					)
				stage = "gemini_assessment"
				message = "Gemini assessment failed."
			else:
				progress_callback(
					InvestigationProgress(
						stage="mcp_connection",
						status="completed",
						message="Connected to the MCP server.",
					)
				)
				progress_callback(
					InvestigationProgress(
						stage="mcp_tool",
						status="started",
						message="Calling lookup_ip_reputation.",
					)
				)
				stage = "mcp_tool"
				message = "The MCP tool failed."
				progress_callback(
					InvestigationProgress(
						stage=stage,
						status="failed",
						message=message,
					)
				)
			if isinstance(self.error, AgentModelError):
				progress_callback(
					InvestigationProgress(
						stage=stage,
						status="failed",
						message=message,
					)
				)
			raise self.error
		if progress_callback is not None:
			for stage, status, message in (
				("mcp_connection", "completed", "Connected to the MCP server."),
				("mcp_tool", "started", "Calling lookup_ip_reputation."),
				(
					"mcp_tool",
					"completed",
					f"lookup_ip_reputation returned normalized {self.result.source} data.",
				),
				(
					"gemini_assessment",
					"started",
					"Asking Gemini to assess the returned evidence.",
				),
				(
					"gemini_assessment",
					"completed",
					"Gemini returned an assessment.",
				),
			):
				progress_callback(
					InvestigationProgress(
						stage=stage, status=status, message=message
					)
				)
		return AgentInvestigation(
			question=question,
			ip_address=self.result.ip_address,
			ip_version=6 if ":" in self.result.ip_address else 4,
			reputation=self.result,
			assessment=self.assessment,
		)


def _result(
	ip_address: str = "198.51.100.23",
	*,
	source: str = "simulated",
	is_simulated: bool = True,
	country_code: str | None = None,
	isp: str | None = "Example Provider",
) -> ThreatIntelligenceResult:
	return ThreatIntelligenceResult(
		ip_address=ip_address,
		abuse_confidence_score=87 if source == "simulated" else 23,
		total_reports=14 if source == "simulated" else 6,
		country_code=country_code or ("ZZ" if is_simulated else "US"),
		isp=isp,
		last_reported_at="2026-11-20T12:00:00+00:00",
		source=source,  # type: ignore[arg-type]
		is_simulated=is_simulated,
	)


def _run_dashboard(
	monkeypatch: pytest.MonkeyPatch,
	*,
	mode: str = "simulated",
	google_key: str | None = "test-google-key",
	abuse_key: str | None = None,
	agent: FakeAgent | None = None,
):
	streamlit_testing = pytest.importorskip("streamlit.testing.v1")
	import threatintel.agent as agent_module
	import threatintel.config as config_module

	selected_agent = agent or FakeAgent()
	created_agents: list[FakeAgent] = []

	def create_agent() -> FakeAgent:
		created_agents.append(selected_agent)
		return selected_agent

	monkeypatch.setattr(config_module, "get_threat_intel_mode", lambda: mode)
	monkeypatch.setattr(config_module, "get_google_api_key", lambda: google_key)
	monkeypatch.setattr(config_module, "get_abuseipdb_api_key", lambda: abuse_key)
	monkeypatch.setattr(agent_module, "ThreatIntelligenceAgent", create_agent)
	app_test = streamlit_testing.AppTest.from_file(
		str(PROJECT_ROOT / "dashboard.py"),
		default_timeout=10,
	).run()
	return app_test, selected_agent, created_agents


def _submit_ip(app_test, ip_address: str):
	app_test.text_input[0].set_value(ip_address)
	app_test.form_submit_button[0].click()
	return app_test.run()


def _rendered_text(app_test) -> str:
	text = [element.value for element in app_test.markdown]
	text.extend(f"{element.label}: {element.value}" for element in app_test.metric)
	text.extend(element.value for element in app_test.caption)
	text.extend(element.value for element in app_test.warning)
	text.extend(element.value for element in app_test.success)
	text.extend(element.value for element in app_test.error)
	for panel in app_test.expander:
		text.append(panel.label)
		text.extend(element.value for element in panel.markdown)
	return "\n".join(text)


def test_dashboard_starts_without_making_investigation_calls(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	app_test, fake_agent, created_agents = _run_dashboard(monkeypatch)

	assert not app_test.exception
	assert app_test.title[0].value == "Threat Intelligence Analyzer"
	assert app_test.text_input[0].label == "IP address"
	assert not fake_agent.calls
	assert not created_agents
	assert "Status: Ready for an IP address" in _rendered_text(app_test)


def test_sidebar_navigation_shows_about_and_safety_page(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	app_test, _agent, _created_agents = _run_dashboard(monkeypatch)
	app_test.radio[0].set_value("About & safety")
	app_test.run()

	assert any(element.value == "About this analyzer" for element in app_test.subheader)
	assert any(
		"not proof of malicious activity" in element.value
		for element in app_test.info
	)
	assert not app_test.text_input


@pytest.mark.parametrize(
	("ip_address", "source", "is_simulated", "visible_label"),
	[
		("198.51.100.23", "simulated", True, "SIMULATED: fictional demonstration data"),
		("8.8.8.8", "abuseipdb", False, "LIVE: reputation data returned by the AbuseIPDB API"),
	],
)
def test_dashboard_displays_actual_provider_results(
	monkeypatch: pytest.MonkeyPatch,
	ip_address: str,
	source: str,
	is_simulated: bool,
	visible_label: str,
) -> None:
	mode = "simulated" if is_simulated else "abuseipdb"
	fake_agent = FakeAgent(
		result=_result(ip_address, source=source, is_simulated=is_simulated)
	)
	app_test, returned_agent, _created_agents = _run_dashboard(
		monkeypatch,
		mode=mode,
		google_key="test-google-key",
		abuse_key=None if is_simulated else "test-abuse-key",
		agent=fake_agent,
	)

	_submit_ip(app_test, ip_address)
	rendered = _rendered_text(app_test)

	assert not app_test.exception
	assert returned_agent.calls == [f"Investigate {ip_address}"]
	assert visible_label in rendered
	assert ip_address in rendered
	assert "Abuse confidence" in rendered
	assert "23/100" in rendered if not is_simulated else "87/100" in rendered
	assert "AI-assessed severity: Moderate" in rendered
	assert "corroborate with local records" in rendered
	assert "MCP tool" in rendered
	assert "lookup_ip_reputation returned normalized" in rendered
	assert "Gemini assessment" in rendered
	assert "Connected to the MCP server" in rendered


def test_dashboard_uses_session_state_across_reruns(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	fake_agent = FakeAgent()
	app_test, _agent, created_agents = _run_dashboard(
		monkeypatch, agent=fake_agent
	)
	_submit_ip(app_test, "198.51.100.23")
	app_test.run()

	assert len(fake_agent.calls) == 1
	assert len(created_agents) == 1
	assert app_test.session_state["dashboard_investigation"].ip_address == "198.51.100.23"
	assert "Investigation complete" in _rendered_text(app_test)


def test_clear_action_resets_report_results_and_input_without_new_lookup(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	fake_agent = FakeAgent()
	app_test, _agent, _created_agents = _run_dashboard(
		monkeypatch, agent=fake_agent
	)
	_submit_ip(app_test, "198.51.100.23")
	assert app_test.session_state["dashboard_investigation"] is not None
	assert app_test.session_state["dashboard_report"] is not None

	clear_button = next(
		button
		for button in app_test.button
		if button.label == "Clear current investigation"
	)
	clear_button.click()
	app_test.run()

	assert app_test.session_state["dashboard_investigation"] is None
	assert app_test.session_state["dashboard_report"] is None
	assert app_test.text_input[0].value == ""
	assert len(fake_agent.calls) == 1
	assert "Status: Ready for an IP address" in _rendered_text(app_test)


def test_invalid_ip_is_rejected_without_constructing_agent(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	app_test, fake_agent, created_agents = _run_dashboard(monkeypatch)
	_submit_ip(app_test, "999.1.1.1")

	assert not fake_agent.calls
	assert not created_agents
	assert "valid IPv4 or IPv6" in "\n".join(
		element.value for element in app_test.error
	)


@pytest.mark.parametrize(
	("mode", "google_key", "abuse_key", "expected"),
	[
		("simulated", None, None, "GOOGLE_API_KEY"),
		("abuseipdb", "test-google-key", None, "ABUSEIPDB_API_KEY"),
	],
)
def test_missing_credentials_are_reported_without_constructing_agent(
	monkeypatch: pytest.MonkeyPatch,
	mode: str,
	google_key: str | None,
	abuse_key: str | None,
	expected: str,
) -> None:
	app_test, fake_agent, created_agents = _run_dashboard(
		monkeypatch,
		mode=mode,
		google_key=google_key,
		abuse_key=abuse_key,
	)
	_submit_ip(app_test, "8.8.8.8")

	assert not fake_agent.calls
	assert not created_agents
	assert expected in "\n".join(element.value for element in app_test.error)
	assert "test-google-key" not in _rendered_text(app_test)
	assert "test-abuse-key" not in _rendered_text(app_test)


@pytest.mark.parametrize(
	("error", "expected"),
	[
		(AgentMCPError("private API details"), "MCP lookup failed"),
		(AgentModelError("private API details"), "Gemini could not generate"),
		(AgentConfigurationError("private config value"), "private config value"),
	],
)
def test_agent_failures_are_displayed_without_unexpected_details(
	monkeypatch: pytest.MonkeyPatch,
	error: Exception,
	expected: str,
) -> None:
	app_test, _agent, _created_agents = _run_dashboard(
		monkeypatch, agent=FakeAgent(error=error)
	)
	_submit_ip(app_test, "198.51.100.23")

	error_text = "\n".join(element.value for element in app_test.error)
	assert expected in error_text
	if isinstance(error, (AgentMCPError, AgentModelError)):
		assert "private API details" not in error_text


def test_private_address_is_blocked_in_live_mode(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	app_test, fake_agent, created_agents = _run_dashboard(
		monkeypatch,
		mode="abuseipdb",
		google_key="test-google-key",
		abuse_key="test-abuse-key",
	)
	_submit_ip(app_test, "127.0.0.1")

	assert not fake_agent.calls
	assert not created_agents
	assert "Loopback" in "\n".join(element.value for element in app_test.error)


@pytest.mark.parametrize(
	("assessment", "severity"),
	[
		("Severity: High\nCorroborate promptly.", "High"),
		("Severity: Informational\nNo immediate concern is indicated.", "Informational"),
		("No severity label was returned.", "Not stated"),
	],
)
def test_severity_indicator_uses_only_explicit_model_assessment(
	monkeypatch: pytest.MonkeyPatch,
	assessment: str,
	severity: str,
) -> None:
	app_test, _agent, _created_agents = _run_dashboard(
		monkeypatch, agent=FakeAgent(assessment=assessment)
	)
	_submit_ip(app_test, "198.51.100.23")

	assert f"AI-assessed severity: {severity}" in _rendered_text(app_test)


def test_dashboard_marks_missing_intelligence_fields_as_not_reported(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	fake_agent = FakeAgent(
		result=replace(_result(), country_code=None, isp=None)
	)
	app_test, _agent, _created_agents = _run_dashboard(
		monkeypatch, agent=fake_agent
	)
	_submit_ip(app_test, "198.51.100.23")

	rendered = _rendered_text(app_test)
	assert "Country: Not reported" in rendered
	assert "ISP: Not reported" in rendered
	assert "Last reported: 2026-11-20T12:00:00+00:00" in rendered


@pytest.mark.parametrize(
	("source", "is_simulated", "expected_source"),
	[
		("simulated", True, "SIMULATED — fictional demonstration data"),
		("abuseipdb", False, "AbuseIPDB live API data"),
	],
)
def test_dashboard_displays_complete_formatted_report_and_download(
	monkeypatch: pytest.MonkeyPatch,
	source: str,
	is_simulated: bool,
	expected_source: str,
) -> None:
	fake_agent = FakeAgent(
		result=_result(
			"198.51.100.23" if is_simulated else "8.8.8.8",
			source=source,
			is_simulated=is_simulated,
		)
	)
	app_test, _agent, _created_agents = _run_dashboard(
		monkeypatch,
		mode="simulated" if is_simulated else "abuseipdb",
		abuse_key=None if is_simulated else "test-abuse-key",
		agent=fake_agent,
	)
	_submit_ip(app_test, fake_agent.result.ip_address)

	report = app_test.session_state["dashboard_report"]
	assert expected_source in report
	assert "Overall threat assessment" in report
	assert "Supporting evidence" in report
	assert "Limitations and uncertainty" in report
	assert "Defensive recommendations" in report
	for heading in (
		"Overall threat assessment",
		"Supporting evidence",
		"Limitations and uncertainty",
		"Defensive recommendations",
	):
		assert report.count(f"## {heading}") == 1
	assert report in _rendered_text(app_test)
	assert app_test.download_button[0].label == "Download Markdown report"
	assert app_test.download_button[0].proto.url.endswith(".md")
	app_test.download_button[0].click().run()
	assert not app_test.exception


def test_report_formatting_failure_is_safe_and_hides_download(
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	import threatintel.reporting as reporting_module

	def fail_formatting(*_args, **_kwargs) -> str:
		raise RuntimeError("sensitive formatter internals")

	monkeypatch.setattr(reporting_module, "format_report", fail_formatting)
	app_test, fake_agent, _created_agents = _run_dashboard(monkeypatch)
	_submit_ip(app_test, "198.51.100.23")

	assert fake_agent.calls == ["Investigate 198.51.100.23"]
	assert "report could not be generated" in "\n".join(
		element.value for element in app_test.error
	)
	assert "sensitive formatter internals" not in _rendered_text(app_test)
	assert not app_test.download_button