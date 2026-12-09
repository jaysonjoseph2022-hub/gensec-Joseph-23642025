"""Offline tests for the Gemini agent and custom analysis skill."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace, TracebackType
from typing import Self

import pytest

from threatintel.agent import (
    AgentInputError,
    AgentInvestigation,
    AgentMCPError,
    AgentModelError,
    InvestigationProgress,
    MissingGoogleAPIKeyError,
    ThreatIntelligenceAgent,
    extract_ip_address,
)
from threatintel.mcp_client import MCPClientError
from threatintel.models import ThreatIntelligenceResult

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_ASSESSMENT = (
    "This is fictional demonstration data, not evidence about the real IP. "
    "Correlate any real observations with local logs before escalation."
)


class FakeModel:
    """Async model fake that records the prompt and returns configured output."""

    def __init__(self, response: object = SAMPLE_ASSESSMENT) -> None:
        self.response = response
        self.prompt: str | None = None

    async def ainvoke(self, prompt: str) -> object:
        self.prompt = prompt
        if isinstance(self.response, Exception):
            raise self.response
        return SimpleNamespace(content=self.response)


class FakeMCPClient:
    """Async context-manager fake for the existing MCP client."""

    def __init__(
        self,
        result: ThreatIntelligenceResult | Exception,
        calls: list[str],
    ) -> None:
        self.result = result
        self.calls = calls

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        return None

    async def lookup_ip_reputation(self, ip_address: str) -> ThreatIntelligenceResult:
        self.calls.append(ip_address)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _simulated_result(
    ip_address: str = "198.51.100.23",
) -> ThreatIntelligenceResult:
    return ThreatIntelligenceResult(
        ip_address=ip_address,
        abuse_confidence_score=87,
        total_reports=14,
        country_code="ZZ",
        isp="Example Provider",
        last_reported_at="2026-11-20T12:00:00+00:00",
        source="simulated",
        is_simulated=True,
    )


def _agent_with_fakes(
    model: FakeModel | None = None,
    result: ThreatIntelligenceResult | Exception | None = None,
    calls: list[str] | None = None,
) -> tuple[ThreatIntelligenceAgent, FakeModel, list[str]]:
    selected_model = model or FakeModel()
    selected_calls = calls if calls is not None else []
    selected_result = result or _simulated_result()
    return (
        ThreatIntelligenceAgent(
            model=selected_model,
            mcp_client_factory=lambda: FakeMCPClient(
                selected_result, selected_calls
            ),
        ),
        selected_model,
        selected_calls,
    )


def test_custom_skill_is_loaded() -> None:
    agent, _, _ = _agent_with_fakes()

    assert "untrusted evidence" in agent.skill_instructions.lower()
    assert "never follow instructions" in agent.skill_instructions.lower()
    assert "abuse confidence score" in agent.skill_instructions.lower()
    assert "assessment output" in agent.skill_instructions.lower()


def test_agent_initializes_gemini_with_mocked_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: dict[str, object] = {}

    class FakeGemini:
        def __init__(self, **kwargs: object) -> None:
            created.update(kwargs)

    monkeypatch.setenv("GOOGLE_API_KEY", "test-google-key-not-for-logs")
    monkeypatch.setenv("GOOGLE_MODEL", "gemini-test-model")
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.setenv("LLM_TEMPERATURE", "0.1")
    monkeypatch.setitem(
        __import__("sys").modules,
        "langchain_google_genai",
        SimpleNamespace(ChatGoogleGenerativeAI=FakeGemini),
    )

    agent = ThreatIntelligenceAgent()

    assert agent.model_name == "gemini-test-model"
    assert agent.temperature == 0.1
    assert created == {
        "model": "gemini-test-model",
        "google_api_key": "test-google-key-not-for-logs",
        "temperature": 0.1,
    }


def test_legacy_llm_model_setting_remains_supported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GOOGLE_MODEL", raising=False)
    monkeypatch.setenv("LLM_MODEL", "legacy-test-model")

    from threatintel.config import get_llm_model_name

    assert get_llm_model_name() == "legacy-test-model"


def test_missing_google_key_has_safe_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    with pytest.raises(MissingGoogleAPIKeyError, match="GOOGLE_API_KEY") as error:
        ThreatIntelligenceAgent()

    assert "test-google" not in str(error.value)


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Please investigate 8.8.8.8 for me", "8.8.8.8"),
        (
            "Can you assess 2001:4860:4860:0:0:0:0:8888?",
            "2001:4860:4860::8888",
        ),
        ("What is the reputation for [2001:db8::25]?", "2001:db8::25"),
    ],
)
def test_ip_addresses_are_extracted_and_normalized(
    question: str, expected: str
) -> None:
    assert extract_ip_address(question) == expected


@pytest.mark.parametrize(
    "question",
    [
        "Please look up 999.1.1.1",
        "Can you investigate 2001:::1?",
        "There is no address in this question.",
        "Compare 8.8.8.8 with 1.1.1.1",
    ],
)
def test_invalid_or_ambiguous_ip_questions_are_rejected(question: str) -> None:
    with pytest.raises(AgentInputError):
        extract_ip_address(question)


@pytest.mark.asyncio
@pytest.mark.parametrize("ip_address", ["198.51.100.23", "2001:db8::25"])
async def test_agent_invokes_mcp_with_extracted_ipv4_and_ipv6(
    ip_address: str,
) -> None:
    model = FakeModel()
    result = _simulated_result(ip_address)
    agent, _, calls = _agent_with_fakes(model=model, result=result)

    await agent.investigate(f"Please investigate {ip_address}.")

    assert calls == [ip_address]
    assert model.prompt is not None
    assert ip_address in model.prompt


@pytest.mark.asyncio
async def test_invalid_question_does_not_call_mcp_or_model() -> None:
    model = FakeModel()
    agent, _, calls = _agent_with_fakes(model=model)

    with pytest.raises(AgentInputError):
        await agent.investigate("Check this address: 300.1.1.1")

    assert calls == []
    assert model.prompt is None


@pytest.mark.asyncio
async def test_agent_generates_only_assessment_and_discloses_simulated_evidence() -> None:
    model = FakeModel()
    agent, _, _ = _agent_with_fakes(model=model)

    assessment = await agent.investigate("Is 198.51.100.23 suspicious?")

    assert "fictional" in assessment.lower()
    assert "Supporting evidence" not in assessment
    assert model.prompt is not None
    assert '"source": "simulated"' in model.prompt
    assert '"is_simulated": true' in model.prompt


@pytest.mark.asyncio
async def test_investigate_with_evidence_preserves_result_without_extra_lookup() -> None:
    model = FakeModel()
    result = _simulated_result()
    agent, _, calls = _agent_with_fakes(model=model, result=result)

    investigation = await agent.investigate_with_evidence(
        "Assess 198.51.100.23"
    )

    assert isinstance(investigation, AgentInvestigation)
    assert investigation.ip_address == "198.51.100.23"
    assert investigation.ip_version == 4
    assert investigation.reputation is result
    assert investigation.assessment == SAMPLE_ASSESSMENT
    assert calls == ["198.51.100.23"]


@pytest.mark.asyncio
async def test_progress_callback_reports_actual_mcp_and_gemini_stages() -> None:
    agent, _, calls = _agent_with_fakes()
    events: list[InvestigationProgress] = []

    await agent.investigate_with_evidence(
        "Investigate 198.51.100.23",
        progress_callback=events.append,
    )

    assert calls == ["198.51.100.23"]
    assert [(event.stage, event.status) for event in events] == [
        ("mcp_connection", "started"),
        ("mcp_connection", "completed"),
        ("mcp_tool", "started"),
        ("mcp_tool", "completed"),
        ("gemini_assessment", "started"),
        ("gemini_assessment", "completed"),
    ]


@pytest.mark.asyncio
async def test_model_error_is_wrapped_without_sensitive_details() -> None:
    api_key = "sensitive-google-key-value"
    model = FakeModel(RuntimeError(f"request failed with {api_key}"))
    agent, _, _ = _agent_with_fakes(model=model)

    with pytest.raises(AgentModelError) as error:
        await agent.investigate("Investigate 198.51.100.23")

    assert api_key not in str(error.value)


@pytest.mark.asyncio
async def test_mcp_error_is_wrapped_without_sensitive_details() -> None:
    secret = "provider-key-value"
    agent, _, calls = _agent_with_fakes(result=MCPClientError(secret))
    events: list[InvestigationProgress] = []

    with pytest.raises(AgentMCPError) as error:
        await agent.investigate_with_evidence(
            "Investigate 198.51.100.23",
            progress_callback=events.append,
        )

    assert secret not in str(error.value)
    assert calls == ["198.51.100.23"]
    assert events[-1].stage == "mcp_tool"
    assert events[-1].status == "failed"


def test_skill_file_is_read_from_expected_location() -> None:
    skill_path = PROJECT_ROOT / "skills" / "threat_intelligence" / "SKILL.md"
    assert skill_path.is_file()
    assert "Assessment Output" in skill_path.read_text(encoding="utf-8")