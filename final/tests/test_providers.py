"""Offline tests for the live and simulated reputation providers."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from threatintel.models import ThreatIntelligenceResult
from threatintel.providers import (
    ABUSEIPDB_CHECK_URL,
    AbuseIPDBAPIError,
    AbuseIPDBProvider,
    AbuseIPDBRateLimitError,
    InvalidIPAddressError,
    MalformedProviderResponseError,
    MissingAPIKeyError,
    NonPublicIPAddressError,
    ProviderConnectionError,
    ProviderTimeoutError,
    SimulatedDataNotFoundError,
    SimulatedProvider,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
API_KEY = "test-key-that-must-not-appear-in-errors"


class FakeResponse:
    """Minimal HTTP response stub for deterministic provider tests."""

    def __init__(self, status_code: int = 200, payload: object = None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> object:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def _api_record(ip_address: str = "8.8.8.8") -> dict[str, object]:
    return {
        "ipAddress": ip_address,
        "abuseConfidenceScore": 23,
        "totalReports": 6,
        "countryCode": "US",
        "isp": "Example ISP",
        "lastReportedAt": "2026-11-20T12:00:00Z",
    }


def _configured_provider(
    monkeypatch: pytest.MonkeyPatch,
    response: FakeResponse | None = None,
) -> tuple[AbuseIPDBProvider, Mock]:
    monkeypatch.setenv("ABUSEIPDB_API_KEY", API_KEY)
    session = Mock(spec=requests.Session)
    if response is not None:
        session.get.return_value = response
    return AbuseIPDBProvider(session=session), session


def test_abuseipdb_success_returns_normalized_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, session = _configured_provider(
        monkeypatch, FakeResponse(payload={"data": _api_record()})
    )

    result = provider.lookup_ip_reputation("8.8.8.8")

    assert isinstance(result, ThreatIntelligenceResult)
    assert result.ip_address == "8.8.8.8"
    assert result.abuse_confidence_score == 23
    assert result.total_reports == 6
    assert result.country_code == "US"
    assert result.isp == "Example ISP"
    assert result.last_reported_at == "2026-11-20T12:00:00+00:00"
    assert result.source == "abuseipdb"
    assert not result.is_simulated
    request = session.get.call_args
    assert request.args == (ABUSEIPDB_CHECK_URL,)
    assert request.kwargs["params"] == {"ipAddress": "8.8.8.8"}
    assert request.kwargs["headers"]["Key"] == API_KEY
    assert request.kwargs["timeout"] == 10.0


def test_missing_api_key_fails_without_making_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    session = Mock(spec=requests.Session)
    provider = AbuseIPDBProvider(session=session)

    with pytest.raises(MissingAPIKeyError, match="ABUSEIPDB_API_KEY"):
        provider.lookup_ip_reputation("8.8.8.8")

    session.get.assert_not_called()


def test_invalid_ip_fails_without_making_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, session = _configured_provider(monkeypatch)

    with pytest.raises(InvalidIPAddressError, match="valid IPv4 or IPv6"):
        provider.lookup_ip_reputation("300.8.8.8")

    session.get.assert_not_called()


@pytest.mark.parametrize(
    "ip_address",
    [
        "192.168.1.10",
        "127.0.0.1",
        "240.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "169.254.10.2",
        "100.64.0.1",
        "fd12::1",
        "::1",
        "ff02::1",
    ],
)
def test_non_public_addresses_are_blocked_before_http(
    monkeypatch: pytest.MonkeyPatch,
    ip_address: str,
) -> None:
    provider, session = _configured_provider(monkeypatch)

    with pytest.raises(NonPublicIPAddressError):
        provider.lookup_ip_reputation(ip_address)

    session.get.assert_not_called()


def test_rate_limit_has_safe_error_message(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _session = _configured_provider(monkeypatch, FakeResponse(status_code=429))

    with pytest.raises(AbuseIPDBRateLimitError) as error:
        provider.lookup_ip_reputation("8.8.8.8")

    assert API_KEY not in str(error.value)


def test_other_http_errors_do_not_expose_response_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _session = _configured_provider(
        monkeypatch,
        FakeResponse(status_code=500, payload={"message": f"leaked {API_KEY}"}),
    )

    with pytest.raises(AbuseIPDBAPIError, match="HTTP 500") as error:
        provider.lookup_ip_reputation("8.8.8.8")

    assert API_KEY not in str(error.value)
    assert "leaked" not in str(error.value)


def test_timeout_is_reported_without_request_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, session = _configured_provider(monkeypatch)
    session.get.side_effect = requests.Timeout(f"timeout containing {API_KEY}")

    with pytest.raises(ProviderTimeoutError) as error:
        provider.lookup_ip_reputation("8.8.8.8")

    assert API_KEY not in str(error.value)


def test_connection_error_is_reported_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, session = _configured_provider(monkeypatch)
    session.get.side_effect = requests.ConnectionError("private request details")

    with pytest.raises(ProviderConnectionError, match="Could not connect"):
        provider.lookup_ip_reputation("8.8.8.8")


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(payload=ValueError("invalid json")),
        FakeResponse(payload={"not_data": {}}),
        FakeResponse(payload={"data": {"ipAddress": "8.8.8.8"}}),
        FakeResponse(payload={"data": {**_api_record(), "abuseConfidenceScore": 101}}),
        FakeResponse(payload={"data": {**_api_record(), "lastReportedAt": "yesterday"}}),
        FakeResponse(payload={"data": {**_api_record("1.1.1.1")}}),
    ],
)
def test_malformed_api_responses_are_rejected(
    monkeypatch: pytest.MonkeyPatch, response: FakeResponse
) -> None:
    provider, _session = _configured_provider(monkeypatch, response)

    with pytest.raises(MalformedProviderResponseError):
        provider.lookup_ip_reputation("8.8.8.8")


def test_simulated_provider_returns_fictional_ipv4_record() -> None:
    result = SimulatedProvider().lookup_ip_reputation("198.51.100.23")

    assert isinstance(result, ThreatIntelligenceResult)
    assert result.ip_address == "198.51.100.23"
    assert result.abuse_confidence_score == 87
    assert result.total_reports == 14
    assert result.country_code == "ZZ"
    assert result.isp == "Example Provider"
    assert result.last_reported_at == "2026-11-20T12:00:00+00:00"
    assert result.source == "simulated"
    assert result.is_simulated


def test_simulated_provider_supports_ipv6_and_optional_fields() -> None:
    result = SimulatedProvider().lookup_ip_reputation("2001:db8::25")

    assert result.ip_address == "2001:db8::25"
    assert result.country_code is None
    assert result.isp == "Example IPv6 Provider"
    assert result.is_simulated


def test_simulated_provider_rejects_unknown_ip() -> None:
    with pytest.raises(SimulatedDataNotFoundError, match="No simulated"):
        SimulatedProvider().lookup_ip_reputation("203.0.113.99")


def test_simulated_provider_rejects_malformed_ip() -> None:
    with pytest.raises(InvalidIPAddressError):
        SimulatedProvider().lookup_ip_reputation("not-an-ip")


def test_simulated_fixture_is_fictional_and_has_records() -> None:
    fixture_path = PROJECT_ROOT / "data" / "simulated_reputation.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))

    assert fixture["mode"] == "simulated"
    assert "fictional" in fixture["notice"].lower()
    assert fixture["records"]