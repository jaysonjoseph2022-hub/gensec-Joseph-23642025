"""AbuseIPDB and offline providers for normalized IP reputation lookups."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

import requests

from threatintel.config import get_abuseipdb_api_key
from threatintel.models import ThreatIntelligenceResult, ThreatIntelligenceSource
from threatintel.validation import validate_ip_address

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
DEFAULT_TIMEOUT_SECONDS = 10.0


class ThreatIntelligenceProviderError(Exception):
	"""Base class for safe, user-readable provider errors."""


class MissingAPIKeyError(ThreatIntelligenceProviderError):
	"""Raised when a live lookup is requested without an API key."""


class InvalidIPAddressError(ThreatIntelligenceProviderError):
	"""Raised when the supplied value is not a valid IP address."""


class NonPublicIPAddressError(ThreatIntelligenceProviderError):
	"""Raised when a live lookup is attempted for a non-public IP address."""


class AbuseIPDBRateLimitError(ThreatIntelligenceProviderError):
	"""Raised when AbuseIPDB reports that the client is rate limited."""


class AbuseIPDBAPIError(ThreatIntelligenceProviderError):
	"""Raised for unsuccessful HTTP responses from AbuseIPDB."""


class ProviderTimeoutError(ThreatIntelligenceProviderError):
	"""Raised when a provider request times out."""


class ProviderConnectionError(ThreatIntelligenceProviderError):
	"""Raised when a provider cannot be reached."""


class MalformedProviderResponseError(ThreatIntelligenceProviderError):
	"""Raised when reputation data is missing or has an unexpected shape."""


class SimulatedDataNotFoundError(ThreatIntelligenceProviderError):
	"""Raised when the local fixture has no record for the requested address."""


class AbuseIPDBProvider:
	"""Retrieve reputation data from AbuseIPDB for public IP addresses only."""

	def __init__(
		self,
		*,
		timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
		session: requests.Session | None = None,
	) -> None:
		if timeout_seconds <= 0:
			raise ValueError("The HTTP timeout must be greater than zero.")
		self._timeout_seconds = timeout_seconds
		self._session = session if session is not None else requests.Session()

	def lookup_ip_reputation(self, ip_address: str) -> ThreatIntelligenceResult:
		"""Look up one globally routable unicast IP using AbuseIPDB.

		The address is validated before reading credentials or making a request.
		HTTP error details and response bodies are deliberately omitted from
		exceptions so API credentials and sensitive headers cannot be exposed.
		"""
		canonical_ip = _validate_ip(ip_address)
		validation = validate_ip_address(canonical_ip)
		if not validation.is_allowed_for_live_lookup:
			raise NonPublicIPAddressError(validation.message)

		api_key = get_abuseipdb_api_key()
		if api_key is None:
			raise MissingAPIKeyError(
				"ABUSEIPDB_API_KEY is not set. Configure it in your environment "
				"before using live lookups."
			)

		try:
			response = self._session.get(
				ABUSEIPDB_CHECK_URL,
				params={"ipAddress": canonical_ip},
				headers={"Key": api_key, "Accept": "application/json"},
				timeout=self._timeout_seconds,
			)
		except requests.Timeout:
			raise ProviderTimeoutError(
				"The AbuseIPDB request timed out. Please try again later."
			) from None
		except requests.ConnectionError:
			raise ProviderConnectionError(
				"Could not connect to AbuseIPDB. Check your network and try again."
			) from None
		except requests.RequestException:
			raise ProviderConnectionError(
				"The AbuseIPDB request could not be completed."
			) from None

		if response.status_code == 429:
			raise AbuseIPDBRateLimitError(
				"AbuseIPDB rate limit reached. Wait before trying again."
			)
		if not 200 <= response.status_code < 300:
			raise AbuseIPDBAPIError(
				f"AbuseIPDB returned HTTP {response.status_code}."
			)

		try:
			payload: Any = response.json()
		except (ValueError, requests.exceptions.JSONDecodeError):
			raise MalformedProviderResponseError(
				"AbuseIPDB returned data that was not valid JSON."
			) from None

		if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
			raise MalformedProviderResponseError(
				"AbuseIPDB returned a response in an unexpected format."
			)
		return _normalize_record(
			payload["data"],
			expected_ip=canonical_ip,
			source="abuseipdb",
			is_simulated=False,
		)


class SimulatedProvider:
	"""Read deterministic, fictional reputation records from a local JSON file."""

	def __init__(self, data_path: Path | None = None) -> None:
		self._data_path = data_path or (
			Path(__file__).resolve().parents[1]
			/ "data"
			/ "simulated_reputation.json"
		)

	def lookup_ip_reputation(self, ip_address: str) -> ThreatIntelligenceResult:
		"""Return one fixture record for a syntactically valid IPv4 or IPv6 IP."""
		canonical_ip = _validate_ip(ip_address)
		try:
			fixture: Any = json.loads(self._data_path.read_text(encoding="utf-8"))
		except (OSError, UnicodeError, json.JSONDecodeError):
			raise ThreatIntelligenceProviderError(
				"Could not load the local simulated reputation data."
			) from None

		if (
			not isinstance(fixture, dict)
			or fixture.get("mode") != "simulated"
			or not isinstance(fixture.get("notice"), str)
			or not any(
				word in fixture["notice"].lower()
				for word in ("fictional", "fabricated")
			)
			or not isinstance(fixture.get("records"), dict)
		):
			raise MalformedProviderResponseError(
				"The local data is not a labeled simulated reputation fixture."
			)

		record = fixture["records"].get(canonical_ip)
		if not isinstance(record, dict):
			raise SimulatedDataNotFoundError(
				"No simulated reputation record is available for this IP address."
			)
		return _normalize_record(
			record,
			expected_ip=canonical_ip,
			source="simulated",
			is_simulated=True,
		)


def _validate_ip(ip_address: str) -> str:
	"""Return a canonical address or raise a clear validation error."""
	validation = validate_ip_address(ip_address)
	if not validation.is_valid or validation.address is None:
		raise InvalidIPAddressError(validation.message)
	return validation.address


def _normalize_record(
	data: Mapping[str, Any],
	*,
	expected_ip: str,
	source: ThreatIntelligenceSource,
	is_simulated: bool,
) -> ThreatIntelligenceResult:
	"""Validate provider fields and convert them to the shared result model."""
	record_ip = data.get("ipAddress")
	if not isinstance(record_ip, str):
		raise MalformedProviderResponseError(
			"The reputation record did not include a valid IP address."
		)
	try:
		canonical_record_ip = str(ipaddress.ip_address(record_ip))
	except ValueError:
		raise MalformedProviderResponseError(
			"The reputation record contained an invalid IP address."
		) from None
	if canonical_record_ip != expected_ip:
		raise MalformedProviderResponseError(
			"The reputation record did not match the requested IP address."
		)

	score = data.get("abuseConfidenceScore")
	reports = data.get("totalReports")
	if type(score) is not int or not 0 <= score <= 100:
		raise MalformedProviderResponseError(
			"The reputation record contained an invalid abuse confidence score."
		)
	if type(reports) is not int or reports < 0:
		raise MalformedProviderResponseError(
			"The reputation record contained an invalid report count."
		)

	return ThreatIntelligenceResult(
		ip_address=expected_ip,
		abuse_confidence_score=score,
		total_reports=reports,
		country_code=_optional_text(data.get("countryCode"), "country code"),
		isp=_optional_text(data.get("isp"), "ISP"),
		last_reported_at=_normalize_timestamp(data.get("lastReportedAt")),
		source=source,
		is_simulated=is_simulated,
	)


def _optional_text(value: Any, field_name: str) -> str | None:
	"""Normalize an optional text field and reject unexpected value types."""
	if value is None:
		return None
	if not isinstance(value, str):
		raise MalformedProviderResponseError(
			f"The reputation record contained an invalid {field_name}."
		)
	return value.strip() or None


def _normalize_timestamp(value: Any) -> str | None:
	"""Validate and normalize an optional ISO-8601 report timestamp."""
	if value is None or value == "":
		return None
	if not isinstance(value, str):
		raise MalformedProviderResponseError(
			"The reputation record contained an invalid last-reported date."
		)
	try:
		parsed = datetime.fromisoformat(value)
	except ValueError:
		raise MalformedProviderResponseError(
			"The reputation record contained an invalid last-reported date."
		) from None
	return parsed.isoformat()