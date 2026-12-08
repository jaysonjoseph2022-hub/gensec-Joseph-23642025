"""Tests for deterministic threat-intelligence report formatting."""

from datetime import UTC, datetime

from threatintel.models import ThreatIntelligenceResult
from threatintel.reporting import format_report


def _result(
	*,
	source: str = "simulated",
	is_simulated: bool = True,
	country_code: str | None = "ZZ",
	isp: str | None = "Example Provider",
	last_reported_at: str | None = "2026-11-20T12:00:00+00:00",
) -> ThreatIntelligenceResult:
	return ThreatIntelligenceResult(
		ip_address="198.51.100.23",
		abuse_confidence_score=87,
		total_reports=14,
		country_code=country_code,
		isp=isp,
		last_reported_at=last_reported_at,
		source=source,  # type: ignore[arg-type]
		is_simulated=is_simulated,
	)


def test_report_contains_required_fields_and_timestamp() -> None:
	report = format_report(
		_result(),
		"Evidence is limited; corroborate with local records.",
		investigated_at=datetime(2026, 12, 8, 15, 30, tzinfo=UTC),
	)

	for expected in (
		"2026-12-08T15:30:00+00:00",
		"198.51.100.23",
		"IPv4",
		"SIMULATED",
		"87/100",
		"14",
		"ZZ",
		"Example Provider",
		"Overall threat assessment",
		"Supporting evidence",
		"Limitations and uncertainty",
		"Defensive recommendations",
		"Evidence is limited",
	):
		assert expected in report


def test_report_marks_missing_provider_fields_as_not_reported() -> None:
	report = format_report(
		_result(country_code=None, isp=None, last_reported_at=None), "Assessment."
	)

	assert "**Country:** Not reported" in report
	assert "**ISP:** Not reported" in report
	assert "Last reported: Not reported" in report
	assert "data freshness is unknown" in report


def test_live_report_is_identified_as_abuseipdb_data() -> None:
	report = format_report(
		_result(source="abuseipdb", is_simulated=False), "Assessment."
	)

	assert "AbuseIPDB live API data" in report
	assert "SIMULATED" not in report


def test_simulated_report_clearly_disclaims_real_world_intelligence() -> None:
	report = format_report(_result(), "Assessment.")

	assert "fictional demonstration data" in report
	assert "not a live lookup" in report
	assert "say nothing about the real IP address" in report


def test_full_model_report_is_reduced_to_assessment_without_duplicate_sections() -> None:
	model_output = """## Overall threat assessment
This is fictional demonstration data and not a real-world finding.
## Supporting evidence
An accidental duplicate from the model.
## Limitations and uncertainty
Another duplicated section.
## Defensive recommendations
A repeated recommendation.
"""

	report = format_report(_result(), model_output)

	assert report.count("## Supporting evidence") == 1
	assert report.count("## Limitations and uncertainty") == 1
	assert report.count("## Defensive recommendations") == 1
	assert "This is fictional demonstration data" in report
	assert "accidental duplicate" not in report
	assert "A repeated recommendation" not in report