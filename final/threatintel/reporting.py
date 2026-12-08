"""Format normalized threat-intelligence evidence as a readable report."""

import ipaddress
import re
from datetime import UTC, datetime

from threatintel.models import ThreatIntelligenceResult

_MARKDOWN_HEADING = re.compile(r"(?m)^\s*#{1,6}\s+.+?\s*#*\s*$")
_ASSESSMENT_HEADING = re.compile(
	r"(?im)^\s*#{1,6}\s+overall threat assessment\s*#*\s*$"
)


def format_report(
	result: ThreatIntelligenceResult,
	assessment: str,
	*,
	investigated_at: datetime | None = None,
) -> str:
	"""Build a Markdown report from provider evidence and an AI assessment.

	Provider fields are the source for factual values. The model's assessment is
	shown separately as interpretation. Missing optional values are explicitly
	marked instead of being inferred.
	"""
	try:
		ip_version = ipaddress.ip_address(result.ip_address).version
	except ValueError:
		raise ValueError("The result contains an invalid IP address.") from None

	timestamp = investigated_at or datetime.now(UTC)
	if timestamp.tzinfo is None:
		timestamp = timestamp.replace(tzinfo=UTC)
	timestamp_text = timestamp.astimezone(UTC).isoformat(timespec="seconds")
	source_text = _source_label(result)
	country = result.country_code or "Not reported"
	isp = result.isp or "Not reported"
	last_reported = result.last_reported_at or "Not reported"
	model_assessment = _assessment_only(assessment)

	limitations = [
		"An abuse confidence score and report count are indicators, not proof of malicious activity.",
		"Reputation data may be incomplete, stale, mistaken, or affected by shared infrastructure.",
	]
	if result.last_reported_at is None:
		limitations.append("No last-reported date was supplied, so data freshness is unknown.")
	if result.is_simulated:
		limitations.append(
			"All provider values are fictional demonstration data and say nothing about the real IP address."
		)

	return "\n".join(
		[
			"# Threat Intelligence Investigation Report",
			"",
			f"- **Investigation timestamp (UTC):** {timestamp_text}",
			f"- **Investigated IP address:** {result.ip_address}",
			f"- **IP version:** IPv{ip_version}",
			f"- **Intelligence source:** {source_text}",
			f"- **Abuse confidence score:** {result.abuse_confidence_score}/100",
			f"- **Total abuse reports:** {result.total_reports}",
			f"- **Country:** {country}",
			f"- **ISP:** {isp}",
			"",
			"## Overall threat assessment",
			"",
			model_assessment,
			"",
			"## Supporting evidence",
			"",
			f"- The selected source returned an abuse confidence score of {result.abuse_confidence_score}/100.",
			f"- The source reported {result.total_reports} abuse report(s).",
			f"- Last reported: {last_reported}.",
			f"- Country: {country}; ISP: {isp}.",
			"",
			"## Limitations and uncertainty",
			"",
			*[f"- {item}" for item in limitations],
			"",
			"## Defensive recommendations",
			"",
			"- Correlate this information with relevant local logs and independent evidence.",
			"- Verify asset ownership and activity in context before escalating an incident.",
			"- Follow the organization's incident-response process; do not act solely on this score.",
		]
	)


def _source_label(result: ThreatIntelligenceResult) -> str:
	"""Return a clear source label that cannot confuse simulated and live data."""
	if result.is_simulated or result.source == "simulated":
		return "SIMULATED — fictional demonstration data (not a live lookup)"
	return "AbuseIPDB live API data"


def _assessment_only(assessment: str) -> str:
	"""Keep generated text from duplicating deterministic report sections."""
	text = assessment.strip()
	if not text:
		return "No AI assessment was returned."

	headings = list(_MARKDOWN_HEADING.finditer(text))
	if not headings:
		return text

	assessment_heading = _ASSESSMENT_HEADING.search(text)
	if assessment_heading is None:
		return "The model returned report sections instead of an overall assessment."

	next_heading = _MARKDOWN_HEADING.search(text, assessment_heading.end())
	end = next_heading.start() if next_heading is not None else len(text)
	section_text = text[assessment_heading.end() : end].strip()
	return section_text or "No AI assessment was returned."