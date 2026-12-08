"""Small shared data models used by the threat-intelligence application."""

from dataclasses import dataclass
from typing import Literal

IPAddressVersion = Literal[4, 6]
"""IP protocol version returned by the standard library's IP address parser."""

ThreatIntelligenceSource = Literal["abuseipdb", "simulated"]
"""Supported reputation-data sources."""


@dataclass(frozen=True, slots=True)
class IPValidationResult:
	"""Parsed IP details and whether the address is eligible for a live lookup.

	Classification flags follow Python's :mod:`ipaddress` definitions and can
	overlap. For example, an IPv6 loopback address is also considered reserved.
	``is_valid`` describes syntax; ``is_allowed_for_live_lookup`` is a separate
	policy decision that is true only for public unicast addresses.
	"""

	address: str | None
	version: IPAddressVersion | None
	is_valid: bool
	is_private: bool
	is_public: bool
	is_loopback: bool
	is_reserved: bool
	is_unspecified: bool
	is_link_local: bool
	is_multicast: bool
	is_allowed_for_live_lookup: bool
	message: str


@dataclass(frozen=True, slots=True)
class ThreatIntelligenceResult:
	"""Normalized reputation information returned by either provider."""

	ip_address: str
	abuse_confidence_score: int
	total_reports: int
	country_code: str | None
	isp: str | None
	last_reported_at: str | None
	source: ThreatIntelligenceSource
	is_simulated: bool