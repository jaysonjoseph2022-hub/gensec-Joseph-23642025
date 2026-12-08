"""Validate IPv4 and IPv6 addresses for defensive reputation lookups."""

import ipaddress

from threatintel.models import IPAddressVersion, IPValidationResult


def validate_ip_address(value: str) -> IPValidationResult:
	"""Parse an IP address and determine whether it may be looked up live.

	Both IPv4 and IPv6 are accepted. A syntactically valid address is eligible
	for a live threat-intelligence request only when it is a globally routable
	unicast address. Invalid input and valid but ineligible addresses return a
	clear explanation in ``message``.

	Args:
		value: User-provided IPv4 or IPv6 address.

	Returns:
		Structured parse details and address classification flags. Flags may
		overlap according to :mod:`ipaddress` semantics.
	"""
	if not isinstance(value, str) or not value.strip():
		return _invalid_result("Enter an IPv4 or IPv6 address.")

	try:
		parsed = ipaddress.ip_address(value.strip())
	except ValueError:
		return _invalid_result(
			"Invalid IP address. Enter a valid IPv4 or IPv6 address."
		)

	is_public = (
		parsed.is_global
		and not parsed.is_private
		and not parsed.is_loopback
		and not parsed.is_reserved
		and not parsed.is_unspecified
		and not parsed.is_link_local
		and not parsed.is_multicast
	)
	version: IPAddressVersion = 4 if parsed.version == 4 else 6

	if is_public:
		message = (
			f"Valid public IPv{version} address. It may be used for a live "
			"threat-intelligence lookup."
		)
	else:
		message = _ineligible_message(parsed)

	return IPValidationResult(
		address=str(parsed),
		version=version,
		is_valid=True,
		is_private=parsed.is_private,
		is_public=is_public,
		is_loopback=parsed.is_loopback,
		is_reserved=parsed.is_reserved,
		is_unspecified=parsed.is_unspecified,
		is_link_local=parsed.is_link_local,
		is_multicast=parsed.is_multicast,
		is_allowed_for_live_lookup=is_public,
		message=message,
	)


def _invalid_result(message: str) -> IPValidationResult:
	"""Build a consistent result for input that cannot be parsed."""
	return IPValidationResult(
		address=None,
		version=None,
		is_valid=False,
		is_private=False,
		is_public=False,
		is_loopback=False,
		is_reserved=False,
		is_unspecified=False,
		is_link_local=False,
		is_multicast=False,
		is_allowed_for_live_lookup=False,
		message=message,
	)


def _ineligible_message(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
	"""Explain why a valid address is not eligible for a live lookup."""
	if address.is_unspecified:
		return "Unspecified addresses cannot be used for live lookups."
	if address.is_loopback:
		return "Loopback addresses refer to this device and cannot be looked up live."
	if address.is_reserved:
		return "Reserved addresses cannot be used for live lookups."
	if address.is_private:
		return "Private addresses are not globally routable and cannot be looked up live."
	if address.is_link_local:
		return "Link-local addresses are not globally routable and cannot be looked up live."
	if address.is_multicast:
		return "Multicast addresses are not unicast hosts and cannot be looked up live."
	return (
		"This address is not a globally routable public unicast address and "
		"cannot be used for a live lookup."
	)