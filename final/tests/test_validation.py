"""Tests for IP parsing, classification, and live lookup eligibility."""

from threatintel.validation import validate_ip_address


def test_valid_public_ipv4_is_allowed_for_live_lookup() -> None:
    result = validate_ip_address("8.8.8.8")

    assert result.is_valid
    assert result.address == "8.8.8.8"
    assert result.version == 4
    assert result.is_public
    assert result.is_allowed_for_live_lookup
    assert result.message.startswith("Valid public IPv4")


def test_valid_public_ipv6_is_allowed_for_live_lookup() -> None:
    result = validate_ip_address("2001:4860:4860::8888")

    assert result.is_valid
    assert result.address == "2001:4860:4860::8888"
    assert result.version == 6
    assert result.is_public
    assert result.is_allowed_for_live_lookup


def test_malformed_addresses_are_rejected_with_clear_message() -> None:
    for value in ("", "not-an-ip", "256.1.1.1", "2001:::1"):
        result = validate_ip_address(value)

        assert not result.is_valid
        assert result.address is None
        assert result.version is None
        assert not result.is_allowed_for_live_lookup
        assert "valid IPv4 or IPv6 address" in result.message or value == ""


def test_private_addresses_are_valid_but_not_allowed_live() -> None:
    for value in ("192.168.1.10", "fd12:3456:789a::1"):
        result = validate_ip_address(value)

        assert result.is_valid
        assert result.is_private
        assert not result.is_public
        assert not result.is_allowed_for_live_lookup
        assert "Private" in result.message


def test_loopback_addresses_are_identified_and_blocked() -> None:
    for value in ("127.0.0.1", "::1"):
        result = validate_ip_address(value)

        assert result.is_valid
        assert result.is_loopback
        assert not result.is_allowed_for_live_lookup
        assert "Loopback" in result.message


def test_reserved_addresses_are_identified_and_blocked() -> None:
    result = validate_ip_address("240.0.0.1")

    assert result.is_valid
    assert result.is_reserved
    assert not result.is_allowed_for_live_lookup
    assert "Reserved" in result.message


def test_unspecified_addresses_are_identified_and_blocked() -> None:
    for value in ("0.0.0.0", "::"):
        result = validate_ip_address(value)

        assert result.is_valid
        assert result.is_unspecified
        assert not result.is_allowed_for_live_lookup
        assert "Unspecified" in result.message


def test_shared_address_space_is_not_mistaken_for_public() -> None:
    result = validate_ip_address("100.64.0.1")

    assert result.is_valid
    assert not result.is_private
    assert not result.is_public
    assert not result.is_allowed_for_live_lookup


def test_multicast_is_not_allowed_even_when_ipaddress_marks_it_global() -> None:
    result = validate_ip_address("224.0.0.1")

    assert result.is_valid
    assert result.is_multicast
    assert not result.is_public
    assert not result.is_allowed_for_live_lookup
    assert "Multicast" in result.message


def test_surrounding_whitespace_is_ignored_and_address_is_normalized() -> None:
    result = validate_ip_address("  2001:4860:4860:0:0:0:0:8888  ")

    assert result.is_valid
    assert result.address == "2001:4860:4860::8888"