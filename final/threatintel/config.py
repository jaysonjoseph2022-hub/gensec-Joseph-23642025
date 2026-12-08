"""Small helpers for reading local application configuration."""

import os

ABUSEIPDB_API_KEY_ENV = "ABUSEIPDB_API_KEY"
"""Environment variable used to configure the AbuseIPDB API key."""


def get_abuseipdb_api_key() -> str | None:
	"""Return the configured AbuseIPDB key, or ``None`` if it is missing.

	The key is read from the process environment at call time so it is never
	stored in source code or cached in this module. Callers must not log it.
	"""
	api_key = os.environ.get(ABUSEIPDB_API_KEY_ENV, "").strip()
	return api_key or None