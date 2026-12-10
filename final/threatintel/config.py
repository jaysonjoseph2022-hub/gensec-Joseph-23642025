"""Small helpers for reading local application configuration."""

import os
from pathlib import Path

from dotenv import load_dotenv

from threatintel.models import ThreatIntelligenceSource

_PROJECT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(_PROJECT_ENV_FILE, override=False)

ABUSEIPDB_API_KEY_ENV = "ABUSEIPDB_API_KEY"
"""Environment variable used to configure the AbuseIPDB API key."""

GOOGLE_API_KEY_ENV = "GOOGLE_API_KEY"
"""Environment variable used to configure the Google Gemini API key."""

THREAT_INTEL_MODE_ENV = "THREAT_INTEL_MODE"
"""Environment variable that selects simulated or live reputation data."""


def get_abuseipdb_api_key() -> str | None:
	"""Return the configured AbuseIPDB key, or ``None`` if it is missing.

	The key is read from the process environment at call time so it is never
	stored in source code or cached in this module. Callers must not log it.
	"""
	api_key = os.environ.get(ABUSEIPDB_API_KEY_ENV, "").strip()
	return api_key or None


def get_google_api_key() -> str | None:
	"""Return the Google API key from the environment, or ``None`` if absent.

	The key is never written to logs or included in configuration errors.
	"""
	api_key = os.environ.get(GOOGLE_API_KEY_ENV, "").strip()
	return api_key or None


def get_llm_model_name() -> str:
	"""Return the configured Gemini model, preferring ``GOOGLE_MODEL``.

	``LLM_MODEL`` remains as a backward-compatible alias for existing local
	configuration files. New setups should use ``GOOGLE_MODEL``.
	"""
	model_name = os.environ.get("GOOGLE_MODEL", "").strip()
	if not model_name:
		model_name = os.environ.get("LLM_MODEL", "gemini-3.5-flash-lite").strip()
	if not model_name:
		raise ValueError("GOOGLE_MODEL must contain a model name.")
	return model_name


def get_llm_temperature() -> float:
	"""Return a validated, low-variance model temperature from 0 to 2."""
	value = os.environ.get("LLM_TEMPERATURE", "0.2").strip()
	try:
		temperature = float(value)
	except ValueError:
		raise ValueError("LLM_TEMPERATURE must be a number from 0 to 2.") from None
	if not 0.0 <= temperature <= 2.0:
		raise ValueError("LLM_TEMPERATURE must be a number from 0 to 2.")
	return temperature


def get_threat_intel_mode() -> ThreatIntelligenceSource:
	"""Read and validate the provider mode, defaulting to offline simulation.

	Set ``THREAT_INTEL_MODE=abuseipdb`` to use live AbuseIPDB lookups. The
	default ``simulated`` mode never makes an external reputation request.
	"""
	mode = os.environ.get(THREAT_INTEL_MODE_ENV, "simulated").strip().lower()
	if mode == "simulated":
		return "simulated"
	if mode == "abuseipdb":
		return "abuseipdb"
	raise ValueError(
		"THREAT_INTEL_MODE must be either 'simulated' or 'abuseipdb'."
	)