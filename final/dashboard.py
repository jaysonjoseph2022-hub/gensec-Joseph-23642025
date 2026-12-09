"""Streamlit dashboard for defensive IP reputation investigations."""

import asyncio
import logging
import re

import streamlit as st

from threatintel.agent import (
	AgentConfigurationError,
	AgentInputError,
	AgentMCPError,
	AgentModelError,
	InvestigationProgress,
	MissingGoogleAPIKeyError,
	ThreatIntelligenceAgent,
)
from threatintel.config import (
	get_abuseipdb_api_key,
	get_google_api_key,
	get_threat_intel_mode,
)
from threatintel.models import ThreatIntelligenceResult
from threatintel.reporting import format_report
from threatintel.validation import validate_ip_address

LOGGER = logging.getLogger(__name__)
SEVERITY_PATTERN = re.compile(
	r"(?im)^\s*severity:\s*(informational|low|moderate|high|insufficient evidence)\s*$"
)

st.set_page_config(
	page_title="Threat Intelligence Analyzer",
	page_icon="🔎",
	layout="wide",
)

if "dashboard_investigation" not in st.session_state:
	st.session_state.dashboard_investigation = None
if "dashboard_error" not in st.session_state:
	st.session_state.dashboard_error = None
if "dashboard_activity" not in st.session_state:
	st.session_state.dashboard_activity = []
if "dashboard_report" not in st.session_state:
	st.session_state.dashboard_report = None
if "dashboard_status" not in st.session_state:
	st.session_state.dashboard_status = "Ready"

st.title("Threat Intelligence Analyzer")
st.caption("DEFENSIVE IP REPUTATION WORKSPACE")
st.markdown(
	"Review IP reputation evidence with a cautious, source-aware assessment. "
	"This dashboard is a separate interface; the terminal application remains available."
)

try:
	provider_mode = get_threat_intel_mode()
except ValueError:
	provider_mode = None

with st.sidebar:
	st.markdown("### Threat Intelligence")
	st.caption("Defensive IP reputation workspace")
	selected_page = st.radio(
		"Dashboard navigation",
		("Investigation", "About & safety"),
		label_visibility="collapsed",
		key="dashboard_navigation",
	)
	st.divider()
	st.subheader("Provider configuration")
	if provider_mode is None:
		st.error("THREAT_INTEL_MODE must be 'simulated' or 'abuseipdb'.")
	else:
		st.markdown(f"**Current mode:** `{provider_mode}`")
		if provider_mode == "simulated":
			st.warning("Simulated results are fictional demonstration data.")
		else:
			st.caption("Live lookups are limited to public IP addresses.")
	if get_google_api_key() is None:
		st.info("Gemini: credentials required")
	else:
		st.caption("Gemini: configured")
	if provider_mode == "abuseipdb" and get_abuseipdb_api_key() is None:
		st.info("AbuseIPDB: credentials required for live lookups")
	elif provider_mode == "abuseipdb":
		st.caption("AbuseIPDB: configured")
	else:
		st.caption("AbuseIPDB: not required in simulated mode")

	if selected_page == "Investigation":
		st.divider()
		if st.button("Clear current investigation", use_container_width=True):
			st.session_state.dashboard_investigation = None
			st.session_state.dashboard_error = None
			st.session_state.dashboard_activity = []
			st.session_state.dashboard_report = None
			st.session_state.dashboard_status = "Ready"
			st.session_state.investigation_ip_input = ""

st.divider()
if selected_page == "About & safety":
	st.subheader("About this analyzer")
	st.write(
		"The dashboard validates one IP address, retrieves reputation evidence "
		"through the existing MCP server, and uses Gemini to provide a cautious assessment."
	)
	st.info(
		"Reputation scores are indicators, not proof of malicious activity. "
		"Correlate results with local evidence before making decisions."
	)
	st.caption(
		"Simulated records are fictional. Live mode sends the submitted public IP "
		"to AbuseIPDB and the investigation evidence to Gemini."
	)
	st.stop()

st.subheader("Investigation")
with st.form("ip_investigation_form", clear_on_submit=False):
	ip_input = st.text_input(
		"IP address",
		placeholder="198.51.100.23 or 2001:db8::25",
		help="Enter one IPv4 or IPv6 address. Simulated fixture addresses are fictional.",
		key="investigation_ip_input",
	)
	submitted = st.form_submit_button("Analyze IP", type="primary")

if submitted:
	st.session_state.dashboard_investigation = None
	st.session_state.dashboard_error = None
	st.session_state.dashboard_activity = []
	st.session_state.dashboard_report = None
	st.session_state.dashboard_status = "Working"
	validation = validate_ip_address(ip_input)
	if not validation.is_valid or validation.address is None:
		st.session_state.dashboard_status = "Needs attention"
		st.session_state.dashboard_error = validation.message
	elif provider_mode is None:
		st.session_state.dashboard_status = "Needs attention"
		st.session_state.dashboard_error = (
			"Configuration error: set THREAT_INTEL_MODE to 'simulated' or 'abuseipdb'."
		)
	elif provider_mode == "abuseipdb" and not validation.is_allowed_for_live_lookup:
		st.session_state.dashboard_status = "Needs attention"
		st.session_state.dashboard_error = validation.message
	elif provider_mode == "abuseipdb" and get_abuseipdb_api_key() is None:
		st.session_state.dashboard_status = "Needs attention"
		st.session_state.dashboard_error = (
			"Live mode requires ABUSEIPDB_API_KEY. Configure it in your local .env file."
		)
	elif get_google_api_key() is None:
		st.session_state.dashboard_status = "Needs attention"
		st.session_state.dashboard_error = (
			"Gemini requires GOOGLE_API_KEY. Configure it in your local .env file."
		)
	else:
		activity: list[InvestigationProgress] = []
		try:
			with st.spinner("Querying the MCP threat-intelligence service and Gemini..."):
				agent = ThreatIntelligenceAgent()
				investigation = asyncio.run(
					agent.investigate_with_evidence(
						f"Investigate {validation.address}",
						progress_callback=activity.append,
					)
				)
			try:
				report = format_report(
					investigation.reputation,
					investigation.assessment,
				)
			except Exception:  # noqa: BLE001
				LOGGER.warning("Report formatting failed; internal details were withheld.")
				st.session_state.dashboard_error = (
					"The investigation completed, but its report could not be generated."
				)
			else:
				st.session_state.dashboard_investigation = investigation
				st.session_state.dashboard_report = report
				st.session_state.dashboard_status = "Complete"
		except (AgentInputError, AgentConfigurationError) as error:
			st.session_state.dashboard_status = "Needs attention"
			st.session_state.dashboard_error = str(error)
		except AgentMCPError:
			st.session_state.dashboard_status = "Failed"
			st.session_state.dashboard_error = (
				"The MCP lookup failed. Check the server and provider configuration."
			)
		except AgentModelError:
			st.session_state.dashboard_status = "Failed"
			st.session_state.dashboard_error = (
				"Gemini could not generate an assessment. Check model configuration and try again."
			)
		except MissingGoogleAPIKeyError:
			st.session_state.dashboard_status = "Needs attention"
			st.session_state.dashboard_error = (
				"Gemini requires GOOGLE_API_KEY. Configure it in your local .env file."
			)
		except Exception:  # noqa: BLE001
			st.session_state.dashboard_status = "Failed"
			LOGGER.warning("Dashboard investigation failed; internal details were withheld.")
			st.session_state.dashboard_error = (
				"The investigation failed. Sensitive internal details were withheld."
			)
		finally:
			st.session_state.dashboard_activity = activity

status = st.session_state.dashboard_status
if status == "Complete":
	st.success("Investigation complete")
elif status == "Working":
	st.info("Investigation in progress")
elif status == "Needs attention":
	st.warning("Check the input or configuration below")
elif status == "Failed":
	st.error("Investigation failed")
else:
	st.caption("Status: Ready for an IP address")

if st.session_state.dashboard_error:
	st.error(st.session_state.dashboard_error)

activity = st.session_state.dashboard_activity
if activity:
	with st.expander("MCP and Gemini activity", expanded=True):
		stage_titles = {
			"mcp_connection": "MCP connection",
			"mcp_tool": "MCP tool",
			"gemini_assessment": "Gemini assessment",
		}
		for event in activity:
			status_icon = {
				"started": "⏳",
				"completed": "✓",
				"failed": "!",
			}[event.status]
			stage_title = stage_titles.get(
				event.stage, event.stage.replace("_", " ").title()
			)
			st.markdown(
				f"{status_icon} **{stage_title}** "
				f"— {event.message}"
			)

if activity or st.session_state.dashboard_investigation is not None:
	st.divider()

investigation = st.session_state.dashboard_investigation
if investigation is not None:
	reputation: ThreatIntelligenceResult = investigation.reputation
	if reputation.is_simulated or reputation.source == "simulated":
		st.warning("SIMULATED: fictional demonstration data, not live intelligence.")
	else:
		st.success("LIVE: reputation data returned by the AbuseIPDB API.")

	st.markdown("### Threat intelligence")
	columns = st.columns(3)
	columns[0].metric(
		"IP address",
		f"{reputation.ip_address} · IPv{investigation.ip_version}",
	)
	columns[1].metric("Abuse confidence", f"{reputation.abuse_confidence_score}/100")
	columns[2].metric("Total reports", reputation.total_reports)
	secondary_columns = st.columns(3)
	severity_match = SEVERITY_PATTERN.search(investigation.assessment)
	severity = severity_match.group(1).title() if severity_match else "Not stated"
	secondary_columns[0].metric("AI-assessed severity", severity)
	secondary_columns[1].metric("Country", reputation.country_code or "Not reported")
	secondary_columns[2].metric("ISP", reputation.isp or "Not reported")
	if severity == "High":
		st.error("Gemini assessed the evidence as high severity; corroborate before escalation.")
	elif severity == "Moderate":
		st.warning("Gemini assessed the evidence as moderate severity; verify in context.")
	elif severity == "Low":
		st.success("Gemini assessed the evidence as low severity.")
	elif severity == "Informational":
		st.info("Gemini assessed the evidence as informational.")
	elif severity == "Insufficient Evidence":
		st.info("Gemini reports insufficient evidence to assign a threat severity.")
	else:
		st.info("The AI assessment did not provide a severity label.")

	st.caption(f"Last reported: {reputation.last_reported_at or 'Not reported'}")

	st.markdown("### Overall threat assessment")
	st.write(investigation.assessment)
	st.caption("MCP lookup completed; normalized provider evidence received.")

	report = st.session_state.dashboard_report
	if report:
		st.markdown("### Security investigation report")
		st.markdown(report)
		filename_ip = re.sub(r"[^A-Za-z0-9._-]", "_", reputation.ip_address)
		st.download_button(
			"Download Markdown report",
			data=report,
			file_name=f"threat-intelligence-{filename_ip}.md",
			mime="text/markdown",
			key="download_threat_report",
		)