# AI-Powered Threat Intelligence Analyzer

An educational defensive command-line application for investigating one IPv4
or IPv6 address at a time. It gathers IP reputation evidence through a custom
MCP server, asks a Gemini model for a cautious interpretation, and prints a
readable report. It does not scan, exploit, block, or otherwise act on hosts.

Reputation information is an investigative indicator, not proof that an IP is
malicious. Simulated records are fictional and must never be treated as
real-world intelligence.

## Architecture

1. `threatintel.cli` accepts one natural-language question or starts an
   interactive session for multiple investigations.
2. `threatintel.agent` extracts and validates one IP, calls the existing MCP
   client, and supplies normalized evidence plus the analyst skill to Gemini.
3. `threatintel.mcp_client` launches `threatintel.mcp_server` over stdio using
   the official Python MCP SDK.
4. `threatintel.mcp_server` exposes `lookup_ip_reputation` and selects either
   the local simulated provider or AbuseIPDB according to `THREAT_INTEL_MODE`.
5. `threatintel.reporting` formats the provider's structured facts and the
   model's assessment as Markdown, labeling fictional data clearly and marking
   missing fields as not reported.

The agent does not call AbuseIPDB directly. Live reputation results and the
user's question are sent to the configured Gemini service for interpretation;
do not submit information you are not permitted to share with that service.

## Installation

Requires Python 3.11 or newer. On Kali Linux, install the Python tools if they
are not already available:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv
```

From the course repository root, create and activate a project-local virtual
environment, then install the application and development tools:

```bash
cd final
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

On Windows PowerShell, activate the environment with
`.venv\Scripts\Activate.ps1`.

## Environment Configuration

Copy the placeholder file to a local `.env`, then edit it with your own
configuration. Never commit `.env` or paste real keys into source files:

```bash
cp .env.example .env
```

Set `GOOGLE_API_KEY` for AI-generated reports. `GOOGLE_MODEL` selects the Gemini
model and defaults to `gemini-3.5-flash-lite`; `LLM_MODEL` is still accepted as a
legacy alias. Optional `LLM_TEMPERATURE` defaults to `0.2` and accepts values
from `0` to `2`.

For a temporary shell setting, use:

```bash
export GOOGLE_MODEL="gemini-3.5-flash-lite"
```

For offline provider data, use:

```dotenv
THREAT_INTEL_MODE=simulated
```

Simulated mode reads the fictional records in
`data/simulated_reputation.json` and requires no AbuseIPDB key. It still
requires `GOOGLE_API_KEY` when running the real AI agent; automated tests mock
Gemini and need no credentials.

For live reputation data, use:

```dotenv
THREAT_INTEL_MODE=abuseipdb
ABUSEIPDB_API_KEY=your_AbuseIPDB_key
GOOGLE_API_KEY=your_Google_Gemini_key
```

Live lookups are restricted to globally routable public unicast IP addresses.
The CLI reports missing configuration without displaying key values. `.env` is
excluded by the project-local `.gitignore`; `.env.example` contains placeholders
only.

## MCP Server

The MCP server is a separate process launched by the client with
`python -m threatintel.mcp_server`. It communicates over stdio using the official
Python MCP SDK and exposes the `lookup_ip_reputation` tool. The server selects
the configured provider; the AI agent never calls AbuseIPDB directly. In
simulated mode the server reads only local fixture data. In live mode it
validates the address, then sends one lookup request to AbuseIPDB. The client
closes the server process when its session ends.

## Launching

### Streamlit Dashboard

With the project virtual environment activated, install the optional dashboard
dependency and start Streamlit:

```bash
python -m pip install -e ".[dashboard]"
streamlit run dashboard.py
```

Open the dashboard at [http://localhost:8501](http://localhost:8501). The
existing terminal interface remains available separately.

Start an interactive session, investigate multiple addresses, and type `quit`
or `exit` to leave:

```bash
python -m threatintel.cli
```

Run one investigation and exit:

```bash
python -m threatintel.cli "Investigate 198.51.100.23 and explain the evidence"
```

The example address is reserved for documentation and will return fictional
data only in simulated mode. A public address such as `8.8.8.8` is needed for a
live AbuseIPDB lookup.

To run an explicit simulated demonstration, set the mode and start a one-shot
question:

```bash
export THREAT_INTEL_MODE=simulated
python -m threatintel.cli "Investigate 198.51.100.23"
```

For live mode, configure both API keys first, then use an authorized public IP:

```bash
export THREAT_INTEL_MODE=abuseipdb
python -m threatintel.cli "Review the reputation of 8.8.8.8"
```

The command examples do not contain or set real credentials. Use the local
`.env` file for keys rather than placing them in shell history.

## Reports

Each report includes the UTC investigation time, IP address and version, data
source, confidence score, report count, country and ISP when available, a single
Gemini-generated overall assessment, supporting provider evidence, limitations,
and defensive recommendations. The formatter owns factual sections; Gemini
returns only the assessment. Missing provider fields are printed as “Not
reported.” Simulated results are explicitly labeled fictional and not live
intelligence.

## Testing and Linting

Run all tests and Ruff from `final/`:

```bash
python -m pytest -v
ruff check .
```

The suite uses mocked provider and Gemini responses, the local fixture, and an
end-to-end test that launches the MCP server over stdio in simulated mode. It
does not require real API keys or external API calls.

## Security Considerations and Limitations

- IP reputation is an indicator, not proof of malicious activity. Correlate
   results with local logs and independent evidence.
- Simulated records are fictional and must not be used to make decisions about
   real addresses.
- Live mode sends the submitted public IP to AbuseIPDB. The investigation
   question and reputation result are also sent to the configured Gemini service
   for interpretation; do not submit information you are not allowed to share.
- API keys are read from environment configuration and are not printed in
   reports or handled as report data. Keep `.env` private and untracked.
- No real AbuseIPDB credentials are required by the test suite. Live integration
   is verified with mocked HTTP responses unless an authorized manual test is
   deliberately performed.
- This project performs reputation lookups only. It does not scan, exploit,
   block, or take action against investigated systems.