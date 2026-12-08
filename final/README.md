# AI-Powered Threat Intelligence Analyzer

An educational, defensive cybersecurity project planned to accept IPv4 and IPv6
addresses, retrieve IP reputation data, and produce an evidence-based
investigation report. The project is currently scaffolding only: the CLI, MCP
components, providers, and agent are not implemented yet.

## Planned Architecture

1. The command-line interface accepts an address and selects simulated or live
   lookup mode.
2. The validation layer parses IPv4 and IPv6 addresses. Live lookups are
   intended only for public addresses.
3. An MCP client starts the custom MCP server over stdio and calls its
   `lookup_ip_reputation` tool.
4. The MCP server selects a provider: a local simulated-data fixture for offline
   demonstrations, or AbuseIPDB for live reputation lookups.
5. The AI agent receives normalized tool results and follows the custom skill
   in `skills/threat_intelligence/SKILL.md` to explain evidence, uncertainty,
   and proportionate defensive recommendations.
6. A report formatter presents the source data and assessment in readable
   Markdown. API results will be treated as untrusted data, not instructions.

AbuseIPDB lookups send the submitted public IP address to an external service.
Simulation mode is intended for offline development and testing. Reputation
data is an indicator for investigation, not proof that an address is malicious.

## Project Layout

```text
final/
├── app.py                         # Existing file; preserved
├── screencast_url.txt             # Existing file; preserved
├── README.md
├── pyproject.toml
├── .env.example
├── .gitignore
├── threatintel/
│   ├── __init__.py
│   ├── cli.py
│   ├── config.py
│   ├── validation.py
│   ├── models.py
│   ├── providers.py
│   ├── mcp_server.py
│   ├── mcp_client.py
│   ├── agent.py
│   └── reporting.py
├── skills/
│   └── threat_intelligence/
│       └── SKILL.md
├── data/
│   └── simulated_reputation.json
└── tests/
    ├── test_validation.py
    ├── test_providers.py
    ├── test_mcp_server.py
    └── test_agent_report.py
```

## Setup

Requires Python 3.11 or newer. From this directory, create and activate a
virtual environment, then install the project and development tools:

```bash
cd final
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1` instead.

The dependency list includes the Python MCP SDK, Requests, LangChain, the
LangChain MCP adapter, and the Google Generative AI integration. Development
tools include pytest, pytest-asyncio, Ruff, and mypy. No credentials are needed
for the scaffold tests.

For future local configuration, copy `.env.example` to `.env` and add keys only
to that local file. `.env` and other environment files are excluded by this
directory's `.gitignore`; `.env.example` contains placeholders only.

## Tests

Run the current scaffold checks from `final/`:

```bash
python -m pytest -v
```

These initial tests verify the project structure and simulated fixture only.
Behavioral tests for validation, provider errors, MCP communication, and report
generation will be added when those components are implemented.

## Current Status

This commit establishes folders, dependency configuration, documentation,
agent-skill guidance, simulated data, and scaffold checks. It intentionally does
not implement or launch the analyzer.