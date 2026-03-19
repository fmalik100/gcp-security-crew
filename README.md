# GCP Security Crew

A CrewAI-based mini security team with two collaborating agents:

| Agent | Role |
|---|---|
| **Threat Modeler** | Applies STRIDE + DREAD + CVSS 3.1 to enumerate and score attack vectors |
| **GCP Security Expert** | Audits live GCP resources via a **local GCP MCP server** and produces an evidence-backed report |

## Architecture

```
User scenario
      │
      ▼
┌─────────────────────┐     ThreatRegister (Pydantic)
│   Threat Modeler    │ ──────────────────────────────► ┌──────────────────────────┐
│  (STRIDE/DREAD/CVSS)│                                 │   GCP Security Expert    │
└─────────────────────┘                                 │  ┌────────────────────┐  │
                                                        │  │  Local GCP MCP     │  │
                                                        │  │  Server (stdio)    │  │
                                                        │  └────────────────────┘  │
                                                        └──────────────────────────┘
                                                                    │
                                                              AuditReport (Pydantic)
                                                                    │
                                                              Rich terminal output
                                                              + optional JSON file
```

The GCP Security Expert **never calls the GCP SDK directly**. All GCP access goes
through a local MCP server subprocess (`gcp-mcp`) that is spawned automatically and
shut down when the crew finishes.

## Requirements

- Python 3.11+
- [uv](https://docs.astral.sh/uv/) (recommended — used to run `gcp-mcp` via `uvx`)
- An Anthropic API key
- GCP credentials — either ADC (`gcloud auth application-default login`) or a service account JSON key

## Setup

```bash
# 1. Clone and install
git clone <repo>
cd gcp-security-crew
pip install -e .

# 2. Configure
cp .env.example .env
# Edit .env: set ANTHROPIC_API_KEY and GCP_PROJECT_ID

# 3. Authenticate with GCP (Application Default Credentials)
gcloud auth application-default login
```

## Usage

```bash
# Basic run
security-crew "We expose a public Cloud Run service backed by a Cloud SQL database.
Users upload files to a Cloud Storage bucket. IAM is managed by three teams." \
  --project my-gcp-project-id

# With focus areas and JSON output
security-crew "Multi-tenant SaaS on GKE with Workload Identity" \
  --project my-project \
  --org 123456789012 \
  --focus IAM "Cloud Storage" "Compute Engine" \
  --json-out report.json

# Read scenario from file
security-crew @scenario.txt --project my-project

# Use a different model
security-crew "..." --project my-project --model anthropic/claude-opus-4-6
```

## GCP MCP Server

The local GCP MCP server is spawned as a **stdio subprocess** — no network port,
no daemon, no manual startup required. The default command is:

```
uvx gcp-mcp
```

This uses `uv`'s tool runner to pull and execute `gcp-mcp` from PyPI on demand.
Alternatively, install it permanently:

```bash
pip install "gcp-security-crew[gcp-server]"
# then set in .env:
# GCP_MCP_COMMAND=python
# GCP_MCP_ARGS=-m gcp_mcp
```

See `.env.example` for all MCP server configuration options.

## Output

The crew produces:
- **Rich terminal table** — severity-coloured findings with remediation summaries
- **`AuditReport` Pydantic object** — structured, machine-readable
- **JSON file** (optional, `--json-out`) — full report for downstream tooling

## Project structure

```
gcp_security_crew/
├── agents/
│   ├── threat_modeler.py       # Threat Modeler agent factory
│   └── gcp_security_expert.py  # GCP Security Expert agent factory
├── models/
│   ├── findings.py             # ThreatRegister + AuditReport Pydantic models
│   └── scenario.py             # SecurityScenario input model
├── tools/
│   ├── threat_tools.py         # CvssCalculatorTool, DreadScorerTool, StrideCategoryTool
│   └── gcp_mcp.py              # gcp_mcp_tools() context manager → MCPServerAdapter
├── reporting/
│   └── renderer.py             # Rich terminal renderer
├── crew.py                     # Crew assembly + task wiring
└── main.py                     # CLI entry point
```
