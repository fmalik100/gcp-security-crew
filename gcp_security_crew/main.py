"""CLI entry point for the GCP Security Crew."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _load_env() -> None:
    """Load .env if python-dotenv is available (dev convenience)."""
    try:
        from dotenv import load_dotenv

        env_file = Path(__file__).parent.parent / ".env"
        if env_file.exists():
            load_dotenv(env_file)
    except ImportError:
        pass


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="security-crew",
        description="Run the GCP Security Crew: Threat Modeler + GCP Security Expert.",
    )
    p.add_argument(
        "scenario",
        help=(
            "Free-text description of the system or incident to analyse. "
            "Alternatively, pass @path/to/scenario.txt to read from a file."
        ),
    )
    p.add_argument(
        "--project",
        required=False,
        default=None,
        metavar="PROJECT_ID",
        help="GCP project ID to audit (overrides GCP_PROJECT_ID env var).",
    )
    p.add_argument(
        "--org",
        default=None,
        metavar="ORG_ID",
        help="GCP organisation ID for org-level SCC findings.",
    )
    p.add_argument(
        "--focus",
        nargs="*",
        default=[],
        metavar="AREA",
        help="Space-separated list of focus areas, e.g. --focus IAM 'Cloud Storage'",
    )
    p.add_argument(
        "--compliance",
        nargs="*",
        default=["CIS GCP", "GDPR", "HIPAA", "PCI DSS"],
        metavar="FRAMEWORK",
        help="Compliance frameworks to reference.",
    )
    p.add_argument(
        "--json-out",
        default=None,
        metavar="FILE",
        help="Write the AuditReport JSON to FILE in addition to terminal output.",
    )
    p.add_argument(
        "--model",
        default=None,
        metavar="MODEL",
        help="Override the LLM model (e.g. anthropic/claude-opus-4-6).",
    )
    p.add_argument(
        "--agent",
        choices=["both", "threat", "security"],
        default="both",
        help=(
            "Which agent(s) to run. "
            "'both' (default): Threat Modeler then GCP Security Expert. "
            "'threat': Threat Modeler only (no GCP queries). "
            "'security': GCP Security Expert only (skips threat modelling)."
        ),
    )
    return p


def main() -> None:
    _load_env()
    parser = _build_parser()
    args = parser.parse_args()

    # Resolve scenario text
    scenario_text: str = args.scenario
    if scenario_text.startswith("@"):
        path = Path(scenario_text[1:])
        if not path.exists():
            print(f"Error: scenario file '{path}' not found.", file=sys.stderr)
            sys.exit(1)
        scenario_text = path.read_text()

    # Resolve project ID
    project_id = args.project or os.getenv("GCP_PROJECT_ID")
    if not project_id:
        print(
            "Error: GCP project ID required. Use --project or set GCP_PROJECT_ID.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Apply model override before importing crew (which reads env at import time)
    if args.model:
        os.environ["CREW_MODEL"] = args.model

    # Lazy imports — keep startup fast and avoid loading heavy deps for --help
    from gcp_security_crew.models.scenario import SecurityScenario
    from gcp_security_crew.crew import run_security_crew, run_security_expert_only, run_threat_modeler_only
    from gcp_security_crew.reporting.renderer import render_report

    scenario = SecurityScenario(
        description=scenario_text,
        gcp_project_id=project_id,
        gcp_org_id=args.org or os.getenv("GCP_ORG_ID"),
        focus_areas=args.focus,
        compliance_frameworks=args.compliance,
    )

    agent_mode = args.agent
    print(f"\nStarting GCP Security Crew for project: {project_id} (mode: {agent_mode})\n")

    if agent_mode == "security":
        report = run_security_expert_only(scenario)
        render_report(report)
    elif agent_mode == "threat":
        threat_register = run_threat_modeler_only(scenario)
        print(threat_register.model_dump_json(indent=2))
    else:
        report = run_security_crew(scenario)
        render_report(report)

    if args.json_out and agent_mode != "threat":
        out_path = Path(args.json_out)
        out_path.write_text(report.model_dump_json(indent=2))
        print(f"\nAuditReport written to: {out_path}")


if __name__ == "__main__":
    main()
