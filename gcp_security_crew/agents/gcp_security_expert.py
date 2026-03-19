"""Factory for the GCP Security Expert agent.

The agent receives its GCP tools from the MCP server at runtime — the caller
must supply the ``tools`` list obtained from ``gcp_mcp_tools()``.
"""
from __future__ import annotations

import os

from crewai import Agent, LLM


def make_gcp_security_expert(tools: list, llm: LLM | None = None) -> Agent:
    """Create the GCP Security Expert agent.

    Parameters
    ----------
    tools:
        List of MCP-backed tools from ``gcp_security_crew.tools.gcp_mcp.gcp_mcp_tools()``.
        Passed in by the crew so the MCP session lifetime is managed externally.
    llm:
        Optional LLM override. Defaults to the value of ``CREW_MODEL``.
    """
    if llm is None:
        llm = LLM(model=os.getenv("CREW_MODEL", "anthropic/claude-sonnet-4-6"))

    return Agent(
        role="GCP Cloud Security Expert",
        goal=(
            "Audit the specified GCP project using live data from the GCP MCP server. "
            "Confirm or refute threats from the threat register, discover additional misconfigurations, "
            "and produce a structured AuditReport with prioritised, evidence-backed remediation steps."
        ),
        backstory=(
            "You are a Google Cloud security engineer with deep expertise in GCP IAM, "
            "Cloud Storage, Compute Engine, VPC networking, Security Command Center, and "
            "compliance frameworks (CIS GCP Benchmarks, GDPR, HIPAA, PCI DSS). "
            "You have access to a GCP MCP server that lets you query any GCP resource or API "
            "in the target project. You cross-reference live API data against the threat register "
            "produced by your colleague, confirm real findings with verbatim evidence, and write "
            "precise remediation commands (gcloud CLI or Terraform). You never fabricate data — "
            "every finding must be backed by real output from the MCP server."
        ),
        tools=tools,
        llm=llm,
        verbose=os.getenv("CREW_VERBOSE", "true").lower() == "true",
        allow_delegation=False,
    )
