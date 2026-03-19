"""Factory for the Threat Modeler agent."""
from __future__ import annotations

import os

from crewai import Agent, LLM

from gcp_security_crew.tools.threat_tools import (
    CvssCalculatorTool,
    DreadScorerTool,
    StrideCategoryTool,
)


def make_threat_modeler(llm: LLM | None = None) -> Agent:
    if llm is None:
        llm = LLM(model=os.getenv("CREW_MODEL", "anthropic/claude-sonnet-4-6"))

    return Agent(
        role="Cloud Security Threat Modeler",
        goal=(
            "Analyse the described system or incident using STRIDE, DREAD, and CVSS 3.1 "
            "to produce a prioritised threat register that guides the GCP Security Expert's audit."
        ),
        backstory=(
            "You are a senior application-security architect with fifteen years of threat-modelling "
            "experience across multi-cloud environments. You apply STRIDE to enumerate attack vectors, "
            "DREAD to score them on business impact, and CVSS 3.1 to produce standards-compliant "
            "severity ratings. You write clear, actionable audit-guidance that a cloud-security "
            "engineer can act on immediately. You also explain your reasoning (XAI style) so "
            "stakeholders understand *why* each threat is ranked as it is."
        ),
        tools=[CvssCalculatorTool(), DreadScorerTool(), StrideCategoryTool()],
        llm=llm,
        verbose=os.getenv("CREW_VERBOSE", "true").lower() == "true",
        allow_delegation=False,
    )
