"""Crew assembly — wires agents, tasks, and the GCP MCP server together."""
from __future__ import annotations

import json
import os

from crewai import Crew, LLM, Process, Task

from gcp_security_crew.agents.gcp_security_expert import make_gcp_security_expert
from gcp_security_crew.agents.threat_modeler import make_threat_modeler
from gcp_security_crew.models.findings import AuditReport, GCPFinding, Severity, ThreatRegister
from gcp_security_crew.models.scenario import SecurityScenario
from gcp_security_crew.tools.gcp_mcp import gcp_mcp_tools


def run_security_crew(scenario: SecurityScenario) -> AuditReport:
    llm = LLM(model=os.getenv("CREW_MODEL", "anthropic/claude-sonnet-4-6"))
    verbose = os.getenv("CREW_VERBOSE", "true").lower() == "true"

    with gcp_mcp_tools() as mcp_tools:
        threat_modeler = make_threat_modeler(llm=llm)
        gcp_expert = make_gcp_security_expert(tools=mcp_tools, llm=llm)

        threat_modeling_task = Task(
            description=_threat_modeling_description(scenario),
            expected_output=(
                "A JSON-serialisable ThreatRegister containing: scenario_summary, "
                "a list of ThreatEntry objects (each with threat_name, stride_category, "
                "dread_score, cvss_score, cvss_vector, description, gcp_apis_to_check), "
                "highest_risk_threat, and audit_guidance."
            ),
            agent=threat_modeler,
            output_pydantic=ThreatRegister,
        )

        # Data-gathering tasks (no output_pydantic — forces tool use)
        storage_task, iam_task, compute_task = _build_data_tasks(gcp_expert, scenario)

        # Final task: compile everything into AuditReport
        compile_task = Task(
            description=_compile_description(scenario),
            expected_output=(
                "A JSON-serialisable AuditReport containing: project_id, "
                "executive_summary, overall_risk_level, confirmed_findings, "
                "unconfirmed_threats, additional_findings, remediation_priority_order."
            ),
            agent=gcp_expert,
            context=[threat_modeling_task, storage_task, iam_task, compute_task],
            output_pydantic=AuditReport,
        )

        crew = Crew(
            agents=[threat_modeler, gcp_expert],
            tasks=[threat_modeling_task, storage_task, iam_task, compute_task, compile_task],
            process=Process.sequential,
            verbose=verbose,
        )

        result = crew.kickoff()

    if isinstance(result.pydantic, AuditReport):
        return result.pydantic
    return AuditReport.model_validate_json(result.raw)


def run_security_expert_only(scenario: SecurityScenario) -> AuditReport:
    """Run only the GCP Security Expert — no threat modelling step."""
    llm = LLM(model=os.getenv("CREW_MODEL", "anthropic/claude-sonnet-4-6"))
    verbose = os.getenv("CREW_VERBOSE", "true").lower() == "true"

    with gcp_mcp_tools() as mcp_tools:
        gcp_expert = make_gcp_security_expert(tools=mcp_tools, llm=llm)

        storage_task, iam_task, compute_task = _build_data_tasks(gcp_expert, scenario)

        compile_task = Task(
            description=_compile_description(scenario),
            expected_output=(
                "A JSON-serialisable AuditReport containing: project_id, "
                "executive_summary, overall_risk_level, confirmed_findings, "
                "unconfirmed_threats, additional_findings, remediation_priority_order."
            ),
            agent=gcp_expert,
            context=[storage_task, iam_task, compute_task],
            output_pydantic=AuditReport,
        )

        crew = Crew(
            agents=[gcp_expert],
            tasks=[storage_task, iam_task, compute_task, compile_task],
            process=Process.sequential,
            verbose=verbose,
        )

        result = crew.kickoff()

    if isinstance(result.pydantic, AuditReport):
        return result.pydantic
    return AuditReport.model_validate_json(result.raw)


def run_threat_modeler_only(scenario: SecurityScenario) -> ThreatRegister:
    """Run only the Threat Modeler — no live GCP queries."""
    llm = LLM(model=os.getenv("CREW_MODEL", "anthropic/claude-sonnet-4-6"))
    verbose = os.getenv("CREW_VERBOSE", "true").lower() == "true"

    threat_modeler = make_threat_modeler(llm=llm)

    task = Task(
        description=_threat_modeling_description(scenario),
        expected_output=(
            "A JSON-serialisable ThreatRegister containing: scenario_summary, "
            "a list of ThreatEntry objects (each with threat_name, stride_category, "
            "dread_score, cvss_score, cvss_vector, description, gcp_apis_to_check), "
            "highest_risk_threat, and audit_guidance."
        ),
        agent=threat_modeler,
        output_pydantic=ThreatRegister,
    )

    crew = Crew(
        agents=[threat_modeler],
        tasks=[task],
        process=Process.sequential,
        verbose=verbose,
    )

    result = crew.kickoff()

    if isinstance(result.pydantic, ThreatRegister):
        return result.pydantic
    return ThreatRegister.model_validate_json(result.raw)


# ── Task builders ──────────────────────────────────────────────────────────────

def _build_data_tasks(gcp_expert, scenario: SecurityScenario) -> tuple[Task, Task, Task]:
    """Three focused data-gathering tasks with no output_pydantic.

    Without output_pydantic the agent cannot short-circuit by emitting JSON —
    it must reason and call tools, producing a plain-text evidence report.
    """
    project = scenario.gcp_project_id

    storage_task = Task(
        description=f"""
You are auditing Cloud Storage for GCP project '{project}'.

Call list_storage_buckets to list all buckets and their metadata.

In the response, examine each bucket's fields:
- Look for publicAccessPrevention — if it is not "enforced", flag it as HIGH.
- Look for iamConfiguration.uniformBucketLevelAccess.enabled — if false or missing, flag it as MEDIUM.
- Look for any field indicating public access such as acl entries containing "allUsers"
  or "allAuthenticatedUsers" — flag as CRITICAL.
- Note the bucket location and storage class for context.

Do NOT call get_bucket_details — it is not available.
Use only list_storage_buckets.

Write a detailed plain-text evidence report quoting the raw list_storage_buckets output.
Flag every bucket that has any public access indicator or missing security controls.
""".strip(),
        expected_output="Plain-text evidence report of all Cloud Storage buckets with raw tool output quoted and security issues flagged.",
        agent=gcp_expert,
    )

    iam_task = Task(
        description=f"""
You are auditing IAM for GCP project '{project}'.

Call check_iam_permissions to get the project IAM policy.
Do NOT call list_service_accounts or list_roles — those tools are unavailable.

In the check_iam_permissions response, check for:
- Any binding where member is "allUsers" or "allAuthenticatedUsers" — flag as CRITICAL.
- Any primitive role (roles/owner, roles/editor) granted to a user: or group: member — flag as HIGH.
- Any service account (member starting with "serviceAccount:") with roles/owner or roles/editor — flag as HIGH.

Write a detailed plain-text evidence report quoting the raw check_iam_permissions output.
""".strip(),
        expected_output="Plain-text evidence report of IAM policy with raw tool output quoted and issues flagged.",
        agent=gcp_expert,
    )

    compute_task = Task(
        description=f"""
You are auditing Compute, Firewall, Network, SQL, and GKE for GCP project '{project}'.

Run these tool calls in order:
1. list_firewall_rules — flag any rule with sourceRanges containing "0.0.0.0/0" on port 22 or 3389.
2. list_compute_instances with zone="us-central1-a" — examine the response for natIP fields
   (public IPs) and serviceAccounts containing "compute@developer.gserviceaccount.com" (default SA).
   If no instances found, also try zone="us-east1-b" and zone="us-west1-a".
   Flag any instance that has both a public IP and the default service account.
   Do NOT call get_instance_details.
3. list_vpc_networks — flag if a network named "default" exists.
4. list_cloud_sql_instances — flag any instance with ipAddresses containing a PUBLIC type IP.
5. list_gke_clusters — flag any cluster with a public master endpoint.

Write a detailed plain-text evidence report quoting raw tool output for each check.
""".strip(),
        expected_output="Plain-text evidence report of compute, firewall, VPC, SQL, and GKE findings with raw tool output quoted.",
        agent=gcp_expert,
    )

    return storage_task, iam_task, compute_task


# ── Task descriptions ──────────────────────────────────────────────────────────

def _compile_description(s: SecurityScenario) -> str:
    frameworks = ", ".join(s.compliance_frameworks)
    return f"""
You have just completed a live GCP security audit of project '{s.gcp_project_id}'.
The previous tasks contain raw evidence from the GCP MCP server.

Compile all findings from the context into a structured AuditReport.

For each confirmed finding include:
- resource_type: the GCP resource type (e.g. "Cloud Storage Bucket")
- resource_name: the full resource identifier
- finding_title: a short descriptive title
- severity: one of CRITICAL, HIGH, MEDIUM, LOW, INFO
- evidence: verbatim excerpt from the tool output in context
- remediation: specific gcloud CLI command or steps to fix it
- related_threat: the threat name from the threat register, if applicable

Compliance frameworks to reference in remediation: {frameworks}

Overall risk level should reflect the highest severity confirmed finding.
Order remediation_priority_order from most to least urgent.
""".strip()


def _threat_modeling_description(s: SecurityScenario) -> str:
    focus = ", ".join(s.focus_areas) if s.focus_areas else "all GCP security domains"
    frameworks = ", ".join(s.compliance_frameworks)
    return f"""
You are performing a structured threat-modelling session for the following scenario.

SCENARIO
--------
{s.description}

GCP PROJECT: {s.gcp_project_id}
{f"GCP ORG: {s.gcp_org_id}" if s.gcp_org_id else ""}
FOCUS AREAS: {focus}
COMPLIANCE FRAMEWORKS: {frameworks}

YOUR TASKS
----------
1. Apply STRIDE to enumerate at least 5 credible attack vectors relevant to the scenario.
2. For each threat, compute a DREAD score using the dread_scorer tool.
3. For the top 3 highest-DREAD threats, compute a CVSS 3.1 base score using the
   cvss_calculator tool and provide the full vector string.
4. For each threat, list the GCP APIs / resource types the GCP Security Expert should audit.
5. Identify the single highest-risk threat and provide specific audit guidance.
6. Explain your reasoning for each score (XAI-style) so stakeholders understand the rationale.

Return your output as a structured ThreatRegister.
""".strip()
