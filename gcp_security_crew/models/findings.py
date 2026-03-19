"""Shared Pydantic models used as the structured handoff contract between agents."""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class StrideCategory(str, Enum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# ── Threat Modeler output ──────────────────────────────────────────────────────

class ThreatEntry(BaseModel):
    threat_name: str = Field(description="Short name for the threat")
    stride_category: StrideCategory
    dread_score: int = Field(ge=1, le=10, description="DREAD composite score 1-10")
    cvss_score: Optional[float] = Field(
        default=None, ge=0.0, le=10.0,
        description="CVSS 3.1 base score (computed for top threats)"
    )
    cvss_vector: Optional[str] = Field(
        default=None,
        description="CVSS 3.1 vector string, e.g. AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    description: str = Field(description="Description of the threat and its impact")
    gcp_apis_to_check: list[str] = Field(
        description="GCP resource types / API endpoints the expert should audit"
    )


class ThreatRegister(BaseModel):
    scenario_summary: str
    threats: list[ThreatEntry]
    highest_risk_threat: str = Field(description="Name of the single highest-risk threat")
    audit_guidance: str = Field(
        description="Instructions for the GCP Security Expert on where to focus first"
    )


# ── GCP Security Expert output ─────────────────────────────────────────────────

class GCPFinding(BaseModel):
    resource_type: str = Field(description="e.g. 'Cloud Storage Bucket', 'IAM Policy'")
    resource_name: str = Field(description="Full resource identifier")
    finding_title: str
    severity: Severity
    evidence: str = Field(description="Verbatim excerpt from GCP API response")
    remediation: str = Field(description="Specific remediation steps or GCP CLI commands")
    related_threat: Optional[str] = Field(
        default=None, description="Name of ThreatEntry this finding confirms"
    )


class AuditReport(BaseModel):
    project_id: str
    executive_summary: str
    overall_risk_level: Severity
    confirmed_findings: list[GCPFinding] = Field(default_factory=list)
    unconfirmed_threats: list[str] = Field(
        default_factory=list,
        description="Threats from model NOT confirmed by live data (controls adequate)"
    )
    additional_findings: list[GCPFinding] = Field(
        default_factory=list,
        description="Findings discovered during audit not predicted by threat model"
    )
    remediation_priority_order: list[str] = Field(
        default_factory=list,
        description="Ordered list of finding titles from most to least urgent"
    )
