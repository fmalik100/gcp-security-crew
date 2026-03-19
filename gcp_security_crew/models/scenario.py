"""Input model for the security scenario handed to the crew."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class SecurityScenario(BaseModel):
    description: str = Field(
        description="Free-text description of the system, architecture, or incident to analyse"
    )
    gcp_project_id: str = Field(description="GCP project ID to audit")
    gcp_org_id: Optional[str] = Field(
        default=None, description="GCP organisation ID for org-level SCC findings"
    )
    focus_areas: list[str] = Field(
        default_factory=list,
        description="Optional list of specific areas to prioritise (e.g. 'IAM', 'Cloud Storage')",
    )
    compliance_frameworks: list[str] = Field(
        default_factory=lambda: ["CIS GCP", "GDPR", "HIPAA", "PCI DSS"],
        description="Compliance frameworks to reference in remediation guidance",
    )
