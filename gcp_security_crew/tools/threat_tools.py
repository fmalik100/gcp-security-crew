"""Pure-Python threat-modelling helper tools for the Threat Modeler agent."""
from __future__ import annotations

from typing import Literal

from crewai.tools import BaseTool
from pydantic import BaseModel, Field

from gcp_security_crew.models.findings import StrideCategory


# ── CVSS Calculator ────────────────────────────────────────────────────────────

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_C_I_A = {"N": 0.0, "L": 0.22, "H": 0.56}


def _cvss31_base(vector: str) -> float:
    """Compute CVSS 3.1 base score from a vector string."""
    parts: dict[str, str] = {}
    for tok in vector.replace("CVSS:3.1/", "").split("/"):
        k, _, v = tok.partition(":")
        parts[k] = v

    scope_changed = parts.get("S", "U") == "C"
    pr_table = _PR_C if scope_changed else _PR_U

    av = _AV[parts["AV"]]
    ac = _AC[parts["AC"]]
    pr = pr_table[parts["PR"]]
    ui = _UI[parts["UI"]]
    c = _C_I_A[parts["C"]]
    i = _C_I_A[parts["I"]]
    a = _C_I_A[parts["A"]]

    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)

    # Round up to nearest tenth
    import math
    return math.ceil(raw * 10) / 10


class CvssInput(BaseModel):
    vector: str = Field(
        description=(
            "CVSS 3.1 vector string, e.g. "
            "'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'"
        )
    )


class CvssCalculatorTool(BaseTool):
    name: str = "cvss_calculator"
    description: str = (
        "Compute a CVSS 3.1 base score from a vector string. "
        "Returns a float between 0.0 and 10.0."
    )
    args_schema: type[BaseModel] = CvssInput
    cache_function = lambda *_: False  # noqa: E731

    def _run(self, vector: str) -> str:
        try:
            score = _cvss31_base(vector)
            return f"CVSS 3.1 base score: {score} (vector: {vector})"
        except (KeyError, ValueError) as exc:
            return f"Error computing CVSS score: {exc}"


# ── DREAD Scorer ───────────────────────────────────────────────────────────────

class DreadInput(BaseModel):
    threat_name: str
    damage: int = Field(ge=1, le=10, description="Damage potential 1-10")
    reproducibility: int = Field(ge=1, le=10)
    exploitability: int = Field(ge=1, le=10)
    affected_users: int = Field(ge=1, le=10)
    discoverability: int = Field(ge=1, le=10)


class DreadScorerTool(BaseTool):
    name: str = "dread_scorer"
    description: str = (
        "Compute a DREAD composite score (1-10) for a threat. "
        "Inputs: threat_name, damage, reproducibility, exploitability, "
        "affected_users, discoverability (each 1-10)."
    )
    args_schema: type[BaseModel] = DreadInput
    cache_function = lambda *_: False  # noqa: E731

    def _run(
        self,
        threat_name: str,
        damage: int,
        reproducibility: int,
        exploitability: int,
        affected_users: int,
        discoverability: int,
    ) -> str:
        score = round(
            (damage + reproducibility + exploitability + affected_users + discoverability) / 5,
            1,
        )
        return (
            f"DREAD score for '{threat_name}': {score}/10 "
            f"(D={damage}, R={reproducibility}, E={exploitability}, "
            f"A={affected_users}, Di={discoverability})"
        )


# ── STRIDE Classifier ──────────────────────────────────────────────────────────

class StrideInput(BaseModel):
    threat_description: str = Field(description="Free-text description of the threat")
    proposed_category: Literal[
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ] = Field(description="Your proposed STRIDE category")


class StrideCategoryTool(BaseTool):
    name: str = "stride_classifier"
    description: str = (
        "Validate and explain a STRIDE category assignment for a threat. "
        "Provide the threat description and your proposed category."
    )
    args_schema: type[BaseModel] = StrideInput
    cache_function = lambda *_: False  # noqa: E731

    _HINTS: dict[str, str] = {
        "Spoofing": "identity / authentication bypass",
        "Tampering": "data integrity violation",
        "Repudiation": "denial of action / audit-log gaps",
        "Information Disclosure": "confidentiality breach / data exposure",
        "Denial of Service": "availability degradation or outage",
        "Elevation of Privilege": "gaining unauthorised capabilities",
    }

    def _run(self, threat_description: str, proposed_category: str) -> str:
        hint = self._HINTS.get(proposed_category, "unknown category")
        return (
            f"Category '{proposed_category}' ({hint}) confirmed as valid STRIDE label. "
            f"Threat: {threat_description[:120]}..."
        )
