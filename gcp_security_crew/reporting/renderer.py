"""Rich-based terminal renderer for AuditReport."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from gcp_security_crew.models.findings import AuditReport, GCPFinding, Severity

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

console = Console()


def render_report(report: AuditReport) -> None:
    console.print()
    console.rule(f"[bold blue]GCP Security Audit — {report.project_id}")

    # Executive summary
    console.print(
        Panel(report.executive_summary, title="Executive Summary", border_style="blue")
    )

    level_style = _SEVERITY_STYLE.get(report.overall_risk_level, "white")
    console.print(
        f"Overall risk level: [{level_style}]{report.overall_risk_level.value}[/{level_style}]\n"
    )

    # Confirmed findings table
    if report.confirmed_findings:
        console.print("[bold]Confirmed Findings[/bold]")
        _render_findings_table(report.confirmed_findings)

    # Additional findings
    if report.additional_findings:
        console.print("\n[bold]Additional Findings (not in threat model)[/bold]")
        _render_findings_table(report.additional_findings)

    # Unconfirmed threats
    if report.unconfirmed_threats:
        console.print("\n[bold]Unconfirmed Threats (controls adequate)[/bold]")
        for t in report.unconfirmed_threats:
            console.print(f"  [dim]✓ {t}[/dim]")

    # Remediation priority
    if report.remediation_priority_order:
        console.print("\n[bold]Remediation Priority Order[/bold]")
        for i, title in enumerate(report.remediation_priority_order, 1):
            console.print(f"  {i}. {title}")

    console.print()


def _render_findings_table(findings: list[GCPFinding]) -> None:
    table = Table(show_header=True, header_style="bold", expand=True)
    table.add_column("Severity", width=10)
    table.add_column("Resource", width=24)
    table.add_column("Finding", width=36)
    table.add_column("Remediation (summary)", width=40)

    for f in findings:
        style = _SEVERITY_STYLE.get(f.severity, "white")
        sev_text = Text(f.severity.value, style=style)
        # Truncate long strings for table display
        resource = f"{f.resource_type}\n{f.resource_name[:40]}"
        remediation_preview = f.remediation[:120] + ("…" if len(f.remediation) > 120 else "")
        table.add_row(sev_text, resource, f.finding_title, remediation_preview)

    console.print(table)
