"""Tests for the reporters module."""

from attack_chain_reconstructor.models import (
    AnalysisReport,
    AttackChain,
    ChainStep,
    Severity,
)
from attack_chain_reconstructor.reporters import generate_html, generate_json, generate_markdown


def _sample_report() -> AnalysisReport:
    return AnalysisReport(
        summary="Test analysis with 2 chains",
        total_findings=5,
        total_chains=2,
        chains=[
            AttackChain(
                chain_id="CHAIN-001",
                title="Admin Takeover",
                overall_severity=Severity.CRITICAL,
                confidence=0.9,
                prerequisites="Network access to the application",
                impact="Full admin access",
                steps=[
                    ChainStep(
                        step_number=1,
                        vulnerability_id="SEMGREP-0001",
                        vulnerability_title="IDOR in user API",
                        severity=Severity.MEDIUM,
                        explanation="Attacker iterates user IDs to access other profiles",
                        leads_to="SEMGREP-0003",
                    ),
                    ChainStep(
                        step_number=2,
                        vulnerability_id="SEMGREP-0003",
                        vulnerability_title="SSRF in image proxy",
                        severity=Severity.HIGH,
                        explanation="Using leaked data to reach internal endpoints",
                        leads_to=None,
                    ),
                ],
                recommended_fixes=["Add authorization checks", "Restrict SSRF targets"],
                mermaid_graph="graph LR\n  A[IDOR] --> B[SSRF]",
            ),
        ],
        isolated_findings=["TRIVY-0001"],
    )


def test_generate_markdown():
    report = _sample_report()
    md = generate_markdown(report)
    assert "Attack Chain Analysis Report" in md
    assert "Admin Takeover" in md
    assert "Critical" in md
    assert "SEMGREP-0001" in md
    assert "SEMGREP-0003" in md
    assert "graph LR" in md
    assert "TRIVY-0001" in md
    assert "Recommended Fixes" in md


def test_generate_json():
    report = _sample_report()
    j = generate_json(report)
    assert '"total_findings": 5' in j
    assert '"total_chains": 2' in j
    assert "Admin Takeover" in j
    assert "critical" in j


def test_generate_html():
    report = _sample_report()
    html = generate_html(report)
    assert "<!DOCTYPE html>" in html
    assert "Admin Takeover" in html
    assert "mermaid" in html.lower()
    assert "TRIVY-0001" in html


def test_empty_report_markdown():
    report = AnalysisReport(
        summary="No findings",
        total_findings=0,
        total_chains=0,
    )
    md = generate_markdown(report)
    assert "Attack Chain Analysis Report" in md
    assert "No findings" in md
