"""Tests for the models module."""

from attack_chain_reconstructor.models import (
    AnalysisReport,
    AttackChain,
    ChainStep,
    Severity,
    Vulnerability,
    SEVERITY_ORDER,
)


def test_vulnerability_defaults():
    v = Vulnerability(id="TEST-001", title="Test vuln")
    assert v.severity == Severity.MEDIUM
    assert v.scanner == ""
    assert v.tags == []


def test_vulnerability_with_all_fields():
    v = Vulnerability(
        id="TEST-002",
        title="SQL Injection",
        description="User input used in raw SQL query",
        severity=Severity.HIGH,
        cwe="CWE-89",
        file_path="app/db.py",
        line_start=42,
        line_end=50,
        code_snippet="cursor.execute(user_input)",
        scanner="semgrep",
        tags=["sql", "injection"],
    )
    assert v.severity == Severity.HIGH
    assert v.cwe == "CWE-89"


def test_severity_order():
    assert SEVERITY_ORDER[Severity.CRITICAL] > SEVERITY_ORDER[Severity.HIGH]
    assert SEVERITY_ORDER[Severity.HIGH] > SEVERITY_ORDER[Severity.MEDIUM]
    assert SEVERITY_ORDER[Severity.MEDIUM] > SEVERITY_ORDER[Severity.LOW]


def test_chain_step():
    step = ChainStep(
        step_number=1,
        vulnerability_id="SEMGREP-0001",
        vulnerability_title="IDOR",
        severity=Severity.MEDIUM,
        explanation="Attacker accesses other users' data",
        leads_to="SEMGREP-0003",
    )
    assert step.step_number == 1
    assert step.leads_to == "SEMGREP-0003"


def test_attack_chain():
    chain = AttackChain(
        chain_id="CHAIN-001",
        title="Admin Takeover",
        overall_severity=Severity.CRITICAL,
        confidence=0.85,
        steps=[
            ChainStep(
                step_number=1,
                vulnerability_id="VULN-001",
                vulnerability_title="IDOR",
                severity=Severity.MEDIUM,
                explanation="Step 1",
            ),
        ],
        impact="Full admin access",
        recommended_fixes=["Add auth check", "Validate input"],
    )
    assert chain.overall_severity == Severity.CRITICAL
    assert chain.confidence == 0.85
    assert len(chain.steps) == 1
    assert len(chain.recommended_fixes) == 2


def test_analysis_report():
    report = AnalysisReport(
        summary="Test report",
        total_findings=5,
        total_chains=1,
        isolated_findings=["VULN-005"],
    )
    assert report.total_findings == 5
    assert report.total_chains == 1
    assert report.isolated_findings == ["VULN-005"]
