"""Tests for SARIF reporter."""

import json

from attack_chain_reconstructor.models import (
    AnalysisReport,
    AttackChain,
    ChainStep,
    Severity,
)
from attack_chain_reconstructor.sarif_reporter import generate_sarif


def _sample_report() -> AnalysisReport:
    return AnalysisReport(
        summary="Test report",
        total_findings=4,
        total_chains=1,
        chains=[
            AttackChain(
                chain_id="CHAIN-001",
                title="Admin Takeover",
                overall_severity=Severity.CRITICAL,
                confidence=0.9,
                steps=[
                    ChainStep(
                        step_number=1,
                        vulnerability_id="SEMGREP-0001",
                        vulnerability_title="IDOR",
                        severity=Severity.MEDIUM,
                        explanation="Step 1",
                    ),
                    ChainStep(
                        step_number=2,
                        vulnerability_id="SEMGREP-0002",
                        vulnerability_title="SSRF",
                        severity=Severity.HIGH,
                        explanation="Step 2",
                    ),
                ],
                impact="Full admin access",
            ),
        ],
    )


def test_generate_sarif_structure():
    report = _sample_report()
    sarif_text = generate_sarif(report)
    sarif = json.loads(sarif_text)

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Attack Chain Reconstructor"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2  # one per step


def test_sarif_rule_properties():
    report = _sample_report()
    sarif = json.loads(generate_sarif(report))
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]

    assert rule["id"] == "ACR/CHAIN-001"
    assert "attack-chain" in rule["properties"]["tags"]
    assert "critical" in rule["properties"]["tags"]
    assert rule["properties"]["security-severity"] == 9.0


def test_sarif_result_levels():
    report = _sample_report()
    sarif = json.loads(generate_sarif(report))
    results = sarif["runs"][0]["results"]

    # First step is medium -> warning
    assert results[0]["level"] == "warning"
    # Second step is high -> error
    assert results[1]["level"] == "error"


def test_sarif_empty_report():
    report = AnalysisReport(
        summary="No findings",
        total_findings=0,
        total_chains=0,
    )
    sarif = json.loads(generate_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 0
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 0
