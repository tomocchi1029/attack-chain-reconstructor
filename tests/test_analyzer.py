"""Tests for the analyzer module with mocked LLM."""

import json
from unittest.mock import MagicMock, patch

from attack_chain_reconstructor.analyzer import ChainAnalyzer
from attack_chain_reconstructor.models import Severity, Vulnerability


def _mock_llm_response():
    return {
        "summary": "Found 1 attack chain combining IDOR and SSRF",
        "chains": [
            {
                "title": "Internal Network Access via IDOR + SSRF",
                "overall_severity": "critical",
                "confidence": 0.85,
                "prerequisites": "Network access to the application",
                "impact": "Access to internal services and sensitive data",
                "steps": [
                    {
                        "vulnerability_id": "SEMGREP-0000",
                        "vulnerability_title": "IDOR in user API",
                        "severity": "medium",
                        "explanation": "Attacker iterates user IDs to access internal metadata",
                        "leads_to": "SEMGREP-0001",
                    },
                    {
                        "vulnerability_id": "SEMGREP-0001",
                        "vulnerability_title": "SSRF in image proxy",
                        "severity": "high",
                        "explanation": "Using leaked internal URLs to access admin endpoints",
                        "leads_to": None,
                    },
                ],
                "recommended_fixes": ["Add authorization to user API", "Restrict SSRF targets"],
                "mermaid_graph": "graph LR\n  A[IDOR] --> B[SSRF]",
            }
        ],
        "isolated_findings": ["TRIVY-0000"],
    }


def _sample_vulns():
    return [
        Vulnerability(
            id="SEMGREP-0000",
            title="IDOR in user API",
            severity=Severity.MEDIUM,
            description="Missing authorization check",
            file_path="api/users.py",
            scanner="semgrep",
        ),
        Vulnerability(
            id="SEMGREP-0001",
            title="SSRF in image proxy",
            severity=Severity.HIGH,
            description="Unrestricted URL in image proxy",
            file_path="api/proxy.py",
            scanner="semgrep",
        ),
        Vulnerability(
            id="TRIVY-0000",
            title="CVE-2024-1234",
            severity=Severity.LOW,
            description="Minor dependency vulnerability",
            scanner="trivy",
        ),
    ]


def test_analyze_with_mocked_llm():
    vulns = _sample_vulns()
    mock_llm = MagicMock()
    mock_llm.chat_json.return_value = _mock_llm_response()

    analyzer = ChainAnalyzer(llm_client=mock_llm)
    report = analyzer.analyze(vulns, min_confidence=0.5)

    assert report.total_findings == 3
    assert report.total_chains == 1
    assert report.chains[0].title == "Internal Network Access via IDOR + SSRF"
    assert report.chains[0].overall_severity == Severity.CRITICAL
    assert len(report.chains[0].steps) == 2
    assert report.chains[0].steps[0].vulnerability_id == "SEMGREP-0000"
    assert report.chains[0].steps[1].vulnerability_id == "SEMGREP-0001"
    assert "TRIVY-0000" in report.isolated_findings


def test_analyze_empty_vulns():
    mock_llm = MagicMock()
    analyzer = ChainAnalyzer(llm_client=mock_llm)
    report = analyzer.analyze([])
    assert report.total_findings == 0
    assert report.total_chains == 0
    mock_llm.chat_json.assert_not_called()


def test_analyze_filters_low_confidence():
    vulns = _sample_vulns()
    mock_llm = MagicMock()
    response = _mock_llm_response()
    response["chains"][0]["confidence"] = 0.3
    mock_llm.chat_json.return_value = response

    analyzer = ChainAnalyzer(llm_client=mock_llm)
    report = analyzer.analyze(vulns, min_confidence=0.6)

    assert report.total_chains == 0


def test_analyze_exclude_low_severity():
    vulns = _sample_vulns()
    mock_llm = MagicMock()
    mock_llm.chat_json.return_value = _mock_llm_response()

    analyzer = ChainAnalyzer(llm_client=mock_llm)
    report = analyzer.analyze(vulns, include_low_severity=False)

    # LLM should have been called with filtered findings (2 instead of 3)
    call_args = mock_llm.chat_json.call_args
    messages = call_args[0][0]
    user_msg = messages[1]["content"]
    assert "TRIVY-0000" not in user_msg
