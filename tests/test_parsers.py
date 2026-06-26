"""Tests for the parsers module."""

import json
from pathlib import Path

import pytest

from attack_chain_reconstructor.parsers import (
    detect_format,
    parse_custom,
    parse_file,
    parse_gitleaks,
    parse_npm_audit,
    parse_pip_audit,
    parse_semgrep,
    parse_trivy,
    parse_codeql_sarif,
)
from attack_chain_reconstructor.models import Severity


@pytest.fixture
def semgrep_data():
    return {
        "results": [
            {
                "check_id": "python.lang.security.audit.django.sql-injection",
                "path": "app/views.py",
                "start": {"line": 42},
                "end": {"line": 45},
                "extra": {
                    "severity": "ERROR",
                    "message": "Possible SQL injection vulnerability",
                    "lines": "User.objects.raw(user_input)",
                    "metadata": {
                        "cwe": ["CWE-89: SQL Injection"],
                        "tags": ["sql", "injection"],
                    },
                },
            },
            {
                "check_id": "python.lang.security.audit.xss",
                "path": "templates/index.html",
                "start": {"line": 10},
                "end": {"line": 10},
                "extra": {
                    "severity": "WARNING",
                    "message": "XSS vulnerability",
                    "metadata": {"tags": ["xss"]},
                },
            },
        ]
    }


@pytest.fixture
def trivy_data():
    return {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1234",
                        "Severity": "HIGH",
                        "Description": "Remote code execution in lodash",
                        "CweIDs": ["CWE-78"],
                        "Type": "npm",
                    },
                ],
            }
        ]
    }


@pytest.fixture
def gitleaks_data():
    return [
        {
            "RuleID": "aws-access-key",
            "File": ".env",
            "StartLine": 5,
            "EndLine": 5,
            "Secret": "AKIAIOSFODNN7EXAMPLE",
            "Description": "AWS Access Key detected",
        }
    ]


@pytest.fixture
def custom_data():
    return {
        "findings": [
            {
                "id": "CUSTOM-001",
                "title": "Missing auth check",
                "description": "Endpoint lacks authentication",
                "severity": "high",
                "file_path": "api/users.py",
                "line_start": 100,
            }
        ]
    }


def test_parse_semgrep(semgrep_data):
    findings = parse_semgrep(semgrep_data)
    assert len(findings) == 2
    assert findings[0].id == "SEMGREP-0000"
    assert findings[0].title == "sql-injection"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].file_path == "app/views.py"
    assert findings[0].scanner == "semgrep"
    assert findings[1].severity == Severity.MEDIUM


def test_parse_trivy(trivy_data):
    findings = parse_trivy(trivy_data)
    assert len(findings) == 1
    assert findings[0].id == "TRIVY-0000"
    assert findings[0].title == "CVE-2024-1234"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cve == "CVE-2024-1234"
    assert findings[0].scanner == "trivy"


def test_parse_gitleaks(gitleaks_data):
    findings = parse_gitleaks(gitleaks_data)
    assert len(findings) == 1
    assert findings[0].id == "GITLEAKS-0000"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].file_path == ".env"
    assert findings[0].scanner == "gitleaks"


def test_parse_custom(custom_data):
    findings = parse_custom(custom_data)
    assert len(findings) == 1
    assert findings[0].id == "CUSTOM-001"
    assert findings[0].title == "Missing auth check"
    assert findings[0].severity == Severity.HIGH


def test_detect_format_semgrep(semgrep_data):
    assert detect_format(semgrep_data) == "semgrep"


def test_detect_format_trivy(trivy_data):
    assert detect_format(trivy_data) == "trivy"


def test_detect_format_gitleaks(gitleaks_data):
    assert detect_format(gitleaks_data) == "gitleaks"


def test_detect_format_custom(custom_data):
    assert detect_format(custom_data) == "custom"


def test_parse_file(tmp_path, semgrep_data):
    p = tmp_path / "semgrep.json"
    p.write_text(json.dumps(semgrep_data))
    findings = parse_file(str(p))
    assert len(findings) == 2


def test_parse_file_not_found():
    with pytest.raises(FileNotFoundError):
        parse_file("nonexistent.json")
