"""Parsers for various vulnerability scanner output formats."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .models import Severity, Vulnerability

logger = logging.getLogger(__name__)


def _severity_from_str(s: str | None) -> Severity:
    if not s:
        return Severity.MEDIUM
    s_lower = s.strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "note": Severity.INFO,
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
    }
    return mapping.get(s_lower, Severity.MEDIUM)


def parse_semgrep(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse Semgrep JSON output."""
    findings: list[Vulnerability] = []
    for i, result in enumerate(data.get("results", [])):
        check_id = result.get("check_id", f"semgrep-{i}")
        sev_str = result.get("extra", {}).get("severity", "INFO")
        findings.append(
            Vulnerability(
                id=f"SEMGREP-{i:04d}",
                title=check_id.split(".")[-1] if "." in check_id else check_id,
                description=result.get("extra", {}).get("message", ""),
                severity=_severity_from_str(sev_str),
                cwe=result.get("extra", {}).get("metadata", {}).get("cwe", [None])[0]
                if isinstance(result.get("extra", {}).get("metadata", {}).get("cwe"), list)
                else result.get("extra", {}).get("metadata", {}).get("cwe"),
                file_path=result.get("path"),
                line_start=result.get("start", {}).get("line"),
                line_end=result.get("end", {}).get("line"),
                code_snippet=result.get("extra", {}).get("lines"),
                scanner="semgrep",
                raw=result,
                tags=result.get("extra", {}).get("metadata", {}).get("tags", []),
            )
        )
    return findings


def parse_trivy(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse Trivy JSON output."""
    findings: list[Vulnerability] = []
    idx = 0
    for result in data.get("Results", []):
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities", []):
            vid = vuln.get("VulnerabilityID", f"trivy-{idx}")
            findings.append(
                Vulnerability(
                    id=f"TRIVY-{idx:04d}",
                    title=vid,
                    description=vuln.get("Description", vuln.get("Title", "")),
                    severity=_severity_from_str(vuln.get("Severity")),
                    cve=vid if vid.startswith("CVE") else None,
                    cwe=vuln.get("CweIDs", [None])[0] if vuln.get("CweIDs") else None,
                    file_path=target,
                    scanner="trivy",
                    raw=vuln,
                    tags=[vuln.get("Type", "")] if vuln.get("Type") else [],
                )
            )
            idx += 1
    return findings


def parse_codeql_sarif(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse CodeQL SARIF output."""
    findings: list[Vulnerability] = []
    idx = 0
    for run in data.get("runs", []):
        rules = {rule["id"]: rule for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = result.get("ruleId", f"codeql-{idx}")
            rule = rules.get(rule_id, {})
            location = result.get("locations", [{}])[0].get("physicalLocation", {})
            region = location.get("region", {})
            sev_str = result.get("level", "warning")
            findings.append(
                Vulnerability(
                    id=f"CODEQL-{idx:04d}",
                    title=rule_id.split("/")[-1] if "/" in rule_id else rule_id,
                    description=rule.get("fullDescription", {}).get("text", "")
                    or rule.get("shortDescription", {}).get("text", "")
                    or result.get("message", {}).get("text", ""),
                    severity=_severity_from_str(sev_str),
                    cwe=next(
                        (tag.split(":")[-1] for tag in rule.get("tags", []) if "CWE" in tag),
                        None,
                    ),
                    file_path=location.get("artifactLocation", {}).get("uri"),
                    line_start=region.get("startLine"),
                    line_end=region.get("endLine"),
                    code_snippet=result.get("codeFlows", [{}])[0]
                    .get("threadFlows", [{}])[0]
                    .get("locations", [{}])[0]
                    .get("location", {})
                    .get("message", {})
                    .get("text"),
                    scanner="codeql",
                    raw=result,
                    tags=rule.get("tags", []),
                )
            )
            idx += 1
    return findings


def parse_npm_audit(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse npm audit JSON output."""
    findings: list[Vulnerability] = []
    idx = 0
    for advisory in data.get("vulnerabilities", {}).values():
        if isinstance(advisory, list):
            for adv in advisory:
                _add_npm_finding(adv, idx, findings)
                idx += 1
        elif isinstance(advisory, dict):
            _add_npm_finding(advisory, idx, findings)
            idx += 1
    return findings


def _add_npm_finding(adv: dict[str, Any], idx: int, findings: list[Vulnerability]) -> None:
    via = adv.get("via", [])
    if isinstance(via, list) and via:
        via_info = via[0] if isinstance(via[0], dict) else {"title": str(via[0])}
    else:
        via_info = {"title": adv.get("name", "unknown")}
    findings.append(
        Vulnerability(
            id=f"NPM-{idx:04d}",
            title=f"{adv.get('name', 'unknown')}: {via_info.get('title', 'vulnerability')}",
            description=via_info.get("url", ""),
            severity=_severity_from_str(adv.get("severity")),
            cve=via_info.get("cwe", [None])[0] if isinstance(via_info.get("cwe"), list) else None,
            file_path=adv.get("name"),
            scanner="npm-audit",
            raw=adv,
            tags=[adv.get("severity", "")],
        )
    )


def parse_pip_audit(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse pip-audit JSON output."""
    findings: list[Vulnerability] = []
    for idx, dep in enumerate(data.get("dependencies", [])):
        vulns = dep.get("vulns", [])
        for vidx, vuln in enumerate(vulns):
            vid = vuln.get("id", f"pip-{idx}-{vidx}")
            findings.append(
                Vulnerability(
                    id=f"PIPAUDIT-{idx:04d}-{vidx:04d}",
                    title=f"{dep.get('name', 'unknown')}-{dep.get('version', '')}: {vid}",
                    description=vuln.get("description", ""),
                    severity=_severity_from_str(vuln.get("severity", "medium")),
                    cve=vid if vid.startswith("CVE") else None,
                    cwe=vuln.get("cwe", [None])[0] if isinstance(vuln.get("cwe"), list) else None,
                    file_path=f"{dep.get('name')}=={dep.get('version')}",
                    scanner="pip-audit",
                    raw=vuln,
                    tags=[],
                )
            )
    return findings


def parse_gitleaks(data: dict[str, Any] | list[Any]) -> list[Vulnerability]:
    """Parse Gitleaks JSON output."""
    findings: list[Vulnerability] = []
    if isinstance(data, dict):
        data = [data]
    for idx, leak in enumerate(data):
        findings.append(
            Vulnerability(
                id=f"GITLEAKS-{idx:04d}",
                title=f"Secret detected: {leak.get('RuleID', 'unknown')}",
                description=leak.get("Description", leak.get("RuleID", "")),
                severity=Severity.HIGH,
                file_path=leak.get("File"),
                line_start=leak.get("StartLine"),
                line_end=leak.get("EndLine"),
                code_snippet=leak.get("Secret", "")[:50] + "..." if leak.get("Secret") else None,
                scanner="gitleaks",
                raw=leak,
                tags=["secret", leak.get("RuleID", "")],
            )
        )
    return findings


def parse_custom(data: dict[str, Any]) -> list[Vulnerability]:
    """Parse custom JSON format matching the Vulnerability schema."""
    findings_data = data.get("findings", data.get("vulnerabilities", []))
    findings: list[Vulnerability] = []
    for i, f in enumerate(findings_data):
        f_copy = dict(f)
        if "id" not in f_copy:
            f_copy["id"] = f"CUSTOM-{i:04d}"
        if "severity" in f_copy and isinstance(f_copy["severity"], str):
            f_copy["severity"] = _severity_from_str(f_copy["severity"])
        findings.append(Vulnerability(**f_copy))
    return findings


PARSERS = {
    "semgrep": parse_semgrep,
    "trivy": parse_trivy,
    "codeql": parse_codeql_sarif,
    "npm-audit": parse_npm_audit,
    "pip-audit": parse_pip_audit,
    "gitleaks": parse_gitleaks,
    "custom": parse_custom,
}


def detect_format(data: dict[str, Any]) -> str:
    """Auto-detect scanner format from parsed JSON."""
    if "results" in data and any("check_id" in r for r in data.get("results", [])):
        return "semgrep"
    if "Results" in data and any("Vulnerabilities" in r for r in data.get("Results", [])):
        return "trivy"
    if "runs" in data and any("tool" in r for r in data.get("runs", [])):
        return "codeql"
    if "vulnerabilities" in data and isinstance(data["vulnerabilities"], dict):
        return "npm-audit"
    if "dependencies" in data:
        return "pip-audit"
    if isinstance(data, list) and data and "RuleID" in data[0]:
        return "gitleaks"
    if "findings" in data or "vulnerabilities" in data:
        return "custom"
    return "custom"


def parse_file(file_path: str, format_hint: str | None = None) -> list[Vulnerability]:
    """Parse a scanner output file and return normalized vulnerabilities."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    fmt = format_hint or detect_format(data)
    logger.info("Detected format: %s for %s", fmt, file_path)

    parser = PARSERS.get(fmt, parse_custom)
    findings = parser(data)
    logger.info("Parsed %d findings from %s", len(findings), file_path)
    return findings
