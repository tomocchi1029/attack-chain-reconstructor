"""SARIF output format support for GitHub Code Scanning integration."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .models import AnalysisReport, AttackChain, Severity

SEVERITY_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}

SEVERITY_TO_SARIF_SECURITY_SEVERITY = {
    Severity.CRITICAL: 9.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 3.0,
    Severity.INFO: 1.0,
}


def generate_sarif(report: AnalysisReport) -> str:
    """Generate SARIF 2.1.0 output for GitHub Code Scanning integration."""
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for chain in report.chains:
        rule_id = f"ACR/{chain.chain_id}"
        rules.append(
            {
                "id": rule_id,
                "name": chain.title[:100],
                "shortDescription": {"text": chain.title},
                "fullDescription": {"text": chain.impact or chain.title},
                "help": {
                    "text": f"Attack chain combining {len(chain.steps)} vulnerabilities. {chain.impact}"
                },
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(chain.overall_severity, "warning")
                },
                "properties": {
                    "tags": ["attack-chain", "security", chain.overall_severity.value],
                    "precision": "high",
                    "security-severity": SEVERITY_TO_SARIF_SECURITY_SEVERITY.get(
                        chain.overall_severity, 5.0
                    ),
                },
            }
        )

        # Create a result for each step in the chain
        for step in chain.steps:
            results.append(
                {
                    "ruleId": rule_id,
                    "level": SEVERITY_TO_SARIF_LEVEL.get(step.severity, "warning"),
                    "message": {
                        "text": f"Step {step.step_number} of attack chain '{chain.title}': {step.explanation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": step.vulnerability_id,
                                },
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": step.vulnerability_id,
                    },
                    "properties": {
                        "chain_id": chain.chain_id,
                        "chain_title": chain.title,
                        "step_number": step.step_number,
                        "confidence": chain.confidence,
                        "vulnerability_id": step.vulnerability_id,
                    },
                }
            )

    sarif: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Attack Chain Reconstructor",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/tomocchi1029/attack-chain-reconstructor",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                    }
                ],
            }
        ],
    }

    return json.dumps(sarif, indent=2, ensure_ascii=False)
