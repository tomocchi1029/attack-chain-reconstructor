"""Core attack chain analysis logic using LLM reasoning."""

from __future__ import annotations

import json
import logging
from typing import Any

from .llm_client import LLMClient
from .models import (
    AnalysisReport,
    AttackChain,
    ChainStep,
    Severity,
    Vulnerability,
)
from .models import SEVERITY_ORDER

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """\
You are an expert security analyst specializing in attack chain reconstruction.
Your job is to analyze individual vulnerability findings and determine how they
can be combined into realistic, multi-step attack chains.

For each chain you identify, provide:
1. A clear title describing the end goal of the attack
2. The overall severity (critical/high/medium/low) considering the combined impact
3. A confidence score (0.0 to 1.0) indicating how likely this chain is exploitable
4. Step-by-step explanation of how each vulnerability is exploited in sequence
5. The overall impact if the chain succeeds
6. Prerequisites the attacker needs
7. Recommended fixes (ordered by which fix breaks the most chains)

Be realistic. Only propose chains where the vulnerabilities genuinely connect.
If a finding cannot be chained with others, mark it as isolated.

Respond in valid JSON only, no markdown formatting."""

USER_PROMPT_TEMPLATE = """\
Analyze the following vulnerability findings and reconstruct attack chains.

## Vulnerability Findings ({count} total)

{findings_json}

## Instructions

1. Identify which vulnerabilities can be linked into attack chains
2. For each chain, explain step-by-step how an attacker would exploit them in sequence
3. Re-assess the overall severity considering the combined impact
4. Identify findings that cannot be chained (isolated)
5. Generate a Mermaid flowchart diagram for each chain

## Response Format

Respond with this exact JSON structure:

```json
{{
  "summary": "Brief overview of the analysis",
  "chains": [
    {{
      "title": "Short title for the attack chain",
      "overall_severity": "critical|high|medium|low",
      "confidence": 0.85,
      "prerequisites": "What the attacker needs before starting",
      "impact": "Description of the overall impact",
      "steps": [
        {{
          "vulnerability_id": "SEMGREP-0001",
          "vulnerability_title": "IDOR in user API",
          "severity": "medium",
          "explanation": "How this vuln is exploited at this step",
          "leads_to": "SEMGREP-0003"
        }}
      ],
      "recommended_fixes": ["Fix 1", "Fix 2"],
      "mermaid_graph": "graph LR\\n  A[Step1] --> B[Step2]"
    }}
  ],
  "isolated_findings": ["SEMGREP-0005", "TRIVY-0002"]
}}
```

Only include chains with 2 or more steps. Be precise with vulnerability IDs."""


class ChainAnalyzer:
    """Analyzes vulnerabilities and reconstructs attack chains using LLM."""

    def __init__(self, llm_client: LLMClient | None = None) -> None:
        self.llm = llm_client or LLMClient()

    def _format_findings(self, vulnerabilities: list[Vulnerability]) -> str:
        """Format vulnerabilities for the LLM prompt."""
        findings_list = []
        for v in vulnerabilities:
            entry: dict[str, Any] = {
                "id": v.id,
                "title": v.title,
                "severity": v.severity.value,
                "description": v.description[:500] if v.description else "",
            }
            if v.cwe:
                entry["cwe"] = v.cwe
            if v.cve:
                entry["cve"] = v.cve
            if v.file_path:
                entry["file"] = v.file_path
                if v.line_start:
                    entry["lines"] = f"{v.line_start}-{v.line_end or v.line_start}"
            if v.code_snippet:
                entry["code"] = v.code_snippet[:200]
            if v.tags:
                entry["tags"] = v.tags
            findings_list.append(entry)
        return json.dumps(findings_list, indent=2, ensure_ascii=False)

    def _parse_response(
        self, response: dict[str, Any], vulnerabilities: list[Vulnerability]
    ) -> AnalysisReport:
        """Parse LLM response into AnalysisReport."""
        vuln_map = {v.id: v for v in vulnerabilities}

        chains: list[AttackChain] = []
        for i, chain_data in enumerate(response.get("chains", [])):
            steps: list[ChainStep] = []
            for j, step_data in enumerate(chain_data.get("steps", [])):
                vuln = vuln_map.get(step_data.get("vulnerability_id", ""))
                steps.append(
                    ChainStep(
                        step_number=j + 1,
                        vulnerability_id=step_data.get("vulnerability_id", ""),
                        vulnerability_title=step_data.get("vulnerability_title", ""),
                        severity=Severity(
                            step_data.get("severity", "medium").lower()
                        ),
                        explanation=step_data.get("explanation", ""),
                        leads_to=step_data.get("leads_to"),
                    )
                )

            chains.append(
                AttackChain(
                    chain_id=f"CHAIN-{i+1:03d}",
                    title=chain_data.get("title", f"Attack Chain {i+1}"),
                    overall_severity=Severity(
                        chain_data.get("overall_severity", "medium").lower()
                    ),
                    confidence=float(chain_data.get("confidence", 0.5)),
                    steps=steps,
                    impact=chain_data.get("impact", ""),
                    prerequisites=chain_data.get("prerequisites", ""),
                    recommended_fixes=chain_data.get("recommended_fixes", []),
                    mermaid_graph=chain_data.get("mermaid_graph", ""),
                )
            )

        # Sort chains by severity (highest first)
        chains.sort(key=lambda c: SEVERITY_ORDER.get(c.overall_severity, 0), reverse=True)

        isolated = response.get("isolated_findings", [])
        # Validate isolated IDs exist
        all_chained_ids = {s.vulnerability_id for c in chains for s in c.steps}
        isolated = [vid for vid in isolated if vid not in all_chained_ids]

        return AnalysisReport(
            summary=response.get("summary", ""),
            total_findings=len(vulnerabilities),
            total_chains=len(chains),
            chains=chains,
            isolated_findings=isolated,
        )

    def analyze(
        self,
        vulnerabilities: list[Vulnerability],
        max_chain_length: int = 6,
        min_confidence: float = 0.6,
        include_low_severity: bool = True,
    ) -> AnalysisReport:
        """Analyze vulnerabilities and reconstruct attack chains."""
        if not vulnerabilities:
            return AnalysisReport(
                summary="No vulnerabilities to analyze.",
                total_findings=0,
                total_chains=0,
            )

        # Filter out low severity if configured
        filtered = vulnerabilities
        if not include_low_severity:
            filtered = [
                v for v in vulnerabilities if v.severity != Severity.LOW and v.severity != Severity.INFO
            ]
            if not filtered:
                logger.warning("All findings filtered out by severity threshold.")

        findings_json = self._format_findings(filtered)
        user_prompt = USER_PROMPT_TEMPLATE.format(
            count=len(filtered),
            findings_json=findings_json,
            max_chain_length=max_chain_length,
        )

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]

        logger.info("Sending %d findings to LLM for chain analysis", len(filtered))
        response = self.llm.chat_json(messages)
        logger.info("LLM returned %d chains", len(response.get("chains", [])))

        report = self._parse_response(response, vulnerabilities)

        # Filter by minimum confidence
        report.chains = [c for c in report.chains if c.confidence >= min_confidence]
        report.total_chains = len(report.chains)

        return report
