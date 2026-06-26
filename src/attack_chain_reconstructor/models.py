"""Unified data models for vulnerability findings and attack chains."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Vulnerability(BaseModel):
    """A single normalized vulnerability finding."""

    id: str = Field(..., description="Unique identifier for this finding")
    title: str = Field(..., description="Short title / name")
    description: str = Field("", description="Detailed description")
    severity: Severity = Field(Severity.MEDIUM, description="Severity level")
    cwe: str | None = Field(None, description="CWE identifier, e.g. CWE-79")
    cve: str | None = Field(None, description="CVE identifier, e.g. CVE-2024-1234")
    file_path: str | None = Field(None, description="Source file path")
    line_start: int | None = Field(None, description="Starting line number")
    line_end: int | None = Field(None, description="Ending line number")
    code_snippet: str | None = Field(None, description="Relevant code snippet")
    scanner: str = Field("", description="Source scanner name")
    raw: dict[str, Any] = Field(default_factory=dict, description="Raw finding data")
    tags: list[str] = Field(default_factory=list, description="Categorization tags")


class ChainStep(BaseModel):
    """A single step in an attack chain."""

    step_number: int
    vulnerability_id: str
    vulnerability_title: str
    severity: Severity
    explanation: str = Field(..., description="How this vulnerability is exploited in this chain")
    leads_to: str | None = Field(None, description="Next vulnerability ID in the chain")


class AttackChain(BaseModel):
    """A reconstructed attack chain combining multiple vulnerabilities."""

    chain_id: str
    title: str
    overall_severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0, description="LLM confidence score")
    steps: list[ChainStep] = Field(default_factory=list)
    impact: str = Field("", description="Overall impact description")
    prerequisites: str = Field("", description="What the attacker needs before starting")
    recommended_fixes: list[str] = Field(default_factory=list)
    mermaid_graph: str = Field("", description="Mermaid diagram source")


class AnalysisReport(BaseModel):
    """Full analysis report containing all reconstructed chains."""

    summary: str
    total_findings: int
    total_chains: int
    chains: list[AttackChain] = Field(default_factory=list)
    isolated_findings: list[str] = Field(
        default_factory=list, description="Finding IDs that could not be chained"
    )
