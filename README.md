# Attack Chain Reconstructor

> Reconstruct real-world attack chains from individual vulnerability findings using LLM-powered reasoning.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Why?

Modern vulnerability scanners (Semgrep, CodeQL, Trivy, npm audit, etc.) produce **lists of individual findings**. But attackers don't think in lists — they think in **chains**:

> "If I exploit this IDOR to leak session tokens, I can use those tokens with this SSRF to reach internal services, which lets me..."

**Attack Chain Reconstructor** takes individual vulnerability findings and uses LLM reasoning to:

1. **Identify linkable vulnerabilities** — which findings can be combined?
2. **Build attack graphs** — visualize multi-step exploit paths
3. **Generate attack scenarios** — step-by-step exploitation narratives
4. **Re-assess severity** — a "Low" + "Medium" might combine into "Critical"

## Quick Start

```bash
pip install attack-chain-reconstructor

# From Semgrep JSON output
acr scan --input semgrep-results.json --format json -o report.md

# From Trivy
trivy fs --format json . > trivy.json
acr scan --input trivy.json --format json -o report.md

# From multiple scanners
acr scan --input semgrep.json,trivy.json,codeql.sarif -o report.md
```

## Example Output

```markdown
## Attack Chain #1: Admin Account Takeover (Critical)

**Chain**: IDOR-001 → Info-Leak-003 → SSRF-002 → Auth-Bypass-004

### Step 1: Exploit IDOR-001 (Medium)
The `/api/users/{id}` endpoint lacks authorization checks. An attacker can
iterate over user IDs to retrieve arbitrary user profiles, including internal
session metadata fields (`session_token_hash`).

### Step 2: Combine with Info-Leak-003 (Low)
Verbose error responses in `/api/debug` leak the hashing algorithm used
for session tokens (HMAC-SHA256 with a weak key derived from app config).

### Step 3: Leverage SSRF-002 (High)
The image proxy endpoint accepts arbitrary URLs. Using the leaked session
token hash, the attacker can craft requests to internal admin endpoints
via SSRF, bypassing the external firewall.

### Step 4: Auth-Bypass-004 (Medium)
The admin panel trusts the `X-Internal-Auth` header, which can be set
through the SSRF proxy chain. Full admin access achieved.

### Impact
Complete administrative access to the application, including ability to
modify all user data, access billing information, and pivot to internal
services.

### Recommended Fixes
1. Add authorization checks to `/api/users/{id}` (fixes Step 1)
2. Disable verbose error responses in production (fixes Step 2)
3. Restrict SSRF target to allowlisted domains (fixes Step 3)
```

## Attack Graph Visualization

```mermaid
graph LR
    A[IDOR-001<br/>Medium] --> B[Info-Leak-003<br/>Low]
    B --> C[SSRF-002<br/>High]
    C --> D[Auth-Bypass-004<br/>Medium]
    D --> E[🔥 Admin Access<br/>Critical]
    
    style E fill:#ff4444,color:#fff
```

## Supported Input Formats

| Scanner | Format | Status |
|---------|--------|--------|
| Semgrep | JSON | ✅ |
| Trivy | JSON | ✅ |
| CodeQL | SARIF | ✅ |
| npm audit | JSON | ✅ |
| pip-audit | JSON | ✅ |
| Gitleaks | JSON | ✅ |
| Custom | JSON (see schema) | ✅ |

## Configuration

```yaml
# .acr.yml
llm:
  provider: openai  # or anthropic, glm, ollama
  model: glm-4.6
  api_key: ${LLM_API_KEY}
  
analysis:
  max_chain_length: 6        # maximum steps in a chain
  min_confidence: 0.6        # minimum confidence score (0-1)
  include_low_severity: true # include Low findings in chain analysis
  
output:
  format: markdown            # markdown, json, html
  include_graph: true         # include Mermaid attack graph
  include_fixes: true         # include remediation suggestions
```

## How It Works

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐     ┌────────────┐
│  Scanner     │────▶│  Finding      │────▶│  LLM Chain  │────▶│  Report    │
│  Results     │     │  Normalizer   │     │  Analyzer   │     │  Generator │
│  (JSON/SARIF)│     │  (unified     │     │  (GLM/GPT/  │     │  (Markdown/│
│              │     │   schema)     │     │   Claude)   │     │   HTML)    │
└─────────────┘     └──────────────┘     └─────────────┘     └────────────┘
                                                │
                                    ┌───────────────────────┐
                                    │  1. Link findings      │
                                    │  2. Build graph        │
                                    │  3. Generate scenarios │
                                    │  4. Re-assess severity │
                                    └───────────────────────┘
```

## Installation (Development)

```bash
git clone https://github.com/yourusername/attack-chain-reconstructor.git
cd attack-chain-reconstructor
pip install -e ".[dev]"
pytest
```

## License

MIT
