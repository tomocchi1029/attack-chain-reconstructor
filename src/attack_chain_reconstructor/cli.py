"""CLI entry point for Attack Chain Reconstructor."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .analyzer import ChainAnalyzer
from .config import Config
from .llm_client import LLMClient
from .parsers import parse_file
from .reporters import generate_html, generate_json, generate_markdown
from .sarif_reporter import generate_sarif

console = Console()
logger = logging.getLogger("attack_chain_reconstructor")


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
def cli(verbose: bool) -> None:
    """Attack Chain Reconstructor - Reconstruct attack chains from vulnerability findings."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@cli.command()
@click.option("--input", "-i", "inputs", multiple=True, required=True, help="Input scanner result file(s). Multiple files can be specified.")
@click.option("--format", "-f", "format_hints", multiple=True, help="Scanner format hint(s). Auto-detected if omitted. Options: semgrep, trivy, codeql, npm-audit, pip-audit, gitleaks, custom")
@click.option("--output", "-o", default="report.md", help="Output file path")
@click.option("--report-format", "-r", type=click.Choice(["markdown", "json", "html", "sarif"]), default="markdown", help="Output report format")
@click.option("--config", "-c", default=None, help="Path to .acr.yml config file")
@click.option("--max-chain-length", default=None, type=int, help="Maximum steps in a chain (overrides config)")
@click.option("--min-confidence", default=None, type=float, help="Minimum confidence score 0-1 (overrides config)")
@click.option("--include-low/--exclude-low", default=None, help="Include Low severity findings in analysis")
@click.option("--provider", envvar="ACR_LLM_PROVIDER", default="openai", help="LLM provider")
@click.option("--model", envvar="ACR_LLM_MODEL", default="gpt-4o", help="LLM model name")
@click.option("--api-key", envvar="ACR_LLM_API_KEY", help="LLM API key")
@click.option("--base-url", envvar="ACR_LLM_BASE_URL", help="LLM API base URL")
def scan(
    inputs: tuple[str, ...],
    format_hints: tuple[str, ...],
    output: str,
    report_format: str,
    config: str | None,
    max_chain_length: int | None,
    min_confidence: float | None,
    include_low: bool | None,
    provider: str,
    model: str,
    api_key: str | None,
    base_url: str | None,
) -> None:
    """Scan vulnerability findings and reconstruct attack chains."""
    from .llm_client import LLMConfig

    # Load config
    cfg = Config.from_file(config) if config else Config.from_env()

    # Apply CLI overrides
    _max_chain = max_chain_length if max_chain_length is not None else cfg.max_chain_length
    _min_conf = min_confidence if min_confidence is not None else cfg.min_confidence
    _include_low = include_low if include_low is not None else cfg.include_low_severity

    # Parse all input files
    all_vulns = []
    for i, input_path in enumerate(inputs):
        hint = format_hints[i] if i < len(format_hints) else None
        try:
            vulns = parse_file(input_path, hint)
            all_vulns.extend(vulns)
            console.print(f"[green]✓[/green] Parsed {len(vulns)} findings from {input_path}")
        except Exception as e:
            console.print(f"[red]✗[/red] Failed to parse {input_path}: {e}")
            sys.exit(1)

    if not all_vulns:
        console.print("[yellow]No vulnerabilities found in input files.[/yellow]")
        sys.exit(0)

    # Display findings summary
    table = Table(title="Vulnerability Findings")
    table.add_column("ID", style="cyan")
    table.add_column("Title", style="white")
    table.add_column("Severity", style="yellow")
    table.add_column("Scanner", style="dim")
    table.add_column("File", style="dim")

    for v in all_vulns[:20]:  # Show first 20
        sev_color = {
            "critical": "red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }.get(v.severity.value, "white")
        table.add_row(
            v.id,
            v.title[:50],
            f"[{sev_color}]{v.severity.value}[/{sev_color}]",
            v.scanner,
            v.file_path or "-",
        )
    if len(all_vulns) > 20:
        table.add_row("...", f"+{len(all_vulns) - 20} more", "", "", "")
    console.print(table)

    # Configure LLM (CLI args override config)
    llm_cfg = cfg.llm_config
    _provider = provider if provider != "openai" else llm_cfg.provider
    _model = model if model != "gpt-4o" else llm_cfg.model
    _api_key = api_key or llm_cfg.api_key
    _base_url = base_url or llm_cfg.base_url
    final_config = LLMConfig(
        provider=_provider,
        model=_model,
        api_key=_api_key,
        base_url=_base_url,
    )
    llm = LLMClient(final_config)
    analyzer = ChainAnalyzer(llm)

    # Analyze
    console.print("\n[bold blue]Analyzing attack chains...[/bold blue]")
    try:
        report = analyzer.analyze(
            all_vulns,
            max_chain_length=_max_chain,
            min_confidence=_min_conf,
            include_low_severity=_include_low,
        )
    except Exception as e:
        console.print(f"[red]✗ Analysis failed: {e}[/red]")
        logger.exception("Analysis failed")
        sys.exit(1)

    # Generate report
    if report_format == "markdown":
        content = generate_markdown(report)
    elif report_format == "json":
        content = generate_json(report)
    elif report_format == "sarif":
        content = generate_sarif(report)
    else:
        content = generate_html(report)

    output_path = Path(output)
    output_path.write_text(content, encoding="utf-8")
    console.print(f"\n[green]✓[/green] Report written to {output}")
    console.print(f"  Chains found: {report.total_chains}")
    console.print(f"  Isolated findings: {len(report.isolated_findings)}")


@cli.command()
@click.option("--input", "-i", "inputs", multiple=True, required=True, help="Input scanner result file(s)")
@click.option("--format", "-f", "format_hints", multiple=True, help="Scanner format hint(s)")
def parse(inputs: tuple[str, ...], format_hints: tuple[str, ...]) -> None:
    """Parse and display scanner findings without LLM analysis."""
    all_vulns = []
    for i, input_path in enumerate(inputs):
        hint = format_hints[i] if i < len(format_hints) else None
        try:
            vulns = parse_file(input_path, hint)
            all_vulns.extend(vulns)
        except Exception as e:
            console.print(f"[red]✗[/red] Failed to parse {input_path}: {e}")
            sys.exit(1)

    table = Table(title=f"Parsed Findings ({len(all_vulns)} total)")
    table.add_column("ID", style="cyan")
    table.add_column("Title", style="white")
    table.add_column("Severity", style="yellow")
    table.add_column("CWE", style="dim")
    table.add_column("File", style="dim")
    table.add_column("Lines", style="dim")

    for v in all_vulns:
        sev_color = {
            "critical": "red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }.get(v.severity.value, "white")
        lines = f"{v.line_start}-{v.line_end}" if v.line_start else "-"
        table.add_row(
            v.id,
            v.title[:60],
            f"[{sev_color}]{v.severity.value}[/{sev_color}]",
            v.cwe or "-",
            v.file_path or "-",
            lines,
        )
    console.print(table)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
