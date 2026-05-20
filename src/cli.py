"""CLI — entry point for mimo-apifuzzer."""
import os
import sys
import json
import logging
from pathlib import Path

import click

from .orchestrator import AuditOrchestrator
from .report_generator import ReportGenerator


@click.group()
@click.version_option(version="0.1.0", prog_name="apifuzzer-audit")
def main():
    """mimo-apifuzzer: AI-powered openapi security auditor."""
    pass


@main.command()
@click.argument("target")
@click.option("--api-key", envvar="MIMO_API_KEY", default="")
@click.option("--base-url", envvar="MIMO_BASE_URL", default="https://token-plan-sgp.xiaomimimo.com/v1")
@click.option("--model", envvar="MIMO_MODEL", default="mimo-v2.5-pro")
@click.option("--output", "-o", default=None)
@click.option("--markdown", "-m", default=None)
@click.option("--verbose", "-v", is_flag=True)
def scan(target, api_key, base_url, model, output, markdown, verbose):
    """Scan a OpenAPI or directory and run the 3-pass audit pipeline."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    if not api_key:
        click.echo("MIMO_API_KEY required", err=True)
        sys.exit(1)

    orchestrator = AuditOrchestrator(api_key, base_url, model)
    reporter = ReportGenerator()

    target_path = Path(target)
    if target_path.is_file():
        report = orchestrator.audit_file(str(target_path))
    elif target_path.is_dir():
        results = orchestrator.audit_directory(str(target_path))
        report = {
            "artifact": target_path.name,
            "summary": {
                "total_findings": sum(r["summary"]["total_findings"] for r in results),
            },
            "findings": [f for r in results for f in r["findings"]],
        }
    else:
        click.echo(f"Not found: {target}", err=True)
        sys.exit(1)

    click.echo(json.dumps(report["summary"], indent=2))
    if output:
        reporter.to_json(report, output)
        click.echo(f"JSON report -> {output}")
    if markdown:
        Path(markdown).write_text(reporter.to_markdown(report))
        click.echo(f"Markdown report -> {markdown}")


if __name__ == "__main__":
    main()
