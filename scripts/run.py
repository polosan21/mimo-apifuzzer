#!/usr/bin/env python3
"""CLI entry point for mimo-apifuzzer."""
import argparse
import json
import logging
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.orchestrator import AuditOrchestrator
from src.report_generator import ReportGenerator


def main():
    p = argparse.ArgumentParser(description="mimo-apifuzzer — AI OpenAPI Auditor")
    p.add_argument("target")
    p.add_argument("--api-key", default=os.environ.get("MIMO_API_KEY", ""))
    p.add_argument("--base-url", default="https://token-plan-sgp.xiaomimimo.com/v1")
    p.add_argument("--model", default="mimo-v2.5-pro")
    p.add_argument("--output", "-o")
    p.add_argument("--markdown", "-m")
    p.add_argument("--verbose", "-v", action="store_true")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    if not args.api_key:
        print("Set MIMO_API_KEY", file=sys.stderr)
        sys.exit(1)

    orch = AuditOrchestrator(args.api_key, args.base_url, args.model)
    reporter = ReportGenerator()
    tgt = Path(args.target)
    if tgt.is_file():
        report = orch.audit_file(str(tgt))
    elif tgt.is_dir():
        results = orch.audit_directory(str(tgt))
        report = {
            "artifact": tgt.name,
            "summary": {"total_findings": sum(r["summary"]["total_findings"] for r in results)},
            "findings": [f for r in results for f in r["findings"]],
        }
    else:
        print(f"not found: {tgt}", file=sys.stderr)
        sys.exit(1)

    print(json.dumps(report["summary"], indent=2))
    if args.output:
        reporter.to_json(report, args.output)
    if args.markdown:
        Path(args.markdown).write_text(reporter.to_markdown(report))


if __name__ == "__main__":
    main()
