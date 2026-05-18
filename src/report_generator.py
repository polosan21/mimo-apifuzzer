"""Report Generator — combines all audit passes into structured report."""
import json
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generate structured audit reports from multi-pass analysis."""

    SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]

    def generate(self, name, pattern_results, reasoning_results, cross_results, elapsed_seconds):
        all_findings = []
        for f in pattern_results.findings:
            all_findings.append({
                "source": "pattern",
                "severity": f.severity,
                "category": f.category,
                "title": f.title,
                "description": f.description,
                "line": f.line_number,
                "recommendation": f.recommendation,
            })
        for f in reasoning_results:
            all_findings.append({
                "source": "reasoning",
                "severity": f.get("severity", "medium"),
                "category": f.get("category", "unknown"),
                "title": f.get("title", "Untitled"),
                "description": f.get("description", ""),
                "line": f.get("line_hint", 0),
                "impact": f.get("impact", ""),
                "recommendation": f.get("recommendation", ""),
            })
        for f in cross_results:
            all_findings.append({
                "source": "cross-validation",
                "severity": f.get("severity", "medium"),
                "category": f.get("category", "unknown"),
                "title": f.get("title", "Untitled"),
                "description": f.get("description", ""),
                "recommendation": f.get("recommendation", ""),
            })
        counts = {sev: sum(1 for f in all_findings if f["severity"] == sev) for sev in self.SEVERITY_ORDER}
        report = {
            "artifact": name,
            "timestamp": datetime.now().isoformat(),
            "summary": {
                "total_findings": len(all_findings),
                **counts,
                "risk_score": pattern_results.risk_score,
                "elapsed_seconds": round(elapsed_seconds, 2),
            },
            "features": pattern_results.features,
            "findings": all_findings,
        }
        logger.info("Report generated: %d findings", len(all_findings))
        return report

    def to_json(self, report: dict, path: str):
        Path(path).write_text(json.dumps(report, indent=2))

    def to_markdown(self, report: dict) -> str:
        lines = [f"# Audit Report: {report['artifact']}", ""]
        s = report["summary"]
        lines.append(f"**Risk Score:** {s['risk_score']}/100  ")
        lines.append(f"**Total Findings:** {s['total_findings']}  ")
        lines.append(f"**Elapsed:** {s['elapsed_seconds']}s  ")
        lines.append("")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|---|---|")
        for sev in self.SEVERITY_ORDER:
            lines.append(f"| {sev} | {s.get(sev, 0)} |")
        lines.append("")
        lines.append("## Findings")
        lines.append("")
        for f in report["findings"]:
            lines.append(f"### [{f['severity'].upper()}] {f['title']}")
            lines.append(f"- Category: `{f['category']}` (source: {f['source']})")
            lines.append(f"- {f['description']}")
            if f.get("recommendation"):
                lines.append(f"- **Fix:** {f['recommendation']}")
            lines.append("")
        return "\n".join(lines)
