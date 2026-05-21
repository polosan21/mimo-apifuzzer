"""Orchestrator — coordinates the 3-pass audit pipeline."""
import json
import logging
import time
from pathlib import Path

from .pattern_analyzer import PatternAnalyzer
from .reasoning_agent import ReasoningAgent
from .report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class AuditOrchestrator:
    """Main coordinator for the openapi audit pipeline."""

    def __init__(self, api_key: str, base_url: str, model: str = "mimo-v2.5-pro"):
        self.pattern_analyzer = PatternAnalyzer()
        self.reasoning_agent = ReasoningAgent(api_key, base_url, model)
        self.report_generator = ReportGenerator()
        self.audit_history = []
        logger.info("AuditOrchestrator initialized with model=%s", model)

    def audit(self, source: str, name: str = "Unknown") -> dict:
        start_time = time.time()
        logger.info("Starting audit for %s (%d bytes)", name, len(source))

        logger.info("Pass 1/3: Pattern analysis")
        pattern = self.pattern_analyzer.analyze(source)

        logger.info("Pass 2/3: Deep reasoning")
        reasoning = self.reasoning_agent.analyze(source, pattern)

        logger.info("Pass 3/3: Cross-validation")
        cross = self.reasoning_agent.cross_validation(source, pattern, reasoning)

        elapsed = time.time() - start_time
        report = self.report_generator.generate(
            name=name,
            pattern_results=pattern,
            reasoning_results=reasoning,
            cross_results=cross,
            elapsed_seconds=elapsed,
        )

        self.audit_history.append({
            "artifact": name,
            "timestamp": time.time(),
            "findings": report["summary"]["total_findings"],
            "critical": report["summary"]["critical"],
            "high": report["summary"]["high"],
            "elapsed": elapsed,
        })
        logger.info("Audit complete: %d findings in %.1fs",
                    report["summary"]["total_findings"], elapsed)
        return report

    def audit_file(self, filepath: str) -> dict:
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Not found: {filepath}")
        return self.audit(path.read_text(), name=path.stem)

    def audit_directory(self, dirpath: str) -> list:
        results = []
        for f in Path(dirpath).glob("**/*"):
            if f.is_file() and f.suffix in (".sql", ".tf", ".yaml", ".yml", ".log", ".py", ".js", ".sh", ".lock", ".txt", ".json", ".php", ".swift", ".go", ".rs", ".rb", "") and not f.name.startswith("."):
                try:
                    results.append(self.audit_file(str(f)))
                except Exception as e:
                    logger.warning("Skipped %s: %s", f, e)
        return results
