"""Tests for ReportGenerator."""
import json
from src.pattern_analyzer import PatternResult, Finding
from src.report_generator import ReportGenerator


def make_pattern():
    r = PatternResult()
    r.findings.append(Finding(severity="critical", category="x", title="X", description="d"))
    return r


def test_generator_instantiates():
    g = ReportGenerator()
    assert g is not None


def test_empty_report():
    g = ReportGenerator()
    r = g.generate("test", PatternResult(), [], [], 1.0)
    assert r["summary"]["total_findings"] == 0


def test_pattern_finding_included():
    g = ReportGenerator()
    r = g.generate("test", make_pattern(), [], [], 1.0)
    assert r["summary"]["total_findings"] == 1
    assert r["summary"]["critical"] == 1


def test_reasoning_finding_included():
    g = ReportGenerator()
    reasoning = [{"severity": "high", "category": "y", "title": "Y", "description": "d"}]
    r = g.generate("test", PatternResult(), reasoning, [], 1.0)
    assert r["summary"]["high"] == 1


def test_cross_finding_included():
    g = ReportGenerator()
    cross = [{"severity": "medium", "category": "z", "title": "Z", "description": "d"}]
    r = g.generate("test", PatternResult(), [], cross, 1.0)
    assert r["summary"]["medium"] == 1


def test_to_json(tmp_path):
    g = ReportGenerator()
    r = g.generate("t", make_pattern(), [], [], 0.5)
    p = tmp_path / "r.json"
    g.to_json(r, str(p))
    data = json.loads(p.read_text())
    assert data["artifact"] == "t"


def test_to_markdown_contains_severity():
    g = ReportGenerator()
    md = g.to_markdown(g.generate("t", make_pattern(), [], [], 0.1))
    assert "CRITICAL" in md
