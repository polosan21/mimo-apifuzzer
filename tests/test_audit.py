"""Integration tests for the audit pipeline."""
import json
from unittest.mock import patch, MagicMock

from src.orchestrator import AuditOrchestrator
from src.pattern_analyzer import PatternAnalyzer, PatternResult, Finding
from src.reasoning_agent import ReasoningAgent
from src.report_generator import ReportGenerator


SAMPLE_SOURCE = "openapi: 3.0.0\npaths:\n  /users/{id}:\n    get:\n      parameters:\n        - name: id\n          in: path\n          schema: { type: integer }\n      responses: { '200': { description: ok } }\n  /admin/debug:\n    get:\n      responses: { '200': { description: debug } }"


def make_orch():
    return AuditOrchestrator(api_key="test", base_url="http://test", model="mimo-v2.5-pro")


def test_orchestrator_init():
    o = make_orch()
    assert o.audit_history == []


def test_pattern_only():
    a = PatternAnalyzer()
    r = a.analyze(SAMPLE_SOURCE)
    assert isinstance(r, PatternResult)


@patch.object(ReasoningAgent, "_call_api", return_value="[]")
def test_audit_no_reasoning_findings(_):
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "sample")
    assert r["summary"]["total_findings"] >= 0


@patch.object(ReasoningAgent, "_call_api")
def test_audit_with_reasoning_findings(mock):
    mock.return_value = json.dumps([
        {"severity": "critical", "category": "test", "title": "T", "description": "d"}
    ])
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "sample")
    assert r["summary"]["critical"] >= 1


@patch.object(ReasoningAgent, "_call_api", return_value="[]")
def test_audit_history_recorded(_):
    o = make_orch()
    o.audit(SAMPLE_SOURCE, "sample")
    assert len(o.audit_history) == 1
    assert o.audit_history[0]["artifact"] == "sample"


@patch.object(ReasoningAgent, "_call_api", return_value="[]")
def test_audit_elapsed_recorded(_):
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "x")
    assert r["summary"]["elapsed_seconds"] >= 0


@patch.object(ReasoningAgent, "_call_api", return_value="[]")
def test_audit_returns_artifact_name(_):
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "named")
    assert r["artifact"] == "named"


@patch.object(ReasoningAgent, "_call_api", return_value="not json")
def test_audit_handles_bad_json(_):
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "x")
    assert r["summary"]["total_findings"] >= 0


@patch.object(ReasoningAgent, "_call_api", return_value="```json\n[]\n```")
def test_audit_handles_fenced_json(_):
    o = make_orch()
    r = o.audit(SAMPLE_SOURCE, "x")
    assert r is not None


def test_reasoning_parses_clean():
    a = ReasoningAgent("k", "http://test")
    assert a._parse_json_array('[{"severity":"low","category":"x","title":"t","description":"d"}]') == [
        {"severity": "low", "category": "x", "title": "t", "description": "d"}
    ]


def test_reasoning_parses_fenced():
    a = ReasoningAgent("k", "http://test")
    r = a._parse_json_array("```json\n[]\n```")
    assert r == []


def test_reasoning_parses_invalid():
    a = ReasoningAgent("k", "http://test")
    assert a._parse_json_array("not json at all") == []


def test_reporter_severity_order():
    g = ReportGenerator()
    assert g.SEVERITY_ORDER == ["critical", "high", "medium", "low", "informational"]


def test_pattern_features_reset_per_call():
    a = PatternAnalyzer()
    r1 = a.analyze("auth.login(x)")
    r2 = a.analyze("nothing")
    assert "auth" in r1.features
    assert "auth" not in r2.features
