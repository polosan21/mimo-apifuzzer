"""Tests for PatternAnalyzer."""
from src.pattern_analyzer import PatternAnalyzer, PatternResult, Finding


def test_analyzer_instantiates():
    a = PatternAnalyzer()
    assert a is not None


def test_analyze_empty_source():
    a = PatternAnalyzer()
    r = a.analyze("")
    assert isinstance(r, PatternResult)
    assert r.findings == []


def test_risk_score_zero_on_empty():
    r = PatternResult()
    assert r.risk_score == 0


def test_risk_score_critical():
    r = PatternResult()
    r.findings.append(Finding(severity="critical", category="x", title="t", description="d"))
    assert r.risk_score == 10


def test_risk_score_capped_at_100():
    r = PatternResult()
    for _ in range(15):
        r.findings.append(Finding(severity="critical", category="x", title="t", description="d"))
    assert r.risk_score == 100


def test_risk_score_mixed():
    r = PatternResult()
    r.findings.append(Finding(severity="critical", category="x", title="t", description="d"))
    r.findings.append(Finding(severity="high", category="y", title="t", description="d"))
    r.findings.append(Finding(severity="medium", category="z", title="t", description="d"))
    assert r.risk_score == 21


def test_analyze_detects_pattern():
    a = PatternAnalyzer()
    r = a.analyze("broken-auth found here")
    assert any(f.category == "broken-auth" for f in r.findings)


def test_features_populated():
    a = PatternAnalyzer()
    r = a.analyze("auth.login(user, password)")
    assert "auth" in r.features
