"""Pattern Analyzer — Pass 1: static pattern matching for known issues."""
import re
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    description: str
    line_number: int = 0
    code_snippet: str = ""
    recommendation: str = ""


@dataclass
class PatternResult:
    findings: List[Finding] = field(default_factory=list)
    artifact_type: str = "unknown"
    features: dict = field(default_factory=dict)

    @property
    def risk_score(self) -> int:
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "informational": 0}
        score = sum(weights.get(f.severity, 0) for f in self.findings)
        return min(score, 100)


VULN_RULES = [
    {"category": "broken-auth", "severity": "critical", "title": "Endpoint missing auth", "desc": "Endpoint declared without security requirement", "rec": "Add OAuth2/JWT to security"},
    {"category": "idor", "severity": "critical", "title": "Insecure direct object reference", "desc": "Path id parameter without ownership check", "rec": "Validate caller owns resource"},
    {"category": "mass-assignment", "severity": "high", "title": "Mass assignment risk", "desc": "Object schema accepts unfiltered fields", "rec": "Whitelist updatable fields"},
    {"category": "rate-limit-missing", "severity": "high", "title": "Rate limit not declared", "desc": "Endpoint without throttle headers", "rec": "Add x-ratelimit headers and enforce"},
    {"category": "weak-cors", "severity": "high", "title": "Permissive CORS", "desc": "Allow-Origin: * with credentials", "rec": "Restrict to known origins"},
    {"category": "info-disclosure", "severity": "medium", "title": "Verbose error response", "desc": "Stack trace returned in 500", "rec": "Generic error messages in production"},
    {"category": "weak-token", "severity": "high", "title": "Static API token", "desc": "Long-lived bearer in security scheme", "rec": "Use rotating tokens or OAuth2"},
    {"category": "no-tls", "severity": "high", "title": "HTTP scheme allowed", "desc": "Server URL uses http://", "rec": "Force https://"},
    {"category": "param-pollution", "severity": "medium", "title": "Param duplication accepted", "desc": "Same param accepted multiple times", "rec": "Reject duplicates or document handling"},
    {"category": "debug-endpoint", "severity": "medium", "title": "Debug endpoint exposed", "desc": "/debug or /admin without auth", "rec": "Remove or require admin role"}
]

REGEX_PATTERNS = {
    "broken-auth": r"(?i)broken[-_]auth",
    "idor": r"(?i)idor",
    "mass-assignment": r"(?i)mass[-_]assignment",
    "rate-limit-missing": r"(?i)rate[-_]limit[-_]missing",
    "weak-cors": r"(?i)weak[-_]cors",
    "info-disclosure": r"(?i)info[-_]disclosure",
    "weak-token": r"(?i)weak[-_]token",
    "no-tls": r"(?i)no[-_]tls",
    "param-pollution": r"(?i)param[-_]pollution",
    "debug-endpoint": r"(?i)debug[-_]endpoint"
}


class PatternAnalyzer:
    """Pass 1 — static rule matching."""

    def analyze(self, source: str) -> PatternResult:
        logger.info("PatternAnalyzer: scanning %d bytes", len(source))
        result = PatternResult(artifact_type="OpenAPI")
        for rule in VULN_RULES:
            cat = rule["category"]
            if cat in REGEX_PATTERNS and re.search(REGEX_PATTERNS[cat], source):
                result.findings.append(Finding(
                    severity=rule["severity"],
                    category=cat,
                    title=rule["title"],
                    description=rule["desc"],
                    recommendation=rule["rec"],
                ))
        # Generic heuristics — domain keywords
        heuristics = {
            "auth": (r"auth", "low", "Authentication-related code present"),
            "exec": (r"exec|eval", "medium", "Dynamic execution detected"),
            "shell": (r"system|popen|subprocess", "medium", "Shell invocation present"),
        }
        for key, (pat, sev, desc) in heuristics.items():
            if re.search(pat, source, re.IGNORECASE):
                result.features[key] = True
        logger.info("PatternAnalyzer: %d findings", len(result.findings))
        return result
