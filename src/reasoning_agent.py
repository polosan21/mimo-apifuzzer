"""Reasoning Agent — Pass 2 & 3: deep analysis via MiMo V2.5-Pro."""
import json
import logging
import urllib.request

logger = logging.getLogger(__name__)

SYSTEM_PROMPT_PASS2 = """You are a senior application security engineer specializing in API testing.
Analyze the provided OpenAPI for openapi issues and security weaknesses.

For each finding, return a JSON array of objects with:
- severity: critical|high|medium|low|informational
- category: string
- title: short descriptive title
- description: detailed explanation
- line_hint: approximate line number
- impact: what could happen
- recommendation: how to fix it

Focus on:
1. Logic errors that static analysis misses
2. Domain-specific attack vectors
3. Cross-cutting concerns
4. Configuration weaknesses
5. Resource exhaustion / abuse vectors

Return ONLY valid JSON array, no markdown fences."""

SYSTEM_PROMPT_PASS3 = """You are validating findings produced by Pass 2.
Given the OpenAPI source and the prior findings, output a refined JSON array:
1. Drop duplicates or false positives
2. Reweight severity based on real exploit chain feasibility
3. Add cross-finding correlations (same root cause)
4. Order findings by remediation leverage (fix-this-first wins)

Return ONLY valid JSON array. Same finding shape as Pass 2."""


class ReasoningAgent:
    """Deep reasoning analysis using MiMo V2.5-Pro long-chain reasoning."""

    def __init__(self, api_key: str, base_url: str, model: str = "mimo-v2.5-pro"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.tokens_used = 0
        logger.info("ReasoningAgent: model=%s", model)

    def _call_api(self, system: str, user: str) -> str:
        url = f"{self.base_url}/chat/completions"
        payload = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
            "max_tokens": 4096,
        }).encode()

        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read())
                content = data["choices"][0]["message"]["content"]
                usage = data.get("usage", {})
                self.tokens_used += usage.get("total_tokens", 0)
                logger.info("API call: %d tokens (total %d)",
                            usage.get("total_tokens", 0), self.tokens_used)
                return content
        except Exception as e:
            logger.error("API call failed: %s", e)
            return "[]"

    def _parse_json_array(self, text: str) -> list:
        text = text.strip()
        if text.startswith("```"):
            text = text.split("```", 2)[1]
            if text.startswith("json"):
                text = text[4:]
            text = text.rsplit("```", 1)[0]
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            logger.warning("Failed to parse JSON, returning empty")
            return []

    def analyze(self, source: str, pattern_results) -> list:
        context = f"Pattern findings: {len(pattern_results.findings)} categories\n"
        context += f"Artifact type: {pattern_results.artifact_type}\n\n"
        user = context + "Full source:\n```\n" + source + "\n```"
        response = self._call_api(SYSTEM_PROMPT_PASS2, user)
        return self._parse_json_array(response)

    def cross_validation(self, source: str, pattern_results, reasoning_results) -> list:
        context = "Pass 2 findings:\n"
        context += json.dumps(reasoning_results, indent=2)[:3000]
        context += "\n\nFull source:\n```\n" + source + "\n```"
        response = self._call_api(SYSTEM_PROMPT_PASS3, context)
        return self._parse_json_array(response)
