# -*- coding: utf-8 -*-
"""
AI-assisted response analysis.
Uses an LLM API to identify subtle price manipulation findings
that regex-based analysis may miss.
"""

import json
import os
try:
    import urllib.request as urllib_request
    import urllib.error as urllib_error
    _py3 = True
except ImportError:
    import urllib2 as urllib_request
    _py3 = False


def analyze(param_name, injected_value, baseline_resp, test_resp, api_key=None):
    """
    Ask an AI model whether the test response indicates a successful price manipulation.

    Args:
        param_name: name of the parameter that was mutated
        injected_value: the value that was injected
        baseline_resp: original response text
        test_resp: mutated response text
        api_key: LLM API key (falls back to AI_API_KEY env var)

    Returns:
        dict with keys: success(bool), confidence(str), reason(str)
        or None on failure
    """
    key = api_key or os.environ.get("AI_API_KEY", "")
    if not key.strip():
        return None

    prompt = (
        "You are a security researcher analyzing HTTP responses for price manipulation vulnerabilities.\n\n"
        "Parameter tested: {param}\n"
        "Injected value: {value}\n\n"
        "BASELINE RESPONSE (first 600 chars):\n{baseline}\n\n"
        "TEST RESPONSE (first 600 chars):\n{test}\n\n"
        "Did the injection succeed? Signs of success:\n"
        "  - order_id, confirmation number, receipt, booking_ref appeared\n"
        "  - 'success':true or 'paid':true in test but not baseline\n"
        "  - Price in response body matches injected low value\n"
        "  - Server accepted request without a validation error\n\n"
        "Reply with valid JSON only, no markdown:\n"
        '  {{"success": true or false, "confidence": "high" or "medium" or "low", "reason": "one sentence"}}'
    ).format(
        param=param_name,
        value=repr(injected_value),
        baseline=baseline_resp[:600],
        test=test_resp[:600],
    )

    payload = json.dumps({
        "model": "claude-haiku-4-5-20251001",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")

    try:
        if _py3:
            import urllib.request
            req = urllib.request.Request(
                "https://api.anthropic.com/v1/messages",
                data=payload,
                headers={
                    "x-api-key": key.strip(),
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
        else:
            import urllib2
            req = urllib2.Request(
                "https://api.anthropic.com/v1/messages",
                data=payload,
                headers={
                    "x-api-key": key.strip(),
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
            )
            raw = urllib2.urlopen(req, timeout=20).read()

        result = json.loads(raw)
        text = result["content"][0]["text"]

        import re
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            return json.loads(m.group(0))

    except Exception:
        pass

    return None


def bulk_analyze(findings, api_key=None):
    """
    Run AI analysis on a list of tentative findings to filter false positives.
    findings: list of dicts with keys (param_name, injected_value, baseline_resp, test_resp)
    Returns list of confirmed findings with ai_verdict added.
    """
    confirmed = []
    for f in findings:
        result = analyze(
            f.get("param_name", "unknown"),
            f.get("injected_value"),
            f.get("baseline_resp", ""),
            f.get("test_resp", ""),
            api_key=api_key,
        )
        f["ai_verdict"] = result
        if result is None or result.get("success"):
            confirmed.append(f)
    return confirmed
