"""
Response analysis — determine whether a price manipulation attempt succeeded.
Compares test response to baseline to reduce false positives.
"""

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.http_client import HttpResponse
from core.tests import TestCase


# Patterns indicating a successful transaction/order
SUCCESS_PATTERNS = re.compile(
    r'(order_id|order_number|confirmation|booking_ref|booking_id|'
    r'transaction_id|payment_id|receipt|invoice_id|'
    r'"success"\s*:\s*true|"status"\s*:\s*"(ok|success|completed|paid|confirmed)"'
    r'|"paid":\s*true|"charged":\s*true)',
    re.IGNORECASE
)

# Patterns suggesting validation/rejection
REJECTION_PATTERNS = re.compile(
    r'(invalid|error|rejected|failed|must be (positive|greater)|'
    r'negative.*not allowed|minimum.*price|price.*invalid|'
    r'bad request|validation|cannot be zero|cannot be negative)',
    re.IGNORECASE
)

# Price/amount values in JSON responses
PRICE_VALUE_PATTERN = re.compile(
    r'"(?:price|amount|total|subtotal|grand_total|charge|cost|fee)"\s*:\s*(-?[\d.]+)',
    re.IGNORECASE
)


@dataclass
class Finding:
    test_case: TestCase
    severity: str
    confidence: str          # confirmed / tentative / false_positive
    title: str
    detail: str
    baseline_status: int
    test_status: int
    baseline_body_snippet: str
    test_body_snippet: str
    baseline_price: Optional[float]
    test_price: Optional[float]
    price_delta: Optional[float]
    evidence: str


def _extract_prices(body: str) -> List[float]:
    return [float(m) for m in PRICE_VALUE_PATTERN.findall(body)]


def _snippet(body: str, max_len: int = 500) -> str:
    return body[:max_len] + ("..." if len(body) > max_len else "")


def analyze(
    test_case: TestCase,
    baseline: HttpResponse,
    test_resp: HttpResponse,
) -> Optional[Finding]:
    """
    Compare baseline and test responses. Return a Finding if the test
    suggests the manipulation was accepted, or None if rejected/no-op.
    """
    baseline_success = bool(SUCCESS_PATTERNS.search(baseline.body))
    test_success     = bool(SUCCESS_PATTERNS.search(test_resp.body))
    test_rejected    = bool(REJECTION_PATTERNS.search(test_resp.body))

    baseline_prices = _extract_prices(baseline.body)
    test_prices     = _extract_prices(test_resp.body)

    baseline_price = min(baseline_prices) if baseline_prices else None
    test_price     = min(test_prices)     if test_prices     else None
    price_delta    = None
    if baseline_price is not None and test_price is not None:
        price_delta = test_price - baseline_price

    # ── Scoring ───────────────────────────────────────────────────────────────
    confidence = "false_positive"
    title = ""
    detail = ""

    # Hard rejection — clear server-side validation
    if test_rejected and not test_success:
        return None  # Server correctly rejected — no finding

    # Price appeared to drop significantly
    if price_delta is not None and price_delta < -0.01:
        confidence = "confirmed" if test_success else "tentative"
        title = f"Price reduction accepted: {baseline_price} → {test_price}"
        detail = (
            f"After injecting `{test_case.param.name}={test_case.injected_value}`, "
            f"the server returned a lower price ({test_price}) vs baseline ({baseline_price}). "
            f"Delta: {price_delta:.2f}"
        )

    # Test succeeded but baseline didn't (free checkout path)
    elif test_success and not baseline_success:
        confidence = "confirmed"
        title = f"Transaction succeeded after manipulation ({test_case.name})"
        detail = (
            f"Baseline request did not produce an order/confirmation. "
            f"After injecting `{test_case.param.name}={test_case.injected_value}`, "
            f"the response contains success indicators."
        )

    # Both succeeded — check if injected value appears reflected
    elif test_success and baseline_success:
        injected_str = str(test_case.injected_value)
        if injected_str in test_resp.body and injected_str not in baseline.body:
            confidence = "tentative"
            title = f"Injected value reflected in success response ({test_case.name})"
            detail = (
                f"Injected `{test_case.param.name}={injected_str}` appears in the "
                f"success response body, suggesting the value was used server-side."
            )
        else:
            return None  # Both succeeded with same indicators — no clear finding

    # Zero/negative accepted with same status
    elif test_resp.status_code == baseline.status_code and not test_rejected:
        if str(test_case.injected_value) in test_resp.body:
            confidence = "tentative"
            title = f"Injected value accepted without rejection ({test_case.name})"
            detail = (
                f"`{test_case.param.name}={test_case.injected_value}` was not rejected. "
                f"Value appears in response. Manual review recommended."
            )
        else:
            return None
    else:
        return None

    evidence = (
        f"=== BASELINE REQUEST ===\n"
        f"Status: {baseline.status_code}\n"
        f"Body: {_snippet(baseline.body)}\n\n"
        f"=== TEST REQUEST ===\n"
        f"Injected: {test_case.param.name} = {test_case.injected_value}\n"
        f"Status: {test_resp.status_code}\n"
        f"Body: {_snippet(test_resp.body)}"
    )

    return Finding(
        test_case=test_case,
        severity=test_case.severity,
        confidence=confidence,
        title=title,
        detail=detail,
        baseline_status=baseline.status_code,
        test_status=test_resp.status_code,
        baseline_body_snippet=_snippet(baseline.body, 300),
        test_body_snippet=_snippet(test_resp.body, 300),
        baseline_price=baseline_price,
        test_price=test_price,
        price_delta=price_delta,
        evidence=evidence,
    )
