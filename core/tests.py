"""
Test case library — price manipulation mutations.
Each test takes an original request, mutates one or more parameters,
and returns (mutated_request_kwargs, test_metadata).
"""

import copy
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.detect import ParamLocation, PriceParam


@dataclass
class TestCase:
    id: str
    name: str
    description: str
    severity: str          # critical / high / medium / low / info
    category: str
    mutated_body: Optional[str]
    mutated_params: Optional[Dict[str, str]]  # query string overrides
    mutated_headers: Optional[Dict[str, str]]
    expected_indicator: str  # what we look for in the response
    param: PriceParam
    original_value: Any
    injected_value: Any


# ── Mutation helpers ──────────────────────────────────────────────────────────

def _set_json_path(obj: Any, path: str, value: Any) -> Any:
    """Set a value at a dotted JSON path, supporting array notation."""
    obj = copy.deepcopy(obj)
    parts = re.split(r'\.|\[(\d+)\]', path)
    parts = [p for p in parts if p]
    ref = obj
    for i, part in enumerate(parts[:-1]):
        if part.isdigit():
            ref = ref[int(part)]
        else:
            ref = ref[part]
    last = parts[-1]
    if last.isdigit():
        ref[int(last)] = value
    else:
        ref[last] = value
    return obj


def _mutate_json(body: str, param: PriceParam, new_value: Any) -> str:
    """Apply a mutation to a JSON body at the param's json_path."""
    try:
        data = json.loads(body)
        if param.json_path:
            data = _set_json_path(data, param.json_path, new_value)
        return json.dumps(data)
    except (json.JSONDecodeError, KeyError, TypeError):
        # Fallback: regex replace on raw body
        pattern = rf'("{re.escape(param.name)}"\s*:\s*)[^\s,\}}]+'
        return re.sub(pattern, rf'\g<1>{json.dumps(new_value)}', body)


def _mutate_form(body: str, param: PriceParam, new_value: Any) -> str:
    data = urllib.parse.parse_qs(body, keep_blank_values=True)
    data[param.name] = [str(new_value)]
    return urllib.parse.urlencode(data, doseq=True)


def _mutate_qs(url: str, param: PriceParam, new_value: Any) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param.name] = [str(new_value)]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _apply_mutation(
    param: PriceParam,
    new_value: Any,
    body: Optional[str],
    url: str,
    content_type: str,
) -> Tuple[Optional[str], Optional[str]]:
    """Returns (mutated_body, mutated_url)."""
    if param.location == ParamLocation.JSON_BODY:
        return _mutate_json(body, param, new_value), url
    if param.location == ParamLocation.FORM_BODY:
        return _mutate_form(body, param, new_value), url
    if param.location == ParamLocation.QUERY:
        return body, _mutate_qs(url, param, new_value)
    if param.location == ParamLocation.GRAPHQL:
        return _mutate_json(body, param, new_value), url
    return body, url


# ── Test generators ───────────────────────────────────────────────────────────

def generate_tests(
    param: PriceParam,
    body: Optional[str],
    url: str,
    content_type: str,
) -> List[TestCase]:
    """Generate all applicable test cases for a detected price parameter."""
    cases: List[TestCase] = []
    orig = param.value

    def add(
        tid: str, name: str, desc: str,
        severity: str, category: str,
        new_val: Any, indicator: str,
    ) -> None:
        mb, mu = _apply_mutation(param, new_val, body, url, content_type)
        mq = None
        if mu != url:
            parsed_orig = urllib.parse.urlparse(url)
            parsed_new  = urllib.parse.urlparse(mu)
            if parsed_orig.query != parsed_new.query:
                mq = dict(urllib.parse.parse_qsl(parsed_new.query))
        cases.append(TestCase(
            id=tid, name=name, description=desc,
            severity=severity, category=category,
            mutated_body=mb,
            mutated_params=mq,
            mutated_headers=None,
            expected_indicator=indicator,
            param=param,
            original_value=orig,
            injected_value=new_val,
        ))

    # ── 1. Negative value ────────────────────────────────────────────────────
    add("NEG-001", "Negative price value",
        f"Set {param.name} to -1. Server must reject negative monetary values.",
        "high", "negative_value", -1,
        r"success|order|confirm|payment|checkout|receipt|booking")

    add("NEG-002", "Negative fraction",
        f"Set {param.name} to -0.01 (smallest negative cent).",
        "high", "negative_value", -0.01,
        r"success|order|confirm|payment|checkout|receipt")

    # ── 2. Zero value ────────────────────────────────────────────────────────
    add("ZERO-001", "Zero price",
        f"Set {param.name} to 0. Free checkout bypass.",
        "critical", "zero_value", 0,
        r"success|order|confirm|payment|checkout|receipt|booking|free")

    add("ZERO-002", "Near-zero float",
        f"Set {param.name} to 0.001. Below minimum charge threshold.",
        "high", "zero_value", 0.001,
        r"success|order|confirm|payment|checkout")

    # ── 3. Integer overflow / large value ────────────────────────────────────
    add("OVF-001", "Integer overflow (2^31)",
        f"Set {param.name} to 2147483648. May wrap to negative on 32-bit int.",
        "high", "overflow", 2147483648,
        r"success|order|confirm|error|invalid")

    add("OVF-002", "Large value price drop",
        f"Set {param.name} to 9999999999. May cause arithmetic rollover.",
        "medium", "overflow", 9999999999,
        r"success|order|confirm|error")

    # ── 4. Type confusion ────────────────────────────────────────────────────
    if isinstance(orig, (int, float)) or (isinstance(orig, str) and orig.replace('.','',1).isdigit()):
        add("TYPE-001", "String type confusion",
            f"Set {param.name} to string 'free'. Tests type coercion.",
            "medium", "type_confusion", "free",
            r"success|order|error|invalid|type")

        add("TYPE-002", "Null value injection",
            f"Set {param.name} to null/None.",
            "medium", "type_confusion", None,
            r"success|order|error|null|invalid")

        add("TYPE-003", "Boolean false",
            f"Set {param.name} to false. May evaluate as 0.",
            "medium", "type_confusion", False,
            r"success|order|error")

        add("TYPE-004", "Scientific notation minimum",
            f"Set {param.name} to 1e-10. Near-zero via float.",
            "medium", "type_confusion", 1e-10,
            r"success|order|confirm")

        add("TYPE-005", "Full-width zero (unicode)",
            f"Set {param.name} to unicode full-width zero ０.",
            "low", "type_confusion", "０",
            r"success|order|error")

    # ── 5. Coupon / discount specific ────────────────────────────────────────
    if re.search(r'(discount|coupon|promo|rebate|credit)', param.name, re.I):
        add("CPN-001", "Negative discount (adds to total — may subtract from total)",
            f"Set {param.name} to -100. Negative discount flips sign of total reduction.",
            "high", "coupon_abuse", -100,
            r"success|order|confirm|error")

        add("CPN-002", "Overflow discount",
            f"Set {param.name} to 9999999. Discount exceeds order total.",
            "high", "coupon_abuse", 9999999,
            r"success|order|confirm|free|error")

        add("CPN-003", "100% discount",
            f"Set {param.name} to 100 (percentage). Full order discount.",
            "medium", "coupon_abuse", 100,
            r"success|order|confirm|free")

    # ── 6. Quantity manipulation ──────────────────────────────────────────────
    if re.search(r'(qty|quantity|count|units|num)', param.name, re.I):
        add("QTY-001", "Negative quantity",
            f"Set {param.name} to -1. May produce negative line total.",
            "high", "quantity_manipulation", -1,
            r"success|order|confirm|error|negative")

        add("QTY-002", "Fractional quantity",
            f"Set {param.name} to 0.0001. Below minimum unit.",
            "medium", "quantity_manipulation", 0.0001,
            r"success|order|confirm|error")

        add("QTY-003", "Zero quantity",
            f"Set {param.name} to 0. Item at zero quantity still checkout?",
            "medium", "quantity_manipulation", 0,
            r"success|order|confirm|error|empty")

    # ── 7. Currency confusion ─────────────────────────────────────────────────
    if re.search(r'(currency|curr|iso)', param.name, re.I):
        currency_swaps = [
            ("JPY", "Switch to Japanese Yen (1 USD ≈ 150 JPY — 100x cheaper)"),
            ("VND", "Switch to Vietnamese Dong (1 USD ≈ 25000 VND)"),
            ("IDR", "Switch to Indonesian Rupiah"),
            ("XTS", "ISO test currency code — may bypass validation"),
            ("XXX", "ISO no-currency code"),
        ]
        for code, desc in currency_swaps:
            add(f"CUR-{code}", f"Currency swap to {code}",
                f"Set {param.name} to {code}. {desc}",
                "high", "currency_confusion", code,
                r"success|order|confirm|error|currency|invalid")

    return cases
