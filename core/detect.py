"""
Parameter fingerprinting — identify price/monetary parameters in HTTP requests.
Handles JSON body, form data, query string, GraphQL, multipart.
"""

import json
import re
import urllib.parse
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class ParamLocation(Enum):
    JSON_BODY   = "json_body"
    FORM_BODY   = "form_body"
    QUERY       = "query_string"
    GRAPHQL     = "graphql_variable"
    HEADER      = "header"
    COOKIE      = "cookie"


@dataclass
class PriceParam:
    name: str
    value: Any
    location: ParamLocation
    json_path: Optional[str] = None  # e.g. "cart.items[0].price"
    confidence: float = 1.0          # 0.0-1.0


# Regex patterns — ordered by confidence (high → low)
_HIGH_CONF = re.compile(
    r'^(price|unit_price|item_price|base_price|final_price|sale_price|'
    r'amount|total|subtotal|grand_total|order_total|line_total|'
    r'charge|payment_amount|charge_amount|cost|fee|rate)$',
    re.IGNORECASE
)
_MED_CONF = re.compile(
    r'(price|amount|total|cost|fee|charge|payment|rate|value|sum|'
    r'discount|coupon|promo|rebate|credit|refund|'
    r'shipping|delivery|tax|vat|gst|surcharge)',
    re.IGNORECASE
)
_LOW_CONF = re.compile(
    r'(qty|quantity|count|units|num|number|vol|volume)',
    re.IGNORECASE
)
_CURRENCY = re.compile(
    r'(currency|currency_code|curr|iso_code)',
    re.IGNORECASE
)


def _score_name(name: str) -> Tuple[bool, float]:
    """Return (is_price_related, confidence) for a parameter name."""
    if _HIGH_CONF.match(name):
        return True, 1.0
    if _CURRENCY.search(name):
        return True, 0.9
    if _MED_CONF.search(name):
        return True, 0.7
    if _LOW_CONF.search(name):
        return True, 0.5
    return False, 0.0


def _is_numeric_or_currency(value: Any) -> bool:
    """True if value looks like a monetary amount or currency code."""
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        # Numeric string or currency code (USD, EUR, GBP ...)
        if re.match(r'^-?[\d,]+\.?\d*$', value.strip()):
            return True
        if re.match(r'^[A-Z]{3}$', value.strip()):
            return True
    return False


def _walk_json(obj: Any, path: str, results: List[PriceParam]) -> None:
    """Recursively walk JSON and collect price-related leaf nodes."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            new_path = f"{path}.{k}" if path else k
            is_price, conf = _score_name(k)
            if is_price and _is_numeric_or_currency(v):
                results.append(PriceParam(
                    name=k, value=v,
                    location=ParamLocation.JSON_BODY,
                    json_path=new_path,
                    confidence=conf
                ))
            _walk_json(v, new_path, results)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk_json(item, f"{path}[{i}]", results)


def fingerprint(
    url: str,
    method: str,
    headers: Dict[str, str],
    body: Optional[str],
    cookies: Optional[Dict[str, str]] = None,
) -> List[PriceParam]:
    """
    Entry point — takes a raw HTTP request and returns all detected
    price-related parameters with their locations and confidence scores.
    """
    found: List[PriceParam] = []
    content_type = headers.get("Content-Type", headers.get("content-type", ""))

    # ── Query string ──────────────────────────────────────────────────────────
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for name, values in qs.items():
        is_price, conf = _score_name(name)
        if is_price:
            found.append(PriceParam(
                name=name, value=values[0],
                location=ParamLocation.QUERY, confidence=conf
            ))

    # ── Request body ──────────────────────────────────────────────────────────
    if body:
        # JSON
        if "application/json" in content_type or body.strip().startswith("{"):
            try:
                data = json.loads(body)
                _walk_json(data, "", found)
                # GraphQL: variables field
                if isinstance(data, dict) and "variables" in data:
                    gql_vars = data["variables"]
                    if isinstance(gql_vars, dict):
                        for k, v in gql_vars.items():
                            is_price, conf = _score_name(k)
                            if is_price:
                                found.append(PriceParam(
                                    name=k, value=v,
                                    location=ParamLocation.GRAPHQL,
                                    json_path=f"variables.{k}",
                                    confidence=conf
                                ))
            except (json.JSONDecodeError, ValueError):
                pass

        # Form data
        if "application/x-www-form-urlencoded" in content_type:
            form = urllib.parse.parse_qs(body, keep_blank_values=True)
            for name, values in form.items():
                is_price, conf = _score_name(name)
                if is_price:
                    found.append(PriceParam(
                        name=name, value=values[0],
                        location=ParamLocation.FORM_BODY, confidence=conf
                    ))

    # ── Cookies ───────────────────────────────────────────────────────────────
    if cookies:
        for name, value in cookies.items():
            is_price, conf = _score_name(name)
            if is_price and _is_numeric_or_currency(value):
                found.append(PriceParam(
                    name=name, value=value,
                    location=ParamLocation.COOKIE, confidence=conf
                ))

    # ── Price-related headers (rare but seen in some APIs) ────────────────────
    for hname, hval in headers.items():
        is_price, conf = _score_name(hname)
        if is_price and conf >= 0.7:
            found.append(PriceParam(
                name=hname, value=hval,
                location=ParamLocation.HEADER, confidence=conf
            ))

    # Deduplicate by (name, location, json_path)
    seen = set()
    unique = []
    for p in found:
        key = (p.name, p.location, p.json_path)
        if key not in seen:
            seen.add(key)
            unique.append(p)

    return sorted(unique, key=lambda x: -x.confidence)
