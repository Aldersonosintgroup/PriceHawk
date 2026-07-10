# -*- coding: utf-8 -*-
# PriceHawk Burp Suite Extension v2.0
# Alderson OSINT Group LLC | CAGE 14AE3
#
# Elite features: Race Condition Tester, GraphQL Support, JWT Claim Tamper,
# Mass Assignment Probing, Platform Fingerprinting, AI Response Analysis
#
# SETUP (one time):
#   1. Jython JAR: D:\burp\jython-standalone-2.7.3.jar
#   2. Burp -> Extensions -> Options -> Python Environment -> Select that JAR
#   3. Extensions -> Add -> Extension type: Python -> Select THIS file

from burp import IBurpExtender, IScannerCheck, IContextMenuFactory, IScanIssue, ITab
from javax.swing import (JMenuItem, JPanel, JButton, JTextArea, JScrollPane,
                         JTable, JSplitPane, JLabel, JTextField, JComboBox,
                         BorderFactory, SwingUtilities, Box, BoxLayout,
                         JTabbedPane, JProgressBar, UIManager, JSpinner,
                         SpinnerNumberModel, JPasswordField, JCheckBox)
from javax.swing.event import ListSelectionListener
from javax.swing.table import DefaultTableModel
from java.awt import BorderLayout, Dimension, Color, Font, Insets, FlowLayout
from java.awt.event import ActionListener
from java.util import ArrayList, Vector
from java.net import URL
import java.io.PrintWriter as PrintWriter
import json
import re
import threading
import urllib
import base64
import time


# ==============================================================================
# PATTERN CONSTANTS
# ==============================================================================

PRICE_HIGH = re.compile(
    r'^(price|unit_price|base_price|final_price|sale_price|amount|total|'
    r'subtotal|grand_total|order_total|charge|payment_amount|cost|fee|rate)$',
    re.IGNORECASE
)
PRICE_MED = re.compile(
    r'(price|amount|total|cost|fee|charge|payment|discount|coupon|promo|'
    r'rebate|credit|refund|shipping|tax|vat|gst|surcharge|currency)',
    re.IGNORECASE
)
PRICE_LOW = re.compile(r'(qty|quantity|count|units|num)', re.IGNORECASE)

SUCCESS_RE = re.compile(
    r'(order_id|order_number|confirmation|booking_ref|booking_id|'
    r'transaction_id|payment_id|receipt|invoice_id|'
    r'"success"\s*:\s*true|"status"\s*:\s*"(ok|success|completed|paid|confirmed)"'
    r'|"paid"\s*:\s*true|"charged"\s*:\s*true)',
    re.IGNORECASE
)
REJECT_RE = re.compile(
    r'(invalid|must be positive|cannot be negative|negative.*not allowed|'
    r'minimum.*price|price.*invalid|validation.*error|rejected|'
    r'cannot be zero|must be greater)',
    re.IGNORECASE
)

# JWT detection: eyJ (base64 of {"...) followed by two dot-separated segments
JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*')

# Platform signatures used for fingerprinting
PLATFORM_SIGS = {
    "Stripe":       ["stripe.com", "pk_live_", "pk_test_", "payment_intent", "stripe-js"],
    "Shopify":      ["myshopify.com", "cdn.shopify.com", "Shopify.checkout", "/checkouts/"],
    "WooCommerce":  ["woocommerce", "wc-ajax", "wc_cart_hash"],
    "Braintree":    ["braintreegateway.com", "braintree-web"],
    "PayPal":       ["paypal.com/sdk", "paypalobjects.com"],
    "Square":       ["squareup.com", "SqPaymentForm"],
    "Ticketbud":    ["ticketbud.com"],
    "Eventbrite":   ["eventbrite.com", "evbuc.com"],
    "Ticketmaster": ["ticketmaster.com", "livenation.com"],
    "Adyen":        ["adyen.com", "checkoutshopper"],
}

# Fields to inject during mass assignment testing
MASS_ASSIGN_PROBES = [
    "total_override",
    "admin_price",
    "price_override",
    "is_free",
    "bypass_payment",
    "discount_override",
    "staff_discount",
    "internal_price",
    "base_cost",
    "net_price",
    "custom_price",
    "promo_price",
    "admin_discount",
    "unlocked_price",
]


# ==============================================================================
# TEST CASE DEFINITIONS
# ==============================================================================

TEST_CASES = [
    # (id, name, severity, injected_value, category)
    ("NEG-001", "Negative value",           "High",     -1,          "negative_value"),
    ("NEG-002", "Negative fraction",        "High",     -0.01,       "negative_value"),
    ("ZERO-001","Zero value",               "Critical",  0,           "zero_value"),
    ("ZERO-002","Near-zero (0.001)",        "High",     0.001,       "zero_value"),
    ("OVF-001", "Integer overflow 2^31",    "High",     2147483648,  "overflow"),
    ("TYPE-001","String type confusion",    "Medium",   "free",      "type_confusion"),
    ("TYPE-002","Null injection",           "Medium",   None,        "type_confusion"),
    ("TYPE-003","Boolean false",            "Medium",   False,       "type_confusion"),
]

CURRENCY_SWAPS = [
    ("JPY", "~150x cheaper than USD"),
    ("VND", "~25000x cheaper than USD"),
    ("IDR", "~16000x cheaper than USD"),
    ("XTS", "ISO 4217 test currency"),
]

COUPON_TESTS = [
    ("CPN-001", "Negative discount -100",   "High",    -100,    "coupon_abuse"),
    ("CPN-002", "Overflow discount 9999999","High",    9999999, "coupon_abuse"),
    ("CPN-003", "100% discount",            "High",    100,     "coupon_abuse"),
]

QTY_TESTS = [
    ("QTY-001", "Negative quantity",    "High",   -1,         "quantity_manipulation"),
    ("QTY-002", "Zero quantity",        "Medium",  0,         "quantity_manipulation"),
    ("QTY-003", "Fractional quantity",  "Medium",  0.0001,    "quantity_manipulation"),
]


# ==============================================================================
# PARAMETER DETECTION HELPERS
# ==============================================================================

def _param_confidence(name):
    if PRICE_HIGH.match(name):
        return 1.0
    if PRICE_MED.search(name):
        return 0.7
    if PRICE_LOW.search(name):
        return 0.5
    return 0.0


def _find_json_params(body):
    results = []
    try:
        data = json.loads(body)
        _walk(data, "", results)
    except Exception:
        pass
    return results


def _walk(obj, path, results):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = (path + "." + k) if path else k
            conf = _param_confidence(k)
            if conf >= 0.5 and isinstance(v, (int, float, str)):
                results.append((k, v, p, conf))
            _walk(v, p, results)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk(item, "%s[%d]" % (path, i), results)


def _find_form_params(body):
    results = []
    try:
        pairs = urllib.unquote_plus(body).split("&")
        for pair in pairs:
            if "=" in pair:
                k, v = pair.split("=", 1)
                conf = _param_confidence(k)
                if conf >= 0.5:
                    results.append((k, v, k, conf))
    except Exception:
        pass
    return results


# ==============================================================================
# GRAPHQL HELPERS
# ==============================================================================

def _is_graphql(body, content_type):
    if "graphql" in content_type.lower():
        return True
    try:
        data = json.loads(body)
        return "query" in data or "mutation" in data
    except Exception:
        return False


def _find_graphql_price_vars(body):
    """Extract price-related variables from a GraphQL request body."""
    results = []
    try:
        data = json.loads(body)
        variables = data.get("variables", {})
        if not isinstance(variables, dict):
            return results
        for k, v in variables.items():
            conf = _param_confidence(k)
            if conf >= 0.5 and isinstance(v, (int, float, str)):
                results.append((k, v, "variables." + k, conf))
            # Also recurse into nested objects
            if isinstance(v, dict):
                for nk, nv in v.items():
                    nc = _param_confidence(nk)
                    if nc >= 0.5 and isinstance(nv, (int, float, str)):
                        results.append((nk, nv, "variables." + k + "." + nk, nc))
    except Exception:
        pass
    return results


def _set_graphql_var(body, path, new_value):
    """Set a variable value inside a GraphQL request body (path like 'variables.price')."""
    try:
        data = json.loads(body)
        parts = path.split(".")
        # parts[0] == "variables", parts[1] == field name, possibly parts[2] for nested
        ref = data
        for part in parts[:-1]:
            ref = ref[part]
        ref[parts[-1]] = new_value
        return json.dumps(data)
    except Exception:
        return body


# ==============================================================================
# JWT TAMPER HELPERS
# ==============================================================================

def _find_jwts(headers_list, body):
    """
    Find JWT tokens in Authorization header or request body.
    Returns list of (location, token) tuples.
    """
    found = []
    for h in headers_list:
        if h.lower().startswith("authorization:"):
            val = h.split(":", 1)[1].strip()
            if val.lower().startswith("bearer "):
                token = val[7:].strip()
                if JWT_RE.match(token):
                    found.append(("Authorization", token))
    # Also scan body for embedded JWTs
    for m in JWT_RE.finditer(body):
        found.append(("body", m.group(0)))
    return found


def _decode_jwt_payload(token):
    """Decode and return the JWT payload dict, or None on failure."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        # Restore base64 padding
        padding = 4 - (len(payload_b64) % 4)
        if padding < 4:
            payload_b64 += "=" * padding
        # Convert URL-safe base64 to standard base64
        payload_b64 = payload_b64.replace("-", "+").replace("_", "/")
        decoded = base64.b64decode(payload_b64)
        return json.loads(decoded)
    except Exception:
        return None


def _tamper_jwt(token, key, new_value):
    """
    Replace a claim in the JWT payload and re-encode (intentionally invalid signature).
    Returns the tampered token, or None if the key is not in the payload.
    """
    try:
        parts = token.split(".")
        payload = _decode_jwt_payload(token)
        if payload is None or key not in payload:
            return None
        payload[key] = new_value
        new_payload = json.dumps(payload)
        encoded = base64.b64encode(new_payload).rstrip("=")
        encoded = encoded.replace("+", "-").replace("/", "_")
        # Use "tampered" as the signature to make it obvious
        return "%s.%s.TAMPERED_SIG" % (parts[0], encoded)
    except Exception:
        return None


def _replace_jwt_in_headers(headers_list, old_token, new_token):
    """Return a new headers list with the JWT replaced."""
    new_headers = []
    for h in headers_list:
        if h.lower().startswith("authorization:") and old_token in h:
            new_headers.append(h.replace(old_token, new_token))
        else:
            new_headers.append(h)
    return new_headers


# ==============================================================================
# MUTATION HELPERS
# ==============================================================================

def _set_json_value(body, path, new_value):
    try:
        data = json.loads(body)
        parts = re.split(r'\.|\[(\d+)\]', path)
        parts = [p for p in parts if p]
        ref = data
        for part in parts[:-1]:
            if part.isdigit():
                ref = ref[int(part)]
            else:
                ref = ref[part]
        last = parts[-1]
        if last.isdigit():
            ref[int(last)] = new_value
        else:
            ref[last] = new_value
        return json.dumps(data)
    except Exception:
        pattern = r'("' + re.escape(path.split(".")[-1]) + r'"\s*:\s*)[^\s,}]+'
        return re.sub(pattern, r'\g<1>' + json.dumps(new_value), body)


def _set_form_value(body, name, new_value):
    pairs = body.split("&")
    new_pairs = []
    for pair in pairs:
        if "=" in pair:
            k, v = pair.split("=", 1)
            if k == name:
                new_pairs.append("%s=%s" % (k, urllib.quote(str(new_value))))
            else:
                new_pairs.append(pair)
        else:
            new_pairs.append(pair)
    return "&".join(new_pairs)


# ==============================================================================
# PLATFORM FINGERPRINTING
# ==============================================================================

def _detect_platforms(url_str, headers_list, resp_body):
    combined = url_str.lower()
    for h in headers_list:
        combined += " " + h.lower()
    combined += " " + (resp_body or "").lower()
    found = []
    for platform, sigs in PLATFORM_SIGS.items():
        for sig in sigs:
            if sig.lower() in combined:
                found.append(platform)
                break
    return found


# ==============================================================================
# URL HELPERS
# ==============================================================================

def _host(url):
    from java.net import URL as JURL
    return JURL(url).getHost()

def _port(url):
    from java.net import URL as JURL
    p = JURL(url).getPort()
    return p if p != -1 else (443 if url.startswith("https") else 80)

def _path(url):
    from java.net import URL as JURL
    u = JURL(url)
    p = u.getPath() or "/"
    if u.getQuery():
        p += "?" + u.getQuery()
    return p

def _is_https(url):
    return url.lower().startswith("https")

def _status(resp_text):
    try:
        first_line = resp_text.split("\n")[0]
        return int(first_line.split()[1])
    except Exception:
        return 0

def _get_content_type(headers):
    for h in headers:
        if h.lower().startswith("content-type:"):
            return h.split(":", 1)[1].strip().lower()
    return ""


# ==============================================================================
# AI ANALYSIS (optional -- requires AI API key)
# ==============================================================================

def _ai_analyze(param_name, injected_value, baseline_resp, test_resp, api_key):
    """
    Use an AI model to determine if a response indicates successful price manipulation.
    Returns dict with keys: success(bool), confidence(str), reason(str)
    """
    if not api_key or not api_key.strip():
        return None
    try:
        import urllib2
        prompt = (
            "You are a security researcher analyzing HTTP responses for price manipulation.\n"
            "Parameter tested: %s\nInjected value: %s\n\n"
            "BASELINE RESPONSE (first 600 chars):\n%s\n\n"
            "TEST RESPONSE (first 600 chars):\n%s\n\n"
            "Did injection succeed? Look for success indicators (order_id, confirmation, "
            "paid=true) in test but not baseline. Reply with JSON only: "
            "{\"success\": true/false, \"confidence\": \"high/medium/low\", \"reason\": \"...\"}"
        ) % (
            param_name,
            repr(injected_value),
            baseline_resp[:600].encode("ascii", "replace"),
            test_resp[:600].encode("ascii", "replace"),
        )

        payload = json.dumps({
            "model": "claude-haiku-4-5-20251001",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": prompt}]
        })

        req = urllib2.Request(
            "https://api.anthropic.com/v1/messages",
            data=payload,
            headers={
                "x-api-key": api_key.strip(),
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
        )
        response = urllib2.urlopen(req, timeout=15)
        result = json.loads(response.read())
        text = result["content"][0]["text"]
        # Extract JSON from response
        m = re.search(r'\{.*\}', text, re.DOTALL)
        if m:
            return json.loads(m.group(0))
    except Exception as e:
        pass
    return None


# ==============================================================================
# IScanIssue IMPLEMENTATION
# ==============================================================================

class PriceHawkIssue(IScanIssue):

    BACKGROUND = (
        "Price manipulation vulnerabilities occur when a server trusts client-supplied "
        "monetary values without server-side validation. An attacker can modify price, "
        "amount, quantity, discount, or currency fields to obtain goods or services at "
        "a reduced or zero cost. This class of vulnerability has been exploited against "
        "airlines, ticketing platforms, and e-commerce sites for high-value bug bounties."
    )
    REMEDIATION_BG = (
        "Always validate and recalculate monetary values server-side using authoritative "
        "price data. Never trust client-supplied price, amount, discount, or currency values. "
        "Reject negative, zero, or out-of-range values with a 400 or 422 response and log "
        "the attempt for fraud monitoring."
    )

    def __init__(self, http_service, url, http_messages, name, detail, severity, confidence):
        self._http_service = http_service
        self._url = url
        self._http_messages = http_messages
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence

    def getUrl(self):               return self._url
    def getIssueName(self):         return self._name
    def getIssueType(self):         return 0x08000000
    def getSeverity(self):          return self._severity
    def getConfidence(self):        return self._confidence
    def getIssueBackground(self):   return self.BACKGROUND
    def getRemediationBackground(self): return self.REMEDIATION_BG
    def getIssueDetail(self):       return self._detail
    def getRemediationDetail(self): return None
    def getHttpMessages(self):      return self._http_messages
    def getHttpService(self):       return self._http_service


# ==============================================================================
# CORE SCANNER
# ==============================================================================

class PriceHawkScanner(object):

    def __init__(self, callbacks, helpers, stdout):
        self._callbacks = callbacks
        self._helpers = helpers
        self._stdout = stdout

    def log(self, msg):
        self._stdout.println("[PriceHawk] " + str(msg))

    def scan(self, base_rr):
        """Full scan -- standard, GraphQL, JWT, and mass assignment tests."""
        issues = []
        request_info = self._helpers.analyzeRequest(base_rr)
        headers = list(request_info.getHeaders())
        body_offset = request_info.getBodyOffset()
        request_bytes = base_rr.getRequest()
        body = self._helpers.bytesToString(request_bytes[body_offset:])
        content_type = _get_content_type(headers)
        url = str(request_info.getUrl())

        self.log("Scanning: " + url)

        if not body:
            self.log("No body -- nothing to scan")
            return issues

        is_json = "application/json" in content_type or body.strip().startswith("{")
        is_form = "application/x-www-form-urlencoded" in content_type
        is_gql  = _is_graphql(body, content_type)

        # Standard JSON / form scanning
        if is_gql:
            params = _find_graphql_price_vars(body)
            self.log("GraphQL vars found: %d" % len(params))
            for name, value, path, conf in params:
                issues += self._test_param(base_rr, headers, body, name, value, path, "graphql", url)
        elif is_json:
            params = _find_json_params(body)
            self.log("JSON params found: %d" % len(params))
            for name, value, path, conf in params:
                issues += self._test_param(base_rr, headers, body, name, value, path, "json", url)
        elif is_form:
            params = _find_form_params(body)
            self.log("Form params found: %d" % len(params))
            for name, value, path, conf in params:
                issues += self._test_param(base_rr, headers, body, name, value, path, "form", url)
        else:
            self.log("Unrecognised content type: " + content_type)

        # JWT tampering
        jwts = _find_jwts(headers, body)
        if jwts:
            self.log("JWTs found: %d -- running claim tamper tests" % len(jwts))
            issues += self._test_jwt_tamper(base_rr, headers, body, jwts, url)

        # Mass assignment probing (JSON only)
        if is_json or is_gql:
            issues += self._test_mass_assign(base_rr, headers, body, url)

        self.log("Scan complete -- %d issue(s)" % len(issues))
        return issues

    def _test_param(self, base_rr, headers, body, name, value, path, body_type, url):
        issues = []
        http_service = base_rr.getHttpService()

        is_currency = bool(re.search(r'(currency|curr|iso)', name, re.IGNORECASE))
        is_discount = bool(re.search(r'(discount|coupon|promo|rebate)', name, re.IGNORECASE))
        is_qty      = bool(re.search(r'(qty|quantity|count|units)', name, re.IGNORECASE))

        tests = list(TEST_CASES)
        if is_discount: tests += COUPON_TESTS
        if is_qty:      tests += QTY_TESTS

        try:
            baseline_rr   = self._callbacks.makeHttpRequest(http_service, base_rr.getRequest())
            baseline_resp = self._helpers.bytesToString(baseline_rr.getResponse() or b"")
        except Exception as e:
            self.log("Baseline failed: " + str(e))
            return issues

        for tid, tname, severity, new_val, category in tests:
            try:
                mutated_body = self._mutate(body, name, path, new_val, body_type)
                if mutated_body == body:
                    continue

                new_req = self._helpers.buildHttpMessage(
                    headers, self._helpers.stringToBytes(mutated_body)
                )
                test_rr = self._callbacks.makeHttpRequest(http_service, new_req)
                test_resp_bytes = test_rr.getResponse()
                if not test_resp_bytes:
                    continue
                test_resp = self._helpers.bytesToString(test_resp_bytes)
                test_status = self._helpers.analyzeResponse(test_resp_bytes).getStatusCode()

                detail = self._analyze(tid, tname, severity, name, new_val,
                                       baseline_resp, test_resp, test_status, url)
                if detail:
                    issues.append(PriceHawkIssue(
                        http_service=http_service,
                        url=self._helpers.analyzeRequest(base_rr).getUrl(),
                        http_messages=[base_rr, test_rr],
                        name="PriceHawk: %s [%s]" % (tname, name),
                        detail=detail,
                        severity=severity,
                        confidence="Tentative",
                    ))
                    self.log("[%s] %s on '%s'" % (severity.upper(), tname, name))
            except Exception as e:
                self.log("Test %s error: %s" % (tid, str(e)))

        # Currency swap tests
        if is_currency and isinstance(value, (str, unicode)):
            for code, desc in CURRENCY_SWAPS:
                try:
                    mutated_body = self._mutate(body, name, path, code, body_type)
                    if mutated_body == body:
                        continue
                    new_req = self._helpers.buildHttpMessage(
                        headers, self._helpers.stringToBytes(mutated_body)
                    )
                    test_rr = self._callbacks.makeHttpRequest(http_service, new_req)
                    test_resp_bytes = test_rr.getResponse()
                    if not test_resp_bytes:
                        continue
                    test_resp = self._helpers.bytesToString(test_resp_bytes)
                    test_status = self._helpers.analyzeResponse(test_resp_bytes).getStatusCode()

                    if test_status == 200 and SUCCESS_RE.search(test_resp):
                        issues.append(PriceHawkIssue(
                            http_service=http_service,
                            url=self._helpers.analyzeRequest(base_rr).getUrl(),
                            http_messages=[base_rr, test_rr],
                            name="PriceHawk: Currency Confusion [%s->%s]" % (value, code),
                            detail=(
                                "Currency '%s' swapped to '%s' (%s). Server returned success. "
                                "If numeric amount unchanged, actual charge is dramatically lower. "
                                "URL: %s" % (value, code, desc, url)
                            ),
                            severity="High",
                            confidence="Tentative",
                        ))
                        self.log("[HIGH] Currency confusion: %s -> %s" % (value, code))
                except Exception as e:
                    self.log("Currency %s error: %s" % (code, str(e)))

        return issues

    def _test_jwt_tamper(self, base_rr, headers, body, jwts, url):
        """Test whether JWT claims containing price data are validated server-side."""
        issues = []
        http_service = base_rr.getHttpService()

        try:
            baseline_rr   = self._callbacks.makeHttpRequest(http_service, base_rr.getRequest())
            baseline_resp = self._helpers.bytesToString(baseline_rr.getResponse() or b"")
        except Exception as e:
            self.log("JWT baseline failed: " + str(e))
            return issues

        for location, token in jwts:
            payload = _decode_jwt_payload(token)
            if not payload:
                continue

            for claim_key, claim_val in payload.items():
                conf = _param_confidence(claim_key)
                if conf < 0.5:
                    continue

                self.log("JWT claim tamper: %s=%s" % (claim_key, claim_val))

                for inject_val in [0, -1, 0.01]:
                    tampered = _tamper_jwt(token, claim_key, inject_val)
                    if not tampered:
                        continue
                    try:
                        if location == "Authorization":
                            new_headers = _replace_jwt_in_headers(headers, token, tampered)
                            new_req = self._helpers.buildHttpMessage(
                                new_headers, self._helpers.stringToBytes(body)
                            )
                        else:
                            new_body = body.replace(token, tampered)
                            new_req = self._helpers.buildHttpMessage(
                                headers, self._helpers.stringToBytes(new_body)
                            )

                        test_rr = self._callbacks.makeHttpRequest(http_service, new_req)
                        test_resp_bytes = test_rr.getResponse()
                        if not test_resp_bytes:
                            continue
                        test_resp   = self._helpers.bytesToString(test_resp_bytes)
                        test_status = self._helpers.analyzeResponse(test_resp_bytes).getStatusCode()

                        if test_status not in (401, 403) and not REJECT_RE.search(test_resp):
                            detail = (
                                "JWT claim '%s' (original: %s) tampered to %s with an INVALID signature "
                                "in the %s. Server returned %d instead of 401/403. "
                                "If the server accepted this request, it is NOT validating JWT signatures, "
                                "or is using the claim value from a signed token without re-verification. "
                                "URL: %s" % (
                                    claim_key, repr(claim_val), repr(inject_val),
                                    location, test_status, url
                                )
                            )
                            issues.append(PriceHawkIssue(
                                http_service=http_service,
                                url=self._helpers.analyzeRequest(base_rr).getUrl(),
                                http_messages=[base_rr, test_rr],
                                name="PriceHawk: JWT Claim Tamper [%s]" % claim_key,
                                detail=detail,
                                severity="Critical",
                                confidence="Tentative",
                            ))
                            self.log("[CRITICAL] JWT claim tamper accepted: %s=%s" % (claim_key, inject_val))
                            break  # One finding per claim is enough
                    except Exception as e:
                        self.log("JWT tamper error: " + str(e))

        return issues

    def _test_mass_assign(self, base_rr, headers, body, url):
        """Probe for mass assignment by injecting admin-like price override fields."""
        issues = []
        http_service = base_rr.getHttpService()

        try:
            data = json.loads(body)
        except Exception:
            return issues  # Only works on JSON

        try:
            baseline_rr   = self._callbacks.makeHttpRequest(http_service, base_rr.getRequest())
            baseline_resp = self._helpers.bytesToString(baseline_rr.getResponse() or b"")
        except Exception as e:
            self.log("Mass assign baseline failed: " + str(e))
            return issues

        # Inject multiple override fields at once
        probe_data = dict(data)
        for field in MASS_ASSIGN_PROBES:
            probe_data[field] = 0

        try:
            probed_body = json.dumps(probe_data)
            new_req = self._helpers.buildHttpMessage(
                headers, self._helpers.stringToBytes(probed_body)
            )
            test_rr = self._callbacks.makeHttpRequest(http_service, new_req)
            test_resp_bytes = test_rr.getResponse()
            if not test_resp_bytes:
                return issues
            test_resp   = self._helpers.bytesToString(test_resp_bytes)
            test_status = self._helpers.analyzeResponse(test_resp_bytes).getStatusCode()

            if test_status not in (400, 422) and not REJECT_RE.search(test_resp):
                if SUCCESS_RE.search(test_resp) or test_status == 200:
                    detail = (
                        "Mass assignment probe: injected fields %s into the request body. "
                        "Server returned %d without rejecting the extra fields. "
                        "If any override field was honoured, the order total may have been reduced to zero. "
                        "Manually verify by checking the order total in the response. "
                        "URL: %s" % (
                            ", ".join(MASS_ASSIGN_PROBES[:6]) + " (and more)",
                            test_status, url
                        )
                    )
                    issues.append(PriceHawkIssue(
                        http_service=http_service,
                        url=self._helpers.analyzeRequest(base_rr).getUrl(),
                        http_messages=[base_rr, test_rr],
                        name="PriceHawk: Mass Assignment Price Override",
                        detail=detail,
                        severity="High",
                        confidence="Tentative",
                    ))
                    self.log("[HIGH] Mass assignment probe accepted (status %d)" % test_status)
        except Exception as e:
            self.log("Mass assign error: " + str(e))

        return issues

    def _mutate(self, body, name, path, new_value, body_type):
        if body_type == "json":
            return _set_json_value(body, path, new_value)
        elif body_type == "form":
            return _set_form_value(body, name, new_value)
        elif body_type == "graphql":
            return _set_graphql_var(body, path, new_value)
        return body

    def _analyze(self, tid, tname, severity, param_name, injected, baseline_resp, test_resp, status_code, url):
        if REJECT_RE.search(test_resp) and not SUCCESS_RE.search(test_resp):
            return None
        if status_code in (400, 422):
            return None

        test_success = bool(SUCCESS_RE.search(test_resp))
        base_success = bool(SUCCESS_RE.search(baseline_resp))

        if test_success and not base_success:
            return (
                "Test %s (%s): injecting '%s'=%s produced a success response where "
                "baseline did not. URL: %s" % (tid, tname, param_name, repr(injected), url)
            )
        if test_success and base_success:
            if str(injected) in test_resp and str(injected) not in baseline_resp:
                return (
                    "Test %s (%s): injected value %s appeared in the success response "
                    "for param '%s'. Value may have been used server-side. URL: %s" % (
                        tid, tname, repr(injected), param_name, url
                    )
                )
        return None


# ==============================================================================
# RACE CONDITION TESTER
# ==============================================================================

class RaceConditionTester(object):
    """Fire N simultaneous HTTP requests to detect TOCTOU / concurrent checkout bugs."""

    def __init__(self, callbacks, helpers, log_fn):
        self._callbacks = callbacks
        self._helpers   = helpers
        self._log       = log_fn

    def fire(self, url, method, headers_dict, body, num_threads):
        """
        Fire num_threads requests simultaneously.
        Returns list of dicts: {thread, status, ms, success, body_excerpt}
        """
        results  = []
        lock     = threading.Lock()
        start_gun = threading.Event()

        def worker(thread_id):
            start_gun.wait()  # All threads hold here until released simultaneously
            t0 = time.time()
            try:
                http_service = self._callbacks.getHelpers().buildHttpService(
                    _host(url), _port(url), _is_https(url)
                )
                req_headers = ["%s %s HTTP/1.1" % (method, _path(url))]
                req_headers.append("Host: " + _host(url))
                for k, v in headers_dict.items():
                    req_headers.append("%s: %s" % (k, v))
                if body:
                    req_headers.append("Content-Length: %d" % len(body.encode("utf-8")))

                req_bytes = self._helpers.buildHttpMessage(
                    req_headers, self._helpers.stringToBytes(body or "")
                )
                rr = self._callbacks.makeHttpRequest(http_service, req_bytes)
                resp_bytes = rr.getResponse()
                elapsed_ms = int((time.time() - t0) * 1000)

                if resp_bytes:
                    resp_str = self._helpers.bytesToString(resp_bytes)
                    status   = _status(resp_str)
                    success  = bool(SUCCESS_RE.search(resp_str))
                    excerpt  = resp_str[resp_str.find("\r\n\r\n") + 4:].strip()[:120]
                else:
                    status  = 0
                    success = False
                    elapsed_ms = int((time.time() - t0) * 1000)
                    excerpt = "(no response)"

                with lock:
                    results.append({
                        "thread":  thread_id,
                        "status":  status,
                        "ms":      elapsed_ms,
                        "success": success,
                        "excerpt": excerpt,
                    })
            except Exception as e:
                elapsed_ms = int((time.time() - t0) * 1000)
                with lock:
                    results.append({
                        "thread":  thread_id,
                        "status":  -1,
                        "ms":      elapsed_ms,
                        "success": False,
                        "excerpt": "ERROR: " + str(e),
                    })

        threads = []
        for i in range(num_threads):
            t = threading.Thread(target=worker, args=(i + 1,))
            t.daemon = True
            threads.append(t)

        # Pre-start all threads so they're truly ready
        for t in threads:
            t.start()

        # Release the starting gun -- all threads fire simultaneously
        start_gun.set()

        # Collect results
        for t in threads:
            t.join(timeout=30)

        results.sort(key=lambda r: r["thread"])
        return results


# ==============================================================================
# RACE CONDITION UI PANEL
# ==============================================================================

class RaceConditionTab(object):
    """Race condition test panel -- embedded as an inner tab in PriceHawk."""

    COLS = ["Thread", "Status", "Time(ms)", "Success?", "Body Excerpt"]

    def __init__(self, callbacks, helpers, scanner):
        self._callbacks = callbacks
        self._helpers   = helpers
        self._scanner   = scanner
        self._tester    = RaceConditionTester(callbacks, helpers, scanner.log)
        self._panel     = self._build_ui()

    def get_panel(self):
        return self._panel

    def _build_ui(self):
        outer = JPanel(BorderLayout())
        outer.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        # Title
        title = JLabel("Race Condition Tester -- Concurrent Checkout Attack")
        title.setFont(Font("SansSerif", Font.BOLD, 14))
        sub = JLabel("Fires N requests simultaneously to detect TOCTOU / concurrent checkout bugs")
        sub.setFont(Font("SansSerif", Font.ITALIC, 11))
        sub.setForeground(Color(100, 100, 100))
        title_box = JPanel()
        title_box.setLayout(BoxLayout(title_box, BoxLayout.Y_AXIS))
        title_box.add(title)
        title_box.add(sub)
        title_box.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0))

        # Left: inputs
        left = JPanel(BorderLayout(0, 6))

        self._race_url = JTextField("https://")
        self._race_url.setFont(Font("Monospaced", Font.PLAIN, 12))
        url_panel = JPanel(BorderLayout(4, 0))
        url_panel.add(JLabel("URL:"), BorderLayout.WEST)
        url_panel.add(self._race_url, BorderLayout.CENTER)

        self._race_method = JComboBox(["POST", "GET", "PUT", "PATCH"])
        method_row = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        method_row.add(JLabel("Method:"))
        method_row.add(self._race_method)

        self._race_threads = JSpinner(SpinnerNumberModel(20, 2, 50, 1))
        thread_row = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        thread_row.add(JLabel("Threads (2-50):"))
        thread_row.add(self._race_threads)

        options_row = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0))
        options_row.add(method_row)
        options_row.add(thread_row)

        self._race_headers_area = JTextArea(4, 40)
        self._race_headers_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._race_headers_area.setText(
            "Content-Type: application/json\nAuthorization: Bearer <token>"
        )
        headers_scroll = JScrollPane(self._race_headers_area)
        headers_scroll.setBorder(BorderFactory.createTitledBorder("Headers"))

        self._race_body_area = JTextArea(12, 40)
        self._race_body_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._race_body_area.setText(
            '{\n  "ticket_id": 1,\n  "quantity": 1,\n  "coupon": "SAVE50"\n}'
        )
        body_scroll = JScrollPane(self._race_body_area)
        body_scroll.setBorder(BorderFactory.createTitledBorder("Request Body (same body sent to all threads)"))

        fire_btn = JButton("Fire Race Condition Test")
        fire_btn.setFont(Font("SansSerif", Font.BOLD, 12))
        fire_btn.setBackground(Color(183, 28, 28))
        fire_btn.setForeground(Color.WHITE)
        fire_btn.addActionListener(RaceFireAction(self))

        clear_btn = JButton("Clear")
        clear_btn.addActionListener(RaceClearAction(self))

        btn_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        btn_row.add(fire_btn)
        btn_row.add(clear_btn)

        self._race_status = JLabel("Ready. Configure the checkout request and click Fire.")
        self._race_status.setFont(Font("SansSerif", Font.ITALIC, 11))
        self._race_status.setForeground(Color(80, 80, 80))

        top_config = JPanel()
        top_config.setLayout(BoxLayout(top_config, BoxLayout.Y_AXIS))
        top_config.add(url_panel)
        top_config.add(Box.createVerticalStrut(4))
        top_config.add(options_row)

        left_inner = JPanel(BorderLayout(0, 6))
        left_inner.add(top_config, BorderLayout.NORTH)
        left_inner.add(headers_scroll, BorderLayout.CENTER)
        left_inner.add(body_scroll, BorderLayout.SOUTH)

        left_wrapper = JPanel(BorderLayout(0, 4))
        left_wrapper.add(left_inner, BorderLayout.CENTER)
        left_wrapper.add(btn_row, BorderLayout.SOUTH)

        # Right: results table
        self._race_model = DefaultTableModel(Vector(self.COLS), 0)
        self._race_table = JTable(self._race_model)
        self._race_table.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._race_table.setRowHeight(22)
        self._race_table.getColumnModel().getColumn(0).setPreferredWidth(60)
        self._race_table.getColumnModel().getColumn(1).setPreferredWidth(60)
        self._race_table.getColumnModel().getColumn(2).setPreferredWidth(70)
        self._race_table.getColumnModel().getColumn(3).setPreferredWidth(70)
        self._race_table.getColumnModel().getColumn(4).setPreferredWidth(400)
        self._race_table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN)
        table_scroll = JScrollPane(self._race_table)
        table_scroll.setBorder(BorderFactory.createTitledBorder("Results"))

        self._race_summary = JTextArea(5, 40)
        self._race_summary.setEditable(False)
        self._race_summary.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._race_summary.setLineWrap(True)
        self._race_summary.setWrapStyleWord(True)
        summary_scroll = JScrollPane(self._race_summary)
        summary_scroll.setBorder(BorderFactory.createTitledBorder("Analysis"))

        right_split = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        right_split.setTopComponent(table_scroll)
        right_split.setBottomComponent(summary_scroll)
        right_split.setDividerLocation(280)
        right_split.setResizeWeight(0.75)

        main_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        main_split.setLeftComponent(left_wrapper)
        main_split.setRightComponent(right_split)
        main_split.setDividerLocation(420)
        main_split.setResizeWeight(0.38)

        outer.add(title_box, BorderLayout.NORTH)
        outer.add(main_split, BorderLayout.CENTER)
        outer.add(self._race_status, BorderLayout.SOUTH)
        return outer

    def set_status(self, msg, color=None):
        def _upd():
            self._race_status.setText(msg)
            self._race_status.setForeground(color or Color(80, 80, 80))
        SwingUtilities.invokeLater(_upd)

    def add_result(self, r):
        def _upd():
            row = Vector()
            row.add(str(r["thread"]))
            row.add(str(r["status"]))
            row.add(str(r["ms"]))
            row.add("YES" if r["success"] else "no")
            row.add(r["excerpt"].encode("ascii", "replace"))
            self._race_model.addRow(row)
        SwingUtilities.invokeLater(_upd)

    def set_summary(self, results):
        total   = len(results)
        success = sum(1 for r in results if r["success"])
        errors  = sum(1 for r in results if r["status"] < 0)
        avg_ms  = int(sum(r["ms"] for r in results) / total) if total else 0
        winner  = min((r for r in results if r["success"]), key=lambda r: r["ms"], default=None)

        verdict = "UNLIKELY"
        if success > 1:
            verdict = "LIKELY RACE CONDITION"
        elif success == 1:
            verdict = "SINGLE SUCCESS (normal -- confirm with manual analysis)"

        lines = [
            "Total threads: %d" % total,
            "Succeeded (success indicator found): %d" % success,
            "Errors: %d" % errors,
            "Avg response time: %d ms" % avg_ms,
        ]
        if winner:
            lines.append("Fastest success: Thread %d (%d ms)" % (winner["thread"], winner["ms"]))
        lines.append("")
        lines.append("Race condition verdict: %s" % verdict)
        if success > 1:
            lines.append("")
            lines.append(
                "Multiple threads returned success indicators simultaneously. "
                "This may indicate a time-of-check-time-of-use (TOCTOU) vulnerability. "
                "Verify manually: did multiple checkouts complete with the same coupon, "
                "seat, or inventory item? If yes, report as a race condition / business logic flaw."
            )

        def _upd():
            self._race_summary.setText("\n".join(lines))
            self._race_summary.setCaretPosition(0)
        SwingUtilities.invokeLater(_upd)

    def clear_results(self):
        while self._race_model.getRowCount() > 0:
            self._race_model.removeRow(0)
        self._race_summary.setText("")


# ==============================================================================
# MAIN SCANNER UI TAB
# ==============================================================================

class PriceHawkTab(ITab):
    """Main UI tab -- Scanner, Race Condition, and How to Use sub-tabs."""

    COLS = ["Severity", "Test ID", "Parameter", "Injected Value", "Detail"]

    def __init__(self, callbacks, helpers, scanner):
        self._callbacks = callbacks
        self._helpers   = helpers
        self._scanner   = scanner
        self._race_tab  = RaceConditionTab(callbacks, helpers, scanner)
        self._panel     = self._build_ui()

    def getTabCaption(self):
        return "PriceHawk"

    def getUiComponent(self):
        return self._panel

    def _build_ui(self):
        outer = JPanel(BorderLayout())
        outer.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        # Header
        title = JLabel("PriceHawk v2.0  --  Price Manipulation Scanner")
        title.setFont(Font("SansSerif", Font.BOLD, 15))
        subtitle = JLabel("Alderson OSINT Group LLC  |  CAGE 14AE3  |  Race Conditions, GraphQL, JWT, Mass Assignment")
        subtitle.setFont(Font("SansSerif", Font.PLAIN, 11))
        subtitle.setForeground(Color(100, 100, 100))
        hbox = JPanel()
        hbox.setLayout(BoxLayout(hbox, BoxLayout.Y_AXIS))
        hbox.add(title)
        hbox.add(subtitle)
        hbox.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0))
        outer.add(hbox, BorderLayout.NORTH)

        # Left panel: URL, headers, body
        self._method_box = JComboBox(["POST", "GET", "PUT", "PATCH"])
        self._method_box.setPreferredSize(Dimension(80, 28))
        self._url_field = JTextField("https://")
        self._url_field.setFont(Font("Monospaced", Font.PLAIN, 12))

        url_row = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0))
        url_row.add(JLabel("URL: "))
        url_row.add(self._url_field)

        method_row = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0))
        method_row.add(JLabel("Method: "))
        method_row.add(self._method_box)

        top_input = JPanel()
        top_input.setLayout(BoxLayout(top_input, BoxLayout.Y_AXIS))
        top_input.add(JLabel("Target URL"))
        top_input.add(self._url_field)
        top_input.add(Box.createVerticalStrut(4))
        top_input.add(method_row)
        top_input.add(Box.createVerticalStrut(4))

        self._headers_area = JTextArea(4, 40)
        self._headers_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._headers_area.setText("Content-Type: application/json\nAuthorization: Bearer ")
        headers_scroll = JScrollPane(self._headers_area)
        headers_scroll.setBorder(BorderFactory.createTitledBorder("Headers (one per line)"))

        self._body_area = JTextArea(14, 40)
        self._body_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._body_area.setText('{\n  "price": 29.99,\n  "quantity": 1,\n  "currency": "USD"\n}')
        body_scroll = JScrollPane(self._body_area)
        body_scroll.setBorder(BorderFactory.createTitledBorder("Request Body"))

        # Optional AI key
        ai_row = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        ai_row.add(JLabel("AI API key (optional):"))
        self._api_key_field = JPasswordField(20)
        self._api_key_field.setFont(Font("Monospaced", Font.PLAIN, 11))
        ai_row.add(self._api_key_field)
        self._ai_check = JCheckBox("AI analysis")
        ai_row.add(self._ai_check)

        self._scan_btn = JButton("Scan for Price Manipulation")
        self._scan_btn.setFont(Font("SansSerif", Font.BOLD, 12))
        self._scan_btn.setBackground(Color(33, 33, 33))
        self._scan_btn.setForeground(Color.WHITE)
        self._scan_btn.addActionListener(ScanButtonAction(self))

        self._clear_btn = JButton("Clear Results")
        self._clear_btn.addActionListener(ClearAction(self))

        btn_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        btn_row.add(self._scan_btn)
        btn_row.add(self._clear_btn)

        self._status = JLabel("Ready.")
        self._status.setFont(Font("SansSerif", Font.ITALIC, 11))
        self._status.setForeground(Color(80, 80, 80))

        left_inner = JPanel(BorderLayout(0, 6))
        left_inner.add(top_input, BorderLayout.NORTH)
        left_inner.add(headers_scroll, BorderLayout.CENTER)

        body_section = JPanel(BorderLayout(0, 4))
        body_section.add(body_scroll, BorderLayout.CENTER)
        ai_and_btn = JPanel()
        ai_and_btn.setLayout(BoxLayout(ai_and_btn, BoxLayout.Y_AXIS))
        ai_and_btn.add(ai_row)
        ai_and_btn.add(btn_row)
        body_section.add(ai_and_btn, BorderLayout.SOUTH)

        left_inner.add(body_section, BorderLayout.SOUTH)

        left_wrapper = JPanel(BorderLayout(0, 4))
        left_wrapper.add(left_inner, BorderLayout.CENTER)
        left_wrapper.add(self._status, BorderLayout.SOUTH)

        # Right: findings table + detail
        self._table_model = DefaultTableModel(Vector(self.COLS), 0)
        self._table = JTable(self._table_model)
        self._table.setFont(Font("SansSerif", Font.PLAIN, 12))
        self._table.setRowHeight(22)
        self._table.getColumnModel().getColumn(0).setPreferredWidth(70)
        self._table.getColumnModel().getColumn(1).setPreferredWidth(80)
        self._table.getColumnModel().getColumn(2).setPreferredWidth(110)
        self._table.getColumnModel().getColumn(3).setPreferredWidth(100)
        self._table.getColumnModel().getColumn(4).setPreferredWidth(400)
        self._table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN)
        table_scroll = JScrollPane(self._table)
        table_scroll.setBorder(BorderFactory.createTitledBorder("Findings"))

        self._detail_area = JTextArea(6, 40)
        self._detail_area.setEditable(False)
        self._detail_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._detail_area.setLineWrap(True)
        self._detail_area.setWrapStyleWord(True)
        detail_scroll = JScrollPane(self._detail_area)
        detail_scroll.setBorder(BorderFactory.createTitledBorder("Detail"))

        self._table.getSelectionModel().addListSelectionListener(
            TableSelectListener(self)
        )

        right_split = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        right_split.setTopComponent(table_scroll)
        right_split.setBottomComponent(detail_scroll)
        right_split.setDividerLocation(300)
        right_split.setResizeWeight(0.7)

        scanner_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        scanner_split.setDividerLocation(420)
        scanner_split.setResizeWeight(0.38)
        scanner_split.setLeftComponent(left_wrapper)
        scanner_split.setRightComponent(right_split)

        # Outer tabs: Scanner, Race Condition, How to Use
        tabs = JTabbedPane()
        tabs.addTab("Scanner", scanner_split)
        tabs.addTab("Race Condition", self._race_tab.get_panel())
        tabs.addTab("How to Use", self._build_help())

        outer.add(tabs, BorderLayout.CENTER)
        return outer

    def _build_help(self):
        HELP = """PRICEHAWK v2.0 -- HOW TO USE
==============================
Alderson OSINT Group LLC | CAGE 14AE3

WHAT IT DOES
------------
PriceHawk detects price manipulation vulnerabilities. It tests:

  STANDARD TESTS
  - Negative prices/amounts (price=-1)
  - Zero price free checkout bypass
  - Integer overflow on quantity fields
  - Type confusion (null, false, "free")
  - Currency swap attacks (USD->JPY = ~99% discount)
  - Coupon/discount abuse (negative or overflow discount)
  - Negative quantity manipulation

  GRAPHQL SUPPORT (v2.0)
  - Auto-detects GraphQL mutation bodies
  - Extracts price variables from the "variables" field
  - Applies all standard mutation tests to GraphQL variables

  JWT CLAIM TAMPERING (v2.0)
  - Detects JWT tokens in Authorization header and body
  - Decodes payload and identifies price-related claims
  - Resubmits with tampered values and INVALID signature
  - Flags if server accepts the tampered token (no sig validation)

  MASS ASSIGNMENT (v2.0)
  - Injects admin-like override fields: total_override, admin_price,
    is_free, bypass_payment, price_override, etc.
  - Flags if server accepts these without rejecting them

  PLATFORM FINGERPRINTING (v2.0)
  - Detects Stripe, Shopify, Ticketbud, PayPal, Braintree, etc.
  - Informs which platform-specific tests apply

  AI RESPONSE ANALYSIS (v2.0, optional)
  - Enter an AI API key in the Scanner tab
  - AI model analyzes ambiguous responses to identify subtle findings


SCANNER TAB WORKFLOW
--------------------
1. Browse to the target in Burp's built-in browser
2. Complete checkout as a real user (add to cart, enter details)
3. In Proxy -> HTTP History, find the POST /api/orders or /checkout request
4. Right-click -> "PriceHawk: Scan Request"
   -- OR --
   Copy URL and body into the Scanner tab and click Scan.

RACE CONDITION TAB WORKFLOW
---------------------------
The race condition attack exploits timing windows in checkout logic.
If a server checks "is this coupon used?" BEFORE marking it used,
sending many requests simultaneously can all pass the check.

1. Find the checkout/coupon-redemption endpoint
2. Paste it into the Race Condition tab
3. Set threads to 20-50
4. Click "Fire Race Condition Test"
5. If multiple threads return success indicators, the endpoint
   is vulnerable to concurrent exploitation

Example: Ticketbud ticket reservation, airline seat booking,
concert ticket purchase, coupon-code redemption endpoints.

WHEN TO USE EACH TEST
---------------------
Standard tests     -> Any JSON/form checkout endpoint
GraphQL tests      -> Modern SPA apps (look for 'query' in body)
JWT tamper         -> Any API using JWT Authorization: Bearer
Mass assignment    -> REST APIs accepting arbitrary JSON fields
Race condition     -> Coupon redemption, seat reservation, one-time offers

READING RESULTS
---------------
  Critical  -- JWT accepted without signature validation, or zero price bypass
  High      -- Negative value or overflow accepted
  Medium    -- Type confusion or unexpected value not rejected
  Confirmed -- Direct success indicator in response
  Tentative -- Server did not reject, manual verification needed

BCHECKS (PASSIVE SCANNING)
--------------------------
Load the .bcheck files from the bchecks/ folder:
  Extensions -> BChecks -> Import

These run automatically as you browse.

REPORT OUTPUT (CLI)
-------------------
  python price_hawk.py <url> --method POST --data '{...}'

Reports saved to: D:\\burp\\PriceHawk\\reports\\
"""
        area = JTextArea(HELP)
        area.setEditable(False)
        area.setFont(Font("Monospaced", Font.PLAIN, 12))
        area.setMargin(Insets(12, 16, 12, 16))
        area.setBackground(Color(250, 250, 250))
        scroll = JScrollPane(area)
        scroll.setBorder(BorderFactory.createEmptyBorder())
        return scroll

    def set_status(self, msg, color=None):
        def _upd():
            self._status.setText(msg)
            self._status.setForeground(color or Color(80, 80, 80))
        SwingUtilities.invokeLater(_upd)

    def add_finding(self, severity, test_id, param, injected, detail):
        def _upd():
            row = Vector()
            row.add(severity)
            row.add(test_id)
            row.add(param)
            row.add(str(injected))
            row.add(detail)
            self._table_model.addRow(row)
            idx = self._table_model.getRowCount() - 1
            self._table.setRowSelectionInterval(idx, idx)
        SwingUtilities.invokeLater(_upd)

    def clear_results(self):
        while self._table_model.getRowCount() > 0:
            self._table_model.removeRow(0)
        self._detail_area.setText("")

    def show_detail(self, row):
        if row < 0 or row >= self._table_model.getRowCount():
            return
        self._detail_area.setText(str(self._table_model.getValueAt(row, 4)))
        self._detail_area.setCaretPosition(0)


# ==============================================================================
# ACTION LISTENERS
# ==============================================================================

class TableSelectListener(ListSelectionListener):
    def __init__(self, tab): self._tab = tab
    def valueChanged(self, e):
        if not e.getValueIsAdjusting():
            self._tab.show_detail(self._tab._table.getSelectedRow())


class ClearAction(ActionListener):
    def __init__(self, tab): self._tab = tab
    def actionPerformed(self, e): self._tab.clear_results()


class ScanButtonAction(ActionListener):
    def __init__(self, tab): self._tab = tab
    def actionPerformed(self, e):
        t = threading.Thread(target=self._run)
        t.daemon = True
        t.start()

    def _run(self):
        tab    = self._tab
        url    = tab._url_field.getText().strip()
        method = str(tab._method_box.getSelectedItem())
        body   = tab._body_area.getText().strip()
        raw_hdr = tab._headers_area.getText().strip()
        use_ai  = tab._ai_check.isSelected()
        api_key = str(tab._api_key_field.getText()).strip() if use_ai else ""

        if not url or url == "https://":
            tab.set_status("Enter a target URL first.", Color(211, 47, 47))
            return

        tab.set_status("Scanning...", Color(33, 33, 33))
        tab.clear_results()

        headers_dict = {}
        for line in raw_hdr.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers_dict[k.strip()] = v.strip()

        ct = headers_dict.get("Content-Type", "application/json")
        is_json = "json" in ct or body.strip().startswith("{")
        is_form = "urlencoded" in ct
        is_gql  = _is_graphql(body, ct)

        if is_gql:
            params = _find_graphql_price_vars(body)
        elif is_json:
            params = _find_json_params(body)
        elif is_form:
            params = _find_form_params(body)
        else:
            params = _find_json_params(body) or _find_form_params(body)

        # Platform detection (from URL alone at this stage)
        platforms = _detect_platforms(url, list(headers_dict.items()), "")
        if platforms:
            tab.set_status("Platform(s) detected: %s -- scanning..." % ", ".join(platforms), Color(33, 33, 33))

        if not params:
            # Still try mass assign and JWT even if no params found
            tab.set_status("No price params detected -- trying mass assign / JWT...", Color(245, 124, 0))

        found = [0]

        def send(mutated_body, extra_headers=None):
            req_headers = ["%s %s HTTP/1.1" % (method, _path(url))]
            req_headers.append("Host: " + _host(url))
            hdrs = dict(headers_dict)
            if extra_headers:
                hdrs.update(extra_headers)
            for k, v in hdrs.items():
                req_headers.append("%s: %s" % (k, v))
            if mutated_body:
                req_headers.append("Content-Length: %d" % len(mutated_body.encode("utf-8")))
            http_service = tab._callbacks.getHelpers().buildHttpService(
                _host(url), _port(url), _is_https(url)
            )
            req_bytes = tab._callbacks.getHelpers().buildHttpMessage(
                req_headers, tab._callbacks.getHelpers().stringToBytes(mutated_body or "")
            )
            rr = tab._callbacks.makeHttpRequest(http_service, req_bytes)
            resp = rr.getResponse()
            return tab._callbacks.getHelpers().bytesToString(resp) if resp else ""

        try:
            baseline_resp = send(body)
        except Exception as ex:
            tab.set_status("Baseline request failed: " + str(ex), Color(211, 47, 47))
            return

        bt = "graphql" if is_gql else ("json" if is_json else "form")

        for name, value, path, conf in params:
            is_currency = bool(re.search(r'(currency|curr|iso)', name, re.IGNORECASE))
            is_discount = bool(re.search(r'(discount|coupon|promo|rebate)', name, re.IGNORECASE))
            is_qty      = bool(re.search(r'(qty|quantity|count|units)', name, re.IGNORECASE))

            tests = list(TEST_CASES)
            if is_discount: tests += COUPON_TESTS
            if is_qty:      tests += QTY_TESTS

            for tid, tname, severity, new_val, category in tests:
                try:
                    if bt == "graphql":
                        mutated = _set_graphql_var(body, path, new_val)
                    elif bt == "json":
                        mutated = _set_json_value(body, path, new_val)
                    else:
                        mutated = _set_form_value(body, name, new_val)

                    if mutated == body:
                        continue

                    test_resp = send(mutated)

                    # Optional AI analysis for ambiguous cases
                    detail = tab._scanner._analyze(
                        tid, tname, severity, name, new_val, baseline_resp, test_resp,
                        _status(test_resp), url
                    )

                    if not detail and use_ai and api_key:
                        ai_result = _ai_analyze(name, new_val, baseline_resp, test_resp, api_key)
                        if ai_result and ai_result.get("success"):
                            detail = (
                                "[AI] %s (%s confidence): %s -- param '%s'=%s" % (
                                    ai_result.get("reason", "AI flagged this"),
                                    ai_result.get("confidence", "?"),
                                    tname, name, repr(new_val)
                                )
                            )
                            severity = "High"

                    if detail:
                        found[0] += 1
                        tab.add_finding(severity, tid, name, new_val, detail)
                except Exception:
                    pass

            if is_currency and isinstance(value, (str, unicode)):
                for code, desc in CURRENCY_SWAPS:
                    try:
                        if bt == "graphql":
                            mutated = _set_graphql_var(body, path, code)
                        elif bt == "json":
                            mutated = _set_json_value(body, path, code)
                        else:
                            mutated = _set_form_value(body, name, code)
                        if mutated == body: continue
                        test_resp = send(mutated)
                        if _status(test_resp) == 200 and SUCCESS_RE.search(test_resp):
                            found[0] += 1
                            tab.add_finding("High", "CUR-%s" % code, name, code,
                                "Currency swapped to %s (%s) -- server returned success." % (code, desc))
                    except Exception:
                        pass

        # JWT tamper test (UI tab mode)
        hdr_list = ["%s: %s" % (k, v) for k, v in headers_dict.items()]
        jwts = _find_jwts(hdr_list, body)
        for location, token in jwts:
            payload = _decode_jwt_payload(token)
            if not payload: continue
            for claim_key, claim_val in payload.items():
                if _param_confidence(claim_key) < 0.5: continue
                for inject_val in [0, -1]:
                    tampered = _tamper_jwt(token, claim_key, inject_val)
                    if not tampered: continue
                    try:
                        if location == "Authorization":
                            test_resp = send(body, {"Authorization": "Bearer " + tampered})
                        else:
                            test_resp = send(body.replace(token, tampered))
                        st = _status(test_resp)
                        if st not in (401, 403) and not REJECT_RE.search(test_resp):
                            found[0] += 1
                            tab.add_finding(
                                "Critical", "JWT-CLAIM",
                                "JWT.%s" % claim_key, inject_val,
                                "JWT claim '%s' tampered to %s with INVALID signature -- server returned %d (not 401/403). JWT signature may not be validated." % (
                                    claim_key, repr(inject_val), st
                                )
                            )
                            break
                    except Exception:
                        pass

        # Mass assignment test (UI tab mode)
        if is_json or is_gql:
            try:
                data = json.loads(body)
                probe = dict(data)
                for field in MASS_ASSIGN_PROBES:
                    probe[field] = 0
                probed_body = json.dumps(probe)
                test_resp = send(probed_body)
                st = _status(test_resp)
                if st not in (400, 422) and st == 200 and not REJECT_RE.search(test_resp):
                    found[0] += 1
                    tab.add_finding(
                        "High", "MASS-ASSIGN", "multiple", 0,
                        "Mass assignment probe: injected admin price override fields. Server returned 200 without rejecting extra fields. Manually verify order total in response."
                    )
            except Exception:
                pass

        color = Color(211, 47, 47) if found[0] > 0 else Color(56, 142, 60)
        tab.set_status("Done -- %d finding(s)%s" % (
            found[0],
            (" | Platform: " + ", ".join(platforms)) if platforms else ""
        ), color)


class RaceFireAction(ActionListener):
    def __init__(self, tab): self._tab = tab
    def actionPerformed(self, e):
        t = threading.Thread(target=self._run)
        t.daemon = True
        t.start()

    def _run(self):
        tab = self._tab
        url    = tab._race_url.getText().strip()
        method = str(tab._race_method.getSelectedItem())
        body   = tab._race_body_area.getText().strip()
        raw_hdr = tab._race_headers_area.getText().strip()
        num_threads = int(tab._race_threads.getValue())

        if not url or url == "https://":
            tab.set_status("Enter target URL first.", Color(211, 47, 47))
            return

        headers_dict = {}
        for line in raw_hdr.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers_dict[k.strip()] = v.strip()

        tab.clear_results()
        tab.set_status("Firing %d threads simultaneously..." % num_threads, Color(33, 33, 33))

        results = tab._tester.fire(url, method, headers_dict, body, num_threads)

        for r in results:
            tab.add_result(r)

        tab.set_summary(results)

        success_count = sum(1 for r in results if r["success"])
        color = Color(211, 47, 47) if success_count > 1 else Color(56, 142, 60)
        tab.set_status(
            "Done -- %d/%d threads returned success indicator" % (success_count, num_threads),
            color
        )


class RaceClearAction(ActionListener):
    def __init__(self, tab): self._tab = tab
    def actionPerformed(self, e): self._tab.clear_results()


class ScanMenuAction(ActionListener):
    def __init__(self, extender, messages):
        self._extender = extender
        self._messages = messages

    def actionPerformed(self, event):
        t = threading.Thread(target=self._run)
        t.daemon = True
        t.start()

    def _run(self):
        for msg in self._messages:
            try:
                issues = self._extender._scanner.scan(msg)
                for issue in issues:
                    self._extender._callbacks.addScanIssue(issue)
            except Exception as e:
                self._extender._scanner.log("Menu scan error: " + str(e))


# ==============================================================================
# MAIN EXTENSION ENTRY POINT
# ==============================================================================

class BurpExtender(IBurpExtender, IContextMenuFactory, IScannerCheck, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers   = callbacks.getHelpers()
        self._stdout    = PrintWriter(callbacks.getStdout(), True)

        callbacks.setExtensionName("PriceHawk v2.0 - Price Manipulation Scanner")
        callbacks.registerContextMenuFactory(self)
        callbacks.registerScannerCheck(self)

        self._scanner = PriceHawkScanner(callbacks, self._helpers, self._stdout)
        self._tab     = PriceHawkTab(callbacks, self._helpers, self._scanner)
        callbacks.addSuiteTab(self)

        self._stdout.println("=" * 62)
        self._stdout.println("PriceHawk v2.0 loaded -- Alderson OSINT Group LLC")
        self._stdout.println("New: Race Condition, GraphQL, JWT Tamper, Mass Assignment")
        self._stdout.println("UI tab: click PriceHawk in the Burp top menu bar")
        self._stdout.println("Right-click any request -> PriceHawk: Scan Request")
        self._stdout.println("=" * 62)

    # ITab -- delegate to PriceHawkTab
    def getTabCaption(self):
        return self._tab.getTabCaption()

    def getUiComponent(self):
        return self._tab.getUiComponent()

    # IContextMenuFactory
    def createMenuItems(self, invocation):
        menu_list = ArrayList()
        selected  = invocation.getSelectedMessages()
        if selected and len(selected) > 0:
            item = JMenuItem("PriceHawk: Scan Request")
            item.addActionListener(ScanMenuAction(self, selected))
            menu_list.add(item)
        return menu_list

    # IScannerCheck -- passive (BChecks handle passive scanning)
    def doPassiveScan(self, base_rr):
        return ArrayList()

    # IScannerCheck -- active
    def doActiveScan(self, base_rr, insertion_point):
        point_name = insertion_point.getInsertionPointName()
        if _param_confidence(point_name) < 0.5:
            return ArrayList()

        results = ArrayList()
        try:
            request_info = self._helpers.analyzeRequest(base_rr)
            body_offset  = request_info.getBodyOffset()
            body         = self._helpers.bytesToString(base_rr.getRequest()[body_offset:])
            headers      = list(request_info.getHeaders())
            ct           = _get_content_type(headers)
            url          = str(request_info.getUrl())

            for tid, tname, severity, new_val, category in TEST_CASES:
                try:
                    test_payload = self._helpers.stringToBytes(json.dumps(new_val))
                    test_req     = insertion_point.buildRequest(test_payload)
                    test_rr      = self._callbacks.makeHttpRequest(base_rr.getHttpService(), test_req)
                    test_resp_bytes = test_rr.getResponse()
                    if not test_resp_bytes:
                        continue
                    test_resp    = self._helpers.bytesToString(test_resp_bytes)
                    baseline_resp = self._helpers.bytesToString(base_rr.getResponse() or b"")
                    test_status  = self._helpers.analyzeResponse(test_resp_bytes).getStatusCode()

                    detail = self._scanner._analyze(
                        tid, tname, severity, point_name, new_val,
                        baseline_resp, test_resp, test_status, url
                    )
                    if detail:
                        results.add(PriceHawkIssue(
                            http_service=base_rr.getHttpService(),
                            url=request_info.getUrl(),
                            http_messages=[base_rr, test_rr],
                            name="PriceHawk: %s [%s]" % (tname, point_name),
                            detail=detail,
                            severity=severity,
                            confidence="Tentative",
                        ))
                except Exception:
                    pass
        except Exception as e:
            self._scanner.log("Active scan error: " + str(e))

        return results

    def consolidateDuplicateIssues(self, existing, new_issue):
        return -1
