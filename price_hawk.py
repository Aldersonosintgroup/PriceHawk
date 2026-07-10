#!/usr/bin/env python3
"""
PriceHawk v2.0 -- Universal Price Manipulation Scanner
Alderson OSINT Group LLC | CAGE 14AE3

Usage:
    # Standard scan (JSON body)
    python price_hawk.py https://target.com/api/checkout \\
        --method POST \\
        --data '{"ticket_id":1,"price":29.99,"currency":"USD"}' \\
        --header "Authorization: Bearer <token>" \\
        --proxy http://127.0.0.1:8080

    # Race condition attack (20 simultaneous threads)
    python price_hawk.py https://target.com/api/checkout \\
        --method POST \\
        --data '{"coupon":"SAVE50","quantity":1}' \\
        --race 20

    # JWT claim tampering
    python price_hawk.py https://target.com/api/orders \\
        --method POST \\
        --data '{"items":[...]}' \\
        --header "Authorization: Bearer eyJ..." \\
        --jwt

    # Mass assignment probing
    python price_hawk.py https://target.com/api/checkout \\
        --method POST \\
        --data '{"price":99.99}' \\
        --mass-assign

    # Full elite scan (everything at once)
    python price_hawk.py https://target.com/api/checkout \\
        --method POST --data '{"price":99.99,"currency":"USD"}' \\
        --race 20 --jwt --mass-assign \\
        --ai-key sk-ant-... \\
        --format all
"""

import argparse
import json
import sys
import time
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.insert(0, str(Path(__file__).parent))

from core.detect import fingerprint
from core.tests import generate_tests
from core.analyzer import analyze, Finding
from core.reporter import generate_html, generate_markdown, generate_json
from core.race import fire as race_fire, analyze as race_analyze
from core.jwt_tamper import test_tamper as jwt_test
from core.mass_assign import test_mass_assign
from core.platform_detect import detect as platform_detect, platform_label
from core.ai_analyst import analyze as ai_analyze

BANNER = r"""
 ____       _          _   _               _
|  _ \ _ __(_) ___ ___| | | | __ ___      | | __
| |_) | '__| |/ __/ _ \ |_| |/ _` \ \ /\ / |/ /
|  __/| |  | | (_|  __/  _  | (_| |\ V  V /   <
|_|   |_|  |_|\___\___|_| |_|\__,_| \_/\_/|_|\_\

v2.0 | Race Conditions | GraphQL | JWT Tamper | Mass Assignment
Alderson OSINT Group LLC | CAGE 14AE3
"""

SEV_COLOR = {
    "critical": "\033[91m",
    "high":     "\033[93m",
    "medium":   "\033[94m",
    "low":      "\033[92m",
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def _sev(severity):
    return SEV_COLOR.get(severity.lower(), "") + "[%s]" % severity.upper() + RESET


def parse_headers(header_list):
    headers = {}
    for h in (header_list or []):
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def parse_cookies(cookie_list):
    cookies = {}
    for c in (cookie_list or []):
        if "=" in c:
            k, v = c.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def build_session(proxy, verify_ssl):
    s = requests.Session()
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    s.verify = verify_ssl
    return s


def rebuild_url(base_url, qs_overrides):
    import urllib.parse
    parsed = urllib.parse.urlparse(base_url)
    existing = dict(urllib.parse.parse_qsl(parsed.query))
    existing.update(qs_overrides)
    new_query = urllib.parse.urlencode(existing)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


# ==============================================================================
# STANDARD SCAN
# ==============================================================================

def run_standard_scan(args, session, headers, cookies, all_findings):
    print("\n%s[ STANDARD SCAN ]%s" % (BOLD, RESET))

    ct = headers.get("Content-Type", "")
    params = fingerprint(
        url=args.url,
        method=args.method,
        headers=headers,
        body=args.data,
        cookies=cookies,
    )

    if not params:
        print("[!] No price parameters detected in this request.")
        return

    print("[+] Found %d price parameter(s):" % len(params))
    for p in params:
        print("    [%s] %s = %r  (confidence: %.0f%%)" % (
            p.location.value, p.name, p.value, p.confidence * 100
        ))

    all_tests = []
    for param in params:
        if param.confidence < args.min_confidence:
            continue
        tests = generate_tests(param, args.data, args.url, ct)
        all_tests.extend(tests)

    print("\n[*] %d test case(s) generated" % len(all_tests))

    if args.list_tests:
        for t in all_tests:
            print("  [%-8s] %-12s %s" % (t.severity.upper(), t.id, t.name))
        return

    print("[*] Running tests (delay: %dms)...\n" % args.delay)

    try:
        baseline_resp = session.request(
            method=args.method.upper(),
            url=args.url,
            data=args.data,
            headers=headers,
            cookies=cookies,
            timeout=15,
            allow_redirects=False,
        )
        baseline_text = baseline_resp.text
    except Exception as e:
        print("[!] Baseline request failed: %s" % e)
        return

    for test_case in all_tests:
        try:
            test_resp = session.request(
                method=args.method.upper(),
                url=test_case.mutated_params and rebuild_url(args.url, test_case.mutated_params) or args.url,
                data=test_case.mutated_body,
                headers={**headers, **(test_case.mutated_headers or {})},
                cookies=cookies,
                timeout=15,
                allow_redirects=False,
            )
            test_text = test_resp.text

            # Try regex analysis first
            finding = analyze(test_case, baseline_resp, test_resp)

            # AI fallback for ambiguous cases
            if not finding and args.ai_key:
                ai_result = ai_analyze(
                    test_case.param_name if hasattr(test_case, "param_name") else "param",
                    test_case.injected_value if hasattr(test_case, "injected_value") else None,
                    baseline_text,
                    test_text,
                    api_key=args.ai_key,
                )
                if ai_result and ai_result.get("success"):
                    print("  %s [AI] %s: %s" % (
                        _sev("high"), test_case.id, ai_result.get("reason", "AI flagged")
                    ))

            if finding:
                print("  %s [%s] %s: %s" % (
                    _sev(finding.severity), finding.confidence.upper(),
                    test_case.id, finding.title
                ))
                all_findings.append(finding)
            else:
                print("  [ OK ] %s: %s -- no issue detected" % (test_case.id, test_case.name))

            if args.delay > 0:
                time.sleep(args.delay / 1000.0)

        except Exception as e:
            print("  [ERR] %s: %s" % (test_case.id, e))


# ==============================================================================
# RACE CONDITION SCAN
# ==============================================================================

def run_race_scan(args, session, headers, all_findings):
    print("\n%s[ RACE CONDITION TEST -- %d threads ]%s" % (BOLD, args.race, RESET))
    print("[*] Firing %d simultaneous requests to detect TOCTOU bugs..." % args.race)

    results = race_fire(
        session=session,
        url=args.url,
        method=args.method,
        body=args.data or "",
        headers=headers,
        num_threads=args.race,
    )

    print("\n  Thread | Status | Time(ms) | Success | Body Excerpt")
    print("  " + "-" * 70)
    for r in results:
        flag = "<<< SUCCESS" if r["success"] else ""
        print("  %6d | %6d | %8d | %-7s | %s %s" % (
            r["thread"], r["status"], r["ms"],
            "YES" if r["success"] else "no",
            r["body_excerpt"][:60],
            flag,
        ))

    summary = race_analyze(results)
    print("\n  [VERDICT] %s" % summary["verdict"])
    print("  %s" % summary["detail"])
    print("  Succeeded: %d/%d | Errors: %d | Avg: %dms" % (
        summary["succeeded"], summary["total"], summary["errors"], summary["avg_ms"]
    ))

    if summary["verdict"] == "LIKELY_RACE_CONDITION":
        class _RaceFinding:
            severity   = "high"
            confidence = "tentative"
            title      = "Race Condition: %d/%d concurrent requests succeeded" % (
                summary["succeeded"], summary["total"]
            )
            detail     = summary["detail"]
            url        = args.url
            test_id    = "RACE-001"
        all_findings.append(_RaceFinding())


# ==============================================================================
# JWT TAMPER SCAN
# ==============================================================================

def run_jwt_scan(args, session, headers, cookies, all_findings):
    print("\n%s[ JWT CLAIM TAMPER TEST ]%s" % (BOLD, RESET))

    auth_header = headers.get("Authorization", "")
    findings = jwt_test(
        session=session,
        url=args.url,
        method=args.method,
        headers=headers,
        body=args.data or "",
        authorization_header=auth_header,
    )

    if not findings:
        print("[*] No price-related JWT claims found.")
        return

    for f in findings:
        status_str = ("ACCEPTED -- %s" % _sev("critical")) if f["accepted"] else "rejected (correct)"
        print("  JWT claim '%s' = %r -> %r : %s" % (
            f["claim_key"], f["original_value"], f["injected_value"], status_str
        ))
        print("    %s" % f["detail"])
        if f["accepted"]:
            class _JwtFinding:
                severity   = "critical"
                confidence = "tentative"
                title      = "JWT Claim Tamper: '%s' accepted without signature validation" % f["claim_key"]
                detail     = f["detail"]
                url        = args.url
                test_id    = "JWT-001"
            all_findings.append(_JwtFinding())


# ==============================================================================
# MASS ASSIGNMENT SCAN
# ==============================================================================

def run_mass_assign_scan(args, session, headers, all_findings):
    print("\n%s[ MASS ASSIGNMENT PROBE ]%s" % (BOLD, RESET))

    findings = test_mass_assign(
        session=session,
        url=args.url,
        method=args.method,
        headers=headers,
        body=args.data or "{}",
    )

    if not findings:
        print("[*] No mass assignment acceptance detected.")
        return

    for f in findings:
        status_str = _sev("high") if f["accepted"] else "rejected (correct)"
        print("  Field '%s' = %r : %s (status %d)" % (
            f["field"], f["value"], status_str, f["status"]
        ))
        print("    %s" % f["detail"])
        if f["accepted"]:
            class _MassFinding:
                severity   = "high"
                confidence = "tentative"
                title      = "Mass Assignment: server accepted override field '%s'" % f["field"]
                detail     = f["detail"]
                url        = args.url
                test_id    = "MASS-001"
            all_findings.append(_MassFinding())


# ==============================================================================
# MAIN
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="PriceHawk v2.0 -- Universal Price Manipulation Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("url", help="Target URL")
    parser.add_argument("--method", "-X", default="POST")
    parser.add_argument("--data", "-d", default=None, help="Request body (JSON or form-encoded)")
    parser.add_argument("--header", "-H", action="append", help="Header: 'Name: Value' (repeatable)")
    parser.add_argument("--cookie", "-b", action="append", help="Cookie: 'name=value' (repeatable)")
    parser.add_argument("--content-type", default=None)
    parser.add_argument("--proxy", default=None, help="Proxy: http://127.0.0.1:8080 for Burp")
    parser.add_argument("--verify-ssl", action="store_true", default=False)
    parser.add_argument("--output", "-o", default="D:/burp/PriceHawk/reports/report.html")
    parser.add_argument("--format", choices=["html", "markdown", "json", "all"], default="all")
    parser.add_argument("--delay", type=int, default=300, help="ms between standard test requests")
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--list-tests", action="store_true")
    # Elite features
    parser.add_argument("--race", type=int, default=0, metavar="THREADS",
                        help="Race condition test: fire N simultaneous requests (e.g. --race 20)")
    parser.add_argument("--jwt", action="store_true",
                        help="JWT claim tamper: test price claims in JWT with invalid signature")
    parser.add_argument("--mass-assign", action="store_true",
                        help="Mass assignment probe: inject admin price override fields")
    parser.add_argument("--ai-key", default=None, metavar="AI_API_KEY",
                        help="AI API key for AI-assisted response analysis")
    parser.add_argument("--skip-standard", action="store_true",
                        help="Skip standard parameter scan (use with --race/--jwt/--mass-assign)")

    args = parser.parse_args()

    print(BANNER)

    headers = parse_headers(args.header or [])
    cookies = parse_cookies(args.cookie or [])

    if args.content_type:
        headers["Content-Type"] = args.content_type
    elif args.data:
        if args.data.strip().startswith("{"):
            headers.setdefault("Content-Type", "application/json")
        else:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    session = build_session(args.proxy, args.verify_ssl)

    # Platform detection
    try:
        probe = session.get(args.url, timeout=10, allow_redirects=True)
        platforms = platform_detect(
            url=args.url,
            response_headers=dict(probe.headers),
            response_body=probe.text[:5000],
        )
        if platforms:
            print("[+] Platform detected: %s" % platform_label(platforms))
    except Exception:
        platforms = []

    all_findings = []

    # Run scans
    if not args.skip_standard:
        run_standard_scan(args, session, headers, cookies, all_findings)

    if args.race > 0:
        run_race_scan(args, session, headers, all_findings)

    if args.jwt:
        run_jwt_scan(args, session, headers, cookies, all_findings)

    if args.mass_assign:
        run_mass_assign_scan(args, session, headers, all_findings)

    # Report
    print("\n%s[ RESULTS ]%s  %d finding(s)" % (BOLD, RESET, len(all_findings)))

    if not all_findings:
        print("[+] No confirmed or tentative price manipulation vulnerabilities found.")
        return

    for f in all_findings:
        tid = getattr(f, "test_id", "")
        print("  %s [%s] %s%s" % (
            _sev(f.severity),
            f.confidence.upper(),
            ("[%s] " % tid) if tid else "",
            f.title,
        ))

    stem   = Path(args.output).stem
    parent = Path(args.output).parent
    parent.mkdir(parents=True, exist_ok=True)

    std_findings = [f for f in all_findings if isinstance(f, Finding)]

    if std_findings:
        if args.format in ("html", "all"):
            generate_html(std_findings, args.url, str(parent / (stem + ".html")))
            print("[+] HTML report: %s" % str(parent / (stem + ".html")))
        if args.format in ("markdown", "all"):
            generate_markdown(std_findings, args.url, str(parent / (stem + ".md")))
            print("[+] Markdown report: %s" % str(parent / (stem + ".md")))
        if args.format in ("json", "all"):
            generate_json(std_findings, args.url, str(parent / (stem + ".json")))
            print("[+] JSON report: %s" % str(parent / (stem + ".json")))


if __name__ == "__main__":
    main()
