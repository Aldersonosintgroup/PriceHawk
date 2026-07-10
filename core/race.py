# -*- coding: utf-8 -*-
"""
Race condition tester for price manipulation.
Fires N requests simultaneously to detect TOCTOU bugs in checkout endpoints.
"""

import time
import threading
import re

SUCCESS_RE = re.compile(
    r"(order_id|order_number|confirmation|booking_ref|transaction_id|"
    r"payment_id|receipt|invoice_id|"
    r'"success"\s*:\s*true|"status"\s*:\s*"(ok|success|completed|paid|confirmed)"'
    r'|"paid"\s*:\s*true|"charged"\s*:\s*true)',
    re.IGNORECASE,
)


def fire(session, url, method, body, headers, num_threads=20, timeout=15):
    """
    Fire num_threads simultaneous requests to the target endpoint.

    Args:
        session: requests.Session object (with proxy set up if needed)
        url: target URL string
        method: HTTP method string ('POST', 'GET', etc.)
        body: request body string (sent identically to all threads)
        headers: dict of headers
        num_threads: number of concurrent requests (default 20)
        timeout: per-request timeout in seconds

    Returns:
        list of dicts:
          {thread(int), status(int), ms(int), success(bool), body_excerpt(str)}
    """
    results = []
    lock = threading.Lock()
    start_gun = threading.Event()

    def worker(thread_id):
        start_gun.wait()
        t0 = time.time()
        try:
            resp = session.request(
                method=method.upper(),
                url=url,
                data=body,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
            elapsed_ms = int((time.time() - t0) * 1000)
            text = resp.text or ""
            success = bool(SUCCESS_RE.search(text))
            excerpt = text.strip()[:150].replace("\n", " ")
            result = {
                "thread": thread_id,
                "status": resp.status_code,
                "ms": elapsed_ms,
                "success": success,
                "body_excerpt": excerpt,
            }
        except Exception as e:
            elapsed_ms = int((time.time() - t0) * 1000)
            result = {
                "thread": thread_id,
                "status": -1,
                "ms": elapsed_ms,
                "success": False,
                "body_excerpt": "ERROR: " + str(e),
            }
        with lock:
            results.append(result)

    threads = []
    for i in range(num_threads):
        t = threading.Thread(target=worker, args=(i + 1,))
        t.daemon = True
        threads.append(t)

    for t in threads:
        t.start()

    # Release all threads simultaneously
    start_gun.set()

    for t in threads:
        t.join(timeout=timeout + 5)

    results.sort(key=lambda r: r["thread"])
    return results


def analyze(results):
    """
    Summarize race condition test results.
    Returns dict with keys: total, succeeded, errors, avg_ms, verdict, detail
    """
    total = len(results)
    succeeded = sum(1 for r in results if r["success"])
    errors = sum(1 for r in results if r["status"] < 0)
    avg_ms = int(sum(r["ms"] for r in results) / total) if total else 0

    if succeeded > 1:
        verdict = "LIKELY_RACE_CONDITION"
        detail = (
            "%d out of %d concurrent requests returned a success indicator. "
            "The endpoint may not be properly synchronized against concurrent checkouts. "
            "Verify manually: did multiple orders/redemptions succeed for the same resource?"
            % (succeeded, total)
        )
    elif succeeded == 1:
        verdict = "SINGLE_SUCCESS"
        detail = (
            "Only 1 of %d concurrent requests succeeded. Normal behavior -- "
            "single-use resource was properly locked. Try with more threads or different timing."
            % total
        )
    else:
        verdict = "NO_SUCCESS"
        detail = (
            "0 of %d concurrent requests returned a success indicator. "
            "Either the endpoint rejects all requests, requires real payment data, "
            "or the success pattern was not detected in the response."
            % total
        )

    return {
        "total": total,
        "succeeded": succeeded,
        "errors": errors,
        "avg_ms": avg_ms,
        "verdict": verdict,
        "detail": detail,
    }
