"""
Async HTTP client with optional Burp Suite proxy support.
All requests route through Burp if --proxy is set, so findings
appear in Burp's proxy history for manual review.
"""

import asyncio
import time
from dataclasses import dataclass
from typing import Dict, Optional
import aiohttp


@dataclass
class HttpResponse:
    status_code: int
    headers: Dict[str, str]
    body: str
    elapsed_ms: float
    url: str


async def send(
    url: str,
    method: str,
    headers: Dict[str, str],
    body: Optional[str],
    cookies: Optional[Dict[str, str]],
    proxy: Optional[str] = None,
    timeout: int = 15,
    verify_ssl: bool = False,
) -> HttpResponse:
    connector = aiohttp.TCPConnector(ssl=False) if not verify_ssl else None

    async with aiohttp.ClientSession(
        connector=connector,
        cookies=cookies or {},
    ) as session:
        t0 = time.perf_counter()
        async with session.request(
            method=method.upper(),
            url=url,
            headers=headers,
            data=body,
            proxy=proxy,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as resp:
            resp_body = await resp.text(errors="replace")
            elapsed = (time.perf_counter() - t0) * 1000

    return HttpResponse(
        status_code=resp.status,
        headers=dict(resp.headers),
        body=resp_body,
        elapsed_ms=round(elapsed, 2),
        url=str(resp.url),
    )


async def send_baseline_and_test(
    baseline_kwargs: dict,
    test_kwargs: dict,
    proxy: Optional[str],
    delay_ms: int = 200,
) -> tuple:
    """Send baseline request, wait, then send test. Returns (baseline, test_response)."""
    baseline = await send(**baseline_kwargs, proxy=proxy)
    await asyncio.sleep(delay_ms / 1000)
    test = await send(**test_kwargs, proxy=proxy)
    return baseline, test
