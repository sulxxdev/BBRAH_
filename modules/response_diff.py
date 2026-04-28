"""
Bug Bounty Agent - Response Diffing Engine
Compares baseline vs injected responses to catch blind/subtle vulnerabilities.
Even a 1-byte difference can indicate a vulnerability.
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import asyncio
import hashlib
import logging
import re
from typing import Optional
from dataclasses import dataclass, field

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


@dataclass
class ResponseFingerprint:
    """Fingerprint a response for comparison."""
    url: str
    status_code: int
    body_length: int
    body_hash: str
    header_count: int
    content_type: str
    redirect_url: str
    word_count: int
    line_count: int
    title: str

    @classmethod
    def from_response(cls, url: str, resp) -> "ResponseFingerprint":
        body = resp.content.decode('utf-8', errors='replace')
        title_match = re.search(r'<title>([^<]+)</title>', body, re.I)
        return cls(
            url=url,
            status_code=resp.status_code,
            body_length=len(body),
            body_hash=hashlib.md5(body.encode()).hexdigest(),
            header_count=len(resp.headers),
            content_type=resp.headers.get("content-type", ""),
            redirect_url=resp.headers.get("location", ""),
            word_count=len(body.split()),
            line_count=body.count("\n"),
            title=title_match.group(1) if title_match else "",
        )

    def diff(self, other: "ResponseFingerprint") -> dict:
        """Compare two fingerprints and return differences."""
        diffs = {}
        if self.status_code != other.status_code:
            diffs["status_code"] = (self.status_code, other.status_code)
        if self.body_length != other.body_length:
            diffs["body_length"] = (self.body_length, other.body_length)
            diffs["body_length_diff"] = abs(self.body_length - other.body_length)
        if self.body_hash != other.body_hash:
            diffs["body_changed"] = True
        if self.word_count != other.word_count:
            diffs["word_count"] = (self.word_count, other.word_count)
        if self.line_count != other.line_count:
            diffs["line_count"] = (self.line_count, other.line_count)
        if self.title != other.title:
            diffs["title"] = (self.title, other.title)
        if self.redirect_url != other.redirect_url:
            diffs["redirect"] = (self.redirect_url, other.redirect_url)
        if self.content_type != other.content_type:
            diffs["content_type"] = (self.content_type, other.content_type)

        diffs["is_different"] = len(diffs) > 0
        diffs["significance"] = _rate_significance(diffs)
        return diffs


def _rate_significance(diffs: dict) -> str:
    """Rate how significant the diff is for vuln detection."""
    if "status_code" in diffs:
        return "high"
    if diffs.get("body_length_diff", 0) > 500:
        return "high"
    if "title" in diffs:
        return "high"
    if "redirect" in diffs:
        return "high"
    if "content_type" in diffs:
        return "medium"
    if diffs.get("body_length_diff", 0) > 50:
        return "medium"
    if diffs.get("body_changed"):
        return "low"
    return "none"


async def diff_scan(
    domain: str,
    endpoints: list[str] = None,
    params: list[dict] = None,
) -> dict:
    """
    Run response diffing:
    1. Capture baseline for each endpoint
    2. Inject payloads
    3. Compare responses
    4. Flag significant differences
    """
    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False) as c:
            await c.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    results = {
        "domain": domain,
        "total_tested": 0,
        "anomalies": [],
        "baselines": [],
    }

    test_endpoints = endpoints or [base_url]
    test_params = params or []

    # Injection payloads for diffing
    diff_payloads = {
        "boolean_true": "' AND '1'='1",
        "boolean_false": "' AND '1'='2",
        "single_quote": "'",
        "double_quote": '"',
        "backslash": "\\",
        "null_byte": "%00",
        "template_49": "{{7*7}}",
        "large_value": "A" * 5000,
        "negative_id": "-1",
        "zero_id": "0",
        "max_int": "999999999",
        "special_chars": "<>\"';&|`$(){}[]",
    }

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:

        # For each endpoint with params, diff responses
        if test_params:
            for param_info in test_params[:20]:
                url = param_info.get("url", base_url)
                param = param_info.get("param", "")
                original_value = param_info.get("sample_value", "test")

                if not param:
                    continue

                # Capture baseline
                async with sem:
                    try:
                        baseline_url = f"{url}?{param}={original_value}" if "?" not in url else f"{url}&{param}={original_value}"
                        resp = await client.get(baseline_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                        baseline = ResponseFingerprint.from_response(baseline_url, resp)
                        results["baselines"].append({"url": baseline_url, "fingerprint": baseline})
                        results["total_tested"] += 1
                    except Exception:
                        continue

                # Test each payload
                for payload_name, payload_value in diff_payloads.items():
                    async with sem:
                        try:
                            test_url = f"{url}?{param}={payload_value}" if "?" not in url else f"{url}&{param}={payload_value}"
                            resp = await client.get(test_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                            injected = ResponseFingerprint.from_response(test_url, resp)
                            results["total_tested"] += 1

                            diff = baseline.diff(injected)
                            if diff["significance"] in ("high", "medium"):
                                results["anomalies"].append({
                                    "param": param,
                                    "payload_name": payload_name,
                                    "payload_value": payload_value,
                                    "url": test_url,
                                    "significance": diff["significance"],
                                    "diffs": {k: v for k, v in diff.items() if k not in ("is_different", "significance")},
                                    "baseline_length": baseline.body_length,
                                    "injected_length": injected.body_length,
                                    "baseline_status": baseline.status_code,
                                    "injected_status": injected.status_code,
                                })

                                # Special: boolean-based SQLi detection
                                if payload_name == "boolean_true":
                                    # Compare with false condition
                                    false_url = f"{url}?{param}={diff_payloads['boolean_false']}"
                                    false_resp = await client.get(false_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                                    false_fp = ResponseFingerprint.from_response(false_url, false_resp)

                                    true_false_diff = injected.diff(false_fp)
                                    if true_false_diff["significance"] in ("high", "medium"):
                                        results["anomalies"].append({
                                            "param": param,
                                            "payload_name": "BOOLEAN_SQLI_DETECTED",
                                            "payload_value": f"TRUE: {payload_value} vs FALSE: {diff_payloads['boolean_false']}",
                                            "url": test_url,
                                            "significance": "critical",
                                            "diffs": {k: v for k, v in true_false_diff.items() if k not in ("is_different", "significance")},
                                            "note": "Response differs between TRUE and FALSE SQL conditions. Strong indicator of Boolean-based SQL injection.",
                                        })

                        except Exception:
                            pass

        else:
            # No params provided -- test the base URL with common params
            common_params = ["id", "page", "q", "search", "user", "file", "path", "url", "cat", "action"]
            for param in common_params:
                async with sem:
                    try:
                        baseline_url = f"{base_url}?{param}=1"
                        resp = await client.get(baseline_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                        baseline = ResponseFingerprint.from_response(baseline_url, resp)
                        results["total_tested"] += 1

                        # Quick injection test
                        for pname in ["single_quote", "boolean_true", "template_49"]:
                            pval = diff_payloads[pname]
                            test_url = f"{base_url}?{param}={pval}"
                            resp = await client.get(test_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                            injected = ResponseFingerprint.from_response(test_url, resp)
                            results["total_tested"] += 1

                            diff = baseline.diff(injected)
                            if diff["significance"] in ("high", "medium"):
                                results["anomalies"].append({
                                    "param": param,
                                    "payload_name": pname,
                                    "payload_value": pval,
                                    "url": test_url,
                                    "significance": diff["significance"],
                                    "diffs": {k: v for k, v in diff.items() if k not in ("is_different", "significance")},
                                })

                    except Exception:
                        pass

    return results
