"""
Bug Bounty Agent - DNS Rebinding Attack Detection
Detects services vulnerable to DNS rebinding: checks for missing Host header
validation, lack of TLS verification on internal services, and CORS misconfigs
that enable DNS rebinding to bypass same-origin policy.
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
import logging
import re
import socket
import urllib.parse

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)

# Internal IP ranges that DNS rebinding targets
INTERNAL_RANGES = [
    "127.0.0.1", "localhost",
    "10.0.0.1", "10.0.0.0",
    "172.16.0.1", "172.17.0.1",
    "192.168.0.1", "192.168.1.1",
    "169.254.169.254",  # cloud metadata
    "0.0.0.0",
    "[::1]",  # IPv6 loopback
]

# Services commonly vulnerable to DNS rebinding
REBIND_TARGET_PORTS = [
    (80, "HTTP"),
    (443, "HTTPS"),
    (8080, "HTTP Alt"),
    (8443, "HTTPS Alt"),
    (3000, "Dev Server / Grafana"),
    (8888, "Jupyter"),
    (9090, "Prometheus"),
    (9200, "Elasticsearch"),
    (5601, "Kibana"),
    (2375, "Docker API"),
    (2376, "Docker API TLS"),
    (6443, "Kubernetes API"),
    (10250, "Kubelet"),
    (4040, "Spark UI"),
    (15672, "RabbitMQ Mgmt"),
]


async def _check_host_header_validation(client: httpx.AsyncClient, base_url: str, domain: str) -> list[dict]:
    """Check if the server validates the Host header (critical for DNS rebinding defense)."""
    findings = []

    fake_hosts = [
        "127.0.0.1",
        "evil.com",
        "localhost",
        f"evil.{domain}",
        "169.254.169.254",
        f"{domain}.evil.com",
        "",  # empty host
    ]

    for fake_host in fake_hosts:
        try:
            headers = {"Host": fake_host, "User-Agent": USER_AGENTS[0]}
            resp = await client.get(base_url, headers=headers, timeout=8)

            if resp.status_code < 400:
                body = resp.content.decode("utf-8", errors="replace")[:2000]
                # Check if we got the same page (host header not validated)
                normal_resp = await client.get(base_url, timeout=8)
                normal_body = normal_resp.content.decode("utf-8", errors="replace")[:2000]

                if resp.status_code == normal_resp.status_code and len(body) > 100:
                    severity = "high" if fake_host in ("127.0.0.1", "localhost", "169.254.169.254") else "medium"
                    findings.append({
                        "type": "Missing Host Header Validation",
                        "severity": severity,
                        "location": base_url,
                        "evidence": (
                            f"Server responds normally with Host: {fake_host} "
                            f"(status: {resp.status_code}). No host validation = DNS rebinding possible."
                        ),
                        "payload": f"Host: {fake_host}",
                        "remediation": "Validate Host header against an allowlist. Reject unknown hosts with 421.",
                        "confidence": 70,
                    })
                    break
        except Exception:
            continue

    return findings


async def _check_cors_rebinding(client: httpx.AsyncClient, base_url: str, domain: str) -> list[dict]:
    """Check if CORS config enables DNS rebinding exploitation."""
    findings = []

    # DNS rebinding makes the attacker's domain resolve to the target's IP
    # So the Origin matches if CORS reflects or uses wildcard
    origins_to_test = [
        f"https://{domain}",         # same origin (should work)
        "https://evil.com",          # foreign origin
        f"https://sub.{domain}",     # subdomain
        "null",                      # null origin
    ]

    for origin in origins_to_test:
        try:
            resp = await client.get(
                base_url,
                headers={"Origin": origin, "User-Agent": USER_AGENTS[0]},
                timeout=8
            )
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()

            if acao == "*":
                findings.append({
                    "type": "CORS Wildcard (DNS Rebinding Risk)",
                    "severity": "medium",
                    "location": base_url,
                    "evidence": f"CORS allows all origins (ACAO: *). DNS rebinding can read responses.",
                    "payload": f"Origin: {origin}",
                    "remediation": "Restrict CORS to specific trusted origins.",
                    "confidence": 60,
                })
                break
            elif origin in acao and origin not in (f"https://{domain}",):
                severity = "high" if acac == "true" else "medium"
                findings.append({
                    "type": "CORS Reflects Foreign Origin (DNS Rebinding Risk)",
                    "severity": severity,
                    "location": base_url,
                    "evidence": f"CORS reflects '{origin}'. Credentials: {acac}. DNS rebinding exploitable.",
                    "payload": f"Origin: {origin}",
                    "remediation": "Do not reflect arbitrary origins. Validate against allowlist.",
                    "confidence": 75,
                })
                break
            elif acao == "null":
                findings.append({
                    "type": "CORS Allows Null Origin (DNS Rebinding Risk)",
                    "severity": "high",
                    "location": base_url,
                    "evidence": "CORS allows 'null' origin. Sandboxed iframes and data: URIs can exploit.",
                    "payload": "Origin: null",
                    "remediation": "Never allow 'null' origin in CORS.",
                    "confidence": 70,
                })
                break
        except Exception:
            continue

    return findings


async def _check_ip_resolution(domain: str) -> dict:
    """Check if the domain's IP is internal (already suspicious) or external."""
    result = {"ips": [], "has_internal": False, "has_external": False}

    try:
        loop = asyncio.get_event_loop()
        infos = await loop.getaddrinfo(domain, None)
        ips = list(set(info[4][0] for info in infos))
        result["ips"] = ips

        for ip in ips:
            if any(ip.startswith(prefix) for prefix in ["127.", "10.", "172.16.", "172.17.",
                                                         "192.168.", "169.254.", "0.", "::1"]):
                result["has_internal"] = True
            else:
                result["has_external"] = True
    except Exception:
        pass

    return result


async def _check_internal_service_exposure(client: httpx.AsyncClient, domain: str) -> list[dict]:
    """Check if internal service endpoints are accessible (targets for rebinding)."""
    findings = []

    internal_apis = [
        ("/server-status", "Apache Server Status"),
        ("/server-info", "Apache Server Info"),
        ("/_cat/indices", "Elasticsearch"),
        ("/_cluster/health", "Elasticsearch"),
        ("/api/v1/namespaces", "Kubernetes"),
        ("/v2/_catalog", "Docker Registry"),
        ("/api/health", "Generic Health"),
        ("/metrics", "Prometheus Metrics"),
        ("/debug/vars", "Go Debug"),
        ("/debug/pprof", "Go pprof"),
        ("/.well-known/openid-configuration", "OIDC Config"),
    ]

    base_url = f"https://{domain}"

    for path, service_name in internal_apis:
        try:
            resp = await client.get(f"{base_url}{path}", timeout=6)
            if resp.status_code == 200:
                body = resp.content.decode("utf-8", errors="replace")[:500]
                # Quick validation that it's real
                if len(body) > 20 and resp.status_code == 200:
                    findings.append({
                        "type": f"Exposed Internal Service ({service_name})",
                        "severity": "high",
                        "location": f"{base_url}{path}",
                        "evidence": f"{service_name} endpoint accessible. DNS rebinding could access this from attacker page.",
                        "payload": path,
                        "remediation": f"Restrict {service_name} to internal network. Add authentication.",
                        "confidence": 65,
                    })
        except Exception:
            continue

    return findings


async def _check_websocket_rebinding(client: httpx.AsyncClient, base_url: str) -> list[dict]:
    """Check for WebSocket endpoints vulnerable to DNS rebinding (no Origin check)."""
    findings = []
    ws_paths = ["/ws", "/websocket", "/socket.io/", "/sockjs", "/cable",
                "/api/ws", "/realtime", "/live"]

    for path in ws_paths:
        try:
            # WebSocket upgrade with foreign origin
            resp = await client.get(
                f"{base_url}{path}",
                headers={
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                    "Origin": "https://evil.com",
                },
                timeout=8
            )

            if resp.status_code == 101:
                findings.append({
                    "type": "WebSocket DNS Rebinding",
                    "severity": "high",
                    "location": f"{base_url}{path}",
                    "evidence": "WebSocket upgrade accepted with foreign Origin. DNS rebinding can hijack WS connection.",
                    "payload": f"Origin: https://evil.com -> WS upgrade at {path}",
                    "remediation": "Validate Origin header on WebSocket handshake.",
                    "confidence": 75,
                })
            elif resp.status_code not in (404, 405):
                # Endpoint exists, check if Origin is validated
                resp2 = await client.get(
                    f"{base_url}{path}",
                    headers={
                        "Upgrade": "websocket",
                        "Connection": "Upgrade",
                        "Sec-WebSocket-Version": "13",
                        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                        "Origin": base_url,
                    },
                    timeout=8
                )
                if resp2.status_code == 101 and resp.status_code != 101:
                    pass  # Origin is validated — good
                elif resp.status_code == resp2.status_code:
                    findings.append({
                        "type": "WebSocket No Origin Check",
                        "severity": "medium",
                        "location": f"{base_url}{path}",
                        "evidence": f"WebSocket endpoint responds identically regardless of Origin (status: {resp.status_code}).",
                        "payload": path,
                        "remediation": "Validate Origin on WebSocket endpoints.",
                        "confidence": 45,
                    })
        except Exception:
            continue

    return findings


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_dns_rebinding(domain: str, endpoints: list = None) -> dict:
    """
    Full DNS rebinding vulnerability scan.
    Tests: Host header validation, CORS config, internal service exposure,
    WebSocket Origin checks, and IP resolution analysis.
    """
    results = {"findings": [], "tested": 0, "ip_info": {}}

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            await c.get(base_url)
    except Exception:
        base_url = f"http://{domain}"

    async with httpx.AsyncClient(
        verify=False, follow_redirects=True, timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]},
    ) as client:

        # 1. IP resolution check
        ip_info = await _check_ip_resolution(domain)
        results["ip_info"] = ip_info
        results["tested"] += 1

        # 2. Host header validation
        host_findings = await _check_host_header_validation(client, base_url, domain)
        results["findings"].extend(host_findings)
        results["tested"] += 1

        # 3. CORS configuration
        cors_findings = await _check_cors_rebinding(client, base_url, domain)
        results["findings"].extend(cors_findings)
        results["tested"] += 1

        # 4. Internal service exposure
        service_findings = await _check_internal_service_exposure(client, domain)
        results["findings"].extend(service_findings)
        results["tested"] += 1

        # 5. WebSocket rebinding
        ws_findings = await _check_websocket_rebinding(client, base_url)
        results["findings"].extend(ws_findings)
        results["tested"] += 1

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_dns_rebinding(target))
    print(f"Findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
