"""
Bug Bounty Agent - Full 65535 Port Scanner (Async)
Pure Python async TCP connect scan. No nmap, no masscan, no external binaries.
Fast — uses asyncio semaphore + connection timeout for speed.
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
import ssl
import time

import httpx

from config import USER_AGENTS

logger = logging.getLogger(__name__)

# Well-known service fingerprints
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP Submission",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 2375: "Docker API", 2376: "Docker TLS",
    3000: "Grafana/Dev", 3306: "MySQL", 3389: "RDP",
    4443: "HTTPS Alt", 5432: "PostgreSQL", 5601: "Kibana",
    5672: "RabbitMQ", 5900: "VNC", 5984: "CouchDB",
    6379: "Redis", 6443: "K8s API", 7001: "WebLogic",
    8000: "HTTP Alt", 8008: "HTTP Alt", 8080: "HTTP Proxy",
    8443: "HTTPS Alt", 8888: "Jupyter", 9090: "Prometheus",
    9200: "Elasticsearch", 9300: "ES Transport", 9418: "Git",
    10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ Mgmt",
    27017: "MongoDB", 27018: "MongoDB", 50000: "Jenkins Agent",
}

# High-value ports for bug bounty (these get priority scanning)
HIGH_VALUE_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389,
    4443, 5432, 5601, 5672, 5900, 5984,
    6379, 6443, 7001, 7002, 7443,
    8000, 8008, 8080, 8081, 8082, 8443, 8888, 8889,
    9000, 9090, 9200, 9300, 9418, 9443,
    10250, 10255, 11211, 15672,
    27017, 27018, 28017,
    50000, 50070,
]


async def _check_port(host: str, port: int, timeout: float = 2.0) -> dict | None:
    """Check if a single TCP port is open via async connect."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return {"port": port, "state": "open", "service": SERVICE_MAP.get(port, "unknown")}
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return None
    except Exception:
        return None


async def _grab_banner(host: str, port: int, timeout: float = 3.0) -> str:
    """Attempt to grab a service banner from an open port."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )

        # Some services send a banner immediately
        try:
            banner = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        except asyncio.TimeoutError:
            # Try sending a probe for HTTP-like services
            writer.write(b"HEAD / HTTP/1.0\r\nHost: test\r\n\r\n")
            await writer.drain()
            try:
                banner = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            except asyncio.TimeoutError:
                banner = b""

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        return banner.decode("utf-8", errors="replace").strip()[:200]
    except Exception:
        return ""


async def _resolve_host(host: str) -> str:
    """Resolve hostname to IP."""
    try:
        loop = asyncio.get_event_loop()
        infos = await loop.getaddrinfo(host, None)
        for info in infos:
            if ":" not in info[4][0]:
                return info[4][0]
        return infos[0][4][0] if infos else host
    except Exception:
        return host


# ──────────────────────────────────────────────
# SCAN MODES
# ──────────────────────────────────────────────

async def scan_ports(host: str, ports: list[int] = None, concurrency: int = 500,
                     timeout: float = 2.0, grab_banners: bool = True) -> dict:
    """
    Scan specified ports (or all 65535) on a host.

    Args:
        host: target hostname or IP
        ports: list of ports to scan (None = all 65535)
        concurrency: max concurrent connections
        timeout: per-port connect timeout in seconds
        grab_banners: attempt banner grab on open ports
    """
    results = {
        "host": host,
        "ip": "",
        "open_ports": [],
        "total_scanned": 0,
        "scan_time": 0,
        "findings": [],
    }

    # Resolve
    ip = await _resolve_host(host)
    results["ip"] = ip

    if ports is None:
        ports = list(range(1, 65536))

    start_time = time.time()
    sem = asyncio.Semaphore(concurrency)

    async def scan_with_sem(port: int):
        async with sem:
            return await _check_port(ip, port, timeout)

    # Scan in batches for memory efficiency
    batch_size = 5000
    open_ports = []

    for i in range(0, len(ports), batch_size):
        batch = ports[i:i + batch_size]
        tasks = [scan_with_sem(p) for p in batch]
        batch_results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in batch_results:
            if r and not isinstance(r, Exception):
                open_ports.append(r)

    results["total_scanned"] = len(ports)
    results["scan_time"] = round(time.time() - start_time, 2)

    # Banner grabbing on open ports
    if grab_banners and open_ports:
        for op in open_ports:
            banner = await _grab_banner(ip, op["port"])
            op["banner"] = banner

    results["open_ports"] = sorted(open_ports, key=lambda x: x["port"])

    # Generate findings
    for op in results["open_ports"]:
        port = op["port"]
        service = op["service"]
        banner = op.get("banner", "")

        # Determine severity based on service
        severity = "info"
        if service in ("Redis", "MongoDB", "Memcached", "Docker API", "Kubelet",
                        "Elasticsearch", "CouchDB"):
            severity = "high"
        elif service in ("MySQL", "PostgreSQL", "MSSQL", "Oracle", "RDP",
                          "VNC", "FTP", "Telnet", "SMB"):
            severity = "medium"
        elif port in (2375, 2376, 10250, 6443):
            severity = "critical"

        results["findings"].append({
            "type": f"Open Port: {port}/{service}",
            "severity": severity,
            "location": f"{host}:{port}",
            "evidence": f"Port {port} ({service}) is open." + (f" Banner: {banner[:100]}" if banner else ""),
            "payload": f"TCP connect to {ip}:{port}",
            "remediation": f"Review if port {port} ({service}) should be publicly accessible.",
            "confidence": 95,
        })

    return results


# ──────────────────────────────────────────────
# CONVENIENCE FUNCTIONS
# ──────────────────────────────────────────────

async def quick_scan(host: str) -> dict:
    """Scan top high-value ports only (fast, ~2-5 seconds)."""
    return await scan_ports(host, ports=HIGH_VALUE_PORTS, concurrency=100, timeout=2.0)


async def full_scan(host: str) -> dict:
    """Full 65535 port scan (takes 2-5 minutes with default settings)."""
    return await scan_ports(host, ports=None, concurrency=500, timeout=1.5)


async def hunt_full_port_scan(domain: str, mode: str = "high_value") -> dict:
    """
    Main entry point for phase_runner integration.
    Modes: 'high_value' (fast), 'full' (all 65535), 'top1000'
    """
    if mode == "full":
        return await full_scan(domain)
    elif mode == "top1000":
        return await scan_ports(domain, ports=list(range(1, 1001)) + HIGH_VALUE_PORTS,
                                 concurrency=200, timeout=2.0)
    else:
        return await quick_scan(domain)


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    mode = sys.argv[2] if len(sys.argv) > 2 else "high_value"
    result = asyncio.run(hunt_full_port_scan(target, mode))
    print(f"Open ports: {len(result['open_ports'])}, Scanned: {result['total_scanned']}, Time: {result['scan_time']}s")
    for op in result["open_ports"]:
        print(f"  {op['port']}/tcp  {op['service']}  {op.get('banner', '')[:60]}")
