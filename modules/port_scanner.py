"""
Bug Bounty Agent - Port Scanner
Async TCP port scanner for common service discovery.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, asdict
from typing import Optional

from config import MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Common ports and their typical services
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP (submission)",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    2049: "NFS",
    2082: "cPanel",
    2083: "cPanel SSL",
    2086: "WHM",
    2087: "WHM SSL",
    3000: "Dev Server (Node/Rails)",
    3306: "MySQL",
    3389: "RDP",
    4443: "HTTPS Alt",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    6379: "Redis",
    6443: "Kubernetes API",
    8000: "Dev Server",
    8080: "HTTP Proxy/Alt",
    8443: "HTTPS Alt",
    8888: "HTTP Alt",
    9090: "Web Admin",
    9200: "Elasticsearch",
    9418: "Git",
    11211: "Memcached",
    27017: "MongoDB",
}


@dataclass
class PortResult:
    """Result of a single port check."""
    port: int
    service: str
    state: str  # open, closed, filtered
    response_time: float
    banner: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


async def check_port(
    host: str,
    port: int,
    service: str,
    sem: asyncio.Semaphore,
    timeout: float = 3.0,
) -> PortResult:
    """Check if a single TCP port is open."""
    start = time.time()
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
            elapsed = round(time.time() - start, 3)

            # Try to grab banner
            banner = ""
            try:
                writer.write(b"\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                banner = data.decode("utf-8", errors="replace").strip()[:200]
            except Exception:
                pass

            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            return PortResult(
                port=port,
                service=service,
                state="open",
                response_time=elapsed,
                banner=banner,
            )

        except asyncio.TimeoutError:
            elapsed = round(time.time() - start, 3)
            return PortResult(port=port, service=service, state="filtered", response_time=elapsed)

        except ConnectionRefusedError:
            elapsed = round(time.time() - start, 3)
            return PortResult(port=port, service=service, state="closed", response_time=elapsed)

        except OSError:
            elapsed = round(time.time() - start, 3)
            return PortResult(port=port, service=service, state="filtered", response_time=elapsed)

        except Exception:
            elapsed = round(time.time() - start, 3)
            return PortResult(port=port, service=service, state="error", response_time=elapsed)


async def scan_ports(
    host: str,
    ports: Optional[dict[int, str]] = None,
    timeout: float = 3.0,
) -> dict:
    """
    Scan common ports on a target host.

    Args:
        host: Target hostname or IP.
        ports: Optional dict of {port: service_name}. Defaults to COMMON_PORTS.
        timeout: Connection timeout per port.

    Returns:
        Dictionary with open/closed/filtered port results.
    """
    if ports is None:
        ports = COMMON_PORTS

    logger.info(f"Scanning {len(ports)} ports on {host}")
    start_time = time.time()

    sem = asyncio.Semaphore(MAX_CONCURRENT)
    tasks = [
        check_port(host, port, service, sem, timeout)
        for port, service in ports.items()
    ]
    results = await asyncio.gather(*tasks)

    total_time = round(time.time() - start_time, 2)

    open_ports = sorted([r for r in results if r.state == "open"], key=lambda x: x.port)
    closed_ports = [r for r in results if r.state == "closed"]
    filtered_ports = [r for r in results if r.state == "filtered"]

    return {
        "host": host,
        "total_scanned": len(ports),
        "open": len(open_ports),
        "closed": len(closed_ports),
        "filtered": len(filtered_ports),
        "scan_time_seconds": total_time,
        "open_ports": [r.to_dict() for r in open_ports],
        "all_results": [r.to_dict() for r in sorted(results, key=lambda x: x.port)],
    }
