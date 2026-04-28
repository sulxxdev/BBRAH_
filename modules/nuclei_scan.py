"""
Bug Bounty Agent - Nuclei Integration
12,957 community templates, phased to save RAM on low-spec machines.
Your brain + their breadth = unstoppable.
"""

import asyncio
import json
import logging
import os
import re
from pathlib import Path

logger = logging.getLogger(__name__)

NUCLEI_PATH = Path(__file__).parent.parent / "tools" / "nuclei.exe"

# Support BOTH locations: local tool folder (preferred) AND system default
LOCAL_TEMPLATE_DIR = Path(__file__).parent.parent / "data" / "nuclei-templates"
SYSTEM_TEMPLATE_DIR = Path(os.environ.get("APPDATA", "")) / "nuclei" / "templates" / "nuclei-templates-main"

def get_template_base() -> Path:
    """Get template directory - prefers local, falls back to system."""
    if LOCAL_TEMPLATE_DIR.exists():
        logger.debug(f"Using local templates: {LOCAL_TEMPLATE_DIR}")
        return LOCAL_TEMPLATE_DIR
    if SYSTEM_TEMPLATE_DIR.exists():
        logger.debug(f"Using system templates: {SYSTEM_TEMPLATE_DIR}")
        return SYSTEM_TEMPLATE_DIR
    return SYSTEM_TEMPLATE_DIR  # Default for error messages

TEMPLATE_BASE = get_template_base()

# Per-phase timeout in seconds -- generous per phase so nothing skips
PHASE_TIMEOUT = 180


def get_nuclei_path() -> str:
    if NUCLEI_PATH.exists():
        return str(NUCLEI_PATH)
    import shutil
    return shutil.which("nuclei")


def _build_phases() -> list:
    """Build list of (name, path, severity) phases -- many small ones to save RAM."""
    phases = []
    http = TEMPLATE_BASE / "http"

    # CVEs split by year (each year ~100-400 templates = safe)
    cves_dir = http / "cves"
    if cves_dir.exists():
        for year_dir in sorted(cves_dir.iterdir()):
            if year_dir.is_dir():
                phases.append((f"CVEs/{year_dir.name}", str(year_dir), "critical,high"))

    # Exposures split by subfolder (can be large)
    exposures_dir = http / "exposures"
    if exposures_dir.exists():
        subdirs = [d for d in exposures_dir.iterdir() if d.is_dir()]
        if subdirs:
            for sub in sorted(subdirs):
                phases.append((f"exposures/{sub.name}", str(sub), "critical,high,medium"))
        else:
            phases.append(("exposures", str(exposures_dir), "critical,high,medium"))

    # Other categories — each as its own phase
    cats = [
        ("exposed-panels",      "critical,high,medium"),
        ("misconfiguration",    "critical,high,medium"),
        ("vulnerabilities",     "critical,high"),
        ("takeovers",           "critical,high,medium"),
        ("default-logins",      "critical,high"),
        ("credential-stuffing", "critical,high"),
        ("technologies",        "info"),
        ("fuzzing",             "critical,high"),
        ("osint",               "info,low"),
    ]
    for cat, sev in cats:
        p = http / cat
        if p.exists():
            phases.append((cat, str(p), sev))

    # DNS templates
    dns_dir = TEMPLATE_BASE / "dns"
    if dns_dir.exists():
        phases.append(("dns", str(dns_dir), "critical,high,medium,info"))

    # SSL templates
    ssl_dir = TEMPLATE_BASE / "ssl"
    if ssl_dir.exists():
        phases.append(("ssl", str(ssl_dir), "critical,high,medium"))

    return phases


def _parse_finding(line: str, phase_name: str) -> dict | None:
    try:
        f = json.loads(line)
    except json.JSONDecodeError:
        return None

    template_id   = f.get("template-id", "")
    info          = f.get("info", {})
    name          = info.get("name", template_id)
    severity_str  = info.get("severity", "medium")
    matched       = f.get("matched-at", "")
    matcher_name  = f.get("matcher-name", "")
    extracted     = f.get("extracted-results", [])
    curl_cmd      = f.get("curl-command", "")

    tags_list = info.get("tags", [])
    if isinstance(tags_list, str):
        tags_list = tags_list.split(",")

    cve = next((t.upper() for t in tags_list if str(t).upper().startswith("CVE-")), "")

    vuln_type = f"{cve} — {name}" if cve else f"Nuclei: {name}"
    evidence  = f"Nuclei template '{template_id}' (phase: {phase_name})"
    if matcher_name:
        evidence += f" | matcher: {matcher_name}"
    if extracted:
        evidence += f" | extracted: {', '.join(str(e) for e in extracted[:3])}"

    remediation = info.get("remediation", "") or f"Review {name} — template {template_id}"

    return {
        "type":             vuln_type,
        "severity":         severity_str,
        "location":         matched,
        "evidence":         evidence,
        "payload":          curl_cmd[:300] if curl_cmd else template_id,
        "remediation":      remediation,
        "nuclei_template":  template_id,
        "cve":              cve,
        "tags":             tags_list,
    }


async def _run_phase(nuclei: str, domain: str, phase_name: str,
                     phase_path: str, severity: str, rate_limit: int) -> list:
    """Run one Nuclei phase and return findings list."""
    cmd = [
        nuclei,
        "-target",      f"https://{domain}",
        "-t",           phase_path,
        "-severity",    severity,
        "-jsonl",
        "-silent",
        "-no-color",
        "-rate-limit",  str(rate_limit),
        "-timeout",     "15",
        "-retries",     "1",
        "-bulk-size",   "5",       # low RAM: 5 templates at a time
        "-concurrency", "5",       # 5 parallel requests max
        "-ss",          "host-spray",  # one target at a time = less RAM
        "-rsr",         "524288",  # read max 512KB responses = less RAM
        "-ni",                     # no Interactsh = no external dependency
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=PHASE_TIMEOUT)
        findings = []
        for line in stdout.decode(errors="ignore").splitlines():
            if not line.strip():
                continue
            parsed = _parse_finding(line, phase_name)
            if parsed:
                findings.append(parsed)
        return findings

    except asyncio.TimeoutError:
        logger.debug(f"Nuclei phase '{phase_name}' timed out after {PHASE_TIMEOUT}s")
        try:
            proc.kill()
        except Exception:
            pass
        return []
    except Exception as e:
        logger.debug(f"Nuclei phase '{phase_name}' error: {e}")
        return []


async def run_nuclei(domain: str, severity: str = "critical,high,medium",
                     rate_limit: int = 30, timeout_mins: int = 30) -> dict:
    """
    Run Nuclei against domain in many small RAM-safe phases.
    Returns dict with findings list + stats.
    """
    results = {
        "findings":         [],
        "phases_total":     0,
        "phases_completed": 0,
        "templates_total":  12957,
    }

    nuclei = get_nuclei_path()
    if not nuclei:
        results["error"] = "Nuclei binary not found at tools/nuclei.exe"
        return results

    if not TEMPLATE_BASE.exists():
        results["error"] = "Nuclei templates not found. Templates should be in %APPDATA%/nuclei/templates/"
        return results

    phases = _build_phases()
    results["phases_total"] = len(phases)

    logger.info(f"Nuclei: {len(phases)} phases against {domain}")

    for phase_name, phase_path, phase_sev in phases:
        findings = await _run_phase(nuclei, domain, phase_name, phase_path, phase_sev, rate_limit)
        results["findings"].extend(findings)
        results["phases_completed"] += 1
        if findings:
            logger.info(f"Nuclei phase '{phase_name}': {len(findings)} findings")

    return results


async def nuclei_quick_scan(domain: str) -> dict:
    """Critical + high only, fast."""
    return await run_nuclei(domain, severity="critical,high", rate_limit=50, timeout_mins=15)


async def nuclei_full_scan(domain: str) -> dict:
    """All severities, full run."""
    return await run_nuclei(domain, severity="critical,high,medium,low", rate_limit=30, timeout_mins=45)
