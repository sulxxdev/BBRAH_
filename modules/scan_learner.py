"""
Scan Learning Memory -- Phase 5b of Agent Brain Upgrade.

Remembers what worked and what didn't across scans.
Prioritizes attacks based on past success rates for similar tech stacks.

File: data/scan_memory.json
"""

import json
import time
from pathlib import Path
from urllib.parse import urlparse

# Database file location
DATA_DIR = Path(__file__).parent.parent / "data"
MEMORY_FILE = DATA_DIR / "scan_memory.json"

# Default attack priority (used when no history exists)
DEFAULT_ATTACK_PRIORITY = [
    "xss",
    "sqli",
    "open_redirect",
    "cors",
    "ssrf",
    "ssti",
    "idor",
    "path_traversal",
    "nosql",
    "jwt",
    "xxe",
    "graphql",
    "upload",
    "prototype_pollution",
    "race_condition",
    "oauth",
    "deser",
    "log4shell",
    "payment_logic",
]

# Tech stack to attack affinity -- which attacks tend to work on which stacks
TECH_ATTACK_AFFINITY = {
    "php": ["sqli", "ssti", "path_traversal", "upload", "deser", "xxe"],
    "wordpress": ["sqli", "xss", "upload", "path_traversal", "idor"],
    "python": ["ssti", "ssrf", "idor", "nosql"],
    "django": ["ssti", "ssrf", "idor", "cors"],
    "flask": ["ssti", "ssrf", "path_traversal"],
    "node.js": ["nosql", "prototype_pollution", "ssrf", "xss"],
    "express": ["nosql", "prototype_pollution", "ssrf", "xss"],
    "react": ["xss", "cors", "open_redirect"],
    "java": ["sqli", "deser", "log4shell", "xxe", "ssrf"],
    "spring": ["sqli", "deser", "log4shell", "ssrf"],
    ".net": ["sqli", "deser", "xxe", "path_traversal"],
    "ruby": ["ssti", "ssrf", "idor", "deser"],
    "rails": ["ssti", "ssrf", "idor", "deser"],
    "go": ["ssrf", "cors", "idor"],
    "nginx": ["cors", "open_redirect"],
    "apache": ["path_traversal", "cors"],
    "mongodb": ["nosql"],
    "graphql": ["graphql", "idor", "sqli"],
}


def _ensure_data_dir():
    """Create data directory if needed."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_scan_memory() -> dict:
    """Load scan memory from disk. Public alias for _load_memory."""
    return _load_memory()


def _load_memory() -> dict:
    """Load scan memory from disk."""
    _ensure_data_dir()

    if not MEMORY_FILE.exists():
        default = {"version": 1, "domains": {}, "global_stats": {"total_scans": 0, "total_fp_learned": 0}}
        _save_memory(default)
        return default

    try:
        with open(MEMORY_FILE, "r", encoding="utf-8") as f:
            mem = json.load(f)
        if "domains" not in mem:
            mem["domains"] = {}
        if "global_stats" not in mem:
            mem["global_stats"] = {"total_scans": 0, "total_fp_learned": 0}
        return mem
    except (json.JSONDecodeError, OSError):
        default = {"version": 1, "domains": {}, "global_stats": {"total_scans": 0, "total_fp_learned": 0}}
        _save_memory(default)
        return default


def _save_memory(mem: dict):
    """Save scan memory to disk."""
    _ensure_data_dir()
    with open(MEMORY_FILE, "w", encoding="utf-8") as f:
        json.dump(mem, f, indent=2, ensure_ascii=True, default=str)


def _extract_root_domain(domain: str) -> str:
    """Extract root domain from a full domain string."""
    # Remove protocol if present
    if "://" in domain:
        domain = urlparse(domain).netloc or domain
    # Get last 2 parts (e.g. semrush.com from developer.semrush.com)
    parts = domain.lower().strip().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower().strip()


def save_scan_results(domain: str, technologies: list, findings: list, false_positives: list,
                      waf_detected: str = "", waf_bypass_success: int = 0, waf_bypass_total: int = 0):
    """
    Save scan results to learning memory.

    Args:
        domain: Scanned domain
        technologies: Detected tech stack
        findings: List of real (verified) findings
        false_positives: List of findings that were false positives
        waf_detected: WAF name if detected
        waf_bypass_success: Number of successful WAF bypasses
        waf_bypass_total: Total WAF bypass attempts
    """
    mem = _load_memory()
    root = _extract_root_domain(domain)

    # Categorize findings by attack type
    real_attacks = {}
    for f in findings:
        ftype = _normalize_attack_type(f.get("type", "unknown"))
        real_attacks[ftype] = real_attacks.get(ftype, 0) + 1

    fp_attacks = {}
    for f in false_positives:
        if isinstance(f, dict):
            ftype = _normalize_attack_type(f.get("type", "unknown"))
        else:
            ftype = _normalize_attack_type(str(f))
        fp_attacks[ftype] = fp_attacks.get(ftype, 0) + 1

    # Build domain record
    domain_record = mem["domains"].get(root, {
        "scans": [],
        "tech_stack": [],
        "real_findings_by_type": {},
        "false_positives_by_type": {},
        "waf_history": [],
    })

    # Update tech stack (merge with existing)
    existing_techs = set(t.lower() for t in domain_record.get("tech_stack", []))
    new_techs = set(t.lower() for t in technologies)
    domain_record["tech_stack"] = sorted(existing_techs | new_techs)

    # Merge finding counts
    for attack, count in real_attacks.items():
        current = domain_record["real_findings_by_type"].get(attack, 0)
        domain_record["real_findings_by_type"][attack] = current + count

    for attack, count in fp_attacks.items():
        current = domain_record["false_positives_by_type"].get(attack, 0)
        domain_record["false_positives_by_type"][attack] = current + count

    # WAF history
    if waf_detected:
        domain_record["waf_history"].append({
            "waf": waf_detected,
            "bypass_success": waf_bypass_success,
            "bypass_total": waf_bypass_total,
            "date": time.strftime("%Y-%m-%d"),
        })
        # Keep last 10 WAF records
        domain_record["waf_history"] = domain_record["waf_history"][-10:]

    # Scan record
    domain_record["scans"].append({
        "date": time.strftime("%Y-%m-%d %H:%M"),
        "subdomain": domain.lower(),
        "real_findings": len(findings),
        "false_positives": len(false_positives),
        "tech_stack": [t.lower() for t in technologies],
    })
    # Keep last 20 scans
    domain_record["scans"] = domain_record["scans"][-20:]

    mem["domains"][root] = domain_record

    # Update global stats
    mem["global_stats"]["total_scans"] = mem["global_stats"].get("total_scans", 0) + 1
    mem["global_stats"]["total_fp_learned"] = mem["global_stats"].get("total_fp_learned", 0) + len(false_positives)

    _save_memory(mem)


def get_attack_priority(domain: str, technologies: list) -> list:
    """
    Get attacks sorted by likelihood of success based on past scans and tech stack.

    Args:
        domain: Target domain
        technologies: Detected technologies

    Returns:
        List of attack type strings sorted by priority (highest first)
    """
    mem = _load_memory()
    root = _extract_root_domain(domain)

    scores = {attack: 50.0 for attack in DEFAULT_ATTACK_PRIORITY}  # Base score for all

    # Factor 1: Past scan results for this domain
    domain_data = mem["domains"].get(root, {})
    real_findings = domain_data.get("real_findings_by_type", {})
    fp_findings = domain_data.get("false_positives_by_type", {})

    for attack in scores:
        reals = real_findings.get(attack, 0)
        fps = fp_findings.get(attack, 0)

        if reals > 0:
            # This attack has found real vulns before -- boost priority
            scores[attack] += 30 + (min(reals, 5) * 5)

        if fps > 0 and reals == 0:
            # Only false positives, no real findings -- deprioritize
            scores[attack] -= 20 + (min(fps, 5) * 3)

    # Factor 2: Tech stack affinity
    tech_lower = [t.lower() for t in technologies]
    tech_boost = set()
    for tech in tech_lower:
        affinities = TECH_ATTACK_AFFINITY.get(tech, [])
        for attack in affinities:
            tech_boost.add(attack)

    for attack in tech_boost:
        if attack in scores:
            scores[attack] += 20

    # Factor 3: WAF history -- if WAF consistently blocks, deprioritize blocked attacks
    waf_history = domain_data.get("waf_history", [])
    if waf_history:
        latest_waf = waf_history[-1]
        total = latest_waf.get("bypass_total", 0)
        success = latest_waf.get("bypass_success", 0)
        if total > 0 and success == 0:
            # WAF blocks everything -- deprioritize payload-heavy attacks
            for attack in ["sqli", "xss", "ssti", "xxe", "deser"]:
                if attack in scores:
                    scores[attack] -= 15

    # Sort by score descending
    sorted_attacks = sorted(scores.keys(), key=lambda a: scores[a], reverse=True)

    return sorted_attacks


def _normalize_attack_type(vuln_type: str) -> str:
    """Normalize a finding type to a standard attack category."""
    vt = vuln_type.lower()

    # Check oauth/2fa BEFORE redirect (since "OAuth Open Redirect" contains both)
    if "oauth" in vt or "2fa" in vt or "otp" in vt:
        return "oauth"
    if "xss" in vt:
        return "xss"
    if "nosql" in vt:
        return "nosql"
    if "sql" in vt:
        return "sqli"
    if "ssti" in vt or "template" in vt:
        return "ssti"
    if "ssrf" in vt:
        return "ssrf"
    if "cors" in vt:
        return "cors"
    if "redirect" in vt:
        return "open_redirect"
    if "idor" in vt or "broken access" in vt:
        return "idor"
    if "path traversal" in vt or "lfi" in vt:
        return "path_traversal"
    if "jwt" in vt:
        return "jwt"
    if "xxe" in vt:
        return "xxe"
    if "graphql" in vt:
        return "graphql"
    if "upload" in vt:
        return "upload"
    if "prototype" in vt:
        return "prototype_pollution"
    if "race" in vt:
        return "race_condition"
    if "deser" in vt:
        return "deser"
    if "log4" in vt:
        return "log4shell"
    if "payment" in vt:
        return "payment_logic"
    return "other"


def get_learning_stats() -> dict:
    """Get overall learning statistics for display."""
    mem = _load_memory()

    total_domains = len(mem.get("domains", {}))
    total_scans = mem.get("global_stats", {}).get("total_scans", 0)
    total_fp = mem.get("global_stats", {}).get("total_fp_learned", 0)

    # Count total real vs FP findings across all domains
    total_real = 0
    total_fp_findings = 0
    for domain_data in mem.get("domains", {}).values():
        for count in domain_data.get("real_findings_by_type", {}).values():
            total_real += count
        for count in domain_data.get("false_positives_by_type", {}).values():
            total_fp_findings += count

    return {
        "domains_scanned": total_domains,
        "total_scans": total_scans,
        "total_real_findings": total_real,
        "total_false_positives_learned": total_fp,
        "total_fp_findings": total_fp_findings,
    }
