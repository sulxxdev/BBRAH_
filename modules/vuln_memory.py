"""
Bug Bounty Agent - Vulnerability Memory DB
Learns across scans. Remembers what worked on similar tech stacks.
Gets smarter every time it runs.
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

DB_PATH = Path(__file__).parent.parent / "data" / "vuln_memory.json"


def _load_db() -> dict:
    """Load the memory database."""
    if DB_PATH.exists():
        try:
            return json.loads(DB_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "scans": [],
        "tech_vuln_map": {},
        "successful_payloads": {},
        "false_positives": [],
        "waf_bypasses": {},
        "stats": {"total_scans": 0, "total_findings": 0, "total_targets": 0},
    }


def _save_db(db: dict):
    """Save the memory database."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    DB_PATH.write_text(json.dumps(db, indent=2, default=str), encoding="utf-8")


def remember_scan(domain: str, findings: list, technologies: list, waf: str = ""):
    """Store scan results in memory for future learning."""
    db = _load_db()

    scan_record = {
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "finding_count": len(findings),
        "technologies": technologies,
        "waf": waf,
        "finding_types": list(set(f.get("type", "") for f in findings)),
        "severities": {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
            "low": sum(1 for f in findings if f.get("severity") == "low"),
        },
    }
    db["scans"].append(scan_record)
    db["stats"]["total_scans"] += 1
    db["stats"]["total_findings"] += len(findings)

    # Track unique targets
    known_targets = [s["domain"] for s in db["scans"]]
    db["stats"]["total_targets"] = len(set(known_targets))

    # Map technologies to vulnerability types
    for tech in technologies:
        tech_key = str(tech).lower()
        if tech_key not in db["tech_vuln_map"]:
            db["tech_vuln_map"][tech_key] = {"vulns": {}, "scan_count": 0}
        db["tech_vuln_map"][tech_key]["scan_count"] += 1

        for f in findings:
            vtype = f.get("type", "")
            if vtype:
                db["tech_vuln_map"][tech_key]["vulns"][vtype] = (
                    db["tech_vuln_map"][tech_key]["vulns"].get(vtype, 0) + 1
                )

    # Store successful payloads by vuln type
    for f in findings:
        vtype = f.get("type", "")
        payload = f.get("payload", "")
        if vtype and payload:
            if vtype not in db["successful_payloads"]:
                db["successful_payloads"][vtype] = []
            if payload not in db["successful_payloads"][vtype]:
                db["successful_payloads"][vtype].append(payload)
                # Keep only last 20 per type
                db["successful_payloads"][vtype] = db["successful_payloads"][vtype][-20:]

    # Store WAF bypasses
    if waf:
        waf_key = waf.lower()
        if waf_key not in db["waf_bypasses"]:
            db["waf_bypasses"][waf_key] = []
        for f in findings:
            if "XSS" in f.get("type", "") or "SQLi" in f.get("type", ""):
                payload = f.get("payload", "")
                if payload and payload not in db["waf_bypasses"][waf_key]:
                    db["waf_bypasses"][waf_key].append(payload)

    _save_db(db)
    return scan_record


def get_priority_attacks(technologies: list) -> list:
    """Based on past scans, suggest which attacks to prioritize for this tech stack."""
    db = _load_db()
    priorities = {}

    for tech in technologies:
        tech_key = str(tech).lower()
        if tech_key in db["tech_vuln_map"]:
            for vtype, count in db["tech_vuln_map"][tech_key]["vulns"].items():
                priorities[vtype] = priorities.get(vtype, 0) + count

    # Sort by frequency
    sorted_priorities = sorted(priorities.items(), key=lambda x: -x[1])
    return [{"vuln_type": vt, "past_hits": count} for vt, count in sorted_priorities[:20]]


def get_proven_payloads(vuln_type: str) -> list:
    """Get payloads that worked before for this vuln type."""
    db = _load_db()
    return db.get("successful_payloads", {}).get(vuln_type, [])


def get_waf_bypasses(waf_name: str) -> list:
    """Get bypasses that worked against this WAF before."""
    db = _load_db()
    return db.get("waf_bypasses", {}).get(waf_name.lower(), [])


def mark_false_positive(domain: str, vuln_type: str, location: str):
    """Mark a finding as false positive so we skip it next time."""
    db = _load_db()
    fp = {"domain": domain, "type": vuln_type, "location": location, "timestamp": datetime.now().isoformat()}
    db["false_positives"].append(fp)
    _save_db(db)


def is_false_positive(domain: str, vuln_type: str, location: str) -> bool:
    """Check if a finding was previously marked as false positive."""
    db = _load_db()
    for fp in db["false_positives"]:
        if fp["domain"] == domain and fp["type"] == vuln_type and fp["location"] == location:
            return True
    return False


def get_scan_history(domain: str = None) -> list:
    """Get scan history for a domain or all domains."""
    db = _load_db()
    if domain:
        return [s for s in db["scans"] if s["domain"] == domain]
    return db["scans"]


def get_stats() -> dict:
    """Get overall memory stats."""
    db = _load_db()
    return {
        "total_scans": db["stats"]["total_scans"],
        "total_findings": db["stats"]["total_findings"],
        "total_targets": db["stats"]["total_targets"],
        "tech_profiles": len(db["tech_vuln_map"]),
        "known_payloads": sum(len(v) for v in db["successful_payloads"].values()),
        "waf_profiles": len(db["waf_bypasses"]),
        "false_positives": len(db["false_positives"]),
    }
