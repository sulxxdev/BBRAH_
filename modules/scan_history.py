"""
Bug Bounty Agent - Scan History Module
Track targets over time. Find NEW vulns on rescan.
Diff reports to see what changed.
"""

import json
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

HISTORY_PATH = Path(__file__).parent.parent / "data" / "scan_history.json"


def _load_history() -> dict:
    if HISTORY_PATH.exists():
        try:
            return json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"targets": {}}


def _save_history(db: dict):
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_PATH.write_text(json.dumps(db, indent=2, default=str), encoding="utf-8")


def record_scan(domain: str, findings: list, total_requests: int):
    """Record a scan in history."""
    db = _load_history()

    if domain not in db["targets"]:
        db["targets"][domain] = {"scans": [], "first_scan": datetime.now().isoformat()}

    finding_types = {}
    for f in findings:
        ft = f.get("type", "")
        loc = f.get("location", "")
        key = f"{ft}|{loc}"
        finding_types[key] = {
            "type": ft,
            "severity": f.get("severity", ""),
            "location": loc,
            "cvss": f.get("cvss_score", 0),
        }

    scan = {
        "timestamp": datetime.now().isoformat(),
        "finding_count": len(findings),
        "requests": total_requests,
        "findings_map": finding_types,
        "severities": {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
            "low": sum(1 for f in findings if f.get("severity") == "low"),
        },
    }

    db["targets"][domain]["scans"].append(scan)
    db["targets"][domain]["last_scan"] = datetime.now().isoformat()
    db["targets"][domain]["total_scans"] = len(db["targets"][domain]["scans"])

    _save_history(db)
    return scan


def diff_scans(domain: str) -> dict:
    """Compare latest scan with previous scan. Find new and fixed vulns."""
    db = _load_history()

    if domain not in db["targets"]:
        return {"error": "No history for this domain"}

    scans = db["targets"][domain]["scans"]
    if len(scans) < 2:
        return {"error": "Need at least 2 scans to diff", "scan_count": len(scans)}

    prev = scans[-2]
    curr = scans[-1]

    prev_keys = set(prev["findings_map"].keys())
    curr_keys = set(curr["findings_map"].keys())

    new_findings = curr_keys - prev_keys
    fixed_findings = prev_keys - curr_keys
    persistent = curr_keys & prev_keys

    return {
        "domain": domain,
        "previous_scan": prev["timestamp"],
        "current_scan": curr["timestamp"],
        "new_findings": [curr["findings_map"][k] for k in new_findings],
        "fixed_findings": [prev["findings_map"][k] for k in fixed_findings],
        "persistent_findings": len(persistent),
        "new_count": len(new_findings),
        "fixed_count": len(fixed_findings),
        "trend": "worse" if len(new_findings) > len(fixed_findings) else "better" if len(fixed_findings) > len(new_findings) else "same",
    }


def get_target_history(domain: str) -> dict:
    """Get full scan history for a target."""
    db = _load_history()
    if domain not in db["targets"]:
        return {"error": "No history"}
    target = db["targets"][domain]
    return {
        "domain": domain,
        "first_scan": target.get("first_scan"),
        "last_scan": target.get("last_scan"),
        "total_scans": target.get("total_scans", 0),
        "scans": [
            {
                "timestamp": s["timestamp"],
                "findings": s["finding_count"],
                "requests": s["requests"],
                "severities": s["severities"],
            }
            for s in target["scans"]
        ],
    }


def list_targets() -> list:
    """List all tracked targets."""
    db = _load_history()
    return [
        {
            "domain": domain,
            "total_scans": info.get("total_scans", 0),
            "last_scan": info.get("last_scan"),
            "last_findings": info["scans"][-1]["finding_count"] if info["scans"] else 0,
        }
        for domain, info in db["targets"].items()
    ]
