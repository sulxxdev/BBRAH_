"""
Bug Bounty Agent - Scope Checker
Prevents scanning out-of-scope targets. The #1 rule of bug bounty.
Checks if a domain is in an active bounty program before scanning.
"""

import json
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

SCOPE_FILE = Path(__file__).parent.parent / "data" / "scope.json"

# Known test/practice targets (always allowed)
ALWAYS_ALLOWED = [
    "demo.testfire.net",
    "demo.owasp-juice.shop",
    "juice-shop.herokuapp.com",
    "zero.webappsecurity.com",
    "testphp.vulnweb.com",
    "testaspnet.vulnweb.com",
    "testhtml5.vulnweb.com",
    "hackazon.webscantest.com",
    "crapi.apisec.ai",
    "dvga.globallab.dev",
    "localhost",
    "127.0.0.1",
]

# Domains that should NEVER be scanned
NEVER_SCAN = [
    "google.com", "facebook.com", "amazon.com", "microsoft.com",
    "apple.com", "twitter.com", "github.com", "linkedin.com",
    "instagram.com", "whatsapp.com", "youtube.com", "netflix.com",
    "gov.lk", "gov.uk", "gov.us", "mil",
    # Banks without bounty programs
    "chase.com", "bankofamerica.com", "wellsfargo.com",
]


def _load_scope() -> dict:
    if SCOPE_FILE.exists():
        try:
            return json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"allowed": [], "programs": {}}


def _save_scope(data: dict):
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    SCOPE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def add_to_scope(domain: str, program: str = "manual", notes: str = ""):
    """Add a domain to the allowed scope."""
    data = _load_scope()
    entry = {"domain": domain, "program": program, "notes": notes}
    if not any(d["domain"] == domain for d in data["allowed"]):
        data["allowed"].append(entry)
    _save_scope(data)
    return True


def remove_from_scope(domain: str):
    """Remove a domain from scope."""
    data = _load_scope()
    data["allowed"] = [d for d in data["allowed"] if d["domain"] != domain]
    _save_scope(data)


def check_scope(domain: str) -> dict:
    """
    Check if a domain is safe to scan.
    Returns: {allowed: bool, reason: str, warning: str}
    """
    domain_lower = domain.lower().strip()

    # Always allowed (test targets, localhost)
    for allowed in ALWAYS_ALLOWED:
        if domain_lower == allowed or domain_lower.endswith(f".{allowed}"):
            return {
                "allowed": True,
                "reason": "Known practice/test target",
                "warning": None,
            }

    # Never scan
    for blocked in NEVER_SCAN:
        if domain_lower == blocked or domain_lower.endswith(f".{blocked}"):
            return {
                "allowed": False,
                "reason": f"Domain '{domain}' is in the NEVER-SCAN list. This is a major company/government without explicit bounty scope for this domain.",
                "warning": "Scanning this domain without authorization is ILLEGAL.",
            }

    # Check user-defined scope
    data = _load_scope()
    for entry in data["allowed"]:
        if domain_lower == entry["domain"].lower() or domain_lower.endswith(f".{entry['domain'].lower()}"):
            return {
                "allowed": True,
                "reason": f"In scope for program: {entry.get('program', 'manual')}",
                "warning": None,
            }

    # Unknown domain -- warn but allow with confirmation
    return {
        "allowed": True,
        "reason": "Domain not in known scope or blocklist",
        "warning": f"WARNING: '{domain}' is not in your scope list. Make sure you have WRITTEN AUTHORIZATION or an active bug bounty program before scanning. Use 'scope add {domain} --program <name>' to add it.",
    }


def list_scope() -> list:
    """List all domains in scope."""
    data = _load_scope()
    result = []
    for d in ALWAYS_ALLOWED:
        result.append({"domain": d, "program": "practice", "type": "always_allowed"})
    for d in data["allowed"]:
        result.append({**d, "type": "user_added"})
    return result
