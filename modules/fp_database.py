"""
False Positive Database -- Phase 5a of Agent Brain Upgrade.

Persistent database of known false positive patterns.
When a pattern is learned, it's never flagged again.

File: data/false_positives.json
"""

import json
import os
import re
import time
from pathlib import Path

# Database file location
DATA_DIR = Path(__file__).parent.parent / "data"
FP_DB_FILE = DATA_DIR / "false_positives.json"

# Pre-populated false positives from real-world hunting
DEFAULT_FP_DB = {
    "version": 1,
    "entries": [
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "sentry",
            "pattern_type": "contains",
            "domain": "*",
            "reason": "Sentry DSN release IDs look like API keys but are public identifiers",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "GTM-",
            "pattern_type": "contains",
            "domain": "*",
            "reason": "Google Tag Manager container IDs are public, not secrets",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "UA-",
            "pattern_type": "startswith",
            "domain": "*",
            "reason": "Google Analytics tracking IDs are public, not secrets",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "G-",
            "pattern_type": "startswith",
            "domain": "*",
            "reason": "GA4 measurement IDs are public, not secrets",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "SSTI",
            "pattern": "49",
            "pattern_type": "baseline_exists",
            "domain": "*",
            "reason": "Pages naturally containing '49' trigger false SSTI detection with ${7*7}",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "OAuth Open Redirect",
            "pattern": "invalid_request|error=|redirect_uri_mismatch|invalid_client",
            "pattern_type": "regex",
            "domain": "*",
            "reason": "OAuth endpoints that validate client_id show error pages, not actual redirects",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "SQL Injection",
            "pattern": "^sql$",
            "pattern_type": "regex_evidence",
            "domain": "*",
            "reason": "The word 'sql' appearing in page content is not an SQL error -- it's just text",
            "added": "2026-04-15",
            "source": "semrush.com scan"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "abcdefghijklmnop",
            "pattern_type": "contains",
            "domain": "*",
            "reason": "Alphabet/charset strings that look like hex keys",
            "added": "2026-04-15",
            "source": "common pattern"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "0123456789",
            "pattern_type": "contains",
            "domain": "*",
            "reason": "Numeric charset strings that look like API keys",
            "added": "2026-04-15",
            "source": "common pattern"
        },
        {
            "finding_type": "Hardcoded API Key in JS",
            "pattern": "pk_test_|sk_test_",
            "pattern_type": "regex",
            "domain": "*",
            "reason": "Stripe test-mode keys are not sensitive -- only live keys matter",
            "added": "2026-04-15",
            "source": "common pattern"
        },
    ]
}


def _ensure_data_dir():
    """Create data directory if it doesn't exist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_fp_db() -> dict:
    """
    Load the false positive database from disk.
    Creates default DB if file doesn't exist.

    Returns:
        dict with 'version' and 'entries' keys
    """
    _ensure_data_dir()

    if not FP_DB_FILE.exists():
        # Create with defaults
        save_fp_db(DEFAULT_FP_DB)
        return DEFAULT_FP_DB.copy()

    try:
        with open(FP_DB_FILE, "r", encoding="utf-8") as f:
            db = json.load(f)
        # Ensure structure
        if "entries" not in db:
            db["entries"] = []
        if "version" not in db:
            db["version"] = 1
        return db
    except (json.JSONDecodeError, OSError):
        # Corrupted file -- recreate with defaults
        save_fp_db(DEFAULT_FP_DB)
        return DEFAULT_FP_DB.copy()


def save_fp_db(db: dict):
    """Save the false positive database to disk."""
    _ensure_data_dir()
    with open(FP_DB_FILE, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=True, default=str)


def save_false_positive(finding_type: str, pattern: str, domain: str, reason: str,
                        pattern_type: str = "contains", source: str = "scan"):
    """
    Save a new false positive pattern to the database.

    Args:
        finding_type: The vulnerability type (e.g. "SQL Injection", "XSS")
        pattern: The pattern that triggers the false positive
        domain: Domain where this was observed ("*" for global)
        reason: Human-readable explanation
        pattern_type: How to match -- "contains", "regex", "startswith", "regex_evidence", "baseline_exists"
        source: Where this FP was learned from
    """
    db = load_fp_db()

    # Check for duplicates
    for entry in db["entries"]:
        if (entry["finding_type"] == finding_type and
            entry["pattern"] == pattern and
            entry["domain"] == domain):
            # Already exists -- update reason if needed
            entry["reason"] = reason
            entry["updated"] = time.strftime("%Y-%m-%d")
            save_fp_db(db)
            return

    new_entry = {
        "finding_type": finding_type,
        "pattern": pattern,
        "pattern_type": pattern_type,
        "domain": domain,
        "reason": reason,
        "added": time.strftime("%Y-%m-%d"),
        "source": source,
    }

    db["entries"].append(new_entry)
    save_fp_db(db)


def is_known_false_positive(finding_type: str, evidence: str, domain: str) -> bool:
    """
    Check if a finding matches a known false positive pattern.

    Args:
        finding_type: The vulnerability type
        evidence: The evidence string from the finding
        domain: The domain being scanned

    Returns:
        True if this is a known false positive, False otherwise
    """
    db = load_fp_db()
    evidence_lower = evidence.lower()
    finding_type_lower = finding_type.lower()

    for entry in db["entries"]:
        # Check if finding type matches (partial match)
        entry_type_lower = entry["finding_type"].lower()
        if entry_type_lower not in finding_type_lower and finding_type_lower not in entry_type_lower:
            continue

        # Check if domain matches
        entry_domain = entry.get("domain", "*")
        if entry_domain != "*" and entry_domain.lower() != domain.lower():
            continue

        # Check pattern based on pattern_type
        pattern = entry["pattern"]
        pattern_type = entry.get("pattern_type", "contains")

        try:
            if pattern_type == "contains":
                if pattern.lower() in evidence_lower:
                    return True

            elif pattern_type == "startswith":
                if evidence_lower.startswith(pattern.lower()):
                    return True
                # Also check if pattern appears at start of any word in evidence
                words = evidence_lower.split()
                for word in words:
                    if word.startswith(pattern.lower()):
                        return True

            elif pattern_type == "regex":
                if re.search(pattern, evidence, re.IGNORECASE):
                    return True

            elif pattern_type == "regex_evidence":
                # Match against evidence -- for cases like "sql" being just text
                if re.search(pattern, evidence, re.IGNORECASE):
                    # Only match if the evidence is ONLY this pattern (not a real error)
                    # e.g. evidence="sql" matches, evidence="SQL syntax error near" doesn't
                    clean_evidence = re.sub(r'[^a-zA-Z0-9]', '', evidence_lower)
                    clean_pattern = re.sub(r'[^a-zA-Z0-9]', '', pattern.lower().replace('^', '').replace('$', ''))
                    if clean_evidence == clean_pattern:
                        return True

            elif pattern_type == "baseline_exists":
                # This is checked during scanning, not here
                # But if the evidence mentions baseline, check it
                if "baseline" in evidence_lower and pattern.lower() in evidence_lower:
                    return True

        except re.error:
            # Bad regex pattern -- skip
            continue

    return False


def get_fp_stats() -> dict:
    """Get statistics about the false positive database."""
    db = load_fp_db()
    entries = db.get("entries", [])

    types = {}
    domains = set()
    for entry in entries:
        ft = entry.get("finding_type", "unknown")
        types[ft] = types.get(ft, 0) + 1
        domains.add(entry.get("domain", "*"))

    return {
        "total_patterns": len(entries),
        "finding_types": types,
        "domains_covered": len(domains),
        "version": db.get("version", 0),
    }
