"""
Scan Learner V2 -- The Agent Brain
===================================
Intelligent learning engine that powers the entire bug bounty agent.
Uses SQLite for persistent storage, tracks patterns, evolves payloads,
profiles targets, plans attacks, calculates ROI, and learns from the community.

Database: bounty-agent/agent_brain.db
"""

import os, sys
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import asyncio
import hashlib
import json
import logging
import re
import sqlite3
import time
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants & paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "agent_brain.db"
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

HACKTIVITY_URL = "https://hackerone.com/hacktivity"
H1_GRAPHQL = "https://hackerone.com/graphql"

# Comprehensive tech-stack to vulnerability affinity map
TECH_VULN_AFFINITY: dict[str, list[str]] = {
    # PHP ecosystem
    "php": ["sqli", "ssti", "path_traversal", "upload", "deser", "xxe", "lfi", "rce"],
    "laravel": ["mass_assignment", "ssti", "sqli", "idor", "deser", "debug_info", "ssrf"],
    "wordpress": ["sqli", "xss", "upload", "path_traversal", "idor", "plugin_vuln", "xxe"],
    "drupal": ["sqli", "xss", "deser", "rce", "path_traversal", "idor"],
    "joomla": ["sqli", "xss", "upload", "lfi", "deser"],
    "symfony": ["ssti", "deser", "ssrf", "path_traversal", "debug_info"],
    "codeigniter": ["sqli", "xss", "csrf", "path_traversal"],
    "cakephp": ["sqli", "mass_assignment", "path_traversal"],

    # Python ecosystem
    "python": ["ssti", "ssrf", "idor", "nosql", "deser", "command_injection"],
    "django": ["ssti", "ssrf", "idor", "cors", "mass_assignment", "path_traversal", "debug_info"],
    "flask": ["ssti", "ssrf", "path_traversal", "debug_info", "command_injection"],
    "fastapi": ["idor", "ssrf", "mass_assignment", "cors", "path_traversal"],

    # JavaScript/Node.js ecosystem
    "node.js": ["nosql", "prototype_pollution", "ssrf", "xss", "command_injection", "path_traversal"],
    "express": ["nosql", "prototype_pollution", "ssrf", "xss", "idor", "path_traversal"],
    "next.js": ["ssrf", "xss", "path_traversal", "idor", "open_redirect"],
    "nuxt": ["ssrf", "xss", "path_traversal", "idor"],
    "angular": ["dom_xss", "open_redirect", "cors", "prototype_pollution"],
    "react": ["dom_xss", "open_redirect", "cors", "idor", "api_misconfig"],

    # Java ecosystem
    "java": ["deser", "sqli", "xxe", "ssti", "rce", "path_traversal", "log4shell"],
    "spring": ["deser", "sqli", "ssti", "ssrf", "mass_assignment", "rce", "log4shell"],
    "struts": ["rce", "ognl_injection", "path_traversal", "deser"],
    "tomcat": ["path_traversal", "deser", "info_disclosure", "upload"],

    # Ruby ecosystem
    "ruby": ["ssti", "deser", "command_injection", "ssrf", "mass_assignment"],
    "rails": ["mass_assignment", "ssti", "sqli", "idor", "deser", "ssrf", "open_redirect"],

    # .NET ecosystem
    ".net": ["deser", "sqli", "xxe", "path_traversal", "viewstate_attack"],
    "asp.net": ["deser", "sqli", "xxe", "path_traversal", "viewstate_attack", "padding_oracle"],

    # Go ecosystem
    "go": ["ssrf", "path_traversal", "idor", "race_condition", "cors"],
    "gin": ["ssrf", "path_traversal", "idor", "race_condition"],

    # Infrastructure
    "nginx": ["path_traversal", "header_injection", "request_smuggling", "misconfig"],
    "apache": ["path_traversal", "header_injection", "request_smuggling", "misconfig", "mod_cgi"],
    "iis": ["path_traversal", "short_filename", "header_injection"],
    "cloudflare": ["waf_bypass", "cache_deception", "origin_exposure"],
    "aws": ["ssrf", "s3_misconfig", "iam_misconfig", "metadata_exposure"],
    "docker": ["container_escape", "misconfig", "ssrf"],
    "kubernetes": ["misconfig", "ssrf", "idor", "info_disclosure"],

    # Databases
    "mysql": ["sqli", "blind_sqli", "time_sqli"],
    "postgresql": ["sqli", "blind_sqli", "time_sqli", "stacked_queries"],
    "mongodb": ["nosql", "idor", "injection"],
    "redis": ["ssrf", "injection", "misconfig"],
    "elasticsearch": ["injection", "ssrf", "info_disclosure"],

    # CMS / Platforms
    "shopify": ["xss", "idor", "open_redirect", "logic_flaw"],
    "magento": ["sqli", "xss", "rce", "deser", "idor"],
    "graphql": ["idor", "info_disclosure", "injection", "dos", "batching_attack"],
}

# WAF-specific bypass strategies ordered by effectiveness
WAF_BYPASS_STRATEGIES: dict[str, list[str]] = {
    "cloudflare": [
        "url_encode", "double_url_encode", "unicode_normalize",
        "html_entity", "case_variation", "comment_insertion",
        "chunk_encoding", "null_byte", "multiline_payload",
        "header_pollution", "path_normalization",
    ],
    "akamai": [
        "url_encode", "double_url_encode", "unicode_normalize",
        "case_variation", "comment_insertion", "whitespace_variation",
        "parameter_pollution", "encoding_chain",
    ],
    "aws_waf": [
        "url_encode", "unicode_normalize", "case_variation",
        "comment_insertion", "json_payload", "multipart_boundary",
        "chunk_encoding",
    ],
    "imperva": [
        "double_url_encode", "unicode_normalize", "html_entity",
        "case_variation", "null_byte", "comment_insertion",
        "header_smuggling",
    ],
    "modsecurity": [
        "url_encode", "double_url_encode", "unicode_normalize",
        "case_variation", "comment_insertion", "sql_comment_bypass",
        "whitespace_variation",
    ],
    "sucuri": [
        "url_encode", "unicode_normalize", "case_variation",
        "comment_insertion", "encoding_chain",
    ],
    "f5_big_ip": [
        "url_encode", "double_url_encode", "unicode_normalize",
        "case_variation", "chunk_encoding", "parameter_pollution",
    ],
    "unknown": [
        "url_encode", "double_url_encode", "unicode_normalize",
        "html_entity", "case_variation", "comment_insertion",
        "null_byte",
    ],
    "none": [],  # No WAF -- raw payloads work
}

# Attack plan templates based on tech stack combinations
ATTACK_PLAN_TEMPLATES: dict[str, list[str]] = {
    "wordpress+php": [
        "plugin_vuln", "sqli", "xss", "upload", "path_traversal",
        "idor", "xxe", "csrf", "deser",
    ],
    "react+node.js": [
        "api_fuzzing", "idor", "jwt_attack", "ssrf",
        "prototype_pollution", "nosql", "cors", "open_redirect",
    ],
    "angular+node.js": [
        "dom_xss", "api_fuzzing", "idor", "ssrf",
        "prototype_pollution", "nosql", "cors",
    ],
    "django+python": [
        "ssti", "ssrf", "idor", "cors", "mass_assignment",
        "path_traversal", "debug_info", "sqli",
    ],
    "flask+python": [
        "ssti", "ssrf", "path_traversal", "debug_info",
        "command_injection", "idor",
    ],
    "laravel+php": [
        "mass_assignment", "ssti", "sqli", "idor", "deser",
        "debug_info", "ssrf", "upload", "xss",
    ],
    "spring+java": [
        "deser", "sqli", "ssti", "ssrf", "mass_assignment",
        "rce", "log4shell", "xxe", "idor",
    ],
    "rails+ruby": [
        "mass_assignment", "ssti", "sqli", "idor", "deser",
        "ssrf", "open_redirect", "xss",
    ],
    ".net+iis": [
        "deser", "sqli", "xxe", "path_traversal",
        "viewstate_attack", "padding_oracle", "header_injection",
    ],
    "graphql+any": [
        "idor", "info_disclosure", "injection", "dos",
        "batching_attack", "introspection_leak",
    ],
}

# Vulnerability type to estimated bounty range
VULN_BOUNTY_ESTIMATES: dict[str, tuple[int, int]] = {
    "rce": (5000, 50000),
    "sqli": (2000, 15000),
    "ssrf": (1500, 10000),
    "idor": (1000, 8000),
    "xss": (500, 5000),
    "ssti": (2000, 12000),
    "deser": (3000, 20000),
    "xxe": (2000, 10000),
    "path_traversal": (1000, 7000),
    "lfi": (1000, 7000),
    "open_redirect": (200, 1500),
    "cors": (300, 2000),
    "csrf": (200, 1500),
    "nosql": (1500, 8000),
    "jwt_attack": (1000, 6000),
    "upload": (1500, 10000),
    "mass_assignment": (1000, 5000),
    "prototype_pollution": (1000, 6000),
    "race_condition": (500, 5000),
    "command_injection": (3000, 20000),
    "log4shell": (5000, 25000),
    "oauth": (1000, 8000),
    "logic_flaw": (500, 10000),
    "info_disclosure": (200, 2000),
    "debug_info": (200, 1000),
    "dom_xss": (500, 5000),
    "request_smuggling": (2000, 15000),
    "cache_deception": (1000, 5000),
    "header_injection": (500, 3000),
    "waf_bypass": (500, 3000),
    "api_misconfig": (500, 3000),
    "misconfig": (200, 2000),
    "plugin_vuln": (500, 5000),
    "s3_misconfig": (1000, 5000),
}

# All known vulnerability types
ALL_VULN_TYPES: list[str] = sorted(set(
    vtype
    for vtypes in TECH_VULN_AFFINITY.values()
    for vtype in vtypes
) | set(VULN_BOUNTY_ESTIMATES.keys()))


# ===================================================================
# Database Initialization & Management
# ===================================================================

def _get_db() -> sqlite3.Connection:
    """Get a SQLite connection with WAL mode for concurrent reads."""
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_database() -> None:
    """Create all tables if they don't exist."""
    conn = _get_db()
    try:
        conn.executescript("""
            -- Pattern recognition: tech stack to vuln correlations
            CREATE TABLE IF NOT EXISTS tech_vuln_correlation (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tech_stack TEXT NOT NULL,
                vuln_type TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                successes INTEGER DEFAULT 0,
                last_updated TEXT,
                UNIQUE(tech_stack, vuln_type)
            );

            -- Payload effectiveness tracking per WAF
            CREATE TABLE IF NOT EXISTS payload_effectiveness (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload_hash TEXT NOT NULL,
                payload_text TEXT NOT NULL,
                waf_type TEXT NOT NULL DEFAULT 'unknown',
                vuln_type TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                successes INTEGER DEFAULT 0,
                blocks INTEGER DEFAULT 0,
                last_encoding TEXT DEFAULT 'raw',
                last_used TEXT,
                UNIQUE(payload_hash, waf_type)
            );

            -- Target profiles
            CREATE TABLE IF NOT EXISTS target_profile (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                tech_stack TEXT DEFAULT '[]',
                waf_type TEXT DEFAULT 'unknown',
                open_ports TEXT DEFAULT '[]',
                found_endpoints TEXT DEFAULT '[]',
                past_findings TEXT DEFAULT '[]',
                defense_level INTEGER DEFAULT 5,
                last_scan_date TEXT,
                first_scan_date TEXT,
                total_scans INTEGER DEFAULT 0,
                notes TEXT DEFAULT '',
                profile_data TEXT DEFAULT '{}'
            );

            -- Scan results history for diff
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                findings TEXT DEFAULT '[]',
                endpoints TEXT DEFAULT '[]',
                tech_stack TEXT DEFAULT '[]',
                summary TEXT DEFAULT '{}',
                scan_duration_seconds REAL DEFAULT 0,
                total_requests INTEGER DEFAULT 0
            );

            -- ROI tracking per program
            CREATE TABLE IF NOT EXISTS program_roi (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_name TEXT NOT NULL UNIQUE,
                platform TEXT DEFAULT 'hackerone',
                total_time_hours REAL DEFAULT 0,
                total_findings INTEGER DEFAULT 0,
                total_bounty_earned REAL DEFAULT 0,
                estimated_bounty REAL DEFAULT 0,
                last_scanned TEXT,
                first_scanned TEXT,
                avg_response_days REAL DEFAULT 0,
                notes TEXT DEFAULT ''
            );

            -- Success rate tracking per vuln type
            CREATE TABLE IF NOT EXISTS vuln_success_rate (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_type TEXT NOT NULL UNIQUE,
                attempts INTEGER DEFAULT 0,
                successes INTEGER DEFAULT 0,
                false_positives INTEGER DEFAULT 0,
                last_updated TEXT
            );

            -- Community learning: trending patterns
            CREATE TABLE IF NOT EXISTS community_trends (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                vuln_type TEXT NOT NULL,
                occurrences INTEGER DEFAULT 1,
                source TEXT DEFAULT 'hacktivity',
                first_seen TEXT,
                last_seen TEXT,
                month TEXT,
                UNIQUE(pattern, vuln_type, month)
            );

            -- False positive patterns
            CREATE TABLE IF NOT EXISTS false_positives (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                domain TEXT,
                vuln_type TEXT,
                endpoint TEXT,
                payload TEXT,
                pattern_signature TEXT,
                marked_date TEXT,
                reason TEXT DEFAULT ''
            );

            -- Payload evolution history
            CREATE TABLE IF NOT EXISTS payload_evolution (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_payload TEXT NOT NULL,
                evolved_payload TEXT NOT NULL,
                encoding_chain TEXT NOT NULL,
                waf_type TEXT NOT NULL DEFAULT 'unknown',
                vuln_type TEXT NOT NULL,
                success INTEGER DEFAULT 0,
                created_date TEXT
            );

            -- Trending vulns cache
            CREATE TABLE IF NOT EXISTS trending_vulns_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_type TEXT NOT NULL,
                count INTEGER DEFAULT 0,
                source TEXT DEFAULT 'hacktivity',
                fetched_date TEXT,
                month TEXT,
                UNIQUE(vuln_type, month, source)
            );

            -- Scan timing log
            CREATE TABLE IF NOT EXISTS scan_timing (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                phase TEXT NOT NULL,
                start_time TEXT,
                end_time TEXT,
                duration_seconds REAL DEFAULT 0,
                requests_made INTEGER DEFAULT 0,
                findings_count INTEGER DEFAULT 0,
                scan_date TEXT
            );

            -- Attack priority overrides from community learning
            CREATE TABLE IF NOT EXISTS attack_priority (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_type TEXT NOT NULL UNIQUE,
                priority_score REAL DEFAULT 0.5,
                manual_boost REAL DEFAULT 0,
                community_boost REAL DEFAULT 0,
                success_boost REAL DEFAULT 0,
                trending_boost REAL DEFAULT 0,
                last_updated TEXT
            );

            -- Index for faster lookups
            CREATE INDEX IF NOT EXISTS idx_tech_vuln ON tech_vuln_correlation(tech_stack, vuln_type);
            CREATE INDEX IF NOT EXISTS idx_payload_waf ON payload_effectiveness(waf_type, vuln_type);
            CREATE INDEX IF NOT EXISTS idx_profile_domain ON target_profile(domain);
            CREATE INDEX IF NOT EXISTS idx_scan_history_domain ON scan_history(domain);
            CREATE INDEX IF NOT EXISTS idx_fp_pattern ON false_positives(pattern_signature);
            CREATE INDEX IF NOT EXISTS idx_timing_domain ON scan_timing(domain, scan_date);
            CREATE INDEX IF NOT EXISTS idx_trend_month ON trending_vulns_cache(month);
        """)
        conn.commit()
    finally:
        conn.close()


# Initialize on import
init_database()


# ===================================================================
# A) PATTERN RECOGNITION
# ===================================================================

class PatternRecognition:
    """Track and predict tech_stack → vulnerability correlations."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def record_attempt(self, tech_stack: list[str], vuln_type: str, success: bool) -> None:
        """Record a scan attempt and its result for pattern learning."""
        db = self._db()
        now = datetime.utcnow().isoformat()
        tech_key = self._normalize_tech(tech_stack)

        # Update the specific tech-vuln pair
        existing = db.execute(
            "SELECT id, attempts, successes FROM tech_vuln_correlation WHERE tech_stack = ? AND vuln_type = ?",
            (tech_key, vuln_type)
        ).fetchone()

        if existing:
            new_attempts = existing["attempts"] + 1
            new_successes = existing["successes"] + (1 if success else 0)
            db.execute(
                "UPDATE tech_vuln_correlation SET attempts = ?, successes = ?, last_updated = ? WHERE id = ?",
                (new_attempts, new_successes, now, existing["id"])
            )
        else:
            db.execute(
                "INSERT INTO tech_vuln_correlation (tech_stack, vuln_type, attempts, successes, last_updated) VALUES (?, ?, 1, ?, ?)",
                (tech_key, vuln_type, 1 if success else 0, now)
            )

        # Also record each individual tech component
        for tech in tech_stack:
            t = tech.lower().strip()
            if t == tech_key:
                continue
            existing2 = db.execute(
                "SELECT id, attempts, successes FROM tech_vuln_correlation WHERE tech_stack = ? AND vuln_type = ?",
                (t, vuln_type)
            ).fetchone()
            if existing2:
                db.execute(
                    "UPDATE tech_vuln_correlation SET attempts = attempts + 1, successes = successes + ?, last_updated = ? WHERE id = ?",
                    (1 if success else 0, now, existing2["id"])
                )
            else:
                db.execute(
                    "INSERT INTO tech_vuln_correlation (tech_stack, vuln_type, attempts, successes, last_updated) VALUES (?, ?, 1, ?, ?)",
                    (t, vuln_type, 1 if success else 0, now)
                )
        db.commit()

    def predict_vulns(self, tech_stack: list[str]) -> list[dict]:
        """Predict which vulnerability types are most likely to succeed for a given tech stack.

        Returns a list of dicts sorted by predicted success rate:
        [{"vuln_type": "sqli", "predicted_rate": 0.73, "confidence": "high", "source": "historical"}, ...]
        """
        db = self._db()
        tech_key = self._normalize_tech(tech_stack)
        predictions: dict[str, dict] = {}

        # 1. Check historical data for the exact combo
        rows = db.execute(
            "SELECT vuln_type, attempts, successes FROM tech_vuln_correlation WHERE tech_stack = ?",
            (tech_key,)
        ).fetchall()

        for row in rows:
            rate = row["successes"] / max(row["attempts"], 1)
            confidence = "high" if row["attempts"] >= 10 else "medium" if row["attempts"] >= 3 else "low"
            predictions[row["vuln_type"]] = {
                "vuln_type": row["vuln_type"],
                "predicted_rate": rate,
                "confidence": confidence,
                "source": "historical_combo",
                "attempts": row["attempts"],
                "successes": row["successes"],
            }

        # 2. Check individual tech components
        for tech in tech_stack:
            t = tech.lower().strip()
            rows2 = db.execute(
                "SELECT vuln_type, attempts, successes FROM tech_vuln_correlation WHERE tech_stack = ?",
                (t,)
            ).fetchall()
            for row in rows2:
                vt = row["vuln_type"]
                if vt in predictions:
                    # Blend with existing - higher weight for combo
                    existing_rate = predictions[vt]["predicted_rate"]
                    component_rate = row["successes"] / max(row["attempts"], 1)
                    predictions[vt]["predicted_rate"] = existing_rate * 0.7 + component_rate * 0.3
                else:
                    rate = row["successes"] / max(row["attempts"], 1)
                    confidence = "medium" if row["attempts"] >= 5 else "low"
                    predictions[vt] = {
                        "vuln_type": vt,
                        "predicted_rate": rate,
                        "confidence": confidence,
                        "source": f"historical_component:{t}",
                        "attempts": row["attempts"],
                        "successes": row["successes"],
                    }

        # 3. Fill in from static affinity map for techs with no history
        for tech in tech_stack:
            t = tech.lower().strip()
            if t in TECH_VULN_AFFINITY:
                affinities = TECH_VULN_AFFINITY[t]
                for i, vt in enumerate(affinities):
                    if vt not in predictions:
                        # Assign a decreasing default score based on position in the list
                        default_rate = max(0.1, 0.8 - (i * 0.08))
                        predictions[vt] = {
                            "vuln_type": vt,
                            "predicted_rate": default_rate,
                            "confidence": "static",
                            "source": f"affinity_map:{t}",
                            "attempts": 0,
                            "successes": 0,
                        }

        # 4. Sort by predicted rate descending
        result = sorted(predictions.values(), key=lambda x: x["predicted_rate"], reverse=True)
        return result

    def get_correlation_matrix(self) -> dict[str, dict[str, float]]:
        """Get the full correlation matrix: tech_stack -> {vuln_type: success_rate}."""
        db = self._db()
        rows = db.execute(
            "SELECT tech_stack, vuln_type, attempts, successes FROM tech_vuln_correlation WHERE attempts > 0"
        ).fetchall()

        matrix: dict[str, dict[str, float]] = {}
        for row in rows:
            ts = row["tech_stack"]
            if ts not in matrix:
                matrix[ts] = {}
            matrix[ts][row["vuln_type"]] = row["successes"] / max(row["attempts"], 1)
        return matrix

    def update_after_scan(self, tech_stack: list[str], results: dict[str, dict]) -> None:
        """Batch update correlations after a scan completes.

        results format: {"sqli": {"attempted": True, "found": False}, "xss": {"attempted": True, "found": True}, ...}
        """
        for vuln_type, outcome in results.items():
            if outcome.get("attempted", False):
                self.record_attempt(tech_stack, vuln_type, outcome.get("found", False))

    @staticmethod
    def _normalize_tech(tech_stack: list[str]) -> str:
        """Normalize tech stack to a consistent string key."""
        return "+".join(sorted(t.lower().strip() for t in tech_stack if t.strip()))


# ===================================================================
# B) PAYLOAD EVOLUTION
# ===================================================================

class PayloadEvolution:
    """Track payload effectiveness and evolve payloads to bypass WAFs."""

    # Encoding functions
    ENCODERS = {
        "url_encode": lambda s: urllib.parse.quote(s, safe=""),
        "double_url_encode": lambda s: urllib.parse.quote(urllib.parse.quote(s, safe=""), safe=""),
        "unicode_normalize": lambda s: PayloadEvolution._unicode_encode(s),
        "html_entity": lambda s: PayloadEvolution._html_entity_encode(s),
        "case_variation": lambda s: PayloadEvolution._case_vary(s),
        "comment_insertion": lambda s: PayloadEvolution._insert_comments(s),
        "null_byte": lambda s: PayloadEvolution._null_byte_inject(s),
        "whitespace_variation": lambda s: PayloadEvolution._whitespace_vary(s),
        "chunk_encoding": lambda s: PayloadEvolution._chunk_encode(s),
        "sql_comment_bypass": lambda s: PayloadEvolution._sql_comment_bypass(s),
        "multiline_payload": lambda s: PayloadEvolution._multiline(s),
        "parameter_pollution": lambda s: PayloadEvolution._param_pollute(s),
        "json_payload": lambda s: PayloadEvolution._json_wrap(s),
        "encoding_chain": lambda s: urllib.parse.quote(PayloadEvolution._html_entity_encode(s), safe=""),
        "header_smuggling": lambda s: PayloadEvolution._header_smuggle(s),
        "header_pollution": lambda s: s,  # applied at request level
        "path_normalization": lambda s: PayloadEvolution._path_normalize(s),
        "multipart_boundary": lambda s: s,  # applied at request level
    }

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _hash_payload(payload: str) -> str:
        return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]

    @staticmethod
    def _unicode_encode(s: str) -> str:
        """Convert characters to Unicode escape sequences."""
        result = []
        for ch in s:
            if ch.isalpha():
                result.append(f"\\u{ord(ch):04x}")
            else:
                result.append(ch)
        return "".join(result)

    @staticmethod
    def _html_entity_encode(s: str) -> str:
        """Convert characters to HTML numeric entities."""
        result = []
        for ch in s:
            if ch.isalpha() or ch in "<>'\"&/":
                result.append(f"&#{ord(ch)};")
            else:
                result.append(ch)
        return "".join(result)

    @staticmethod
    def _case_vary(s: str) -> str:
        """Alternate case for WAF bypass (e.g., SeLeCt, ScRiPt)."""
        result = []
        upper = False
        for ch in s:
            if ch.isalpha():
                result.append(ch.upper() if upper else ch.lower())
                upper = not upper
            else:
                result.append(ch)
        return "".join(result)

    @staticmethod
    def _insert_comments(s: str) -> str:
        """Insert SQL/HTML comments to break WAF pattern matching."""
        # For SQL-like payloads
        if any(kw in s.lower() for kw in ["select", "union", "insert", "update", "delete", "drop"]):
            for kw in ["SELECT", "UNION", "FROM", "WHERE", "AND", "OR", "INSERT", "UPDATE", "DELETE"]:
                s = re.sub(
                    re.escape(kw),
                    lambda m: "/**/".join(m.group(0)),
                    s,
                    flags=re.IGNORECASE
                )
            return s
        # For HTML/JS payloads
        if "<script" in s.lower():
            return s.replace("<script", "<scr<!---->ipt").replace("</script", "</scr<!---->ipt")
        return s

    @staticmethod
    def _null_byte_inject(s: str) -> str:
        """Insert null bytes at strategic positions."""
        if "<" in s:
            return s.replace("<", "%00<")
        return s + "%00"

    @staticmethod
    def _whitespace_vary(s: str) -> str:
        """Use alternative whitespace characters."""
        alternatives = ["\t", "\n", "\r", "\x0b", "\x0c", "/**/", "%09", "%0a", "%0d"]
        idx = 0
        result = []
        for ch in s:
            if ch == " ":
                result.append(alternatives[idx % len(alternatives)])
                idx += 1
            else:
                result.append(ch)
        return "".join(result)

    @staticmethod
    def _chunk_encode(s: str) -> str:
        """Simulate chunked transfer encoding style."""
        chunks = [s[i:i + 3] for i in range(0, len(s), 3)]
        return "".join(f"{len(c):x}\r\n{c}\r\n" for c in chunks) + "0\r\n\r\n"

    @staticmethod
    def _sql_comment_bypass(s: str) -> str:
        """Use MySQL-style conditional comments for bypass."""
        s = re.sub(r"\bUNION\b", "/*!UNION*/", s, flags=re.IGNORECASE)
        s = re.sub(r"\bSELECT\b", "/*!SELECT*/", s, flags=re.IGNORECASE)
        s = re.sub(r"\bFROM\b", "/*!FROM*/", s, flags=re.IGNORECASE)
        s = re.sub(r"\bWHERE\b", "/*!WHERE*/", s, flags=re.IGNORECASE)
        return s

    @staticmethod
    def _multiline(s: str) -> str:
        """Split payload across multiple lines."""
        if ">" in s:
            return s.replace(">", ">\n")
        return s.replace(" ", "\n")

    @staticmethod
    def _param_pollute(s: str) -> str:
        """HTTP parameter pollution variant."""
        return f"{s}&_={s}"

    @staticmethod
    def _json_wrap(s: str) -> str:
        """Wrap payload in JSON structure."""
        escaped = s.replace('"', '\\"')
        return f'{{"value":"{escaped}"}}'

    @staticmethod
    def _header_smuggle(s: str) -> str:
        """Use CRLF injection style."""
        return f"{s}\r\nX-Ignore: 1"

    @staticmethod
    def _path_normalize(s: str) -> str:
        """Use path normalization tricks."""
        return s.replace("/", "/%2e/")

    def record_payload_result(
        self, payload: str, waf_type: str, vuln_type: str, blocked: bool, success: bool
    ) -> None:
        """Record whether a payload was blocked or succeeded against a WAF."""
        db = self._db()
        now = datetime.utcnow().isoformat()
        p_hash = self._hash_payload(payload)

        existing = db.execute(
            "SELECT id, attempts, successes, blocks FROM payload_effectiveness WHERE payload_hash = ? AND waf_type = ?",
            (p_hash, waf_type)
        ).fetchone()

        if existing:
            db.execute(
                """UPDATE payload_effectiveness 
                   SET attempts = attempts + 1, 
                       successes = successes + ?,
                       blocks = blocks + ?,
                       last_used = ?
                   WHERE id = ?""",
                (1 if success else 0, 1 if blocked else 0, now, existing["id"])
            )
        else:
            db.execute(
                """INSERT INTO payload_effectiveness 
                   (payload_hash, payload_text, waf_type, vuln_type, attempts, successes, blocks, last_used)
                   VALUES (?, ?, ?, ?, 1, ?, ?, ?)""",
                (p_hash, payload[:500], waf_type, vuln_type, 1 if success else 0, 1 if blocked else 0, now)
            )
        db.commit()

    def evolve_payload(self, original: str, waf_type: str, vuln_type: str = "generic") -> list[dict]:
        """Generate evolved variants of a payload to bypass a specific WAF.

        Returns a list of dicts:
        [{"payload": "...", "encoding": "url_encode", "predicted_success": 0.65}, ...]
        """
        waf = waf_type.lower().strip() if waf_type else "unknown"
        strategies = WAF_BYPASS_STRATEGIES.get(waf, WAF_BYPASS_STRATEGIES["unknown"])

        if not strategies:
            # No WAF — just return original
            return [{"payload": original, "encoding": "raw", "predicted_success": 0.9}]

        db = self._db()
        variants: list[dict] = []

        for strategy in strategies:
            encoder = self.ENCODERS.get(strategy)
            if not encoder:
                continue

            try:
                evolved = encoder(original)
            except Exception:
                continue

            # Check historical effectiveness of this encoding against this WAF
            e_hash = self._hash_payload(evolved)
            hist = db.execute(
                """SELECT attempts, successes, blocks FROM payload_effectiveness 
                   WHERE payload_hash = ? AND waf_type = ?""",
                (e_hash, waf)
            ).fetchone()

            if hist and hist["attempts"] > 0:
                # Known payload — use historical success rate
                success_rate = hist["successes"] / hist["attempts"]
                block_rate = hist["blocks"] / hist["attempts"]
                predicted = success_rate * (1 - block_rate * 0.5)
            else:
                # Unknown — check how this encoding strategy performs in general
                general = db.execute(
                    """SELECT SUM(attempts) as total_att, SUM(successes) as total_succ, SUM(blocks) as total_blocks
                       FROM payload_effectiveness
                       WHERE waf_type = ? AND last_encoding = ?""",
                    (waf, strategy)
                ).fetchone()

                if general and general["total_att"] and general["total_att"] > 0:
                    predicted = general["total_succ"] / general["total_att"]
                else:
                    # Default prediction based on position in strategy list
                    idx = strategies.index(strategy)
                    predicted = max(0.1, 0.7 - idx * 0.05)

            variants.append({
                "payload": evolved,
                "encoding": strategy,
                "predicted_success": round(predicted, 3),
                "original": original,
            })

        # Also generate chained encodings (apply multiple in sequence)
        if len(strategies) >= 2:
            for i in range(min(3, len(strategies) - 1)):
                s1, s2 = strategies[i], strategies[i + 1]
                e1 = self.ENCODERS.get(s1)
                e2 = self.ENCODERS.get(s2)
                if e1 and e2:
                    try:
                        chained = e2(e1(original))
                        chain_name = f"{s1}+{s2}"
                        variants.append({
                            "payload": chained,
                            "encoding": chain_name,
                            "predicted_success": round(max(0.05, 0.5 - i * 0.1), 3),
                            "original": original,
                        })
                    except Exception:
                        pass

        # Sort by predicted success rate
        variants.sort(key=lambda x: x["predicted_success"], reverse=True)

        # Record evolution history
        for v in variants[:5]:  # Top 5
            try:
                db.execute(
                    """INSERT OR IGNORE INTO payload_evolution 
                       (original_payload, evolved_payload, encoding_chain, waf_type, vuln_type, created_date)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (original[:200], v["payload"][:500], v["encoding"], waf, vuln_type,
                     datetime.utcnow().isoformat())
                )
            except Exception:
                pass
        db.commit()

        return variants

    def get_best_payloads(self, waf_type: str, vuln_type: str, limit: int = 10) -> list[dict]:
        """Get the historically most successful payloads against a specific WAF and vuln type."""
        db = self._db()
        rows = db.execute(
            """SELECT payload_text, attempts, successes, blocks, last_encoding
               FROM payload_effectiveness
               WHERE waf_type = ? AND vuln_type = ? AND attempts > 0
               ORDER BY (CAST(successes AS REAL) / attempts) DESC
               LIMIT ?""",
            (waf_type, vuln_type, limit)
        ).fetchall()

        return [
            {
                "payload": row["payload_text"],
                "success_rate": row["successes"] / max(row["attempts"], 1),
                "block_rate": row["blocks"] / max(row["attempts"], 1),
                "attempts": row["attempts"],
                "last_encoding": row["last_encoding"],
            }
            for row in rows
        ]

    def get_payload_stats(self, waf_type: str = None) -> dict:
        """Get aggregate payload statistics, optionally filtered by WAF type."""
        db = self._db()
        if waf_type:
            row = db.execute(
                """SELECT COUNT(*) as total, SUM(attempts) as att, SUM(successes) as succ, SUM(blocks) as blk
                   FROM payload_effectiveness WHERE waf_type = ?""",
                (waf_type,)
            ).fetchone()
        else:
            row = db.execute(
                "SELECT COUNT(*) as total, SUM(attempts) as att, SUM(successes) as succ, SUM(blocks) as blk FROM payload_effectiveness"
            ).fetchone()

        return {
            "total_payloads": row["total"] or 0,
            "total_attempts": row["att"] or 0,
            "total_successes": row["succ"] or 0,
            "total_blocks": row["blk"] or 0,
            "overall_success_rate": (row["succ"] or 0) / max(row["att"] or 1, 1),
            "overall_block_rate": (row["blk"] or 0) / max(row["att"] or 1, 1),
        }


# ===================================================================
# C) TARGET PROFILING
# ===================================================================

class TargetProfiler:
    """Build and manage intelligence profiles per domain."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def get_profile(self, domain: str) -> Optional[dict]:
        """Get the full intelligence profile for a domain."""
        db = self._db()
        row = db.execute(
            "SELECT * FROM target_profile WHERE domain = ?", (domain,)
        ).fetchone()

        if not row:
            return None

        profile = {
            "domain": row["domain"],
            "tech_stack": json.loads(row["tech_stack"]) if row["tech_stack"] else [],
            "waf_type": row["waf_type"],
            "open_ports": json.loads(row["open_ports"]) if row["open_ports"] else [],
            "found_endpoints": json.loads(row["found_endpoints"]) if row["found_endpoints"] else [],
            "past_findings": json.loads(row["past_findings"]) if row["past_findings"] else [],
            "defense_level": row["defense_level"],
            "last_scan_date": row["last_scan_date"],
            "first_scan_date": row["first_scan_date"],
            "total_scans": row["total_scans"],
            "notes": row["notes"],
            "extra": json.loads(row["profile_data"]) if row["profile_data"] else {},
        }

        # Enrich with scan history stats
        history = db.execute(
            "SELECT COUNT(*) as cnt, MAX(scan_date) as last, MIN(scan_date) as first FROM scan_history WHERE domain = ?",
            (domain,)
        ).fetchone()
        profile["scan_history_count"] = history["cnt"] if history else 0

        # Get finding trend
        recent_scans = db.execute(
            "SELECT findings FROM scan_history WHERE domain = ? ORDER BY scan_date DESC LIMIT 5",
            (domain,)
        ).fetchall()

        finding_trend = []
        for s in recent_scans:
            findings = json.loads(s["findings"]) if s["findings"] else []
            finding_trend.append(len(findings))
        profile["finding_trend"] = finding_trend  # Most recent first

        return profile

    def update_profile(
        self,
        domain: str,
        tech_stack: list[str] = None,
        waf_type: str = None,
        open_ports: list[int] = None,
        endpoints: list[str] = None,
        findings: list[dict] = None,
        defense_level: int = None,
        notes: str = None,
        extra: dict = None,
    ) -> dict:
        """Create or update a target profile. Returns the updated profile."""
        db = self._db()
        now = datetime.utcnow().isoformat()

        existing = db.execute(
            "SELECT * FROM target_profile WHERE domain = ?", (domain,)
        ).fetchone()

        if existing:
            # Merge data
            current_tech = json.loads(existing["tech_stack"]) if existing["tech_stack"] else []
            current_ports = json.loads(existing["open_ports"]) if existing["open_ports"] else []
            current_endpoints = json.loads(existing["found_endpoints"]) if existing["found_endpoints"] else []
            current_findings = json.loads(existing["past_findings"]) if existing["past_findings"] else []
            current_extra = json.loads(existing["profile_data"]) if existing["profile_data"] else {}

            merged_tech = list(set(current_tech + (tech_stack or [])))
            merged_ports = sorted(set(current_ports + (open_ports or [])))
            merged_endpoints = list(set(current_endpoints + (endpoints or [])))

            # For findings, append new ones (keep last 100)
            if findings:
                for f in findings:
                    f["scan_date"] = now
                current_findings = (current_findings + findings)[-100:]

            if extra:
                current_extra.update(extra)

            db.execute(
                """UPDATE target_profile SET
                    tech_stack = ?,
                    waf_type = COALESCE(?, waf_type),
                    open_ports = ?,
                    found_endpoints = ?,
                    past_findings = ?,
                    defense_level = COALESCE(?, defense_level),
                    last_scan_date = ?,
                    total_scans = total_scans + 1,
                    notes = COALESCE(?, notes),
                    profile_data = ?
                WHERE domain = ?""",
                (
                    json.dumps(merged_tech),
                    waf_type,
                    json.dumps(merged_ports),
                    json.dumps(merged_endpoints[-500:]),  # Keep last 500 endpoints
                    json.dumps(current_findings),
                    defense_level,
                    now,
                    notes,
                    json.dumps(current_extra),
                    domain,
                )
            )
        else:
            # New profile
            initial_findings = []
            if findings:
                for f in findings:
                    f["scan_date"] = now
                initial_findings = findings

            db.execute(
                """INSERT INTO target_profile 
                   (domain, tech_stack, waf_type, open_ports, found_endpoints, past_findings,
                    defense_level, last_scan_date, first_scan_date, total_scans, notes, profile_data)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
                (
                    domain,
                    json.dumps(tech_stack or []),
                    waf_type or "unknown",
                    json.dumps(open_ports or []),
                    json.dumps(endpoints or []),
                    json.dumps(initial_findings),
                    defense_level or 5,
                    now, now,
                    notes or "",
                    json.dumps(extra or {}),
                )
            )
        db.commit()
        return self.get_profile(domain)

    def calculate_defense_level(self, domain: str) -> int:
        """Calculate a defense level (1-10) based on observed characteristics."""
        profile = self.get_profile(domain)
        if not profile:
            return 5

        score = 5  # Baseline

        # WAF presence increases defense
        waf = profile.get("waf_type", "unknown")
        if waf and waf not in ("none", "unknown", ""):
            score += 2
            if waf in ("cloudflare", "akamai", "imperva"):
                score += 1  # Premium WAFs

        # Check past findings (fewer findings = better defense)
        findings_count = len(profile.get("past_findings", []))
        total_scans = profile.get("total_scans", 1)
        findings_per_scan = findings_count / max(total_scans, 1)

        if findings_per_scan < 0.5:
            score += 1
        elif findings_per_scan > 3:
            score -= 2
        elif findings_per_scan > 1.5:
            score -= 1

        # Tech stack considerations
        tech = set(t.lower() for t in profile.get("tech_stack", []))
        if "wordpress" in tech:
            score -= 1  # WP sites tend to be weaker
        if "react" in tech or "angular" in tech:
            score += 1  # Modern SPAs generally better

        return max(1, min(10, score))

    def list_profiles(self, limit: int = 50) -> list[dict]:
        """List all target profiles, ordered by last scan date."""
        db = self._db()
        rows = db.execute(
            "SELECT domain, tech_stack, waf_type, defense_level, last_scan_date, total_scans FROM target_profile ORDER BY last_scan_date DESC LIMIT ?",
            (limit,)
        ).fetchall()

        return [
            {
                "domain": r["domain"],
                "tech_stack": json.loads(r["tech_stack"]) if r["tech_stack"] else [],
                "waf_type": r["waf_type"],
                "defense_level": r["defense_level"],
                "last_scan_date": r["last_scan_date"],
                "total_scans": r["total_scans"],
            }
            for r in rows
        ]

    def compare_profiles(self, domain: str) -> Optional[dict]:
        """Compare current profile with the oldest scan to detect evolution."""
        db = self._db()
        scans = db.execute(
            "SELECT * FROM scan_history WHERE domain = ? ORDER BY scan_date ASC",
            (domain,)
        ).fetchall()

        if len(scans) < 2:
            return None

        oldest = scans[0]
        newest = scans[-1]

        old_tech = set(json.loads(oldest["tech_stack"]) if oldest["tech_stack"] else [])
        new_tech = set(json.loads(newest["tech_stack"]) if newest["tech_stack"] else [])
        old_endpoints = set(json.loads(oldest["endpoints"]) if oldest["endpoints"] else [])
        new_endpoints = set(json.loads(newest["endpoints"]) if newest["endpoints"] else [])
        old_findings = json.loads(oldest["findings"]) if oldest["findings"] else []
        new_findings = json.loads(newest["findings"]) if newest["findings"] else []

        return {
            "domain": domain,
            "period": {"from": oldest["scan_date"], "to": newest["scan_date"]},
            "total_scans": len(scans),
            "tech_added": list(new_tech - old_tech),
            "tech_removed": list(old_tech - new_tech),
            "endpoints_added": len(new_endpoints - old_endpoints),
            "endpoints_removed": len(old_endpoints - new_endpoints),
            "findings_first": len(old_findings),
            "findings_latest": len(new_findings),
            "finding_trend": "improving" if len(new_findings) < len(old_findings)
                            else "degrading" if len(new_findings) > len(old_findings)
                            else "stable",
        }


# ===================================================================
# D) TRENDING VULNERABILITY TRACKER
# ===================================================================

class TrendingTracker:
    """Track trending vulnerability types from HackerOne Hacktivity and community sources."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    async def fetch_hacktivity(self, limit: int = 100) -> list[dict]:
        """Fetch recent Hacktivity reports from HackerOne GraphQL API."""
        query = {
            "operationName": "HacktivityPageQuery",
            "variables": {
                "querystring": "",
                "where": {
                    "report": {
                        "disclosed_at": {"_is_null": False}
                    }
                },
                "orderBy": {"field": "popular", "direction": "DESC"},
                "secureOrderBy": None,
                "count": min(limit, 25),
                "maxShownVoters": 0,
                "cursor": "",
            },
            "query": """
                query HacktivityPageQuery(
                    $querystring: String
                    $orderBy: HacktivityItemOrderInput
                    $secureOrderBy: FiltersSecureOrderInput
                    $where: FiltersHacktivityItemFilterInput
                    $count: Int
                    $cursor: String
                ) {
                    hacktivity_items(
                        first: $count
                        after: $cursor
                        query: $querystring
                        order_by: $orderBy
                        secure_order_by: $secureOrderBy
                        where: $where
                    ) {
                        edges {
                            node {
                                ... on HacktivityItemInterface {
                                    id
                                    type
                                    vote_count
                                    reporter { username }
                                    team { handle name }
                                    disclosed_at
                                    severity_rating
                                    title
                                }
                                ... on Disclosed {
                                    report {
                                        title
                                        substate
                                        weakness {
                                            name
                                            external_id
                                        }
                                        severity_rating
                                        disclosed_at
                                        bounty_awarded_at
                                    }
                                }
                                ... on HackerPublished {
                                    report {
                                        title
                                        substate
                                        weakness {
                                            name
                                            external_id
                                        }
                                        severity_rating
                                    }
                                }
                            }
                        }
                    }
                }
            """,
        }

        reports = []
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
                resp = await client.post(H1_GRAPHQL, json=query, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    edges = (
                        data.get("data", {})
                        .get("hacktivity_items", {})
                        .get("edges", [])
                    )
                    for edge in edges:
                        node = edge.get("node", {})
                        report = node.get("report", {})
                        weakness = report.get("weakness", {}) if report else {}

                        reports.append({
                            "title": report.get("title") or node.get("title", ""),
                            "weakness_name": weakness.get("name", ""),
                            "weakness_id": weakness.get("external_id", ""),
                            "severity": report.get("severity_rating") or node.get("severity_rating", ""),
                            "team": node.get("team", {}).get("handle", ""),
                            "disclosed_at": report.get("disclosed_at") or node.get("disclosed_at", ""),
                            "votes": node.get("vote_count", 0),
                        })
                else:
                    logger.warning(f"Hacktivity fetch returned {resp.status_code}")
        except Exception as e:
            logger.error(f"Failed to fetch hacktivity: {e}")

        return reports

    def _classify_weakness(self, weakness_name: str, title: str) -> str:
        """Classify a weakness name/title into our standardized vuln types."""
        text = f"{weakness_name} {title}".lower()

        classification_map = {
            "xss": ["cross-site scripting", "xss", "stored xss", "reflected xss", "dom-based xss"],
            "sqli": ["sql injection", "sqli", "blind sql"],
            "ssrf": ["server-side request forgery", "ssrf"],
            "idor": ["insecure direct object", "idor", "broken access", "access control", "authorization bypass"],
            "rce": ["remote code execution", "rce", "command injection", "code injection"],
            "ssti": ["server side template", "ssti", "template injection"],
            "xxe": ["xml external", "xxe"],
            "open_redirect": ["open redirect", "url redirect"],
            "cors": ["cross-origin", "cors"],
            "csrf": ["cross-site request forgery", "csrf"],
            "path_traversal": ["path traversal", "directory traversal", "local file inclusion", "lfi"],
            "upload": ["unrestricted upload", "file upload", "upload bypass"],
            "deser": ["deserialization", "insecure deserialization"],
            "jwt_attack": ["jwt", "json web token"],
            "nosql": ["nosql injection", "mongodb injection"],
            "race_condition": ["race condition", "time-of-check"],
            "prototype_pollution": ["prototype pollution"],
            "oauth": ["oauth", "authorization code", "redirect_uri"],
            "info_disclosure": ["information disclosure", "information exposure", "sensitive data", "data exposure"],
            "logic_flaw": ["business logic", "logic flaw", "improper access"],
            "mass_assignment": ["mass assignment", "parameter tampering"],
            "cache_deception": ["cache deception", "cache poisoning", "web cache"],
            "request_smuggling": ["request smuggling", "http desync"],
            "header_injection": ["header injection", "crlf injection", "http response splitting"],
            "log4shell": ["log4j", "log4shell", "jndi"],
            "dom_xss": ["dom-based", "dom xss"],
        }

        for vuln_type, keywords in classification_map.items():
            if any(kw in text for kw in keywords):
                return vuln_type

        return "other"

    async def get_trending_vulns(self, force_refresh: bool = False) -> list[dict]:
        """Get trending vulnerability types for the current month.

        Returns a ranked list:
        [{"vuln_type": "idor", "count": 23, "severity_avg": "high", "trending_score": 0.92}, ...]
        """
        db = self._db()
        current_month = datetime.utcnow().strftime("%Y-%m")

        # Check cache first
        if not force_refresh:
            cached = db.execute(
                "SELECT vuln_type, count FROM trending_vulns_cache WHERE month = ? ORDER BY count DESC",
                (current_month,)
            ).fetchall()

            if cached:
                total = sum(r["count"] for r in cached)
                return [
                    {
                        "vuln_type": r["vuln_type"],
                        "count": r["count"],
                        "trending_score": round(r["count"] / max(total, 1), 3),
                    }
                    for r in cached
                ]

        # Fetch fresh data
        reports = await self.fetch_hacktivity(limit=100)

        # Classify and count
        vuln_counts: Counter = Counter()
        severity_map: dict[str, list[str]] = defaultdict(list)

        for report in reports:
            vuln_type = self._classify_weakness(
                report.get("weakness_name", ""),
                report.get("title", ""),
            )
            if vuln_type != "other":
                vuln_counts[vuln_type] += 1
                sev = report.get("severity", "")
                if sev:
                    severity_map[vuln_type].append(sev)

        # Store in cache
        now = datetime.utcnow().isoformat()
        for vt, count in vuln_counts.items():
            try:
                db.execute(
                    """INSERT OR REPLACE INTO trending_vulns_cache 
                       (vuln_type, count, source, fetched_date, month)
                       VALUES (?, ?, 'hacktivity', ?, ?)""",
                    (vt, count, now, current_month)
                )
            except Exception:
                pass
        db.commit()

        # Build ranked result
        total = sum(vuln_counts.values())
        result = []
        for vt, count in vuln_counts.most_common():
            severities = severity_map.get(vt, [])
            sev_priority = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
            avg_sev = sum(sev_priority.get(s.lower(), 1) for s in severities) / max(len(severities), 1)

            result.append({
                "vuln_type": vt,
                "count": count,
                "trending_score": round(count / max(total, 1), 3),
                "avg_severity_score": round(avg_sev, 2),
                "severity_label": (
                    "critical" if avg_sev >= 3.5 else
                    "high" if avg_sev >= 2.5 else
                    "medium" if avg_sev >= 1.5 else
                    "low"
                ),
            })

        return result

    async def update_trending_cache(self) -> int:
        """Force-refresh the trending cache. Returns number of types tracked."""
        results = await self.get_trending_vulns(force_refresh=True)
        return len(results)


# ===================================================================
# E) ATTACK PATH AI
# ===================================================================

class AttackPathPlanner:
    """Generate intelligent, ordered attack plans based on target profile."""

    def __init__(self):
        self._pattern_engine = PatternRecognition()
        self._trending = TrendingTracker()
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        self._pattern_engine.close()
        self._trending.close()
        if self._conn:
            self._conn.close()
            self._conn = None

    def plan_attack(self, profile: dict, trending_vulns: list[dict] = None) -> list[dict]:
        """Generate an ordered attack plan based on target intelligence.

        Args:
            profile: Target profile dict from TargetProfiler.get_profile()
            trending_vulns: Optional list from TrendingTracker.get_trending_vulns()

        Returns:
            Ordered list of attack phases:
            [{"phase": 1, "vuln_type": "sqli", "priority": 0.95, "reason": "...", "techniques": [...], "skip_reason": None}, ...]
        """
        tech_stack = [t.lower() for t in profile.get("tech_stack", [])]
        waf_type = (profile.get("waf_type", "") or "").lower()
        defense_level = profile.get("defense_level", 5)
        past_findings = profile.get("past_findings", [])
        has_waf = waf_type not in ("none", "unknown", "")

        # Step 1: Get all candidate attack types with scores
        candidates: dict[str, dict] = {}

        # 1a. From pattern recognition (historical data)
        predictions = self._pattern_engine.predict_vulns(tech_stack)
        for pred in predictions:
            vt = pred["vuln_type"]
            candidates[vt] = {
                "vuln_type": vt,
                "historical_score": pred["predicted_rate"],
                "affinity_score": 0.0,
                "trending_score": 0.0,
                "past_success_score": 0.0,
                "waf_penalty": 0.0,
                "defense_penalty": 0.0,
                "reasons": [],
            }
            if pred["source"].startswith("historical"):
                candidates[vt]["reasons"].append(
                    f"Historical success rate: {pred['predicted_rate']:.0%} ({pred.get('attempts', 0)} attempts)"
                )
            elif pred["source"].startswith("affinity"):
                candidates[vt]["reasons"].append(f"Tech affinity: {pred['source']}")

        # 1b. From template matching
        template_key = self._find_best_template(tech_stack)
        if template_key and template_key in ATTACK_PLAN_TEMPLATES:
            template_attacks = ATTACK_PLAN_TEMPLATES[template_key]
            for i, vt in enumerate(template_attacks):
                if vt not in candidates:
                    candidates[vt] = {
                        "vuln_type": vt,
                        "historical_score": 0.0,
                        "affinity_score": 0.0,
                        "trending_score": 0.0,
                        "past_success_score": 0.0,
                        "waf_penalty": 0.0,
                        "defense_penalty": 0.0,
                        "reasons": [],
                    }
                affinity = max(0.1, 0.9 - i * 0.07)
                candidates[vt]["affinity_score"] = max(candidates[vt]["affinity_score"], affinity)
                candidates[vt]["reasons"].append(f"Template match ({template_key}): position {i + 1}")

        # 1c. From tech-specific affinities
        for tech in tech_stack:
            if tech in TECH_VULN_AFFINITY:
                for i, vt in enumerate(TECH_VULN_AFFINITY[tech]):
                    if vt not in candidates:
                        candidates[vt] = {
                            "vuln_type": vt,
                            "historical_score": 0.0,
                            "affinity_score": 0.0,
                            "trending_score": 0.0,
                            "past_success_score": 0.0,
                            "waf_penalty": 0.0,
                            "defense_penalty": 0.0,
                            "reasons": [],
                        }
                    a_score = max(0.1, 0.85 - i * 0.06)
                    if a_score > candidates[vt]["affinity_score"]:
                        candidates[vt]["affinity_score"] = a_score

        # Step 2: Apply trending boost
        if trending_vulns:
            for tv in trending_vulns:
                vt = tv["vuln_type"]
                if vt in candidates:
                    candidates[vt]["trending_score"] = tv.get("trending_score", 0) * 0.3
                    candidates[vt]["reasons"].append(
                        f"Trending: {tv['count']} reports this month (score: {tv['trending_score']:.2f})"
                    )

        # Step 3: Boost types that found vulns in past scans of this target
        past_vuln_types = Counter()
        for f in past_findings:
            vt = f.get("vuln_type") or f.get("type", "")
            if vt:
                past_vuln_types[vt] += 1

        for vt, count in past_vuln_types.items():
            if vt in candidates:
                candidates[vt]["past_success_score"] = min(0.3, count * 0.1)
                candidates[vt]["reasons"].append(f"Found {count}x in past scans")

        # Step 4: Apply WAF penalties
        waf_hard_types = {"xss", "sqli", "ssti", "xxe", "path_traversal", "lfi"}
        waf_easy_types = {"idor", "logic_flaw", "race_condition", "mass_assignment",
                          "oauth", "cors", "open_redirect", "info_disclosure"}

        if has_waf:
            for vt, c in candidates.items():
                if vt in waf_hard_types:
                    c["waf_penalty"] = -0.2
                    c["reasons"].append(f"WAF ({waf_type}) makes {vt} harder")
                elif vt in waf_easy_types:
                    c["reasons"].append(f"WAF doesn't affect {vt}")

        # Step 5: Apply defense level penalty
        if defense_level >= 8:
            for c in candidates.values():
                c["defense_penalty"] = -0.1
        elif defense_level <= 3:
            for c in candidates.values():
                c["defense_penalty"] = 0.05  # Bonus for weak targets

        # Step 6: Calculate final scores
        for vt, c in candidates.items():
            c["final_score"] = (
                c["historical_score"] * 0.35
                + c["affinity_score"] * 0.25
                + c["trending_score"] * 0.15
                + c["past_success_score"] * 0.15
                + c["waf_penalty"]
                + c["defense_penalty"]
                + 0.1  # Base score so nothing goes to zero
            )

        # Step 7: Sort and build phases
        sorted_candidates = sorted(candidates.values(), key=lambda x: x["final_score"], reverse=True)

        phases = []
        for i, c in enumerate(sorted_candidates[:20]):  # Top 20 attack types
            skip_reason = None

            # Check if we should skip this type
            if c["final_score"] < 0.05:
                skip_reason = f"Very low predicted success ({c['final_score']:.2f})"
            elif has_waf and c["vuln_type"] in waf_hard_types and defense_level >= 8:
                skip_reason = f"Strong WAF + high defense level — low ROI for {c['vuln_type']}"

            techniques = self._get_techniques(c["vuln_type"], tech_stack, waf_type)

            phases.append({
                "phase": i + 1,
                "vuln_type": c["vuln_type"],
                "priority": round(c["final_score"], 3),
                "reason": "; ".join(c["reasons"][:3]) if c["reasons"] else "Default affinity",
                "techniques": techniques,
                "skip_reason": skip_reason,
                "estimated_time_min": self._estimate_time(c["vuln_type"], defense_level),
            })

        return phases

    def _find_best_template(self, tech_stack: list[str]) -> Optional[str]:
        """Find the best matching attack plan template for a tech stack."""
        best_match = None
        best_score = 0

        for template_key in ATTACK_PLAN_TEMPLATES:
            parts = template_key.split("+")
            match_count = sum(1 for p in parts if p in tech_stack or p == "any")
            score = match_count / len(parts)
            if score > best_score:
                best_score = score
                best_match = template_key

        return best_match if best_score >= 0.5 else None

    @staticmethod
    def _get_techniques(vuln_type: str, tech_stack: list[str], waf_type: str) -> list[str]:
        """Get specific techniques to try for a given vuln type + tech stack."""
        techniques_db = {
            "sqli": [
                "union_based", "error_based", "blind_boolean", "blind_time",
                "stacked_queries", "out_of_band",
            ],
            "xss": [
                "reflected", "stored", "dom_based", "mutation_xss",
                "polyglot", "csp_bypass",
            ],
            "ssrf": [
                "basic_url", "dns_rebind", "protocol_smuggle",
                "redirect_chain", "cloud_metadata", "internal_port_scan",
            ],
            "idor": [
                "numeric_id_increment", "uuid_enumeration", "parameter_tampering",
                "graphql_node_access", "api_object_reference",
            ],
            "ssti": [
                "jinja2_detection", "twig_detection", "freemarker_detection",
                "velocity_detection", "mako_detection", "expression_language",
            ],
            "rce": [
                "os_command_injection", "code_injection", "deser_gadget",
                "file_upload_exec", "ssti_to_rce",
            ],
            "path_traversal": [
                "dot_dot_slash", "null_byte_bypass", "encoding_bypass",
                "double_encoding", "utf8_bypass",
            ],
            "jwt_attack": [
                "none_algorithm", "weak_secret_brute", "key_confusion",
                "header_injection", "claim_tampering",
            ],
            "nosql": [
                "mongodb_operator_injection", "json_injection",
                "regex_dos", "javascript_injection",
            ],
            "prototype_pollution": [
                "proto_merge", "constructor_override",
                "nested_property_injection", "json_parse_pollution",
            ],
            "deser": [
                "java_gadget_chain", "python_pickle", "php_unserialize",
                "ruby_marshal", "dotnet_binaryformatter",
            ],
            "xxe": [
                "external_entity", "parameter_entity", "blind_oob",
                "ssrf_via_xxe", "dos_billion_laughs",
            ],
            "race_condition": [
                "toctou", "parallel_requests", "limit_bypass",
                "double_spend", "coupon_reuse",
            ],
            "open_redirect": [
                "parameter_based", "header_based", "javascript_redirect",
                "meta_refresh", "double_redirect",
            ],
            "cors": [
                "origin_reflection", "null_origin", "subdomain_wildcard",
                "credential_exposure",
            ],
            "oauth": [
                "redirect_uri_bypass", "state_parameter_missing",
                "token_leakage", "scope_escalation", "code_reuse",
            ],
            "mass_assignment": [
                "role_escalation", "hidden_field_override",
                "json_attribute_injection", "api_field_pollution",
            ],
            "upload": [
                "extension_bypass", "content_type_spoof", "double_extension",
                "null_byte_extension", "polyglot_file", "svg_xss",
            ],
            "logic_flaw": [
                "price_manipulation", "step_bypass", "negative_quantity",
                "coupon_stacking", "referral_abuse",
            ],
            "cache_deception": [
                "path_confusion", "static_extension_append",
                "parameter_cloaking", "vary_header_abuse",
            ],
            "request_smuggling": [
                "clte", "tecl", "tete", "h2_desync",
                "header_mutation",
            ],
        }

        base = techniques_db.get(vuln_type, [f"{vuln_type}_basic_test"])

        # Filter based on tech stack
        if vuln_type == "ssti":
            if "python" in tech_stack or "flask" in tech_stack or "django" in tech_stack:
                base = ["jinja2_detection", "mako_detection"] + base
            elif "php" in tech_stack or "laravel" in tech_stack:
                base = ["twig_detection"] + base
            elif "java" in tech_stack or "spring" in tech_stack:
                base = ["freemarker_detection", "velocity_detection", "expression_language"] + base

        if vuln_type == "deser":
            if "java" in tech_stack:
                base = ["java_gadget_chain"] + base
            elif "python" in tech_stack:
                base = ["python_pickle"] + base
            elif "php" in tech_stack:
                base = ["php_unserialize"] + base

        return list(dict.fromkeys(base))[:8]  # Deduplicate, limit to 8

    @staticmethod
    def _estimate_time(vuln_type: str, defense_level: int) -> int:
        """Estimate minutes needed to test a vuln type given defense level."""
        base_times = {
            "xss": 15, "sqli": 20, "ssrf": 10, "idor": 15,
            "ssti": 10, "rce": 25, "xxe": 10, "path_traversal": 8,
            "nosql": 12, "jwt_attack": 10, "upload": 15, "deser": 20,
            "open_redirect": 5, "cors": 5, "csrf": 5, "race_condition": 15,
            "prototype_pollution": 12, "oauth": 15, "mass_assignment": 10,
            "logic_flaw": 20, "cache_deception": 8, "request_smuggling": 15,
            "dom_xss": 10, "header_injection": 8,
        }
        base = base_times.get(vuln_type, 10)
        # Higher defense = more time needed
        multiplier = 1 + (defense_level - 5) * 0.15
        return max(3, int(base * multiplier))


# ===================================================================
# F) ROI CALCULATOR
# ===================================================================

class ROICalculator:
    """Track and calculate return on investment per bug bounty program."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def record_scan_time(self, program: str, hours: float, findings: int = 0, bounty: float = 0) -> None:
        """Record time spent and results for a program."""
        db = self._db()
        now = datetime.utcnow().isoformat()

        existing = db.execute(
            "SELECT * FROM program_roi WHERE program_name = ?", (program,)
        ).fetchone()

        if existing:
            db.execute(
                """UPDATE program_roi SET
                    total_time_hours = total_time_hours + ?,
                    total_findings = total_findings + ?,
                    total_bounty_earned = total_bounty_earned + ?,
                    last_scanned = ?
                WHERE program_name = ?""",
                (hours, findings, bounty, now, program)
            )
        else:
            db.execute(
                """INSERT INTO program_roi
                   (program_name, total_time_hours, total_findings, total_bounty_earned,
                    estimated_bounty, last_scanned, first_scanned)
                   VALUES (?, ?, ?, ?, 0, ?, ?)""",
                (program, hours, findings, bounty, now, now)
            )
        db.commit()

    def update_estimated_bounty(self, program: str, findings: list[dict]) -> float:
        """Calculate estimated bounty based on finding types and severity."""
        db = self._db()
        total_estimated = 0.0

        for finding in findings:
            vt = finding.get("vuln_type", finding.get("type", ""))
            severity = finding.get("severity", "medium").lower()
            bounty_range = VULN_BOUNTY_ESTIMATES.get(vt, (200, 2000))

            # Adjust by severity
            severity_multiplier = {
                "critical": 1.0,
                "high": 0.7,
                "medium": 0.4,
                "low": 0.15,
                "info": 0.05,
            }.get(severity, 0.4)

            estimated = ((bounty_range[0] + bounty_range[1]) / 2) * severity_multiplier
            total_estimated += estimated

        # Update database
        existing = db.execute(
            "SELECT id FROM program_roi WHERE program_name = ?", (program,)
        ).fetchone()

        if existing:
            db.execute(
                "UPDATE program_roi SET estimated_bounty = estimated_bounty + ? WHERE program_name = ?",
                (total_estimated, program)
            )
        else:
            now = datetime.utcnow().isoformat()
            db.execute(
                """INSERT INTO program_roi
                   (program_name, estimated_bounty, last_scanned, first_scanned)
                   VALUES (?, ?, ?, ?)""",
                (program, total_estimated, now, now)
            )
        db.commit()
        return total_estimated

    def get_roi_rankings(self) -> list[dict]:
        """Get programs ranked by estimated value per hour.

        Returns:
        [{"program": "...", "hours": 5.2, "findings": 3, "earned": 500,
          "estimated": 2500, "per_hour": 480.77, "roi_score": 0.95}, ...]
        """
        db = self._db()
        rows = db.execute(
            """SELECT * FROM program_roi 
               WHERE total_time_hours > 0 
               ORDER BY (COALESCE(total_bounty_earned, 0) + COALESCE(estimated_bounty, 0)) / total_time_hours DESC"""
        ).fetchall()

        if not rows:
            return []

        results = []
        max_per_hour = 0

        for row in rows:
            total_value = (row["total_bounty_earned"] or 0) + (row["estimated_bounty"] or 0)
            per_hour = total_value / max(row["total_time_hours"], 0.01)
            max_per_hour = max(max_per_hour, per_hour)

            results.append({
                "program": row["program_name"],
                "platform": row["platform"],
                "hours": round(row["total_time_hours"], 2),
                "findings": row["total_findings"],
                "earned": row["total_bounty_earned"] or 0,
                "estimated": round(row["estimated_bounty"] or 0, 2),
                "per_hour": round(per_hour, 2),
                "last_scanned": row["last_scanned"],
                "first_scanned": row["first_scanned"],
            })

        # Calculate normalized ROI score
        for r in results:
            r["roi_score"] = round(r["per_hour"] / max(max_per_hour, 1), 3)

        return results

    def get_program_stats(self, program: str) -> Optional[dict]:
        """Get detailed stats for a specific program."""
        db = self._db()
        row = db.execute(
            "SELECT * FROM program_roi WHERE program_name = ?", (program,)
        ).fetchone()

        if not row:
            return None

        total_value = (row["total_bounty_earned"] or 0) + (row["estimated_bounty"] or 0)
        hours = row["total_time_hours"] or 0.01

        return {
            "program": row["program_name"],
            "platform": row["platform"],
            "total_hours": round(hours, 2),
            "total_findings": row["total_findings"],
            "total_earned": row["total_bounty_earned"] or 0,
            "total_estimated": round(row["estimated_bounty"] or 0, 2),
            "per_hour_earned": round((row["total_bounty_earned"] or 0) / hours, 2),
            "per_hour_estimated": round(total_value / hours, 2),
            "findings_per_hour": round(row["total_findings"] / hours, 2),
            "last_scanned": row["last_scanned"],
            "first_scanned": row["first_scanned"],
            "avg_response_days": row["avg_response_days"],
        }


# ===================================================================
# G) SUCCESS RATE TRACKING
# ===================================================================

class SuccessTracker:
    """Track success rates per vulnerability type for specialization decisions."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def record_attempt(self, vuln_type: str, success: bool, false_positive: bool = False) -> None:
        """Record a scan attempt result."""
        db = self._db()
        now = datetime.utcnow().isoformat()

        existing = db.execute(
            "SELECT * FROM vuln_success_rate WHERE vuln_type = ?", (vuln_type,)
        ).fetchone()

        if existing:
            db.execute(
                """UPDATE vuln_success_rate SET
                    attempts = attempts + 1,
                    successes = successes + ?,
                    false_positives = false_positives + ?,
                    last_updated = ?
                WHERE vuln_type = ?""",
                (1 if success else 0, 1 if false_positive else 0, now, vuln_type)
            )
        else:
            db.execute(
                """INSERT INTO vuln_success_rate (vuln_type, attempts, successes, false_positives, last_updated)
                   VALUES (?, 1, ?, ?, ?)""",
                (vuln_type, 1 if success else 0, 1 if false_positive else 0, now)
            )
        db.commit()

    def get_best_vuln_types(self, min_attempts: int = 3) -> list[dict]:
        """Get vulnerability types ranked by success rate.

        Returns:
        [{"vuln_type": "idor", "success_rate": 0.35, "accuracy": 0.92, "attempts": 50, ...}, ...]
        """
        db = self._db()
        rows = db.execute(
            """SELECT * FROM vuln_success_rate 
               WHERE attempts >= ?
               ORDER BY (CAST(successes AS REAL) / attempts) DESC""",
            (min_attempts,)
        ).fetchall()

        results = []
        for row in rows:
            attempts = row["attempts"]
            successes = row["successes"]
            fps = row["false_positives"]
            true_positives = successes - fps

            success_rate = successes / max(attempts, 1)
            accuracy = true_positives / max(successes, 1) if successes > 0 else 0
            # Effective rate accounts for false positives
            effective_rate = (true_positives / max(attempts, 1))

            # Estimated value per attempt
            bounty_range = VULN_BOUNTY_ESTIMATES.get(row["vuln_type"], (200, 2000))
            avg_bounty = (bounty_range[0] + bounty_range[1]) / 2
            expected_value = effective_rate * avg_bounty

            results.append({
                "vuln_type": row["vuln_type"],
                "success_rate": round(success_rate, 4),
                "accuracy": round(accuracy, 4),
                "effective_rate": round(effective_rate, 4),
                "attempts": attempts,
                "successes": successes,
                "false_positives": fps,
                "true_positives": true_positives,
                "expected_value_per_attempt": round(expected_value, 2),
                "last_updated": row["last_updated"],
            })

        return results

    def get_specialization_recommendation(self) -> dict:
        """Recommend which vulnerability types to specialize in based on success rate and value."""
        rankings = self.get_best_vuln_types(min_attempts=5)

        if not rankings:
            return {
                "recommendation": "Need more data. Run at least 5 scans per vuln type.",
                "top_types": [],
                "avoid_types": [],
            }

        # Top 5 by expected value
        by_value = sorted(rankings, key=lambda x: x["expected_value_per_attempt"], reverse=True)
        top = by_value[:5]

        # Bottom 3 (types to avoid or improve)
        avoid = [r for r in by_value if r["effective_rate"] < 0.05 and r["attempts"] >= 10][:3]

        return {
            "recommendation": f"Focus on: {', '.join(t['vuln_type'] for t in top)}",
            "top_types": top,
            "avoid_types": avoid,
            "total_types_tracked": len(rankings),
        }


# ===================================================================
# H) COMMUNITY LEARNING
# ===================================================================

class CommunityLearner:
    """Learn from public bug bounty community data to adjust priorities."""

    # Keywords/patterns to extract from report titles
    PATTERN_KEYWORDS = {
        "oauth": ["oauth", "authorization", "redirect_uri", "auth code", "token"],
        "idor": ["idor", "insecure direct", "broken access", "access control", "authorization"],
        "xss": ["xss", "cross-site scripting", "stored xss", "reflected xss", "dom xss"],
        "sqli": ["sql injection", "sqli", "blind sql"],
        "ssrf": ["ssrf", "server-side request", "internal service"],
        "rce": ["rce", "remote code", "command injection", "code execution"],
        "ssti": ["ssti", "template injection", "server-side template"],
        "open_redirect": ["open redirect", "url redirect", "redirect bypass"],
        "info_disclosure": ["information disclosure", "information leak", "data exposure", "sensitive data"],
        "logic_flaw": ["business logic", "logic flaw", "logic bug", "payment bypass", "price manipulation"],
        "race_condition": ["race condition", "time-of-check", "toctou"],
        "jwt_attack": ["jwt", "json web token"],
        "cors": ["cors", "cross-origin"],
        "csrf": ["csrf", "cross-site request forgery"],
        "xxe": ["xxe", "xml external"],
        "path_traversal": ["path traversal", "directory traversal", "lfi", "local file"],
        "upload": ["file upload", "unrestricted upload"],
        "deser": ["deserialization", "insecure deserialization"],
        "cache_deception": ["cache deception", "cache poisoning", "web cache"],
        "prototype_pollution": ["prototype pollution"],
        "request_smuggling": ["request smuggling", "http smuggling", "desync"],
        "mass_assignment": ["mass assignment"],
        "subdomain_takeover": ["subdomain takeover"],
        "graphql": ["graphql", "introspection"],
    }

    def __init__(self):
        self._conn = None
        self._trending = TrendingTracker()

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        self._trending.close()
        if self._conn:
            self._conn.close()
            self._conn = None

    async def learn_from_community(self) -> dict:
        """Parse public hacktivity and extract patterns to boost attack priorities.

        Returns:
        {"patterns_found": 45, "top_patterns": [...], "priority_updates": [...]}
        """
        db = self._db()
        current_month = datetime.utcnow().strftime("%Y-%m")
        now = datetime.utcnow().isoformat()

        # Fetch hacktivity
        reports = await self._trending.fetch_hacktivity(limit=100)

        if not reports:
            return {"patterns_found": 0, "top_patterns": [], "priority_updates": []}

        # Extract patterns from titles and weaknesses
        pattern_counts: Counter = Counter()
        pattern_vuln_map: dict[str, str] = {}

        for report in reports:
            title = (report.get("title") or "").lower()
            weakness = (report.get("weakness_name") or "").lower()
            combined = f"{title} {weakness}"

            for vuln_type, keywords in self.PATTERN_KEYWORDS.items():
                for keyword in keywords:
                    if keyword in combined:
                        # Extract context around keyword for pattern
                        pattern = self._extract_pattern(combined, keyword)
                        pattern_counts[pattern] += 1
                        pattern_vuln_map[pattern] = vuln_type
                        break

        # Store patterns in database
        patterns_stored = 0
        for pattern, count in pattern_counts.items():
            vuln_type = pattern_vuln_map.get(pattern, "other")
            try:
                existing = db.execute(
                    "SELECT id, occurrences FROM community_trends WHERE pattern = ? AND vuln_type = ? AND month = ?",
                    (pattern, vuln_type, current_month)
                ).fetchone()

                if existing:
                    db.execute(
                        "UPDATE community_trends SET occurrences = ?, last_seen = ? WHERE id = ?",
                        (count, now, existing["id"])
                    )
                else:
                    db.execute(
                        """INSERT INTO community_trends (pattern, vuln_type, occurrences, source, first_seen, last_seen, month)
                           VALUES (?, ?, ?, 'hacktivity', ?, ?, ?)""",
                        (pattern, vuln_type, count, now, now, current_month)
                    )
                patterns_stored += 1
            except Exception:
                pass

        # Update attack priorities based on patterns
        priority_updates = []
        vuln_type_total: Counter = Counter()
        for pattern, count in pattern_counts.items():
            vt = pattern_vuln_map.get(pattern, "other")
            if vt != "other":
                vuln_type_total[vt] += count

        total_patterns = sum(vuln_type_total.values()) or 1
        for vt, count in vuln_type_total.most_common():
            community_boost = round(count / total_patterns, 4)

            existing_priority = db.execute(
                "SELECT * FROM attack_priority WHERE vuln_type = ?", (vt,)
            ).fetchone()

            if existing_priority:
                new_score = min(1.0, (existing_priority["priority_score"] or 0.5) * 0.7 + community_boost * 0.3 + 0.1)
                db.execute(
                    """UPDATE attack_priority SET 
                        community_boost = ?, priority_score = ?, last_updated = ?
                    WHERE vuln_type = ?""",
                    (community_boost, round(new_score, 4), now, vt)
                )
            else:
                new_score = min(1.0, 0.5 + community_boost * 0.3)
                db.execute(
                    """INSERT INTO attack_priority (vuln_type, priority_score, community_boost, last_updated)
                       VALUES (?, ?, ?, ?)""",
                    (vt, round(new_score, 4), community_boost, now)
                )

            priority_updates.append({
                "vuln_type": vt,
                "community_mentions": count,
                "boost": community_boost,
                "new_priority": round(new_score, 4),
            })

        db.commit()

        # Build result
        top_patterns = [
            {"pattern": p, "count": c, "vuln_type": pattern_vuln_map.get(p, "other")}
            for p, c in pattern_counts.most_common(20)
        ]

        return {
            "patterns_found": patterns_stored,
            "reports_analyzed": len(reports),
            "top_patterns": top_patterns,
            "priority_updates": sorted(priority_updates, key=lambda x: x["community_mentions"], reverse=True),
        }

    @staticmethod
    def _extract_pattern(text: str, keyword: str) -> str:
        """Extract a meaningful pattern around a keyword from text."""
        # Get words around the keyword
        words = text.split()
        pattern_words = []
        found = False
        for i, word in enumerate(words):
            if keyword in word:
                # Get 2 words before and after
                start = max(0, i - 2)
                end = min(len(words), i + 3)
                pattern_words = words[start:end]
                found = True
                break

        if not found:
            pattern_words = keyword.split()

        # Clean and normalize
        pattern = " ".join(pattern_words)
        # Remove special characters but keep meaningful structure
        pattern = re.sub(r'[^\w\s\-+]', '', pattern).strip()
        return pattern[:80]  # Limit length

    def get_attack_priorities(self) -> list[dict]:
        """Get current attack priorities including community boosts."""
        db = self._db()
        rows = db.execute(
            "SELECT * FROM attack_priority ORDER BY priority_score DESC"
        ).fetchall()

        return [
            {
                "vuln_type": r["vuln_type"],
                "priority_score": r["priority_score"],
                "community_boost": r["community_boost"],
                "success_boost": r["success_boost"],
                "trending_boost": r["trending_boost"],
                "manual_boost": r["manual_boost"],
                "last_updated": r["last_updated"],
            }
            for r in rows
        ]

    def set_manual_priority(self, vuln_type: str, boost: float) -> None:
        """Manually boost/lower priority for a vuln type. boost: -1.0 to 1.0"""
        db = self._db()
        now = datetime.utcnow().isoformat()
        boost = max(-1.0, min(1.0, boost))

        existing = db.execute(
            "SELECT id, priority_score FROM attack_priority WHERE vuln_type = ?", (vuln_type,)
        ).fetchone()

        if existing:
            new_score = max(0, min(1.0, (existing["priority_score"] or 0.5) + boost * 0.3))
            db.execute(
                "UPDATE attack_priority SET manual_boost = ?, priority_score = ?, last_updated = ? WHERE vuln_type = ?",
                (boost, round(new_score, 4), now, vuln_type)
            )
        else:
            score = max(0, min(1.0, 0.5 + boost * 0.3))
            db.execute(
                """INSERT INTO attack_priority (vuln_type, priority_score, manual_boost, last_updated)
                   VALUES (?, ?, ?, ?)""",
                (vuln_type, round(score, 4), boost, now)
            )
        db.commit()


# ===================================================================
# I) SCAN DIFF INTELLIGENCE
# ===================================================================

class ScanDiffEngine:
    """Compare scan results across time to detect changes and trends."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def store_scan_result(
        self,
        domain: str,
        findings: list[dict],
        endpoints: list[str],
        tech_stack: list[str],
        summary: dict = None,
        duration: float = 0,
        requests: int = 0,
    ) -> int:
        """Store a scan result for later comparison. Returns the scan ID."""
        db = self._db()
        now = datetime.utcnow().isoformat()

        cursor = db.execute(
            """INSERT INTO scan_history
               (domain, scan_date, findings, endpoints, tech_stack, summary, scan_duration_seconds, total_requests)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                domain, now,
                json.dumps(findings),
                json.dumps(endpoints),
                json.dumps(tech_stack),
                json.dumps(summary or {}),
                duration,
                requests,
            )
        )
        db.commit()
        return cursor.lastrowid

    def diff_scans(self, domain: str) -> Optional[dict]:
        """Compare the two most recent scans of a domain.

        Returns:
        {
            "domain": "example.com",
            "previous_scan": "2024-01-01T...",
            "current_scan": "2024-01-15T...",
            "new_findings": [...],
            "resolved_findings": [...],
            "persistent_findings": [...],
            "new_endpoints": [...],
            "removed_endpoints": [...],
            "tech_changes": {"added": [...], "removed": [...]},
            "risk_trend": "increasing" | "decreasing" | "stable",
            "summary": "..."
        }
        """
        db = self._db()
        scans = db.execute(
            "SELECT * FROM scan_history WHERE domain = ? ORDER BY scan_date DESC LIMIT 2",
            (domain,)
        ).fetchall()

        if len(scans) < 2:
            if len(scans) == 1:
                current = scans[0]
                return {
                    "domain": domain,
                    "previous_scan": None,
                    "current_scan": current["scan_date"],
                    "new_findings": json.loads(current["findings"]) if current["findings"] else [],
                    "resolved_findings": [],
                    "persistent_findings": [],
                    "new_endpoints": json.loads(current["endpoints"]) if current["endpoints"] else [],
                    "removed_endpoints": [],
                    "tech_changes": {"added": json.loads(current["tech_stack"]) if current["tech_stack"] else [], "removed": []},
                    "risk_trend": "unknown",
                    "summary": "First scan -- no comparison available.",
                    "is_first_scan": True,
                }
            return None

        current = scans[0]
        previous = scans[1]

        # Parse data
        cur_findings = json.loads(current["findings"]) if current["findings"] else []
        prev_findings = json.loads(previous["findings"]) if previous["findings"] else []
        cur_endpoints = set(json.loads(current["endpoints"]) if current["endpoints"] else [])
        prev_endpoints = set(json.loads(previous["endpoints"]) if previous["endpoints"] else [])
        cur_tech = set(json.loads(current["tech_stack"]) if current["tech_stack"] else [])
        prev_tech = set(json.loads(previous["tech_stack"]) if previous["tech_stack"] else [])

        # Compare findings by creating signatures
        def finding_sig(f: dict) -> str:
            return f"{f.get('vuln_type', f.get('type', ''))}:{f.get('endpoint', f.get('url', ''))}:{f.get('parameter', '')}"

        cur_sigs = {finding_sig(f): f for f in cur_findings}
        prev_sigs = {finding_sig(f): f for f in prev_findings}

        new_sigs = set(cur_sigs.keys()) - set(prev_sigs.keys())
        resolved_sigs = set(prev_sigs.keys()) - set(cur_sigs.keys())
        persistent_sigs = set(cur_sigs.keys()) & set(prev_sigs.keys())

        new_findings = [cur_sigs[s] for s in new_sigs]
        resolved_findings = [prev_sigs[s] for s in resolved_sigs]
        persistent_findings = [cur_sigs[s] for s in persistent_sigs]

        # Endpoint diff
        new_endpoints = sorted(cur_endpoints - prev_endpoints)
        removed_endpoints = sorted(prev_endpoints - cur_endpoints)

        # Tech changes
        tech_added = sorted(cur_tech - prev_tech)
        tech_removed = sorted(prev_tech - cur_tech)

        # Risk trend
        cur_severity_score = sum(
            {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}.get(
                f.get("severity", "medium").lower(), 4
            )
            for f in cur_findings
        )
        prev_severity_score = sum(
            {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}.get(
                f.get("severity", "medium").lower(), 4
            )
            for f in prev_findings
        )

        if cur_severity_score > prev_severity_score * 1.2:
            risk_trend = "increasing"
        elif cur_severity_score < prev_severity_score * 0.8:
            risk_trend = "decreasing"
        else:
            risk_trend = "stable"

        # Generate summary
        summary_parts = []
        if new_findings:
            summary_parts.append(f"{len(new_findings)} new finding(s)")
        if resolved_findings:
            summary_parts.append(f"{len(resolved_findings)} resolved finding(s)")
        if new_endpoints:
            summary_parts.append(f"{len(new_endpoints)} new endpoint(s)")
        if removed_endpoints:
            summary_parts.append(f"{len(removed_endpoints)} removed endpoint(s)")
        if tech_added:
            summary_parts.append(f"New tech: {', '.join(tech_added)}")
        if tech_removed:
            summary_parts.append(f"Removed tech: {', '.join(tech_removed)}")
        summary_parts.append(f"Risk trend: {risk_trend}")

        return {
            "domain": domain,
            "previous_scan": previous["scan_date"],
            "current_scan": current["scan_date"],
            "new_findings": new_findings,
            "resolved_findings": resolved_findings,
            "persistent_findings": persistent_findings,
            "new_endpoints": new_endpoints[:50],
            "removed_endpoints": removed_endpoints[:50],
            "tech_changes": {"added": tech_added, "removed": tech_removed},
            "risk_trend": risk_trend,
            "severity_score_current": cur_severity_score,
            "severity_score_previous": prev_severity_score,
            "summary": "; ".join(summary_parts),
            "is_first_scan": False,
        }

    def get_scan_history(self, domain: str, limit: int = 10) -> list[dict]:
        """Get scan history for a domain."""
        db = self._db()
        rows = db.execute(
            """SELECT scan_date, 
                      json_array_length(findings) as finding_count,
                      json_array_length(endpoints) as endpoint_count,
                      scan_duration_seconds, total_requests
               FROM scan_history WHERE domain = ? ORDER BY scan_date DESC LIMIT ?""",
            (domain, limit)
        ).fetchall()

        # json_array_length might not work on all SQLite versions; fallback
        results = []
        for row in rows:
            try:
                fc = row["finding_count"]
            except (KeyError, IndexError):
                fc = 0
            try:
                ec = row["endpoint_count"]
            except (KeyError, IndexError):
                ec = 0

            results.append({
                "scan_date": row["scan_date"],
                "finding_count": fc,
                "endpoint_count": ec,
                "duration_seconds": row["scan_duration_seconds"],
                "total_requests": row["total_requests"],
            })

        # If json_array_length doesn't work, manually count
        if results and results[0]["finding_count"] == 0:
            rows_full = db.execute(
                "SELECT scan_date, findings, endpoints, scan_duration_seconds, total_requests FROM scan_history WHERE domain = ? ORDER BY scan_date DESC LIMIT ?",
                (domain, limit)
            ).fetchall()
            results = []
            for row in rows_full:
                findings = json.loads(row["findings"]) if row["findings"] else []
                endpoints = json.loads(row["endpoints"]) if row["endpoints"] else []
                results.append({
                    "scan_date": row["scan_date"],
                    "finding_count": len(findings),
                    "endpoint_count": len(endpoints),
                    "duration_seconds": row["scan_duration_seconds"],
                    "total_requests": row["total_requests"],
                })

        return results

    def get_all_diffs_summary(self, limit: int = 20) -> list[dict]:
        """Get diff summaries for all recently scanned domains."""
        db = self._db()
        domains = db.execute(
            """SELECT DISTINCT domain FROM scan_history 
               GROUP BY domain HAVING COUNT(*) >= 2
               ORDER BY MAX(scan_date) DESC LIMIT ?""",
            (limit,)
        ).fetchall()

        summaries = []
        for d in domains:
            diff = self.diff_scans(d["domain"])
            if diff:
                summaries.append({
                    "domain": d["domain"],
                    "risk_trend": diff["risk_trend"],
                    "new_findings": len(diff["new_findings"]),
                    "resolved_findings": len(diff["resolved_findings"]),
                    "new_endpoints": len(diff["new_endpoints"]),
                    "summary": diff["summary"],
                })

        return summaries


# ===================================================================
# J) FALSE POSITIVE LEARNING
# ===================================================================

class FalsePositiveEngine:
    """Learn from false positives to improve detection accuracy."""

    def __init__(self):
        self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = _get_db()
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    def mark_false_positive(
        self,
        finding_id: str,
        domain: str = "",
        vuln_type: str = "",
        endpoint: str = "",
        payload: str = "",
        reason: str = "",
    ) -> str:
        """Mark a finding as a false positive and store the pattern.

        Returns the generated pattern signature for future matching.
        """
        db = self._db()
        now = datetime.utcnow().isoformat()

        # Generate a pattern signature for fuzzy matching
        signature = self._generate_signature(vuln_type, endpoint, payload)

        db.execute(
            """INSERT INTO false_positives
               (finding_id, domain, vuln_type, endpoint, payload, pattern_signature, marked_date, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (finding_id, domain, vuln_type, endpoint, payload[:500], signature, now, reason)
        )

        # Update success tracker to record the false positive
        db.execute(
            """UPDATE vuln_success_rate SET false_positives = false_positives + 1, last_updated = ?
               WHERE vuln_type = ?""",
            (now, vuln_type)
        )
        db.commit()

        logger.info(f"Marked finding {finding_id} as false positive (signature: {signature})")
        return signature

    def is_likely_fp(self, finding: dict) -> tuple[bool, float, str]:
        """Check if a finding is likely a false positive.

        Args:
            finding: dict with keys like vuln_type, endpoint, payload, etc.

        Returns:
            (is_likely_fp: bool, confidence: float, reason: str)
        """
        db = self._db()

        vuln_type = finding.get("vuln_type", finding.get("type", ""))
        endpoint = finding.get("endpoint", finding.get("url", ""))
        payload = finding.get("payload", "")
        domain = finding.get("domain", "")

        # Generate signature for this finding
        signature = self._generate_signature(vuln_type, endpoint, payload)

        # 1. Exact signature match
        exact_match = db.execute(
            "SELECT COUNT(*) as cnt FROM false_positives WHERE pattern_signature = ?",
            (signature,)
        ).fetchone()

        if exact_match and exact_match["cnt"] > 0:
            return True, 0.95, f"Exact pattern match ({exact_match['cnt']} previous FPs)"

        # 2. Same vuln_type + similar endpoint pattern
        similar_endpoint = self._normalize_endpoint(endpoint)
        fp_same_type = db.execute(
            "SELECT endpoint, payload FROM false_positives WHERE vuln_type = ?",
            (vuln_type,)
        ).fetchall()

        similar_count = 0
        for fp in fp_same_type:
            fp_endpoint_norm = self._normalize_endpoint(fp["endpoint"])
            if fp_endpoint_norm == similar_endpoint:
                similar_count += 1
            elif self._endpoint_similarity(endpoint, fp["endpoint"]) > 0.7:
                similar_count += 1

        if similar_count >= 3:
            return True, 0.85, f"High similarity to {similar_count} known FPs for {vuln_type}"
        elif similar_count >= 1:
            confidence = 0.3 + (similar_count * 0.15)
            return confidence > 0.6, confidence, f"Moderate similarity to {similar_count} known FPs"

        # 3. Same domain + same vuln_type with high FP rate
        if domain:
            domain_fps = db.execute(
                "SELECT COUNT(*) as cnt FROM false_positives WHERE domain = ? AND vuln_type = ?",
                (domain, vuln_type)
            ).fetchone()

            if domain_fps and domain_fps["cnt"] >= 5:
                return True, 0.7, f"This domain has {domain_fps['cnt']} known FPs for {vuln_type}"

        # 4. Check overall FP rate for this vuln type
        rate_row = db.execute(
            "SELECT attempts, false_positives FROM vuln_success_rate WHERE vuln_type = ?",
            (vuln_type,)
        ).fetchone()

        if rate_row and rate_row["attempts"] > 10:
            fp_rate = rate_row["false_positives"] / max(rate_row["attempts"], 1)
            if fp_rate > 0.5:
                return True, round(fp_rate * 0.8, 2), f"High overall FP rate for {vuln_type}: {fp_rate:.0%}"

        return False, 0.0, "No matching FP patterns"

    def get_fp_stats(self) -> dict:
        """Get false positive statistics."""
        db = self._db()

        total = db.execute("SELECT COUNT(*) as cnt FROM false_positives").fetchone()["cnt"]

        by_type = db.execute(
            """SELECT vuln_type, COUNT(*) as cnt FROM false_positives 
               GROUP BY vuln_type ORDER BY cnt DESC"""
        ).fetchall()

        by_domain = db.execute(
            """SELECT domain, COUNT(*) as cnt FROM false_positives 
               WHERE domain != '' GROUP BY domain ORDER BY cnt DESC LIMIT 10"""
        ).fetchall()

        return {
            "total_fps": total,
            "by_vuln_type": [{"vuln_type": r["vuln_type"], "count": r["cnt"]} for r in by_type],
            "top_fp_domains": [{"domain": r["domain"], "count": r["cnt"]} for r in by_domain],
        }

    def adjust_confidence(self, finding: dict) -> dict:
        """Adjust finding confidence based on FP learning. Returns modified finding."""
        is_fp, fp_confidence, reason = self.is_likely_fp(finding)

        adjusted = dict(finding)  # Copy

        original_confidence = finding.get("confidence", 0.5)

        if is_fp:
            # Lower confidence
            penalty = fp_confidence * 0.6
            adjusted["confidence"] = max(0.01, original_confidence - penalty)
            adjusted["fp_warning"] = reason
            adjusted["fp_confidence"] = fp_confidence
        else:
            adjusted["fp_warning"] = None
            adjusted["fp_confidence"] = 0.0

        return adjusted

    @staticmethod
    def _generate_signature(vuln_type: str, endpoint: str, payload: str) -> str:
        """Generate a pattern signature for false positive matching."""
        # Normalize the endpoint (remove IDs, UUIDs, etc.)
        norm_endpoint = FalsePositiveEngine._normalize_endpoint(endpoint)
        # Create a composite signature
        sig_input = f"{vuln_type}|{norm_endpoint}|{payload[:100]}".lower()
        return hashlib.sha256(sig_input.encode()).hexdigest()[:24]

    @staticmethod
    def _normalize_endpoint(endpoint: str) -> str:
        """Normalize an endpoint by removing dynamic parts (IDs, UUIDs, etc.)."""
        if not endpoint:
            return ""
        # Remove query string
        endpoint = endpoint.split("?")[0]
        # Replace numeric segments with {id}
        parts = endpoint.split("/")
        normalized = []
        for part in parts:
            if re.match(r'^\d+$', part):
                normalized.append("{id}")
            elif re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', part, re.I):
                normalized.append("{uuid}")
            elif re.match(r'^[0-9a-f]{24}$', part, re.I):
                normalized.append("{objectid}")
            else:
                normalized.append(part)
        return "/".join(normalized)

    @staticmethod
    def _endpoint_similarity(ep1: str, ep2: str) -> float:
        """Calculate similarity between two endpoints (0.0 to 1.0)."""
        if not ep1 or not ep2:
            return 0.0

        norm1 = FalsePositiveEngine._normalize_endpoint(ep1)
        norm2 = FalsePositiveEngine._normalize_endpoint(ep2)

        if norm1 == norm2:
            return 1.0

        parts1 = norm1.strip("/").split("/")
        parts2 = norm2.strip("/").split("/")

        if not parts1 or not parts2:
            return 0.0

        max_len = max(len(parts1), len(parts2))
        matches = sum(1 for a, b in zip(parts1, parts2) if a == b)

        return matches / max_len


# ===================================================================
# UNIFIED BRAIN INTERFACE
# ===================================================================

class AgentBrain:
    """Unified interface to all brain components."""

    def __init__(self):
        self.patterns = PatternRecognition()
        self.payloads = PayloadEvolution()
        self.profiler = TargetProfiler()
        self.trending = TrendingTracker()
        self.planner = AttackPathPlanner()
        self.roi = ROICalculator()
        self.success = SuccessTracker()
        self.community = CommunityLearner()
        self.diff_engine = ScanDiffEngine()
        self.fp_engine = FalsePositiveEngine()

    def close(self):
        """Close all database connections."""
        for component in [
            self.patterns, self.payloads, self.profiler, self.trending,
            self.planner, self.roi, self.success, self.community,
            self.diff_engine, self.fp_engine,
        ]:
            try:
                component.close()
            except Exception:
                pass

    # -- Convenience wrappers --

    def get_profile(self, domain: str) -> Optional[dict]:
        """Get full target intelligence profile."""
        return self.profiler.get_profile(domain)

    def evolve_payload(self, original: str, waf_type: str, vuln_type: str = "generic") -> list[dict]:
        """Evolve a payload to bypass WAF."""
        return self.payloads.evolve_payload(original, waf_type, vuln_type)

    async def get_trending_vulns(self, force_refresh: bool = False) -> list[dict]:
        """Get trending vulnerability types."""
        return await self.trending.get_trending_vulns(force_refresh)

    def plan_attack(self, domain: str, trending: list[dict] = None) -> list[dict]:
        """Generate attack plan for a domain."""
        profile = self.profiler.get_profile(domain)
        if not profile:
            profile = {"tech_stack": [], "waf_type": "unknown", "defense_level": 5}
        return self.planner.plan_attack(profile, trending)

    def get_roi_rankings(self) -> list[dict]:
        """Get programs ranked by ROI."""
        return self.roi.get_roi_rankings()

    def get_best_vuln_types(self) -> list[dict]:
        """Get vuln types ranked by success rate."""
        return self.success.get_best_vuln_types()

    async def learn_from_community(self) -> dict:
        """Learn from public community data."""
        return await self.community.learn_from_community()

    def diff_scans(self, domain: str) -> Optional[dict]:
        """Compare latest scans for a domain."""
        return self.diff_engine.diff_scans(domain)

    def mark_false_positive(self, finding_id: str, **kwargs) -> str:
        """Mark a finding as false positive."""
        return self.fp_engine.mark_false_positive(finding_id, **kwargs)

    def is_likely_fp(self, finding: dict) -> tuple[bool, float, str]:
        """Check if finding is likely a false positive."""
        return self.fp_engine.is_likely_fp(finding)

    def record_scan_phase(
        self,
        domain: str,
        phase: str,
        start_time: float,
        end_time: float,
        requests: int = 0,
        findings: int = 0,
    ) -> None:
        """Record timing for a scan phase."""
        db = _get_db()
        now = datetime.utcnow().isoformat()
        try:
            db.execute(
                """INSERT INTO scan_timing
                   (domain, phase, start_time, end_time, duration_seconds, requests_made, findings_count, scan_date)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    domain, phase,
                    datetime.utcfromtimestamp(start_time).isoformat(),
                    datetime.utcfromtimestamp(end_time).isoformat(),
                    end_time - start_time,
                    requests, findings, now,
                )
            )
            db.commit()
        finally:
            db.close()

    def get_intelligence_summary(self, domain: str = None) -> dict:
        """Get a comprehensive intelligence summary for the brain.

        If domain is provided, includes domain-specific intelligence.
        """
        summary: dict[str, Any] = {
            "brain_version": "2.0",
            "database": str(DB_PATH),
            "components": {
                "pattern_recognition": True,
                "payload_evolution": True,
                "target_profiling": True,
                "trending_tracker": True,
                "attack_planner": True,
                "roi_calculator": True,
                "success_tracker": True,
                "community_learner": True,
                "scan_diff": True,
                "false_positive_engine": True,
            },
        }

        # Global stats
        db = _get_db()
        try:
            profiles_count = db.execute("SELECT COUNT(*) as cnt FROM target_profile").fetchone()["cnt"]
            scans_count = db.execute("SELECT COUNT(*) as cnt FROM scan_history").fetchone()["cnt"]
            payloads_count = db.execute("SELECT COUNT(*) as cnt FROM payload_effectiveness").fetchone()["cnt"]
            fp_count = db.execute("SELECT COUNT(*) as cnt FROM false_positives").fetchone()["cnt"]
            programs_count = db.execute("SELECT COUNT(*) as cnt FROM program_roi").fetchone()["cnt"]

            summary["stats"] = {
                "total_profiles": profiles_count,
                "total_scans": scans_count,
                "total_payloads_tracked": payloads_count,
                "total_false_positives": fp_count,
                "total_programs": programs_count,
            }

            # Top vuln types
            summary["top_vuln_types"] = self.success.get_best_vuln_types(min_attempts=1)[:5]
            summary["roi_rankings"] = self.roi.get_roi_rankings()[:5]
            summary["attack_priorities"] = self.community.get_attack_priorities()[:10]

            # Domain-specific
            if domain:
                summary["domain"] = domain
                summary["profile"] = self.profiler.get_profile(domain)
                summary["latest_diff"] = self.diff_engine.diff_scans(domain)
                summary["scan_history"] = self.diff_engine.get_scan_history(domain, limit=5)
        finally:
            db.close()

        return summary


# ===================================================================
# Module-level convenience functions
# ===================================================================

_brain: Optional[AgentBrain] = None


def get_brain() -> AgentBrain:
    """Get the global brain singleton."""
    global _brain
    if _brain is None:
        _brain = AgentBrain()
    return _brain


def close_brain() -> None:
    """Close the global brain."""
    global _brain
    if _brain:
        _brain.close()
        _brain = None


# Quick access functions
def predict_vulns(tech_stack: list[str]) -> list[dict]:
    return get_brain().patterns.predict_vulns(tech_stack)


def evolve_payload(original: str, waf_type: str, vuln_type: str = "generic") -> list[dict]:
    return get_brain().evolve_payload(original, waf_type, vuln_type)


def get_profile(domain: str) -> Optional[dict]:
    return get_brain().get_profile(domain)


def plan_attack(domain: str) -> list[dict]:
    return get_brain().plan_attack(domain)


def get_roi_rankings() -> list[dict]:
    return get_brain().get_roi_rankings()


def get_best_vuln_types() -> list[dict]:
    return get_brain().get_best_vuln_types()


def diff_scans(domain: str) -> Optional[dict]:
    return get_brain().diff_scans(domain)


def mark_false_positive(finding_id: str, **kwargs) -> str:
    return get_brain().mark_false_positive(finding_id, **kwargs)


def is_likely_fp(finding: dict) -> tuple[bool, float, str]:
    return get_brain().is_likely_fp(finding)


if __name__ == "__main__":
    # Self-test
    import pprint

    print("=== Agent Brain v2 Self-Test ===")
    print(f"Database: {DB_PATH}")

    brain = get_brain()

    # Test pattern recognition
    print("\n--- Pattern Recognition ---")
    brain.patterns.record_attempt(["laravel", "php"], "sqli", True)
    brain.patterns.record_attempt(["laravel", "php"], "sqli", True)
    brain.patterns.record_attempt(["laravel", "php"], "sqli", False)
    brain.patterns.record_attempt(["laravel", "php"], "ssti", True)
    predictions = brain.patterns.predict_vulns(["laravel", "php"])
    print(f"Predictions for [laravel, php]: {len(predictions)} types")
    for p in predictions[:5]:
        print(f"  {p['vuln_type']}: {p['predicted_rate']:.2f} ({p['confidence']})")

    # Test payload evolution
    print("\n--- Payload Evolution ---")
    variants = brain.evolve_payload("<script>alert(1)</script>", "cloudflare", "xss")
    print(f"Generated {len(variants)} variants for XSS payload vs Cloudflare")
    for v in variants[:3]:
        print(f"  [{v['encoding']}] predicted: {v['predicted_success']:.2f}")
        print(f"    {v['payload'][:80]}...")

    # Test target profiling
    print("\n--- Target Profiling ---")
    brain.profiler.update_profile(
        "test.example.com",
        tech_stack=["laravel", "php", "mysql"],
        waf_type="cloudflare",
        endpoints=["/api/users", "/api/auth/login"],
        findings=[{"vuln_type": "sqli", "endpoint": "/api/users?id=1", "severity": "high"}],
    )
    profile = brain.get_profile("test.example.com")
    print(f"Profile for test.example.com: defense_level={profile['defense_level']}, scans={profile['total_scans']}")

    # Test attack planning
    print("\n--- Attack Planning ---")
    plan = brain.planner.plan_attack(profile)
    print(f"Attack plan: {len(plan)} phases")
    for phase in plan[:5]:
        skip = f" [SKIP: {phase['skip_reason']}]" if phase.get('skip_reason') else ""
        print(f"  Phase {phase['phase']}: {phase['vuln_type']} (priority: {phase['priority']:.3f}){skip}")

    # Test scan diff
    print("\n--- Scan Diff ---")
    brain.diff_engine.store_scan_result(
        "test.example.com",
        findings=[{"vuln_type": "sqli", "endpoint": "/api/users"}],
        endpoints=["/api/users", "/api/auth"],
        tech_stack=["laravel", "php"],
    )
    brain.diff_engine.store_scan_result(
        "test.example.com",
        findings=[{"vuln_type": "sqli", "endpoint": "/api/users"}, {"vuln_type": "xss", "endpoint": "/search"}],
        endpoints=["/api/users", "/api/auth", "/search"],
        tech_stack=["laravel", "php", "redis"],
    )
    diff = brain.diff_scans("test.example.com")
    print(f"Diff: {diff['summary']}")

    # Test false positive learning
    print("\n--- False Positive Learning ---")
    sig = brain.mark_false_positive(
        "fp-test-001",
        domain="test.example.com",
        vuln_type="xss",
        endpoint="/search?q=test",
        payload="<img onerror=alert(1)>",
        reason="WAF reflects but doesn't execute",
    )
    is_fp, conf, reason = brain.is_likely_fp({
        "vuln_type": "xss",
        "endpoint": "/search?q=test2",
        "payload": "<img onerror=alert(1)>",
        "domain": "test.example.com",
    })
    print(f"FP check: is_fp={is_fp}, confidence={conf}, reason={reason}")

    # Intelligence summary
    print("\n--- Intelligence Summary ---")
    intel = brain.get_intelligence_summary("test.example.com")
    print(f"Stats: {intel['stats']}")

    close_brain()
    print("\nBrain self-test complete.")
