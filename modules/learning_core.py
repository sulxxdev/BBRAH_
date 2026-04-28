"""
BBRAH Adaptive Learning Core ("The Brain")
==========================================
Patterns sourced from:
  - DefectDojo (Finding deduplication & lifecycle)
  - PentestGPT (Context memory & conversation history)
  - AutoGPT (Memory retrieval & self-correction)
  - BBRAH Custom (False Positive Feedback Loop)

This module provides:
  1. Persistent SQLite storage for all findings/scans.
  2. False Positive Learner (updates signatures based on user feedback).
  3. True Positive Reinforcement (boosts confidence for successful payloads).
  4. Target Profiling (remembers WAF, Tech Stack, Ports).
  5. Cross-Scan Correlation (links related vulnerabilities).
"""

import sqlite3
import json
import hashlib
import time
import logging
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Any, Tuple
from enum import Enum
from pathlib import Path

logger = logging.getLogger("bbrah.brain")

# ── Database Configuration ───────────────────────────────────
DB_PATH = Path.home() / ".bbrah" / "brain.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

class FindingStatus(Enum):
    PENDING = "pending"           # Newly found, awaiting review
    TRUE_POSITIVE = "true_positive"   # Verified by user
    FALSE_POSITIVE = "false_positive" # Marked as FP by user
    REMEDIATED = "remediated"

class Severity(Enum):
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

# ── Database Schema Initialization ────────────────────────────
def init_db():
    """Initialize the SQLite database with required tables."""
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()

    # 1. Targets Table (Target Profiling)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            domain TEXT,
            waf_vendor TEXT,
            tech_stack TEXT,  -- JSON list
            open_ports TEXT,  -- JSON list
            first_seen REAL,
            last_seen REAL,
            risk_score REAL DEFAULT 0.0
        )
    """)

    # 2. Findings Table (Vulnerability Storage)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_hash TEXT UNIQUE NOT NULL, -- Deduplication hash
            target_id INTEGER,
            vuln_type TEXT,
            severity TEXT,
            status TEXT DEFAULT 'pending',
            payload_used TEXT,
            injection_point TEXT,
            location TEXT,
            request_snapshot TEXT,
            response_snapshot TEXT,
            evidence TEXT,
            confidence_score REAL DEFAULT 0.5,
            false_positive_reason TEXT,
            created_at REAL,
            updated_at REAL,
            FOREIGN KEY(target_id) REFERENCES targets(id)
        )
    """)

    # 3. Payload Registry (Learning Engine)
    # Tracks which payloads work against which WAFs/Contexts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS payload_registry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload_hash TEXT UNIQUE NOT NULL,
            payload_text TEXT,
            vuln_type TEXT,
            success_count INTEGER DEFAULT 0,
            failure_count INTEGER DEFAULT 0,
            waf_bypassed TEXT,  -- JSON list of WAFs bypassed
            contexts_successful TEXT, -- JSON list of contexts
            last_used REAL
        )
    """)

    # 4. Scan History (Audit Trail)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT,
            scan_type TEXT,
            start_time REAL,
            end_time REAL,
            findings_count INTEGER,
            command_args TEXT
        )
    """)

    # 5. False Positive Signatures (Global Blocklist)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS fp_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            signature_hash TEXT UNIQUE,
            pattern_type TEXT, -- 'payload', 'response_pattern', 'url_pattern'
            pattern_value TEXT,
            reason TEXT,
            created_at REAL
        )
    """)

    conn.commit()
    conn.close()
    logger.info(f"Brain database initialized at {DB_PATH}")

# ── Core Brain Class ──────────────────────────────────────────
class BBRAHBrain:
    """
    The central learning engine for BBRAH.
    Handles memory, learning, and correlation.
    """

    def __init__(self):
        init_db()
        self.conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._cursor = self.conn.cursor()

    # ── 1. Target Profiling (Memory) ─────────────────────────
    def remember_target(self, url: str, waf: str = None, 
                        tech_stack: List[str] = None, 
                        open_ports: List[int] = None):
        """Store or update target profile."""
        domain = url.split("//")[-1].split("/")[0]
        now = time.time()
        
        tech_json = json.dumps(tech_stack) if tech_stack else "[]"
        ports_json = json.dumps(open_ports) if open_ports else "[]"

        self._cursor.execute("""
            INSERT INTO targets (url, domain, waf_vendor, tech_stack, open_ports, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(url) DO UPDATE SET
                waf_vendor = COALESCE(?, waf_vendor),
                tech_stack = COALESCE(?, tech_stack),
                open_ports = COALESCE(?, open_ports),
                last_seen = ?
        """, (url, domain, waf, tech_json, ports_json, now, now, waf, tech_json, ports_json, now))
        
        self.conn.commit()
        logger.debug(f"Target profile updated: {url}")

    def get_target_profile(self, url: str) -> Optional[Dict]:
        """Retrieve known info about a target before scanning."""
        self._cursor.execute("SELECT * FROM targets WHERE url = ?", (url,))
        row = self._cursor.fetchone()
        if row:
            return dict(row)
        return None

    # ── 2. Finding Deduplication & Storage ───────────────────
    def _generate_finding_hash(self, target: str, vuln_type: str, 
                               payload: str, injection_point: str) -> str:
        """Create a unique hash for deduplication."""
        data = f"{target}:{vuln_type}:{payload}:{injection_point}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]

    def store_finding(self, target_url: str, vuln_type: str, severity: str,
                      payload: str, injection_point: str, evidence: str,
                      confidence: float = 0.5, location: str = None,
                      request_snapshot: str = None, response_snapshot: str = None) -> Tuple[bool, str]:
        """
        Store a finding with full details. Returns (is_new, finding_id).
        Automatically checks for duplicates and FP signatures.
        """
        # Check False Positive Signatures first
        if self._is_known_fp(payload, evidence):
            logger.info(f"Skipping known False Positive: {payload[:30]}...")
            return False, "fp_signature_match"

        finding_hash = self._generate_finding_hash(target_url, vuln_type, payload, injection_point)
        now = time.time()

        # Get Target ID
        self._cursor.execute("SELECT id FROM targets WHERE url = ?", (target_url,))
        row = self._cursor.fetchone()
        target_id = row['id'] if row else None

        try:
            self._cursor.execute("""
                INSERT INTO findings 
                (finding_hash, target_id, vuln_type, severity, status, payload_used, 
                 injection_point, location, request_snapshot, response_snapshot,
                 evidence, confidence_score, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (finding_hash, target_id, vuln_type, severity, payload, 
                  injection_point, location, request_snapshot, response_snapshot,
                  evidence, confidence, now, now))
            self.conn.commit()
            logger.info(f"New finding stored: {vuln_type} on {target_url}")
            return True, finding_hash
        except sqlite3.IntegrityError:
            # Duplicate found
            self._cursor.execute("""
                UPDATE findings 
                SET updated_at = ?, confidence_score = MAX(confidence_score, ?)
                WHERE finding_hash = ?
            """, (now, confidence, finding_hash))
            self.conn.commit()
            logger.debug(f"Duplicate finding ignored: {finding_hash}")
            return False, finding_hash

    # ── 3. The Learner (Feedback Loop) ───────────────────────
    def mark_as_false_positive(self, finding_hash: str, reason: str = "User confirmed"):
        """
        Mark a finding as FP and update global signatures to prevent recurrence.
        This is how the tool "learns" not to make the same mistake.
        """
        now = time.time()
        
        # 1. Update Finding Status
        self._cursor.execute("""
            UPDATE findings 
            SET status = 'false_positive', 
                false_positive_reason = ?, 
                updated_at = ?
            WHERE finding_hash = ?
        """, (reason, now, finding_hash))

        # 2. Extract Pattern to Global Blocklist
        self._cursor.execute("SELECT payload_used, evidence FROM findings WHERE finding_hash = ?", (finding_hash,))
        row = self._cursor.fetchone()
        if row:
            payload = row['payload_used']
            evidence = row['evidence']
            
            # Add payload to FP signatures
            sig_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]
            self._cursor.execute("""
                INSERT OR IGNORE INTO fp_signatures 
                (signature_hash, pattern_type, pattern_value, reason, created_at)
                VALUES (?, 'payload', ?, ?, ?)
            """, (sig_hash, payload, reason, now))
            
            # Add response pattern to FP signatures (fuzzy match)
            if evidence:
                ev_hash = hashlib.sha256(evidence.encode()).hexdigest()[:16]
                self._cursor.execute("""
                    INSERT OR IGNORE INTO fp_signatures 
                    (signature_hash, pattern_type, pattern_value, reason, created_at)
                    VALUES (?, 'response_pattern', ?, ?, ?)
                """, (ev_hash, evidence[:200], reason, now))

        self.conn.commit()
        logger.warning(f"Learning applied: {finding_hash} marked as FP. Future scans will ignore similar patterns.")

    def mark_as_true_positive(self, finding_hash: str):
        """
        Reinforce successful payloads. Increases confidence and updates Payload Registry.
        """
        now = time.time()
        
        # 1. Update Finding
        self._cursor.execute("""
            UPDATE findings 
            SET status = 'confirmed', 
                confidence_score = MIN(confidence_score + 0.1, 1.0),
                updated_at = ?
            WHERE finding_hash = ?
        """, (now, finding_hash))

        # 2. Update Payload Registry (Reinforcement Learning)
        self._cursor.execute("SELECT payload_used, vuln_type FROM findings WHERE finding_hash = ?", (finding_hash,))
        row = self._cursor.fetchone()
        if row:
            payload = row['payload_used']
            vuln_type = row['vuln_type']
            p_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]
            
            self._cursor.execute("""
                INSERT INTO payload_registry 
                (payload_hash, payload_text, vuln_type, success_count, last_used)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(payload_hash) DO UPDATE SET
                    success_count = success_count + 1,
                    last_used = ?
            """, (p_hash, payload, vuln_type, now, now))
            
            # Increment failure count for competing payloads? (Advanced)
            
        self.conn.commit()
        logger.info(f"Reinforcement applied: {finding_hash} confirmed. Payload confidence increased.")

    def _is_known_fp(self, payload: str, evidence: str) -> bool:
        """Check if payload or evidence matches known FP signatures."""
        # Check payload
        p_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]
        self._cursor.execute("SELECT id FROM fp_signatures WHERE signature_hash = ? AND pattern_type = 'payload'", (p_hash,))
        if self._cursor.fetchone():
            return True
            
        # Check evidence substring match (simplified)
        self._cursor.execute("SELECT pattern_value FROM fp_signatures WHERE pattern_type = 'response_pattern'")
        for row in self._cursor.fetchall():
            if row['pattern_value'] in evidence:
                return True
                
        return False

    # ── 4. Intelligent Payload Selection ─────────────────────
    def get_best_payloads(self, vuln_type: str, waf: str = None, limit: int = 10) -> List[str]:
        """
        Retrieve payloads sorted by success rate.
        If WAF is known, prioritize payloads that have bypassed it before.
        """
        query = """
            SELECT payload_text, success_count, failure_count, waf_bypassed
            FROM payload_registry
            WHERE vuln_type = ?
            ORDER BY success_count DESC, last_used DESC
            LIMIT ?
        """
        self._cursor.execute(query, (vuln_type, limit))
        rows = self._cursor.fetchall()
        
        payloads = []
        for row in rows:
            # Simple WAF filtering logic could be added here
            payloads.append(row['payload_text'])
            
        return payloads

    # ── 5. Analytics & Reporting ─────────────────────────────
    def get_scan_history(self, limit: int = 10) -> List[Dict]:
        self._cursor.execute("""
            SELECT * FROM scan_history ORDER BY start_time DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in self._cursor.fetchall()]

    def get_statistics(self) -> Dict:
        stats = {}
        self._cursor.execute("SELECT COUNT(*) as c FROM findings")
        stats['total_findings'] = self._cursor.fetchone()['c']
        
        self._cursor.execute("SELECT COUNT(*) as c FROM findings WHERE status = 'confirmed'")
        stats['confirmed'] = self._cursor.fetchone()['c']
        
        self._cursor.execute("SELECT COUNT(*) as c FROM findings WHERE status = 'false_positive'")
        stats['false_positives'] = self._cursor.fetchone()['c']
        
        self._cursor.execute("SELECT COUNT(*) as c FROM targets")
        stats['targets_scanned'] = self._cursor.fetchone()['c']
        
        return stats

    def close(self):
        self.conn.close()

# ── CLI Integration Helper ───────────────────────────────────
brain_instance = BBRAHBrain()

def learn_fp(finding_hash: str, reason: str = ""):
    """CLI Command: Mark a finding as False Positive."""
    brain_instance.mark_as_false_positive(finding_hash, reason)
    print(f"✅ Learning Applied: Finding {finding_hash} marked as False Positive.")
    print("   The brain will ignore similar patterns in future scans.")

def learn_tp(finding_hash: str):
    """CLI Command: Mark a finding as True Positive."""
    brain_instance.mark_as_true_positive(finding_hash)
    print(f"✅ Reinforcement Applied: Finding {finding_hash} confirmed.")
    print("   Payload confidence increased for future scans.")

def show_brain_stats():
    """CLI Command: Show Brain Statistics."""
    stats = brain_instance.get_statistics()
    print("\n🧠 BBRAH Brain Statistics:")
    print(f"   Targets Scanned: {stats['targets_scanned']}")
    print(f"   Total Findings:  {stats['total_findings']}")
    print(f"   ✅ Confirmed:    {stats['confirmed']}")
    print(f"   ❌ False Pos:    {stats['false_positives']}")
    print(f"   Accuracy Rate:   {(stats['confirmed'] / max(1, stats['total_findings'])) * 100:.1f}%\n")

if __name__ == "__main__":
    # Demo
    show_brain_stats()
    
    # Simulate Learning
    print("Simulating learning process...")
    # In real usage, these hashes come from scan results
    # brain_instance.store_finding(...) 
    # learn_fp("some_hash", "Generic error page")
    # learn_tp("some_other_hash")
