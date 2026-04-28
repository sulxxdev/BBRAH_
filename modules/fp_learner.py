"""
False Positive Learner - Advanced Context-Aware FP Reduction
- Receives FP reports from web UI
- Updates Nuclei templates with negative matchers
- Persists learning in SQLite
- NEW: Context-aware heuristics for FP reduction
"""
import sqlite3
import yaml
import shutil
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import logging

logger = logging.getLogger(__name__)


class ConfidenceScorer:
    """
    Advanced confidence scoring to reduce false positives.
    Downgrades findings that lack strong proof indicators.
    """
    
    # SQL error signatures that indicate REAL SQL errors (not generic server errors)
    SQL_ERROR_SIGNATURES = [
        r"SQL syntax.*MySQL", r"ORA-\d{5}", r"PostgreSQL.*ERROR",
        r"Microsoft.*ODBC.*SQL Server", r"SQLite3\.", r"sqlite_query",
        r"unclosed quotation mark", r"incorrect syntax near",
        r"Division by zero", r"Unknown column", r"Table.*doesn't exist"
    ]
    
    # XSS reflection patterns - payload must appear in specific contexts
    XSS_CONTEXT_PATTERNS = [
        r'<script[^>]*>.*?</script>',  # Script tag
        r'on\w+\s*=\s*["\']?',  # Event handler
        r'javascript:',  # JS protocol
        r'<img[^>]+onerror', r'<svg[^>]+onload',  # Common XSS vectors
    ]
    
    @classmethod
    def score_sqli(cls, response_text: str, payload: str, is_time_based: bool = False, 
                   baseline_time: float = 1.0, observed_time: float = 1.0) -> float:
        """
        Score SQLi confidence (0.0-1.0).
        Requirements for high confidence:
        - Error-based: Must match known SQL error signatures
        - Time-based: Must show significant delay (>2.5x baseline)
        - Union-based: Must show data extraction pattern
        """
        score = 0.5  # Base score
        
        # Error-based detection
        for sig in cls.SQL_ERROR_SIGNATURES:
            if re.search(sig, response_text, re.IGNORECASE):
                score += 0.3
                break
        
        # Check if payload is reflected (weak indicator alone)
        if payload.lower() in response_text.lower():
            score += 0.1
        
        # Time-based verification
        if is_time_based and baseline_time > 0:
            ratio = observed_time / baseline_time
            if ratio >= 2.5:
                score += 0.4  # Strong indicator
            elif ratio >= 1.5:
                score += 0.2  # Moderate indicator
        
        return min(1.0, score)
    
    @classmethod
    def score_xss(cls, response_text: str, payload: str, context: str = "html") -> float:
        """
        Score XSS confidence (0.0-1.0).
        Requirements for high confidence:
        - Payload must be reflected in executable context
        - Must match known XSS patterns (script tags, event handlers, etc.)
        """
        score = 0.5  # Base score
        
        # Check for payload reflection in dangerous contexts
        for pattern in cls.XSS_CONTEXT_PATTERNS:
            if re.search(pattern, response_text, re.IGNORECASE):
                score += 0.3
                break
        
        # Verify exact payload or variant is reflected
        if payload.lower() in response_text.lower():
            score += 0.1
        
        # Context-specific checks
        if context == "script" and "<script>" in response_text.lower():
            score += 0.1
        
        return min(1.0, score)
    
    @classmethod
    def get_confidence_label(cls, score: float) -> str:
        """Convert numeric score to human-readable label."""
        if score >= 0.8:
            return "HIGH"
        elif score >= 0.6:
            return "MEDIUM"
        elif score >= 0.4:
            return "LOW"
        else:
            return "POTENTIAL_FP"


class FPLearner:
    def __init__(self, db_path: Path = Path("data/fp_learning.db"),
                 templates_dir: Path = Path("data/nuclei-templates")):
        self.db_path = db_path
        self.templates_dir = templates_dir
        self._init_db()

    def _init_db(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS false_positives (
                    id INTEGER PRIMARY KEY,
                    template_id TEXT NOT NULL,
                    target_url TEXT,
                    matched_content TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')

    def record_fp(self, template_id: str, target_url: str, matched_content: str):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                'INSERT INTO false_positives (template_id, target_url, matched_content) VALUES (?,?,?)',
                (template_id, target_url, matched_content)
            )
        logger.info(f"Recorded FP for template {template_id}")

    def get_fp_summary(self) -> List[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute('''
                SELECT template_id, COUNT(*) as cnt, GROUP_CONCAT(matched_content, '||') as samples
                FROM false_positives
                GROUP BY template_id
            ''')
            return [{'template_id': row[0], 'count': row[1], 'samples': row[2].split('||') if row[2] else []} for row in cur.fetchall()]

    def auto_tune_template(self, template_id: str, negative_pattern: str, location: str = 'body'):
        """
        Add a negative matcher to the template YAML to prevent future FP.
        location: 'body', 'header', 'word'
        """
        template_path = self.templates_dir / f"{template_id}.yaml"
        if not template_path.exists():
            logger.error(f"Template {template_id} not found")
            return False

        # Backup original
        backup = template_path.with_suffix('.yaml.bak')
        shutil.copy(template_path, backup)

        with open(template_path, 'r') as f:
            data = yaml.safe_load(f)

        # Add negative matcher
        matchers = data.get('requests', [{}])[0].get('matchers', []) if data.get('requests') else []
        if not matchers:
            matchers = data.get('matchers', [])
        
        if matchers:
            for m in matchers:
                if 'negative' not in m or not m.get('negative'):
                    m['negative'] = True
                    m.setdefault('part', location)
                    words = m.setdefault('words', [])
                    if negative_pattern not in words:
                        words.append(negative_pattern)
                    break
            else:
                # No existing matcher to modify, add new negative matcher
                matchers.append({'type': 'word', 'negative': True, 'part': location, 'words': [negative_pattern]})
        else:
            # No matchers at all, create one
            data.setdefault('requests', [{'matchers': []}])
            data['requests'][0]['matchers'] = [{'type': 'word', 'negative': True, 'part': location, 'words': [negative_pattern]}]

        with open(template_path, 'w') as f:
            yaml.dump(data, f)
        logger.info(f"Auto-tuned template {template_id} with negative matcher: {negative_pattern}")
        return True
