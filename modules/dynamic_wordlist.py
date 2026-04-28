"""
Monster Bug Bounty Agent v3.0 - Dynamic Wordlist & False Positive Learner

Part A: Dynamic wordlist generation from JavaScript endpoints
Part B: False positive learning with SQLite database and Nuclei template auto-tuning
"""

import re
import aiohttp
import asyncio
import logging
import sqlite3
import yaml
from pathlib import Path
from typing import List, Set, Dict, Optional

logger = logging.getLogger(__name__)

# ============================================================================
# Part A: Dynamic Wordlist from JavaScript Endpoints
# ============================================================================


async def scrape_js_endpoints(
    session: aiohttp.ClientSession, 
    js_urls: List[str],
    timeout: int = 10
) -> Set[str]:
    """
    Scrape JavaScript files for API endpoints and paths.
    
    Args:
        session: aiohttp ClientSession
        js_urls: List of JavaScript file URLs to scan
        timeout: Request timeout in seconds
        
    Returns:
        Set of unique endpoint paths found
    """
    endpoints = set()
    
    # Comprehensive patterns for API endpoint detection
    patterns = [
        # Common API path patterns
        r'["\'](/[a-zA-Z0-9_\-\./]+(?:api|v\d+)[a-zA-Z0-9_\-\./]*)["\']',
        # Fetch/XHR calls
        r'fetch\s*\(\s*["\']([^"\']+?)["\']',
        r'axios\.(?:get|post|put|delete)\s*\(\s*["\']([^"\']+?)["\']',
        r'xhr\.open\s*\(\s*["\'][A-Z]+["\']\s*,\s*["\']([^"\']+?)["\']',
        # Angular/React service calls
        r'\$http\.(?:get|post)\s*\(\s*["\']([^"\']+?)["\']',
        r'api\.get\s*\(\s*["\']([^"\']+?)["\']',
        # GraphQL endpoints
        r'["\'](/graphql[^"\']*)["\']',
        # Route definitions
        r'(?:route|path|url)\s*[=:]\s*["\']([^"\']*?/api[^"\']*?)["\']',
    ]
    
    for url in js_urls:
        try:
            logger.debug(f"Scraping JS file: {url}")
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    
                    for pattern in patterns:
                        matches = re.findall(pattern, text, re.IGNORECASE)
                        for match in matches:
                            # Clean up the endpoint
                            endpoint = match.strip().rstrip('/')
                            if endpoint and not endpoint.startswith('#'):
                                # Resolve relative URLs
                                if not endpoint.startswith('/'):
                                    from urllib.parse import urljoin
                                    endpoint = urljoin(url, endpoint)
                                
                                # Extract just the path component
                                from urllib.parse import urlparse
                                parsed = urlparse(endpoint)
                                if parsed.path:
                                    endpoints.add(parsed.path)
                                    
                else:
                    logger.debug(f"JS fetch failed {url}: HTTP {resp.status}")
                    
        except asyncio.TimeoutError:
            logger.debug(f"JS fetch timed out: {url}")
        except Exception as e:
            logger.debug(f"JS fetch failed {url}: {e}")
    
    logger.info(f"Extracted {len(endpoints)} unique endpoints from {len(js_urls)} JS files")
    return endpoints


async def build_dynamic_wordlist(
    target_domain: str,
    js_files: Optional[List[str]] = None,
    output_file: Optional[Path] = None
) -> List[str]:
    """
    Build a dynamic wordlist by scraping JavaScript files from a target domain.
    
    Args:
        target_domain: Target domain to scan
        js_files: Optional list of specific JS file URLs; if None, will discover them
        output_file: Optional file path to save the wordlist
        
    Returns:
        List of discovered endpoints
    """
    import ssl
    
    connector = aiohttp.TCPConnector(ssl=False)
    timeout = aiohttp.ClientTimeout(total=30)
    
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout,
        headers={'User-Agent': 'Mozilla/5.0 (compatible; MonsterAgent/3.0)'}
    ) as session:
        
        # If no JS files provided, try to discover them
        if not js_files:
            js_files = []
            # Common JS file locations
            common_js_paths = [
                '/app.js', '/main.js', '/bundle.js', '/vendor.js',
                '/static/js/main.js', '/assets/app.js', '/js/app.js'
            ]
            
            for path in common_js_paths:
                url = f"https://{target_domain}{path}"
                try:
                    async with session.head(url) as resp:
                        if resp.status == 200:
                            js_files.append(url)
                except:
                    pass
        
        if not js_files:
            logger.warning(f"No JavaScript files found for {target_domain}")
            return []
        
        endpoints = await scrape_js_endpoints(session, js_files)
        
        # Save to file if requested
        if output_file and endpoints:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, 'w') as f:
                for endpoint in sorted(endpoints):
                    f.write(f"{endpoint}\n")
            logger.info(f"Saved {len(endpoints)} endpoints to {output_file}")
        
        return list(endpoints)


# ============================================================================
# Part B: False Positive Learner with pypanuclei
# ============================================================================

DB_PATH = Path('data/fp_learning.db')


def init_fp_db():
    """Initialize the false positive database."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS false_positives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            template_id TEXT NOT NULL,
            response_path TEXT NOT NULL,
            matched TEXT NOT NULL,
            tech_stack TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            notes TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_template 
        ON false_positives(template_id)
    ''')
    
    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_response 
        ON false_positives(response_path)
    ''')
    
    conn.commit()
    conn.close()
    logger.info(f"Initialized FP database at {DB_PATH}")


def learn_false_positive(
    response_path: str, 
    template_id: str, 
    matched_part: str,
    tech_stack: Optional[str] = None,
    notes: Optional[str] = None
):
    """
    Store a user-marked false positive for later template tuning.
    
    Args:
        response_path: The URL/path where the FP occurred
        template_id: Nuclei template ID that generated the FP
        matched_part: The part of the response that was matched
        tech_stack: Optional tech stack info (e.g., "Cloudflare WAF")
        notes: Optional user notes
    """
    init_fp_db()
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO false_positives (template_id, response_path, matched, tech_stack, notes)
        VALUES (?, ?, ?, ?, ?)
    ''', (template_id, response_path, matched_part, tech_stack, notes))
    
    conn.commit()
    conn.close()
    
    logger.info(f"Recorded FP: {template_id} on {response_path}")


def get_fp_patterns(template_id: Optional[str] = None, limit: int = 100) -> List[Dict]:
    """
    Retrieve recorded false positive patterns.
    
    Args:
        template_id: Optional template ID to filter by
        limit: Maximum number of records to return
        
    Returns:
        List of FP records as dictionaries
    """
    init_fp_db()
    
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    if template_id:
        cursor.execute('''
            SELECT * FROM false_positives 
            WHERE template_id = ?
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (template_id, limit))
    else:
        cursor.execute('''
            SELECT * FROM false_positives 
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (limit,))
    
    results = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return results


def auto_tune_template(
    template_yaml: Path, 
    negative_match: str, 
    match_type: str = 'body',
    condition: str = 'and'
) -> bool:
    """
    Add a negative matcher to a Nuclei template YAML to prevent future FPs.
    
    Args:
        template_yaml: Path to the Nuclei template YAML file
        negative_match: String that should NOT be present (FP indicator)
        match_type: Type of matcher ('body', 'header', 'status')
        condition: Matcher condition ('and', 'or')
        
    Returns:
        True if successful, False otherwise
    """
    try:
        with open(template_yaml, 'r') as f:
            template = yaml.safe_load(f)
        
        if not template or 'requests' not in template:
            logger.error(f"Invalid template structure: {template_yaml}")
            return False
        
        # Get the first request block
        requests = template.get('requests', [])
        if not requests:
            logger.error(f"No requests found in template: {template_yaml}")
            return False
        
        request_block = requests[0]
        
        # Initialize matchers if not present
        if 'matchers' not in request_block:
            request_block['matchers'] = []
        
        matchers = request_block['matchers']
        
        # Check if this negative matcher already exists
        for matcher in matchers:
            if (matcher.get('negative') == True and 
                negative_match in matcher.get('words', []) and
                matcher.get('part') == match_type):
                logger.info(f"Negative matcher already exists in {template_yaml.name}")
                return True
        
        # Add the negative matcher
        matchers.append({
            'type': 'word',
            'words': [negative_match],
            'negative': True,
            'part': match_type
        })
        
        # Update matchers-condition if needed
        if len(matchers) > 1:
            request_block['matchers-condition'] = condition
        
        # Write back to file
        with open(template_yaml, 'w') as f:
            yaml.dump(template, f, default_flow_style=False, sort_keys=False)
        
        logger.info(f"Tuned template {template_yaml.name} with negative matcher for '{negative_match}'")
        return True
        
    except Exception as e:
        logger.error(f"Failed to tune template {template_yaml}: {e}")
        return False


def analyze_fp_patterns(template_id: str) -> Dict:
    """
    Analyze false positive patterns for a specific template.
    
    Args:
        template_id: The template ID to analyze
        
    Returns:
        Dictionary with analysis results and recommendations
    """
    fps = get_fp_patterns(template_id, limit=50)
    
    if not fps:
        return {'status': 'no_data', 'recommendations': []}
    
    # Analyze common patterns
    response_paths = [fp['response_path'] for fp in fps]
    matched_parts = [fp['matched'] for fp in fps]
    tech_stacks = [fp['tech_stack'] for fp in fps if fp.get('tech_stack')]
    
    recommendations = []
    
    # Check for common tech stacks
    if tech_stacks:
        from collections import Counter
        tech_counts = Counter(tech_stacks)
        most_common_tech = tech_counts.most_common(1)[0][0]
        recommendations.append(
            f"This template frequently produces FPs on {most_common_tech}. "
            f"Consider adding tech-specific negative matchers."
        )
    
    # Check for common matched strings
    if matched_parts:
        common_matches = Counter(matched_parts).most_common(3)
        for match_str, count in common_matches:
            if count >= 3:
                recommendations.append(
                    f"Add negative matcher for: '{match_str}' (appeared in {count} FPs)"
                )
    
    return {
        'status': 'analyzed',
        'total_fps': len(fps),
        'unique_paths': len(set(response_paths)),
        'common_tech': tech_stacks,
        'recommendations': recommendations
    }


def batch_tune_from_db(template_dir: Path) -> int:
    """
    Automatically tune templates based on all recorded false positives.
    
    Args:
        template_dir: Directory containing Nuclei templates
        
    Returns:
        Number of templates tuned
    """
    init_fp_db()
    
    # Group FPs by template
    fps = get_fp_patterns(limit=1000)
    template_fps = {}
    
    for fp in fps:
        tid = fp['template_id']
        if tid not in template_fps:
            template_fps[tid] = []
        template_fps[tid].append(fp)
    
    tuned_count = 0
    
    for template_id, fp_list in template_fps.items():
        # Find the template file
        template_file = None
        for ext in ['.yaml', '.yml']:
            potential = template_dir / f"{template_id}{ext}"
            if potential.exists():
                template_file = potential
                break
            
            # Also search subdirectories
            for found in template_dir.rglob(f"{template_id}{ext}"):
                template_file = found
                break
        
        if not template_file:
            logger.debug(f"Template not found: {template_id}")
            continue
        
        # Get the most common FP pattern
        matched_parts = [fp['matched'] for fp in fp_list]
        if matched_parts:
            from collections import Counter
            most_common = Counter(matched_parts).most_common(1)[0][0]
            
            if auto_tune_template(template_file, most_common):
                tuned_count += 1
    
    logger.info(f"Batch tuning complete: {tuned_count} templates updated")
    return tuned_count


# Example usage
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    # Initialize database
    init_fp_db()
    
    # Example: Record a false positive
    print("\n=== Recording False Positive ===")
    learn_false_positive(
        response_path="https://example.com/api/status",
        template_id="exposed-panel",
        matched_part="Server: nginx",
        tech_stack="Cloudflare WAF",
        notes="Common header, not actually exposed panel"
    )
    
    # Example: Analyze patterns
    print("\n=== Analyzing FP Patterns ===")
    analysis = analyze_fp_patterns("exposed-panel")
    print(f"Analysis: {analysis}")
    
    # Example: Auto-tune a template (uncomment and modify path)
    # template_path = Path("templates/exposed-panel.yaml")
    # if template_path.exists():
    #     auto_tune_template(template_path, "Server: nginx", match_type="header")
