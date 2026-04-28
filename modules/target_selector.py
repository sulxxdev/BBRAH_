"""
Smart Target Selector -- Pick the best bug bounty programs from HackerOne.
Downloads live program data, scores each by bounty potential, and saves
top picks to data/hunt_targets.json for the scan scheduler.

Usage:
    from modules.target_selector import pick_best_targets, save_targets_to_hunt
    targets = pick_best_targets(count=5)
    save_targets_to_hunt(targets)
"""

import json
import os
import sys
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

TARGETS_FILE = DATA_DIR / "hunt_targets.json"
HACKERONE_DATA_URL = (
    "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data"
    "/main/data/hackerone_data.json"
)

# Cache file so we don't re-download every call
CACHE_FILE = DATA_DIR / "hackerone_cache.json"
CACHE_MAX_AGE = 3600 * 6  # 6 hours


def _download_hackerone_data() -> list:
    """
    Download HackerOne program data. Uses cached copy if fresh enough.
    Returns list of program dicts.
    """
    # Check cache
    if CACHE_FILE.exists():
        try:
            age = os.path.getmtime(str(CACHE_FILE))
            if (datetime.now().timestamp() - age) < CACHE_MAX_AGE:
                with open(CACHE_FILE, encoding="utf-8") as f:
                    data = json.load(f)
                print(f"  [Target Selector] Using cached data ({len(data)} programs)", flush=True)
                return data
        except Exception:
            pass

    print(f"  [Target Selector] Downloading HackerOne data...", flush=True)

    try:
        req = urllib.request.Request(
            HACKERONE_DATA_URL,
            headers={
                "User-Agent": "Mozilla/5.0 BountyAgent/1.0",
                "Accept": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            data = json.loads(raw.decode("utf-8"))
    except urllib.error.URLError as e:
        print(f"  [!] Download failed: {e}", flush=True)
        # Try cache even if stale
        if CACHE_FILE.exists():
            with open(CACHE_FILE, encoding="utf-8") as f:
                return json.load(f)
        return []
    except Exception as e:
        print(f"  [!] Parse failed: {e}", flush=True)
        return []

    # Save cache
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=True)
        print(f"  [Target Selector] Cached {len(data)} programs", flush=True)
    except Exception:
        pass

    return data


def _score_program(program: dict) -> dict | None:
    """
    Score a single HackerOne program. Returns a scored dict or None if filtered out.

    Scoring:
        offers_bounties=True:                    +20
        response_efficiency_percentage > 95:     +15
        Has WILDCARD assets:                     +10 per wildcard (max +30)
        Has URL assets eligible for bounty:      +5 per URL (max +20)
        response_efficiency_percentage == 100:   +10 bonus
    """
    name = program.get("name", "")
    handle = program.get("handle", "")
    url = program.get("url", f"https://hackerone.com/{handle}")
    offers_bounties = program.get("offers_bounties", False)
    resp_rate = program.get("response_efficiency_percentage", 0) or 0

    targets_list = program.get("targets", {})
    # targets can be a dict with "in_scope" or a list depending on data format
    in_scope = []
    if isinstance(targets_list, dict):
        in_scope = targets_list.get("in_scope", [])
    elif isinstance(targets_list, list):
        in_scope = targets_list

    # Count web targets and wildcards
    web_targets = []
    wildcards = []
    for asset in in_scope:
        asset_type = (asset.get("asset_type", "") or "").upper()
        identifier = asset.get("asset_identifier", "") or ""
        eligible = asset.get("eligible_for_bounty", False)

        if asset_type == "URL" and eligible:
            web_targets.append(identifier)
        elif asset_type == "WILDCARD" and eligible:
            wildcards.append(identifier)
        # Also catch domains listed as URL that look like wildcards
        elif asset_type == "URL" and identifier.startswith("*.") and eligible:
            wildcards.append(identifier)

    # Filter: must have at least 1 web target (URL or WILDCARD) eligible for bounty
    if not web_targets and not wildcards:
        return None

    # Calculate score
    score = 0

    if offers_bounties:
        score += 20

    if resp_rate > 95:
        score += 15

    # Wildcard bonus: +10 per wildcard, max +30
    wildcard_bonus = min(len(wildcards) * 10, 30)
    score += wildcard_bonus

    # URL bonus: +5 per URL, max +20
    url_bonus = min(len(web_targets) * 5, 20)
    score += url_bonus

    # Perfect response rate bonus
    if resp_rate == 100:
        score += 10

    return {
        "name": name,
        "handle": handle,
        "url": url,
        "score": score,
        "web_targets": web_targets[:20],  # Cap for readability
        "wildcards": wildcards[:10],
        "response_rate": resp_rate,
    }


def pick_best_targets(count: int = 5) -> list:
    """
    Download HackerOne data and return the top `count` programs by score.

    Returns:
        List of dicts: {name, handle, url, score, web_targets, wildcards, response_rate}
    """
    programs = _download_hackerone_data()
    if not programs:
        print("  [!] No program data available", flush=True)
        return []

    # Score all programs
    scored = []
    for prog in programs:
        result = _score_program(prog)
        if result:
            scored.append(result)

    # Sort by score descending, then by response_rate descending
    scored.sort(key=lambda x: (x["score"], x["response_rate"]), reverse=True)

    top = scored[:count]

    print(f"\n  ╔══════════════════════════════════════════════════════════╗", flush=True)
    print(f"  ║  TOP {count} TARGETS (from {len(scored)} eligible programs)       ║", flush=True)
    print(f"  ╠══════════════════════════════════════════════════════════╣", flush=True)
    for i, t in enumerate(top, 1):
        n = t["name"][:35] + ".." if len(t["name"]) > 37 else t["name"]
        print(
            f"  ║  {i}. {n:<37s} Score: {t['score']:<4d} "
            f"WC:{len(t['wildcards'])} URL:{len(t['web_targets'])}  ║",
            flush=True,
        )
    print(f"  ╚══════════════════════════════════════════════════════════╝\n", flush=True)

    return top


def save_targets_to_hunt(targets: list):
    """
    Save selected targets to data/hunt_targets.json for the scan scheduler.
    Merges with existing targets (no duplicates).
    """
    # Load existing (handle both {"targets": [...]} and bare [...])
    existing = []
    if TARGETS_FILE.exists():
        try:
            with open(TARGETS_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                existing = data
            elif isinstance(data, dict):
                existing = data.get("targets", [])
        except (json.JSONDecodeError, OSError):
            pass

    existing_domains = {t.get("domain", "").lower() for t in existing}
    added = 0

    for t in targets:
        # Extract primary domain from web_targets or wildcards
        domains = set()
        for wt in t.get("web_targets", []):
            # Clean URL to domain
            d = wt.replace("https://", "").replace("http://", "").split("/")[0].strip()
            if d:
                domains.add(d)
        for wc in t.get("wildcards", []):
            d = wc.lstrip("*.")
            if d:
                domains.add(d)

        # Use handle as fallback domain (e.g., handle.com)
        if not domains:
            domains.add(f"{t.get('handle', 'unknown')}.com")

        for domain in domains:
            if domain.lower() not in existing_domains:
                existing.append({
                    "domain": domain.lower(),
                    "program": f"hackerone/{t.get('handle', '')}",
                    "name": t.get("name", ""),
                    "score": t.get("score", 0),
                    "added": datetime.now().isoformat(),
                })
                existing_domains.add(domain.lower())
                added += 1

    # Save
    with open(TARGETS_FILE, "w", encoding="utf-8") as f:
        json.dump({"targets": existing}, f, indent=2, ensure_ascii=True)

    print(f"  [Target Selector] Saved {added} new targets ({len(existing)} total in hunt list)", flush=True)


# ═══════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════

if __name__ == "__main__":
    count = 5
    save = False

    for i, arg in enumerate(sys.argv[1:], 1):
        if arg == "--count" and i < len(sys.argv) - 1:
            try:
                count = int(sys.argv[i + 1])
            except ValueError:
                pass
        if arg == "--save":
            save = True

    targets = pick_best_targets(count=count)

    if save and targets:
        save_targets_to_hunt(targets)
        print("  Targets saved to hunt list. Run scan_scheduler.py to scan them.", flush=True)
    elif targets and not save:
        print("  Add --save to save these targets to the hunt list.", flush=True)
