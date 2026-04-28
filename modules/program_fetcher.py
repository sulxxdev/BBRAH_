"""
Bug Bounty Agent - Program Fetcher
Pull active bug bounty programs from HackerOne and Bugcrowd.
Know exactly what you're allowed to scan and what pays.
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent / "data"
PROGRAMS_FILE = DATA_DIR / "programs.json"

# HackerOne public API (no auth needed for directory)
H1_API = "https://hackerone.com/graphql"

# Bugcrowd public programs page
BC_URL = "https://bugcrowd.com/programs.json"


async def fetch_hackerone_programs(limit: int = 50) -> list:
    """Fetch active programs from HackerOne."""
    programs = []

    # HackerOne has a public directory API
    query = {
        "query": """
        query DirectoryQuery($cursor: String, $secureOrderBy: FiltersSecureOrderInput, $where: FiltersSearchQueryInput) {
            me { id }
            teams(first: 25, after: $cursor, secure_order_by: $secureOrderBy, where: $where) {
                edges {
                    node {
                        handle
                        name
                        url
                        offers_bounties
                        state
                        started_accepting_at
                        resolved_report_count
                        triage_active
                    }
                }
            }
        }
        """,
        "variables": {
            "where": {
                "submission_state": {"_eq": "open"},
                "offers_bounties": {"_eq": True},
            },
            "secureOrderBy": {"started_accepting_at": {"_direction": "DESC"}},
        },
    }

    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.post(
                H1_API,
                json=query,
                headers={"Content-Type": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json()
                teams = data.get("data", {}).get("teams", {}).get("edges", [])
                for edge in teams[:limit]:
                    node = edge.get("node", {})
                    programs.append({
                        "platform": "hackerone",
                        "name": node.get("name", ""),
                        "handle": node.get("handle", ""),
                        "url": f"https://hackerone.com/{node.get('handle', '')}",
                        "offers_bounties": node.get("offers_bounties", False),
                        "resolved_reports": node.get("resolved_report_count", 0),
                    })
    except Exception as e:
        logger.debug(f"HackerOne fetch: {e}")

    return programs


async def fetch_bugcrowd_programs(limit: int = 50) -> list:
    """Fetch active programs from Bugcrowd."""
    programs = []

    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.get(
                "https://bugcrowd.com/programs.json",
                params={"sort[]": "promoted-desc", "hidden[]": "false", "page[]": "1"},
            )
            if resp.status_code == 200:
                data = resp.json()
                for prog in data.get("programs", [])[:limit]:
                    programs.append({
                        "platform": "bugcrowd",
                        "name": prog.get("name", ""),
                        "handle": prog.get("code", ""),
                        "url": f"https://bugcrowd.com/{prog.get('code', '')}",
                        "offers_bounties": prog.get("max_payout", 0) > 0,
                        "max_payout": prog.get("max_payout", 0),
                    })
    except Exception as e:
        logger.debug(f"Bugcrowd fetch: {e}")

    return programs


async def fetch_all_programs() -> dict:
    """Fetch programs from all platforms."""
    h1, bc = await asyncio.gather(
        fetch_hackerone_programs(),
        fetch_bugcrowd_programs(),
    )

    result = {
        "fetched_at": datetime.now().isoformat(),
        "hackerone": h1,
        "bugcrowd": bc,
        "total": len(h1) + len(bc),
    }

    # Save to file
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROGRAMS_FILE.write_text(json.dumps(result, indent=2), encoding="utf-8")

    return result


def get_cached_programs() -> dict:
    """Get previously fetched programs."""
    if PROGRAMS_FILE.exists():
        try:
            return json.loads(PROGRAMS_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"hackerone": [], "bugcrowd": [], "total": 0}


def search_programs(query: str) -> list:
    """Search cached programs by name."""
    data = get_cached_programs()
    results = []
    q = query.lower()
    for prog in data.get("hackerone", []) + data.get("bugcrowd", []):
        if q in prog.get("name", "").lower() or q in prog.get("handle", "").lower():
            results.append(prog)
    return results
