"""
Bug Bounty Agent - GitHub/GitLab Secret Scanner
Search public repos for leaked API keys, passwords, internal URLs.
People commit secrets every day and never realize it.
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
import logging
import re

import httpx

from config import REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

# GitHub code search (no auth needed for basic search)
GITHUB_SEARCH_URL = "https://api.github.com/search/code"

# Patterns to search for
SECRET_QUERIES = [
    '"{domain}" password',
    '"{domain}" api_key',
    '"{domain}" apikey',
    '"{domain}" secret_key',
    '"{domain}" access_token',
    '"{domain}" aws_secret',
    '"{domain}" private_key',
    '"{domain}" database_url',
    '"{domain}" jdbc:',
    '"{domain}" mongodb+srv',
]

# Also search for the org name
ORG_QUERIES = [
    '"{org}" password filename:.env',
    '"{org}" secret filename:config',
    '"{org}" api_key filename:.yml',
    '"{org}" token filename:.json',
]


async def hunt_github_secrets(domain: str) -> dict:
    """Search GitHub for leaked secrets related to the target."""
    results = {"findings": [], "tested": 0, "repos_found": [], "total_results": 0}

    # Extract org name from domain (e.g., "example.com" -> "example")
    org = domain.split(".")[0]

    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "BugBountyAgent/1.0",
    }

    async with httpx.AsyncClient(verify=False, timeout=30) as client:
        all_results = []

        # Search for domain-specific secrets
        for query_template in SECRET_QUERIES[:5]:
            query = query_template.replace("{domain}", domain)
            try:
                resp = await client.get(
                    GITHUB_SEARCH_URL,
                    params={"q": query, "per_page": 5},
                    headers=headers,
                )
                results["tested"] += 1

                if resp.status_code == 200:
                    data = resp.json()
                    count = data.get("total_count", 0)
                    results["total_results"] += count

                    if count > 0:
                        items = data.get("items", [])
                        for item in items[:3]:
                            repo = item.get("repository", {}).get("full_name", "")
                            path = item.get("path", "")
                            html_url = item.get("html_url", "")

                            if repo not in results["repos_found"]:
                                results["repos_found"].append(repo)

                            all_results.append({
                                "repo": repo,
                                "path": path,
                                "url": html_url,
                                "query": query,
                            })

                elif resp.status_code == 403:
                    # Rate limited
                    break

                # GitHub rate limit: 10 searches/min without auth
                await asyncio.sleep(6)

            except Exception as e:
                logger.debug(f"GitHub search: {e}")

        # Search for org-specific secrets
        for query_template in ORG_QUERIES[:3]:
            query = query_template.replace("{org}", org)
            try:
                resp = await client.get(
                    GITHUB_SEARCH_URL,
                    params={"q": query, "per_page": 5},
                    headers=headers,
                )
                results["tested"] += 1

                if resp.status_code == 200:
                    data = resp.json()
                    count = data.get("total_count", 0)
                    results["total_results"] += count

                    if count > 0:
                        for item in data.get("items", [])[:3]:
                            repo = item.get("repository", {}).get("full_name", "")
                            path = item.get("path", "")
                            html_url = item.get("html_url", "")
                            all_results.append({
                                "repo": repo, "path": path,
                                "url": html_url, "query": query,
                            })

                elif resp.status_code == 403:
                    break

                await asyncio.sleep(6)

            except Exception:
                pass

        # Generate findings
        if all_results:
            unique_repos = list(set(r["repo"] for r in all_results))
            results["findings"].append({
                "type": "GitHub Secret Exposure",
                "severity": "high",
                "location": f"GitHub ({len(unique_repos)} repositories)",
                "evidence": f"Found {len(all_results)} code results mentioning '{domain}' with potential secrets across {len(unique_repos)} repos: {', '.join(unique_repos[:5])}",
                "payload": "; ".join(r["url"] for r in all_results[:5]),
                "remediation": "Review all flagged repositories. Rotate any exposed credentials immediately. Use GitHub secret scanning alerts.",
            })

            # Individual high-value findings
            sensitive_files = [r for r in all_results if any(
                p in r["path"].lower() for p in [".env", "config", "secret", "credential", "password", ".key", ".pem"]
            )]
            if sensitive_files:
                results["findings"].append({
                    "type": "Sensitive File on GitHub",
                    "severity": "critical",
                    "location": sensitive_files[0]["url"],
                    "evidence": f"Sensitive file '{sensitive_files[0]['path']}' found in repo '{sensitive_files[0]['repo']}' containing references to {domain}.",
                    "payload": sensitive_files[0]["url"],
                    "remediation": "Remove the file from GitHub. Rotate ALL credentials in the file. Check git history for other leaks.",
                })

    return results
