"""
Bug Bounty Agent - Directory Bruteforce
Discovers hidden paths, admin panels, backup files, and sensitive endpoints.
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
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Curated wordlist -- focused on high-value targets, not noise
WORDLIST = [
    # Admin panels
    "admin", "admin/", "administrator", "admin/login", "admin/dashboard",
    "wp-admin", "wp-login.php", "wp-admin/", "wp-content/",
    "cpanel", "cPanel", "phpmyadmin", "phpMyAdmin", "pma",
    "adminer", "adminer.php", "panel", "manager", "manage",
    "dashboard", "portal", "backend", "cms", "control",
    "sysadmin", "webmaster", "admin.php", "login.php",

    # API / Docs
    "api", "api/", "api/v1", "api/v2", "api/v3",
    "api/docs", "api/swagger", "api/openapi",
    "swagger", "swagger.json", "swagger.yaml", "swagger-ui",
    "swagger-ui.html", "swagger-ui/",
    "openapi.json", "openapi.yaml",
    "graphql", "graphiql", "graphql/console",
    "docs", "docs/", "redoc",

    # Config / Secrets
    ".env", ".env.local", ".env.production", ".env.staging", ".env.backup",
    ".git", ".git/", ".git/config", ".git/HEAD", ".gitignore",
    ".svn", ".svn/entries", ".hg",
    ".htaccess", ".htpasswd",
    "config", "config.php", "config.yml", "config.json", "config.xml",
    "configuration.php", "settings.php", "settings.py", "settings.json",
    "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
    "web.config", "web.config.bak",
    ".DS_Store", "Thumbs.db",
    "crossdomain.xml", "clientaccesspolicy.xml",

    # Backup files
    "backup", "backup/", "backups", "backups/",
    "backup.zip", "backup.tar.gz", "backup.sql", "backup.sql.gz",
    "db.sql", "database.sql", "dump.sql", "data.sql",
    "site.zip", "www.zip", "html.zip", "web.zip",
    "backup.tar", "backup.rar", "backup.7z",
    "old", "old/", "archive", "archive/",
    "temp", "temp/", "tmp", "tmp/",

    # Debug / Dev
    "debug", "debug/", "debug/vars", "debug/pprof",
    "_debug", "__debug__",
    "test", "test/", "testing", "testing/",
    "dev", "dev/", "development",
    "staging", "staging/",
    "phpinfo.php", "info.php", "test.php", "info",
    "elmah.axd", "trace.axd",
    "server-status", "server-info",

    # Spring / Java
    "actuator", "actuator/", "actuator/env", "actuator/health",
    "actuator/info", "actuator/mappings", "actuator/configprops",
    "actuator/beans", "actuator/metrics", "actuator/threaddump",
    "console", "console/", "h2-console", "h2-console/",
    "jolokia", "jolokia/",

    # Auth / User
    "login", "signin", "signup", "register",
    "logout", "signout",
    "forgot-password", "reset-password", "change-password",
    "auth", "auth/", "oauth", "oauth/", "oauth/token",
    "token", "tokens", "session", "sessions",
    "account", "accounts", "profile", "profiles",
    "user", "users", "users/", "members",

    # Common files
    "robots.txt", "sitemap.xml", "sitemap_index.xml",
    "humans.txt", "security.txt", ".well-known/security.txt",
    "favicon.ico", "manifest.json",
    "package.json", "package-lock.json", "yarn.lock",
    "composer.json", "composer.lock",
    "Gemfile", "Gemfile.lock",
    "requirements.txt", "Pipfile", "Pipfile.lock",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    ".dockerenv",
    "Makefile", "Rakefile", "Gruntfile.js", "gulpfile.js",
    "webpack.config.js", "tsconfig.json",
    "README.md", "CHANGELOG.md", "LICENSE",

    # Common app paths
    "uploads", "uploads/", "upload", "upload/",
    "images", "images/", "img", "img/",
    "files", "files/", "media", "media/",
    "assets", "assets/", "static", "static/",
    "public", "public/", "private", "private/",
    "include", "includes", "inc",
    "lib", "libs", "vendor", "vendors",
    "node_modules",
    "cgi-bin", "cgi-bin/",

    # Status / Health
    "health", "healthcheck", "health-check",
    "status", "ping", "version",
    "ready", "readiness", "liveness",
    "metrics", "prometheus",

    # WordPress specific
    "wp-content/uploads/", "wp-content/plugins/",
    "wp-content/themes/", "wp-includes/",
    "wp-json/", "wp-json/wp/v2/users",
    "xmlrpc.php", "wp-cron.php",

    # Error pages
    "404", "500", "error", "errors",
    "403.html", "404.html", "500.html",
]


async def bruteforce_dirs(
    domain: str,
    wordlist: Optional[list[str]] = None,
    extensions: Optional[list[str]] = None,
) -> dict:
    """
    Brute force directories and files on a target domain.

    Args:
        domain: Target domain.
        wordlist: Custom wordlist (uses built-in if None).
        extensions: File extensions to append (e.g., [".php", ".bak"]).

    Returns:
        Dictionary with found paths.
    """
    words = wordlist or WORDLIST
    exts = extensions or []

    # Build URL list
    urls_to_check = []
    for word in words:
        urls_to_check.append(word)
        for ext in exts:
            urls_to_check.append(f"{word}{ext}")

    # Detect base URL (HTTP vs HTTPS)
    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False) as test_client:
            await test_client.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    # Get baseline 404 response for comparison
    baseline_404_size = 0
    try:
        async with httpx.AsyncClient(verify=False) as test_client:
            resp = await test_client.get(
                f"{base_url}/definitely_not_a_real_path_xz9k7m2",
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": USER_AGENTS[0]},
            )
            baseline_404_size = len(resp.content.decode('utf-8', errors='replace'))
    except Exception:
        pass

    results = {
        "domain": domain,
        "base_url": base_url,
        "total_checked": 0,
        "found": [],
        "interesting": [],
        "sensitive": [],
        "admin_panels": [],
        "api_endpoints": [],
        "backup_files": [],
    }

    sem = asyncio.Semaphore(MAX_CONCURRENT)
    found_paths = []

    async def check_path(path: str):
        async with sem:
            url = f"{base_url}/{path}"
            try:
                resp = await httpx.AsyncClient(verify=False).__aenter__()
                try:
                    r = await resp.get(
                        url,
                        timeout=REQUEST_TIMEOUT,
                        headers={"User-Agent": USER_AGENTS[0]},
                        follow_redirects=False,
                    )

                    results["total_checked"] += 1
                    status = r.status_code
                    size = len(r.text)

                    # Skip if it looks like a custom 404
                    if status == 200 and baseline_404_size > 0 and abs(size - baseline_404_size) < 50:
                        return

                    # Categorize findings
                    if status in (200, 301, 302, 403):
                        entry = {
                            "path": f"/{path}",
                            "url": url,
                            "status": status,
                            "size": size,
                            "redirect": r.headers.get("location", "") if status in (301, 302) else "",
                        }

                        found_paths.append(entry)

                        # Categorize
                        pl = path.lower()
                        if any(a in pl for a in ["admin", "panel", "dashboard", "cpanel", "phpmyadmin", "manager"]):
                            entry["category"] = "admin"
                            results["admin_panels"].append(entry)
                        elif any(a in pl for a in ["api", "swagger", "graphql", "openapi", "redoc"]):
                            entry["category"] = "api"
                            results["api_endpoints"].append(entry)
                        elif any(a in pl for a in [".env", ".git", "config", ".htaccess", ".htpasswd", "web.config"]):
                            entry["category"] = "sensitive"
                            results["sensitive"].append(entry)
                        elif any(a in pl for a in ["backup", ".sql", ".zip", ".tar", ".bak", ".old", "dump"]):
                            entry["category"] = "backup"
                            results["backup_files"].append(entry)
                        elif status == 403:
                            entry["category"] = "forbidden"
                            results["interesting"].append(entry)
                        else:
                            entry["category"] = "found"

                finally:
                    await resp.__aexit__(None, None, None)

            except Exception:
                results["total_checked"] += 1

    # Run in batches
    batch_size = 30
    for i in range(0, len(urls_to_check), batch_size):
        batch = urls_to_check[i:i + batch_size]
        await asyncio.gather(*[check_path(p) for p in batch])

    results["found"] = found_paths
    results["total_found"] = len(found_paths)

    return results
