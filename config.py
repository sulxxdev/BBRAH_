"""
Bug Bounty Agent - Configuration
"""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# Paths
BASE_DIR = Path(__file__).parent
TEMPLATES_DIR = BASE_DIR / "templates"
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

# Server
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8001"))
DEBUG = os.getenv("DEBUG", "false").lower() == "true"

# HTTP Client
REQUEST_TIMEOUT = 10
MAX_CONCURRENT = 30
RATE_LIMIT_DELAY = 0.05

# User Agents
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
]

# Sensitive files to check
SENSITIVE_PATHS = [
    "/.env", "/.env.bak", "/.env.local", "/.env.production",
    "/.git/config", "/.git/HEAD",
    "/.svn/entries",
    "/wp-config.php", "/wp-config.php.bak",
    "/.htaccess", "/.htpasswd",
    "/server-status", "/server-info",
    "/phpinfo.php", "/info.php",
    "/robots.txt", "/sitemap.xml",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/.well-known/security.txt",
    "/backup.zip", "/backup.tar.gz", "/backup.sql",
    "/database.sql", "/db.sql", "/dump.sql",
    "/config.php", "/config.yml", "/config.json",
    "/admin", "/admin/login", "/administrator",
    "/wp-admin", "/wp-login.php",
    "/phpmyadmin", "/pma",
    "/.DS_Store",
    "/package.json", "/composer.json",
    "/Dockerfile", "/docker-compose.yml",
    "/.dockerenv",
    "/api/v1", "/api/docs", "/swagger.json", "/openapi.json",
    "/graphql", "/graphiql",
    "/.well-known/openid-configuration",
    "/trace.axd", "/elmah.axd",
    "/debug/default/view",
    "/actuator", "/actuator/health", "/actuator/env",
]

# Security headers to check
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "required": True,
        "severity": "medium",
        "description": "HSTS not set -- vulnerable to SSL stripping attacks",
    },
    "Content-Security-Policy": {
        "required": True,
        "severity": "medium",
        "description": "CSP not set -- vulnerable to XSS and injection attacks",
    },
    "X-Frame-Options": {
        "required": True,
        "severity": "medium",
        "description": "X-Frame-Options not set -- vulnerable to clickjacking",
    },
    "X-Content-Type-Options": {
        "required": True,
        "severity": "low",
        "description": "X-Content-Type-Options not set -- MIME type sniffing possible",
    },
    "X-XSS-Protection": {
        "required": False,
        "severity": "info",
        "description": "X-XSS-Protection not set (deprecated but still useful)",
    },
    "Referrer-Policy": {
        "required": True,
        "severity": "low",
        "description": "Referrer-Policy not set -- may leak sensitive URLs",
    },
    "Permissions-Policy": {
        "required": False,
        "severity": "low",
        "description": "Permissions-Policy not set",
    },
}

# Report
REPORT_TITLE = "Bug Bounty Recon Report"
REPORT_AUTHOR = "Bounty Agent v1.0"
