"""
Bug Bounty Agent - Dorking Module
Generates targeted Google dork queries for bug bounty reconnaissance.
"""

import logging

logger = logging.getLogger(__name__)


def generate_bounty_dorks(domain: str) -> dict:
    """
    Generate bug bounty focused Google dork queries for a target domain.
    """
    dorks = []

    # Subdomain discovery
    dorks.append({
        "query": f"site:*.{domain} -www",
        "category": "subdomains",
        "description": "Find subdomains not including www",
        "severity": "recon",
    })
    dorks.append({
        "query": f"site:{domain} -www -mail",
        "category": "subdomains",
        "description": "Find pages excluding www and mail",
        "severity": "recon",
    })

    # Exposed files & directories
    dorks.append({
        "query": f'site:{domain} intitle:"index of"',
        "category": "exposed_files",
        "description": "Open directory listings",
        "severity": "high",
    })
    dorks.append({
        "query": f'site:{domain} filetype:env "DB_PASSWORD" OR "API_KEY" OR "SECRET"',
        "category": "exposed_files",
        "description": "Exposed .env files with credentials",
        "severity": "critical",
    })
    dorks.append({
        "query": f'site:{domain} filetype:log "password" OR "error" OR "exception"',
        "category": "exposed_files",
        "description": "Exposed log files",
        "severity": "high",
    })
    dorks.append({
        "query": f'site:{domain} filetype:sql "INSERT INTO" OR "CREATE TABLE"',
        "category": "exposed_files",
        "description": "Exposed SQL dumps",
        "severity": "critical",
    })
    dorks.append({
        "query": f'site:{domain} filetype:xml "password" OR "secret"',
        "category": "exposed_files",
        "description": "XML files with credentials",
        "severity": "high",
    })
    dorks.append({
        "query": f'site:{domain} filetype:conf "password" OR "secret"',
        "category": "exposed_files",
        "description": "Config files with credentials",
        "severity": "high",
    })
    dorks.append({
        "query": f'site:{domain} filetype:bak OR filetype:old OR filetype:backup',
        "category": "exposed_files",
        "description": "Backup files",
        "severity": "medium",
    })

    # Exposed credentials & keys
    dorks.append({
        "query": f'site:github.com "{domain}" "api_key" OR "apikey" OR "api_secret"',
        "category": "credentials",
        "description": "API keys leaked on GitHub",
        "severity": "critical",
    })
    dorks.append({
        "query": f'site:github.com "{domain}" "password" OR "secret" OR "token"',
        "category": "credentials",
        "description": "Passwords/secrets on GitHub",
        "severity": "critical",
    })
    dorks.append({
        "query": f'site:pastebin.com "{domain}"',
        "category": "credentials",
        "description": "Domain mentioned on Pastebin (potential leaks)",
        "severity": "high",
    })
    dorks.append({
        "query": f'site:trello.com "{domain}"',
        "category": "credentials",
        "description": "Domain on Trello boards (may expose internal info)",
        "severity": "medium",
    })

    # Vulnerable parameters
    dorks.append({
        "query": f'site:{domain} inurl:"id=" OR inurl:"page=" OR inurl:"file="',
        "category": "parameters",
        "description": "URL parameters (potential SQL injection / LFI)",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} inurl:"redirect=" OR inurl:"url=" OR inurl:"next="',
        "category": "parameters",
        "description": "Redirect parameters (potential open redirect)",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} inurl:"search=" OR inurl:"q=" OR inurl:"query="',
        "category": "parameters",
        "description": "Search parameters (potential XSS)",
        "severity": "medium",
    })

    # Admin & login
    dorks.append({
        "query": f'site:{domain} intitle:"admin" OR intitle:"login" OR intitle:"dashboard"',
        "category": "admin",
        "description": "Admin panels and login pages",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} inurl:admin OR inurl:login OR inurl:panel',
        "category": "admin",
        "description": "Admin URLs",
        "severity": "medium",
    })

    # Error pages & debug
    dorks.append({
        "query": f'site:{domain} "Fatal error" OR "Warning:" OR "Stack trace"',
        "category": "errors",
        "description": "Error messages (info leaks)",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} "phpinfo()" OR "PHP Version"',
        "category": "errors",
        "description": "phpinfo exposure",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} inurl:debug OR inurl:trace',
        "category": "errors",
        "description": "Debug/trace pages",
        "severity": "medium",
    })

    # Sensitive documents
    dorks.append({
        "query": f'site:{domain} filetype:pdf "confidential" OR "internal" OR "private"',
        "category": "documents",
        "description": "Confidential PDFs",
        "severity": "medium",
    })
    dorks.append({
        "query": f'site:{domain} filetype:xlsx OR filetype:csv "password" OR "email"',
        "category": "documents",
        "description": "Spreadsheets with sensitive data",
        "severity": "high",
    })

    # API endpoints
    dorks.append({
        "query": f'site:{domain} inurl:api OR inurl:graphql OR inurl:swagger',
        "category": "api",
        "description": "API endpoints and documentation",
        "severity": "low",
    })
    dorks.append({
        "query": f'site:{domain} filetype:json "api" OR "token" OR "key"',
        "category": "api",
        "description": "JSON files with API info",
        "severity": "medium",
    })

    # WordPress specific
    dorks.append({
        "query": f'site:{domain} inurl:wp-content/uploads',
        "category": "wordpress",
        "description": "WordPress upload directory",
        "severity": "low",
    })
    dorks.append({
        "query": f'site:{domain} inurl:wp-json/wp/v2/users',
        "category": "wordpress",
        "description": "WordPress user enumeration via REST API",
        "severity": "medium",
    })

    # Categorize
    categories = {}
    for dork in dorks:
        cat = dork["category"]
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(dork)

    return {
        "domain": domain,
        "total_dorks": len(dorks),
        "categories": categories,
        "dorks": dorks,
        "note": "Only use these on targets you have explicit permission to test (HackerOne/Bugcrowd programs).",
    }
