"""
Bug Bounty Agent - Smart Wordlist Intelligence
Picks payloads based on detected tech stack. No wasted requests.
WordPress? Test WP bugs. Node.js? Test prototype pollution.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


# Tech-specific vulnerability payloads
TECH_PAYLOADS = {
    "WordPress": {
        "paths": [
            "/wp-admin/", "/wp-login.php", "/wp-content/debug.log",
            "/wp-content/uploads/", "/wp-includes/",
            "/wp-json/wp/v2/users", "/xmlrpc.php",
            "/wp-config.php.bak", "/wp-config.php.old", "/wp-config.txt",
            "/?author=1", "/?author=2", "/?author=3",
            "/wp-json/oembed/1.0/embed?url=",
            "/wp-content/plugins/", "/wp-content/themes/",
            "/readme.html", "/license.txt",
        ],
        "params": [
            {"url": "/wp-admin/admin-ajax.php", "param": "action", "values": ["heartbeat", "wp_ajax_nopriv_", "edit_post"]},
        ],
        "vulns": [
            {"name": "WordPress XML-RPC Brute Force", "path": "/xmlrpc.php", "method": "POST",
             "body": '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>',
             "match": "system.listMethods", "severity": "medium"},
            {"name": "WordPress User Enumeration", "path": "/?rest_route=/wp/v2/users",
             "match": '"id"', "severity": "low"},
        ],
    },
    "Node.js": {
        "paths": [
            "/package.json", "/package-lock.json", "/node_modules/",
            "/.npmrc", "/npm-debug.log", "/yarn.lock",
            "/server.js", "/app.js", "/index.js",
        ],
        "params": [
            # Prototype pollution
            {"url": "/", "param": "__proto__[test]", "values": ["polluted"]},
            {"url": "/", "param": "constructor.prototype.test", "values": ["polluted"]},
            {"url": "/api", "param": "__proto__.isAdmin", "values": ["true"]},
        ],
        "vulns": [
            {"name": "Prototype Pollution", "path": "/?__proto__[polluted]=true",
             "match": "polluted", "severity": "high"},
            {"name": "Express Debug Mode", "path": "/",
             "header_match": {"x-powered-by": "Express"}, "severity": "info"},
        ],
    },
    "PHP": {
        "paths": [
            "/phpinfo.php", "/info.php", "/test.php", "/php_info.php",
            "/.env", "/config.php.bak", "/config.php.old",
            "/composer.json", "/composer.lock", "/vendor/",
        ],
        "params": [
            # Type juggling
            {"url": "/login", "param": "password", "values": ["0", "true", "[]"]},
            # File inclusion
            {"url": "/", "param": "page", "values": ["../../../etc/passwd", "php://filter/convert.base64-encode/resource=index", "php://input"]},
            {"url": "/", "param": "file", "values": ["../../../etc/passwd", "/etc/passwd"]},
            {"url": "/", "param": "include", "values": ["../../../etc/passwd"]},
        ],
        "vulns": [
            {"name": "PHP Info Exposed", "path": "/phpinfo.php", "match": "PHP Version", "severity": "medium"},
            {"name": "PHP Type Juggling", "note": "Test login with password=0 or password=true"},
        ],
    },
    "Laravel": {
        "paths": [
            "/.env", "/storage/logs/laravel.log", "/storage/framework/sessions/",
            "/_ignition/health-check", "/_ignition/execute-solution",
            "/api/", "/telescope", "/horizon",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        ],
        "vulns": [
            {"name": "Laravel Debug Mode", "path": "/_ignition/health-check",
             "match": "can_execute_commands", "severity": "critical"},
            {"name": "Laravel Log Exposed", "path": "/storage/logs/laravel.log",
             "match": "Stack trace", "severity": "high"},
        ],
    },
    "Django": {
        "paths": [
            "/admin/", "/admin/login/", "/__debug__/",
            "/settings/", "/static/admin/",
            "/api/", "/api/v1/", "/api/v2/",
        ],
        "vulns": [
            {"name": "Django Debug Mode", "path": "/nonexistent_page_xyz",
             "match": "You're seeing this error because you have", "severity": "high"},
            {"name": "Django Admin Exposed", "path": "/admin/",
             "match": "Django administration", "severity": "medium"},
        ],
    },
    "React": {
        "paths": [
            "/static/js/main.", "/asset-manifest.json", "/manifest.json",
            "/service-worker.js", "/precache-manifest.",
            "/.map", "/static/js/",
        ],
        "vulns": [
            {"name": "Source Maps Exposed", "path": "/static/js/main.js.map",
             "status_match": 200, "severity": "medium",
             "note": "Source maps reveal original source code including API keys and logic"},
        ],
    },
    "Angular": {
        "paths": [
            "/assets/", "/main.js", "/polyfills.js", "/runtime.js",
            "/ngsw.json", "/3rdpartylicenses.txt",
        ],
        "vulns": [
            {"name": "Angular Source Maps", "path": "/main.js.map",
             "status_match": 200, "severity": "medium"},
        ],
    },
    "Vue.js": {
        "paths": [
            "/js/app.js", "/js/chunk-vendors.js",
            "/dist/", "/static/js/",
        ],
        "vulns": [
            {"name": "Vue Source Maps", "path": "/js/app.js.map",
             "status_match": 200, "severity": "medium"},
        ],
    },
    "Next.js": {
        "paths": [
            "/_next/data/", "/_next/static/",
            "/api/", "/_next/image",
            "/_error", "/404",
        ],
        "vulns": [
            {"name": "Next.js Build Manifest", "path": "/_next/static/chunks/webpack.js",
             "status_match": 200, "severity": "low"},
        ],
    },
    "ASP.NET": {
        "paths": [
            "/web.config", "/web.config.bak", "/web.config.old",
            "/elmah.axd", "/trace.axd",
            "/bin/", "/App_Data/",
        ],
        "vulns": [
            {"name": "ASP.NET Trace Enabled", "path": "/trace.axd",
             "match": "Request Details", "severity": "high"},
            {"name": "Elmah Error Log", "path": "/elmah.axd",
             "match": "Error Log", "severity": "high"},
        ],
    },
    "Ruby on Rails": {
        "paths": [
            "/rails/info/properties", "/rails/info/routes",
            "/rails/mailers", "/sidekiq",
            "/Gemfile", "/Gemfile.lock",
        ],
        "vulns": [
            {"name": "Rails Info Exposed", "path": "/rails/info/properties",
             "match": "Rails version", "severity": "medium"},
            {"name": "Sidekiq Dashboard", "path": "/sidekiq",
             "match": "Sidekiq", "severity": "high"},
        ],
    },
    "Spring": {
        "paths": [
            "/actuator", "/actuator/env", "/actuator/health",
            "/actuator/mappings", "/actuator/configprops",
            "/actuator/beans", "/actuator/metrics",
            "/actuator/threaddump", "/actuator/heapdump",
            "/jolokia/", "/h2-console/", "/console/",
        ],
        "vulns": [
            {"name": "Spring Actuator Heapdump", "path": "/actuator/heapdump",
             "status_match": 200, "severity": "critical",
             "note": "Heapdump contains memory including credentials and session tokens"},
            {"name": "H2 Console Exposed", "path": "/h2-console/",
             "match": "H2 Console", "severity": "critical"},
        ],
    },
    "Shopify": {
        "paths": [
            "/admin", "/cart.json", "/products.json",
            "/collections.json", "/meta.json",
        ],
    },
    "Joomla": {
        "paths": [
            "/administrator/", "/configuration.php.bak",
            "/htaccess.txt", "/web.config.txt",
            "/api/index.php/v1/config/application?public=true",
        ],
        "vulns": [
            {"name": "Joomla Config Backup", "path": "/configuration.php.bak",
             "match": "JConfig", "severity": "critical"},
        ],
    },
    "Drupal": {
        "paths": [
            "/CHANGELOG.txt", "/user/register", "/admin/",
            "/core/CHANGELOG.txt", "/node/1",
            "/jsonapi/", "/jsonapi/node/article",
        ],
        "vulns": [
            {"name": "Drupal Version Disclosure", "path": "/CHANGELOG.txt",
             "match": "Drupal", "severity": "low"},
        ],
    },
}


def get_payloads_for_tech(technologies: list[str]) -> dict:
    """
    Given a list of detected technologies, return all relevant payloads.
    """
    result = {
        "paths": [],
        "params": [],
        "vulns": [],
        "matched_techs": [],
    }

    seen_paths = set()

    for tech_name, payloads in TECH_PAYLOADS.items():
        # Check if this tech was detected
        if any(tech_name.lower() in t.lower() for t in technologies):
            result["matched_techs"].append(tech_name)

            for path in payloads.get("paths", []):
                if path not in seen_paths:
                    seen_paths.add(path)
                    result["paths"].append({"path": path, "source": tech_name})

            result["params"].extend(payloads.get("params", []))
            result["vulns"].extend(payloads.get("vulns", []))

    return result


def get_all_tech_names() -> list[str]:
    """Get all supported technology names."""
    return list(TECH_PAYLOADS.keys())
