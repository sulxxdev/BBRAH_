"""THE ABSOLUTE FINAL COUNT."""
import os

code = open("modules/bug_hunter.py", encoding="utf-8").read()

# Every module that should be wired
wired_mods = [
    "wayback_recon", "smart_wordlist", "js_recon", "context_xss", "time_sqli",
    "idor_hunter", "advanced_attacks", "blind_xss", "chain_engine", "exploit_gen",
    "stealth", "request_logger", "response_diff",
    "jwt_attack", "nosql_injection", "graphql_introspect", "upload_attack", "waf_fingerprint",
    "xxe_attack", "ssrf_attack", "prototype_pollution", "race_condition", "ssti_scanner", "oauth_attack",
    "cvss_scorer", "pdf_report",
    "cert_transparency", "github_recon", "payment_logic", "deserialization",
    "auth_scanner", "dir_bruteforce", "subdomain_takeover", "header_injection", "fuzzer",
    "vuln_memory", "scan_history",
    "dom_xss",
]

print("=" * 60)
print("  THE ABSOLUTE FINAL COUNT")
print("=" * 60)

wired = 0
for m in wired_mods:
    found = f"from modules.{m}" in code
    exists = os.path.exists(f"modules/{m}.py")
    if found and exists:
        wired += 1
    else:
        print(f"  ISSUE: {m} wired={found} file={exists}")

# Standalone modules (not in pipeline but exist)
standalone = ["portfolio", "response_fingerprint"]
standalone_ok = sum(1 for m in standalone if os.path.exists(f"modules/{m}.py"))

# Web UI
web_ui = os.path.exists("web_ui.py")

total_files = len([f for f in os.listdir("modules") if f.endswith(".py") and f != "__init__.py"])
pipeline_size = os.path.getsize("modules/bug_hunter.py")

print(f"\n  Pipeline modules wired: {wired}/{len(wired_mods)}")
print(f"  Standalone modules: {standalone_ok}/{len(standalone)}")
print(f"  Web UI: {web_ui}")
print(f"  Total module files: {total_files}")
print(f"  Pipeline size: {pipeline_size:,} bytes")

# What's left
remaining = []
if not os.path.exists("modules/shodan_recon.py"): remaining.append("Shodan/Censys (needs $59/mo API key)")
if not os.path.exists("modules/dns_rebinding.py"): remaining.append("DNS rebinding (needs DNS server)")

print(f"\n  REMAINING (needs external infrastructure): {len(remaining)}")
for r in remaining:
    print(f"    - {r}")

total_features = wired + standalone_ok + (1 if web_ui else 0)
max_features = len(wired_mods) + len(standalone) + 1 + len(remaining)
pct = round(total_features / max_features * 100)

print(f"\n  BUILT: {total_features}/{max_features} ({pct}%)")
buildable = len(wired_mods) + len(standalone) + 1
print(f"  BUILDABLE (no external deps): {total_features}/{buildable} ({round(total_features/buildable*100)}%)")
print("=" * 60)
