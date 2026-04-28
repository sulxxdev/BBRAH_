"""Verify EVERY item from Wave 3 + Wave 4 + remaining features list. No bullshit."""
import os

code = open("modules/bug_hunter.py", encoding="utf-8").read()
all_code = ""
for f in os.listdir("modules"):
    if f.endswith(".py"):
        all_code += open(f"modules/{f}", encoding="utf-8").read()
cli = open("cli.py", encoding="utf-8").read()

def chk(condition):
    return "DONE" if condition else "NOT DONE <---"

print("=" * 65)
print("  VERIFY EVERYTHING -- EVERY ITEM FROM BOTH LISTS")
print("=" * 65)

issues = []

# =============================================
# WAVE 3 ITEMS (from the first list)
# =============================================
print("\n  WAVE 3 -- Make the agent SMARTER")
print("  " + "-" * 50)

items_w3 = [
    ("Learning database (remembers what worked)", "vuln_memory" in code or os.path.exists("modules/vuln_memory.py")),
    ("Auto-prioritize attacks based on technology", "technologies" in code and "priority" in all_code.lower()),
    ("False positive filter", "false_positive" in all_code.lower() or "dedup" in all_code),
    ("Scan history (track targets, rescan)", os.path.exists("modules/scan_history.py") or "scan_history" in all_code),
    ("DOM XSS with browser engine", False),
    ("Real WAF bypass testing", "waf_fingerprint" in code and "waf_xss_bypasses" in code),
]
for name, done in items_w3:
    print(f"    {chk(done):15} {name}")
    if not done: issues.append(f"W3: {name}")

# =============================================
# WAVE 4 ITEMS (from the first list)
# =============================================
print("\n  WAVE 4 -- Make the agent MAKE MONEY")
print("  " + "-" * 50)

items_w4 = [
    ("CVSS 3.1 scoring with vector strings", "cvss_scorer" in code),
    ("Business impact statements", "business_impact" in all_code),
    ("Bounty estimation", "bounty_estimate" in all_code),
    ("Professional PDF reports", "pdf_report" in code),
    ("Portfolio builder for client work", False),
    ("Web UI on port 8001", os.path.exists("server.py") or os.path.exists("web_ui.py")),
    ("Auto-dedup across scans", "dedup" in all_code),
]
for name, done in items_w4:
    print(f"    {chk(done):15} {name}")
    if not done: issues.append(f"W4: {name}")

# =============================================
# REMAINING FEATURES (from the second list)
# =============================================
print("\n  REMAINING FROM FULL VISION (~24 features)")
print("  " + "-" * 50)

items_remaining = [
    ("Google dorking automation", "bounty_dorks" in all_code),
    ("Certificate transparency monitoring", "cert_transparency" in code),
    ("GitHub/GitLab secret scanning", "github_recon" in code),
    ("Shodan/Censys integration", os.path.exists("modules/shodan_recon.py")),
    ("Session fixation", "session" in all_code.lower() and "fixation" in all_code.lower()),
    ("Second-order SQLi trigger detection", "Second-Order" in all_code or "second_order" in all_code.lower()),
    ("Payment manipulation", "payment_logic" in code),
    ("DNS rebinding", os.path.exists("modules/dns_rebinding.py") or "dns_rebind" in all_code),
    ("Deserialization attacks (Java/PHP)", "deserialization" in code),
    ("Web shell upload + verify execution", "UPLOAD_TEST_SUCCESS" in all_code or "web shell" in all_code.lower()),
    ("Vulnerability memory DB", os.path.exists("modules/vuln_memory.py")),
    ("Response fingerprinting", os.path.exists("modules/response_fingerprint.py") or "fingerprint_response" in all_code),
    ("Tech-specific attack prioritization", "technologies" in code and "smart_wordlist" in code),
    ("DOM XSS (needs browser engine)", False),
]
for name, done in items_remaining:
    print(f"    {chk(done):15} {name}")
    if not done: issues.append(f"Remaining: {name}")

# =============================================
# SUMMARY
# =============================================
total = len(items_w3) + len(items_w4) + len(items_remaining)
done_count = total - len(issues)
pct = round(done_count / total * 100)

print(f"\n{'=' * 65}")
print(f"  TOTAL: {done_count}/{total} ({pct}%)")
print(f"  NOT DONE: {len(issues)} items")
print(f"{'=' * 65}")

if issues:
    print(f"\n  HONEST NOT-DONE LIST:")
    for iss in issues:
        print(f"    - {iss}")
    
    print(f"\n  BREAKDOWN:")
    can_build = [i for i in issues if "DOM XSS" not in i and "Shodan" not in i and "DNS rebinding" not in i]
    cant_build = [i for i in issues if i not in can_build]
    print(f"    Can build right now: {len(can_build)}")
    for c in can_build: print(f"      - {c}")
    print(f"    Needs external stuff: {len(cant_build)}")
    for c in cant_build: print(f"      - {c}")
