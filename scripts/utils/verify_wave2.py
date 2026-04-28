"""Wave 2 Final Verification."""
import json, os

code = open("modules/bug_hunter.py", encoding="utf-8").read()

wave1 = ["wayback_recon","smart_wordlist","js_recon","context_xss","time_sqli",
         "idor_hunter","advanced_attacks","blind_xss","chain_engine","exploit_gen",
         "stealth","request_logger","response_diff"]
wave2 = ["jwt_attack","nosql_injection","graphql_introspect","upload_attack","waf_fingerprint"]
all_mods = wave1 + wave2

print("=" * 50)
print("  WAVE 1 + WAVE 2 FINAL VERIFICATION")
print("=" * 50)

wired = 0
for m in all_mods:
    found = f"from modules.{m}" in code
    tag = "W1" if m in wave1 else "W2"
    status = "WIRED" if found else "MISSING <---"
    if found:
        wired += 1
    print(f"  [{tag}] {m}: {status}")

print(f"\n  Modules wired: {wired}/{len(all_mods)}")

# Count total module files
total_files = len([f for f in os.listdir("modules") if f.endswith(".py") and f != "__init__.py"])
print(f"  Module files: {total_files}")

# Check report
r = json.loads(open("output/bughunt_demo_testfire_net.json", encoding="utf-8").read())
print(f"  Findings: {r['total_findings']}")
print(f"  Requests logged: {r.get('request_log', {}).get('total_requests', 0)}")
print(f"  Exploits: {len(r.get('exploits', []))}")
print(f"  Chains: {r.get('chain_count', 0)}")

# Check stealth
print(f"\n  Stealth: {'_rand_ua()' in code and 'USER_AGENTS[0]' not in code}")
print(f"  LoggingClient: {'class LoggingClient' in code}")
print(f"  Scan config used: {'scanning_cfg' in code}")
print(f"  --profile flag: {'--profile' in open('cli.py', encoding='utf-8').read()}")
print(f"  --callback-url flag: {'--callback-url' in open('cli.py', encoding='utf-8').read()}")

if wired == len(all_mods):
    print("\n" + "=" * 50)
    print("  VERDICT: WAVE 1 + WAVE 2 = 100% DONE")
    print("=" * 50)
else:
    print(f"\n  MISSING: {len(all_mods) - wired} modules not wired")
