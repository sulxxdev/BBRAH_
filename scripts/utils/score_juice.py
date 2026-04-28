"""Score the Juice Shop scan results."""
import json

r = json.loads(open("output/bughunt_demo_owasp_juice_shop.json", encoding="utf-8").read())
findings = r.get("findings", [])

print(f"Total findings: {len(findings)}")
req_log = r.get("request_log", {})
print(f"Requests: {req_log.get('total_requests', 0)}")
print(f"Chains: {r.get('chain_count', 0)}")
print(f"Exploits: {len(r.get('exploits', []))}")
print()

sevs = {}
for f in findings:
    s = f.get("severity", "UNKNOWN")
    sevs[s] = sevs.get(s, 0) + 1
print("BY SEVERITY:")
for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
    if s in sevs:
        print(f"  {s}: {sevs[s]}")

types = {}
for f in findings:
    t = f.get("type", "Unknown")
    sev = f.get("severity", "UNKNOWN")
    if t not in types:
        types[t] = {"count": 0, "severity": sev}
    types[t]["count"] += 1

print()
print("BY TYPE:")
for t, info in sorted(types.items(), key=lambda x: -x[1]["count"]):
    print(f"  [{info['severity']}] {t}: {info['count']}")

print()
print("=" * 50)
print("WAVE 2 MODULE RESULTS")
print("=" * 50)
jwt = [f for f in findings if "JWT" in f.get("type", "")]
nosql = [f for f in findings if "NoSQL" in f.get("type", "")]
graphql = [f for f in findings if "GraphQL" in f.get("type", "")]
upload = [f for f in findings if "Upload" in f.get("type", "")]
waf = [f for f in findings if "WAF" in f.get("type", "")]

print(f"  JWT: {len(jwt)} findings")
for f in jwt:
    print(f"    - [{f['severity']}] {f['type']}: {f.get('evidence', '')[:100]}")

print(f"  NoSQL: {len(nosql)} findings")
for f in nosql:
    print(f"    - [{f['severity']}] {f['type']}: {f.get('evidence', '')[:100]}")

print(f"  GraphQL: {len(graphql)} findings")
for f in graphql:
    print(f"    - [{f['severity']}] {f['type']}: {f.get('evidence', '')[:100]}")

print(f"  File Upload: {len(upload)} findings")
print(f"    (showing first 5)")
for f in upload[:5]:
    print(f"    - [{f['severity']}] {f.get('evidence', '')[:80]}")

print(f"  WAF: {len(waf)} findings")
for f in waf:
    print(f"    - [{f['severity']}] {f['type']}: {f.get('evidence', '')[:100]}")

# What Juice Shop has that we SHOULD have found
print()
print("=" * 50)
print("KNOWN JUICE SHOP VULNS vs OUR FINDINGS")
print("=" * 50)
known = {
    "XSS (Reflected)": any("XSS" in f.get("type","") and "Reflected" in f.get("type","") for f in findings),
    "XSS (Stored/DOM)": any("XSS" in f.get("type","") and "Stored" in f.get("type","") or "DOM" in f.get("type","") for f in findings),
    "SQL Injection": any("SQL" in f.get("type","") for f in findings),
    "NoSQL Injection": any("NoSQL" in f.get("type","") for f in findings),
    "JWT Manipulation": any("JWT" in f.get("type","") for f in findings),
    "File Upload": any("Upload" in f.get("type","") for f in findings),
    "IDOR": any("IDOR" in f.get("type","") for f in findings),
    "CSRF": any("CSRF" in f.get("type","") for f in findings),
    "Exposed Git": any("Git" in f.get("type","") for f in findings),
    "Hardcoded Secrets": any("Key" in f.get("type","") or "Secret" in f.get("type","") for f in findings),
    "Database Backup": any("Backup" in f.get("type","") for f in findings),
    "Missing Rate Limit": any("Rate" in f.get("type","") for f in findings),
    "Debug Endpoints": any("Debug" in f.get("type","") for f in findings),
}

for vuln, found in known.items():
    status = "FOUND" if found else "MISSED <---"
    print(f"  {vuln}: {status}")
