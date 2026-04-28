import json, os
os.environ["PYTHONUTF8"] = "1"

with open("output/bughunt_oauth_semrush_com.json", encoding="utf-8") as f:
    data = json.load(f)

findings = data["findings"]
# Skip info and SSTI false positives
real = [f for f in findings if f.get("severity","").lower() in ("critical","high","medium") and "Template" not in f.get("type","")]
ssti = [f for f in findings if "Template" in f.get("type","")]

print(f"Target: oauth.semrush.com")
print(f"Total: {len(findings)} findings")
print(f"SSTI (likely false positive): {len(ssti)}")
print(f"Other findings: {len(real)}\n")

for i, f in enumerate(real, 1):
    sev = f.get("severity", "?").upper()
    print(f"#{i} [{sev}] {f['type']}")
    print(f"   URL: {f.get('location','')[:100]}")
    print(f"   Evidence: {f.get('evidence','')[:150]}")
    print(f"   Payload: {f.get('payload','')[:80]}")
    print()
