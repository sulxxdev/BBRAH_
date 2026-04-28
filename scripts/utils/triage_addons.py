import json, os
os.environ["PYTHONUTF8"] = "1"

with open("output/bughunt_addons_allizom_org.json", encoding="utf-8") as f:
    data = json.load(f)

findings = data["findings"]
print(f"Target: addons.allizom.org (Mozilla Firefox Addons Staging)")
print(f"Total: {len(findings)} findings\n")

for i, f in enumerate(findings, 1):
    sev = f.get("severity", "?").upper()
    print(f"#{i} [{sev}] {f['type']}")
    print(f"   URL: {f.get('location','')[:120]}")
    print(f"   Evidence: {f.get('evidence','')[:200]}")
    print(f"   Payload: {f.get('payload','')[:100]}")
    print()
