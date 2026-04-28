import json, os
os.environ["PYTHONUTF8"] = "1"

with open("output/bughunt_addons_allizom_org.json", encoding="utf-8") as f:
    data = json.load(f)

findings = data["findings"]
print(f"Target: addons.allizom.org")
print(f"Total findings: {len(findings)}\n")

for i, f in enumerate(findings, 1):
    sev = f.get("severity", "?").upper()
    conf = f.get("confidence", "?")
    print(f"#{i} [{sev}] (confidence: {conf}%) {f['type']}")
    print(f"   URL: {f.get('location','')[:100]}")
    print(f"   Evidence: {f.get('evidence','')[:150]}")
    print()
