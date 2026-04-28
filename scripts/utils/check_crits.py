import json, os
os.environ["PYTHONUTF8"] = "1"

with open("output/bughunt_semrush_com.json", encoding="utf-8") as f:
    data = json.load(f)

findings = data["findings"]
crits = [f for f in findings if f.get("severity","").lower() == "critical"]
highs = [f for f in findings if f.get("severity","").lower() == "high"]

print(f"=== {len(crits)} CRITICAL findings ===\n")
for i, f in enumerate(crits, 1):
    print(f"#{i} {f['type']}")
    print(f"   URL: {f.get('location','')[:90]}")
    print(f"   Evidence: {f.get('evidence','')[:120]}")
    print(f"   Payload: {f.get('payload','')[:60]}")
    print()

print(f"\n=== {len(highs)} HIGH findings ===\n")
for i, f in enumerate(highs, 1):
    print(f"#{i} {f['type']}")
    print(f"   URL: {f.get('location','')[:90]}")
    print(f"   Evidence: {f.get('evidence','')[:120]}")
    print()
