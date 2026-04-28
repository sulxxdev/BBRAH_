import json, os
os.environ["PYTHONUTF8"] = "1"

with open("output/bughunt_semrush_com.json", encoding="utf-8") as f:
    data = json.load(f)

findings = data["findings"]
print(f"Total: {len(findings)} findings\n")

types = {}
for f in findings:
    t = f["type"]
    s = f["severity"]
    if t not in types:
        types[t] = {"count": 0, "sevs": [], "examples": []}
    types[t]["count"] += 1
    types[t]["sevs"].append(s)
    if len(types[t]["examples"]) < 2:
        types[t]["examples"].append({
            "location": f.get("location", "")[:100],
            "evidence": f.get("evidence", "")[:100],
            "payload": f.get("payload", "")[:60],
        })

for t, info in sorted(types.items(), key=lambda x: -x[1]["count"]):
    sevs = info["sevs"]
    crits = sevs.count("critical")
    highs = sevs.count("high")
    meds = sevs.count("medium")
    print(f"{'='*60}")
    print(f"  {info['count']}x  {t}")
    print(f"  Severity: {crits}C / {highs}H / {meds}M")
    for ex in info["examples"]:
        print(f"  Location: {ex['location']}")
        print(f"  Evidence: {ex['evidence']}")
        print(f"  Payload:  {ex['payload']}")
        print()
