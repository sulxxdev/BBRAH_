import urllib.request, json

url = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"
print("Downloading bounty targets data...", flush=True)
with urllib.request.urlopen(url, timeout=30) as r:
    data = json.load(r)

targets = ["semrush", "mozilla"]
for prog in data:
    if prog.get("handle", "").lower() in targets:
        print(f"\n{'='*60}")
        print(f"  {prog['name']} ({prog['handle']})")
        print(f"  Bounties: {prog['offers_bounties']} | Response rate: {prog['response_efficiency_percentage']}%")
        print(f"\n  IN SCOPE:")
        for t in prog["targets"]["in_scope"]:
            b = "[BOUNTY]" if t.get("eligible_for_bounty") else "[no bounty]"
            print(f"    {t['asset_type']:12} {t['asset_identifier']:50} {b}")
        print(f"\n  OUT OF SCOPE (first 10):")
        for t in prog["targets"]["out_of_scope"][:10]:
            print(f"    {t['asset_type']:12} {t['asset_identifier']}")
print("\nDone.")
