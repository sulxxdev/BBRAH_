"""Test NoSQL module against local mock server."""
import asyncio
from modules.nosql_injection import hunt_nosql

async def test():
    print("=" * 50)
    print("  NoSQL INJECTION TEST: localhost:5014")
    print("=" * 50)

    # Simulate what bug_hunter would pass
    forms = [
        {"action": "http://localhost:5014/login", "fields": ["username", "password"]},
    ]
    parameters = [
        {"url": "http://localhost:5014/login", "param": "username"},
    ]

    r = await hunt_nosql("localhost:5014", forms, parameters)
    print(f"  Findings: {len(r.get('findings', []))}")
    print(f"  Tested: {r.get('tested', 0)}")
    for f in r.get("findings", []):
        print(f"    [{f['severity'].upper()}] {f['type']}")
        print(f"      Location: {f.get('location','')}")
        print(f"      Evidence: {f.get('evidence','')[:120]}")
        print(f"      Payload: {f.get('payload','')[:100]}")
    if not r.get("findings"):
        print("  NOTE: {r.get('note', 'No note')}")
        print("  This means the module needs fixing -- the mock server IS vulnerable")

asyncio.run(test())
