"""Test GraphQL module against local DVGA."""
import asyncio
from modules.graphql_introspect import hunt_graphql

async def test():
    print("=" * 50)
    print("  GRAPHQL TEST: DVGA (localhost:5013)")
    print("=" * 50)
    r = await hunt_graphql("localhost:5013")
    print(f"  Endpoint: {r.get('endpoint')}")
    print(f"  Findings: {len(r.get('findings', []))}")
    print(f"  Tested: {r.get('tested', 0)}")
    for f in r.get("findings", []):
        print(f"    [{f['severity'].upper()}] {f['type']}")
        print(f"      Evidence: {f.get('evidence','')[:120]}")
    analysis = r.get("schema_analysis", {})
    if analysis:
        print(f"\n  Schema: {analysis.get('total_types', 0)} types, {analysis.get('total_fields', 0)} fields")
        print(f"  Queries: {len(analysis.get('queries', []))}")
        for q in analysis.get('queries', []):
            print(f"    - {q['field']}({', '.join(q['args'])})")
        print(f"  Mutations: {len(analysis.get('mutations', []))}")
        for m in analysis.get('mutations', []):
            print(f"    - {m['field']}({', '.join(m['args'])})")
        print(f"  Admin endpoints: {len(analysis.get('admin_endpoints', []))}")
        print(f"  Auth endpoints: {len(analysis.get('auth_endpoints', []))}")
        print(f"  User data: {len(analysis.get('user_data_endpoints', []))}")
        print(f"  Dangerous mutations: {len(analysis.get('dangerous_mutations', []))}")
        for d in analysis.get('dangerous_mutations', []):
            print(f"    - {d['field']}")
        print(f"  Sensitive fields: {len(analysis.get('sensitive_fields', []))}")
        for s in analysis.get('sensitive_fields', []):
            print(f"    - {s['type']}.{s['field']}")

asyncio.run(test())
