"""Test GraphQL module against live targets."""
import asyncio
from modules.graphql_introspect import hunt_graphql

async def test():
    targets = [
        "countries.trevorblades.com",
        "rickandmortyapi.com",
    ]
    for domain in targets:
        print(f"\n{'='*50}")
        print(f"  GRAPHQL TEST: {domain}")
        print(f"{'='*50}")
        r = await hunt_graphql(domain)
        print(f"  Endpoint: {r.get('endpoint')}")
        print(f"  Findings: {len(r.get('findings', []))}")
        print(f"  Tested: {r.get('tested', 0)}")
        for f in r.get("findings", []):
            print(f"    [{f['severity'].upper()}] {f['type']}: {f.get('evidence','')[:80]}")
        analysis = r.get("schema_analysis", {})
        if analysis:
            print(f"  Schema: {analysis.get('total_types', 0)} types, {analysis.get('total_fields', 0)} fields")
            print(f"  Queries: {len(analysis.get('queries', []))}")
            print(f"  Mutations: {len(analysis.get('mutations', []))}")
            print(f"  Admin endpoints: {len(analysis.get('admin_endpoints', []))}")
            print(f"  User data: {len(analysis.get('user_data_endpoints', []))}")
            print(f"  Dangerous mutations: {len(analysis.get('dangerous_mutations', []))}")

asyncio.run(test())
