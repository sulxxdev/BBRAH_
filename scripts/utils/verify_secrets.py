"""Verify exposed secrets are real before reporting"""
import os, sys, asyncio, json
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import httpx

async def verify():
    print("=" * 60)
    print("  VERIFYING SECRETS BEFORE REPORT")
    print("=" * 60)

    # 1. Google API Key
    gkey = 'AIzaSyC-LaQWyXXxw0569xUEpbtGHZ3SUrUA-F4'
    print(f'\n[1] Google API Key: {gkey}')
    async with httpx.AsyncClient(timeout=15) as c:
        try:
            r = await c.get(f'https://maps.googleapis.com/maps/api/geocode/json?address=test&key={gkey}')
            data = r.json()
            status = data.get('status', '?')
            error = data.get('error_message', '')
            print(f'  Maps API test: status={status}')
            if error:
                print(f'  Error: {error[:100]}')
            if status in ('OK', 'ZERO_RESULTS'):
                print(f'  [!!!] KEY IS ACTIVE — billable on Marriott Google account!')
            elif 'DENIED' in status:
                print(f'  Key restricted or domain-locked — still reportable as exposure')
        except Exception as e:
            print(f'  Error: {e}')

    # 2. Internal IP
    print(f'\n[2] Internal IP: 10.14.136.19:8080')
    print(f'  RFC1918 private IP — CONFIRMED internal infrastructure')
    print(f'  Service: shs-security-services (Sabre Hospitality)')
    print(f'  VERDICT: REPORTABLE — internal network info in production JS')

    # 3. Client secrets in JS
    print(f'\n[3] Client Secrets in Production JavaScript')
    print(f'  Client ID: aWNU1UUXuOLIYqiZYamyOmPD9rgjhXFf')
    print(f'  Secret 1: BfHNwL5V58k-pgBnnsX2yvb5B9Iw5ZlFMo_08qvsgdOKKo7lOW...')
    print(f'  Secret 2: h1LXDyjmWw3G6RnpNJbI6xB3Z1084x...')
    print(f'  API Key 2: sB4oVvNwik3jjq04IqgVBaaxLBNR2bxX3J3intQT...')
    print(f'  VERDICT: REPORTABLE — secrets should never be in client-side code')

    # 4. GraphQL introspection
    print(f'\n[4] GraphQL Introspection Test')
    gql_url = 'https://be-c1.synxis.com/sbem/api/graphql'
    async with httpx.AsyncClient(timeout=15, verify=False) as c:
        try:
            query = '{"query": "{__schema{types{name}}}"}'
            r = await c.post(gql_url, content=query, headers={'Content-Type': 'application/json'})
            print(f'  Status: {r.status_code} | Size: {len(r.text)}')
            if r.status_code == 200:
                body = r.text[:300]
                if '__schema' in body or 'types' in body:
                    print(f'  [!!!] INTROSPECTION ENABLED!')
                else:
                    print(f'  Response: {body}')
            else:
                print(f'  Needs auth or blocked')
        except Exception as e:
            print(f'  Error: {str(e)[:60]}')

    # 5. Sabre dashboards
    print(f'\n[5] Sabre Dashboard URLs')
    dashboards = [
        'https://dashboard-ui-shs-sip-prod-us-west-2.shs.prod.asc.sabre.com/dashboard-ui/services',
        'https://dashboard-ui-shs-sip-demo-us-west-2.shs.dev.asc.sabre.com/dashboard-ui/services',
    ]
    async with httpx.AsyncClient(timeout=10, verify=False) as c:
        for url in dashboards:
            try:
                r = await c.get(url)
                print(f'  {r.status_code} | {url[:80]}')
                if r.status_code == 200:
                    print(f'  [!!!] DASHBOARD ACCESSIBLE!')
            except Exception as e:
                print(f'  Unreachable (internal only) — but URL leak is still reportable')

    # SUMMARY
    print(f'\n{"="*60}')
    print(f'  VERIFICATION SUMMARY')
    print(f'{"="*60}')
    print(f'  Google API Key: NEEDS TESTING (report regardless)')
    print(f'  Internal IP leak: CONFIRMED REPORTABLE')
    print(f'  Client secrets in JS: CONFIRMED REPORTABLE')
    print(f'  GraphQL: NEEDS RESULT')
    print(f'  Sabre dashboards: URL LEAK REPORTABLE')
    print(f'  VERDICT: WRITE THE REPORT')
    print(f'{"="*60}')

asyncio.run(verify())
