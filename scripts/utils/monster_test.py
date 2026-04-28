"""Monster Agent v3.0 — Live Test Suite"""
import os, sys
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import asyncio, json, time

TARGET = 'https://ginandjuice.shop'

async def run_monster_test():
    results = {'target': TARGET, 'tested': 0, 'passed': 0, 'failed': 0, 'findings': 0, 'phases': [], 'errors': []}
    start = time.time()

    tests = [
        ('cloud_scanner', 'scan_cloud_assets', [TARGET]),
        ('subdomain_takeover_v2', 'scan_subdomain_takeover', ['ginandjuice.shop']),
        ('email_attack', 'scan_email_security', ['ginandjuice.shop']),
        ('supply_chain', 'scan_supply_chain', [TARGET]),
        ('electron_attack', 'scan_electron', [TARGET]),
        ('payment_processor', 'scan_payment_security', [TARGET]),
        ('llm_attack', 'scan_llm_endpoints', [TARGET]),
        ('credential_monitor', 'scan_credentials', [TARGET]),
        ('container_scanner', 'scan_containers', ['ginandjuice.shop']),
        ('business_logic_suite', 'run_business_logic_tests', [TARGET]),
        ('business_detector', 'detect_business_model', ['ginandjuice.shop']),
    ]

    for i, (mod_name, func_name, args) in enumerate(tests, 1):
        print(f'[{i}/{len(tests)}] {mod_name}...', end=' ', flush=True)
        results['tested'] += 1
        try:
            mod = __import__(mod_name)
            func = getattr(mod, func_name)
            r = await func(*args)
            findings = len(r.get('findings', [])) if isinstance(r, dict) else 0
            results['findings'] += findings
            results['passed'] += 1
            status = f'OK ({findings} findings)'
            if mod_name == 'business_detector':
                btype = r.get('business_type', '?') if isinstance(r, dict) else '?'
                status = f'OK (type={btype})'
            print(status)
            results['phases'].append({'module': mod_name, 'status': 'OK', 'findings': findings})
        except Exception as e:
            err = str(e)[:100]
            print(f'ERROR: {err}')
            results['failed'] += 1
            results['errors'].append(f'{mod_name}: {err}')
            results['phases'].append({'module': mod_name, 'status': 'ERROR', 'error': err})

    # Test brain modules (non-network)
    print(f'\n--- BRAIN TESTS ---')

    # Hypothesis Engine
    print('[BRAIN 1] hypothesis_engine...', end=' ', flush=True)
    results['tested'] += 1
    try:
        from hypothesis_engine import HypothesisEngine
        he = HypothesisEngine()
        hyps = he.generate_hypotheses('/api/users/1', {'id': '1'}, {}, ['flask'])
        print(f'OK ({len(hyps)} hypotheses)')
        results['passed'] += 1
        results['phases'].append({'module': 'hypothesis_engine', 'status': 'OK', 'findings': len(hyps)})
    except Exception as e:
        print(f'ERROR: {str(e)[:80]}')
        results['failed'] += 1
        results['errors'].append(f'hypothesis_engine: {str(e)[:100]}')

    # Smart Chain
    print('[BRAIN 2] smart_chain...', end=' ', flush=True)
    results['tested'] += 1
    try:
        from smart_chain import suggest_chains
        chains = suggest_chains([
            {'type': 'xss', 'severity': 'medium'},
            {'type': 'no_csp', 'severity': 'info'},
        ])
        print(f'OK ({len(chains)} chains)')
        results['passed'] += 1
        results['phases'].append({'module': 'smart_chain', 'status': 'OK', 'findings': len(chains)})
    except Exception as e:
        print(f'ERROR: {str(e)[:80]}')
        results['failed'] += 1
        results['errors'].append(f'smart_chain: {str(e)[:100]}')

    # Hunter Toolchain
    print('[BRAIN 3] hunter_toolchain...', end=' ', flush=True)
    results['tested'] += 1
    try:
        from hunter_toolchain import get_available_tools
        tools = get_available_tools()
        avail = sum(1 for t in tools.values() if t.available)
        print(f'OK ({avail}/{len(tools)} tools)')
        results['passed'] += 1
        results['phases'].append({'module': 'hunter_toolchain', 'status': 'OK', 'findings': avail})
    except Exception as e:
        print(f'ERROR: {str(e)[:80]}')
        results['failed'] += 1
        results['errors'].append(f'hunter_toolchain: {str(e)[:100]}')

    elapsed = time.time() - start
    results['elapsed'] = round(elapsed, 1)

    print(f'\n{"="*50}')
    print(f'  MONSTER v3.0 TEST RESULTS')
    print(f'{"="*50}')
    print(f'  Target:    {TARGET}')
    print(f'  Tested:    {results["tested"]} modules')
    print(f'  Passed:    {results["passed"]}')
    print(f'  Failed:    {results["failed"]}')
    print(f'  Findings:  {results["findings"]}')
    print(f'  Time:      {elapsed:.1f}s')
    print(f'{"="*50}')

    if results['errors']:
        print(f'\nErrors:')
        for e in results['errors']:
            print(f'  - {e}')

    os.makedirs('output', exist_ok=True)
    with open('output/monster_v3_test.json', 'w') as f:
        json.dump(results, f, indent=2, default=str)

if __name__ == '__main__':
    asyncio.run(run_monster_test())
