from modules.smart_wordlist import get_payloads_for_tech, get_all_tech_names
from modules.response_diff import diff_scan, ResponseFingerprint
from modules.blind_xss import generate_blind_payloads, inject_blind_payloads
from modules.js_recon import full_js_recon, detect_framework, extract_api_routes
from modules.chain_engine import evaluate_chains
from modules.exploit_gen import generate_all_exploits
from modules.waf_bypass import generate_xss_bypasses, generate_sqli_bypasses, get_bypass_count
from modules.passive_recon import full_passive_recon
from modules.dedup import deduplicate_findings, generate_summary
from modules.request_logger import RequestLogger

counts = get_bypass_count()
techs = get_all_tech_names()
blinds = generate_blind_payloads("https://test.oast.fun", "test")

print(f"Smart Wordlist: {len(techs)} tech stacks")
print(f"WAF Bypasses: {counts['total']} total ({counts['xss_bypasses']} XSS, {counts['sqli_bypasses']} SQLi)")
print(f"Blind Payloads: {sum(len(v) for v in blinds.values())} total")
print(f"Chain Rules: 11")
print("All 10 advanced modules imported OK")
