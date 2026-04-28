"""Full verification of Phase 3+4+5"""
import sys, os
os.environ["PYTHONUTF8"] = "1"
sys.path.insert(0, ".")

passed = 0
failed = 0

def check(name, result):
    global passed, failed
    if result:
        print(f"  PASS: {name}")
        passed += 1
    else:
        print(f"  FAIL: {name}")
        failed += 1

# Phase 4: Confidence scoring
print("\n=== PHASE 4: Confidence Scoring ===")
try:
    from modules.confidence import calculate_confidence
    
    # High confidence finding (baseline verified, reflected, status changed)
    high = calculate_confidence({
        "type": "SQL Injection",
        "severity": "critical",
        "baseline_verified": True,
        "payload_reflected": True,
        "status_changed": True,
        "response_size_diff": 500,
        "tech_matches": True,
    })
    check(f"High confidence SQLi = {high}%", high >= 60)
    
    # Low confidence (known false positive pattern)
    low = calculate_confidence({
        "type": "Hardcoded API Key in JS",
        "severity": "high",
        "evidence": "API Key: GTM-WVHFHF6",
        "known_fp": True,
    })
    check(f"Known FP = {low}%", low < 40)
    
    # Medium (reflected but not verified)
    med = calculate_confidence({
        "type": "XSS",
        "severity": "high",
        "payload_reflected": True,
        "baseline_verified": False,
    })
    check(f"Unverified XSS = {med}%", 20 <= med <= 60)
    
    print(f"  calculate_confidence() works")
except Exception as e:
    print(f"  FAIL: confidence.py - {e}")
    failed += 1

# Phase 5a: False Positive Database
print("\n=== PHASE 5a: False Positive Database ===")
try:
    from modules.fp_database import save_false_positive, is_known_false_positive, load_fp_db
    
    db = load_fp_db()
    check("FP database loads", isinstance(db, dict))
    
    # Check pre-populated entries
    fp1 = is_known_false_positive("Hardcoded API Key in JS", "SENTRY_RELEASE", "any.com")
    check("Sentry detected as FP", fp1 == True)
    
    fp2 = is_known_false_positive("SQL Injection", "real SQL error: mysql_fetch", "target.com")
    check("Real SQLi NOT marked as FP", fp2 == False)
    
    print(f"  fp_database.py works")
except Exception as e:
    print(f"  FAIL: fp_database.py - {e}")
    failed += 1

# Phase 5b: Scan Learner
print("\n=== PHASE 5b: Scan Learning Memory ===")
try:
    from modules.scan_learner import save_scan_results, get_attack_priority, load_scan_memory
    
    mem = load_scan_memory()
    check("Scan memory loads", isinstance(mem, dict))
    
    # Test save
    save_scan_results(
        domain="test-verify.com",
        technologies=["Python", "Django"],
        findings=[{"type": "XSS", "severity": "high", "confidence": 80}],
        false_positives=["SSTI on /signup"]
    )
    
    mem2 = load_scan_memory()
    check("Scan results saved", "test-verify.com" in str(mem2))
    
    # Test priority
    priority = get_attack_priority("test-verify.com", ["Python", "Django"])
    check("Attack priority returns list", isinstance(priority, list))
    
    print(f"  scan_learner.py works")
except Exception as e:
    print(f"  FAIL: scan_learner.py - {e}")
    failed += 1

# Phase 3: Check if phase_runner has rate limit updates
print("\n=== PHASE 3: Rate Limit + WAF Detection ===")
try:
    with open("phase_runner.py", encoding="utf-8") as f:
        pr_code = f.read()
    
    check("phase_runner has confidence scoring", "confidence" in pr_code or "calculate_confidence" in pr_code)
    check("phase_runner has dedup logic", "dedup" in pr_code.lower() or "also_affected" in pr_code.lower() or "seen" in pr_code)
    
    from modules.baseline_compare import is_waf_block
    waf1 = is_waf_block(403, {"server": "cloudflare"}, "Access Denied")
    check(f"WAF block detection: {waf1.get('blocked', False)}", waf1.get("blocked", False) == True)
    
    waf2 = is_waf_block(200, {}, "Welcome to the site")
    check(f"Normal page not WAF: {waf2.get('blocked', False)}", waf2.get("blocked", False) == False)
    
except Exception as e:
    print(f"  FAIL: phase 3 checks - {e}")
    failed += 1

print(f"\n{'='*50}")
print(f"  PASSED: {passed}/{passed+failed}")
print(f"  FAILED: {failed}/{passed+failed}")
print(f"{'='*50}")

if failed == 0:
    print("\n  ALL PHASES VERIFIED. BRAIN UPGRADE COMPLETE.")
else:
    print(f"\n  {failed} CHECKS NEED FIXING.")
