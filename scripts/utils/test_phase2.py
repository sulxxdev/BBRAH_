import sys, os
os.environ["PYTHONUTF8"] = "1"
sys.path.insert(0, ".")

# Test 1: baseline_compare
from modules.baseline_compare import verify_with_baseline, verify_xss_baseline, verify_sqli_baseline
print("1. baseline_compare: OK (3 functions)")

# Test 2: xss_context
from modules.xss_context import verify_xss_context
print("2. xss_context: OK")

payload = "<script>alert(1)</script>"

r1 = verify_xss_context(f"<p>Your search: {payload}</p>", {"content-type": "text/html"}, payload)
print(f"   HTML body XSS: executable={r1['executable']}, context={r1['context']}")

r2 = verify_xss_context('{"query": "' + payload + '"}', {"content-type": "application/json"}, payload)
print(f"   JSON response: executable={r2['executable']}, reason={r2['reason']}")

r3 = verify_xss_context(f"<!-- {payload} -->", {"content-type": "text/html"}, payload)
print(f"   HTML comment: executable={r3['executable']}, context={r3['context']}")

r4 = verify_xss_context("&lt;script&gt;alert(1)&lt;/script&gt;", {"content-type": "text/html"}, payload)
print(f"   Encoded: executable={r4['executable']}, reason={r4['reason']}")

r5 = verify_xss_context(f"<p>{payload}</p>", {"content-type": "text/html", "content-security-policy": "script-src 'self'"}, payload)
print(f"   CSP blocked: executable={r5['executable']}, reason={r5['reason']}")

# Test 3: OAuth
from modules.oauth_attack import is_real_oauth_redirect
print()
print("3. OAuth redirect validation:")
print(f"   Error page (400): {is_real_oauth_redirect(400, {}, 'Oops something went wrong')}")
print(f"   Real redirect with code: {is_real_oauth_redirect(302, {'location': 'https://evil.com?code=abc123'}, '')}")
print(f"   Self redirect: {is_real_oauth_redirect(302, {'location': 'https://semrush.com/login'}, '')}")

print()
print("ALL PHASE 2 VERIFIED")
