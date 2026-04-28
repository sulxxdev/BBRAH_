"""Test scope checker."""
from modules.scope_checker import check_scope

tests = [
    "demo.testfire.net",
    "google.com",
    "random-target.com",
    "localhost",
    "juice-shop.herokuapp.com",
    "chase.com",
]

for domain in tests:
    r = check_scope(domain)
    allowed = r["allowed"]
    reason = r["reason"]
    warning = r.get("warning", "")
    tag = "ALLOWED" if allowed else "BLOCKED"
    print(f"  [{tag}] {domain}")
    print(f"    Reason: {reason}")
    if warning:
        print(f"    Warning: {warning[:80]}")
    print()
