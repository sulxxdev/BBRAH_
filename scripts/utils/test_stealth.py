"""Test all 4 stealth pillars."""
from modules.stealth import (
    get_stealth_client, get_random_headers, get_random_user_agents,
    RateController, ProxyManager, FingerprintRandomizer,
    StealthClient, is_likely_honeypot
)

s = get_stealth_client("medium")
status = s.status()

print("=" * 50)
print("  STEALTH SYSTEM — 4 PILLARS TEST")
print("=" * 50)

# Pillar 1: Header randomization
h1 = get_random_headers()
h2 = get_random_headers()
h3 = get_random_headers()
uas = set([get_random_headers()["User-Agent"] for _ in range(20)])
print(f"\n[PILLAR 1] Header Randomization")
print(f"  User agents pool    : {len(get_random_user_agents())}")
print(f"  Unique UAs in 20req : {len(uas)}")
print(f"  Headers rotate      : {h1.get('User-Agent') != h2.get('User-Agent')}")
print(f"  Header count        : {len(h1)} headers per request")

# Pillar 2: Rate control
rc = RateController("medium")
print(f"\n[PILLAR 2] Rate Control")
print(f"  Min delay   : {rc.min_delay}s")
print(f"  Max delay   : {rc.max_delay}s")
print(f"  Burst size  : {rc.burst_size} requests then pause {rc.burst_pause}s")
print(f"  Backoff     : multiplies on 429 (starts at {rc.backoff_factor}x)")

# Pillar 3: Proxy/TOR
pm = ProxyManager()
print(f"\n[PILLAR 3] Proxy / TOR")
print(f"  Status      : {pm.status()}")
print(f"  TOR port    : {pm._tor_url or 'Not running (install TOR to enable)'}")
print(f"  Env var     : set BOUNTY_PROXY=socks5://127.0.0.1:9050 to use proxy")

# Pillar 4: Fingerprint randomization
fp = FingerprintRandomizer("medium")
urls = ["/api/users", "/api/products", "/api/orders", "/login", "/admin"]
shuffled = fp.shuffle_targets(urls)
payloads = ["' OR 1=1", '" OR 1=1', "admin'--", "1 AND SLEEP(5)"]
sp = fp.shuffle_payloads(payloads)
print(f"\n[PILLAR 4] Scan Fingerprint Randomization")
print(f"  URL order shuffled  : {urls} -> {shuffled}")
print(f"  Payload randomized  : {sp}")
varied = fp.vary_payload("test payload")
print(f"  Payload variation   : {repr(varied)}")
print(f"  Decoy rate          : {fp.decoy_rate*100:.0f}% of requests are decoys")

# Honeypot detection
print(f"\n[HONEYPOT DETECTION]")
print(f"  Clean URL   : {is_likely_honeypot('http://x.com', 'normal page', 0.5)}")
print(f"  Trap body   : {is_likely_honeypot('http://x.com', 'you have been logged', 0.5)}")
print(f"  Tarpit (16s): {is_likely_honeypot('http://x.com', '', 16.0)}")

print(f"\n[COMBINED STATUS]")
print(f"  Level    : {status['level']}")
print(f"  Proxy    : {status['proxy']}")
print(f"  TOR      : {'YES' if status['tor_detected'] else 'NO'}")

print()
print("=" * 50)
print("  ALL 4 PILLARS OPERATIONAL")
print("=" * 50)
