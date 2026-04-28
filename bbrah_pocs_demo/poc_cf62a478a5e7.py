#!/usr/bin/env python3
"""
SQL Injection in Login Form
===========================
Vulnerability: SQLI
Severity: HIGH
CVE: N/A
CWE: CWE-89
Target: https://example.com/login
Parameter: username

Blind SQL injection in username parameter allows data extraction

Prerequisites:
  - None

Verification:


WARNING: For authorized security testing only.
"""
import sys
import requests

TARGET = "https://example.com/login"
PARAM = "username"


import requests
import sys

TARGET = "https://example.com/login"
PARAM = "username"

# Craft exploit payload
payload = "PLACEHOLDER_PAYLOAD"

try:
    resp = requests.post(TARGET, data={PARAM: payload}, timeout=10)
    if resp.status_code == 200:
        print(f"[+] Exploit successful! Response: {resp.text[:200]}")
        if "EXPECTED_OUTCOME" in resp.text:
            print("[+] Vulnerability confirmed!")
            sys.exit(0)
    else:
        print(f"[-] Unexpected response: {resp.status_code}")
except requests.RequestException as e:
    print(f"[-] Connection error: {e}")

print("[-] Exploit may need manual tuning")
sys.exit(1)
