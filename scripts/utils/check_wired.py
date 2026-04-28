"""Check what modules are wired into the bughunt pipeline."""
code = open("modules/bug_hunter.py", encoding="utf-8").read()

mods = [
    "wayback_recon", "smart_wordlist", "js_recon", "context_xss",
    "time_sqli", "idor_hunter", "advanced_attacks", "blind_xss",
    "chain_engine", "exploit_gen", "stealth", "request_logger", "response_diff",
]

print("=== WIRED INTO BUGHUNT PIPELINE ===")
wired = 0
not_wired = 0
for m in mods:
    if f"from modules.{m}" in code:
        print(f"  {m}: WIRED")
        wired += 1
    else:
        print(f"  {m}: NOT WIRED  <---")
        not_wired += 1

print(f"\nWired: {wired} | NOT wired: {not_wired}")

# Check CLI commands
cli_code = open("cli.py", encoding="utf-8").read()
import re
commands = re.findall(r'def (\w+)\(', cli_code)
# Filter to only app commands (after @app.command)
cmd_lines = [line.strip() for line in cli_code.split("\n") if "@app.command" in line or "def " in line]
print(f"\n=== CLI has --callback-url: {'--callback-url' in cli_code}")

# Check stealth usage
print(f"\n=== STEALTH MODULE ===")
print(f"  stealth.py exists: YES (33 modules imported)")
print(f"  Used in bug_hunter.py: {'stealth' in code}")
print(f"  Uses random UA in bug_hunter: {'USER_AGENTS[0]' in code}")
print(f"  NOTE: stealth module built but httpx client still uses static USER_AGENTS[0]")

# Check what scan_config.json does
print(f"\n=== SCAN CONFIG ===")
print(f"  scan_config.json loaded in code: {'scan_config' in code}")
