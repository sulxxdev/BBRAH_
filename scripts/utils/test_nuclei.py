"""Test phased Nuclei integration - runs each category one at a time."""
import asyncio, os
from modules.nuclei_scan import get_nuclei_path

NUCLEI = get_nuclei_path()
TEMPLATE_BASE = os.path.join(os.environ.get("APPDATA", ""), "nuclei", "templates", "nuclei-templates-main", "http")
TARGET = "https://demo.owasp-juice.shop"

PHASES = [
    ("exposed-panels", os.path.join(TEMPLATE_BASE, "exposed-panels"), "critical,high,medium"),
    ("exposures",      os.path.join(TEMPLATE_BASE, "exposures"),      "critical,high,medium"),
    ("misconfiguration", os.path.join(TEMPLATE_BASE, "misconfiguration"), "critical,high,medium"),
    ("technologies",   os.path.join(TEMPLATE_BASE, "technologies"),   "info"),
]

async def run_phase(name, path, severity):
    print(f"  >> Phase: {name}...")
    cmd = [NUCLEI, "-u", TARGET, "-t", path, "-severity", severity,
           "-silent", "-no-color", "-jsonl", "-rate-limit", "30",
           "-timeout", "10", "-bulk-size", "10", "-concurrency", "5"]
    proc = await asyncio.create_subprocess_exec(*cmd,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
        findings = []
        for line in stdout.decode(errors="ignore").strip().split("\n"):
            if not line.strip(): continue
            try:
                import json
                f = json.loads(line)
                findings.append(f)
            except: pass
        print(f"     {name}: {len(findings)} findings")
        return findings
    except asyncio.TimeoutError:
        print(f"     {name}: timed out (skipping)")
        proc.kill()
        return []

async def main():
    print(f"Nuclei: {NUCLEI}")
    print(f"Target: {TARGET}")
    print(f"Phases: {len(PHASES)}")
    print()
    all_findings = []
    for name, path, sev in PHASES:
        if os.path.exists(path):
            findings = await run_phase(name, path, sev)
            all_findings.extend(findings)
        else:
            print(f"  >> {name}: path not found, skipping")
    print()
    print(f"TOTAL FINDINGS: {len(all_findings)}")
    for f in all_findings[:10]:
        info = f.get("info", {})
        print(f"  [{info.get('severity','?')}] {info.get('name','?')}")
        print(f"    {f.get('matched-at','?')[:80]}")

asyncio.run(main())
