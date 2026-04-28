"""
Scan Scheduler -- Multi-target scan orchestrator.
Reads targets from data/hunt_targets.json, runs phase_runner on each,
saves results, prints summary, and supports diff mode for new findings.

Usage:
    python scan_scheduler.py                    # Scan all targets
    python scan_scheduler.py --add domain.com   # Add target to hunt list
    python scan_scheduler.py --diff             # Show only NEW findings vs last run
    python scan_scheduler.py --add domain.com --program hackerone/x
"""

import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

# Force UTF-8
os.environ["PYTHONUTF8"] = "1"
os.environ["PYTHONIOENCODING"] = "utf-8"

PYTHON = r"C:\Python314\python.exe"
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "output"
TARGETS_FILE = DATA_DIR / "hunt_targets.json"

DATA_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)


# ═══════════════════════════════════════════════
# Target management
# ═══════════════════════════════════════════════

def load_targets() -> list:
    """Load targets from hunt_targets.json."""
    if not TARGETS_FILE.exists():
        return []
    try:
        with open(TARGETS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        # Handle both {"targets": [...]} and bare [...] formats
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return data.get("targets", [])
        return []
    except (json.JSONDecodeError, OSError):
        return []


def save_targets(targets: list):
    """Save targets to hunt_targets.json."""
    data = {"targets": targets}
    with open(TARGETS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=True)


def add_target(domain: str, program: str = ""):
    """Add a new target to the hunt list."""
    targets = load_targets()
    # Check for duplicates
    existing_domains = {t.get("domain", "").lower() for t in targets}
    if domain.lower() in existing_domains:
        print(f"  [!] {domain} is already in the hunt list", flush=True)
        return

    entry = {
        "domain": domain.lower().strip(),
        "program": program or f"unknown/{domain}",
        "added": datetime.now().isoformat(),
    }
    targets.append(entry)
    save_targets(targets)
    print(f"  [+] Added {domain} to hunt list ({len(targets)} targets total)", flush=True)


# ═══════════════════════════════════════════════
# Result management
# ═══════════════════════════════════════════════

def _safe_name(domain: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in domain)


def load_previous_result(domain: str) -> dict | None:
    """Load previous scan result for diff mode."""
    safe = _safe_name(domain)
    result_file = OUTPUT_DIR / f"bughunt_{safe}.json"
    if not result_file.exists():
        return None
    try:
        with open(result_file, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def extract_finding_keys(findings: list) -> set:
    """Create unique keys for each finding for diff comparison."""
    keys = set()
    for f in findings:
        key = (
            f.get("type", ""),
            f.get("location", ""),
            f.get("severity", ""),
        )
        keys.add(key)
    return keys


def diff_findings(old_findings: list, new_findings: list) -> list:
    """Return only new findings not in the old set."""
    old_keys = extract_finding_keys(old_findings)
    new_only = []
    for f in new_findings:
        key = (f.get("type", ""), f.get("location", ""), f.get("severity", ""))
        if key not in old_keys:
            new_only.append(f)
    return new_only


# ═══════════════════════════════════════════════
# Scan execution
# ═══════════════════════════════════════════════

def run_target_scan(domain: str, profile: str = "default") -> dict:
    """
    Run phase_runner.run_full_scan on a target.
    Tries direct import first, falls back to subprocess.
    """
    # Try direct import (faster, shares process)
    try:
        sys.path.insert(0, str(BASE_DIR))
        from phase_runner import run_full_scan
        result = run_full_scan(domain, profile)
        return result or {}
    except Exception as e:
        print(f"  [!] Direct import failed ({e}), falling back to subprocess...", flush=True)

    # Subprocess fallback -- isolated process per target
    script = f"""
import sys, json, os
os.environ["PYTHONUTF8"] = "1"
sys.path.insert(0, {repr(str(BASE_DIR))})
from phase_runner import run_full_scan
result = run_full_scan({repr(domain)}, {repr(profile)})
# phase_runner already saves to output/ so we just exit
"""
    script_file = str(BASE_DIR / "temp_phases" / f"sched_{_safe_name(domain)}.py")
    with open(script_file, "w", encoding="utf-8") as f:
        f.write(script)

    start = time.time()
    try:
        proc = subprocess.Popen(
            [PYTHON, "-X", "utf8", script_file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"},
        )
        proc.wait(timeout=1800)  # 30 min max per target
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        print(f"  [!] {domain} timed out after 30 minutes", flush=True)
    except Exception as e:
        print(f"  [!] Subprocess error for {domain}: {e}", flush=True)

    elapsed = time.time() - start

    # Load result from output file
    result = load_previous_result(domain) or {}
    result["subprocess_elapsed"] = round(elapsed, 1)
    return result


# ═══════════════════════════════════════════════
# Summary
# ═══════════════════════════════════════════════

def print_summary(scan_results: list, diff_mode: bool = False):
    """Print a summary table of all scan results."""
    label = "NEW FINDINGS ONLY" if diff_mode else "SCAN SUMMARY"

    print(f"""
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║  {label:^70s}  ║
  ╠══════════════════════════════════════════════════════════════════════════╣""", flush=True)

    print(f"  ║  {'Target':<30s} {'Findings':>8s} {'Crit':>6s} {'High':>6s} {'Time':>8s}    ║", flush=True)
    print(f"  ╠══════════════════════════════════════════════════════════════════════════╣", flush=True)

    total_findings = 0
    total_crits = 0
    total_highs = 0

    for sr in scan_results:
        domain = sr.get("domain", "?")
        findings = sr.get("findings", [])
        crits = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
        highs = sum(1 for f in findings if f.get("severity", "").lower() == "high")
        elapsed = sr.get("total_elapsed", sr.get("subprocess_elapsed", 0))
        elapsed_str = f"{elapsed:.0f}s" if elapsed else "?"

        total_findings += len(findings)
        total_crits += crits
        total_highs += highs

        # Truncate long domains
        d = domain[:28] + ".." if len(domain) > 30 else domain
        print(f"  ║  {d:<30s} {len(findings):>8d} {crits:>6d} {highs:>6d} {elapsed_str:>8s}    ║", flush=True)

    print(f"  ╠══════════════════════════════════════════════════════════════════════════╣", flush=True)
    print(f"  ║  {'TOTAL':<30s} {total_findings:>8d} {total_crits:>6d} {total_highs:>6d} {'':>8s}    ║", flush=True)
    print(f"  ╚══════════════════════════════════════════════════════════════════════════╝", flush=True)


# ═══════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════

def main():
    args = sys.argv[1:]

    # Handle --add
    if "--add" in args:
        idx = args.index("--add")
        if idx + 1 >= len(args):
            print("  [!] Usage: python scan_scheduler.py --add domain.com [--program hackerone/x]", flush=True)
            sys.exit(1)
        domain = args[idx + 1]
        program = ""
        if "--program" in args:
            pidx = args.index("--program")
            if pidx + 1 < len(args):
                program = args[pidx + 1]
        add_target(domain, program)
        return

    # Scan mode
    diff_mode = "--diff" in args
    profile = "default"
    if "--profile" in args:
        pidx = args.index("--profile")
        if pidx + 1 < len(args):
            profile = args[pidx + 1]

    targets = load_targets()
    if not targets:
        print("""
  ╔══════════════════════════════════════════════╗
  ║          NO TARGETS IN HUNT LIST             ║
  ╠══════════════════════════════════════════════╣
  ║  Add targets:                                ║
  ║    python scan_scheduler.py --add domain.com ║
  ║                                              ║
  ║  Or use target_selector.py to auto-pick:     ║
  ║    python -c "from modules.target_selector \\  ║
  ║      import pick_best_targets,               ║
  ║      save_targets_to_hunt;                   ║
  ║      save_targets_to_hunt(                   ║
  ║        pick_best_targets(5))"                ║
  ╚══════════════════════════════════════════════╝
""", flush=True)
        return

    print(f"""
  ╔══════════════════════════════════════════════╗
  ║       BUG BOUNTY AGENT -- SCHEDULER          ║
  ║         Multi-Target Scan Orchestrator        ║
  ╠══════════════════════════════════════════════╣
  ║  Targets:  {len(targets):<34d} ║
  ║  Profile:  {profile:<34s} ║
  ║  Diff:     {'ON' if diff_mode else 'OFF':<34s} ║
  ║  Started:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):<34s} ║
  ╚══════════════════════════════════════════════╝
""", flush=True)

    total_start = time.time()
    scan_results = []

    for i, target in enumerate(targets, 1):
        domain = target.get("domain", "")
        program = target.get("program", "")
        if not domain:
            continue

        print(f"\n  ═══ [{i}/{len(targets)}] {domain} ({program}) ═══\n", flush=True)

        # Load previous result for diff
        prev = load_previous_result(domain) if diff_mode else None

        # Run the scan
        result = run_target_scan(domain, profile)

        # Diff mode: filter to only new findings
        if diff_mode and prev:
            old_findings = prev.get("findings", [])
            new_findings = result.get("findings", [])
            new_only = diff_findings(old_findings, new_findings)
            print(f"\n  [DIFF] {domain}: {len(new_findings)} total, {len(new_only)} NEW (vs {len(old_findings)} previous)", flush=True)
            result["findings"] = new_only
            result["diff_total"] = len(new_findings)
            result["diff_previous"] = len(old_findings)

        result["domain"] = domain
        scan_results.append(result)

    total_elapsed = time.time() - total_start

    # Print summary
    print_summary(scan_results, diff_mode)
    print(f"\n  Total time: {total_elapsed:.0f}s across {len(targets)} targets", flush=True)

    # Save scheduler run metadata
    run_meta = {
        "timestamp": datetime.now().isoformat(),
        "targets_scanned": len(targets),
        "total_elapsed": round(total_elapsed, 1),
        "diff_mode": diff_mode,
        "profile": profile,
        "results": [
            {
                "domain": sr.get("domain", ""),
                "findings": len(sr.get("findings", [])),
                "crits": sum(1 for f in sr.get("findings", []) if f.get("severity", "").lower() == "critical"),
                "highs": sum(1 for f in sr.get("findings", []) if f.get("severity", "").lower() == "high"),
                "elapsed": sr.get("total_elapsed", sr.get("subprocess_elapsed", 0)),
            }
            for sr in scan_results
        ],
    }
    meta_file = OUTPUT_DIR / "scheduler_last_run.json"
    with open(meta_file, "w", encoding="utf-8") as f:
        json.dump(run_meta, f, indent=2, ensure_ascii=True, default=str)
    print(f"  Run metadata saved to {meta_file}", flush=True)


if __name__ == "__main__":
    main()
