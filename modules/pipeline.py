"""
Bug Bounty Agent - Full Pipeline Mode
One command: discover subdomains > bughunt each > master report.
"""

import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path

from modules.subdomain_enum import enumerate_subdomains
from modules.bug_hunter import intelligent_hunt, generate_bughunt_report
from modules.submission_writer import generate_all_submissions
from modules.proof_capture import capture_all_proofs
from modules.dedup import deduplicate_findings, rank_findings, generate_summary
from modules.request_logger import RequestLogger

logger = logging.getLogger(__name__)


async def run_pipeline(
    domain: str,
    max_subdomains: int = 10,
    progress_callback=None,
) -> dict:
    """
    Full attack pipeline:
    1. Enumerate subdomains
    2. Run intelligent bug hunt on each
    3. Deduplicate and rank all findings
    4. Generate master report
    """
    cb = progress_callback or (lambda phase, detail: None)
    req_logger = RequestLogger(f"output/pipeline_{domain.replace('.', '_')}.jsonl")

    results = {
        "domain": domain,
        "started": datetime.now().isoformat(),
        "subdomains_scanned": [],
        "all_findings": [],
        "scan_results": {},
        "total_requests": 0,
    }

    # Phase 1: Subdomain enumeration
    cb("subdomain", f"Enumerating subdomains for {domain}...")
    sub_results = await enumerate_subdomains(domain)
    subdomains = [s["subdomain"] for s in sub_results.get("subdomains", [])]

    # Always include the main domain
    if domain not in subdomains:
        subdomains.insert(0, domain)

    # Limit subdomains
    subdomains = subdomains[:max_subdomains]
    cb("subdomain_done", f"Found {len(subdomains)} targets: {', '.join(subdomains[:5])}{'...' if len(subdomains) > 5 else ''}")

    # Phase 2: Bug hunt on each subdomain
    for i, sub in enumerate(subdomains):
        cb("hunting", f"[{i+1}/{len(subdomains)}] Hunting bugs on {sub}...")

        try:
            hunt_results = await intelligent_hunt(sub)
            results["scan_results"][sub] = hunt_results
            results["total_requests"] += hunt_results.get("total_requests", 0)

            # Collect findings with source subdomain tagged
            for finding in hunt_results.get("findings", []):
                finding["source_subdomain"] = sub
                results["all_findings"].append(finding)

            finding_count = hunt_results.get("total_findings", 0)
            cb("hunt_done", f"{sub}: {finding_count} findings, {hunt_results.get('total_requests', 0)} requests")

            results["subdomains_scanned"].append({
                "subdomain": sub,
                "findings": finding_count,
                "endpoints": hunt_results.get("endpoints_found", 0),
                "waf": hunt_results.get("waf", "None"),
            })

        except Exception as e:
            logger.error(f"Hunt failed for {sub}: {e}")
            cb("hunt_error", f"{sub}: Error - {str(e)[:50]}")
            results["subdomains_scanned"].append({
                "subdomain": sub,
                "findings": 0,
                "error": str(e),
            })

    # Phase 3: Deduplicate and rank
    cb("dedup", "Deduplicating and ranking findings...")
    summary = generate_summary(results["all_findings"], domain)
    results["summary"] = summary
    results["deduped_findings"] = summary["findings"]

    cb("complete", f"Pipeline complete: {len(subdomains)} targets, {summary['deduped_count']} unique findings, est. {summary['total_bounty_estimate']['range_str']}")

    results["completed"] = datetime.now().isoformat()
    return results


def save_pipeline_report(results: dict, output_dir: str = "output") -> dict:
    """Save all pipeline outputs."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    domain = results["domain"]
    safe_domain = "".join(c if c.isalnum() else "_" for c in domain)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {}

    # 1. Master JSON report
    json_path = out_dir / f"pipeline_{safe_domain}_{ts}.json"
    # Remove non-serializable stuff
    clean_results = {k: v for k, v in results.items() if k != "scan_results"}
    json_path.write_text(json.dumps(clean_results, indent=2, default=str), encoding="utf-8")
    paths["json"] = str(json_path)

    # 2. HTML reports per subdomain
    html_paths = []
    for sub, scan_data in results.get("scan_results", {}).items():
        if scan_data.get("total_findings", 0) > 0:
            try:
                path = generate_bughunt_report(scan_data, output_dir)
                html_paths.append(path)
            except Exception:
                pass
    paths["html_reports"] = html_paths

    # 3. Submission reports for all deduped findings
    all_findings = results.get("deduped_findings", [])
    if all_findings:
        sub_results = {"domain": domain, "findings": all_findings}
        sub_paths = generate_all_submissions(sub_results, output_dir)
        paths["submissions"] = sub_paths
    else:
        paths["submissions"] = []

    # 4. PoC captures
    try:
        import asyncio
        poc_paths = asyncio.run(capture_all_proofs(all_findings[:10], domain, output_dir))
        paths["pocs"] = poc_paths
    except Exception:
        paths["pocs"] = []

    return paths
