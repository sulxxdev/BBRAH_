"""
Bug Bounty Agent - CLI
Fast recon from the command line.
"""

import asyncio
import json
import os
import sys
from typing import Optional

# Fix Windows Unicode encoding issues
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich import box

from modules.subdomain_enum import enumerate_subdomains
from modules.tech_detect import detect_tech
from modules.vuln_scanner import scan_vulnerabilities
from modules.bounty_dorks import generate_bounty_dorks
from modules.port_scanner import scan_ports
from modules.report_generator import generate_report
from modules.bounty_hunter import fetch_hackerone_programs, filter_programs, hunt_target, auto_hunt, generate_submission_report
from modules.subdomain_takeover import scan_takeover
from modules.bug_hunter import intelligent_hunt, generate_bughunt_report
from modules.submission_writer import generate_all_submissions
from modules.dir_bruteforce import bruteforce_dirs
from modules.header_injection import scan_header_injection
from modules.fuzzer import fuzz_params
from modules.template_engine import scan_with_templates
from modules.auth_scanner import scan_authenticated, detect_login_form
from modules.proof_capture import capture_all_proofs
from modules.pipeline import run_pipeline, save_pipeline_report
from modules.dedup import deduplicate_findings, generate_summary
from modules.passive_recon import full_passive_recon
from modules.exploit_gen import generate_all_exploits
from modules.chain_engine import evaluate_chains
from modules.idor_scanner import MultiUserIDORScanner, IDORDetector, IDORType
from modules.auto_exploit_chain import (
    ExploitChainOrchestrator, 
    ChainTemplates, 
    BBRAHChainIntegration,
    AttackStep,
    ExploitChain,
    ChainPattern
)
from modules.self_healing import (
    SelfHealingEngine,
    HealingRequestSender,
    BlockType,
    WAFHashProfiler,
    KeywordDetector,
    PayloadMutator
)
from modules.advanced_poc_generator import (
    PoCFactory,
    PoCValidator,
    PoCArtifact,
    PoCType,
    Severity,
    LLMPoCGenerator,
    PoCTemplateEngine
)
from modules.xss_csp_engine import (
    CSPPolicy,
    CSPBypassGenerator,
    ContextAwareXSSGenerator,
    XSSContext,
)
from modules.sqli_nosql_scanner import (
    TimeBasedBlindDetector,
    NoSQLInjector,
    SQLiNoSQLScanner,
    TimeBasedConfig,
)
from modules.race_fuzzer import RaceFuzzer
from modules.wasm_analyzer import WasmAnalyzer
from modules.dynamic_wordlist import scrape_js_endpoints, build_dynamic_wordlist, init_fp_db, learn_false_positive, auto_tune_template
from modules.learning_core import show_brain_stats, learn_fp, learn_tp, brain_instance
from modules.genetic_bypass import GeneticBypass
from modules.deep_diver import run_deep_diver, load_auth_config
from modules.delta_monitor import run_delta_monitor, DeltaMonitor
from modules.idor_gauntlet import run_idor_gauntlet, load_accounts, IDORGauntlet
from modules.poc_generator import run_poc_generator, PoCGenerator
from modules.ghost_protocol import test_stealth_mode, GhostProtocol
from modules.js_secret_miner import run_js_secret_miner
from modules.custom_attack import custom_attack
from modules.auth_manager import (
    load_auth, save_auth, load_auth_from_file,
    save_profile, load_profile, list_profiles,
    add_favorite, list_favorites, remove_favorite,
    get_default_profile, get_stealth_profile, get_aggressive_profile
)

from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

app = typer.Typer(
    name="bounty-agent",
    help="Bug Bounty Recon Agent -- Automated Target Reconnaissance",
    add_completion=False,
)
console = Console()


def print_banner():
    banner = r"""
  ___  ___  _   _ _  _ _______   __  _   ___ ___ _  _ _____
 | _ )/ _ \| | | | \| |_   _\ \ / / /  \ / __| __| \| |_   _|
 | _ | (_) | |_| | .` | | |  \ V / / /\ \ (_ | _|| .` | | |
 |___/\___/ \___/|_|\_| |_|   |_| /_/  \_\___|___|_|\_| |_|
"""
    console.print(Text(banner, style="bold red"))
    console.print("  [dim]v1.0 | Bug Bounty Reconnaissance Agent[/dim]\n")


@app.command()
def subdomains(
    domain: str = typer.Argument(..., help="Target domain (e.g., example.com)"),
):
    """Enumerate subdomains using crt.sh + DNS bruteforce."""
    print_banner()
    console.print(f"[bold red]TARGET:[/bold red] {domain}")
    console.print("[dim]Enumerating subdomains...[/dim]\n")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Running crt.sh + DNS bruteforce...", total=None)
        results = asyncio.run(enumerate_subdomains(domain))
        progress.update(task, completed=True)

    resolved = results.get("subdomains", [])
    console.print(f"\n[bold green]FOUND: {results['total_found']} subdomains[/bold green] ({results['resolved']} resolved, {results['unresolved']} unresolved)")
    console.print(f"  crt.sh: {results['crtsh_count']} | DNS brute: {results['bruteforce_count']}\n")

    if resolved:
        table = Table(title="Resolved Subdomains", box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
        table.add_column("Subdomain", style="bold white")
        table.add_column("IP Address(es)", style="cyan")
        table.add_column("Source", style="dim")

        for s in resolved:
            table.add_row(s["subdomain"], ", ".join(s["ips"]), s["source"])

        console.print(table)


@app.command()
def tech(
    target: str = typer.Argument(..., help="Target URL or domain"),
):
    """Detect technologies, frameworks, and servers."""
    print_banner()
    console.print(f"[bold red]TARGET:[/bold red] {target}")
    console.print("[dim]Detecting technologies...[/dim]\n")

    results = asyncio.run(detect_tech(target))

    if results.get("error"):
        console.print(f"[red]Error: {results['error']}[/red]")
        return

    techs = results.get("technologies", [])
    info = results.get("server_info", {})

    panel_text = f"[bold]URL:[/bold]          {info.get('final_url', target)}\n"
    panel_text += f"[bold]Status:[/bold]       {info.get('status_code', '?')}\n"
    panel_text += f"[bold]Server:[/bold]       {results.get('server', 'Unknown')}\n"
    panel_text += f"[bold]Powered By:[/bold]   {results.get('powered_by', 'Unknown')}\n"
    panel_text += f"[bold]Redirected:[/bold]   {info.get('redirected', False)}\n"
    panel_text += f"[bold]Technologies:[/bold] {len(techs)}"

    console.print(Panel(panel_text, title="Server Info", border_style="red"))

    if techs:
        console.print("\n[bold]Detected Technologies:[/bold]")
        for t in techs:
            console.print(f"  [green]+[/green] {t}")
    else:
        console.print("\n[dim]No specific technologies detected.[/dim]")

    if results.get("cookies"):
        console.print(f"\n[bold]Cookies:[/bold] {', '.join(results['cookies'])}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target URL or domain"),
):
    """Scan for vulnerabilities and misconfigurations."""
    print_banner()
    console.print(f"[bold red]TARGET:[/bold red] {target}")
    console.print("[dim]Scanning for vulnerabilities...[/dim]\n")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Checking sensitive paths + headers + CORS...", total=None)
        results = asyncio.run(scan_vulnerabilities(target))
        progress.update(task, completed=True)

    counts = results.get("severity_counts", {})
    total = results.get("total_findings", 0)

    console.print(f"\n[bold]FINDINGS: {total}[/bold]")
    if counts.get("critical"):
        console.print(f"  [bold red]CRITICAL: {counts['critical']}[/bold red]")
    if counts.get("high"):
        console.print(f"  [red]HIGH: {counts['high']}[/red]")
    if counts.get("medium"):
        console.print(f"  [yellow]MEDIUM: {counts['medium']}[/yellow]")
    if counts.get("low"):
        console.print(f"  [blue]LOW: {counts['low']}[/blue]")
    if counts.get("info"):
        console.print(f"  [dim]INFO: {counts['info']}[/dim]")

    findings = results.get("findings", [])
    if findings:
        console.print()
        for f in findings:
            sev = f["severity"].upper()
            sev_color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}.get(sev, "white")
            console.print(f"  [{sev_color}][{sev:8s}][/{sev_color}] {f['title']}")
            console.print(f"           [dim]{f['description']}[/dim]")
            console.print(f"           [cyan]{f['url']}[/cyan]")
            if f.get("evidence"):
                console.print(f"           [dim]Evidence: {f['evidence']}[/dim]")
            console.print()


@app.command()
def ports(
    target: str = typer.Argument(..., help="Target hostname or IP"),
):
    """Scan common ports for open services."""
    print_banner()
    console.print(f"[bold red]TARGET:[/bold red] {target}")
    console.print("[dim]Scanning ports...[/dim]\n")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Scanning 45+ common ports...", total=None)
        results = asyncio.run(scan_ports(target))
        progress.update(task, completed=True)

    open_ports = results.get("open_ports", [])
    console.print(f"\n[bold green]OPEN: {results['open']}[/bold green] | Closed: {results['closed']} | Filtered: {results['filtered']} ({results['scan_time_seconds']}s)\n")

    if open_ports:
        table = Table(title="Open Ports", box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
        table.add_column("Port", style="bold white", justify="right")
        table.add_column("Service", style="cyan")
        table.add_column("State", style="green")
        table.add_column("Banner", style="dim")
        table.add_column("Time", style="dim", justify="right")

        for p in open_ports:
            banner = p.get("banner", "")[:60]
            table.add_row(str(p["port"]), p["service"], p["state"], banner, f"{p['response_time']}s")

        console.print(table)
    else:
        console.print("[dim]No open ports found (or all filtered).[/dim]")


@app.command()
def dorks(
    domain: str = typer.Argument(..., help="Target domain"),
):
    """Generate bug bounty Google dork queries."""
    print_banner()
    console.print(f"[bold red]TARGET:[/bold red] {domain}")
    console.print("[dim]Generating bounty dorks...[/dim]\n")

    results = generate_bounty_dorks(domain)

    table = Table(title=f"Bounty Dorks ({results['total_dorks']})", box=box.HEAVY_EDGE, border_style="red", header_style="bold red", show_lines=True)
    table.add_column("Category", style="magenta", width=15)
    table.add_column("Description", style="white", width=35)
    table.add_column("Query", style="green")
    table.add_column("Sev.", width=10, justify="center")

    for d in results["dorks"]:
        sev = d["severity"]
        sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "recon": "dim"}.get(sev, "white")
        table.add_row(d["category"], d["description"], d["query"], f"[{sev_color}]{sev.upper()}[/{sev_color}]")

    console.print(table)
    console.print(f"\n[yellow]WARNING: Only use on targets you have permission to test![/yellow]")


@app.command(name="full")
def full_recon(
    domain: str = typer.Argument(..., help="Target domain"),
    no_report: bool = typer.Option(False, "--no-report", help="Skip HTML report generation"),
):
    """Run full recon: subdomains + tech + ports + vulns + dorks + report."""
    print_banner()
    console.print(f"[bold red]FULL RECON TARGET:[/bold red] {domain}\n")

    scan_data = {"target": domain}

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:

        # Subdomains
        task = progress.add_task("Enumerating subdomains...", total=None)
        scan_data["subdomains"] = asyncio.run(enumerate_subdomains(domain))
        sub_count = scan_data["subdomains"]["resolved"]
        progress.update(task, completed=True, description=f"Subdomains: {sub_count} resolved")

        # Tech detection
        task = progress.add_task("Detecting technologies...", total=None)
        scan_data["tech"] = asyncio.run(detect_tech(domain))
        tech_count = scan_data["tech"].get("tech_count", 0)
        progress.update(task, completed=True, description=f"Technologies: {tech_count} detected")

        # Port scan
        task = progress.add_task("Scanning ports...", total=None)
        scan_data["ports"] = asyncio.run(scan_ports(domain))
        open_count = scan_data["ports"]["open"]
        progress.update(task, completed=True, description=f"Ports: {open_count} open")

        # Vuln scan
        task = progress.add_task("Scanning vulnerabilities...", total=None)
        scan_data["vulns"] = asyncio.run(scan_vulnerabilities(domain))
        vuln_count = scan_data["vulns"]["total_findings"]
        progress.update(task, completed=True, description=f"Findings: {vuln_count} total")

        # Subdomain takeover check
        resolved_subs = [s["subdomain"] for s in scan_data["subdomains"].get("subdomains", [])]
        if resolved_subs:
            task = progress.add_task("Checking subdomain takeover...", total=None)
            scan_data["takeover"] = asyncio.run(scan_takeover(resolved_subs))
            takeover_count = scan_data["takeover"]["vulnerable_confirmed"]
            progress.update(task, completed=True, description=f"Takeover: {takeover_count} vulnerable")

        # Dorks
        task = progress.add_task("Generating dorks...", total=None)
        scan_data["dorks"] = generate_bounty_dorks(domain)
        progress.update(task, completed=True, description=f"Dorks: {scan_data['dorks']['total_dorks']} generated")

    # Summary
    console.print()
    summary = f"""[bold]RECON SUMMARY: {domain}[/bold]

[bold]Subdomains:[/bold]     {scan_data['subdomains']['resolved']} resolved / {scan_data['subdomains']['total_found']} total
[bold]Technologies:[/bold]   {', '.join(scan_data['tech'].get('technologies', [])) or 'None detected'}
[bold]Server:[/bold]         {scan_data['tech'].get('server', 'Unknown')}
[bold]Open Ports:[/bold]     {scan_data['ports']['open']}"""

    open_ports = scan_data["ports"].get("open_ports", [])
    if open_ports:
        port_list = ", ".join([f"{p['port']}/{p['service']}" for p in open_ports])
        summary += f" ({port_list})"

    summary += f"\n[bold]Findings:[/bold]       {scan_data['vulns']['total_findings']}"

    counts = scan_data["vulns"].get("severity_counts", {})
    if counts:
        summary += " ("
        parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in counts:
                parts.append(f"{counts[sev]} {sev}")
        summary += ", ".join(parts) + ")"

    summary += f"\n[bold]Dork Queries:[/bold]  {scan_data['dorks']['total_dorks']}"

    console.print(Panel(summary, title="Recon Complete", border_style="red"))

    # Show critical/high findings
    critical_high = scan_data["vulns"].get("critical", []) + scan_data["vulns"].get("high", [])
    if critical_high:
        console.print("\n[bold red]CRITICAL & HIGH FINDINGS:[/bold red]")
        for f in critical_high:
            console.print(f"  [red][{f['severity'].upper()}][/red] {f['title']}")
            console.print(f"         {f['url']}")
            console.print()

    # Generate report
    if not no_report:
        try:
            report_path = generate_report(scan_data)
            console.print(f"\n[bold green]Report saved:[/bold green] {report_path}")
        except Exception as e:
            console.print(f"\n[bold red]Report generation failed:[/bold red] {e}")


@app.command()
def programs(
    difficulty: str = typer.Option("all", "--difficulty", "-d", help="Filter: easy, medium, hard, all"),
):
    """List available bug bounty programs."""
    print_banner()
    console.print("[dim]Fetching bug bounty programs...[/dim]\n")

    progs = asyncio.run(fetch_hackerone_programs())
    if difficulty != "all":
        progs = filter_programs(progs, difficulty=difficulty)

    table = Table(title=f"Bug Bounty Programs ({len(progs)})", box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
    table.add_column("Program", style="bold white")
    table.add_column("Platform", style="dim")
    table.add_column("Bounty Range", style="green")
    table.add_column("Difficulty", justify="center")
    table.add_column("Scope", style="cyan")

    for p in progs:
        diff = p["difficulty"]
        diff_color = {"easy": "[green]EASY[/green]", "medium": "[yellow]MED[/yellow]", "hard": "[red]HARD[/red]"}.get(diff, diff)
        scope = ", ".join(p["scope"][:2])
        if len(p["scope"]) > 2:
            scope += f" +{len(p['scope'])-2}"
        table.add_row(
            p["name"],
            p["platform"],
            f"${p['min_bounty']} - ${p['max_bounty']}",
            diff_color,
            scope,
        )

    console.print(table)
    console.print(f"\n[dim]Use 'hunt' command to auto-scan these targets.[/dim]")


@app.command()
def hunt(
    difficulty: str = typer.Option("easy", "--difficulty", "-d", help="Target difficulty: easy, medium, hard"),
    max_targets: int = typer.Option(3, "--max", "-m", help="Max programs to scan"),
):
    """Auto-hunt: scan real bounty programs and generate submission reports."""
    print_banner()
    console.print(f"[bold red]AUTO-HUNT MODE[/bold red]")
    console.print(f"  Difficulty: {difficulty}")
    console.print(f"  Max targets: {max_targets}")
    console.print(f"\n[yellow]Only scanning authorized bug bounty programs.[/yellow]\n")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Hunting for bounties...", total=None)
        results = asyncio.run(auto_hunt(difficulty=difficulty, max_targets=max_targets))
        progress.update(task, completed=True)

    if results.get("error"):
        console.print(f"[red]{results['error']}[/red]")
        return

    console.print(f"\n[bold]HUNT RESULTS[/bold]")
    console.print(f"  Programs scanned: {results['programs_scanned']}")
    console.print(f"  Reportable findings: {results['total_reportable_findings']}")
    console.print(f"  Submission reports ready: {results['total_submission_reports']}")

    for r in results.get("results", []):
        program = r.get("program", {})
        domain = r.get("domain", "?")
        findings = r.get("reportable_findings", [])
        reports = r.get("submission_reports", [])

        console.print(f"\n{'='*60}")
        console.print(f"[bold]{program.get('name', domain)}[/bold] -- {domain}")

        if r.get("error"):
            console.print(f"  [red]Error: {r['error']}[/red]")
            continue

        tech = r.get("tech", {}).get("technologies", [])
        if tech:
            console.print(f"  Tech: {', '.join(tech)}")

        ports = r.get("ports", {}).get("open_ports", [])
        if ports:
            port_list = ", ".join([f"{p['port']}/{p['service']}" for p in ports[:5]])
            console.print(f"  Ports: {port_list}")

        if findings:
            console.print(f"\n  [bold green]Reportable Findings ({len(findings)}):[/bold green]")
            for f in findings:
                sev_color = {"critical": "bold red", "high": "red", "medium": "yellow"}.get(f["severity"], "white")
                console.print(f"    [{sev_color}][{f['severity'].upper()}][/{sev_color}] {f['title']}")
        else:
            console.print(f"  [dim]No reportable findings.[/dim]")

        # Save submission reports
        if reports:
            from pathlib import Path
            for i, report in enumerate(reports):
                safe_name = "".join(c if c.isalnum() else "_" for c in domain)
                report_file = OUTPUT_DIR / f"submission_{safe_name}_{i+1}.md"
                report_file.write_text(report["report"], encoding="utf-8")
            console.print(f"\n  [bold green]Submission reports saved to output/ folder[/bold green]")

    console.print(f"\n{'='*60}")
    if results['total_submission_reports'] > 0:
        console.print(f"\n[bold green]Review the reports in the output/ folder, verify findings manually, then submit![/bold green]")
    else:
        console.print(f"\n[dim]No reportable findings this run. Try different difficulty or targets.[/dim]")


@app.command()
def authscan(
    domain: str = typer.Argument(..., help="Target domain"),
    username: str = typer.Option(..., "--user", "-u", help="Login username/email"),
    password: str = typer.Option(..., "--pass", "-p", help="Login password"),
):
    """Login to the target and scan authenticated endpoints for bugs."""
    print_banner()

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[bold]AUTH:[/bold] {username}")
    console.print(f"[dim]Detecting login form and scanning...[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Detecting login form...", total=None)
        results = asyncio.run(scan_authenticated(domain, username, password))
        progress.update(task, completed=True)

    if results.get("error"):
        console.print(f"\n[red]ERROR: {results['error']}[/red]")
        if results.get("form_info"):
            console.print(f"[dim]Login form detected at: {results.get('login_url', 'unknown')}[/dim]")
            console.print(f"[dim]Fields: username='{results['form_info']['username_field']}', password='{results['form_info']['password_field']}'[/dim]")
        return

    console.print(f"[green]Login successful![/green] Crawled {results['pages_crawled']} pages")

    if results["authenticated_endpoints"]:
        table = Table(title=f"Authenticated Endpoints ({len(results['authenticated_endpoints'])})", box=box.HEAVY_EDGE, border_style="cyan")
        table.add_column("URL", style="cyan")
        table.add_column("Status", justify="center", width=7)
        table.add_column("Size", justify="right")
        table.add_column("Title", style="dim")

        for ep in results["authenticated_endpoints"]:
            table.add_row(ep["url"][:60], str(ep["status"]), f"{ep['size']}B", ep["title"][:30])

        console.print(table)

    if results["findings"]:
        console.print(f"\n[bold red]FINDINGS ({len(results['findings'])}):[/bold red]")
        for f in results["findings"]:
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow"}.get(f["severity"], "white")
            console.print(f"\n  [{sev_color}][{f['severity'].upper()}] {f['type']}[/{sev_color}]")
            console.print(f"  Location: {f['location']}")
            console.print(f"  Evidence: {f['evidence']}")
            console.print(f"  [green]Fix: {f['remediation']}[/green]")
    else:
        console.print(f"\n[dim]No auth vulnerabilities found in {results['pages_crawled']} pages.[/dim]")


@app.command()
def templates(
    domain: str = typer.Argument(..., help="Target domain"),
    custom_dir: str = typer.Option("", "--templates", "-t", help="Custom templates directory (JSON files)"),
):
    """Run vulnerability templates (Nuclei-style) against a target."""
    print_banner()

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[dim]Running vulnerability templates...[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Running templates...", total=None)
        results = asyncio.run(scan_with_templates(domain, custom_dir))
        progress.update(task, completed=True, description=f"Ran {results['total_templates']} templates")

    findings = results.get("findings", [])
    console.print(f"\n[bold]RESULTS:[/bold] {len(findings)} matches from {results['total_templates']} templates")

    if findings:
        table = Table(title="Template Matches", box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
        table.add_column("Template", style="bold")
        table.add_column("Severity", justify="center")
        table.add_column("Path", style="cyan")
        table.add_column("Status", justify="center", width=7)
        table.add_column("Description", style="dim")

        for f in findings:
            sev_colors = {"critical": "[bold red]CRIT[/bold red]", "high": "[red]HIGH[/red]", "medium": "[yellow]MED[/yellow]", "low": "[dim]LOW[/dim]", "info": "[cyan]INFO[/cyan]"}
            table.add_row(
                f["name"],
                sev_colors.get(f["severity"], f["severity"]),
                f["matched_at"],
                str(f["status_code"]),
                f["description"][:60],
            )

        console.print(table)

        for f in findings:
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim", "info": "cyan"}.get(f["severity"], "white")
            console.print(f"\n  [{sev_color}][{f['severity'].upper()}] {f['name']}[/{sev_color}]")
            console.print(f"  URL: {f['url']}")
            console.print(f"  {f['description']}")
            if f.get("remediation"):
                console.print(f"  [green]Fix: {f['remediation']}[/green]")
    else:
        console.print(f"\n[dim]No template matches found. Target is clean against {results['total_templates']} checks.[/dim]")


@app.command()
def fuzz(
    domain: str = typer.Argument(..., help="Target domain or URL"),
):
    """Fuzz parameters to find hidden functionality and injection points."""
    print_banner()

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[dim]Fuzzing ~70 parameter names with injection payloads...[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Fuzzing parameters...", total=None)
        results = asyncio.run(fuzz_params(domain))
        progress.update(task, completed=True, description=f"Tested {results['total_tested']} combinations")

    hidden = results.get("hidden_params", [])
    injections = results.get("injection_hits", [])
    interesting = results.get("interesting_responses", [])

    console.print(f"\n[bold]RESULTS:[/bold] {len(hidden)} hidden params | {len(injections)} injection hits | {len(interesting)} interesting responses")

    if hidden:
        table = Table(title=f"Hidden Parameters ({len(hidden)})", box=box.HEAVY_EDGE, border_style="cyan", header_style="bold cyan")
        table.add_column("Param", style="bold")
        table.add_column("Status", justify="center", width=7)
        table.add_column("Size Diff", justify="right")
        table.add_column("Reflected", justify="center")
        table.add_column("Note", style="dim")

        for p in hidden:
            reflected = "[red]YES[/red]" if p.get("reflected") else "[dim]no[/dim]"
            table.add_row(p["param"], str(p["status"]), f"+{p['size_diff']}B", reflected, p.get("note", ""))

        console.print(table)

    if injections:
        console.print(f"\n[bold red]INJECTION HITS ({len(injections)}):[/bold red]")
        for inj in injections:
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow"}.get(inj["severity"], "white")
            console.print(f"  [{sev_color}][{inj['severity'].upper()}][/{sev_color}] {inj['type']} on '{inj['param']}' -- {inj['evidence']}")

    if interesting:
        console.print(f"\n[bold yellow]INTERESTING RESPONSES ({len(interesting)}):[/bold yellow]")
        for i in interesting:
            console.print(f"  [yellow]>[/yellow] {i['note']}")


@app.command()
def headers(
    domain: str = typer.Argument(..., help="Target domain"),
):
    """Test for CRLF injection and Host header attacks."""
    print_banner()

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[dim]Testing CRLF injection + Host header attacks...[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Testing header injection...", total=None)
        results = asyncio.run(scan_header_injection(domain))
        progress.update(task, completed=True, description=f"Tested {results['total_tested']} payloads")

    console.print(f"\n[bold]RESULTS:[/bold] {results['total_findings']} findings ({results['crlf_findings']} CRLF, {results['host_findings']} Host)")

    if results["findings"]:
        for f in results["findings"]:
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow"}.get(f["severity"], "white")
            console.print(f"\n  [{sev_color}][{f['severity'].upper()}] {f['type']}[/{sev_color}]")
            console.print(f"  Location: {f['location']}")
            console.print(f"  Evidence: {f['evidence']}")
            console.print(f"  Payload:  {f['payload']}")
            console.print(f"  [green]Fix: {f['remediation']}[/green]")
    else:
        console.print(f"\n[dim]No header injection vulnerabilities found.[/dim]")


@app.command()
def dirbrute(
    domain: str = typer.Argument(..., help="Target domain"),
    extensions: str = typer.Option("", "--ext", "-e", help="Comma-separated extensions (e.g., .php,.bak,.old)"),
):
    """Brute force directories and files to find hidden paths."""
    print_banner()

    exts = [e.strip() for e in extensions.split(",") if e.strip()] if extensions else []

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[dim]Brute forcing ~{200 + len(exts) * 200} paths...[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning directories...", total=None)
        results = asyncio.run(bruteforce_dirs(domain, extensions=exts))
        progress.update(task, completed=True, description=f"Checked {results['total_checked']} paths")

    found = results.get("found", [])
    console.print(f"\n[bold green]FOUND: {len(found)} paths[/bold green] (checked {results['total_checked']})")

    if results["admin_panels"]:
        console.print(f"\n[bold red]ADMIN PANELS ({len(results['admin_panels'])}):[/bold red]")
        for p in results["admin_panels"]:
            console.print(f"  [red][{p['status']}][/red] {p['path']} ({p['size']} bytes)")

    if results["sensitive"]:
        console.print(f"\n[bold red]SENSITIVE FILES ({len(results['sensitive'])}):[/bold red]")
        for p in results["sensitive"]:
            console.print(f"  [red][{p['status']}][/red] {p['path']} ({p['size']} bytes)")

    if results["backup_files"]:
        console.print(f"\n[bold yellow]BACKUP FILES ({len(results['backup_files'])}):[/bold yellow]")
        for p in results["backup_files"]:
            console.print(f"  [yellow][{p['status']}][/yellow] {p['path']} ({p['size']} bytes)")

    if results["api_endpoints"]:
        console.print(f"\n[bold cyan]API ENDPOINTS ({len(results['api_endpoints'])}):[/bold cyan]")
        for p in results["api_endpoints"]:
            console.print(f"  [cyan][{p['status']}][/cyan] {p['path']} ({p['size']} bytes)")

    if results["interesting"]:
        console.print(f"\n[bold yellow]FORBIDDEN BUT EXIST ({len(results['interesting'])}):[/bold yellow]")
        for p in results["interesting"]:
            console.print(f"  [yellow][403][/yellow] {p['path']}")

    # Show all other findings
    others = [p for p in found if p.get("category") == "found"]
    if others:
        table = Table(title="Other Paths", box=box.HEAVY_EDGE, border_style="green", header_style="bold green")
        table.add_column("Status", justify="center", width=7)
        table.add_column("Path", style="cyan")
        table.add_column("Size", justify="right")
        table.add_column("Redirect", style="dim")

        for p in others:
            table.add_row(str(p["status"]), p["path"], f"{p['size']}B", p.get("redirect", ""))

        console.print(table)


@app.command()
def bughunt(
    domain: str = typer.Argument(..., help="Target domain to hunt bugs on"),
    callback_url: str = typer.Option(None, "--callback-url", "-cb", help="Blind XSS/SSRF callback URL (Burp Collaborator, interactsh, etc.)"),
    profile: str = typer.Option("default", "--profile", "-p", help="Scan profile: default, stealth, aggressive, quick"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Enable interactive mode with prompts"),
):
    """
    INTELLIGENT BUG HUNTER -- self-studying vulnerability scanner.
    8-phase pipeline: Discover > Smart Recon > Probe > Deep Scan > Advanced > Blind > Chain > Exploit.
    ONLY USE ON AUTHORIZED TARGETS.
    
    Interactive Mode (-i):
        Prompts for RPS, auth cookies, attack phases, and focus areas.
    """
    print_banner()
    
    # Interactive mode - gather configuration from user
    if interactive:
        console.print(f"[bold red]{'='*60}[/bold red]")
        console.print(f"[bold red]  INTERACTIVE MODE - Configure Your Hunt[/bold red]")
        console.print(f"[bold red]{'='*60}[/bold red]\n")
        
        # 1. Speed/RPS Profile
        console.print("\n[bold cyan]--- [ SPEED CONTROL ] ---[/bold cyan]")
        console.print("  1. Stealth (0.5 req/sec) - Safest, avoids WAF")
        console.print("  2. Balanced (2 req/sec) - Recommended")
        console.print("  3. Aggressive (10 req/sec) - Fast but risky")
        console.print("  4. Custom")
        
        speed_choice = input("\n  Select speed profile (1-4) [default: 2]: ").strip() or "2"
        
        if speed_choice == '1':
            rps = 0.5
            profile = "stealth"
        elif speed_choice == '2':
            rps = 2.0
            profile = "default"
        elif speed_choice == '3':
            rps = 10.0
            profile = "aggressive"
        else:
            try:
                rps = float(input("  Enter custom RPS (e.g., 0.2): ").strip() or "2.0")
                profile = "custom"
            except ValueError:
                rps = 2.0
        
        console.print(f"\n  [green]✓ Speed set to {rps} RPS[/green]")
        
        # 2. Authentication
        console.print("\n[bold cyan]--- [ AUTHENTICATION ] ---[/bold cyan]")
        has_auth = input("  Do you have session cookies/auth tokens? (y/n) [default: n]: ").strip().lower() or "n"
        
        auth_headers = {}
        if has_auth in ['y', 'yes']:
            auth_source = input("  Load from file (auth.txt) or paste manually? (file/paste) [default: paste]: ").strip().lower() or "paste"
            
            if auth_source == "file":
                auth_file = input("  Enter auth file path [default: auth.txt]: ").strip() or "auth.txt"
                auth_data = load_auth_from_file(auth_file)
                if auth_data:
                    auth_headers = auth_data.get("headers", {})
                    cookies = auth_data.get("cookies", {})
                    for k, v in cookies.items():
                        auth_headers["Cookie"] = auth_headers.get("Cookie", "") + f"{k}={v}; "
                    console.print(f"  [green]✓ Loaded auth from {auth_file}[/green]")
                else:
                    console.print(f"  [red]✗ Failed to load auth file[/red]")
            else:
                cookie = input("  Paste Cookie header (or press enter to skip): ").strip()
                if cookie:
                    auth_headers["Cookie"] = cookie
                    # Save for future use
                    save_target = input("  Save this auth for future scans? (y/n) [default: y]: ").strip().lower() or "y"
                    if save_target == "y":
                        save_auth(domain, {"headers": auth_headers})
                        console.print(f"  [green]✓ Auth saved for {domain}[/green]")
        
        # 3. Attack Scope
        console.print("\n[bold cyan]--- [ ATTACK SCOPE ] ---[/bold cyan]")
        scope_choice = input("  Full domain scan or specific URLs? (full/specific) [default: full]: ").strip().lower() or "full"
        
        specific_urls = []
        if scope_choice in ['specific', 's']:
            urls_input = input("  Enter URLs (comma-separated): ").strip()
            if urls_input:
                specific_urls = [u.strip() for u in urls_input.split(',')]
                console.print(f"  [green]✓ Will scan {len(specific_urls)} specific URLs[/green]")
        
        # 4. Attack Phases
        console.print("\n[bold cyan]--- [ ATTACK PHASES ] ---[/bold cyan]")
        console.print("  Available phases:")
        console.print("    1. Discovery (subdomains, endpoints)")
        console.print("    2. Recon (tech stack, JS analysis)")
        console.print("    3. Probing (basic vuln tests)")
        console.print("    4. Deep Scan (advanced tests)")
        console.print("    5. Advanced (JWT, NoSQL, GraphQL)")
        console.print("    6. Blind (time-based, OOB)")
        console.print("    7. Chain (exploit chaining)")
        console.print("    all - Run all phases")
        
        phase_input = input("\n  Select phases (e.g., 1,2,3 or 'all') [default: all]: ").strip().lower() or "all"
        
        skip_phases = []
        if phase_input != "all":
            selected_phases = [p.strip() for p in phase_input.split(',')]
            all_phase_nums = ['1', '2', '3', '4', '5', '6', '7']
            skip_phases = [p for p in all_phase_nums if p not in selected_phases]
            console.print(f"  [yellow]✓ Skipping phases: {', '.join(skip_phases)}[/yellow]")
        
        # 5. Attack Focus
        console.print("\n[bold cyan]--- [ ATTACK FOCUS ] ---[/bold cyan]")
        console.print("  What type of bugs are you hunting?")
        console.print("    1. XSS only")
        console.print("    2. SQL Injection only")
        console.print("    3. Auth/IDOR only")
        console.print("    4. API vulnerabilities")
        console.print("    5. All types (default)")
        
        focus_choice = input("\n  Select focus (1-5) [default: 5]: ").strip() or "5"
        
        focus_map = {
            '1': ['xss'],
            '2': ['sqli'],
            '3': ['idor', 'auth', 'csrf'],
            '4': ['api', 'nosql', 'graphql'],
            '5': 'all'
        }
        attack_focus = focus_map.get(focus_choice, 'all')
        console.print(f"  [green]✓ Attack focus: {attack_focus}[/green]")
        
        # Summary
        console.print("\n[bold green]" + "="*60 + "[/bold green]")
        console.print(f"[bold green]  CONFIGURATION SUMMARY[/bold green]")
        console.print(f"[bold green]" + "="*60 + "[/bold green]")
        console.print(f"  Target: {domain}")
        console.print(f"  Speed: {rps} RPS ({profile})")
        console.print(f"  Auth: {'✓ Configured' if auth_headers else '✗ None'}")
        console.print(f"  Scope: {'Specific URLs' if specific_urls else 'Full Domain'}")
        console.print(f"  Focus: {attack_focus}")
        console.print()
        
        confirm = input("  Start hunt with these settings? (y/n) [default: y]: ").strip().lower() or "y"
        if confirm not in ['y', 'yes']:
            console.print("\n[yellow]Hunt cancelled.[/yellow]")
            raise typer.Exit(0)
        
        console.print(f"\n[bold green]✓ Starting hunt...[/bold green]\n")
    
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[bold red]  INTELLIGENT BUG HUNTER -- {domain}[/bold red]")
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[dim]Only use on authorized bug bounty targets.[/dim]")
    if callback_url:
        console.print(f"[bold magenta]Blind callback: {callback_url}[/bold magenta]")
    if profile != "default":
        console.print(f"[bold cyan]Scan profile: {profile}[/bold cyan]")
    console.print()
    console.print()

    # Live progress dashboard
    phase_icons = {
        "waf": "[cyan]PHASE 0[/cyan] WAF fingerprinting",
        "waf_done": "[green]PHASE 0[/green] WAF identified",
        "dns_recon": "[cyan]PHASE 1a[/cyan] DNS recon",
        "dns_recon_done": "[green]PHASE 1a[/green] DNS done",
        "extras": "[red]PHASE 5m[/red] LDAP/Log4Shell/Clickjack/ImageMagick",
        "extras_done": "[green]PHASE 5m[/green] Extras done",
        "scope_warning": "[yellow]SCOPE[/yellow] Warning",
        "ct": "[cyan]PHASE 1b[/cyan] Cert transparency",
        "ct_done": "[green]PHASE 1b[/green] CT complete",
        "github": "[cyan]PHASE 1b[/cyan] GitHub recon",
        "github_done": "[green]PHASE 1b[/green] GitHub done",
        "auth": "[red]PHASE 4b[/red] Auth scanner",
        "auth_done": "[green]PHASE 4b[/green] Auth done",
        "dirbrute": "[red]PHASE 4c[/red] Dir bruteforce",
        "dirbrute_done": "[green]PHASE 4c[/green] Dirs done",
        "takeover": "[red]PHASE 4d[/red] Subdomain takeover",
        "takeover_done": "[green]PHASE 4d[/green] Takeover done",
        "headers": "[red]PHASE 4e[/red] Header injection",
        "headers_done": "[green]PHASE 4e[/green] Headers done",
        "fuzz": "[red]PHASE 4f[/red] Fuzzing",
        "fuzz_done": "[green]PHASE 4f[/green] Fuzz done",
        "payment": "[red]PHASE 5k[/red] Payment/logic",
        "payment_done": "[green]PHASE 5k[/green] Payment done",
        "deser": "[red]PHASE 5l[/red] Deserialization",
        "deser_done": "[green]PHASE 5l[/green] Deser done",
        "discover": "[cyan]PHASE 1[/cyan] Mapping attack surface",
        "discover_done": "[green]PHASE 1[/green] Discovery complete",
        "wayback": "[cyan]PHASE 1b[/cyan] Wayback Machine recon",
        "wayback_done": "[green]PHASE 1b[/green] Wayback complete",
        "smart_wordlist": "[cyan]PHASE 2[/cyan] Smart wordlist (tech-aware)",
        "smart_wordlist_done": "[green]PHASE 2[/green] Smart wordlist complete",
        "js_recon": "[cyan]PHASE 2[/cyan] JS framework deep recon",
        "js_recon_done": "[green]PHASE 2[/green] JS recon complete",
        "xss": "[red]PHASE 3[/red] Testing XSS",
        "sqli": "[red]PHASE 3[/red] Testing SQL injection",
        "redirect": "[red]PHASE 3[/red] Testing open redirects",
        "ssrf": "[red]PHASE 3[/red] Testing SSRF",
        "cors": "[red]PHASE 3[/red] Testing CORS",
        "csrf": "[red]PHASE 3[/red] Testing CSRF",
        "lfi": "[red]PHASE 3[/red] Testing path traversal",
        "probe_done": "[green]PHASE 3[/green] Probing complete",
        "context_xss": "[red]PHASE 3b[/red] Context-aware XSS (sniper)",
        "context_xss_done": "[green]PHASE 3b[/green] Context XSS complete",
        "time_sqli": "[red]PHASE 3c[/red] Time-based blind SQLi",
        "time_sqli_done": "[green]PHASE 3c[/green] Time SQLi complete",
        "idor": "[red]PHASE 3d[/red] IDOR hunting",
        "idor_done": "[green]PHASE 3d[/green] IDOR complete",
        "diff": "[red]PHASE 3e[/red] Response diffing",
        "diff_done": "[green]PHASE 3e[/green] Diffing complete",
        "js": "[yellow]PHASE 4[/yellow] Analyzing JS for secrets",
        "info": "[yellow]PHASE 4[/yellow] Checking info disclosure",
        "rate": "[yellow]PHASE 4[/yellow] Testing rate limiting",
        "deep_done": "[green]PHASE 4[/green] Deep scan complete",
        "advanced": "[red]PHASE 5[/red] Advanced attacks",
        "advanced_done": "[green]PHASE 5[/green] Advanced attacks complete",
        "jwt": "[red]PHASE 5b[/red] JWT attacks",
        "jwt_done": "[green]PHASE 5b[/green] JWT complete",
        "nosql": "[red]PHASE 5c[/red] NoSQL injection",
        "nosql_done": "[green]PHASE 5c[/green] NoSQL complete",
        "graphql": "[red]PHASE 5d[/red] GraphQL introspection",
        "graphql_done": "[green]PHASE 5d[/green] GraphQL complete",
        "api_probe": "[red]PHASE 3f[/red] API/SPA probing",
        "api_probe_done": "[green]PHASE 3f[/green] API probe complete",
        "upload": "[red]PHASE 5e[/red] File upload attacks",
        "upload_done": "[green]PHASE 5e[/green] Upload complete",
        "dom_xss": "[red]PHASE 5f0[/red] DOM XSS (browser)",
        "dom_xss_done": "[green]PHASE 5f0[/green] DOM XSS complete",
        "xxe": "[red]PHASE 5f[/red] XXE attacks",
        "xxe_done": "[green]PHASE 5f[/green] XXE complete",
        "ssrf": "[red]PHASE 5g[/red] SSRF attacks",
        "ssrf_done": "[green]PHASE 5g[/green] SSRF complete",
        "pp": "[red]PHASE 5h[/red] Prototype pollution",
        "pp_done": "[green]PHASE 5h[/green] PP complete",
        "race": "[red]PHASE 5i[/red] Race conditions",
        "race_done": "[green]PHASE 5i[/green] Race complete",
        "ssti": "[red]PHASE 5j[/red] SSTI all engines",
        "ssti_done": "[green]PHASE 5j[/green] SSTI complete",
        "oauth": "[red]PHASE 5k[/red] OAuth/Auth flow attacks",
        "oauth_done": "[green]PHASE 5k[/green] OAuth complete",
        "stealth_init": "[blue]STEALTH[/blue] Initializing stealth system",
        "nuclei": "[magenta]PHASE 8b[/magenta] Nuclei (12,957 templates)",
        "nuclei_done": "[green]PHASE 8b[/green] Nuclei complete",
        "cvss": "[cyan]PHASE 9[/cyan] CVSS scoring + business impact",
        "blind": "[magenta]PHASE 6[/magenta] Injecting blind payloads",
        "blind_done": "[green]PHASE 6[/green] Blind payloads complete",
        "blind_skip": "[dim]PHASE 6[/dim] Blind payloads skipped",
        "chain": "[magenta]PHASE 7[/magenta] Chain engine v2",
        "chain_done": "[green]PHASE 7[/green] Chaining complete",
        "complete": "[bold green]COMPLETE[/bold green]",
    }

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Starting...", total=None)

        def progress_cb(phase, detail):
            label = phase_icons.get(phase, phase)
            progress.update(task, description=f"{label} -- {detail}")

        results = asyncio.run(intelligent_hunt(domain, progress_callback=progress_cb, callback_url=callback_url, profile=profile))
        progress.update(task, completed=True, description=f"[bold green]Hunt complete: {results['total_requests']} requests, {results['total_findings']} findings[/bold green]")

    # Discovery summary
    console.print(f"\n[bold cyan]RECON SUMMARY[/bold cyan]")
    console.print(f"  Endpoints: {results['endpoints_found']} | Params: {results['parameters_found']} | JS files: {results['js_files_analyzed']}")
    console.print(f"  API endpoints: {results['api_endpoints']} | Reflected params: {results['reflected_params']}")
    console.print(f"  WAF: {results['waf']}")

    if results['interesting_headers']:
        console.print(f"\n[bold]Interesting Headers:[/bold]")
        for h, v in results['interesting_headers'].items():
            console.print(f"  {h}: {v}")

    # Insights (what the agent learned)
    if results['insights']:
        console.print(f"\n[bold yellow]AGENT INSIGHTS ({len(results['insights'])}):[/bold yellow]")
        for insight in results['insights']:
            console.print(f"  [yellow]>[/yellow] {insight}")

    # Findings
    total = results['total_findings']
    crit = len(results['critical'])
    high = len(results['high'])
    med = len(results['medium'])
    low = len(results['low'])

    console.print(f"\n[bold]FINDINGS: {total} total[/bold] -- [bold red]{crit} CRITICAL[/bold red] | [red]{high} HIGH[/red] | [yellow]{med} MEDIUM[/yellow] | [dim]{low} LOW[/dim]")

    if results['findings']:
        table = Table(box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
        table.add_column("#", justify="right", width=3)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Type", style="bold")
        table.add_column("Location", style="cyan")
        table.add_column("Evidence")

        for i, f in enumerate(results['findings'], 1):
            sev_colors = {"critical": "[bold red]CRITICAL[/bold red]", "high": "[red]HIGH[/red]", "medium": "[yellow]MEDIUM[/yellow]", "low": "[dim]LOW[/dim]"}
            table.add_row(
                str(i),
                sev_colors.get(f['severity'], f['severity']),
                f['type'],
                f['location'][:50],
                f['evidence'][:80],
            )

        console.print(table)

        # Detailed findings
        console.print(f"\n[bold]DETAILED FINDINGS:[/bold]")
        for i, f in enumerate(results['findings'], 1):
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}.get(f['severity'], "white")
            console.print(f"\n  [{sev_color}]#{i} [{f['severity'].upper()}] {f['type']}[/{sev_color}]")
            console.print(f"  Location: {f['location']}")
            console.print(f"  Evidence: {f['evidence']}")
            if f.get('payload'):
                console.print(f"  Payload:  {f['payload'][:100]}")
            if f.get('remediation'):
                console.print(f"  [green]Fix: {f['remediation']}[/green]")

        # Save JSON report
        safe_name = "".join(c if c.isalnum() else "_" for c in domain)
        json_path = OUTPUT_DIR / f"bughunt_{safe_name}.json"
        import json as json_mod
        json_path.write_text(json_mod.dumps(results, indent=2, default=str), encoding="utf-8")
        console.print(f"\n[dim]JSON report: {json_path}[/dim]")

        # Generate HTML report
        html_path = generate_bughunt_report(results, str(OUTPUT_DIR))
        console.print(f"[bold green]HTML report: {html_path}[/bold green]")

        # Capture proof-of-concept files
        proofs = asyncio.run(capture_all_proofs(results["findings"], domain, str(OUTPUT_DIR)))
        if proofs:
            console.print(f"\n[bold cyan]PROOF OF CONCEPT FILES ({len(proofs)}):[/bold cyan]")
            for p in proofs:
                console.print(f"  [cyan]>[/cyan] {p}")

        # Generate submission reports
        submissions = generate_all_submissions(results, str(OUTPUT_DIR))
        if submissions:
            console.print(f"\n[bold red]SUBMISSION REPORTS ({len(submissions)}):[/bold red]")
            for s in submissions:
                console.print(f"  [red]>[/red] {s}")
            console.print(f"\n[bold]Review each report, verify the finding manually, then paste into HackerOne/Bugcrowd.[/bold]")

        # Show exploit count
        exploits = results.get("exploits", [])
        if exploits:
            console.print(f"\n[bold red]EXPLOIT PAYLOADS GENERATED: {len(exploits)}[/bold red]")
            console.print(f"[dim]Exploits are included in the JSON report. Types: {', '.join(set(e.get('type','') for e in exploits))}[/dim]")

        # Show chain count
        chain_count = results.get("chain_count", 0)
        if chain_count:
            console.print(f"\n[bold magenta]ATTACK CHAINS: {chain_count} chains discovered (bounty multipliers applied)[/bold magenta]")

        # Show blind XSS status
        blind_data = results.get("blind_xss", {})
        if blind_data and blind_data.get("total_injected"):
            console.print(f"\n[bold magenta]BLIND PAYLOADS: {blind_data['total_injected']} injected. Monitor your callback server for hits.[/bold magenta]")

        # Show request log stats
        req_log = results.get("request_log", {})
        if req_log:
            console.print(f"\n[bold cyan]REQUEST LOG: {req_log.get('total_requests', 0)} entries logged to {req_log.get('log_file', 'output/')}[/bold cyan]")
            console.print(f"[dim]Config profile: {results.get('scan_config', 'default')} | Stealth: randomized headers + UA rotation[/dim]")

        if results['waf_bypasses']:
            console.print(f"\n[bold red]WAF BYPASSES FOUND ({len(results['waf_bypasses'])}):[/bold red]")
            for bypass in results['waf_bypasses']:
                console.print(f"  [red]>[/red] {bypass[:80]}")
    else:
        console.print(f"\n[dim]No vulnerabilities found. Target appears well-hardened.[/dim]")


@app.command()
def passive(
    domain: str = typer.Argument(..., help="Target domain"),
):
    """Passive recon -- gather intel WITHOUT touching the target."""
    print_banner()

    console.print(f"[bold cyan]TARGET:[/bold cyan] {domain}")
    console.print(f"[dim]Zero noise. Pure OSINT. No requests to the app.[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Running passive recon...", total=None)
        results = asyncio.run(full_passive_recon(domain))
        progress.update(task, completed=True)

    summary = results.get("summary", {})

    # DNS
    dns = results.get("dns", {})
    if dns.get("a_records"):
        console.print(f"\n[bold cyan]DNS RECORDS[/bold cyan]")
        console.print(f"  A Records: {', '.join(dns['a_records'])}")
        if dns.get("mx_records"):
            console.print(f"  MX Records: {', '.join(dns['mx_records'][:3])}")
        if dns.get("ns_records"):
            console.print(f"  NS Records: {', '.join(dns['ns_records'][:3])}")
        if dns.get("txt_records"):
            for txt in dns["txt_records"][:3]:
                console.print(f"  TXT: {txt[:80]}")

    # WHOIS
    whois = results.get("whois", {})
    if whois.get("registrar"):
        console.print(f"\n[bold cyan]WHOIS[/bold cyan]")
        console.print(f"  Registrar: {whois['registrar']}")
        if whois.get("creation_date"):
            console.print(f"  Created: {whois['creation_date']}")
        if whois.get("expiry_date"):
            console.print(f"  Expires: {whois['expiry_date']}")

    # Certificates
    certs = results.get("certificates", {})
    if certs.get("unique_subdomains"):
        console.print(f"\n[bold cyan]CERTIFICATE TRANSPARENCY[/bold cyan]")
        console.print(f"  Subdomains found: {certs['unique_subdomains']}")
        if certs.get("issuers"):
            console.print(f"  Issuers: {', '.join(list(certs['issuers'])[:3])}")

    # Technology
    tech = results.get("technology", {})
    if tech.get("server"):
        console.print(f"\n[bold cyan]TECHNOLOGY[/bold cyan]")
        console.print(f"  Server: {tech['server']}")
        if tech.get("cdn"):
            console.print(f"  CDN: {tech['cdn']}")
        if tech.get("technologies"):
            console.print(f"  Stack: {', '.join(tech['technologies'])}")

    # Security headers
    missing = summary.get("missing_security_headers", [])
    if missing:
        console.print(f"\n[bold red]MISSING SECURITY HEADERS ({len(missing)}):[/bold red]")
        for h in missing:
            console.print(f"  [red]X[/red] {h}")

    # Cookies
    if tech.get("cookies"):
        console.print(f"\n[bold yellow]COOKIES[/bold yellow]")
        for c in tech["cookies"]:
            flags = ', '.join(c['flags']) if c['flags'] else '[red]NO FLAGS[/red]'
            console.print(f"  {c['name']}: {flags}")


@app.command()
def pipeline(
    domain: str = typer.Argument(..., help="Target domain"),
    max_subs: int = typer.Option(10, "--max-subs", "-m", help="Max subdomains to scan"),
):
    """
    FULL PIPELINE -- discover subdomains, bughunt each, master report.
    The nuclear option. One command to find everything.
    """
    print_banner()

    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[bold red]  FULL PIPELINE -- {domain}[/bold red]")
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[dim]Subdomains > Bug Hunt > Dedup > Report[/dim]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Starting pipeline...", total=None)

        def cb(phase, detail):
            icons = {
                "subdomain": "[cyan]RECON[/cyan]",
                "subdomain_done": "[green]RECON[/green]",
                "hunting": "[red]HUNT[/red]",
                "hunt_done": "[green]HUNT[/green]",
                "hunt_error": "[yellow]HUNT[/yellow]",
                "dedup": "[magenta]DEDUP[/magenta]",
                "complete": "[bold green]DONE[/bold green]",
            }
            icon = icons.get(phase, phase)
            progress.update(task, description=f"{icon} {detail}")

        results = asyncio.run(run_pipeline(domain, max_subs, cb))
        progress.update(task, completed=True)

    # Summary
    summary = results.get("summary", {})
    console.print(f"\n[bold]PIPELINE RESULTS[/bold]")
    console.print(f"  Subdomains scanned: {len(results['subdomains_scanned'])}")
    console.print(f"  Total requests: {results['total_requests']}")
    console.print(f"  Findings (raw): {summary.get('original_count', 0)}")
    console.print(f"  Findings (deduped): {summary.get('deduped_count', 0)}")
    console.print(f"  Duplicates removed: {summary.get('duplicates_removed', 0)}")

    # Bounty estimate
    bounty = summary.get("total_bounty_estimate", {})
    if bounty:
        console.print(f"\n[bold green]ESTIMATED BOUNTY: {bounty.get('range_str', 'N/A')}[/bold green]")

    # Per-subdomain breakdown
    if results["subdomains_scanned"]:
        table = Table(title="Subdomain Results", box=box.HEAVY_EDGE, border_style="cyan")
        table.add_column("Subdomain", style="cyan")
        table.add_column("Findings", justify="center")
        table.add_column("Endpoints", justify="center")
        table.add_column("WAF", style="dim")

        for s in results["subdomains_scanned"]:
            findings_str = str(s.get("findings", 0))
            if s.get("findings", 0) > 0:
                findings_str = f"[red]{findings_str}[/red]"
            table.add_row(
                s["subdomain"],
                findings_str,
                str(s.get("endpoints", "-")),
                s.get("waf", "-"),
            )
        console.print(table)

    # Deduped findings
    deduped = summary.get("findings", [])
    if deduped:
        table = Table(title=f"All Findings ({len(deduped)})", box=box.HEAVY_EDGE, border_style="red")
        table.add_column("#", justify="right", width=3)
        table.add_column("Sev", justify="center", width=6)
        table.add_column("Type", style="bold")
        table.add_column("Location", style="cyan")
        table.add_column("Bounty Est.", justify="right")

        for i, f in enumerate(deduped, 1):
            sev_colors = {"critical": "[bold red]CRIT[/bold red]", "high": "[red]HIGH[/red]", "medium": "[yellow]MED[/yellow]", "low": "[dim]LOW[/dim]"}
            bounty_est = f.get("bounty_estimate", {}).get("range_str", "")
            table.add_row(
                str(i),
                sev_colors.get(f["severity"], f["severity"]),
                f["type"],
                f["location"][:45],
                bounty_est,
            )
        console.print(table)

    # Save everything
    console.print(f"\n[dim]Saving reports...[/dim]")
    paths = save_pipeline_report(results, str(OUTPUT_DIR))
    console.print(f"[green]Master report: {paths['json']}[/green]")
    if paths.get("html_reports"):
        console.print(f"[green]HTML reports: {len(paths['html_reports'])} files[/green]")
    if paths.get("submissions"):
        console.print(f"[green]Submission reports: {len(paths['submissions'])} files[/green]")
    if paths.get("pocs"):
        console.print(f"[green]PoC files: {len(paths['pocs'])} files[/green]")


@app.command()
def chain(
    findings_file: str = typer.Argument(..., help="JSON file with scan findings"),
    config: Optional[str] = typer.Option(None, "--config", "-c", help="Optional chain config YAML"),
):
    """
    Chain Engine v3 - Auto-trigger follow-up modules based on findings.
    Example: bounty-agent chain findings.json --config chains.yaml
    """
    print_banner()
    console.print(f"[bold red]CHAIN ENGINE v3.0[/bold red]")
    console.print(f"[dim]Loading findings from: {findings_file}[/dim]\n")
    
    findings_path = Path(findings_file)
    if not findings_path.exists():
        console.print(f"[red]Error: Findings file not found: {findings_file}[/red]")
        raise typer.Exit(1)
    
    try:
        import json
        with open(findings_path) as f:
            findings = json.load(f)
        
        if isinstance(findings, dict):
            findings = findings.get("findings", [])
        
        config_path = Path(config) if config else None
        # Chain evaluation is now done via evaluate_chains function
        findings = []  # Get findings from your scan results
        passive_recon = {}  # Get recon data
        chains = evaluate_chains(findings, passive_recon)
        next_modules = engine.chain_findings(findings)
        
        if next_modules:
            console.print(f"[bold green]Triggered {len(next_modules)} follow-up modules:[/bold green]")
            for mod in next_modules:
                console.print(f"  [cyan]→[/cyan] {mod}")
            
            console.print("\n[yellow]To execute these modules, use:[/yellow]")
            console.print(f"  bounty-agent run-modules {','.join(next_modules)}")
        else:
            console.print("[dim]No follow-up modules triggered.[/dim]")
            
    except json.JSONDecodeError as e:
        console.print(f"[red]Error parsing JSON: {e}[/red]")
        raise typer.Exit(1)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        raise typer.Exit(1)


@app.command()
def autochain(
    target: str = typer.Argument(..., help="Target URL for exploit chaining"),
    template: str = typer.Option("sqli", "--template", "-t", help="Chain template: sqli, xss, ssrf, auth, nuclei"),
    param: str = typer.Option("", "--param", "-p", help="Parameter name (for SQLi/XSS chains)"),
    templates_list: str = typer.Option("", "--templates", help="Comma-separated Nuclei templates (for nuclei workflow)"),
    max_iterations: int = typer.Option(300, "--max-iter", "-m", help="Maximum execution iterations (budget)"),
):
    """
    Auto-Exploit Chaining Engine - DAG-based multi-stage attack orchestrator.
    
    Features:
    - 5-state lifecycle management (PentestGPT model)
    - 4 execution patterns: Sequential, Parallel, Conditional, Hierarchical
    - Context propagation between chained steps
    - Retry logic with exponential backoff
    - State bus integration for evidence sharing
    
    Examples:
        # SQL Injection chain (detect → exploit → extract)
        python cli.py autochain https://target.com/page?id=1 -t sqli -p id
        
        # XSS to session hijack chain
        python cli.py autochain https://target.com/search?q=test -t xss -p q
        
        # SSRF internal reconnaissance chain
        python cli.py autochain https://target.com/fetch?url=FUZZ -t ssrf
        
        # Authentication bypass chain
        python cli.py autochain https://target.com/login -t auth
        
        # Nuclei workflow chain with multiple templates
        python cli.py autochain https://target.com -t nuclei --templates cves/2023/CVE-2023-1234.yaml,vulnerabilities/sqli.yaml
    """
    print_banner()
    console.print(f"[bold red]AUTO-EXPLOIT CHAINING ENGINE v1.0[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Template:[/bold] {template}\n")
    
    async def run_chain():
        # Initialize orchestrator
        orchestrator = ExploitChainOrchestrator(max_iterations=max_iterations)
        
        # Create integration layer for BBRAH modules
        try:
            from modules.state_bus import StateBus
            state_bus = StateBus()
            integration = BBRAHChainIntegration(orchestrator, state_bus)
            console.print("[green]✓[/green] BBRAH integration initialized")
        except Exception as e:
            console.print(f"[yellow]⚠ BBRAH integration skipped: {e}[/yellow]")
        
        # Select chain template
        chain = None
        if template == "sqli":
            if not param:
                console.print("[red]Error: --param required for SQLi chain[/red]")
                raise typer.Exit(1)
            chain = ChainTemplates.sql_injection_chain(target, param)
            console.print(f"[cyan]📋 Chain:[/cyan] {chain.name}")
            console.print(f"[cyan]   Description:[/cyan] {chain.description}")
            
        elif template == "xss":
            if not param:
                console.print("[red]Error: --param required for XSS chain[/red]")
                raise typer.Exit(1)
            chain = ChainTemplates.xss_to_session_hijack_chain(target, param)
            console.print(f"[cyan]📋 Chain:[/cyan] {chain.name}")
            console.print(f"[cyan]   Description:[/cyan] {chain.description}")
            
        elif template == "ssrf":
            chain = ChainTemplates.ssrf_internal_recon_chain(target)
            console.print(f"[cyan]📋 Chain:[/cyan] {chain.name}")
            console.print(f"[cyan]   Description:[/cyan] {chain.description}")
            
        elif template == "auth":
            chain = ChainTemplates.auth_bypass_chain(target)
            console.print(f"[cyan]📋 Chain:[/cyan] {chain.name}")
            console.print(f"[cyan]   Description:[/cyan] {chain.description}")
            
        elif template == "nuclei":
            if not templates_list:
                console.print("[red]Error: --templates required for nuclei workflow[/red]")
                raise typer.Exit(1)
            tmpl_list = [t.strip() for t in templates_list.split(",")]
            chain = ChainTemplates.nuclei_workflow_chain(target, tmpl_list)
            console.print(f"[cyan]📋 Chain:[/cyan] {chain.name}")
            console.print(f"[cyan]   Templates:[/cyan] {len(tmpl_list)}")
        else:
            console.print(f"[red]Error: Unknown template '{template}'[/red]")
            console.print("[dim]Available: sqli, xss, ssrf, auth, nuclei[/dim]")
            raise typer.Exit(1)
        
        # Register chain
        orchestrator.chains[chain.chain_id] = chain
        
        # Display chain details
        console.print(f"\n[cyan]🔗 Steps:[/cyan] {len(chain.steps)}")
        for i, (step_id, step) in enumerate(chain.steps.items(), 1):
            deps = chain.edges.get(step_id, [])
            dep_str = f" (depends on: {', '.join(deps)})" if deps else ""
            console.print(f"  {i}. [bold]{step.name}[/bold] [{step.tool}]{dep_str}")
        
        # Execute chain
        console.print(f"\n[bold yellow]🚀 Executing chain...[/bold yellow]\n")
        
        result = await orchestrator.run_chain(chain.chain_id)
        
        # Display results
        console.print("\n" + "=" * 70)
        console.print(f"[bold green]✅ Chain Execution {'COMPLETE' if result['success'] else 'FAILED'}[/bold green]")
        console.print(f"[bold]Steps Executed:[/bold] {result['steps_executed']}")
        console.print(f"[bold]Total Duration:[/bold] {result['total_duration']:.2f}s\n")
        
        console.print("[bold]Evidence Summary:[/bold]")
        for i, evidence in enumerate(result['evidence'], 1):
            status_icon = "✓" if evidence['status'] == 'completed' else "✗"
            console.print(f"  {i}. [{status_icon}] {evidence['name']} ({evidence['duration']:.2f}s)")
            if evidence['output_snippet']:
                snippet = evidence['output_snippet'][:100].replace('\n', ' ')
                console.print(f"     [dim]Output: {snippet}...[/dim]")
        
        # Save results
        output_file = OUTPUT_DIR / f"chain_{chain.chain_id}.json"
        import json
        with open(output_file, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        console.print(f"\n[green]💾 Results saved to: {output_file}[/green]")
        
        return result
    
    # Run async
    try:
        result = asyncio.run(run_chain())
        if not result['success']:
            raise typer.Exit(1)
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]")
        raise typer.Exit(1)


@app.command()
def racefuzz(
    target: str = typer.Argument(..., help="Target URL for race condition testing"),
    steps: str = typer.Option("/api/cart/add,/api/cart/checkout", "--steps", "-s", help="Comma-separated state transition steps"),
    races: int = typer.Option(100, "--races", "-r", help="Number of race attempts per burst"),
    delay: float = typer.Option(0.05, "--delay", "-d", help="Delay between steps (seconds)"),
    profile: str = typer.Option("stealth", "--profile", "-p", help="Stealth profile: stealth, aggressive, paranoid"),
):
    """
    State-Machine Race Fuzzer - TOCTOU detection with precise timing windows.
    Tests concurrent requests at state transitions to find race conditions.
    """
    print_banner()
    console.print(f"[bold red]RACE FUZZER v3.0[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Steps:[/bold] {steps}")
    console.print(f"[bold]Races:[/bold] {races} | [bold]Delay:[/bold] {delay}s\n")
    
    step_list = [s.strip() for s in steps.split(",")]
    
    delays = {"stealth": 0.1, "aggressive": 0.02, "paranoid": 0.5}
    actual_delay = delays.get(profile, delay)
    
    async def run_race_fuzz():
        import aiohttp
        from modules.race_fuzzer import RaceFuzzer
        
        async with aiohttp.ClientSession() as session:
            fuzzer = RaceFuzzer(session, step_list, delay=actual_delay)
            payloads = [{"item": f"TEST_{i}", "qty": 1} for i in range(5)]
            await fuzzer.fuzz_race(payloads, races=races)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task(f"Running race fuzzer ({races} races)...", total=None)
        asyncio.run(run_race_fuzz())
        progress.update(task, completed=True)
    
    console.print("\n[bold green]Race fuzzing complete![/bold green]")
    console.print("[dim]Check logs for potential TOCTOU vulnerabilities.[/dim]")


@app.command()
def wasm(
    target: str = typer.Argument(..., help="Target URL or path to WASM file"),
    scan_url: bool = typer.Option(True, "--scan-url", "-u", help="Scan target URL for .wasm files"),
):
    """
    WASM Analyzer - Decompile WebAssembly and extract secrets/endpoints.
    Automatically finds .wasm files in JS assets and analyzes them.
    """
    print_banner()
    console.print(f"[bold red]WASM ANALYZER v3.0[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}\n")
    
    analyzer = WasmAnalyzer()
    
    async def find_and_analyze_wasm():
        import aiohttp
        import re
        
        wasm_files = []
        
        if scan_url and target.startswith("http"):
            console.print("[dim]Scanning for .wasm files...[/dim]")
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(target) as resp:
                        text = await resp.text()
                        wasm_urls = re.findall(r'["\']([^"\']*\.wasm)["\']', text)
                        wasm_files = [url if url.startswith("http") else target.rstrip("/") + "/" + url.lstrip("/") for url in wasm_urls]
                        console.print(f"[dim]Found {len(wasm_files)} WASM files[/dim]")
                except Exception as e:
                    console.print(f"[yellow]Warning: Could not scan URL: {e}[/yellow]")
        
        if not wasm_files and Path(target).exists():
            wasm_files = [target]
        
        if not wasm_files:
            console.print("[yellow]No WASM files found to analyze.[/yellow]")
            return
        
        results = {}
        for wasm_file in wasm_files:
            console.print(f"\n[dim]Analyzing: {wasm_file}[/dim]")
            wasm_path = Path(wasm_file) if Path(wasm_file).exists() else None
            
            if wasm_path and wasm_path.exists():
                result = analyzer.analyze(wasm_path)
                results[wasm_file] = result
                
                if result.get("secrets"):
                    console.print(f"  [red]⚠ Secrets found: {len(result['secrets'])}[/red]")
                    for secret in result["secrets"][:3]:
                        console.print(f"    [magenta]{secret[:40]}...[/magenta]")
                
                if result.get("endpoints"):
                    console.print(f"  [green]Endpoints found: {len(result['endpoints'])}[/green]")
                    for ep in list(result["endpoints"])[:5]:
                        console.print(f"    [cyan]{ep}[/cyan]")
            else:
                console.print(f"  [yellow]Skipping (file not local): {wasm_file}[/yellow]")
        
        return results
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Analyzing WASM files...", total=None)
        results = asyncio.run(find_and_analyze_wasm())
        progress.update(task, completed=True)
    
    console.print("\n[bold green]WASM analysis complete![/bold green]")


@app.command()
def wordlist(
    target: str = typer.Argument(..., help="Target domain or URL"),
    js_urls: Optional[str] = typer.Option(None, "--js", "-j", help="Comma-separated JS file URLs (auto-detected if not provided)"),
    output: str = typer.Option("output/wordlist.txt", "--output", "-o", help="Output file for wordlist"),
):
    """
    Dynamic Wordlist Generator - Extract endpoints from JavaScript files.
    Builds targeted wordlists from discovered API paths.
    """
    print_banner()
    console.print(f"[bold red]DYNAMIC WORDLIST GENERATOR v3.0[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}\n")
    
    async def generate():
        import aiohttp
        import re
        
        js_files = []
        
        if js_urls:
            js_files = [url.strip() for url in js_urls.split(",")]
        elif target.startswith("http"):
            console.print("[dim]Discovering JavaScript files...[/dim]")
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(target) as resp:
                        text = await resp.text()
                        js_files = re.findall(r'<script[^>]+src=["\']([^"\']+\.js)["\']', text)
                        js_files = [url if url.startswith("http") else target.rstrip("/") + "/" + url.lstrip("/") for url in js_files]
                        console.print(f"[dim]Found {len(js_files)} JS files[/dim]")
                except Exception as e:
                    console.print(f"[yellow]Warning: {e}[/yellow]")
        
        if not js_files:
            console.print("[yellow]No JavaScript files to analyze.[/yellow]")
            return []
        
        async with aiohttp.ClientSession() as session:
            endpoints = await scrape_js_endpoints(session, js_files)
        
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, "w") as f:
            for ep in sorted(endpoints):
                f.write(f"{ep}\n")
        
        console.print(f"\n[bold green]Extracted {len(endpoints)} endpoints[/bold green]")
        console.print(f"[green]Wordlist saved to: {output_path}[/green]")
        
        if endpoints:
            console.print("\n[bold]Sample endpoints:[/bold]")
            for ep in list(endpoints)[:10]:
                console.print(f"  [cyan]{ep}[/cyan]")
        
        return endpoints
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Generating dynamic wordlist...", total=None)
        endpoints = asyncio.run(generate())
        progress.update(task, completed=True)


@app.command()
def bypass(
    target: str = typer.Argument(..., help="Target URL (e.g., https://example.com/login)"),
    param: str = typer.Argument(..., help="Parameter to test (e.g., username, password)"),
    seed: str = typer.Option("' OR '1'='1", "--seed", "-s", help="Seed payload(s), comma-separated"),
    generations: int = typer.Option(50, "--generations", "-g", help="GA generations"),
    population: int = typer.Option(30, "--population", "-p", help="Population size"),
    tor: bool = typer.Option(False, "--tor", "-t", help="Use TOR proxy"),
):
    """
    Genetic WAF Bypass - Evolve payloads to evade WAFs using genetic algorithms.
    Uses mutation, crossover, and selection to find working bypasses.
    """
    print_banner()
    console.print(f"[bold red]GENETIC WAF BYPASS v3.0[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Parameter:[/bold] {param}")
    console.print(f"[bold]Generations:[/bold] {generations} | [bold]Population:[/bold] {population}")
    if tor:
        console.print("[bold yellow]Using TOR proxy[/bold yellow]")
    console.print()
    
    seeds = [s.strip() for s in seed.split(",")]
    
    async def evolve_bypass():
        import aiohttp
        from modules.genetic_bypass import GeneticBypass
        
        connector = None
        if tor:
            import aiohttp_socks
            connector = aiohttp_socks.SocksConnector(
                socks_ver=aiohttp_socks.SocksVer.SOCKS5,
                host='127.0.0.1',
                port=9050,
            )
        
        async with aiohttp.ClientSession(connector=connector) as session:
            ga = GeneticBypass(
                target_url=target,
                param=param,
                session=session,
                pop_size=population,
                generations=generations
            )
            best_payload = await ga.evolve(seeds)
            return best_payload
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task(f"Evolving bypass payloads ({generations} gens)...", total=None)
        best_payload = asyncio.run(evolve_bypass())
        progress.update(task, completed=True)
    
    console.print(f"\n[bold green]Best evolved payload:[/bold green]")
    console.print(Panel(f"[cyan]{best_payload}[/cyan]", border_style="green"))
    console.print("\n[dim]Test this payload manually before using in production.[/dim]")


@app.command()
def fp_learn(
    action: str = typer.Argument("init", help="Action: init, add, tune, analyze"),
    template_id: Optional[str] = typer.Option(None, "--template", "-t", help="Nuclei template ID"),
    response_path: Optional[str] = typer.Option(None, "--response", "-r", help="Response path/match that was FP"),
    matched: Optional[str] = typer.Option(None, "--matched", "-m", help="Matched content"),
    template_file: Optional[str] = typer.Option(None, "--file", "-f", help="Template YAML file to auto-tune"),
    negative_match: Optional[str] = typer.Option(None, "--negative", "-n", help="Negative match to add"),
):
    """
    False Positive Learner - Track FPs and auto-tune Nuclei templates.
    Stores FP patterns in SQLite and can automatically patch templates.
    """
    print_banner()
    console.print(f"[bold red]FALSE POSITIVE LEARNER v3.0[/bold red]\n")
    
    from modules.dynamic_wordlist import init_fp_db, learn_false_positive, auto_tune_template, get_fp_patterns, analyze_fp_patterns
    
    if action == "init":
        init_fp_db()
        console.print("[green]FP database initialized at data/fp_learning.db[/green]")
    
    elif action == "add":
        if not all([template_id, response_path, matched]):
            console.print("[red]Error: --template, --response, and --matched required[/red]")
            raise typer.Exit(1)
        learn_false_positive(response_path, template_id, matched)
        console.print(f"[green]Recorded FP: {template_id} on {response_path}[/green]")
    
    elif action == "tune":
        if not all([template_file, negative_match]):
            console.print("[red]Error: --file and --negative required[/red]")
            raise typer.Exit(1)
        auto_tune_template(Path(template_file), negative_match)
        console.print(f"[green]Auto-tuned template: {template_file}[/green]")
    
    elif action == "analyze":
        if not template_id:
            console.print("[red]Error: --template required[/red]")
            raise typer.Exit(1)
        patterns = analyze_fp_patterns(template_id)
        if patterns:
            console.print(f"[bold]FP Patterns for {template_id}:[/bold]")
            for p in patterns.get("common_responses", [])[:5]:
                console.print(f"  [dim]{p}[/dim]")
        else:
            console.print("[dim]No FP patterns found.[/dim]")
    
    else:
        console.print(f"[red]Unknown action: {action}[/red]")
        console.print("[dim]Valid actions: init, add, tune, analyze[/dim]")


@app.command()
def deep_dive(
    target: str = typer.Argument(..., help="Target domain (e.g., example.com)"),
    auth: Optional[str] = typer.Option(None, "--auth", "-a", help="Path to cookies.json or JWT token"),
    endpoints_file: Optional[str] = typer.Option(None, "--endpoints", "-e", help="File with list of endpoints to scan"),
    profile: str = typer.Option("normal", "--profile", "-p", help="Stealth profile: normal, stealth, paranoid"),
):
    """
    Deep Diver Mode - Authenticated deep scanning for complex endpoints.
    Prioritizes endpoints with more parameters and authentication gates.
    """
    print_banner()
    console.print(f"[bold red]DEEP DIVER MODE v3.5[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    if auth:
        console.print(f"[bold]Auth config:[/bold] {auth}")
    console.print(f"[bold]Profile:[/bold] {profile}\\n")
    
    # Load endpoints from file or use default discovery
    endpoints = []
    if endpoints_file and Path(endpoints_file).exists():
        with open(endpoints_file, 'r') as f:
            endpoints = [line.strip() for line in f if line.strip()]
        console.print(f"[green]Loaded {len(endpoints)} endpoints from file[/green]")
    else:
        console.print("[yellow]No endpoints file provided. Run after bughunt to scan discovered endpoints.[/yellow]")
        console.print("[dim]Tip: Use --endpoints with a file containing URLs to scan.[/dim]\\n")
    
    if not endpoints:
        # Demo mode with sample endpoints
        endpoints = [
            f"https://{target}/api/user/profile",
            f"https://{target}/api/account/settings?id=1",
            f"https://{target}/dashboard?view=overview&user=123",
        ]
        console.print(f"[dim]Using demo endpoints for illustration[/dim]\\n")
    
    async def run_scan():
        findings = await run_deep_diver(target, endpoints, auth_config=auth, stealth_profile=profile)
        return findings
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Running authenticated deep scan...", total=None)
        findings = asyncio.run(run_scan())
        progress.update(task, completed=True)
    
    if findings:
        console.print(f"\\n[bold green]Found {len(findings)} potential logic flaws![/bold green]")
        for finding in findings[:10]:
            severity_color = "red" if finding.get('severity') == 'high' else "yellow"
            console.print(f"  [{severity_color}]•[/{severity_color}] {finding.get('type', 'unknown')}: {finding.get('url', 'N/A')[:80]}")
    else:
        console.print("[green]No obvious logic flaws detected.[/green]")


@app.command()
def monitor(
    target: str = typer.Argument(..., help="Target domain to monitor"),
    interval: int = typer.Option(4, "--interval", "-i", help="Check interval in hours"),
    iterations: Optional[int] = typer.Option(None, "--iterations", "-n", help="Number of iterations (default: infinite)"),
):
    """
    Delta Monitor - Continuous reconnaissance with change detection.
    Monitors subdomains and JS files for changes, triggers scans on detection.
    """
    print_banner()
    console.print(f"[bold red]DELTA MONITOR v3.5[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Interval:[/bold] {interval} hours")
    if iterations:
        console.print(f"[bold]Iterations:[/bold] {iterations}")
    else:
        console.print("[bold yellow]Mode: Continuous (Ctrl+C to stop)[/bold yellow]")
    console.print()
    
    baseline_file = Path(f"baseline_{target.replace('.', '_')}.json")
    if baseline_file.exists():
        console.print(f"[dim]Baseline file: {baseline_file}[/dim]")
    else:
        console.print(f"[yellow]Creating new baseline...[/yellow]\\n")
    
    async def run_monitor():
        baseline = await run_delta_monitor(target, interval_hours=interval, iterations=iterations)
        return baseline
    
    try:
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
            task = progress.add_task(f"Monitoring {target} for changes...", total=None)
            baseline = asyncio.run(run_monitor())
            progress.update(task, completed=True)
        
        console.print(f"\\n[green]Monitor completed. Baseline saved.[/green]")
    except KeyboardInterrupt:
        console.print("\\n[yellow]Monitor stopped by user.[/yellow]")


@app.command()
def idor_test(
    target: str = typer.Argument(..., help="Target domain"),
    accounts: str = typer.Option(..., "--accounts", "-a", help="Path to accounts.json with multiple sessions"),
    endpoints: str = typer.Option(..., "--endpoints", "-e", help="Comma-separated endpoint templates (e.g., '/api/user/{id}')"),
    resource_ids: Optional[str] = typer.Option(None, "--ids", "-i", help="Comma-separated resource IDs to test"),
):
    """
    IDOR Gauntlet - Dual-account IDOR testing with race condition capabilities.
    Tests if Account B can access Account A's resources.
    """
    print_banner()
    console.print(f"[bold red]IDOR GAUNTLET v3.5[/bold red]")
    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Accounts file:[/bold] {accounts}")
    console.print(f"[bold]Endpoints:[/bold] {endpoints}\\n")
    
    # Parse endpoints
    endpoint_list = [ep.strip() for ep in endpoints.split(",")]
    
    # Parse resource IDs
    resource_id_list = None
    if resource_ids:
        resource_id_list = [rid.strip() for rid in resource_ids.split(",")]
    
    # Validate accounts file
    if not Path(accounts).exists():
        console.print(f"[red]Error: Accounts file not found: {accounts}[/red]")
        raise typer.Exit(1)
    
    async def run_gauntlet():
        findings = await run_idor_gauntlet(target, endpoint_list, accounts, resource_ids=resource_id_list)
        return findings
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Testing IDOR vulnerabilities...", total=None)
        findings = asyncio.run(run_gauntlet())
        progress.update(task, completed=True)
    
    if findings:
        console.print(f"\\n[bold red]⚠️  FOUND {len(findings)} POTENTIAL IDOR VULNERABILITIES![/bold red]")
        for finding in findings:
            console.print(f"  [red]•[/red] {finding.get('endpoint', 'N/A')} (ID: {finding.get('resource_id', 'N/A')})")
        console.print("\\n[yellow]Manually verify these findings before reporting.[/yellow]")
    else:
        console.print("[green]No IDOR vulnerabilities detected with provided accounts.[/green]")


@app.command()
def stealth_test(
    target: str = typer.Option("https://httpbin.org", "--target", "-t", help="Test target URL"),
    profile: str = typer.Option("stealth", "--profile", "-p", help="Stealth profile: fast, stealth, paranoid"),
    tor: bool = typer.Option(False, "--tor", help="Enable TOR routing"),
    browser: str = typer.Option("chrome124", "--browser", "-b", help="Browser impersonation: chrome120, chrome124, safari, firefox, edge"),
):
    """
    GHOST PROTOCOL - Stealth Mode Tester.
    Test TLS fingerprint, headers, TOR rotation, and honeypot detection before bug hunting.
    Run this first to verify your stealth setup is working correctly.
    """
    print_banner()
    
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[bold red]  GHOST PROTOCOL - STEALTH TEST[/bold red]")
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[dim]Verify anti-detection before launching bug hunts.[/dim]")
    console.print()
    
    console.print(f"[bold cyan]Target:[/bold cyan] {target}")
    console.print(f"[bold cyan]Profile:[/bold cyan] {profile}")
    console.print(f"[bold cyan]Browser:[/bold cyan] {browser}")
    console.print(f"[bold cyan]TOR:[/bold cyan] {'Enabled' if tor else 'Disabled'}")
    console.print()
    
    # Check dependencies
    try:
        import curl_cffi
        console.print("[green]✓ curl_cffi installed (TLS impersonation)[/green]")
    except ImportError:
        console.print("[red]✗ curl_cffi not installed![/red]")
        console.print("[dim]Run: pip install curl_cffi[/dim]")
        raise typer.Exit(1)
    
    try:
        from bs4 import BeautifulSoup
        console.print("[green]✓ beautifulsoup4 installed (honeypot detection)[/green]")
    except ImportError:
        console.print("[red]✗ beautifulsoup4 not installed![/red]")
        console.print("[dim]Run: pip install beautifulsoup4[/dim]")
        raise typer.Exit(1)
    
    if tor:
        import subprocess
        try:
            result = subprocess.run(["tor", "--version"], capture_output=True, timeout=5)
            if result.returncode == 0:
                console.print("[green]✓ TOR daemon available[/green]")
            else:
                console.print("[yellow]⚠ TOR binary found but may not be configured[/yellow]")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            console.print("[yellow]⚠ TOR not installed - will run without proxy[/yellow]")
            console.print("[dim]Ubuntu: sudo apt install tor | macOS: brew install tor[/dim]")
    
    console.print()
    
    # Run stealth test
    async def run_test():
        return await test_stealth_mode(
            target=target,
            profile=profile,
            tor=tor,
            impersonate=browser
        )
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Running stealth tests...", total=None)
        results = asyncio.run(run_test())
        progress.update(task, completed=True)
    
    # Display summary
    console.print(f"\n[bold red]{'='*60}[/bold red]")
    console.print(f"[bold]TEST SUMMARY[/bold]")
    console.print(f"[bold red]{'='*60}[/bold red]\n")
    
    for test_name, result in results.get("tests", {}).items():
        if isinstance(result, dict):
            continue
        if test_name.endswith("_status"):
            continue
        
        status = results["tests"].get(f"{test_name}_status", "N/A")
        icon = "✅" if status == "PASS" else "⚠️" if status == "WARN" else "❌" if status == "FAIL" else "⏭️"
        console.print(f"{icon} [bold]{test_name.replace('_', ' ').title()}[/bold]: {status}")
    
    # Show stats
    stats = results.get("stats", {})
    if stats:
        console.print(f"\n[bold]Session Statistics:[/bold]")
        console.print(f"  • Requests made: {stats.get('requests_made', 0)}")
        console.print(f"  • Errors: {stats.get('errors', 0)}")
        console.print(f"  • Honeypots avoided: {stats.get('honeypots_avoided', 0)}")
    
    # Final verdict
    if results.get("success", False):
        console.print(f"\n[bold green]🎉 GHOST PROTOCOL READY FOR BUG HUNTING![/bold green]")
        console.print("[dim]Your stealth configuration is working correctly.[/dim]")
        console.print("\n[dim]Next steps:[/dim]")
        console.print("  [cyan]python cli.py bughunt target.com --profile stealth[/cyan]")
        console.print("  [cyan]python cli.py bughunt target.com --profile paranoid --ghost[/cyan]")
    else:
        console.print(f"\n[yellow]⚠️  SOME TESTS HAD ISSUES[/yellow]")
        console.print("[dim]Review the results above and fix any issues before bug hunting.[/dim]")
        console.print("\n[dim]Common fixes:[/dim]")
        console.print("  • Install TOR: sudo apt install tor")
        console.print("  • Use --tor flag for IP rotation")
        console.print("  • Try different browser profiles (--browser firefox)")


@app.command()
def poc_capture(
    url: str = typer.Argument(..., help="Target URL for PoC capture"),
    type: str = typer.Option("xss", "--type", "-t", help="PoC type: xss, idor, custom"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output filename (without extension)"),
    video: bool = typer.Option(False, "--video", "-v", help="Record video instead of just screenshot"),
    steps: Optional[str] = typer.Option(None, "--steps", "-s", help="JSON string with custom steps"),
):
    """
    PoC Generator - Automated visual proof-of-concept capture.
    Uses Playwright to record exploitation steps as screenshots or videos.
    """
    print_banner()
    console.print(f"[bold red]POC GENERATOR v3.5[/bold red]")
    console.print(f"[bold]URL:[/bold] {url}")
    console.print(f"[bold]Type:[/bold] {type}")
    if video:
        console.print("[bold]Mode:[/bold] Video recording")
    else:
        console.print("[bold]Mode:[/bold] Screenshot")
    console.print()
    
    # Check Playwright installation
    try:
        import playwright
        console.print("[green]✓ Playwright is available[/green]")
    except ImportError:
        console.print("[red]✗ Playwright not installed![/red]")
        console.print("[dim]Run: pip install playwright && playwright install[/dim]")
        raise typer.Exit(1)
    
    # Build steps based on type
    step_list = []
    if steps:
        import json
        try:
            step_list = json.loads(steps)
        except json.JSONDecodeError:
            console.print("[red]Invalid JSON in --steps[/red]")
            raise typer.Exit(1)
    elif type.lower() == "xss":
        step_list = [{'type': 'wait', 'seconds': 2}]
    elif type.lower() == "idor":
        step_list = [{'type': 'wait', 'seconds': 1}]
    else:
        step_list = [{'type': 'wait', 'seconds': 1}]
    
    # Generate output name
    if output is None:
        from datetime import datetime
        output = f"{type}_poc_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    async def capture_poc():
        generator = PoCGenerator()
        result = await generator.record(url, step_list, output, record_video=video)
        return result
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Capturing PoC...", total=None)
        result = asyncio.run(capture_poc())
        progress.update(task, completed=True)
    
    if result['success']:
        console.print(f"\n[bold green]✓ PoC captured successfully![/bold green]")
        if result.get('screenshot'):
            console.print(f"  [green]Screenshot:[/green] {result['screenshot']}")
        if result.get('video'):
            console.print(f"  [green]Video:[/green] {result['video']}")
    else:
        console.print(f"\n[red]✗ PoC capture failed[/red]")
        if result.get('error'):
            console.print(f"[dim]Error: {result['error']}[/dim]")


@app.command()
def generate_poc(
    title: str = typer.Option(..., "--title", "-t", help="Vulnerability title"),
    vuln_class: str = typer.Option(..., "--class", "-c", help="Vulnerability class (sqli, xss, ssrf, csrf, etc.)"),
    target_url: str = typer.Option(..., "--url", "-u", help="Target URL"),
    target_param: str = typer.Option("", "--param", "-p", help="Vulnerable parameter name"),
    severity: str = typer.Option("medium", "--severity", "-s", help="Severity: critical, high, medium, low, info"),
    description: str = typer.Option("", "--desc", "-d", help="Vulnerability description"),
    cwe_id: str = typer.Option("", "--cwe", help="CWE ID (e.g., CWE-89)"),
    cve_id: str = typer.Option("", "--cve", help="CVE ID (if applicable)"),
    output_types: str = typer.Option("python", "--format", "-f", help="Output formats: python,html,curl,nuclei (comma-separated)"),
    validate: bool = typer.Option(True, "--validate/--no-validate", "-v", help="Validate PoC in Docker sandbox"),
    output_dir: str = typer.Option("./bbrah_pocs", "--output-dir", "-o", help="Output directory for generated PoCs"),
):
    """
    Advanced PoC Generator - LLM-driven exploit code generation with Docker validation.
    
    Features:
    - LLM-powered exploit code generation (vlnr pattern)
    - Multiple output formats: Python, HTML (CSRF), cURL, Nuclei templates
    - Docker sandbox validation for safe testing
    - Automatic prerequisite detection and verification steps
    
    Examples:
        # Generate SQLi PoC with validation
        python cli.py generate-poc -t "SQL Injection in Login" -c sqli -u https://target.com/login -p username -s high --cwe CWE-89
        
        # Generate CSRF HTML PoC without validation
        python cli.py generate-poc -t "CSRF in Settings" -c csrf -u https://target.com/settings -s medium --format html --no-validate
        
        # Generate multiple formats
        python cli.py generate-poc -t "XSS in Search" -c xss -u https://target.com/search -p q -s high --format python,html,curl
    """
    print_banner()
    console.print(f"[bold red]ADVANCED POC GENERATOR v1.0[/bold red]")
    console.print(f"[bold]Title:[/bold] {title}")
    console.print(f"[bold]Class:[/bold] {vuln_class.upper()}")
    console.print(f"[bold]Target:[/bold] {target_url}")
    console.print(f"[bold]Severity:[/bold] {severity.upper()}")
    console.print()
    
    # Parse output types
    format_map = {
        "python": PoCType.PYTHON_SCRIPT,
        "html": PoCType.HTML_CSRF,
        "curl": PoCType.CURL_COMMAND,
        "nuclei": PoCType.NUCLEI_TEMPLATE,
    }
    
    requested_formats = []
    for fmt in output_types.lower().split(","):
        fmt = fmt.strip()
        if fmt in format_map:
            requested_formats.append(format_map[fmt])
        else:
            console.print(f"[yellow]⚠ Unknown format '{fmt}', skipping[/yellow]")
    
    if not requested_formats:
        requested_formats = [PoCType.PYTHON_SCRIPT]
        console.print("[dim]Defaulting to Python script format[/dim]")
    
    # Map severity string to enum
    severity_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    sev_enum = severity_map.get(severity.lower(), Severity.MEDIUM)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Generating PoC...", total=None)
        
        # Initialize factory
        factory = PoCFactory(llm_client=None, validator=PoCValidator(use_docker=validate))
        
        # Generate PoC
        result = factory.create_from_finding(
            title=title,
            vuln_class=vuln_class,
            target_url=target_url,
            target_param=target_param,
            severity=sev_enum,
            description=description,
            cwe_id=cwe_id if cwe_id else None,
            cve_id=cve_id if cve_id else None,
            context="",
            output_types=requested_formats,
            validate=validate,
        )
        
        progress.update(task, completed=True)
    
    poc = result['artifact']
    console.print(f"\n[bold green]✓ PoC generated successfully![/bold green]")
    console.print(f"  [cyan]PoC ID:[/cyan] {poc.poc_id}")
    console.print(f"  [cyan]Validated:[/cyan] {poc.validated}")
    console.print(f"  [cyan]Status:[/cyan] {poc.validation_status}")
    
    # Show rendered formats
    if result.get('rendered'):
        console.print(f"\n[bold]Generated Formats:[/bold]")
        for fmt_type, code in result['rendered'].items():
            preview = code[:150].replace("\n", " ")
            console.print(f"  [green]• {fmt_type.value}:[/green] {preview}...")
    
    # Export to disk
    exported = factory.export_all(output_dir)
    if exported:
        console.print(f"\n[bold]Exported files:[/bold]")
        for exp in exported:
            console.print(f"  [green]✓ {exp['python']}[/green]")
            console.print(f"    [dim]Metadata: {exp['json']}[/dim]")
    
    console.print(f"\n[dim]💡 Tip: Use --validate flag to test PoC in Docker sandbox before deployment[/dim]")


# ==============================================================================
# META-AUTOMATION COMMANDS (v3.5 Ghost Edition)
# ==============================================================================

@app.command()
def pivot(
    url: str = typer.Argument(..., help="Target URL to test 403 bypass on"),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Optional proxy URL"),
):
    """
    🔄 META: Recursive Pivot Engine - Auto-bypass 403 Forbidden errors
    
    Tries 50+ bypass variants including Unicode, Nginx tricks, case swaps, and header injections.
    Perfect for accessing hidden admin panels and restricted endpoints.
    
    Examples:
        cli.py pivot https://target.com/admin
        cli.py pivot https://target.com/api/users --proxy socks5://127.0.0.1:9050
    """
    from modules.recursive_pivot import run_recursive_pivot
    from curl_cffi import requests as curl_requests
    
    console.print(Panel.fit("[bold blue]🔄 Meta-Automation: Recursive Pivot Engine[/bold blue]\\n[dim]Testing 50+ 403 bypass variants...[/dim]", box=box.ROUNDED))
    
    # Create session with optional proxy
    proxies = {}
    if proxy:
        proxies = {'http': proxy, 'https': proxy}
    
    session = curl_requests.Session()
    if proxy:
        session.proxies.update(proxies)
    
    async def run_pivot():
        return await run_recursive_pivot(url, session=session)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Testing bypass variants...", total=None)
        result = asyncio.run(run_pivot())
        progress.update(task, completed=True)
    
    if result:
        console.print(f"\\n[bold green]✓ PIVOT SUCCESS![/bold green]")
        console.print(f"  [green]Original:[/green] {url}")
        console.print(f"  [green]Bypassed:[/green] {result}")
        console.print(f"\\n[dim]Tip: Use this URL for cache poisoning or further enumeration[/dim]")
    else:
        console.print(f"\\n[yellow]⚠ No successful bypass found[/yellow]")
        console.print("[dim]Try manual techniques or different headers[/dim]")


@app.command()
def shadow(
    url: str = typer.Argument(..., help="Target URL to crawl with stealth"),
    headless: bool = typer.Option(True, "--headless/--no-headless", help="Run browser in headless mode"),
    output: Optional[str] = typer.Option(None, "-o", "--output", help="Save links to file"),
):
    """
    👻 META: Shadow DOM Crawler - Stealth crawler with honeypot evasion
    
    Uses Playwright with full anti-detection to extract safe links while avoiding CSS honeypots.
    Evades 2026 bot detection signals including webdriver flags, WebGL fingerprints, and more.
    
    Examples:
        cli.py shadow https://target.com
        cli.py shadow https://target.com --no-headless -o links.txt
    """
    from modules.shadow_crawler import run_shadow_crawler
    
    console.print(Panel.fit("[bold blue]👻 Meta-Automation: Shadow DOM Crawler[/bold blue]\\n[dim]Stealth crawling with computed CSS honeypot evasion...[/dim]", box=box.ROUNDED))
    
    async def run_crawl():
        return await run_shadow_crawler(url, headless=headless)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Crawling with stealth...", total=None)
        links = asyncio.run(run_crawl())
        progress.update(task, completed=True)
    
    console.print(f"\\n[bold green]✓ Found {len(links)} safe links[/bold green]")
    
    if links:
        # Display first 10 links
        table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
        table.add_column("#", style="dim")
        table.add_column("URL", style="green")
        
        for i, link in enumerate(links[:10], 1):
            table.add_row(str(i), link[:80] + "..." if len(link) > 80 else link)
        
        console.print(table)
        
        if len(links) > 10:
            console.print(f"[dim]... and {len(links) - 10} more links[/dim]")
        
        # Save to file if requested
        if output:
            with open(output, 'w') as f:
                for link in links:
                    f.write(link + "\\n")
            console.print(f"[green]✓ Saved all links to {output}[/green]")


@app.command()
def waf_detect(
    target: str = typer.Argument(..., help="Target domain to detect WAF"),
    port: int = typer.Option(443, "--port", "-p", help="TLS port (default: 443)"),
):
    """
    🔍 META: JARM WAF Detector - TLS fingerprint-based WAF detection
    
    Analyzes TLS fingerprints to detect WAF presence and aggression level.
    Recommends optimal timing strategy (burst vs gaussian jitter).
    
    Examples:
        cli.py waf-detect target.com
        cli.py waf-detect target.com --port 8443
    """
    from modules.jarm_waf import run_jarm_detection
    
    console.print(Panel.fit("[bold blue]🔍 Meta-Automation: JARM WAF Detector[/bold blue]\\n[dim]Analyzing TLS fingerprints for WAF detection...[/dim]", box=box.ROUNDED))
    
    async def run_detect():
        return await run_jarm_detection(target, port)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Scanning TLS fingerprints...", total=None)
        result = asyncio.run(run_detect())
        progress.update(task, completed=True)
    
    # Display results
    waf_type = result.get('waf_type', 'unknown')
    aggression = result.get('aggression', 'normal')
    strategy = result.get('recommended_strategy', {})
    
    console.print(f"\\n[bold]Target:[/bold] {target}:{port}")
    console.print(f"[bold]WAF Type:[/bold] {waf_type}")
    
    if aggression == 'aggressive':
        console.print(f"[bold red]Aggression Level:[/bold red] AGGRESSIVE")
    elif aggression == 'moderate':
        console.print(f"[bold yellow]Aggression Level:[/bold yellow] MODERATE")
    else:
        console.print(f"[bold green]Aggression Level:[/bold green] NORMAL")
    
    console.print(f"\\n[bold cyan]Recommended Strategy:[/bold cyan]")
    console.print(f"  Mode: {strategy.get('mode', 'gaussian')}")
    console.print(f"  Description: {strategy.get('description', 'N/A')}")
    
    if aggression == 'aggressive':
        console.print(f"\\n[yellow]⚠ Aggressive WAF detected! Use burst mode:[/yellow]")
        console.print("  • Send 3 fast requests (100ms apart)")
        console.print("  • Wait 30 seconds")
        console.print("  • Repeat")


@app.command()
def reflector(
    url: str = typer.Argument(..., help="Target URL to access via Google proxy"),
    script_url: Optional[str] = typer.Option(None, "--script", "-s", help="Your Google Apps Script URL"),
    method: str = typer.Option("GET", "--method", "-m", help="HTTP method (GET/POST)"),
    deploy_guide: bool = typer.Option(False, "--deploy-guide", help="Show deployment instructions"),
):
    """
    ☁️ META: Cloud Reflector - Google Apps Script proxy for IP cloaking
    
    Routes requests through Google's infrastructure so target sees Google's IP instead of yours.
    Completely free and unblockable for most targets.
    
    Examples:
        cli.py reflector https://target.com/admin --script YOUR_SCRIPT_URL
        cli.py reflector https://target.com/api/data --deploy-guide
    """
    from modules.cloud_reflector import run_cloud_reflector, show_deployment_guide
    
    if deploy_guide:
        show_deployment_guide()
        return
    
    if not script_url:
        console.print("[red]✗ Error: --script URL required (or use --deploy-guide)[/red]")
        console.print("[dim]You need to deploy your own Google Apps Script first.[/dim]")
        raise typer.Exit(1)
    
    console.print(Panel.fit("[bold blue]☁️ Meta-Automation: Cloud Reflector[/bold blue]\\n[dim]Routing through Google Apps Script proxy...[/dim]", box=box.ROUNDED))
    
    async def run_reflect():
        return await run_cloud_reflector(url, reflector_url=script_url, method=method)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Requesting via Google...", total=None)
        result = asyncio.run(run_reflect())
        progress.update(task, completed=True)
    
    if result:
        console.print(f"\\n[bold green]✓ Success![/bold green]")
        console.print(f"  Status: {result.get('status', 'N/A')}")
        console.print(f"  Proxied via: {result.get('proxied_via', 'N/A')}")
        console.print(f"\\n[green]Content preview:[/green]")
        content = result.get('text', '')
        console.print(content[:500] + "..." if len(content) > 500 else content)
    else:
        console.print(f"\\n[red]✗ Request failed[/red]")
        console.print("[dim]Check your Google Apps Script deployment and permissions[/dim]")


@app.command()
def report(
    finding_type: str = typer.Argument(..., help="Vulnerability type (e.g., XSS, IDOR, SQLi)"),
    url: str = typer.Option(..., "--url", "-u", help="Vulnerable URL"),
    poc: str = typer.Option(..., "--poc", "-p", help="Proof of Concept"),
    severity: str = typer.Option("Medium", "--severity", "-s", help="Severity (Low/Medium/High/Critical)"),
    scope: str = typer.Option(..., "--scope", help="Target scope/domain"),
    api_key: Optional[str] = typer.Option(None, "--gemini-key", help="Gemini API key (or set GEMINI_API_KEY env var)"),
    output: str = typer.Option("report.md", "--output", "-o", help="Output markdown file"),
):
    """
    📝 META: Gemini Reporter - AI-powered HackerOne report generator
    
    Generates professional bug bounty reports using Google Gemini AI (free tier: 1M tokens/day).
    Includes impact analysis, CVSS scoring, reproduction steps, and remediation recommendations.
    
    Examples:
        cli.py report XSS -u "https://target.com/search?q=test" -p "<script>alert(1)</script>" --scope target.com
        cli.py report IDOR -u "https://target.com/api/user/123" -p "Changed ID to 124" --severity High --scope target.com --gemini-key YOUR_KEY
    """
    from modules.gemini_reporter import run_gemini_reporter, get_api_key_instructions
    import os
    
    # Get API key from argument or environment
    if not api_key:
        api_key = os.getenv('GEMINI_API_KEY')
    
    if not api_key:
        console.print("[red]✗ Gemini API key required![/red]")
        console.print("\\nSet it one of these ways:")
        console.print("  1. Export env var: export GEMINI_API_KEY='your-key'")
        console.print("  2. Use flag: --gemini-key 'your-key'")
        console.print("\\nGet FREE API key at: https://makersuite.google.com/app/apikey")
        console.print("\\n[dim]" + get_api_key_instructions() + "[/dim]")
        raise typer.Exit(1)
    
    console.print(Panel.fit("[bold blue]📝 Meta-Automation: Gemini Reporter[/bold blue]\\n[dim]Generating professional HackerOne-style report...[/dim]", box=box.ROUNDED))
    
    finding = {
        'type': finding_type.upper(),
        'url': url,
        'poc': poc,
        'severity': severity.capitalize(),
        'description': f"Automated detection of {finding_type.upper()} vulnerability"
    }
    
    async def generate():
        return await run_gemini_reporter(finding, scope, api_key=api_key, output_path=output)
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Generating report with AI...", total=None)
        report = asyncio.run(generate())
        progress.update(task, completed=True)
    
    if report:
        console.print(f"\\n[bold green]✓ Report generated successfully![/bold green]")
        console.print(f"  Saved to: {output}")
        console.print(f"  Vulnerability: {finding_type.upper()}")
        console.print(f"  Severity: {severity.capitalize()}")
        console.print(f"\\n[dim]Open {output} to review and submit to HackerOne[/dim]")
    else:
        console.print(f"\\n[red]✗ Report generation failed[/red]")
        console.print("[dim]Check your API key and try again[/dim]")


# End of Meta-Automation Commands
# ==============================================================================


# ==============================================================================
# SMART BRAIN COMMAND - Chain Engine v5.0
# ==============================================================================

@app.command()
def brain(
    vuln_type: Optional[str] = typer.Option(None, "--vuln-type", "-v", help="Vulnerability type to add (e.g., ssrf, xss)"),
    cvss: Optional[str] = typer.Option(None, "--cvss", help="CVSS v3 vector string (e.g., CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)"),
    prob: Optional[float] = typer.Option(None, "--prob", "-p", help="Direct probability (0.0-1.0), overrides CVSS"),
    threshold: float = typer.Option(0.5, "--threshold", "-t", help="Minimum probability threshold for triggering (0.0-1.0)"),
    nuclei_dir: Optional[str] = typer.Option(None, "--nuclei-dir", "-n", help="Path to Nuclei templates directory to expand graph"),
    feedback_source: Optional[str] = typer.Option(None, "--feedback-source", help="Source vulnerability for feedback"),
    feedback_target: Optional[str] = typer.Option(None, "--feedback-target", help="Target vulnerability for feedback"),
    is_fp: bool = typer.Option(False, "--is-fp", help="Mark as False Positive (decays probability)"),
    visualize: bool = typer.Option(True, "--visualize/--no-visualize", help="Generate attack chain diagram"),
    output: str = typer.Option("output/chain.png", "--output", "-o", help="Output path for visualization"),
):
    """
    🧠 SMART BRAIN: Bayesian Attack Graph for vulnerability chaining
    
    Advanced correlation engine that uses probabilistic reasoning to identify 
    complex multi-stage attacks by connecting individual findings through a 
    directed graph of vulnerability dependencies.
    
    Features:
    - Bayesian propagation with BFS to compound probabilities
    - CVSS vector integration for dynamic risk scoring
    - Feedback learning loop to adapt edge probabilities
    - NetworkX/Matplotlib visualization of attack chains
    - Nuclei template parser for auto-graph building
    
    Examples:
        # Add finding with CVSS vector
        cli.py brain --vuln-type ssrf --cvss "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        
        # Add multiple findings and correlate
        cli.py brain --vuln-type leaked_ip --prob 0.7 --vuln-type open_redirect --prob 0.5
        
        # Load Nuclei templates to expand knowledge graph
        cli.py brain --nuclei-dir data/nuclei-templates --threshold 0.6
        
        # Provide feedback to improve accuracy
        cli.py brain --feedback-source ssrf --feedback-target rce --is-fp
        
        # Generate visualization without adding findings
        cli.py brain --visualize --threshold 0.7
    """
    from modules.chain_engine_v5 import SmartCorrelation
    
    console.print(Panel.fit(
        "[bold blue]🧠 Smart Correlation Brain v5.0[/bold blue]\\n"
        "[dim]Bayesian Attack Graph for intelligent vulnerability chaining[/dim]",
        box=box.ROUNDED
    ))
    
    # Initialize the brain
    brain = SmartCorrelation(threshold=threshold)
    
    # Handle feedback learning
    if feedback_source and feedback_target:
        console.print(f"\\n[bold yellow]Processing feedback...[/bold yellow]")
        success = brain.learn_from_feedback(
            source_vuln=feedback_source,
            target_vuln=feedback_target,
            was_fp=is_fp
        )
        if success:
            status = "False Positive" if is_fp else "True Positive"
            console.print(f"[green]✓ Feedback recorded: {feedback_source}→{feedback_target} ({status})[/green]")
        return
    
    # Load Nuclei templates if provided
    if nuclei_dir:
        nuclei_path = Path(nuclei_dir)
        if nuclei_path.exists():
            console.print(f"\\n[bold blue]Loading Nuclei templates from {nuclei_dir}...[/bold blue]")
            edges_added = brain.load_nuclei_graph(nuclei_path)
            console.print(f"[green]✓ Added {edges_added} edges from Nuclei templates[/green]")
        else:
            console.print(f"[red]✗ Nuclei directory not found: {nuclei_dir}[/red]")
            raise typer.Exit(1)
    
    # Add findings
    findings_to_add = []
    if vuln_type:
        findings_to_add.append((vuln_type, prob, cvss))
    
    # Check for multiple vuln types in args (typer limitation workaround)
    import sys
    args = sys.argv
    for i, arg in enumerate(args):
        if arg == '--vuln-type' and i + 1 < len(args):
            next_arg = args[i + 1]
            if not next_arg.startswith('-'):
                # Check if there's a corresponding --prob or --cvss
                p = None
                c = None
                if '--prob' in args:
                    idx = args.index('--prob')
                    if idx + 1 < len(args) and not args[idx + 1].startswith('-'):
                        try:
                            p = float(args[idx + 1])
                        except:
                            pass
                if '--cvss' in args:
                    idx = args.index('--cvss')
                    if idx + 1 < len(args) and not args[idx + 1].startswith('-'):
                        c = args[idx + 1]
                
                if next_arg != vuln_type:  # Avoid duplicate
                    findings_to_add.append((next_arg, p, c))
    
    if findings_to_add:
        console.print(f"\\n[bold green]Adding {len(findings_to_add)} findings...[/bold green]")
        for vtype, p, c in findings_to_add:
            brain.add_finding(vuln_type=vtype, prob=p, cvss_vector=c)
            prob_str = f"{p:.2f}" if p else (c[:30] + "..." if c else "0.50")
            console.print(f"  ✓ {vtype} (probability: {prob_str})")
    
    # Run correlation
    console.print("\\n[bold blue]Running Bayesian correlation analysis...[/bold blue]")
    result = brain.correlate()
    
    # Display results
    if result.triggered:
        console.print(f"\\n[bold green]{'='*60}[/bold green]")
        console.print(f"[bold green]🚀 {result.total_chains} HIGH-CONFIDENCE CHAINS TRIGGERED![/bold green]")
        console.print(f"[bold green]{'='*60}[/bold green]\\n")
        
        for vuln in result.triggered[:10]:  # Show top 10
            conf = result.probabilities.get(vuln, 0)
            path = result.paths.get(vuln, [])
            path_str = " → ".join(path)
            console.print(f"  [green]●[/green] {vuln.upper()}")
            console.print(f"    Confidence: [bold]{conf:.2%}[/bold]")
            console.print(f"    Path: [dim]{path_str}[/dim]\\n")
        
        if len(result.triggered) > 10:
            console.print(f"[dim]... and {len(result.triggered) - 10} more chains[/dim]\\n")
    else:
        console.print(f"\\n[yellow]⚠ No chains exceeded threshold ({threshold:.0%})[/yellow]")
        console.print("[dim]Try lowering --threshold or adding more findings[/dim]\\n")
    
    # Visualization
    if visualize and result.triggered:
        console.print(f"\\n[bold blue]Generating attack chain visualization...[/bold blue]")
        output_path = Path(output)
        saved_path = brain.visualize_chains(result, output_path)
        if saved_path:
            console.print(f"[green]✓ Visualization saved to: {saved_path}[/green]")
            console.print("[dim]Open this file to see the attack graph diagram[/dim]")
        else:
            console.print("[red]✗ Visualization failed (install networkx and matplotlib)[/red]")
            console.print("[dim]Run: pip install networkx matplotlib[/dim]")
    
    # Export graph
    graph_export = Path("output/correlation_graph.json")
    brain.export_graph(graph_export)
    console.print(f"\\n[dim]Graph exported to: {graph_export}[/dim]")
    
    # Statistics
    stats = brain.get_statistics()
    console.print(f"\\n[bold]Brain Statistics:[/bold]")
    console.print(f"  Nodes: {stats['nodes']}")
    console.print(f"  Edges: {stats['edges']}")
    console.print(f"  Findings: {stats['findings']}")
    console.print(f"  Triggered Chains: {stats['triggered_chains']}")
    console.print(f"  Avg Probability: {stats['avg_probability']:.2%}")


# End of Smart Brain Command
# ==============================================================================


# ==============================================================================
# Rate Limiter Command
# ==============================================================================
@app.command("rate-limit")
def rate_limit_cmd(
    rps: float = typer.Option(1.0, "--rps", help="Requests per second"),
    max_reqs: int = typer.Option(200, "--max-reqs", help="Max requests per window"),
    burst: int = typer.Option(5, "--burst", help="Burst allowance"),
    window: int = typer.Option(1, "--window", help="Window length in minutes"),
    scope_file: str = typer.Option("bounties.json", "--scope-file", help="JSON file with per-domain limits"),
    profile: str = typer.Option("stealth", "--profile", help="Profile: stealth, normal, fast"),
    nuclei_flags: bool = typer.Option(False, "--nuclei-flags", help="Print Nuclei flags and exit"),
):
    """Ethical rate limiter to prevent bans and respect program scopes."""
    import argparse
    from modules.rate_limiter import StealthLimiter, create_parser, demo
    
    # Print ethical banner
    console.print(f"[bold blue]{'='*60}[/bold blue]")
    console.print("[bold green]Monster Bug Bounty Agent v4.0 – Respecting scopes, no DoS.[/bold green]")
    console.print(f"[bold blue]{'='*60}[/bold blue]\\n")
    
    # Create args namespace
    args = argparse.Namespace(
        rps=rps,
        max_reqs=max_reqs,
        burst=burst,
        window=window,
        scope_file=scope_file,
        profile=profile,
        nuclei_flags=nuclei_flags
    )
    
    if nuclei_flags:
        limiter = StealthLimiter(args)
        flags = limiter.nuclei_flags()
        console.print(f"[bold yellow]{flags}[/bold yellow]")
        console.print("\\n[dim]Use these flags with nuclei:[/dim]")
        console.print(f"[dim]nuclei -t templates/ {flags} -u target.com[/dim]")
        return
    
    # Run demo/test
    console.print("[bold]Testing rate limiter configuration...[/bold]\\n")
    console.print(f"  RPS: [green]{rps}[/green]")
    console.print(f"  Max Requests/Window: [green]{max_reqs}[/green]")
    console.print(f"  Burst: [green]{burst}[/green]")
    console.print(f"  Window: [green]{window} min[/green]")
    console.print(f"  Scope File: [green]{scope_file}[/green]")
    console.print(f"  Profile: [green]{profile}[/green]\\n")
    
    limiter = StealthLimiter(args)
    console.print(f"[bold]Nuclei Flags:[/bold] [yellow]{limiter.nuclei_flags()}[/yellow]\\n")
    
    # Check scope file
    scope_path = Path(scope_file)
    if scope_path.exists():
        console.print(f"[green]✓[/green] Scope file loaded: [dim]{scope_path.absolute()}[/dim]")
        with open(scope_path) as f:
            domains = json.load(f)
            console.print(f"[dim]Loaded limits for {len(domains)} domains[/dim]\\n")
    else:
        console.print(f"[yellow]⚠[/yellow] Scope file not found: {scope_file}")
        console.print("[dim]Create bounties.json with domain-specific limits[/dim]\\n")
    
    console.print("[bold blue]Rate limiter ready for integration![/bold blue]")
    console.print("\\n[dim]Usage in your code:[/dim]")
    console.print("[code]from modules.rate_limiter import StealthLimiter[/code]")
    console.print("[code]limiter = StealthLimiter(args)[/code]")
    console.print("[code]resp = await limiter.safe_request(session, url)[/code]")


# End of Rate Limiter Command
# ==============================================================================


# ═══════════════════════════════════════════════════════════════════════════
# JS SECRET MINER COMMAND
# ═══════════════════════════════════════════════════════════════════════════

@app.command("js-secrets")
def js_secrets_cmd(
    target: str = typer.Argument(..., help="Target domain or URL (e.g., example.com or https://example.com)"),
    no_test: bool = typer.Option(False, "--no-test", help="Skip testing discovered secrets (faster, less noise)"),
    output_json: str = typer.Option(None, "--output", "-o", help="Save results to JSON file"),
):
    """
    🔍 JS SECRET MINER - Extract API keys, tokens, and hidden endpoints from JavaScript files.
    
    Downloads all JS files from the target, scans for hardcoded secrets using ultra-precise
    patterns with zero false positives, and optionally tests discovered credentials.
    
    Features:
      • Extracts Stripe, AWS, GitHub, Google, Firebase, SendGrid, Slack keys
      • Finds internal/staging/dev endpoints
      • Discovers database connection strings (MongoDB, PostgreSQL, Redis)
      • Detects exposed S3 buckets and cloud storage
      • Optional live testing of discovered secrets
      • Context-aware false positive filtering
    """
    print_banner()
    
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[bold red]  JS SECRET MINER -- {target}[/bold red]")
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print("[dim]Mining JavaScript files for leaked credentials and hidden endpoints.[/dim]")
    if no_test:
        console.print("[yellow]⚠ Secret testing disabled (use without --no-test to enable)[/yellow]")
    console.print()
    
    def progress_cb(phase, detail):
        phase_icons = {
            "init": "[cyan]INIT[/cyan]",
            "extract": "[magenta]EXTRACT[/magenta]",
            "found": "[green]FOUND[/green]",
            "analyze": "[blue]ANALYZE[/blue]",
            "test": "[red]TEST[/red]",
            "warning": "[yellow]WARN[/yellow]",
            "complete": "[bold green]COMPLETE[/bold green]",
        }
        icon = phase_icons.get(phase, phase.upper())
        console.print(f"  {icon} {detail}")
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Mining JavaScript files for secrets...", total=None)
        
        results = asyncio.run(run_js_secret_miner(target, progress_callback=progress_cb, test_secrets=not no_test))
        
        progress.update(task, completed=True, description=f"[bold green]Analysis complete: {results['total_secrets_found']} secrets found[/bold green]")
    
    # Summary
    console.print(f"\n[bold cyan]MINING SUMMARY[/bold cyan]")
    console.print(f"  Target: {results['target']}")
    console.print(f"  JS Files Analyzed: {results['js_files_analyzed']}")
    console.print(f"  Total Secrets Found: {results['total_secrets_found']}")
    console.print(f"    [bold red]Critical: {results['secrets_by_severity']['critical']}[/bold red]")
    console.print(f"    [red]High: {results['secrets_by_severity']['high']}[/red]")
    console.print(f"    [yellow]Medium: {results['secrets_by_severity']['medium']}[/yellow]")
    console.print(f"    [dim]Low: {results['secrets_by_severity']['low']}[/dim]")
    
    if results['tested_secrets'] > 0:
        console.print(f"  Secrets Tested: {results['tested_secrets']}")
        if results['vulnerable_secrets'] > 0:
            console.print(f"  [bold red]✓ CONFIRMED WORKING: {results['vulnerable_secrets']}[/bold red]")
        else:
            console.print(f"  [dim]✗ All tested secrets were rejected or revoked[/dim]")
    
    if results['endpoints_discovered']:
        console.print(f"\n  Hidden Endpoints Discovered: {len(results['endpoints_discovered'])}")
    
    # Detailed findings
    if results['findings']:
        console.print(f"\n[bold red]{'='*60}[/bold red]")
        console.print(f"[bold red]FINDINGS ({len(results['findings'])})[/bold red]")
        console.print(f"[bold red]{'='*60}[/bold red]")
        
        table = Table(box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
        table.add_column("#", justify="right", width=3)
        table.add_column("Severity", justify="center", width=10)
        table.add_column("Type", style="bold")
        table.add_column("Location", style="cyan")
        table.add_column("Evidence")
        table.add_column("Status", width=12, justify="center")
        
        for i, f in enumerate(results['findings'], 1):
            sev_colors = {
                "critical": "[bold red]CRITICAL[/bold red]",
                "high": "[red]HIGH[/red]",
                "medium": "[yellow]MEDIUM[/yellow]",
                "low": "[dim]LOW[/dim]"
            }
            
            status = "[dim]-[/dim]"
            if f.get('test_result'):
                if f['test_result'].get('vulnerable'):
                    status = "[bold green]✓ WORKING[/bold green]"
                elif f['test_result'].get('tested'):
                    status = "[yellow]✗ Rejected[/yellow]"
            
            location_short = f['location'].split('/')[-1][:30]
            table.add_row(
                str(i),
                sev_colors.get(f['severity'], f['severity']),
                f['type'],
                location_short,
                f['evidence'][:60],
                status
            )
        
        console.print(table)
        
        # Detailed view
        console.print(f"\n[bold]DETAILED FINDINGS:[/bold]")
        for i, f in enumerate(results['findings'], 1):
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}.get(f['severity'], "white")
            console.print(f"\n  [{sev_color}]#{i} [{f['severity'].upper()}] {f['type']}[/{sev_color}]")
            console.print(f"  Location: {f['location']}:{f.get('line', '?')}")
            console.print(f"  Evidence: {f['evidence']}")
            if f.get('context'):
                console.print(f"  Context: [dim]{f['context'][:150]}...[/dim]")
            if f.get('test_result'):
                if f['test_result'].get('vulnerable'):
                    console.print(f"  [bold green]✓ TEST RESULT: {f['test_result'].get('details', 'Confirmed working')}[/bold green]")
                elif f['test_result'].get('tested'):
                    console.print(f"  [yellow]✗ TEST RESULT: {f['test_result'].get('details', 'Rejected')}[/yellow]")
            console.print(f"  [green]Fix: {f['remediation']}[/green]")
    
    # Save JSON report
    if output_json or results['findings']:
        save_path = output_json or OUTPUT_DIR / f"js_secrets_{target.replace('.', '_')}.json"
        import json as json_mod
        with open(save_path, 'w', encoding='utf-8') as f:
            json_mod.dump(results, f, indent=2, default=str)
        console.print(f"\n[bold green]✓ Report saved: {save_path}[/bold green]")
    
    # Warnings
    if results['errors']:
        console.print(f"\n[yellow]Warnings ({len(results['errors'])}):[/yellow]")
        for err in results['errors'][:5]:
            console.print(f"  [dim]> {err}[/dim]")
    
    # Final advice
    if results['total_secrets_found'] > 0:
        console.print(f"\n[bold red]⚠ CRITICAL ADVICE:[/bold red]")
        console.print("  1. [bold]DO NOT[/bold] exploit these secrets without explicit authorization")
        console.print("  2. Report immediately to the vendor's security team")
        console.print("  3. Include full context and location in your report")
        console.print("  4. Recommend immediate rotation of all exposed credentials")
        console.print("  5. This is a [bold]CRITICAL[/bold] severity finding - prioritize disclosure")


# End of JS Secret Miner Command
# ==============================================================================


# ==============================================================================
# CUSTOM ATTACK COMMAND - Precision strikes on specific URLs
# ==============================================================================

@app.command(name="attack")
def run_custom_attack(
    url: str = typer.Argument(..., help="Target URL to attack (can include FUZZ marker)"),
    types: str = typer.Option("all", "--types", "-t", help="Attack types: xss,sqli,lfi,rce,ssrf,idor,ssti,xxe,all (comma-separated)"),
    rps: float = typer.Option(2.0, "--rps", "-r", help="Requests per second limit (0 = unlimited)"),
    payloads: Optional[str] = typer.Option(None, "--payloads", "-p", help="Path to custom payload file (one per line)"),
    timeout: int = typer.Option(10, "--timeout", "-T", help="Request timeout in seconds"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save results to JSON file"),
):
    """
    🎯 CUSTOM ATTACK ENGINE - Precision vulnerability testing
    
    Attack a specific URL with customizable payloads and attack types.
    Perfect for targeted testing when you know exactly what to hit.
    
    Examples:
        python cli.py attack https://example.com/search?q=test -t xss,sqli
        python cli.py attack "https://target.com/api?id=FUZZ" -t sqli --rps 1
        python cli.py attack https://target.com/page -t lfi,rce --payloads mypayloads.txt
        python cli.py attack https://api.target.com/endpoint -t all --rps 0.5 -o results.json
    
    Attack Types:
        xss   - Cross-Site Scripting payloads
        sqli  - SQL Injection (error-based & time-based)
        lfi   - Local File Inclusion
        rce   - Remote Code Execution
        ssrf  - Server-Side Request Forgery
        idor  - IDOR enumeration values
        ssti  - Server-Side Template Injection
        xxe   - XML External Entity
        all   - Test all attack types (default)
    
    Features:
        ✓ Rate limiting (RPS control)
        ✓ Custom payload files
        ✓ Automatic FUZZ marker detection
        ✓ Real-time finding alerts
        ✓ Detailed JSON reports
    """
    print_banner()
    
    console.print(f"[bold red]{'='*60}[/bold red]")
    console.print(f"[bold red]  CUSTOM ATTACK ENGINE[/bold red]")
    console.print(f"[bold red]{'='*60}[/bold red]\n")
    
    # Parse attack types
    attack_types = [t.strip().lower() for t in types.split(",")]
    
    # Validate attack types
    valid_types = ["xss", "sqli", "lfi", "rce", "ssrf", "idor", "ssti", "xxe", "all"]
    invalid = [t for t in attack_types if t not in valid_types]
    if invalid:
        console.print(f"[red]Invalid attack types: {', '.join(invalid)}[/red]")
        console.print(f"[dim]Valid types: {', '.join(valid_types)}[/dim]")
        raise typer.Exit(1)
    
    console.print(f"[bold]TARGET:[/bold] {url}")
    console.print(f"[bold]ATTACK TYPES:[/bold] {', '.join(attack_types)}")
    console.print(f"[bold]RPS LIMIT:[/bold] {rps if rps > 0 else 'UNLIMITED'}")
    if payloads:
        console.print(f"[bold]CUSTOM PAYLOADS:[/bold] {payloads}")
    console.print(f"[bold]TIMEOUT:[/bold] {timeout}s\n")
    
    # Warning
    console.print("[yellow]⚠️  WARNING: Only use on targets you have explicit permission to test![/yellow]\n")
    
    # Run attack
    try:
        results = asyncio.run(custom_attack(
            target_url=url,
            attack_types=attack_types,
            rps=rps,
            custom_payloads_file=payloads,
            timeout=timeout,
        ))
        
        # Display findings
        if results['findings']:
            console.print(f"\n[bold red]{'='*60}[/bold red]")
            console.print(f"[bold red]  FINDINGS: {len(results['findings'])} POTENTIAL VULNERABILITIES[/bold red]")
            console.print(f"[bold red]{'='*60}[/bold red]\n")
            
            table = Table(box=box.HEAVY_EDGE, border_style="red", header_style="bold red")
            table.add_column("#", justify="right", width=3)
            table.add_column("Severity", justify="center", width=10)
            table.add_column("Type", style="bold")
            table.add_column("URL", style="cyan")
            table.add_column("Evidence")
            
            for i, f in enumerate(results['findings'], 1):
                sev_colors = {
                    "critical": "[bold red]CRITICAL[/bold red]",
                    "high": "[red]HIGH[/red]",
                    "medium": "[yellow]MEDIUM[/yellow]",
                    "low": "[dim]LOW[/dim]"
                }
                table.add_row(
                    str(i),
                    sev_colors.get(f['severity'], f['severity']),
                    f['type'],
                    f['url'][:50] + "..." if len(f['url']) > 50 else f['url'],
                    f['evidence'][:60],
                )
            
            console.print(table)
            
            # Detailed view
            console.print(f"\n[bold]DETAILED FINDINGS:[/bold]")
            for i, f in enumerate(results['findings'], 1):
                sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}.get(f['severity'], "white")
                console.print(f"\n  [{sev_color}]#{i} [{f['severity'].upper()}] {f['type']}[/{sev_color}]")
                console.print(f"  URL: {f['url']}")
                console.print(f"  Payload: {f['payload']}")
                console.print(f"  Evidence: {f['evidence']}")
                console.print(f"  Status: {f['status']} | Response Time: {f['response_time']:.2f}s")
        
        else:
            console.print(f"\n[green]✓ No vulnerabilities detected with current payload set.[/green]")
            console.print("[dim]Try different attack types or custom payloads.[/dim]")
        
        # Stats
        console.print(f"\n[bold]STATISTICS:[/bold]")
        for stat_name, count in results['stats'].items():
            if count > 0:
                console.print(f"  {stat_name.replace('_', ' ').title()}: {count}")
        console.print(f"  Total Requests: {results['total_requests']}")
        
        # Save report
        if output or results['findings']:
            save_path = output or OUTPUT_DIR / f"custom_attack_{int(time.time())}.json"
            import json as json_mod
            import time
            with open(save_path, 'w', encoding='utf-8') as f:
                json_mod.dump(results, f, indent=2, default=str)
            console.print(f"\n[bold green]✓ Report saved: {save_path}[/bold green]")
        
        # Errors
        if results['errors']:
            console.print(f"\n[yellow]Errors ({len(results['errors'])}):[/yellow]")
            for err in results['errors'][:5]:
                console.print(f"  [dim]> {err['url']}: {err['error']}[/dim]")
            if len(results['errors']) > 5:
                console.print(f"  [dim]... and {len(results['errors']) - 5} more[/dim]")
    
    except Exception as e:
        console.print(f"\n[bold red]ERROR:[/bold red] {e}")
        import traceback
        console.print(f"[dim]{traceback.format_exc()}[/dim]")
        raise typer.Exit(1)


# End of Custom Attack Command
# ==============================================================================


# ==============================================================================
# PROFILE & FAVORITES MANAGEMENT COMMANDS
# ==============================================================================

@app.command("save-profile")
def cmd_save_profile(
    name: str = typer.Argument(..., help="Profile name"),
    rps: float = typer.Option(2.0, "--rps", help="Requests per second"),
    timeout: int = typer.Option(10, "--timeout", help="Request timeout"),
    phases: str = typer.Option("all", "--phases", help="Comma-separated phases"),
    attack_types: str = typer.Option("all", "--types", help="Comma-separated attack types"),
):
    """Save a custom attack profile for reuse."""
    profile_data = {
        "rps": rps,
        "timeout": timeout,
        "phases": phases.split(",") if phases != "all" else "all",
        "attack_types": attack_types.split(",") if attack_types != "all" else "all",
    }
    
    if save_profile(name, profile_data):
        console.print(f"[green]✓ Profile '{name}' saved successfully![/green]")
    else:
        console.print(f"[red]✗ Failed to save profile '{name}'[/red]")


@app.command("list-profiles")
def cmd_list_profiles():
    """List all saved profiles."""
    profiles = list_profiles()
    
    if not profiles:
        console.print("[yellow]No saved profiles found.[/yellow]")
        return
    
    console.print(f"\n[bold cyan]SAVED PROFILES ({len(profiles)}):[/bold cyan]\n")
    for p in profiles:
        profile_data = load_profile(p)
        if profile_data:
            console.print(f"  [green]• {p}[/green]")
            console.print(f"    RPS: {profile_data.get('rps', 'N/A')} | Timeout: {profile_data.get('timeout', 'N/A')}s")
            console.print(f"    Types: {profile_data.get('attack_types', 'N/A')}")
            console.print()


@app.command("add-favorite")
def cmd_add_favorite(
    target: str = typer.Argument(..., help="Target domain/URL"),
    notes: str = typer.Option("", "--notes", "-n", help="Optional notes"),
):
    """Add a target to your favorites list."""
    if add_favorite(target, notes):
        console.print(f"[green]✓ Added '{target}' to favorites[/green]")
        if notes:
            console.print(f"  Notes: {notes}")
    else:
        console.print(f"[yellow]'{target}' is already in favorites[/yellow]")


@app.command("list-favorites")
def cmd_list_favorites():
    """List all favorite targets."""
    favorites = list_favorites()
    
    if not favorites:
        console.print("[yellow]No favorite targets saved.[/yellow]")
        return
    
    console.print(f"\n[bold cyan]FAVORITE TARGETS ({len(favorites)}):[/bold cyan]\n")
    for fav in favorites:
        console.print(f"  [green]• {fav['target']}[/green]")
        if fav.get('notes'):
            console.print(f"    Notes: {fav['notes']}")
        console.print(f"    Added: {fav.get('added_at', 'Unknown')}\n")


@app.command("remove-favorite")
def cmd_remove_favorite(target: str = typer.Argument(..., help="Target to remove")):
    """Remove a target from favorites."""
    if remove_favorite(target):
        console.print(f"[green]✓ Removed '{target}' from favorites[/green]")
    else:
        console.print(f"[red]'{target}' not found in favorites[/red]")


# ==============================================================================
# 🧠 THE BRAIN - Adaptive Learning Commands
# ==============================================================================

@app.command("brain-stats")
def cmd_brain_stats():
    """🧠 Show BBRAH Brain statistics (learning progress)."""
    show_brain_stats()

@app.command("learn-fp")
def cmd_learn_fp(finding_hash: str = typer.Argument(..., help="Finding hash to mark as FP"), 
                 reason: str = typer.Option("", "--reason", "-r", help="Reason for FP")):
    """❌ Mark a finding as False Positive (teach BBRAH to avoid it)."""
    learn_fp(finding_hash, reason)

@app.command("learn-tp")
def cmd_learn_tp(finding_hash: str = typer.Argument(..., help="Finding hash to confirm as TP")):
    """✅ Mark a finding as True Positive (reinforce successful payload)."""
    learn_tp(finding_hash)

@app.command("brain-reset")
def cmd_brain_reset(confirm: bool = typer.Option(False, "--yes", "-y", help="Confirm reset")):
    """⚠️ Reset the Brain database (clear all learning)."""
    if not confirm:
        console.print("[red]Use --yes to confirm reset[/red]")
        return
    
    import os
    from modules.learning_core import DB_PATH
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
        console.print("[green]✓ Brain database reset. Learning starts fresh.[/green]")
    else:
        console.print("[yellow]Brain database not found.[/yellow]")


# ==============================================================================


if __name__ == "__main__":
    app()


# =============================================================================
# NEW: Interactive Review & Report Commands
# =============================================================================

@app.command("review")
def cmd_review(
    target: str = typer.Option(None, "--target", "-t", help="Filter by target URL"),
    limit: int = typer.Option(20, "--limit", "-l", help="Number of findings to review")
):
    """🔍 Interactively review and verify findings before reporting.
    
    Shows detailed evidence including payloads, requests, and responses.
    Mark findings as TRUE_POSITIVE or FALSE_POSITIVE.
    """
    from modules.learning_core import BBRAHBrain
    from rich.prompt import Prompt
    
    brain = BBRAHBrain()
    
    # Fetch pending findings
    brain._cursor.execute("""
        SELECT f.*, t.url as target_url 
        FROM findings f
        JOIN targets t ON f.target_id = t.id
        WHERE f.status = 'pending'
        {}
        ORDER BY f.created_at DESC
        LIMIT ?
    """.format("AND t.url LIKE ?" if target else ""), 
    (f"%{target}%" if target else "", limit))
    
    findings = brain._cursor.fetchall()
    
    if not findings:
        console.print("[green]✓[/green] No pending findings to review!")
        return
    
    console.print(Panel(f"[bold blue]{len(findings)} Pending Findings to Review[/bold blue]"))
    
    for i, finding in enumerate(findings, 1):
        console.print(f"\n[bold cyan]#{i} - {finding['vuln_type'].upper()}[/bold cyan]")
        console.print(f"Target: [yellow]{finding['target_url']}[/yellow]")
        
        severity_color = {
            'critical': 'bold red', 'high': 'red', 'medium': 'yellow',
            'low': 'blue', 'info': 'green'
        }.get(finding['severity'].lower(), 'white')
        
        console.print(f"Severity: [{severity_color}]{finding['severity']}[/{severity_color}]")
        console.print(f"Location: {finding['injection_point']}")
        
        # Show Payload
        if finding.get('payload_used'):
            console.print(Panel(
                f"[bold magenta]Payload Used:[/bold magenta]\n[code]{finding['payload_used']}[/code]",
                border_style="magenta"
            ))
        
        # Show Request Snapshot
        if finding.get('request_snapshot'):
            console.print("\n[bold red]Request Snapshot:[/bold red]")
            console.print(Panel(
                finding['request_snapshot'][:500] + ("..." if len(finding['request_snapshot']) > 500 else ""),
                border_style="red"
            ))
        
        # Show Response Snippet
        if finding.get('response_snapshot'):
            console.print("\n[bold green]Response Snippet:[/bold green]")
            console.print(Panel(
                finding['response_snapshot'][:500] + ("..." if len(finding['response_snapshot']) > 500 else ""),
                border_style="green"
            ))
        
        # Ask for verification
        choice = Prompt.ask(
            "\nVerify this finding",
            choices=["tp", "fp", "skip"],
            default="skip"
        )
        
        if choice == "tp":
            reason = Prompt.ask("Optional confidence notes", default="Verified manually")
            brain.mark_as_true_positive(finding['finding_hash'])
            console.print("[bold green]✓ Marked as TRUE POSITIVE[/bold green]")
        elif choice == "fp":
            reason = Prompt.ask("Reason for False Positive", default="Not reproducible")
            brain.mark_as_false_positive(finding['finding_hash'], reason)
            console.print("[bold red]✗ Marked as FALSE POSITIVE[/bold red]")
        else:
            console.print("[yellow]⊘ Skipped (remains pending)[/yellow]")
    
    # Show summary
    brain._cursor.execute("""
        SELECT status, COUNT(*) as count 
        FROM findings 
        GROUP BY status
    """)
    stats = brain._cursor.fetchall()
    
    table = Table(title="Current Status Summary")
    table.add_column("Status", style="cyan")
    table.add_column("Count", justify="right", style="green")
    
    for row in stats:
        table.add_row(row['status'], str(row['count']))
    
    console.print(table)
    brain.close()


@app.command("report")
def cmd_report(
    output: str = typer.Option(None, "--output", "-o", help="Output file path"),
    target: str = typer.Option(None, "--target", "-t", help="Filter by target URL"),
    include_pending: bool = typer.Option(False, "--include-pending", help="Include pending findings"),
    include_fp: bool = typer.Option(False, "--include-fp", help="Include false positives"),
    format: str = typer.Option("markdown", "--format", "-f", help="Output format (markdown/json/html)")
):
    """📄 Generate detailed vulnerability reports.
    
    By default, only includes TRUE POSITIVE findings.
    Use --include-pending to add unverified findings.
    Use --include-fp to include false positives.
    
    Shows full details including payloads, request/response evidence.
    """
    from modules.learning_core import BBRAHBrain
    from datetime import datetime
    
    brain = BBRAHBrain()
    
    # Build status filter
    statuses = ['true_positive']
    if include_pending:
        statuses.append('pending')
    if include_fp:
        statuses.append('false_positive')
    
    status_filter = ','.join(f"'{s}'" for s in statuses)
    
    # Fetch findings
    query = f"""
        SELECT f.*, t.url as target_url 
        FROM findings f
        JOIN targets t ON f.target_id = t.id
        WHERE f.status IN ({status_filter})
        ORDER BY 
            CASE f.severity 
                WHEN 'critical' THEN 1 
                WHEN 'high' THEN 2 
                WHEN 'medium' THEN 3 
                WHEN 'low' THEN 4 
                ELSE 5 
            END,
            f.created_at DESC
    """.format("AND t.url LIKE ?" if target else "")
    
    params = (f"%{target}%",) if target else ()
    brain._cursor.execute(query, params)
    findings = brain._cursor.fetchall()
    
    if not findings:
        console.print("[yellow]No findings to report![/yellow]")
        return
    
    # Generate Markdown report
    lines = []
    lines.append("# BBRAH Security Assessment Report")
    lines.append(f"\n**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"\n**Total Findings:** {len(findings)}")
    
    # Summary table
    severity_counts = {}
    for f in findings:
        sev = f['severity']
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    lines.append("\n## Summary\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ['critical', 'high', 'medium', 'low', 'info']:
        if sev in severity_counts:
            lines.append(f"| {sev.upper()} | {severity_counts[sev]} |")
    
    # Detailed findings
    lines.append("\n## Detailed Findings\n")
    
    for i, f in enumerate(findings, 1):
        status_emoji = "✅" if f['status'] == 'true_positive' else ("⚠️" if f['status'] == 'pending' else "❌")
        lines.append(f"### #{i}: {f['vuln_type'].upper()} {status_emoji}")
        lines.append(f"\n**Target:** `{f['target_url']}`")
        lines.append(f"**Severity:** {f['severity'].upper()}")
        lines.append(f"**Status:** {f['status'].replace('_', ' ').title()}")
        lines.append(f"**Location:** `{f['injection_point']}`")
        
        if f.get('payload_used'):
            lines.append(f"\n#### Payload Used\n```\n{f['payload_used']}\n```")
        
        if f.get('request_snapshot'):
            lines.append(f"\n#### Request Snapshot\n```\n{f['request_snapshot'][:1000]}{'...' if len(f.get('request_snapshot', '')) > 1000 else ''}\n```")
        
        if f.get('response_snapshot'):
            lines.append(f"\n#### Response Evidence\n```\n{f['response_snapshot'][:1000]}{'...' if len(f.get('response_snapshot', '')) > 1000 else ''}\n```")
        
        lines.append("\n---\n")
    
    content = "\n".join(lines)
    
    # Output
    if output:
        with open(output, 'w', encoding='utf-8') as f:
            f.write(content)
        console.print(f"[green]✓ Report saved to {output}[/green]")
    else:
        console.print(content)
    
    brain.close()



# ═══════════════════════════════════════════════════════════════
# SQLi + NoSQL Scanner Command
# ═══════════════════════════════════════════════════════════════

@app.command("sqli-scan")
def cmd_sqli_scan(
    url: str = typer.Argument(..., help="Target URL to scan"),
    param: str = typer.Option(..., "--param", "-p", help="Parameter to test"),
    method: str = typer.Option("GET", "--method", "-m", help="HTTP method (GET/POST)"),
    dbms: str = typer.Option("mysql", "--dbms", "-d", help="Database type (mysql/postgresql/mssql/oracle)"),
    sleep_time: float = typer.Option(5.0, "--sleep", "-s", help="Sleep duration in seconds"),
    extract: bool = typer.Option(False, "--extract", "-e", help="Extract data after detection"),
    query: str = typer.Option(None, "--query", "-q", help="SQL query to extract (requires --extract)"),
    length: int = typer.Option(50, "--length", "-l", help="Expected length of extracted data"),
    scan_nosql: bool = typer.Option(True, "--nosql/--no-nosql", help="Also scan for NoSQL injection"),
    headers: Optional[str] = typer.Option(None, "--headers", "-H", help="Custom headers (JSON format)"),
):
    """🔍 Advanced SQLi + NoSQL injection scanner with time-based blind detection."""
    import json as json_lib
    
    console.print(Panel.fit(
        "[bold blue]BBRAH SQLi + NoSQL Injection Scanner[/bold blue]\n"
        f"Target: [cyan]{url}[/cyan]\n"
        f"Parameter: [yellow]{param}[/yellow]",
        border_style="blue"
    ))
    
    custom_headers = None
    if headers:
        try:
            custom_headers = json_lib.loads(headers)
        except json_lib.JSONDecodeError:
            console.print("[red]✗ Invalid JSON in --headers[/red]")
            raise typer.Exit(1)
    
    config = TimeBasedConfig(sleep_seconds=sleep_time)
    scanner = SQLiNoSQLScanner()
    scanner.sqli_detector.config = config
    
    results = {"url": url, "parameter": param, "method": method, "findings": []}
    
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("[cyan]Calibrating baseline...", total=None)
        scanner.sqli_detector.calibrate(url, param, method, custom_headers)
        scanner.nosql_injector.calibrate(url, param, method)
        progress.update(task, description=f"[green]✓ Baseline: {scanner.sqli_detector._baseline_time:.3f}s[/green]")
        
        task = progress.add_task("[cyan]Scanning for SQLi...", total=None)
        sqli_result = scanner.sqli_detector.is_timing_vulnerable(url, param, dbms=dbms, headers=custom_headers)
        progress.update(task, description="[green]✓ SQLi scan complete[/green]")
        
        if sqli_result["vulnerable"]:
            console.print("\n[bold red]⚠️  TIME-BASED SQLi DETECTED![/bold red]")
            console.print(f"   DBMS: {dbms}, Payload: [yellow]{sqli_result['payload_used'][:80]}...[/yellow]")
            console.print(f"   Confidence: {sqli_result['confidence']:.2f}")
            results["findings"].append({"type": "time_based_sqli", "severity": "HIGH", "details": sqli_result})
            
            if extract and query:
                console.print(f"\n[bold blue]Extracting data with query: {query}[/bold blue]")
                expression_template = f"(SELECT ASCII(SUBSTRING(({query}),{{pos}},1)))>{{char_ord}}"
                def progress_cb(pos, char): console.print(f"\r   Extracting: {'?' * (pos-1)}{char}", end="", flush=True)
                extracted = scanner.sqli_detector.bisection_extract(url, param, expression_template, length, dbms, custom_headers, progress_cb)
                console.print(f"\n   [green]✓ Extracted:[/green] {extracted}")
                results["extracted_data"] = extracted
        else:
            console.print("[green]✓ No SQLi vulnerability detected[/green]")
        
        results["sqli"] = sqli_result
        
        if scan_nosql:
            task = progress.add_task("[cyan]Scanning for NoSQL...", total=None)
            nosql_result = scanner.nosql_injector.detect_mongodb_injection(url, param, method, custom_headers)
            progress.update(task, description="[green]✓ NoSQL scan complete[/green]")
            
            if nosql_result["vulnerable"]:
                console.print("\n[bold red]⚠️  NoSQL INJECTION DETECTED![/bold red]")
                console.print(f"   Type: MongoDB, Payload: [yellow]{nosql_result['payload_used'][:80]}...[/yellow]")
                console.print(f"   Confidence: {nosql_result['confidence']:.2f}")
                results["findings"].append({"type": "nosql_injection", "severity": "HIGH", "details": nosql_result})
                
                if any(x in url.lower() for x in ["login", "auth", "signin", "authenticate"]):
                    console.print("\n[bold blue]Testing authentication bypass...[/bold blue]")
                    bypass_result = scanner.nosql_injector.nosql_login_bypass(url, headers=custom_headers)
                    if bypass_result["bypass_successful"]:
                        console.print(f"   [bold green]✓ AUTHENTICATION BYPASS SUCCESSFUL![/bold green]")
                        results["auth_bypass"] = bypass_result
            else:
                console.print("[green]✓ No NoSQL vulnerability detected[/green]")
            
            results["nosql"] = nosql_result
    
    output_file = f"output/sqli_nosql_{url.replace('https://', '').replace('http://', '').replace('/', '_')}.json"
    os.makedirs("output", exist_ok=True)
    with open(output_file, 'w') as f:
        json_lib.dump(results, f, indent=2, default=str)
    console.print(f"\n[green]✓ Results saved to {output_file}[/green]")
    
    if results["findings"]:
        from modules.learning_core import BBRAHBrain
        brain = BBRAHBrain()
        for finding in results["findings"]:
            brain.store_finding(url=url, vuln_type=finding["type"], severity=finding["severity"], injection_point=param, payload_used=finding["details"].get("payload_used", ""), status="pending", request_snapshot=json_lib.dumps({"method": method, "url": url}), response_snapshot=json_lib.dumps(finding["details"]))
        brain.close()
        console.print("[green]✓ Findings stored for review[/green]")


# ═══════════════════════════════════════════════════════════════
# IDOR SCANNER — Multi-User + UUID/Sequential Detection
# ═══════════════════════════════════════════════════════════════

@app.command("idor-scan")
def idor_scan(
    url_template: str = typer.Argument(..., help="URL template with {id} placeholder (e.g., https://api.com/users/{id}/profile)"),
    id_a: str = typer.Option(..., "--id-a", help="User A's resource ID"),
    id_b: str = typer.Option(None, "--id-b", help="User B's resource ID (optional for brute-force mode)"),
    token_a: str = typer.Option(None, "--token-a", help="User A's Bearer token"),
    token_b: str = typer.Option(None, "--token-b", help="User B's Bearer token"),
    cookie_a: str = typer.Option(None, "--cookie-a", help="User A's session cookie (format: key=value)"),
    cookie_b: str = typer.Option(None, "--cookie-b", help="User B's session cookie (format: key=value)"),
    method: str = typer.Option("GET", "--method", "-m", help="HTTP method (GET, POST, PUT, DELETE)"),
    brute: bool = typer.Option(False, "--brute", help="Enable brute-force mode (test sequential IDs)"),
    range_size: int = typer.Option(50, "--range", "-r", help="Range size for brute-force (default: 50)"),
    output_file: str = typer.Option("output/idor_report.md", "--output", "-o", help="Output report file"),
):
    """
    🔍 IDOR Scanner - Detect Insecure Direct Object References
    
    Tests for unauthorized access to other users' resources using multi-session replay.
    
    Examples:
    
      # Basic multi-user test with JWT tokens
      bbrah idor-scan "https://api.com/users/{id}/profile" --id-a 1001 --id-b 1002 --token-a TOKEN_A --token-b TOKEN_B
      
      # Brute-force sequential IDs
      bbrah idor-scan "https://api.com/orders/{id}" --id-a 500 --token-a TOKEN_A --brute --range 100
      
      # Test with cookies
      bbrah idor-scan "https://site.com/account?id={id}" --id-a user1 --id-b user2 --cookie-a "session=ABC" --cookie-b "session=XYZ"
    """
    console.print(Panel.fit("[bold blue]🔍 BBRAH IDOR Scanner[/bold blue]\nMulti-User Object Reference Testing", box=box.DOUBLE))
    
    scanner = MultiUserIDORScanner()
    
    # Configure User A session
    if token_a:
        scanner.set_session_a(auth_token=token_a)
    if cookie_a:
        cookie_dict = {}
        for item in cookie_a.split(";"):
            if "=" in item:
                k, v = item.strip().split("=", 1)
                cookie_dict[k] = v
        scanner.set_session_a(cookies=cookie_dict)
    
    # Configure User B session
    if token_b:
        scanner.set_session_b(auth_token=token_b)
    if cookie_b:
        cookie_dict = {}
        for item in cookie_b.split(";"):
            if "=" in item:
                k, v = item.strip().split("=", 1)
                cookie_dict[k] = v
        scanner.set_session_b(cookies=cookie_dict)
    
    # Classify ID type
    id_type = IDORDetector.classify(id_a)
    console.print(f"[cyan]ID Type Detected:[/cyan] {id_type.value}")
    
    findings = []
    
    if brute:
        # Brute-force mode
        console.print(f"[yellow]Starting brute-force scan (range: {range_size})...[/yellow]")
        findings = scanner.brute_force_endpoint(
            url_template=url_template,
            original_id=id_a,
            http_method=method,
            range_size=range_size
        )
        if findings:
            console.print(f"[bold red]⚠ Found {len(findings)} IDOR vulnerabilities![/bold red]")
        else:
            console.print("[green]✓ No IDOR vulnerabilities detected in range.[/green]")
    else:
        # Multi-user test mode
        if not id_b:
            console.print("[red]Error: --id-b is required for multi-user testing (or use --brute)[/red]")
            raise typer.Exit(code=1)
        
        console.print("[yellow]Testing cross-user access...[/yellow]")
        finding = scanner.scan_endpoint(
            url_template=url_template,
            original_id_a=id_a,
            original_id_b=id_b,
            http_method=method
        )
        if finding:
            findings.append(finding)
            console.print(f"[bold red]⚠ IDOR Vulnerability Detected![/bold red]")
            console.print(f"  User with ID {id_a} accessed resource {id_b}")
        else:
            console.print("[green]✓ No IDOR vulnerability detected.[/green]")
    
    # Generate report
    if findings:
        report = scanner.generate_report()
        os.makedirs(os.path.dirname(output_file) if os.path.dirname(output_file) else ".", exist_ok=True)
        with open(output_file, 'w') as f:
            f.write(report)
        console.print(f"\n[green]✓ Report saved to {output_file}[/green]")
        
        # Store findings in brain
        from modules.learning_core import BBRAHBrain
        brain = BBRAHBrain()
        for finding in findings:
            brain.store_finding(
                url=finding.endpoint,
                vuln_type="IDOR",
                severity=finding.severity,
                injection_point=finding.param_name,
                payload_used=f"Accessed {finding.accessed_id} instead of {finding.original_id}",
                status="confirmed",
                request_snapshot=json_lib.dumps({"template": url_template, "method": method}),
                response_snapshot=json_lib.dumps({"diff": finding.response_diff})
            )
        brain.close()
        console.print("[green]✓ Findings stored in BrainCore[/green]")
    else:
        console.print("[yellow]No findings to report.[/yellow]")


if __name__ == "__main__":
    app()
