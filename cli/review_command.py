"""
BBRAH Interactive Review Command
=================================
Allows manual verification of findings before report generation.
Shows detailed evidence including payloads, requests, and responses.
"""

import click
import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from modules.learning_core import BrainCore

console = Console()

@click.command()
@click.option('--target', '-t', help='Filter by target URL')
@click.option('--limit', '-l', default=20, help='Number of findings to review')
def review(target: str, limit: int):
    """
    Interactively review and verify findings.
    
    Shows detailed evidence for each finding including:
    - Exact payload used
    - Request/Response snapshots
    - Injection point details
    
    You can mark findings as TRUE_POSITIVE or FALSE_POSITIVE.
    """
    brain = BrainCore()
    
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
        console.print(f"Severity: [{get_severity_color(finding['severity'])}]{finding['severity']}[/{get_severity_color(finding['severity'])}]")
        console.print(f"Location: {finding['injection_point']}")
        
        # Show Payload
        if finding['payload_used']:
            console.print(Panel(
                f"[bold magenta]Payload Used:[/bold magenta]\n[code]{finding['payload_used']}[/code]",
                border_style="magenta"
            ))
        
        # Show Request Snapshot
        if finding['request_snapshot']:
            console.print("\n[bold red]Request Snapshot:[/bold red]")
            console.print(Panel(
                finding['request_snapshot'][:500] + ("..." if len(finding['request_snapshot']) > 500 else ""),
                border_style="red"
            ))
        
        # Show Response Snippet
        if finding['response_snapshot']:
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

def get_severity_color(severity: str) -> str:
    colors = {
        'critical': 'bold red',
        'high': 'red',
        'medium': 'yellow',
        'low': 'blue',
        'info': 'green'
    }
    return colors.get(severity.lower(), 'white')

if __name__ == '__main__':
    review()
