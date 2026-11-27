"""
Subdomain enumeration attack module — integrates subdomain_finder.py
into the attack dispatch system.

run(target, config) is called by main.DISPATCH[AttackType.SUBDOMAIN_ENUM].
"""
from __future__ import annotations

from Design.colors_cli import console, escape
from modules.attack_config import AttackConfig
from modules.target import TargetInfo
from modules.attacks.progress import section, found, fail, warn, explain
from modules.subdomain_finder import find_subdomains, save_report


def run(target: TargetInfo, config: AttackConfig) -> None:
    console.print(f"\n[bold primary][ SUBDOMAIN ENUMERATION ][/bold primary]\n")
    explain(
        "Subdomain discovery via:\n"
        "• crt.sh certificate transparency logs\n"
        "• DNS brute-force (200+ common subdomains)\n"
        "• RDAP/WHOIS domain info lookup\n"
        "• Wildcard DNS detection (false-positive filter)"
    )

    domain = target.host

    section("RDAP / WHOIS")
    report = find_subdomains(
        domain,
        use_crtsh=True,
        use_bruteforce=True,
        max_brute=300,
        http_probe=True,
        verbose=False,  # we print ourselves below
    )

    # Print WHOIS
    w = report.whois
    console.print(f"  [dim]Registrar  :[/dim] [text]{escape(w.registrar or 'N/A')}[/text]")
    console.print(f"  [dim]Created    :[/dim] [text]{escape(w.creation_date or 'N/A')}[/text]")
    console.print(f"  [dim]Expires    :[/dim] [text]{escape(w.expiration_date or 'N/A')}[/text]")
    console.print(f"  [dim]Owner      :[/dim] [text]{escape(w.owner or 'N/A')}[/text]")
    if w.name_servers:
        console.print(f"  [dim]Nameservers:[/dim] [text]{', '.join(w.name_servers[:4])}[/text]")

    section("DISCOVERED SUBDOMAINS")
    alive = [s for s in report.subdomains if not s.is_wildcard]
    wildcards = [s for s in report.subdomains if s.is_wildcard]

    if not alive and not wildcards:
        fail("No subdomains discovered", f"domain={domain}")
    else:
        # Rich table
        from rich.table import Table
        tbl = Table(show_header=True, header_style="bold red", border_style="dim")
        tbl.add_column("Subdomain", style="cyan", min_width=38)
        tbl.add_column("IP", style="yellow", min_width=16)
        tbl.add_column("HTTP", justify="center", min_width=5)
        tbl.add_column("Source", style="dim")

        for s in sorted(alive, key=lambda x: x.subdomain):
            http = str(s.http_status) if s.http_status else "–"
            http_color = (
                "[green]" if str(s.http_status).startswith("2") else
                "[yellow]" if str(s.http_status).startswith("3") else
                "[red]" if str(s.http_status).startswith(("4", "5")) else ""
            )
            tbl.add_row(s.subdomain, s.ip, f"{http_color}{http}", s.source)

        console.print(tbl)

        if wildcards:
            console.print(
                f"\n  [dim]⚠ {len(wildcards)} wildcard-DNS results filtered out[/dim]"
            )

        found(
            f"{len(alive)} subdomain(s) discovered",
            f"domain={domain} alive={len(alive)}",
        )

    # Save
    json_path, txt_path = save_report(report)
    console.print(f"\n  [muted]Saved:[/muted] [text]{txt_path}[/text]")
    console.print(f"  [muted]JSON :[/muted] [text]{json_path}[/text]")

    # Report
    try:
        from modules.reporter import save_attack_report
        save_attack_report(
            host=domain,
            attack_name="subdomain_enum",
            target_info=f"DNS/HTTP {domain}",
            findings=[
                f"Found: {s.subdomain} ({s.ip}) HTTP={s.http_status}"
                for s in alive
            ],
            requests_made=len(report.subdomains) * 2 + 3,
        )
    except Exception:
        pass
