"""
Subdomain finder — certificate transparency + DNS brute-force + WHOIS/RDAP.
Integrated before port scan when target is a domain name.
"""
from __future__ import annotations

import json
import re
import socket
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Optional

from modules.downloads import save_text, host_dir, ensure_dir


# ─────────────────────────── data models ─────────────────────────────────────

@dataclass
class WhoisInfo:
    registrar: str = ""
    creation_date: str = ""
    expiration_date: str = ""
    owner: str = ""
    name_servers: list[str] = field(default_factory=list)
    raw: str = ""


@dataclass
class SubdomainResult:
    subdomain: str
    ip: str = ""
    status: str = "unknown"   # "alive", "dead", "cname"
    cname: str = ""
    http_status: int = 0
    is_wildcard: bool = False
    source: str = ""          # "crtsh", "bruteforce", "wordlist"


@dataclass
class DomainReport:
    domain: str
    whois: WhoisInfo = field(default_factory=WhoisInfo)
    subdomains: list[SubdomainResult] = field(default_factory=list)
    scan_time: str = ""


# ─────────────────────────── common wordlist ──────────────────────────────────

_COMMON_SUBDOMAINS = [
    "www", "mail", "smtp", "pop", "imap", "ftp", "ssh", "vpn", "ns", "ns1", "ns2",
    "mx", "mx1", "mx2", "admin", "portal", "api", "api2", "api3", "rest", "graphql",
    "app", "app2", "mobile", "m", "cdn", "static", "assets", "img", "images", "media",
    "files", "download", "uploads", "blog", "news", "forum", "community", "wiki",
    "docs", "help", "support", "kb", "status", "monitor", "metrics", "grafana",
    "dashboard", "panel", "control", "cpanel", "whm", "plesk", "webmail", "roundcube",
    "squirrelmail", "git", "gitlab", "github", "bitbucket", "svn", "ci", "jenkins",
    "travis", "build", "deploy", "staging", "stage", "stg", "qa", "test", "testing",
    "uat", "dev", "development", "preview", "sandbox", "demo", "beta", "alpha",
    "prod", "production", "live", "www2", "www3", "old", "legacy", "backup", "bak",
    "db", "database", "mysql", "postgres", "redis", "mongo", "elastic", "search",
    "ldap", "ad", "auth", "sso", "login", "oauth", "token", "idp", "saml",
    "shop", "store", "cart", "checkout", "pay", "payment", "billing", "invoice",
    "hr", "intranet", "internal", "corp", "office", "remote", "vpn2", "gateway",
    "proxy", "waf", "firewall", "lb", "haproxy", "nginx", "apache",
    "cloud", "aws", "azure", "gcp", "k8s", "kubernetes", "docker", "registry",
    "hub", "nexus", "artifactory", "jira", "confluence", "servicenow",
    "crm", "erp", "sales", "marketing", "analytics", "reports", "data",
    "smtp2", "mail2", "mx3", "bounce", "noreply", "no-reply", "mailer",
    "socket", "ws", "wss", "websocket", "stream", "events", "pubsub",
    "health", "ping", "alive", "readiness", "liveness",
]


# ─────────────────────────── crt.sh lookup ───────────────────────────────────

def _crtsh_lookup(domain: str, timeout: int = 10) -> list[str]:
    """Query crt.sh certificate transparency logs for subdomains."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (security-research; authorized)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        names: set[str] = set()
        for entry in data:
            for field_name in ("name_value", "common_name"):
                raw = entry.get(field_name, "")
                for line in raw.split("\n"):
                    line = line.strip().lower().lstrip("*.")
                    if line.endswith(f".{domain}") or line == domain:
                        names.add(line)
        return sorted(names)
    except Exception:
        return []


# ─────────────────────────── wildcard detection ──────────────────────────────

def _has_wildcard(domain: str) -> bool:
    """Check if domain has a wildcard DNS record."""
    try:
        random_sub = f"wxploit-{int(time.time())}-rand.{domain}"
        socket.gethostbyname(random_sub)
        return True
    except socket.gaierror:
        return False


# ─────────────────────────── DNS resolver ────────────────────────────────────

def _resolve(host: str, timeout: float = 2.0) -> Optional[str]:
    """Resolve hostname to IP; return None if unresolvable."""
    orig = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None
    finally:
        socket.setdefaulttimeout(orig)


def _http_probe(host: str, timeout: float = 4.0) -> int:
    """Quick HTTP HEAD probe; return status code or 0."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            req = urllib.request.Request(
                url,
                method="HEAD",
                headers={"User-Agent": "Mozilla/5.0 (security-research; authorized)"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            continue
    return 0


# ─────────────────────────── WHOIS / RDAP ────────────────────────────────────

def _rdap_lookup(domain: str, timeout: int = 8) -> WhoisInfo:
    """Query RDAP for domain registration info."""
    info = WhoisInfo()
    try:
        url = f"https://rdap.org/domain/{domain}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json",
                     "User-Agent": "Mozilla/5.0 (security-research; authorized)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))

        # Registrar
        for entity in data.get("entities", []):
            roles = entity.get("roles", [])
            vcard = entity.get("vcardArray", [])
            name = ""
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if item[0] == "fn":
                        name = item[3]
            if "registrar" in roles:
                info.registrar = name
            if "registrant" in roles:
                info.owner = name

        # Dates
        for ev in data.get("events", []):
            action = ev.get("eventAction", "")
            date   = ev.get("eventDate", "")[:10]
            if action == "registration":
                info.creation_date = date
            elif action == "expiration":
                info.expiration_date = date

        # Name servers
        for ns in data.get("nameservers", []):
            info.name_servers.append(ns.get("ldhName", ""))

        info.raw = json.dumps(data, indent=2)[:2000]
    except Exception:
        pass
    return info


# ─────────────────────────── main scanner ────────────────────────────────────

def find_subdomains(
    domain: str,
    *,
    use_crtsh: bool = True,
    use_bruteforce: bool = True,
    max_brute: int = 300,
    http_probe: bool = True,
    verbose: bool = True,
) -> DomainReport:
    """
    Enumerate subdomains for *domain*.

    Returns DomainReport with WHOIS info and all discovered subdomains.
    """
    domain = domain.lower().strip().lstrip("*.")

    report = DomainReport(
        domain=domain,
        scan_time=time.strftime("%Y-%m-%d %H:%M:%S"),
    )

    if verbose:
        print(f"\n[SUBDOMAIN FINDER] Target: {domain}")

    # ── WHOIS / RDAP ─────────────────────────────────────────────────────────
    if verbose:
        print("  → RDAP/WHOIS lookup…", end=" ", flush=True)
    report.whois = _rdap_lookup(domain)
    if verbose:
        reg = report.whois.registrar or "unknown"
        print(f"registrar={reg}, created={report.whois.creation_date or '?'}")

    # ── Wildcard check ───────────────────────────────────────────────────────
    is_wildcard = _has_wildcard(domain)
    if verbose and is_wildcard:
        print("  ⚠ Wildcard DNS detected — false-positive filter enabled")

    seen: set[str] = set()
    subs: list[SubdomainResult] = []

    def _add(sub: str, source: str) -> None:
        """Resolve, probe, and record a subdomain."""
        if sub in seen:
            return
        seen.add(sub)
        ip = _resolve(sub)
        if ip is None:
            return
        result = SubdomainResult(subdomain=sub, ip=ip, source=source)
        if is_wildcard:
            # Compare against wildcard IP
            wc_ip = _resolve(f"wxploit-wc-check.{domain}")
            if wc_ip and wc_ip == ip:
                result.is_wildcard = True
        if http_probe and not result.is_wildcard:
            result.http_status = _http_probe(sub)
            result.status = "alive" if result.http_status > 0 else "dns_only"
        elif ip:
            result.status = "alive"
        subs.append(result)
        if verbose:
            wc_tag = " [wildcard]" if result.is_wildcard else ""
            print(f"  [+] {sub:<40} {ip:<16} HTTP={result.http_status or '-'}{wc_tag}")

    # ── crt.sh ───────────────────────────────────────────────────────────────
    if use_crtsh:
        if verbose:
            print("  → crt.sh certificate transparency query…", end=" ", flush=True)
        ct_subs = _crtsh_lookup(domain)
        if verbose:
            print(f"{len(ct_subs)} entries found")
        for s in ct_subs:
            _add(s, "crtsh")

    # ── DNS brute-force ──────────────────────────────────────────────────────
    if use_bruteforce:
        wordlist = _COMMON_SUBDOMAINS[:max_brute]
        if verbose:
            print(f"  → DNS brute-force ({len(wordlist)} words)…")
        for word in wordlist:
            sub = f"{word}.{domain}"
            if sub not in seen:
                _add(sub, "bruteforce")

    report.subdomains = subs
    return report


# ─────────────────────────── save helpers ────────────────────────────────────

def save_report(report: DomainReport) -> tuple[str, str]:
    """
    Save subdomain report as JSON + TXT.
    Returns (json_path, txt_path).
    """
    base = ensure_dir(f"{host_dir(report.domain)}/subdomains")

    # JSON
    data = {
        "domain": report.domain,
        "scan_time": report.scan_time,
        "whois": {
            "registrar": report.whois.registrar,
            "creation_date": report.whois.creation_date,
            "expiration_date": report.whois.expiration_date,
            "owner": report.whois.owner,
            "name_servers": report.whois.name_servers,
        },
        "subdomains": [
            {
                "subdomain": s.subdomain,
                "ip": s.ip,
                "status": s.status,
                "http_status": s.http_status,
                "source": s.source,
                "wildcard": s.is_wildcard,
            }
            for s in report.subdomains
        ],
        "total": len(report.subdomains),
        "alive": len([s for s in report.subdomains if not s.is_wildcard and s.status != "dead"]),
    }
    import os
    json_path = os.path.join(base, "subdomains.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

    # TXT
    lines = [
        f"WEB-XPLOIT Subdomain Report",
        f"Domain : {report.domain}",
        f"Scanned: {report.scan_time}",
        f"",
        f"WHOIS",
        f"  Registrar  : {report.whois.registrar or 'N/A'}",
        f"  Created    : {report.whois.creation_date or 'N/A'}",
        f"  Expires    : {report.whois.expiration_date or 'N/A'}",
        f"  Owner      : {report.whois.owner or 'N/A'}",
        f"  Nameservers: {', '.join(report.whois.name_servers) or 'N/A'}",
        f"",
        f"{'─'*60}",
        f"{'SUBDOMAIN':<42} {'IP':<18} HTTP  SOURCE",
        f"{'─'*60}",
    ]
    for s in report.subdomains:
        wc = " *" if s.is_wildcard else ""
        lines.append(
            f"{s.subdomain:<42} {s.ip:<18} {str(s.http_status) or '-':<5} {s.source}{wc}"
        )
    lines += [
        f"{'─'*60}",
        f"Total: {len(report.subdomains)}  Alive: {sum(1 for s in report.subdomains if not s.is_wildcard)}",
    ]
    txt_path = os.path.join(base, "subdomains.txt")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    return json_path, txt_path
