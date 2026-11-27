"""
Source-Code File Intelligence
==============================
Parses any extracted / downloaded file (HTML, PHP, JS, CSS, config) for
direct-reference links and uses them to discover additional assets.

Pipeline
--------
1. parse_references(content, base_url)
   - absolute URLs: https?://...
   - src=, href=, action=, data-src=, data-href=, data-url=, cust-url=
   - PHP include/require/include_once/require_once (including ABSPATH/__DIR__ concats)
   - WordPress wp-content / wp-includes / wp-admin patterns
   - Inline JS redirects & requests (location.href, fetch, axios, XHR, $.get/post/ajax)
   - CSS @import / url(...) and sourceMappingURL comments
   - HTML comments: <!-- ... -->

2. generate_variants(urls) + generate_local_guesses(refs)
   - Version-number siblings  (v05 -> v01..v08)
   - Minified / unminified    (foo.min.js <-> foo.js, foo.debug.js)
   - Source maps              (foo.min.js -> foo.min.js.map, style.min.css -> style.min.css.map)
   - Config / backup siblings (.bak, .old, ~, .orig, .save, -sample.php)
   - CDN path extraction      (strip CDN host -> test path & parent dirs on target host)
   - Dir sibling probes       (config.js, config.json, settings.js, .env, manifest.json)

3. download_references(urls, target, config, ...)
   - Fetch each reachable URL; save hits under downloads/<host>/extracted/file_intel/
   - Collect downloaded files for bounded recursive intelligence (depth <= 2)

4. probe_relative_paths(paths, target, config, ...)
   - Probe relative / PHP-include / WP / CDN-derived local paths + parent dirs on target

5. smart_dir_bruteforce(wordlist, target, config, ...)
   - Build a smart wordlist from every unique path segment discovered
   - Probe against target root, /wp-content/, /api/, and discovered top prefixes

6. run_on_file(file_path, target, config) -> list[FindingResult]
   - Standalone entry-point called by post_exploit & web GUI

7. run(target, config) -> list[FindingResult]
   - Standard attack entry-point (menu / full_auto compatible)
"""
from __future__ import annotations

import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Generator

from Design.colors_cli import console
from modules.attack_config import AttackConfig
from modules.attacks.progress import (
    found as _found,
    fail as _fail,
    warn as _warn,
    section as _section,
    req_log as _req_log,
)
from modules.attacks.web_exploits import _req
from modules.downloads import ensure_dir, host_dir, safe_name
from modules.finding import (
    FindingResult,
    VerificationStatus,
    Severity,
    make_finding,
)
from modules.target import TargetInfo

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_DOWNLOAD_URLS   = 150   # max remote URLs fetched per file
MAX_DIR_PROBES      = 200   # max brute-force probes per run
MAX_VARIANTS        = 40    # max input URLs expanded into variants
MAX_FILES_PER_RUN   = 20    # max saved files analysed in a single run()
RECURSIVE_DEPTH_CAP = 2     # max recursion depth for downloaded files

_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3",
    ".pdf", ".zip", ".tar", ".gz",
}

_SOURCE_EXTENSIONS = {
    ".html", ".htm", ".php", ".js", ".mjs", ".css", ".json",
    ".xml", ".yaml", ".yml", ".txt", ".conf", ".cfg", ".ini", ".env",
}

_BACKUP_SUFFIXES = (".bak", ".old", ".orig", ".save", ".txt", "~")

_CDN_SIBLING_FILES = (
    "config.js", "config.json", ".env", "settings.js",
    "api.js", "init.js", "bundle.js", "vendor.js", "manifest.json",
)

_SENSITIVE_PROBE_EXTENSIONS = (
    ".php", ".conf", ".cfg", ".ini", ".env", ".json", ".yml", ".yaml", ".xml", ".config",
)

# ---------------------------------------------------------------------------
# Regex patterns for reference extraction
# ---------------------------------------------------------------------------

_RE_ABSOLUTE = re.compile(r'https?://[^\s\'"<>()\[\]{}\\]+', re.IGNORECASE)
_RE_ATTR_URL = re.compile(
    r'''(?:src|href|action|data-src|data-href|data-url|cust-url)\s*=\s*['"]([^'"#\s]+)['"]''',
    re.IGNORECASE,
)
_RE_LOCATION = re.compile(
    r'''(?:window\.)?location(?:\.href)?\s*(?:=|\.replace\s*\(\s*|\.assign\s*\(\s*)\s*['"]([^'"#\s]+)['"]''',
    re.IGNORECASE,
)
_RE_PHP_INC = re.compile(
    r'''(?:include|require)(?:_once)?\s*\(?\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*|dirname\s*\([^)]*\)\s*\.\s*)*['"]([^'"]+)['"]\s*\)?''',
    re.IGNORECASE,
)
_RE_JS_FETCH = re.compile(
    r'''(?:fetch|axios\.(?:get|post)|\.open\s*\(\s*['"][A-Z]+['"]\s*,|\$\.(?:get|post|ajax))\s*\(\s*['"]([^'"#\s]+)['"]''',
    re.IGNORECASE,
)
_RE_CSS_URL = re.compile(r'''(?:url\(|@import\s+)['"]?([^'"()\s]+)['"]?''', re.IGNORECASE)
_RE_SOURCEMAP = re.compile(r'''[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)''', re.IGNORECASE)
_RE_COMMENT = re.compile(r'<!--(.*?)-->', re.DOTALL)
_RE_VERSION = re.compile(r'([vV])(\d+)(?=/|$)')
_RE_WP_PATH = re.compile(r'/(wp-content|wp-includes|wp-admin)(/[^\s\'"?#]*)?', re.IGNORECASE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_valid_url(url: str) -> bool:
    if len(url) < 8 or len(url) > 300:
        return False
    try:
        p = urllib.parse.urlparse(url)
        return p.scheme.lower() in ("http", "https") and bool(p.netloc)
    except Exception:
        return False


def _dedup(lst: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in lst:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _target_scheme(config: AttackConfig) -> str:
    return "https" if config.http_use_tls else "http"


def _strip_query_if_relative(val: str) -> str:
    return val.split("#")[0].strip()


def _clean_path_no_query(path: str) -> str:
    return path.split("?")[0].split("#")[0].strip()


def _save_extracted_body(extract_dir: str, url_or_path: str, body: bytes, fallback_ext: str = "") -> str:
    """Save downloaded content under *extract_dir* preserving extension when present."""
    clean = _clean_path_no_query(url_or_path)
    base, ext = os.path.splitext(clean)
    ext = ext if ext and len(ext) <= 10 and "/" not in ext else fallback_ext
    stem = safe_name(base.replace("/", "_").lstrip("_")) or "file"
    if ext and not stem.endswith(ext):
        fname = f"{stem[:180]}{ext}"
    else:
        fname = stem[:190]
    fpath = os.path.join(extract_dir, fname)
    try:
        with open(fpath, "wb") as fh:
            fh.write(body)
        return fpath
    except OSError:
        return ""


def _build_local_variants(path: str) -> list[str]:
    """Generate backup / source-map / parent-dir variants for a local path."""
    variants: list[str] = []
    clean = _clean_path_no_query(path)
    if not clean or clean == "/":
        return variants
    norm = clean if clean.startswith("/") else "/" + clean
    variants.append(norm)

    lower = norm.lower()
    if lower.endswith((".js", ".css")):
        variants.append(norm + ".map")

    if any(lower.endswith(ext) for ext in _SENSITIVE_PROBE_EXTENSIONS) or "config" in lower:
        for suf in _BACKUP_SUFFIXES:
            variants.append(norm + suf)
        if lower.endswith(".php"):
            variants.append(norm[:-4] + "-sample.php")
            variants.append(os.path.dirname(norm).rstrip("/") + "/." + os.path.basename(norm) + ".swp")

    # Intermediate parent directories (e.g. /jcms/international-services/ -> /jcms/)
    parts = [p for p in norm.strip("/").split("/") if p]
    for depth in range(1, len(parts)):
        variants.append("/" + "/".join(parts[:depth]) + "/")

    return variants


# ---------------------------------------------------------------------------
# 1. Reference Parsing
# ---------------------------------------------------------------------------

def _classify_ref(val: str, base_url: str, absolute: list[str], relative: list[str]) -> None:
    """Route a raw URL/path token into absolute or relative buckets."""
    cleaned = _strip_query_if_relative(val)
    if not cleaned or cleaned.startswith(("data:", "javascript:", "mailto:", "tel:")):
        return
    if cleaned.lower().startswith(("http://", "https://")):
        if _is_valid_url(cleaned):
            absolute.append(cleaned)
    elif cleaned.startswith("//") and len(cleaned) > 3:
        scheme = "https:" if base_url.startswith("https") else "http:"
        candidate = scheme + cleaned
        if _is_valid_url(candidate):
            absolute.append(candidate)
    elif cleaned.startswith(("/", "./", "../")):
        relative.append(_clean_path_no_query(cleaned))


def parse_references(content: str, base_url: str = "") -> dict[str, list[str]]:
    """
    Extract all URL/path references from file content.

    Returns dict with keys:
      absolute  — full http(s):// URLs
      relative  — relative paths (/foo/bar.js)
      php_inc   — PHP include/require paths
      wp_paths  — WordPress special paths
    """
    absolute: list[str] = []
    relative: list[str] = []
    php_inc: list[str] = []
    wp_paths: list[str] = []

    for m in _RE_ABSOLUTE.finditer(content):
        url = m.group(0).rstrip(".,;'\")")
        if _is_valid_url(url):
            absolute.append(url)

    for pattern in (_RE_ATTR_URL, _RE_LOCATION, _RE_JS_FETCH, _RE_CSS_URL):
        for m in pattern.finditer(content):
            _classify_ref(m.group(1), base_url, absolute, relative)

    for m in _RE_SOURCEMAP.finditer(content):
        smap = m.group(1).strip()
        if smap.startswith(("http://", "https://", "/")):
            _classify_ref(smap, base_url, absolute, relative)
        elif smap:
            relative.append("/" + smap.lstrip("/"))

    for m in _RE_PHP_INC.finditer(content):
        inc_path = m.group(1).strip()
        if inc_path:
            php_inc.append(inc_path)

    for m in _RE_WP_PATH.finditer(content):
        wp = m.group(0)
        if wp:
            wp_paths.append(wp)

    for m in _RE_COMMENT.finditer(content):
        inner = m.group(1)
        for abs_m in _RE_ABSOLUTE.finditer(inner):
            url = abs_m.group(0).rstrip(".,;'\")")
            if _is_valid_url(url):
                absolute.append(url)
        for attr_m in _RE_ATTR_URL.finditer(inner):
            _classify_ref(attr_m.group(1), base_url, absolute, relative)

    return {
        "absolute": _dedup(absolute),
        "relative": _dedup(relative),
        "php_inc": _dedup(php_inc),
        "wp_paths": _dedup(wp_paths),
    }


# ---------------------------------------------------------------------------
# 2. Variant generation
# ---------------------------------------------------------------------------

def _rebuild_url(parsed: urllib.parse.ParseResult, new_path: str) -> str:
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))


def generate_variants(urls: list[str]) -> list[str]:
    """
    For each URL, generate plausible siblings:
    - Version-number siblings (v05 -> v02..v08, preserving zero-padding)
    - Source maps             (style.min.css -> style.min.css.map)
    - Minified / unminified   (foo.min.js <-> foo.js, foo.debug.js)
    - Sibling config files in same directory
    """
    variants: list[str] = []

    for url in urls[:MAX_VARIANTS]:
        p = urllib.parse.urlparse(url)
        path = p.path or "/"

        vm = _RE_VERSION.search(path)
        if vm:
            prefix_ch = vm.group(1)
            raw_digits = vm.group(2)
            vnum = int(raw_digits)
            width = len(raw_digits)
            for v in range(max(1, vnum - 3), vnum + 4):
                ver_tok = f"{prefix_ch}{v:0{width}d}/"
                new_path = _RE_VERSION.sub(ver_tok, path, count=1).rstrip("/")
                variants.append(_rebuild_url(p, new_path))

        if path.endswith((".js", ".css")):
            variants.append(_rebuild_url(p, path + ".map"))

        if ".min." in path:
            variants.append(_rebuild_url(p, path.replace(".min.", ".")))
            variants.append(_rebuild_url(p, path.replace(".min.", ".debug.")))
        elif path.endswith(".js"):
            variants.append(_rebuild_url(p, path[:-3] + ".min.js"))
        elif path.endswith(".css"):
            variants.append(_rebuild_url(p, path[:-4] + ".min.css"))

        dir_part = path.rsplit("/", 1)[0] + "/"
        for fname in _CDN_SIBLING_FILES:
            variants.append(_rebuild_url(p, dir_part + fname))

    return _dedup(variants)[:MAX_VARIANTS * 4]


def collect_local_probe_paths(refs: dict[str, list[str]], source_file_path: str = "") -> list[str]:
    """
    Combine relative paths, PHP includes, WP paths, CDN URL paths, and
    backup/source-map/parent-dir guesses into a deduplicated probe list for the target host.
    """
    candidates: list[str] = []

    for p in refs["relative"] + refs["wp_paths"]:
        candidates.extend(_build_local_variants(p))

    for inc in refs["php_inc"]:
        clean = inc.lstrip("./")
        candidates.extend(_build_local_variants("/" + clean))

    # Strip CDN/remote hosts to test whether identical asset/API paths exist locally
    for url in refs["absolute"]:
        try:
            parsed_path = urllib.parse.urlparse(url).path
            if parsed_path and parsed_path != "/":
                candidates.extend(_build_local_variants(parsed_path))
        except Exception:
            pass

    # If the source file name looks like a web filename (e.g., wp-config.php), probe its backup siblings
    if source_file_path:
        bname = os.path.basename(source_file_path)
        if "." in bname and not bname.startswith("tmp"):
            candidates.extend(_build_local_variants("/" + bname))

    return _dedup(candidates)[:MAX_DIR_PROBES]


# ---------------------------------------------------------------------------
# 3. Path-segment wordlist (for dir brute-force)
# ---------------------------------------------------------------------------

def build_path_wordlist(refs: dict[str, list[str]]) -> list[str]:
    """
    Extract unique path segments from all discovered references.
    Used as a smart wordlist for directory brute-force.
    """
    segments: set[str] = set()

    all_paths = list(refs["relative"]) + list(refs["wp_paths"]) + list(refs["php_inc"])
    for url in refs["absolute"]:
        try:
            all_paths.append(urllib.parse.urlparse(url).path)
        except Exception:
            pass

    for path in all_paths:
        parts = [p for p in path.split("/") if p and "." not in p]
        segments.update(parts)
        clean = _clean_path_no_query(path).strip("/")
        if clean:
            segments.add(clean)

    segments.update({
        "admin", "api", "backup", "config", "data", "db", "debug",
        "export", "files", "includes", "install", "js", "css", "img",
        "log", "logs", "old", "phpinfo.php", "setup", "static", "test",
        "tmp", "upload", "uploads", "vendor", "wp-login.php",
    })

    return sorted(segments)[:MAX_DIR_PROBES]


# ---------------------------------------------------------------------------
# 4. Download discovered remote URLs
# ---------------------------------------------------------------------------

def _fetch_external_url(url: str) -> bytes | None:
    """Passive HTTPS/HTTP GET for cross-origin assets with standard TLS verification."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.read(512_000)
    except Exception:
        return None


def _build_file_finding(
    vuln_name: str,
    endpoint: str,
    technique: str,
    severity: Severity,
    confidence: float,
    status_enum: VerificationStatus,
    description: str,
    payload: str,
    content_str: str,
    http_status: int,
    body_len: int,
    remediation: str,
    saved_path: str = "",
    sensitivity: str = "",
) -> FindingResult:
    finding = make_finding(
        vuln_name=vuln_name,
        endpoint=endpoint,
        technique=technique,
        severity=severity,
        remediation=remediation,
    )
    finding.set_confidence(confidence)
    finding.verification_status = status_enum
    finding.add_evidence(
        technique=technique,
        description=description,
        payload=payload,
        response_snippet=content_str[:200],
        response_status=http_status,
        response_size=body_len,
    )
    if saved_path:
        finding.extras["saved_path"] = saved_path
    if sensitivity:
        finding.extras["sensitivity"] = sensitivity
    return finding


def download_references(
    urls: list[str],
    target: TargetInfo,
    config: AttackConfig,
    extract_dir: str,
    request_count: list[int],
    downloaded_files: list[str] | None = None,
) -> list[FindingResult]:
    """
    Download each URL. Target-host URLs use _req(); external CDN URLs use urllib.
    Saves non-empty text assets under *extract_dir* and returns findings.
    """
    findings: list[FindingResult] = []
    for url in urls[:MAX_DOWNLOAD_URLS]:
        try:
            parsed = urllib.parse.urlparse(url)
            ext = os.path.splitext(parsed.path)[1].lower()
            if ext in _SKIP_EXTENSIONS:
                continue

            is_same_host = parsed.netloc.lower() in (
                target.host.lower(),
                f"{target.host.lower()}:{target.port}",
            )
            if is_same_host:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                resp = _req(
                    target.host, target.port, config.http_use_tls,
                    path, follow_redirects=True,
                )
                request_count[0] += 1
                if not resp or resp.get("status") != 200:
                    continue
                body: bytes = resp.get("body") or b""
            else:
                fetched = _fetch_external_url(url)
                request_count[0] += 1
                if not fetched:
                    continue
                body = fetched

            if not body.strip():
                continue

            fpath = _save_extracted_body(extract_dir, parsed.path, body)
            if not fpath:
                continue
            if downloaded_files is not None and (ext in _SOURCE_EXTENSIONS or not ext):
                downloaded_files.append(fpath)

            _req_log("GET", parsed.path[:60], 200, len(body), "file_intel")

            content_str = body.decode("utf-8", "replace")
            sensitivity = _assess_sensitivity(parsed.path, content_str)
            if sensitivity:
                f = _build_file_finding(
                    vuln_name=f"Sensitive File: {os.path.basename(parsed.path) or parsed.path}",
                    endpoint=url,
                    technique="direct_reference_download",
                    severity=Severity.HIGH,
                    confidence=0.75,
                    status_enum=VerificationStatus.VERIFIED,
                    description=f"File referenced in source code and directly accessible: {sensitivity}",
                    payload=url,
                    content_str=content_str,
                    http_status=200,
                    body_len=len(body),
                    remediation="Restrict access to this file via web server configuration.",
                    saved_path=fpath,
                    sensitivity=sensitivity,
                )
                findings.append(f)
                _found("Sensitive file", f"{parsed.path} ({len(body)}b)")

            time.sleep(0.03)
        except Exception:
            continue

    return findings


def _assess_sensitivity(path: str, content: str) -> str:
    """Return a sensitivity label if the file is interesting, else empty string."""
    lower = path.lower()
    if any(lower.endswith(e) for e in (
        ".env", ".conf", ".cfg", ".ini", "config.php",
        "wp-config.php", "database.yml", "settings.py",
    )):
        return "configuration_file"

    if any(lower.endswith(e) for e in (".bak", ".old", ".orig", ".save", ".swp", "~")):
        return "backup_file"

    if lower.endswith(".map") and ("\"mappings\"" in content or "\"sources\"" in content):
        return "source_map_leak"

    cred_patterns = (
        r"(?:DB_PASSWORD|db_pass|database_password|mysql_password)\s*[=:]\s*\S+",
        r"(?:SECRET_KEY|APP_KEY|API_KEY)\s*[=:]\s*\S+",
        r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    )
    for pat in cred_patterns:
        if re.search(pat, content, re.IGNORECASE):
            return "credentials_or_secrets"

    if re.search(r"CREATE TABLE|INSERT INTO|DROP TABLE", content, re.IGNORECASE):
        return "sql_dump"

    if lower.endswith(".php") and re.search(r"\$(?:db|database|mysql|pass|user)", content, re.IGNORECASE):
        return "php_database_code"

    if lower.endswith(".js") and re.search(r'''(?:apiKey|api_key|secret|token)\s*[:=]\s*['"][^'"]{16,}['"]''', content):
        return "javascript_secrets"

    if re.search(r"<title>\s*Index of\s*/", content, re.IGNORECASE):
        return "directory_listing"

    return ""


# ---------------------------------------------------------------------------
# 5. Same-host relative path probing
# ---------------------------------------------------------------------------

def probe_relative_paths(
    paths: list[str],
    target: TargetInfo,
    config: AttackConfig,
    extract_dir: str,
    request_count: list[int],
    downloaded_files: list[str] | None = None,
) -> list[FindingResult]:
    """Probe relative, PHP-include, and CDN-mirror paths on the target host."""
    findings: list[FindingResult] = []
    scheme = _target_scheme(config)
    seen: set[str] = set()

    for path in paths[:MAX_DIR_PROBES]:
        clean = _clean_path_no_query(path)
        if not clean:
            continue
        if not clean.startswith("/"):
            clean = "/" + clean
        if clean in seen:
            continue
        seen.add(clean)

        ext = os.path.splitext(clean)[1].lower()
        if ext in _SKIP_EXTENSIONS:
            continue

        resp = _req(
            target.host, target.port, config.http_use_tls,
            clean, follow_redirects=True,
        )
        request_count[0] += 1
        if not resp:
            continue
        status = resp.get("status", 0)
        body = resp.get("body") or b""
        if status == 200 and body.strip():
            _req_log("GET", clean[:60], status, len(body), "rel_probe")
            fpath = _save_extracted_body(extract_dir, clean, body, fallback_ext=".html")
            if fpath and downloaded_files is not None and (ext in _SOURCE_EXTENSIONS or not ext):
                downloaded_files.append(fpath)

            content_str = body.decode("utf-8", "replace")
            sensitivity = _assess_sensitivity(clean, content_str)
            if sensitivity:
                f = _build_file_finding(
                    vuln_name=f"Accessible Path: {clean}",
                    endpoint=f"{scheme}://{target.host}:{target.port}{clean}",
                    technique="relative_path_probe",
                    severity=Severity.HIGH if "credentials" in sensitivity or "config" in sensitivity else Severity.MEDIUM,
                    confidence=0.70,
                    status_enum=VerificationStatus.DETECTED,
                    description=f"Relative path found in source code is accessible ({sensitivity})",
                    payload=clean,
                    content_str=content_str,
                    http_status=status,
                    body_len=len(body),
                    remediation="Verify this path should be publicly accessible.",
                    saved_path=fpath,
                    sensitivity=sensitivity,
                )
                findings.append(f)
                _found("Accessible ref path", clean)
        time.sleep(0.02)
    return findings


# ---------------------------------------------------------------------------
# 6. Smart directory brute-force using discovered segments
# ---------------------------------------------------------------------------

def _discovered_prefixes(refs: dict[str, list[str]]) -> tuple[str, ...]:
    """Infer top directory prefixes from discovered paths alongside defaults."""
    prefixes: list[str] = ["/", "/wp-content/", "/api/"]
    for p in refs.get("relative", []) + refs.get("wp_paths", []):
        parts = [seg for seg in _clean_path_no_query(p).split("/") if seg and "." not in seg]
        if parts:
            cand = f"/{parts[0]}/"
            if cand not in prefixes:
                prefixes.append(cand)
        if len(prefixes) >= 6:
            break
    return tuple(prefixes)


def smart_dir_bruteforce(
    wordlist: list[str],
    target: TargetInfo,
    config: AttackConfig,
    extract_dir: str,
    request_count: list[int],
    prefixes: tuple[str, ...] = ("/", "/wp-content/", "/api/"),
) -> list[FindingResult]:
    """Use discovered path segments as a wordlist for directory probing."""
    findings: list[FindingResult] = []
    probed: set[str] = set()
    scheme = _target_scheme(config)

    for word in wordlist[:MAX_DIR_PROBES]:
        for prefix in prefixes:
            path = prefix + word.lstrip("/")
            if path in probed:
                continue
            probed.add(path)

            resp = _req(
                target.host, target.port, config.http_use_tls,
                path, follow_redirects=False,
            )
            request_count[0] += 1
            if not resp:
                continue
            status = resp.get("status", 0)
            body = resp.get("body") or b""

            if status in (200, 403):
                _req_log("GET", path[:60], status, len(body), "smart_brute")
                label = "OPEN" if status == 200 else "FORBIDDEN (exists)"
                content_str = body.decode("utf-8", "replace")
                saved_path = ""
                if status == 200 and body.strip():
                    saved_path = _save_extracted_body(extract_dir, "brute_" + path, body, fallback_ext=".txt")

                f = _build_file_finding(
                    vuln_name=f"Directory {label}: {path}",
                    endpoint=f"{scheme}://{target.host}:{target.port}{path}",
                    technique="smart_dir_bruteforce",
                    severity=Severity.LOW if status == 403 else Severity.MEDIUM,
                    confidence=0.55 if status == 403 else 0.70,
                    status_enum=VerificationStatus.DETECTED,
                    description=f"Directory {label} via source-derived wordlist",
                    payload=path,
                    content_str=content_str,
                    http_status=status,
                    body_len=len(body),
                    remediation=(
                        "Restrict directory listing and access to sensitive paths."
                        if status == 200 else
                        "Path exists but is restricted — verify intentional access control."
                    ),
                    saved_path=saved_path,
                )
                findings.append(f)
                if status == 200:
                    _found("Dir accessible", path)

            time.sleep(0.02)

    return findings


# ---------------------------------------------------------------------------
# 7. File discovery: iterate saved files in downloads/<host>/
# ---------------------------------------------------------------------------

def _iter_saved_files(host: str) -> Generator[str, None, None]:
    """Yield all saved files under downloads/<host>/ up to MAX_FILES_PER_RUN."""
    base = host_dir(host)
    count = 0
    for root, _dirs, files in os.walk(base):
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext in _SKIP_EXTENSIONS:
                continue
            yield os.path.join(root, fname)
            count += 1
            if count >= MAX_FILES_PER_RUN:
                return


# ---------------------------------------------------------------------------
# 8. Core analysis: run on a single file
# ---------------------------------------------------------------------------

def run_on_file(
    file_path: str,
    target: TargetInfo,
    config: AttackConfig,
    depth: int = 0,
    _visited: set[str] | None = None,
) -> list[FindingResult]:
    """
    Read a downloaded file, extract all references, download them, probe local
    and inferred paths, and run smart dir brute-force using discovered segments.

    file_path: path to a saved file on disk
    depth:     recursion depth (capped at RECURSIVE_DEPTH_CAP)
    """
    if depth > RECURSIVE_DEPTH_CAP:
        return []

    visited = _visited if _visited is not None else set()
    real_fp = os.path.realpath(file_path)
    if real_fp in visited:
        return []
    visited.add(real_fp)

    findings: list[FindingResult] = []
    request_count = [0]
    downloaded_files: list[str] = []

    try:
        with open(file_path, "rb") as fh:
            raw = fh.read(1_000_000)
        content = raw.decode("utf-8", "replace")
    except Exception as e:
        _warn(f"Cannot read file {os.path.basename(file_path)}: {e}")
        return []

    scheme = _target_scheme(config)
    base_url = f"{scheme}://{target.host}:{target.port}"

    _section(f"File Intel — {os.path.basename(file_path)}")

    refs = parse_references(content, base_url)
    total_refs = sum(len(v) for v in refs.values())
    console.print(
        f"  Found [cyan]{len(refs['absolute'])}[/cyan] absolute, "
        f"[cyan]{len(refs['relative'])}[/cyan] relative, "
        f"[cyan]{len(refs['php_inc'])}[/cyan] PHP includes, "
        f"[cyan]{len(refs['wp_paths'])}[/cyan] WP paths"
    )

    variants = generate_variants(refs["absolute"])
    local_probes = collect_local_probe_paths(refs, source_file_path=file_path)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname_safe = safe_name(os.path.basename(file_path)) or "file"
    extract_dir = ensure_dir(
        os.path.join(host_dir(target.host), "extracted", "file_intel", f"{fname_safe}_{ts}")
    )

    all_remote = _dedup(refs["absolute"] + variants)
    if all_remote:
        _section("Downloading referenced remote assets")
        findings += download_references(
            all_remote, target, config, extract_dir, request_count, downloaded_files=downloaded_files,
        )

    if local_probes:
        _section("Probing inferred local & CDN-mirrored paths")
        findings += probe_relative_paths(
            local_probes, target, config, extract_dir, request_count, downloaded_files=downloaded_files,
        )

    wordlist = build_path_wordlist(refs)
    if wordlist:
        _section("Smart directory brute-force (source-derived wordlist)")
        findings += smart_dir_bruteforce(
            wordlist, target, config, extract_dir, request_count,
            prefixes=_discovered_prefixes(refs),
        )

    # Recursively inspect newly downloaded assets (e.g., JS bundles/HTML/configs)
    if depth < RECURSIVE_DEPTH_CAP:
        candidate_files = _dedup(
            downloaded_files
            + [f.extras.get("saved_path", "") for f in findings if f.extras.get("saved_path")]
        )
        for new_fp in candidate_files[:5]:
            if new_fp and os.path.isfile(new_fp) and os.path.realpath(new_fp) not in visited:
                findings += run_on_file(new_fp, target, config, depth=depth + 1, _visited=visited)

    if total_refs > 0:
        summary = _build_file_finding(
            vuln_name="Source File Intelligence — References Discovered",
            endpoint=file_path,
            technique="source_file_intel",
            severity=Severity.INFORMATIONAL,
            confidence=0.90,
            status_enum=VerificationStatus.VERIFIED,
            description=(
                f"Parsed {os.path.basename(file_path)}: "
                f"{len(refs['absolute'])} abs URLs, "
                f"{len(refs['relative'])} rel paths, "
                f"{len(refs['php_inc'])} PHP includes, "
                f"{len(variants)} remote variants, "
                f"{len(local_probes)} local guesses, "
                f"{request_count[0]} total requests"
            ),
            payload=file_path,
            content_str=content[:300],
            http_status=0,
            body_len=len(raw),
            remediation="Review all referenced files for exposed credentials, configs, or sensitive logic.",
        )
        summary.request_count = request_count[0]
        summary.extras = {
            "absolute_urls": len(refs["absolute"]),
            "relative_paths": len(refs["relative"]),
            "php_includes": refs["php_inc"],
            "wp_paths": refs["wp_paths"],
            "variants_generated": len(variants),
            "local_probes_generated": len(local_probes),
            "downloaded_count": len(downloaded_files),
            "extract_dir": extract_dir,
        }
        findings.insert(0, summary)

    if not findings:
        _fail(f"File intel done: 0 findings, {request_count[0]} requests")
    else:
        _found("File intel", f"{len(findings)} findings, {request_count[0]} requests")

    return findings


# ---------------------------------------------------------------------------
# 9. Standard attack entry-point
# ---------------------------------------------------------------------------

def run(target: TargetInfo, config: AttackConfig) -> list[FindingResult]:
    """
    Standard attack entry-point. Finds all saved files for this target and
    runs run_on_file() on each one.
    """
    console.print(
        f"\n[bold primary][ SOURCE FILE INTELLIGENCE ][/bold primary]\n"
        f"  Target : {target.host}:{target.port}\n"
        f"  Mode   : Parse downloaded files → extract refs → download → guess & brute\n"
    )

    findings: list[FindingResult] = []
    files_scanned = 0
    visited: set[str] = set()

    for fpath in _iter_saved_files(target.host):
        files_scanned += 1
        findings += run_on_file(fpath, target, config, depth=0, _visited=visited)

    if files_scanned == 0:
        _warn("No downloaded files found — run a vuln scan or dir map first to collect files.")
        no_files = make_finding(
            vuln_name="Source File Intelligence — No Input Files",
            endpoint=f"{_target_scheme(config)}://{target.host}:{target.port}/",
            technique="source_file_intel",
            severity=Severity.INFORMATIONAL,
        )
        no_files.verification_status = VerificationStatus.NOT_VULNERABLE
        no_files.set_confidence(0.0)
        return [no_files]

    console.print(
        f"\n  [success]Source file intel complete:[/success] "
        f"{files_scanned} files scanned, {len(findings)} findings\n"
    )
    return findings
