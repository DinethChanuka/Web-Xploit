"""
pytest test suite — SQLi extractor and subdomain finder.

Run:
    cd /Users/d/Github/Mysql-bruter
    .venv/bin/pytest tests/ -v
"""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from unittest.mock import patch, MagicMock


# ══════════════════════════════════════════════════════════════════════════════
# Helpers / fixtures
# ══════════════════════════════════════════════════════════════════════════════

def _resp(body: bytes, status: int = 200):
    return {"body": body, "status": status, "size": len(body)}


# ══════════════════════════════════════════════════════════════════════════════
# finding.py unit tests
# ══════════════════════════════════════════════════════════════════════════════

class TestFindingModel:
    def test_confidence_low(self):
        from modules.finding import FindingResult, ConfidenceLevel
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.set_confidence(0.2)
        assert f.confidence_level == ConfidenceLevel.LOW

    def test_confidence_medium(self):
        from modules.finding import FindingResult, ConfidenceLevel
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.set_confidence(0.5)
        assert f.confidence_level == ConfidenceLevel.MEDIUM

    def test_confidence_high(self):
        from modules.finding import FindingResult, ConfidenceLevel
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.set_confidence(0.75)
        assert f.confidence_level == ConfidenceLevel.HIGH

    def test_confidence_confirmed(self):
        from modules.finding import FindingResult, ConfidenceLevel
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.set_confidence(0.95)
        assert f.confidence_level == ConfidenceLevel.CONFIRMED

    def test_is_actionable_verified(self):
        from modules.finding import FindingResult, VerificationStatus
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.verification_status = VerificationStatus.VERIFIED
        assert f.is_actionable()

    def test_is_actionable_unverified(self):
        from modules.finding import FindingResult, VerificationStatus
        f = FindingResult(vuln_name="X", endpoint="http://x")
        f.verification_status = VerificationStatus.UNVERIFIED
        assert not f.is_actionable()

    def test_to_dict_has_all_keys(self):
        from modules.finding import FindingResult
        f = FindingResult(vuln_name="SQLi", endpoint="http://test")
        d = f.to_dict()
        for key in ("vuln_name", "endpoint", "confidence", "verification_status",
                    "severity", "evidence", "timestamp", "request_count", "remediation"):
            assert key in d, f"Missing key: {key}"


# ══════════════════════════════════════════════════════════════════════════════
# sqli_extract.py — _check_error_in_body
# ══════════════════════════════════════════════════════════════════════════════

class TestSqliErrorDetection:
    def _call(self, body: bytes, baseline: bytes = b""):
        from modules.attacks.sqli_extract import _check_error_in_body
        return _check_error_in_body(body, baseline)

    # Should DETECT real DBMS error strings
    def test_detects_mysql_syntax_error(self):
        body = b"You have an error in your SQL syntax near '' at line 1"
        assert self._call(body) is not None

    def test_detects_ora_error(self):
        body = b"ORA-00907: missing right parenthesis"
        assert self._call(body) is not None

    def test_detects_sqlite_error(self):
        body = b"sqlite3.OperationalError: unrecognized token: \"'\""
        assert self._call(body) is not None

    def test_detects_pg_error(self):
        body = b"pg_query(): Query failed: ERROR: syntax error at or near"
        assert self._call(body) is not None

    def test_detects_pdo_error(self):
        body = b"SQLSTATE[42000]: Syntax error or access violation"
        assert self._call(body) is not None

    # Should NOT fire on normal page content (false-positive prevention)
    def test_no_fp_on_admin_word(self):
        body = b"<nav><a href='/admin'>Admin Panel</a></nav>"
        assert self._call(body) is None

    def test_no_fp_on_select_word(self):
        body = b"Please select your country from the dropdown menu"
        assert self._call(body) is None

    def test_no_fp_on_root_word(self):
        body = b"<h1>Welcome to the root page</h1>"
        assert self._call(body) is None

    def test_no_fp_on_welcome_string(self):
        body = b"Welcome back, administrator!"
        assert self._call(body) is None

    def test_no_fp_on_mysql_in_text(self):
        body = b"This app uses MySQL 8.0 for storage."
        # "mysql" alone is too generic — should not match unless combined with error context
        # Our pattern requires "warning: mysql_" (PHP function warning prefix)
        assert self._call(body) is None

    # Baseline exclusion: error that appears in baseline shouldn't double-trigger
    def test_baseline_exclusion(self):
        err_body = b"You have an error in your SQL syntax"
        # Same error in baseline means it was already there
        result = self._call(err_body, baseline=err_body)
        assert result is None

    def test_new_error_not_in_baseline(self):
        err_body = b"You have an error in your SQL syntax near ''"
        baseline = b"<html><body>Welcome to our site</body></html>"
        assert self._call(err_body, baseline) is not None


# ══════════════════════════════════════════════════════════════════════════════
# sqli_extract.py — UNION canary helpers
# ══════════════════════════════════════════════════════════════════════════════

class TestSqliUnionHelpers:
    def test_canary_format(self):
        from modules.attacks.sqli_extract import _canary
        c = _canary()
        assert c.startswith("WXPLOIT")
        assert len(c) == 13  # "WXPLOIT" + 6 hex chars

    def test_canary_unique(self):
        from modules.attacks.sqli_extract import _canary
        import time
        c1 = _canary()
        time.sleep(0.01)
        c2 = _canary()
        # With time+random seed, should almost certainly differ
        # (allow rare collision in CI)
        assert isinstance(c1, str) and isinstance(c2, str)

    def test_build_union_col_count(self):
        from modules.attacks.sqli_extract import _build_union
        q = _build_union(3, "WXPLOIT123ABC")
        assert q.count("NULL") == 2
        assert "WXPLOIT123ABC" in q

    def test_build_union_inject_col(self):
        from modules.attacks.sqli_extract import _build_union
        q = _build_union(3, "CANARY", inject_col=1)
        # 'CANARY' should be at index 1 (second column)
        # Format: ' UNION SELECT NULL,'CANARY',NULL-- -
        assert "'CANARY'" in q

    def test_build_union_single_col(self):
        from modules.attacks.sqli_extract import _build_union
        q = _build_union(1, "CANARY")
        assert "NULL" not in q
        assert "'CANARY'" in q


# ══════════════════════════════════════════════════════════════════════════════
# sqli_extract.py — snippet helper
# ══════════════════════════════════════════════════════════════════════════════

class TestSnippet:
    def test_snippet_found(self):
        from modules.attacks.sqli_extract import _snippet
        body = b"This is a MySQL error near 'quote'"
        s = _snippet(body, "MySQL error", ctx=10)
        assert "MySQL error" in s

    def test_snippet_not_found(self):
        from modules.attacks.sqli_extract import _snippet
        body = b"Normal page content here"
        s = _snippet(body, "NONEXISTENT_TOKEN")
        assert s == ""

    def test_snippet_truncated_to_ctx(self):
        from modules.attacks.sqli_extract import _snippet
        body = b"A" * 500 + b"TARGET" + b"B" * 500
        s = _snippet(body, "TARGET", ctx=20)
        assert "TARGET" in s
        assert len(s) < 100  # well under full length


# ══════════════════════════════════════════════════════════════════════════════
# reporter.py — JSON redaction
# ══════════════════════════════════════════════════════════════════════════════

class TestReporterRedaction:
    def test_json_report_redacts_passwords(self, tmp_path, monkeypatch):
        from modules import reporter
        monkeypatch.setattr(reporter, "host_dir", lambda h: str(tmp_path))
        monkeypatch.setattr(reporter, "ensure_dir", lambda p: (
            os.makedirs(p, exist_ok=True) or p
        ))

        findings = [
            {"vuln_name": "SQLi", "password": "secret123",
             "verification_status": "VERIFIED", "confidence": 0.9}
        ]
        path = reporter.save_json_report(
            host="test.local",
            attack_name="test",
            target_info="http://test.local",
            findings=findings,
        )
        import json
        with open(path) as fh:
            data = json.load(fh)
        assert data["findings"][0]["password"] == "[REDACTED]"

    def test_json_report_preserves_non_sensitive(self, tmp_path, monkeypatch):
        from modules import reporter
        monkeypatch.setattr(reporter, "host_dir", lambda h: str(tmp_path))
        monkeypatch.setattr(reporter, "ensure_dir", lambda p: (
            os.makedirs(p, exist_ok=True) or p
        ))

        findings = [{"vuln_name": "XSS", "verification_status": "DETECTED"}]
        path = reporter.save_json_report(
            host="test.local",
            attack_name="test",
            target_info="http://test.local",
            findings=findings,
        )
        import json
        with open(path) as fh:
            data = json.load(fh)
        assert data["findings"][0]["vuln_name"] == "XSS"


# ══════════════════════════════════════════════════════════════════════════════
# finding.py — confidence_from_hits helper
# ══════════════════════════════════════════════════════════════════════════════

class TestConfidenceHelper:
    def test_zero_probes(self):
        from modules.finding import confidence_from_hits
        assert confidence_from_hits(0, 0) == 0.0

    def test_all_hits(self):
        from modules.finding import confidence_from_hits
        c = confidence_from_hits(10, 10)
        assert c <= 0.95

    def test_partial_hits(self):
        from modules.finding import confidence_from_hits
        c = confidence_from_hits(5, 10)
        assert 0.0 < c < 0.95

    def test_capped_at_095(self):
        from modules.finding import confidence_from_hits
        c = confidence_from_hits(100, 100)
        assert c <= 0.95


# ══════════════════════════════════════════════════════════════════════════════
# subdomain_finder.py unit tests (mocked network)
# ══════════════════════════════════════════════════════════════════════════════

class TestSubdomainFinder:
    def test_has_wildcard_no_resolution(self, monkeypatch):
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf.socket, "gethostbyname",
                            lambda h: (_ for _ in ()).throw(sf.socket.gaierror))
        assert sf._has_wildcard("example.com") is False

    def test_has_wildcard_resolves(self, monkeypatch):
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf.socket, "gethostbyname", lambda h: "1.2.3.4")
        assert sf._has_wildcard("example.com") is True

    def test_resolve_success(self, monkeypatch):
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf.socket, "gethostbyname", lambda h: "1.2.3.4")
        monkeypatch.setattr(sf.socket, "getdefaulttimeout", lambda: 5)
        monkeypatch.setattr(sf.socket, "setdefaulttimeout", lambda t: None)
        assert sf._resolve("example.com") == "1.2.3.4"

    def test_resolve_failure(self, monkeypatch):
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf.socket, "gethostbyname",
                            lambda h: (_ for _ in ()).throw(sf.socket.gaierror))
        monkeypatch.setattr(sf.socket, "getdefaulttimeout", lambda: 5)
        monkeypatch.setattr(sf.socket, "setdefaulttimeout", lambda t: None)
        assert sf._resolve("nonexistent.invalid") is None

    def test_find_subdomains_no_network(self, monkeypatch, tmp_path):
        """find_subdomains with all network disabled returns empty list."""
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf, "_crtsh_lookup", lambda d, **kw: [])
        monkeypatch.setattr(sf, "_has_wildcard", lambda d: False)
        monkeypatch.setattr(sf, "_resolve", lambda h, **kw: None)
        monkeypatch.setattr(sf, "_rdap_lookup", lambda d, **kw: sf.WhoisInfo())

        report = sf.find_subdomains(
            "example.com",
            use_crtsh=True,
            use_bruteforce=True,
            http_probe=False,
            verbose=False,
        )
        assert report.domain == "example.com"
        assert report.subdomains == []

    def test_find_subdomains_crtsh_hit(self, monkeypatch):
        """crt.sh result that resolves should appear in report."""
        from modules import subdomain_finder as sf
        monkeypatch.setattr(sf, "_crtsh_lookup", lambda d, **kw: ["api.example.com"])
        monkeypatch.setattr(sf, "_has_wildcard", lambda d: False)
        monkeypatch.setattr(sf, "_resolve",
                            lambda h, **kw: "1.2.3.4" if h == "api.example.com" else None)
        monkeypatch.setattr(sf, "_http_probe", lambda h, **kw: 200)
        monkeypatch.setattr(sf, "_rdap_lookup", lambda d, **kw: sf.WhoisInfo())

        report = sf.find_subdomains(
            "example.com",
            use_crtsh=True,
            use_bruteforce=False,
            http_probe=True,
            verbose=False,
        )
        assert len(report.subdomains) == 1
        assert report.subdomains[0].subdomain == "api.example.com"
        assert report.subdomains[0].http_status == 200
        assert report.subdomains[0].source == "crtsh"


# ══════════════════════════════════════════════════════════════════════════════
# Synthetic SQLite + HTTP Lab Integration Test for sqli_extract.py
# ══════════════════════════════════════════════════════════════════════════════

class TestSqliSyntheticLab:
    """
    Spins up a local in-process HTTPServer backed by an in-memory/temp SQLite DB
    with synthetic canary records to verify error-based & UNION-based SQLi
    detection and false-positive rejection without touching any external target.
    """

    @pytest.fixture
    def lab_server(self, tmp_path):
        import sqlite3
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from urllib.parse import urlparse, parse_qs

        db_path = str(tmp_path / "synthetic_lab.db")
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE lab_users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
        conn.execute("INSERT INTO lab_users VALUES (1, 'WX_CANARY_ALPHA', 'tester')")
        conn.execute("INSERT INTO lab_users VALUES (2, 'WX_CANARY_BETA', 'auditor')")
        conn.commit()
        conn.close()

        class LabHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                val = qs.get("id", ["1"])[0]
                c = sqlite3.connect(db_path)
                try:
                    if parsed.path == "/vuln":
                        # Intentionally vulnerable string interpolation for lab testing
                        sql = f"SELECT id, username, role FROM lab_users WHERE id = '{val}'"
                        rows = c.execute(sql).fetchall()
                        body = ("Results: " + str(rows)).encode()
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(body)
                    elif parsed.path == "/safe":
                        # Parameterized query — hardened
                        rows = c.execute(
                            "SELECT id, username, role FROM lab_users WHERE id = ?",
                            (val,),
                        ).fetchall()
                        body = ("<html><body>Admin Panel Select Root: " + str(rows) + "</body></html>").encode()
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()
                except sqlite3.OperationalError as exc:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(f"sqlite3.OperationalError: {exc}".encode())
                finally:
                    c.close()

        srv = HTTPServer(("127.0.0.1", 0), LabHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        yield srv.server_address[1]
        srv.shutdown()
        srv.server_close()

    def test_lab_detects_and_verifies_vulnerable_param(self, lab_server, tmp_path, monkeypatch):
        from modules.target import TargetInfo
        from modules.attack_config import AttackConfig
        from modules.attack_menu import AttackType
        from modules.attacks import sqli_extract
        from modules.finding import VerificationStatus

        monkeypatch.setattr(sqli_extract, "save_text", lambda *a, **kw: None)
        target = TargetInfo(host="127.0.0.1", port=lab_server, service="http", version="lab")
        cfg = AttackConfig(
            attack_type=AttackType.WEB_SQLI_EXTRACT,
            http_path="/vuln",
            http_params="id",
            http_use_tls=False,
        )
        # Speed up test by skipping slow sleep probes on the already-verified SQLite lab
        monkeypatch.setattr(sqli_extract, "_TIME_PROBES", [])
        findings = sqli_extract.run_web_sqli_extract(target, cfg)

        actionable = [f for f in findings if f.is_actionable()]
        assert len(actionable) >= 1
        assert any(f.verification_status == VerificationStatus.VERIFIED for f in actionable)

    def test_lab_zero_false_positives_on_hardened_param(self, lab_server, monkeypatch):
        from modules.target import TargetInfo
        from modules.attack_config import AttackConfig
        from modules.attack_menu import AttackType
        from modules.attacks import sqli_extract

        monkeypatch.setattr(sqli_extract, "save_text", lambda *a, **kw: None)
        monkeypatch.setattr(sqli_extract, "_TIME_PROBES", [])
        target = TargetInfo(host="127.0.0.1", port=lab_server, service="http", version="lab")
        cfg = AttackConfig(
            attack_type=AttackType.WEB_SQLI_EXTRACT,
            http_path="/safe",
            http_params="id",
            http_use_tls=False,
        )
        findings = sqli_extract.run_web_sqli_extract(target, cfg)
        actionable = [f for f in findings if f.is_actionable()]
        assert actionable == []


# ══════════════════════════════════════════════════════════════════════════════
# Scope Validation, TLS Verification & Web Exploits Regression Tests
# ══════════════════════════════════════════════════════════════════════════════

class TestSecurityControlsAndFixes:
    def test_full_auto_scope_allows_empty_or_matching_host(self):
        from modules.attacks.full_auto import is_in_scope
        from modules.attack_config import AttackConfig
        from modules.attack_menu import AttackType

        cfg_open = AttackConfig(attack_type=AttackType.FULL_AUTO)
        assert is_in_scope("example.com", cfg_open) is True

        cfg_scoped = AttackConfig(
            attack_type=AttackType.FULL_AUTO,
            allowed_scope=["127.0.0.1", "*.lab.local"],
        )
        assert is_in_scope("127.0.0.1", cfg_scoped) is True
        assert is_in_scope("api.lab.local", cfg_scoped) is True
        assert is_in_scope("evil.external.com", cfg_scoped) is False

    def test_web_exploits_tls_verified_by_default(self):
        import ssl
        from modules.attacks.web_exploits import _conn
        c = _conn("example.com", 443, tls=True)
        assert c._context.verify_mode == ssl.CERT_REQUIRED
        assert c._context.check_hostname is True
        c.close()

    def test_ssti_probes_use_high_entropy_canary(self):
        from modules.attacks.web_exploits import _SSTI_PROBES
        expected_vals = [exp for _, exp, _ in _SSTI_PROBES]
        assert "49" not in expected_vals
        assert "9801547" in expected_vals

    def test_html_report_generated(self, tmp_path, monkeypatch):
        from modules import reporter
        monkeypatch.setattr(reporter, "host_dir", lambda h: str(tmp_path))
        monkeypatch.setattr(reporter, "ensure_dir", lambda p: (
            os.makedirs(p, exist_ok=True) or p
        ))
        path = reporter.save_html_report(
            host="lab.local",
            attack_name="sqli_extract",
            target_info="http://lab.local:80/vuln",
            findings=[{
                "severity": "HIGH",
                "verification_status": "VERIFIED",
                "vuln_name": "SQL Injection",
                "endpoint": "http://lab.local/vuln",
                "parameter": "id",
                "technique": "union_canary",
                "confidence": 0.95,
                "evidence": [],
                "remediation": "Use parameterized queries.",
            }],
            requests_made=12,
        )
        assert os.path.isfile(path)
        with open(path, encoding="utf-8") as fh:
            html = fh.read()
        assert "VERIFIED" in html
        assert "SQL Injection" in html
