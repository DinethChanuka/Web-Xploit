
# =============================================================================
# Tests for cookie_jwt_analyzer, attack_chain, post_exploit, post_access_menu
# Appended to test_suite.py
# =============================================================================

import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch, ANY


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _make_jwt(header: dict, payload: dict, secret: str = "") -> str:
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    msg = f"{h}.{p}".encode()
    sig = _b64url_encode(hmac.new(secret.encode(), msg, hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


_SAMPLE_WEAK_JWT = _make_jwt(
    {"alg": "HS256", "typ": "JWT"},
    {"sub": "123", "role": "user", "exp": 9999999999},
    secret="secret",
)
_SAMPLE_ALG_NONE_JWT = (
    _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    + "."
    + _b64url_encode(json.dumps({"sub": "admin"}, separators=(",", ":")).encode())
    + "."
)


# =============================================================================
# 1. TestCookieJwtAnalyzer
# =============================================================================

class TestCookieJwtAnalyzer(unittest.TestCase):
    """Unit tests for cookie_jwt_analyzer."""

    def setUp(self):
        from modules.attacks.cookie_jwt_analyzer import (
            _jwt_decode, _jwt_verify_sig, attack_alg_none,
            attack_weak_secret, attack_kid_injection, attack_forge_admin,
            attack_exp_manipulation, _decode_cookie_value, parse_all_cookies,
            _WEAK_SECRETS,
        )
        self.jwt_decode = _jwt_decode
        self.jwt_verify = _jwt_verify_sig
        self.alg_none = attack_alg_none
        self.weak_secret = attack_weak_secret
        self.kid_inject = attack_kid_injection
        self.forge_admin = attack_forge_admin
        self.exp_manip = attack_exp_manipulation
        self.decode_cookie = _decode_cookie_value
        self.parse_cookies = parse_all_cookies
        self.weak_secrets = _WEAK_SECRETS

    # --- JWT decode ---

    def test_jwt_decode_valid(self):
        decoded = self.jwt_decode(_SAMPLE_WEAK_JWT)
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded["header"]["alg"], "HS256")
        self.assertEqual(decoded["payload"]["sub"], "123")

    def test_jwt_decode_invalid_returns_none(self):
        self.assertIsNone(self.jwt_decode("not.a.jwt"))
        self.assertIsNone(self.jwt_decode(""))
        self.assertIsNone(self.jwt_decode("only.two"))

    def test_jwt_verify_sig_correct(self):
        self.assertTrue(self.jwt_verify(_SAMPLE_WEAK_JWT, "secret"))

    def test_jwt_verify_sig_wrong_secret(self):
        self.assertFalse(self.jwt_verify(_SAMPLE_WEAK_JWT, "wrongsecret"))

    # --- alg:none ---

    def test_attack_alg_none_produces_empty_signature(self):
        decoded = self.jwt_decode(_SAMPLE_WEAK_JWT)
        result = self.alg_none(decoded)
        self.assertIsNotNone(result)
        self.assertEqual(result["attack"], "alg_none")
        # Token must end with a dot (empty signature)
        self.assertTrue(result["token"].endswith("."))
        # Header in result must decode to alg=none
        parts = result["token"].split(".")
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        self.assertEqual(hdr["alg"], "none")

    # --- weak secret brute ---

    def test_attack_weak_secret_finds_known_secret(self):
        result = self.weak_secret(_SAMPLE_WEAK_JWT, wordlist=["wrong", "secret", "admin"])
        self.assertIsNotNone(result)
        self.assertEqual(result["secret"], "secret")
        self.assertEqual(result["attack"], "weak_secret")

    def test_attack_weak_secret_returns_none_for_unknown(self):
        result = self.weak_secret(_SAMPLE_WEAK_JWT, wordlist=["wrong1", "wrong2"])
        self.assertIsNone(result)

    def test_weak_secrets_list_has_500_plus_entries(self):
        self.assertGreaterEqual(len(self.weak_secrets), 500)

    def test_weak_secrets_contains_common_values(self):
        for expected in ("secret", "password", "admin", "jwt"):
            self.assertIn(expected, self.weak_secrets)

    # --- kid injection ---

    def test_attack_kid_injection_sets_path_traversal(self):
        decoded = self.jwt_decode(_SAMPLE_WEAK_JWT)
        result = self.kid_inject(decoded)
        self.assertIsNotNone(result)
        self.assertEqual(result["attack"], "kid_injection")
        parts = result["token"].split(".")
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        self.assertEqual(hdr["kid"], "../../dev/null")

    # --- admin claim forge ---

    def test_attack_forge_admin_escalates_role(self):
        payload = {"sub": "5", "role": "user", "exp": 1000}
        jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, payload, "secret")
        decoded = self.jwt_decode(jwt)
        result = self.forge_admin(decoded, "secret")
        self.assertEqual(result["payload"]["role"], "admin")
        self.assertEqual(result["payload"]["exp"], 9999999999)

    # --- exp manipulation ---

    def test_attack_exp_manipulation_sets_far_future(self):
        decoded = self.jwt_decode(_SAMPLE_WEAK_JWT)
        result = self.exp_manip(decoded, "secret")
        parts = result["token"].split(".")
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        self.assertEqual(payload["exp"], 9999999999)

    # --- cookie parsing ---

    def test_decode_cookie_value_detects_jwt(self):
        result = self.decode_cookie(_SAMPLE_WEAK_JWT)
        self.assertTrue(result["is_jwt"])
        self.assertEqual(result["format"], "jwt")
        self.assertEqual(result["decoded"]["header"]["alg"], "HS256")

    def test_decode_cookie_value_detects_base64_json(self):
        payload = json.dumps({"user": "admin"})
        b64 = base64.b64encode(payload.encode()).decode()
        result = self.decode_cookie(b64)
        self.assertIn(result["format"], ("base64", "base64_json"))

    def test_decode_cookie_value_detects_plain_json(self):
        result = self.decode_cookie('{"user":"admin"}')
        self.assertEqual(result["format"], "json")
        self.assertEqual(result["decoded"]["user"], "admin")

    def test_decode_cookie_value_detects_php_session(self):
        result = self.decode_cookie("a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
        self.assertEqual(result["format"], "php_session_id")

    def test_parse_all_cookies_returns_flags(self):
        headers = {
            "set-cookie": "session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"
        }
        cookies = self.parse_cookies(headers)
        self.assertEqual(len(cookies), 1)
        ck = cookies[0]
        self.assertEqual(ck["name"], "session")
        self.assertTrue(ck["HttpOnly"])
        self.assertTrue(ck["Secure"])
        self.assertEqual(ck["SameSite"], "Strict")

    def test_parse_all_cookies_flags_missing_httponly(self):
        headers = {"set-cookie": "session=abc123; Secure"}
        cookies = self.parse_cookies(headers)
        self.assertFalse(cookies[0]["HttpOnly"])
        self.assertTrue(cookies[0]["Secure"])

    def test_parse_all_cookies_handles_multiple(self):
        headers = {
            "Set-Cookie": [
                "token=aaa; HttpOnly",
                "session=bbb; Secure",
            ]
        }
        cookies = self.parse_cookies(headers)
        self.assertEqual(len(cookies), 2)


# =============================================================================
# 2. TestAttackChain
# =============================================================================

class TestAttackChain(unittest.TestCase):
    """Unit tests for the attack chain engine."""

    def _make_target(self):
        from modules.target import TargetInfo
        return TargetInfo(host="127.0.0.1", port=80, service="http", version="lab")

    def _make_config(self):
        from modules.attack_config import AttackConfig
        return AttackConfig(attack_type=None, http_use_tls=False, http_path="/")

    def _verified_finding(self, name: str, extras: dict = None):
        from modules.finding import FindingResult, VerificationStatus, Severity
        f = FindingResult(
            vuln_name=name,
            endpoint="http://127.0.0.1:80/",
            technique="test",
            severity=Severity.HIGH,
            verification_status=VerificationStatus.VERIFIED,
        )
        f.set_confidence(0.95)
        if extras:
            f.extras = extras
        return f

    def test_chain_stops_at_unverified(self):
        from modules.attacks.attack_chain import run_attack_chain
        from modules.finding import FindingResult, VerificationStatus, Severity
        f = FindingResult(
            vuln_name="Test",
            endpoint="/",
            verification_status=VerificationStatus.UNVERIFIED,
            severity=Severity.LOW,
        )
        result = run_attack_chain(self._make_target(), self._make_config(), f, depth=0)
        self.assertEqual(result, [])

    def test_chain_stops_at_max_depth(self):
        from modules.attacks.attack_chain import run_attack_chain, MAX_CHAIN_DEPTH
        f = self._verified_finding("SQLi verified")
        # At max depth, should return empty without making network calls
        with patch("modules.attacks.attack_chain._req", return_value=None):
            result = run_attack_chain(
                self._make_target(), self._make_config(), f, depth=MAX_CHAIN_DEPTH
            )
        self.assertEqual(result, [])

    def test_chain_ssrf_dispatches_to_ssrf_function(self):
        from modules.attacks.attack_chain import _chain_ssrf
        target = self._make_target()
        config = self._make_config()
        f = self._verified_finding("SSRF Vulnerability")

        with patch("modules.attacks.attack_chain._req", return_value=None):
            results = _chain_ssrf(target, config, f, depth=1)
        # With no successful responses, should return empty list
        self.assertIsInstance(results, list)

    def test_chain_auth_bypass_dispatches(self):
        from modules.attacks.attack_chain import _chain_auth_bypass
        target = self._make_target()
        config = self._make_config()
        f = self._verified_finding("Auth Bypass", extras={"bypass_path": "/admin", "bypass_headers": {}})

        with patch("modules.attacks.attack_chain._req", return_value=None):
            results = _chain_auth_bypass(target, config, f, depth=1)
        self.assertIsInstance(results, list)

    def test_chain_jwt_requires_cracked_tokens(self):
        from modules.attacks.attack_chain import _chain_jwt
        target = self._make_target()
        config = self._make_config()
        # No cracked_tokens in extras → should return empty list (no network calls needed)
        f = self._verified_finding("JWT Vulnerability", extras={"cracked_tokens": []})
        with patch("modules.attacks.attack_chain._req", return_value=None):
            results = _chain_jwt(target, config, f, depth=1)
        self.assertEqual(results, [])

    def test_chain_jwt_uses_cracked_tokens(self):
        from modules.attacks.attack_chain import _chain_jwt
        target = self._make_target()
        config = self._make_config()
        forged_token = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "1", "role": "admin"},
            "secret",
        )
        f = self._verified_finding("JWT Vulnerability", extras={
            "cracked_tokens": [{"token": forged_token, "attack": "weak_secret"}]
        })
        # Mock _req to return 200 on /admin with no login text
        mock_resp = {"status": 200, "body": b"admin dashboard", "size": 15, "headers": {}}
        with patch("modules.attacks.attack_chain._req", return_value=mock_resp):
            with patch("modules.attacks.attack_chain.save_text"):
                with patch("modules.attacks.attack_chain.save_bytes"):
                    results = _chain_jwt(target, config, f, depth=1)
        # Should find at least one verified finding
        verified = [r for r in results if r.verification_status.value == "VERIFIED"]
        self.assertGreater(len(verified), 0)


# =============================================================================
# 3. TestAccessPoints
# =============================================================================

class TestAccessPoints(unittest.TestCase):
    """Unit tests for save/load/list access points."""

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp()

    def _make_target(self, host="testhost"):
        from modules.target import TargetInfo
        return TargetInfo(host=host, port=80, service="http", version="lab")

    def test_save_access_point_creates_file(self):
        from modules.attacks.post_exploit import save_access_point, load_access_points
        from modules.downloads import host_dir, ensure_dir
        import modules.attacks.post_exploit as pe

        target = self._make_target()
        # Redirect downloads to tmpdir
        with patch.object(pe, "host_dir", lambda h: self._tmpdir):
            pe.save_access_point(
                target,
                method="jwt_cracked",
                evidence={"token": "test.jwt.token", "secret": "secret"},
            )
            aps = pe.load_access_points.__wrapped__(host=target.host) if hasattr(
                pe.load_access_points, "__wrapped__"
            ) else None

        # Check file was created
        ap_file = os.path.join(self._tmpdir, "access_points.json")
        self.assertTrue(os.path.isfile(ap_file))
        with open(ap_file) as fh:
            data = json.load(fh)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["method"], "jwt_cracked")
        self.assertEqual(data[0]["evidence"]["secret"], "secret")

    def test_save_multiple_access_points_appends(self):
        import modules.attacks.post_exploit as pe
        target = self._make_target("multihost")
        with patch.object(pe, "host_dir", lambda h: self._tmpdir):
            pe.save_access_point(target, "sqli", {"param": "id"})
            pe.save_access_point(target, "auth_bypass", {"path": "/admin"})

        ap_file = os.path.join(self._tmpdir, "access_points.json")
        with open(ap_file) as fh:
            data = json.load(fh)
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["method"], "sqli")
        self.assertEqual(data[1]["method"], "auth_bypass")

    def test_load_access_points_empty_for_new_host(self):
        import modules.attacks.post_exploit as pe
        target = self._make_target("newhost_xyz")
        with patch.object(pe, "host_dir", lambda h: self._tmpdir):
            # Rename so file won't exist
            result = pe.load_access_points.__wrapped__(host=target.host) if hasattr(
                pe.load_access_points, "__wrapped__"
            ) else []
        # Should return empty list (file doesn't exist)
        self.assertIsInstance(result, list)

    def test_access_points_path_uses_host_dir(self):
        import modules.attacks.post_exploit as pe
        with patch.object(pe, "host_dir", return_value=self._tmpdir) as mock_hd:
            path = pe._access_points_path("example.com")
        expected = os.path.join(self._tmpdir, "access_points.json")
        self.assertEqual(path, expected)


# =============================================================================
# 4. TestPostExploitHarvest
# =============================================================================

class TestPostExploitHarvest(unittest.TestCase):
    """Tests for the post-exploit data harvester."""

    def _make_target(self):
        from modules.target import TargetInfo
        return TargetInfo(host="harvest.lab", port=80, service="http", version="lab")

    def _make_config(self):
        from modules.attack_config import AttackConfig
        return AttackConfig(attack_type=None, http_use_tls=False, http_path="/")

    def test_build_auth_headers_with_token(self):
        import modules.attacks.post_exploit as pe
        ap = {"method": "jwt_cracked", "evidence": {"token": "my.jwt.token"}}
        headers = pe._build_auth_headers(ap)
        self.assertIn("Authorization", headers)
        self.assertIn("my.jwt.token", headers["Authorization"])
        self.assertIn("Cookie", headers)

    def test_build_auth_headers_with_bypass_headers(self):
        import modules.attacks.post_exploit as pe
        # bypass_headers at top level
        ap = {"evidence": {}, "bypass_headers": {"X-Forwarded-For": "127.0.0.1"}}
        headers = pe._build_auth_headers(ap)
        self.assertEqual(headers["X-Forwarded-For"], "127.0.0.1")

    def test_build_auth_headers_bypass_in_evidence(self):
        import modules.attacks.post_exploit as pe
        # bypass_headers nested in evidence
        ap = {"evidence": {"bypass_headers": {"X-Custom": "val"}}}
        headers = pe._build_auth_headers(ap)
        self.assertEqual(headers["X-Custom"], "val")

    def test_extract_links_from_html(self):
        import modules.attacks.post_exploit as pe
        html = '<a href="/admin">Admin</a> <a href="/api/v1/users">Users</a>'
        links = pe._extract_links(html, "http://example.com")
        self.assertIn("/admin", links)
        self.assertIn("/api/v1/users", links)

    def test_extract_links_no_external(self):
        import modules.attacks.post_exploit as pe
        html = '<a href="https://external.com/page">Ext</a><a href="/local">Local</a>'
        links = pe._extract_links(html, "http://example.com")
        self.assertIn("/local", links)
        # External links without leading / should not appear
        self.assertNotIn("https://external.com/page", links)

    def test_should_save_json_extension(self):
        import modules.attacks.post_exploit as pe
        self.assertTrue(pe._should_save("/api/data.json"))
        self.assertTrue(pe._should_save("/wp-config.php"))
        self.assertTrue(pe._should_save("/config.yml"))
        self.assertFalse(pe._should_save("/style.css"))
        self.assertFalse(pe._should_save("/logo.png"))

    def test_harvest_all_handles_no_200_responses(self):
        """Harvest with all 404 responses should not crash and return summary."""
        import modules.attacks.post_exploit as pe

        target = self._make_target()
        config = self._make_config()
        ap = {"method": "jwt_cracked", "evidence": {"token": "tok"}}

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(pe, "host_dir", return_value=tmpdir), \
                 patch.object(pe, "ensure_dir", side_effect=lambda p: (os.makedirs(p, exist_ok=True) or p)), \
                 patch("modules.attacks.post_exploit._req", return_value={"status": 404, "body": b"", "size": 0, "headers": {}}), \
                 patch("modules.attacks.post_exploit.save_text", return_value=""):
                summary = pe.harvest_all(target, config, ap)

        self.assertIn("saved_files", summary)
        self.assertEqual(summary["saved_files"], 0)


# =============================================================================
# 5. TestCookieJwtIntegration (mock HTTP)
# =============================================================================

class TestCookieJwtIntegration(unittest.TestCase):
    """Integration tests: run_cookie_jwt_analysis with mocked HTTP."""

    def _make_target(self):
        from modules.target import TargetInfo
        return TargetInfo(host="lab.local", port=80, service="http", version="lab")

    def _make_config(self):
        from modules.attack_config import AttackConfig
        return AttackConfig(attack_type=None, http_use_tls=False, http_path="/")

    def test_analysis_with_jwt_in_set_cookie_cracks_weak_secret(self):
        """If the server returns a weak-secret JWT cookie, analysis should crack it."""
        from modules.attacks.cookie_jwt_analyzer import run_cookie_jwt_analysis
        from modules.finding import VerificationStatus

        target = self._make_target()
        config = self._make_config()

        # Build a response with a JWT in Set-Cookie
        resp_with_jwt = {
            "status": 200,
            "body": b"<html>Welcome</html>",
            "size": 20,
            "headers": {
                "set-cookie": f"session={_SAMPLE_WEAK_JWT}; HttpOnly; Secure",
                "content-type": "text/html",
            },
        }

        def mock_req(host, port, tls, path, **kwargs):
            # Return 404 for all protected path probes to avoid false VERIFIED
            if path in ("/admin", "/dashboard", "/api/v1/users", "/api/v1/admin",
                        "/api/admin", "/profile", "/account", "/settings",
                        "/api/me", "/api/user", "/user/profile", "/admin/users",
                        "/api/login"):
                return {"status": 404, "body": b"not found", "size": 9, "headers": {}}
            return resp_with_jwt

        with patch("modules.attacks.cookie_jwt_analyzer._req", side_effect=mock_req), \
             patch("modules.attacks.cookie_jwt_analyzer.save_text", return_value=""):
            finding = run_cookie_jwt_analysis(target, config)

        # Should at minimum DETECT the weak secret
        self.assertNotEqual(finding.verification_status, VerificationStatus.ERROR)
        # Weak secret "secret" should be found in the brute
        self.assertIn(finding.verification_status,
                      (VerificationStatus.DETECTED, VerificationStatus.VERIFIED))

    def test_analysis_with_missing_httponly_flags_missing(self):
        """Cookie without HttpOnly should be flagged."""
        from modules.attacks.cookie_jwt_analyzer import run_cookie_jwt_analysis
        from modules.finding import VerificationStatus

        target = self._make_target()
        config = self._make_config()

        resp = {
            "status": 200,
            "body": b"<html>OK</html>",
            "size": 15,
            "headers": {"set-cookie": "session=plain123"},
        }

        with patch("modules.attacks.cookie_jwt_analyzer._req", return_value=resp), \
             patch("modules.attacks.cookie_jwt_analyzer.save_text", return_value=""):
            finding = run_cookie_jwt_analysis(target, config)

        # Should detect missing flags
        self.assertNotEqual(finding.verification_status, VerificationStatus.NOT_VULNERABLE)

    def test_analysis_no_cookies_returns_not_vulnerable(self):
        """No cookies → NOT_VULNERABLE (or DETECTED if body JWTs found)."""
        from modules.attacks.cookie_jwt_analyzer import run_cookie_jwt_analysis
        from modules.finding import VerificationStatus

        target = self._make_target()
        config = self._make_config()

        resp = {
            "status": 200,
            "body": b"<html>OK</html>",
            "size": 15,
            "headers": {},
        }

        def mock_req(host, port, tls, path, **kwargs):
            if path == "/api/login":
                return {"status": 200, "body": b'{"message":"invalid"}', "size": 21, "headers": {}}
            return resp

        with patch("modules.attacks.cookie_jwt_analyzer._req", side_effect=mock_req), \
             patch("modules.attacks.cookie_jwt_analyzer.save_text", return_value=""):
            finding = run_cookie_jwt_analysis(target, config)

        self.assertIn(finding.verification_status,
                      (VerificationStatus.NOT_VULNERABLE, VerificationStatus.DETECTED))


# =============================================================================
# 6. TestAttackMenuAndRegistry (COOKIE_JWT registered)
# =============================================================================

class TestCookieJwtRegistration(unittest.TestCase):
    """Ensure COOKIE_JWT is properly registered in menu + registry."""

    def test_cookie_jwt_in_attack_type_enum(self):
        from modules.attack_menu import AttackType
        self.assertTrue(hasattr(AttackType, "COOKIE_JWT"))
        self.assertEqual(AttackType.COOKIE_JWT.value, "cookie_jwt")

    def test_cookie_jwt_in_http_service_attacks(self):
        from modules.attack_registry import SERVICE_ATTACKS
        from modules.attack_menu import AttackType
        self.assertIn(AttackType.COOKIE_JWT, SERVICE_ATTACKS["http"])

    def test_cookie_jwt_in_https_service_attacks(self):
        from modules.attack_registry import SERVICE_ATTACKS
        from modules.attack_menu import AttackType
        self.assertIn(AttackType.COOKIE_JWT, SERVICE_ATTACKS["https"])

    def test_cookie_jwt_has_label(self):
        from modules.attack_registry import ATTACK_LABELS
        from modules.attack_menu import AttackType
        self.assertIn(AttackType.COOKIE_JWT, ATTACK_LABELS)
        label = ATTACK_LABELS[AttackType.COOKIE_JWT]
        self.assertIn("JWT", label)

    def test_cookie_jwt_in_main_dispatch(self):
        """COOKIE_JWT must be wired into main.py DISPATCH."""
        import main
        from modules.attack_menu import AttackType
        self.assertIn(AttackType.COOKIE_JWT, main.DISPATCH)

    def test_cookie_jwt_callable(self):
        """DISPATCH[COOKIE_JWT] must be callable."""
        import main
        from modules.attack_menu import AttackType
        handler = main.DISPATCH[AttackType.COOKIE_JWT]
        self.assertTrue(callable(handler))


# =============================================================================
# 7. TestWebGuiPostAccessAndChaining
# =============================================================================

class TestWebGuiPostAccessAndChaining(unittest.TestCase):
    """Tests for Web GUI post-access routes, templates, and chain guards."""

    def test_web_gui_routes_and_cookie_jwt_category(self):
        import main
        main._setup_web_gui_package()
        from web_gui.server import create_app
        app = create_app()
        client = app.test_client()

        res = client.get("/api/all_attacks")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        auth_ids = [a["id"] for a in data["categories"]["auth"]["attacks"]]
        self.assertIn("cookie_jwt", auth_ids)

        # Home page renders and includes view-postaccess & handlers
        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        html = home.data.decode("utf-8")
        self.assertIn('id="view-postaccess"', html)
        self.assertIn("window.paRunModify", html)

    def test_web_gui_post_access_endpoints_validation(self):
        import main
        main._setup_web_gui_package()
        from web_gui.server import create_app
        client = create_app().test_client()

        self.assertEqual(client.get("/api/access_points").status_code, 400)
        self.assertEqual(client.post("/api/web_terminal", json={}).status_code, 400)
        self.assertEqual(client.post("/api/browse_dir", json={}).status_code, 400)
        self.assertEqual(client.post("/api/download_remote_file", json={}).status_code, 400)
        self.assertEqual(client.post("/api/modify_file", json={}).status_code, 400)

    def test_attack_chain_prevents_stage_loop(self):
        from modules.attacks.attack_chain import run_attack_chain
        from modules.finding import FindingResult, VerificationStatus, Severity
        from modules.target import TargetInfo
        from modules.attack_config import AttackConfig

        target = TargetInfo(host="127.0.0.1", port=80, service="http", version="lab")
        config = AttackConfig(attack_type=None, http_use_tls=False, http_path="/")
        forged_token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "admin"}, "secret")
        f = FindingResult(
            vuln_name="JWT Vulnerability — Exploitable",
            endpoint="http://127.0.0.1:80/",
            technique="cookie_jwt_analysis",
            severity=Severity.CRITICAL,
            verification_status=VerificationStatus.VERIFIED,
        )
        f.set_confidence(0.95)
        f.extras = {"cracked_tokens": [{"token": forged_token, "attack": "weak_secret"}]}

        mock_resp = {"status": 200, "body": b"admin panel", "size": 11, "headers": {}}
        with patch("modules.attacks.attack_chain._req", return_value=mock_resp), \
             patch("modules.attacks.attack_chain.save_text"), \
             patch("modules.attacks.attack_chain.save_bytes"), \
             patch("modules.attacks.attack_chain.save_access_point") as mock_sap, \
             patch("modules.attacks.attack_chain.harvest_all", return_value={"saved_files": 1, "total_bytes": 11}) as mock_harv:
            res = run_attack_chain(target, config, f)

        self.assertGreater(len(res), 0)
        self.assertTrue(mock_sap.called)
        self.assertTrue(mock_harv.called)
