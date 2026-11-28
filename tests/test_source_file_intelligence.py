"""
Tests for modules/attacks/source_file_intelligence.py
=====================================================
Covers:
 - parse_references: HTML src/href, PHP include, absolute URLs, WP paths
 - generate_variants: version siblings, min/non-min, sibling files
 - build_path_wordlist: segment extraction
 - _assess_sensitivity: config files, credentials, SQL dump, JS secrets
 - download_references: mocked HTTP responses
 - probe_relative_paths: mocked HTTP responses
 - smart_dir_bruteforce: mocked HTTP responses
 - run_on_file: full pipeline mocked
 - run: no-files and with-files paths
 - Registry, enum, dispatch wiring
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch, mock_open

# ---------------------------------------------------------------------------
# Project root on sys.path
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(__file__)
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _make_target(host="testhost.local", port=80, service="http"):
    from modules.target import TargetInfo
    return TargetInfo(host=host, port=port, service=service, version="")


def _make_config(tls=False):
    from modules.attack_config import AttackConfig
    return AttackConfig(attack_type=None, http_use_tls=tls)


def _null_resp(status=404):
    return {"status": status, "body": b"", "size": 0, "headers": {}}


def _ok_resp(body=b"<html>content</html>", status=200):
    return {"status": status, "body": body, "size": len(body), "headers": {}}


# ---------------------------------------------------------------------------
# 1. Reference Parsing
# ---------------------------------------------------------------------------

class TestParseReferences(unittest.TestCase):

    def _parse(self, content, base="http://test.local"):
        from modules.attacks.source_file_intelligence import parse_references
        return parse_references(content, base)

    def test_parses_src_attributes(self):
        html = '<script src="/js/app.js"></script>'
        refs = self._parse(html)
        self.assertIn("/js/app.js", refs["relative"])

    def test_parses_href_attributes(self):
        html = '<link href="/css/style.css" rel="stylesheet">'
        refs = self._parse(html)
        self.assertIn("/css/style.css", refs["relative"])

    def test_parses_absolute_urls(self):
        html = '<script src="https://cdn.example.com/v05/js/bundle.js"></script>'
        refs = self._parse(html)
        self.assertTrue(any("cdn.example.com" in u for u in refs["absolute"]))

    def test_parses_php_include(self):
        php = "<?php include('config/database.php'); ?>"
        refs = self._parse(php)
        self.assertIn("config/database.php", refs["php_inc"])

    def test_parses_php_require_once(self):
        php = "require_once('/var/www/html/wp-config.php');"
        refs = self._parse(php)
        self.assertIn("/var/www/html/wp-config.php", refs["php_inc"])

    def test_parses_wp_paths(self):
        html = '<link href="/wp-content/themes/mytheme/style.css">'
        refs = self._parse(html)
        self.assertTrue(any("wp-content" in p for p in refs["wp_paths"]))

    def test_deduplicates_refs(self):
        html = '<script src="/js/app.js"></script><script src="/js/app.js"></script>'
        refs = self._parse(html)
        self.assertEqual(refs["relative"].count("/js/app.js"), 1)

    def test_ignores_data_uris(self):
        html = '<img src="data:image/png;base64,ABC">'
        refs = self._parse(html)
        self.assertEqual(len(refs["absolute"]), 0)

    def test_parses_html_comment_refs(self):
        html = "<!-- staging: https://staging.example.com/api/v1 -->"
        refs = self._parse(html)
        self.assertTrue(any("staging.example.com" in u for u in refs["absolute"]))

    def test_parses_action_attribute(self):
        html = '<form action="/submit/data">'
        refs = self._parse(html)
        self.assertIn("/submit/data", refs["relative"])

    def test_jio_style_cdn_urls(self):
        """Real-world pattern from jio.com extracted files."""
        html = (
            "<link rel='stylesheet' href='https://myjiostatic.cdn.jio.com/jiostaticresources/v05/css/style.min.css?version=7.58'>\n"
            "<script src='https://myjiostatic.cdn.jio.com/jiostaticresources/v05/js/sites-bundle.js?version=7.58'></script>"
        )
        refs = self._parse(html)
        cdn_urls = [u for u in refs["absolute"] if "cdn.jio.com" in u]
        self.assertGreaterEqual(len(cdn_urls), 2)


# ---------------------------------------------------------------------------
# 2. Variant generation
# ---------------------------------------------------------------------------

class TestGenerateVariants(unittest.TestCase):

    def _variants(self, urls):
        from modules.attacks.source_file_intelligence import generate_variants
        return generate_variants(urls)

    def test_version_dir_variants(self):
        urls = ["https://cdn.example.com/jiostaticresources/v05/js/bundle.js"]
        variants = self._variants(urls)
        # Should generate v02, v03, v04, v05, v06, v07, v08
        self.assertTrue(any("/v03/" in v for v in variants))
        self.assertTrue(any("/v07/" in v for v in variants))

    def test_min_js_to_non_min(self):
        urls = ["https://cdn.example.com/js/app.min.js"]
        variants = self._variants(urls)
        self.assertTrue(any("app.js" in v and ".min." not in v for v in variants))

    def test_non_min_to_min(self):
        urls = ["https://cdn.example.com/js/app.js"]
        variants = self._variants(urls)
        self.assertTrue(any("app.min.js" in v for v in variants))

    def test_sibling_config_files(self):
        urls = ["https://cdn.example.com/js/app.js"]
        variants = self._variants(urls)
        self.assertTrue(any("config.json" in v or "config.js" in v for v in variants))

    def test_no_crash_on_empty_list(self):
        from modules.attacks.source_file_intelligence import generate_variants
        result = generate_variants([])
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 0)

    def test_deduplicates_variants(self):
        urls = [
            "https://cdn.example.com/js/app.js",
            "https://cdn.example.com/js/app.js",
        ]
        variants = self._variants(urls)
        # No duplication
        self.assertEqual(len(variants), len(set(variants)))


# ---------------------------------------------------------------------------
# 3. Path wordlist building
# ---------------------------------------------------------------------------

class TestBuildPathWordlist(unittest.TestCase):

    def test_extracts_path_segments(self):
        from modules.attacks.source_file_intelligence import build_path_wordlist
        refs = {
            "relative": ["/api/v1/users", "/admin/dashboard"],
            "absolute": ["https://example.com/static/js/main.js"],
            "php_inc": [],
            "wp_paths": ["/wp-content/themes/mytheme"],
        }
        wl = build_path_wordlist(refs)
        self.assertIn("api", wl)
        self.assertIn("admin", wl)
        self.assertIn("wp-content", wl)

    def test_includes_common_sensitive_words(self):
        from modules.attacks.source_file_intelligence import build_path_wordlist
        wl = build_path_wordlist({"relative": [], "absolute": [], "php_inc": [], "wp_paths": []})
        self.assertIn("admin", wl)
        self.assertIn("backup", wl)
        self.assertIn("uploads", wl)

    def test_respects_max_length(self):
        from modules.attacks.source_file_intelligence import build_path_wordlist, MAX_DIR_PROBES
        big_refs = {
            "relative": [f"/path/{i}" for i in range(1000)],
            "absolute": [], "php_inc": [], "wp_paths": [],
        }
        wl = build_path_wordlist(big_refs)
        self.assertLessEqual(len(wl), MAX_DIR_PROBES)


# ---------------------------------------------------------------------------
# 4. Sensitivity assessment
# ---------------------------------------------------------------------------

class TestAssessSensitivity(unittest.TestCase):

    def _assess(self, path, content=""):
        from modules.attacks.source_file_intelligence import _assess_sensitivity
        return _assess_sensitivity(path, content)

    def test_env_file_is_sensitive(self):
        result = self._assess("/.env", "DB_PASSWORD=secret123")
        self.assertEqual(result, "configuration_file")

    def test_wp_config_is_sensitive(self):
        result = self._assess("/wp-config.php", "<?php define('DB_PASSWORD', 'xyz');")
        self.assertEqual(result, "configuration_file")

    def test_backup_and_sourcemap_sensitivity(self):
        self.assertEqual(self._assess("/wp-config.php.bak", "<?php"), "backup_file")
        self.assertEqual(self._assess("/style.min.css.map", '{"version":3,"mappings":"AAAA"}'), "source_map_leak")

    def test_credentials_in_content(self):
        result = self._assess("/config.txt", "DB_PASSWORD=supersecret")
        self.assertEqual(result, "credentials_or_secrets")

    def test_private_key_in_content(self):
        result = self._assess("/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nABC123")
        self.assertEqual(result, "credentials_or_secrets")

    def test_sql_dump(self):
        result = self._assess("/dump.sql", "CREATE TABLE users (id INT); INSERT INTO users VALUES (1);")
        self.assertEqual(result, "sql_dump")

    def test_php_database_code(self):
        result = self._assess("/db.php", "<?php $db = mysqli_connect($host, $user, $pass); ?>")
        self.assertEqual(result, "php_database_code")

    def test_js_with_api_key(self):
        result = self._assess("/config.js", "const apiKey = 'AIzaSyB1234567890abcdefg';")
        self.assertEqual(result, "javascript_secrets")

    def test_harmless_js(self):
        result = self._assess("/utils.js", "function add(a, b) { return a + b; }")
        self.assertEqual(result, "")

    def test_harmless_html(self):
        result = self._assess("/index.html", "<html><body>Hello World</body></html>")
        self.assertEqual(result, "")


# ---------------------------------------------------------------------------
# 5. Download references (mocked HTTP)
# ---------------------------------------------------------------------------

class TestDownloadReferences(unittest.TestCase):

    def test_downloads_same_host_200(self):
        from modules.attacks.source_file_intelligence import download_references
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req, \
                 patch("modules.attacks.source_file_intelligence.host_dir", return_value=tmpdir):
                mock_req.return_value = {
                    "status": 200,
                    "body": b"DB_PASSWORD=secret",
                    "size": 18,
                    "headers": {},
                }
                urls = [f"http://{target.host}:{target.port}/config.php"]
                findings = download_references(urls, target, config, tmpdir, counter)

        # Should detect sensitive file
        self.assertGreater(len(findings), 0)
        self.assertIn("config.php", findings[0].vuln_name)

    def test_skips_404_responses(self):
        from modules.attacks.source_file_intelligence import download_references
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _null_resp(404)
                urls = [f"http://{target.host}/missing.php"]
                findings = download_references(urls, target, config, tmpdir, counter)

        self.assertEqual(len(findings), 0)

    def test_skips_image_extensions(self):
        from modules.attacks.source_file_intelligence import download_references
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _ok_resp(b"PNG DATA")
                urls = ["https://cdn.example.com/image.png"]
                findings = download_references(urls, target, config, tmpdir, counter)

        # Images should be skipped
        mock_req.assert_not_called()
        self.assertEqual(len(findings), 0)

    def test_respects_max_download_urls(self):
        from modules.attacks.source_file_intelligence import download_references, MAX_DOWNLOAD_URLS
        target = _make_target()
        config = _make_config()
        counter = [0]

        # Generate more URLs than the cap
        urls = [f"http://{target.host}/file{i}.php" for i in range(MAX_DOWNLOAD_URLS + 50)]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _null_resp(404)
                download_references(urls, target, config, tmpdir, counter)

        # Should only have called _req for up to MAX_DOWNLOAD_URLS
        self.assertLessEqual(mock_req.call_count, MAX_DOWNLOAD_URLS)


# ---------------------------------------------------------------------------
# 6. Relative path probing (mocked)
# ---------------------------------------------------------------------------

class TestProbeRelativePaths(unittest.TestCase):

    def test_200_path_generates_finding(self):
        from modules.attacks.source_file_intelligence import probe_relative_paths
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = {
                    "status": 200,
                    "body": b"DB_PASSWORD=open",
                    "size": 16,
                    "headers": {},
                }
                findings = probe_relative_paths(["/config.php"], target, config, tmpdir, counter)

        self.assertGreater(len(findings), 0)
        self.assertIn("/config.php", findings[0].endpoint)

    def test_404_path_no_finding(self):
        from modules.attacks.source_file_intelligence import probe_relative_paths
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _null_resp(404)
                findings = probe_relative_paths(["/missing.php"], target, config, tmpdir, counter)

        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# 7. Smart directory brute-force (mocked)
# ---------------------------------------------------------------------------

class TestSmartDirBruteforce(unittest.TestCase):

    def test_200_generates_open_finding(self):
        from modules.attacks.source_file_intelligence import smart_dir_bruteforce
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _ok_resp(b"Directory listing")
                findings = smart_dir_bruteforce(["admin"], target, config, tmpdir, counter)

        open_findings = [f for f in findings if "OPEN" in f.vuln_name]
        self.assertGreater(len(open_findings), 0)

    def test_403_generates_forbidden_finding(self):
        from modules.attacks.source_file_intelligence import smart_dir_bruteforce
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = {
                    "status": 403, "body": b"Forbidden", "size": 9, "headers": {}
                }
                findings = smart_dir_bruteforce(["secret"], target, config, tmpdir, counter)

        forbidden = [f for f in findings if "FORBIDDEN" in f.vuln_name]
        self.assertGreater(len(forbidden), 0)

    def test_no_hits_no_findings(self):
        from modules.attacks.source_file_intelligence import smart_dir_bruteforce
        target = _make_target()
        config = _make_config()
        counter = [0]

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req:
                mock_req.return_value = _null_resp(404)
                findings = smart_dir_bruteforce(["nothing"], target, config, tmpdir, counter)

        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# 8. run_on_file: full pipeline (mocked)
# ---------------------------------------------------------------------------

class TestRunOnFile(unittest.TestCase):

    def test_run_on_html_file_returns_findings(self):
        from modules.attacks.source_file_intelligence import run_on_file
        target = _make_target()
        config = _make_config()

        html = (
            "<html>\n"
            "  <script src='https://cdn.example.com/v05/js/bundle.js'></script>\n"
            "  <link href='/css/main.css'>\n"
            "  <?php include('config.php'); ?>\n"
            "</html>"
        )

        with tempfile.NamedTemporaryFile(suffix=".html", mode="w", delete=False) as fh:
            fh.write(html)
            tmpfile = fh.name

        try:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req, \
                 patch("modules.attacks.source_file_intelligence.ensure_dir", return_value=tempfile.gettempdir()), \
                 patch("modules.attacks.source_file_intelligence.host_dir", return_value=tempfile.gettempdir()):
                mock_req.return_value = _null_resp(404)
                # Cross-origin download via urllib — patch that too
                import urllib.request
                with patch("urllib.request.urlopen") as mock_ul:
                    mock_ul.side_effect = Exception("blocked")
                    findings = run_on_file(tmpfile, target, config)
        finally:
            os.unlink(tmpfile)

        # At minimum the summary finding should be returned
        self.assertGreaterEqual(len(findings), 1)
        summary = findings[0]
        self.assertIn("Source File Intelligence", summary.vuln_name)

    def test_run_on_file_nonexistent_returns_empty(self):
        from modules.attacks.source_file_intelligence import run_on_file
        target = _make_target()
        config = _make_config()
        result = run_on_file("/tmp/does_not_exist_xyz.html", target, config)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 0)

    def test_depth_cap_prevents_recursion_beyond_limit(self):
        from modules.attacks.source_file_intelligence import run_on_file, RECURSIVE_DEPTH_CAP
        target = _make_target()
        config = _make_config()

        with tempfile.NamedTemporaryFile(suffix=".html", mode="w", delete=False) as fh:
            fh.write("<html></html>")
            tmpfile = fh.name
        try:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req, \
                 patch("modules.attacks.source_file_intelligence.ensure_dir", return_value=tempfile.gettempdir()), \
                 patch("modules.attacks.source_file_intelligence.host_dir", return_value=tempfile.gettempdir()):
                mock_req.return_value = _null_resp(404)
                # Call at exactly the depth cap — should still work
                result = run_on_file(tmpfile, target, config, depth=RECURSIVE_DEPTH_CAP)
                self.assertIsInstance(result, list)
                # Call beyond cap — should return []
                result_over = run_on_file(tmpfile, target, config, depth=RECURSIVE_DEPTH_CAP + 1)
                self.assertEqual(result_over, [])
        finally:
            os.unlink(tmpfile)

    def test_wp_config_php_parsing(self):
        """Simulate parsing a wp-config.php extracted from a real site."""
        from modules.attacks.source_file_intelligence import run_on_file
        target = _make_target("example.com", 80)
        config = _make_config()

        wp_config = (
            "<?php\n"
            "define('DB_NAME', 'wordpress');\n"
            "define('DB_USER', 'wp_user');\n"
            "define('DB_PASSWORD', 'SuperSecret123!');\n"
            "define('DB_HOST', 'localhost');\n"
            "require_once(ABSPATH . 'wp-settings.php');\n"
        )

        with tempfile.NamedTemporaryFile(suffix=".php", mode="w", delete=False) as fh:
            fh.write(wp_config)
            tmpfile = fh.name

        try:
            with patch("modules.attacks.source_file_intelligence._req") as mock_req, \
                 patch("modules.attacks.source_file_intelligence.ensure_dir", return_value=tempfile.gettempdir()), \
                 patch("modules.attacks.source_file_intelligence.host_dir", return_value=tempfile.gettempdir()):
                mock_req.return_value = _null_resp(404)
                findings = run_on_file(tmpfile, target, config)
        finally:
            os.unlink(tmpfile)

        self.assertGreaterEqual(len(findings), 1)
        # Summary finding should capture PHP includes
        summary = findings[0]
        self.assertIn("wp-settings.php", summary.extras.get("php_includes", []))

    def test_cdn_js_asset_recursively_analyzed_and_finds_source_maps_and_local_paths(self):
        """Parse jio-style HTML -> generate variants (.map, version siblings) & probe CDN paths locally."""
        from modules.attacks.source_file_intelligence import parse_references, collect_local_probe_paths, generate_variants
        html = (
            "<link rel='stylesheet' href='https://myjiostatic.cdn.jio.com/jiostaticresources/v05/css/style.min.css?version=7.58'>\n"
            "<script src='https://myjiostatic.cdn.jio.com/jiostaticresources/v05/js/sites-bundle.js?version=7.58'></script>\n"
            "<!-- <script type='text/javascript' src='/jiostaticresources/js/googleAnalytics.min.js?version=7.58'></script> -->\n"
            "<li onclick=\"window.location.href='/jcms/international-services/'\"></li>\n"
        )
        refs = parse_references(html)
        self.assertIn("/jcms/international-services/", refs["relative"])
        self.assertIn("/jiostaticresources/js/googleAnalytics.min.js", refs["relative"])

        variants = generate_variants(refs["absolute"])
        self.assertTrue(any("style.min.css.map" in v for v in variants))
        self.assertTrue(any("sites-bundle.js.map" in v for v in variants))
        self.assertTrue(any("/v04/" in v for v in variants))

        local_probes = collect_local_probe_paths(refs, source_file_path="wp-config.php")
        self.assertIn("/jcms/", local_probes)
        self.assertIn("/jiostaticresources/v05/css/style.min.css", local_probes)
        self.assertIn("/wp-config.php.bak", local_probes)


# ---------------------------------------------------------------------------
# 9. run() – standard entry point
# ---------------------------------------------------------------------------

class TestRun(unittest.TestCase):

    def test_run_no_downloads_returns_no_input_finding(self):
        from modules.attacks.source_file_intelligence import run
        target = _make_target("unknown.host", 80)
        config = _make_config()

        with patch("modules.attacks.source_file_intelligence.host_dir", return_value="/nonexistent/xyz"):
            findings = run(target, config)

        self.assertEqual(len(findings), 1)
        self.assertIn("No Input Files", findings[0].vuln_name)

    def test_run_iterates_saved_files(self):
        from modules.attacks.source_file_intelligence import run
        target = _make_target()
        config = _make_config()

        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a dummy saved file containing a reference so summary finding is produced
            test_file = os.path.join(tmpdir, "index.html")
            with open(test_file, "w") as fh:
                fh.write("<html><body><a href='/admin/'>Admin</a></body></html>")

            with patch("modules.attacks.source_file_intelligence.host_dir", return_value=tmpdir), \
                 patch("modules.attacks.source_file_intelligence._req") as mock_req, \
                 patch("modules.attacks.source_file_intelligence.ensure_dir", return_value=tmpdir):
                mock_req.return_value = _null_resp(404)
                findings = run(target, config)

        # At least one finding (the summary) should be returned
        self.assertGreaterEqual(len(findings), 1)


# ---------------------------------------------------------------------------
# 10. Registry and enum wiring
# ---------------------------------------------------------------------------

class TestRegistryWiring(unittest.TestCase):

    def test_source_file_intel_in_attack_type_enum(self):
        from modules.attack_menu import AttackType
        self.assertTrue(hasattr(AttackType, "SOURCE_FILE_INTEL"))
        self.assertEqual(AttackType.SOURCE_FILE_INTEL.value, "source_file_intel")

    def test_source_file_intel_in_http_service_attacks(self):
        from modules.attack_menu import AttackType
        from modules.attack_registry import get_attacks
        http_attacks = get_attacks("http")
        self.assertIn(AttackType.SOURCE_FILE_INTEL, http_attacks)

    def test_source_file_intel_in_https_service_attacks(self):
        from modules.attack_menu import AttackType
        from modules.attack_registry import get_attacks
        https_attacks = get_attacks("https")
        self.assertIn(AttackType.SOURCE_FILE_INTEL, https_attacks)

    def test_source_file_intel_has_label(self):
        from modules.attack_menu import AttackType
        from modules.attack_registry import ATTACK_LABELS
        self.assertIn(AttackType.SOURCE_FILE_INTEL, ATTACK_LABELS)
        label = ATTACK_LABELS[AttackType.SOURCE_FILE_INTEL]
        self.assertIn("Source", label)

    def test_source_file_intel_in_main_dispatch(self):
        from modules.attack_menu import AttackType
        from main import DISPATCH
        self.assertIn(AttackType.SOURCE_FILE_INTEL, DISPATCH)

    def test_source_file_intel_dispatch_callable(self):
        from modules.attack_menu import AttackType
        from main import DISPATCH
        fn = DISPATCH[AttackType.SOURCE_FILE_INTEL]
        self.assertTrue(callable(fn))

    def test_source_file_intel_in_full_auto_brief(self):
        from modules.attack_menu import AttackType
        from modules.attacks.full_auto import _ATTACK_BRIEF
        self.assertIn(AttackType.SOURCE_FILE_INTEL, _ATTACK_BRIEF)
        brief = _ATTACK_BRIEF[AttackType.SOURCE_FILE_INTEL]
        self.assertGreater(len(brief), 10)

    def test_web_gui_all_attacks_includes_source_file_intel(self):
        """server.py /api/all_attacks 'web' category should contain SOURCE_FILE_INTEL."""
        import main
        main._setup_web_gui_package()
        from web_gui.server import create_app
        client = create_app().test_client()
        res = client.get("/api/all_attacks")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        web_ids = [a["id"] for a in data["categories"]["web"]["attacks"]]
        self.assertIn("source_file_intel", web_ids)

    def test_attack_config_and_full_auto_tls_wired(self):
        from modules.attack_menu import AttackType
        from modules.attack_config import _DISPATCH as CFG_DISPATCH
        from modules.attacks.full_auto import _auto_config
        from modules.target import TargetInfo

        self.assertIn(AttackType.SOURCE_FILE_INTEL, CFG_DISPATCH)
        self.assertIn(AttackType.COOKIE_JWT, CFG_DISPATCH)

        https_target = TargetInfo(host="example.com", port=443, service="https", version="")
        cfg = _auto_config(AttackType.SOURCE_FILE_INTEL, https_target, None, [], "test.log")
        self.assertTrue(cfg.http_use_tls)

    def test_web_gui_file_intel_route_validation_and_execution(self):
        import main
        main._setup_web_gui_package()
        from web_gui.server import create_app
        client = create_app().test_client()

        # Missing fields
        self.assertEqual(client.post("/api/file_intel", json={}).status_code, 400)
        self.assertEqual(client.post("/api/file_intel", json={"file_path": "a.txt"}).status_code, 400)
        # Path traversal rejected
        self.assertEqual(
            client.post("/api/file_intel", json={"file_path": "../../etc/passwd", "host": "example.com"}).status_code,
            400,
        )
        # Valid downloads dir path starts job
        with tempfile.TemporaryDirectory() as tmpdir:
            host_sub = os.path.join(tmpdir, "example.com")
            os.makedirs(host_sub, exist_ok=True)
            fpath = os.path.join(host_sub, "index.html")
            with open(fpath, "w") as fh:
                fh.write("<script src='/app.js'></script>")

            with patch("modules.downloads.DEFAULT_DOWNLOAD_DIR", tmpdir), \
                 patch("web_gui.server.runner.run_in_thread") as mock_thread:
                res = client.post(
                    "/api/file_intel",
                    json={"file_path": "downloads/example.com/index.html", "host": "example.com"},
                )
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.get_json()["status"], "started")
                mock_thread.assert_called_once()

        # UI button & handler wired in template
        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        html = home.data.decode("utf-8")
        self.assertIn("btnAnalyzeFileRefs", html)
        self.assertIn("window.runFileIntel", html)


# ---------------------------------------------------------------------------
# 11. _is_valid_url helper
# ---------------------------------------------------------------------------

class TestIsValidUrl(unittest.TestCase):

    def _check(self, url):
        from modules.attacks.source_file_intelligence import _is_valid_url
        return _is_valid_url(url)

    def test_valid_http(self):
        self.assertTrue(self._check("http://example.com/path"))

    def test_valid_https_with_query(self):
        self.assertTrue(self._check("https://cdn.jio.com/v05/js/bundle.js?version=7.58"))

    def test_too_short(self):
        self.assertFalse(self._check("htt"))

    def test_data_uri(self):
        self.assertFalse(self._check("data:image/png;base64,ABC"))

    def test_empty(self):
        self.assertFalse(self._check(""))


# ---------------------------------------------------------------------------
# 12. Post-exploit integration: phase 4 hook
# ---------------------------------------------------------------------------

class TestPostExploitPhase4(unittest.TestCase):

    def test_post_exploit_calls_file_intel_on_saved_files(self):
        """harvest_all() phase 4 should call run_on_file for each saved file."""
        from modules.attacks.post_exploit import harvest_all
        target = _make_target()
        config = _make_config()
        access_method = {"method": "web_shell", "token": "tok123"}

        with tempfile.TemporaryDirectory() as tmpdir:
            def _fake_req(host, port, tls, path, **kwargs):
                if path == "/robots.txt":
                    return {"status": 200, "body": b"Disallow: /secret/", "size": 18, "headers": {}}
                return _null_resp(404)

            with patch("modules.attacks.post_exploit._req", side_effect=_fake_req), \
                 patch("modules.attacks.post_exploit.host_dir", return_value=tmpdir), \
                 patch("modules.attacks.post_exploit.ensure_dir", return_value=tmpdir), \
                 patch("modules.attacks.post_exploit.save_text"), \
                 patch("modules.attacks.source_file_intelligence.run_on_file") as mock_intel:
                mock_intel.return_value = []
                summary = harvest_all(target, config, access_method)

            self.assertEqual(summary["saved_files"], 1)
            mock_intel.assert_called_once()


if __name__ == "__main__":
    unittest.main()
