"""
Tests for the redesigned Web-Xploit GUI routes, parallel worker slot routing,
auto-recon, domain/CDN/owner info, CLI launch prompt, history, and backdoor memory.
"""
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


class TestWebGuiRedesign(unittest.TestCase):
    def setUp(self):
        import main
        main._setup_web_gui_package()
        from web_gui.server import create_app
        self.app = create_app()
        self.client = self.app.test_client()

    def test_index_has_all_redesign_sections_and_preserved_anchors(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # 3 vertical terminal panes
        self.assertIn('id="terminalOutput-0"', html)
        self.assertIn('id="terminalOutput-1"', html)
        self.assertIn('id="terminalOutput-2"', html)
        self.assertIn('class="terminal-split-3"', html)

        # Auto-recon, subdomains, domain details/owner, CDN check
        self.assertIn('id="autoReconPanel"', html)
        self.assertIn('id="domainInfoCard"', html)
        self.assertIn('id="subdomainsCard"', html)
        self.assertIn('id="dciOwnerChip"', html)

        # CLI prompt before Full Auto + parallel workers option
        self.assertIn('id="fullAutoModal"', html)
        self.assertIn('name="fullAutoMode"', html)
        self.assertIn('name="fullAutoWorkers"', html)

        # Past attacks & Backdoor memory & Parallel runner
        self.assertIn('id="view-history"', html)
        self.assertIn('id="view-backdoors"', html)
        self.assertIn('id="view-parallel"', html)

        # Preserved legacy test anchors
        self.assertIn('id="view-postaccess"', html)
        self.assertIn('id="btnAnalyzeFileRefs"', html)

        # JS exposes paRunModify and new handlers
        js_res = self.client.get("/static/app.js")
        self.assertEqual(js_res.status_code, 200)
        js = js_res.data.decode("utf-8")
        self.assertIn("window.paRunModify", js)
        self.assertIn("window.openFullAutoConfirm", js)
        self.assertIn("window.fireAllSelectedSlots", js)

    def test_domain_info_validation_and_collection(self):
        self.assertEqual(self.client.post("/api/domain_info", json={}).status_code, 400)

        from modules.subdomain_finder import WhoisInfo
        fake_rdap = WhoisInfo(
            registrar="Example Registrar LLC",
            creation_date="2020-01-01",
            expiration_date="2028-01-01",
            owner="Acme Corp",
            name_servers=["ns1.example.com"],
        )
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("104.16.1.1", 0))]), \
             patch("modules.subdomain_finder._rdap_lookup", return_value=fake_rdap), \
             patch("urllib.request.urlopen", side_effect=OSError("offline")), \
             patch("subprocess.run", side_effect=OSError("no binary")):
            res = self.client.post("/api/domain_info", json={"domain": "https://example.com/login"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["domain"], "example.com")
            self.assertTrue(data["is_cdn"])
            self.assertTrue(data["proxied"])
            self.assertEqual(data["whois"]["owner"], "Acme Corp")
            self.assertEqual(data["whois"]["registrar"], "Example Registrar LLC")

    def test_auto_recon_launches_three_parallel_workers(self):
        self.assertEqual(self.client.post("/api/auto_recon", json={}).status_code, 400)

        with patch("web_gui.server.runner.run_in_thread") as mock_thread:
            res = self.client.post("/api/auto_recon", json={"host": "example.com", "profile": "web"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["status"], "started")
            self.assertEqual(data["workers"], 3)
            self.assertEqual(mock_thread.call_count, 3)
            slots = [c.kwargs.get("slot") for c in mock_thread.call_args_list]
            self.assertEqual(slots, [0, 1, 2])

    def test_parallel_attack_explicit_tasks_and_full_auto_sharding(self):
        self.assertEqual(self.client.post("/api/parallel_attack", json={}).status_code, 400)

        with patch("web_gui.server.runner.run_in_thread") as mock_thread:
            res = self.client.post("/api/parallel_attack", json={
                "tasks": [
                    {"host": "127.0.0.1", "port": 80, "service": "http", "attack": "http_scanner", "slot": 0},
                    {"host": "127.0.0.1", "port": 80, "service": "http", "attack": "cookie_jwt", "slot": 1},
                    {"host": "127.0.0.1", "port": 80, "service": "http", "attack": "dir_map", "slot": 2},
                ]
            })
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(len(data["launched"]), 3)
            self.assertEqual(mock_thread.call_count, 3)
            self.assertEqual([c.kwargs.get("slot") for c in mock_thread.call_args_list], [0, 1, 2])

        # Parallel Full Auto sharded into 3 workers
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with patch("modules.downloads.DEFAULT_DOWNLOAD_DIR", tmp), \
                 patch("web_gui.server.runner.run_in_thread") as mock_thread:
                res2 = self.client.post("/api/parallel_attack", json={
                    "host": "127.0.0.1",
                    "port": 80,
                    "service": "http",
                    "workers": 3,
                })
                self.assertEqual(res2.status_code, 200)
                data2 = res2.get_json()
                self.assertEqual(data2["workers"], 3)
                self.assertEqual(mock_thread.call_count, 3)

    def test_launch_cli_dry_run(self):
        res = self.client.post("/api/launch_cli", json={"host": "example.com", "dry_run": True})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("main.py", data["command"])
        self.assertFalse(data["launched"])

    def test_history_and_backdoors_read_access_points_json(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            hdir = os.path.join(tmp, "demo.target")
            os.makedirs(hdir, exist_ok=True)
            ap_file = os.path.join(hdir, "access_points.json")
            with open(ap_file, "w", encoding="utf-8") as fh:
                json.dump([
                    {
                        "host": "demo.target",
                        "port": 443,
                        "method": "web_shell",
                        "timestamp": "2026-11-27T12:00:00",
                        "evidence": {"shell_path": "/uploads/shell.php"},
                    }
                ], fh)

            with patch("modules.downloads.DEFAULT_DOWNLOAD_DIR", tmp):
                h_res = self.client.get("/api/attack_history")
                self.assertEqual(h_res.status_code, 200)
                h_data = h_res.get_json()
                self.assertEqual(h_data["total_hosts"], 1)
                self.assertEqual(h_data["history"][0]["host"], "demo.target")
                self.assertEqual(h_data["history"][0]["access_points"], 1)

                b_res = self.client.get("/api/backdoors")
                self.assertEqual(b_res.status_code, 200)
                b_data = b_res.get_json()
                self.assertEqual(b_data["total"], 1)
                self.assertEqual(b_data["backdoors"][0]["method"], "web_shell")
                self.assertEqual(b_data["backdoors"][0]["evidence"]["shell_path"], "/uploads/shell.php")

    def test_runner_slot_routing_for_parallel_threads(self):
        from web_gui import runner
        q = runner.register_subscriber()
        try:
            def _worker(slot_num, text):
                print(text)

            t1 = runner.run_in_thread(_worker, 0, "hello-slot-zero", kind="test", slot=0)
            t2 = runner.run_in_thread(_worker, 2, "hello-slot-two", kind="test", slot=2)
            t1.join(timeout=3)
            t2.join(timeout=3)

            seen = []
            deadline = time.time() + 1.0
            while time.time() < deadline:
                try:
                    seen.append(q.get_nowait())
                except Exception:
                    break

            logs = {m.get("line"): m.get("slot") for m in seen if m.get("type") == "log"}
            self.assertEqual(logs.get("hello-slot-zero"), 0)
            self.assertEqual(logs.get("hello-slot-two"), 2)
        finally:
            runner.unregister_subscriber(q)


if __name__ == "__main__":
    unittest.main()
