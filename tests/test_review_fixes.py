"""Regression tests for the 1.2 scope and monitoring review."""
from __future__ import annotations

import copy
import http.client
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import app
import db
import scanner


class Fixture(BaseHTTPRequestHandler):
    hits = []
    def do_GET(self):
        Fixture.hits.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/should-not-follow")
        elif self.path == "/large":
            self.send_response(200)
        else:
            self.send_response(404)
        self.end_headers()
        if self.path == "/large":
            self.wfile.write(b"x" * (scanner.MAX_BODY_BYTES + 1))
    def log_message(self, *args):
        pass


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class ReviewFixes(unittest.TestCase):
    def test_origin_normalization(self):
        self.assertEqual(scanner.normalize_target("http://Example.COM:8088/a"),
                         ("example.com", "http://example.com:8088"))
        self.assertEqual(scanner.normalize_target("http://[::1]:8088"), ("::1", "http://[::1]:8088"))
        self.assertEqual(scanner.normalize_target("https://example.com:443"), ("example.com", "https://example.com"))
        for value in ("https://u:p@example.com", "http://a..example.com", "http://example.com:0"):
            with self.assertRaises(ValueError):
                scanner.normalize_target(value)

    def test_discovered_paths_stay_on_exact_origin(self):
        base = "https://lab.test:8443"
        self.assertEqual(scanner._normalize_path("/app.js", base, "lab.test"), "/app.js")
        for value in ("https://other.lab.test:8443/app.js", "https://lab.test/app.js",
                      "http://lab.test:8443/app.js", "https://lab.test:8443//outside.test/app.js"):
            self.assertIsNone(scanner._normalize_path(value, base, "lab.test"))

    def test_redirect_and_response_cap(self):
        Fixture.hits = []
        server, thread = serve(Fixture)
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            status, _, _, _, err = scanner._fetch_url(base + "/redirect")
            self.assertEqual(status, 302)
            self.assertIn("Redirect not followed", err)
            self.assertEqual(Fixture.hits, ["/redirect"])
            status, _, _, body, err = scanner._fetch_url(base + "/large")
            self.assertEqual(status, 200)
            self.assertEqual(len(body), scanner.MAX_BODY_BYTES)
            self.assertIn("body cap", err)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_subdomain_probe_remains_opt_in_and_reachable(self):
        def fetch(url, **kwargs):
            status = 404 if url.endswith(("robots.txt", "sitemap.xml")) else 200
            return status, url, {}, "", None
        with patch.object(scanner, "resolve_dns", return_value={"ips": ["192.0.2.1"], "error": None}), \
             patch.object(scanner, "fetch_crtsh_subdomains", return_value=(["api.example.com"], None)), \
             patch.object(scanner, "probe_subdomain_list", return_value={"api.example.com": {"status_code": 200}}) as probe, \
             patch.object(scanner, "_fetch_url", side_effect=fetch):
            default = scanner.run_scan("https://example.com")
            probe.assert_not_called()
            self.assertTrue(default["scan_health"]["complete"])
            selected = scanner.run_scan("https://example.com", probe_subs=True)
            probe.assert_called_once_with(["api.example.com"])
            self.assertIn("api.example.com", selected["subdomain_probes"])

    def test_failed_primary_scan_is_incomplete_without_downgrade(self):
        with patch.object(scanner, "resolve_dns", return_value={"ips": [], "error": "DNS failed"}), \
             patch.object(scanner, "_fetch_url", side_effect=lambda url, **kw: (None, url, {}, "", "timeout")) as fetch:
            result = scanner.run_scan("https://lab.test:8443", use_crtsh=False)
            self.assertFalse(result["scan_health"]["complete"])
            self.assertTrue(all(c.args[0].startswith("https://lab.test:8443/") for c in fetch.call_args_list))

    def test_comparable_baseline_and_manual_diff(self):
        current = {"scan_origin": "http://lab.test:8088", "scan_profile": {"fetch_js": True},
                   "scan_health": {"complete": True}}
        incomplete = copy.deepcopy(current)
        incomplete["scan_health"]["complete"] = False
        mismatch = copy.deepcopy(current)
        mismatch["scan_profile"]["fetch_js"] = False
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.sqlite"
            good_id = db.save_snapshot(current["scan_origin"], current, db_path=path)
            bad_id = db.save_snapshot(current["scan_origin"], incomplete, db_path=path)
            db.save_snapshot(current["scan_origin"], mismatch, db_path=path)
            baseline = db.get_latest_comparable_snapshot(current["scan_origin"], current, db_path=path)
            self.assertEqual(baseline["id"], good_id)
            with self.assertRaises(ValueError):
                db.compute_diff(baseline, db.get_snapshot(bad_id, db_path=path))
            self.assertIsNone(db.get_latest_comparable_snapshot(current["scan_origin"], incomplete, db_path=path))

    def test_incomplete_watch_does_not_alert(self):
        watch = {"id": 1, "target": "http://lab.test:8088", "use_crtsh": False,
                 "fetch_js": False, "probe_subs": False}
        result = {"scan_origin": watch["target"], "scan_profile": {},
                  "scan_health": {"complete": False, "errors": ["timeout"]}}
        with patch.object(scanner, "run_scan", return_value=result) as scan, \
             patch.object(db, "get_latest_comparable_snapshot", return_value=None), \
             patch.object(db, "save_snapshot", return_value=2) as save, \
             patch.object(db, "get_snapshot", return_value={}), \
             patch.object(db, "update_watch_state") as update, \
             patch.object(db, "create_alert") as alert:
            output = app.execute_watch(watch)
            self.assertEqual(scan.call_args.args[0], watch["target"])
            self.assertEqual(save.call_args.args[0], watch["target"])
            self.assertEqual(output["status"], "incomplete")
            self.assertEqual(update.call_args.kwargs["status"], "incomplete")
            alert.assert_not_called()

    def test_legacy_watch_does_not_guess_origin(self):
        with patch.object(scanner, "run_scan") as scan, patch.object(db, "update_watch_state"):
            result = app.execute_watch({"id": 1, "target": "lab.test"})
            self.assertFalse(result["ok"])
            scan.assert_not_called()

    def test_local_api_scope_and_authorization(self):
        server, thread = serve(app.ReconDiffHandler)
        port = server.server_port
        def request(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()
        try:
            self.assertEqual(request("GET", "/api/health")[0], 200)
            self.assertEqual(request("GET", "/api/health", headers={"Host": "other.test"})[0], 403)
            self.assertEqual(request("POST", "/api/demo", headers={"Origin": "https://other.test"})[0], 403)
            with patch.object(scanner, "run_scan") as scan:
                payload = json.dumps({"target": "http://127.0.0.1:8088", "authorized": "false"})
                self.assertEqual(request("POST", "/api/scan", payload, {"Content-Type": "application/json"})[0], 400)
                scan.assert_not_called()
            with patch.object(db, "create_watch", return_value=7) as create, patch.object(db, "get_watch", return_value={}):
                payload = json.dumps({"target": "http://127.0.0.1:8088", "authorized": True, "run_now": False})
                self.assertEqual(request("POST", "/api/watches", payload, {"Content-Type": "application/json"})[0], 201)
                self.assertEqual(create.call_args.args[0], "http://127.0.0.1:8088")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
