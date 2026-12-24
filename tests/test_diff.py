"""Automated tests for ReconDiff v1.1 (diff engine, watches, alerts, probes, safety)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app
import db
import scanner


class TestReconDiff(unittest.TestCase):
    def test_normalize_and_scope(self) -> None:
        host, base = scanner.normalize_target("Example.COM:8443/login")
        self.assertEqual(host, "example.com")
        self.assertEqual(base, "https://example.com:8443")
        self.assertTrue(scanner.is_in_scope("api.example.com", "example.com"))
        self.assertFalse(scanner.is_in_scope("evil-example.com", "example.com"))

        with self.assertRaises(ValueError):
            scanner.normalize_target("ftp://example.com")

    def test_webhook_validation(self) -> None:
        self.assertEqual(scanner.validate_webhook_url(""), "")
        self.assertEqual(
            scanner.validate_webhook_url("https://hooks.example.com/abc"),
            "https://hooks.example.com/abc",
        )
        with self.assertRaises(ValueError):
            scanner.validate_webhook_url("http://insecure.example.com/hook")

    def test_secret_redaction_never_leaks_raw_token(self) -> None:
        fake_key = "AKIA1234567890ABCDEF"
        alerts = scanner.scan_for_secrets(f"const k = '{fake_key}';", "/app.js")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["kind"], "AWS Access Key ID")
        self.assertNotIn(fake_key, alerts[0]["preview"])
        self.assertIn("AKIA******EF", alerts[0]["preview"])

    def test_static_path_traversal_blocked(self) -> None:
        self.assertIsNotNone(app._safe_static_path("/index.html"))
        self.assertIsNone(app._safe_static_path("/../app.py"))
        self.assertIsNone(app._safe_static_path("/../../etc/passwd"))

    def test_sqlite_demo_diff_and_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            ids = db.seed_demo_data(db_path=db_path)
            old_snap = db.get_snapshot(ids["old_id"], db_path=db_path)
            new_snap = db.get_snapshot(ids["new_id"], db_path=db_path)
            assert old_snap and new_snap

            diff = db.compute_diff(old_snap, new_snap)
            self.assertIn("staging-api.demo-app.example.local", diff["subdomains"]["added"])
            self.assertIn("/api/v2/users/export", diff["js_routes"]["added"])
            self.assertTrue(len(diff["subdomain_probe_changes"]) >= 2)
            self.assertEqual(len(diff["secret_alerts"]["added"]), 1)

            alerts = db.list_alerts(db_path=db_path)
            self.assertEqual(len(alerts), 1)
            self.assertFalse(alerts[0]["seen"])
            self.assertEqual(db.mark_all_alerts_seen(db_path=db_path), 1)

            md = db.diff_to_markdown(diff)
            self.assertIn("Subdomain Live Probe Changes", md)

    def test_watch_scheduling_and_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "watch.db"
            wid = db.create_watch("example.com", interval_minutes=60, db_path=db_path)
            due_initial = db.due_watches(db_path=db_path)
            self.assertEqual(len(due_initial), 1)

            now = datetime.now(timezone.utc)
            db.update_watch_state(
                wid,
                status="no-change",
                changes=0,
                last_run_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                db_path=db_path,
            )
            self.assertEqual(len(db.due_watches(now_dt=now + timedelta(minutes=30), db_path=db_path)), 0)
            self.assertEqual(len(db.due_watches(now_dt=now + timedelta(minutes=61), db_path=db_path)), 1)

            toggled = db.toggle_watch(wid, db_path=db_path)
            assert toggled
            self.assertFalse(toggled["enabled"])
            self.assertEqual(len(db.due_watches(now_dt=now + timedelta(minutes=120), db_path=db_path)), 0)


if __name__ == "__main__":
    unittest.main()
