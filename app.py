#!/usr/bin/env python3
"""ReconDiff — Local minimalist web app for attack-surface diffing & monitoring.

Run:
    python3 app.py              # Opens at http://127.0.0.1:8080
    python3 app.py --port 8090  # Custom port
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import db
import scanner

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_REQUEST_BYTES = 64 * 1024
SCHEDULER_POLL_SECONDS = 30
_watch_lock = threading.Lock()


def _safe_static_path(rel_path: str) -> Path | None:
    cleaned = rel_path.lstrip("/") or "index.html"
    candidate = (STATIC_DIR / cleaned).resolve()
    try:
        candidate.relative_to(STATIC_DIR.resolve())
    except ValueError:
        return None
    if not candidate.is_file():
        return None
    return candidate


def execute_watch(watch: dict[str, Any]) -> dict[str, Any]:
    """Run a single watch monitor, save snapshot, diff against previous, and alert on changes."""
    with _watch_lock:
        watch_id = int(watch["id"])
        target = str(watch["target"])
        try:
            if not target.startswith(("http://", "https://")):
                raise ValueError("Legacy watch has no saved origin; recreate with its authorized URL.")
            result = scanner.run_scan(
                target,
                use_crtsh=bool(watch["use_crtsh"]),
                fetch_js=bool(watch["fetch_js"]),
                probe_subs=bool(watch["probe_subs"]),
            )
            prev_snap = db.get_latest_comparable_snapshot(target, result)
            mode = "watch"
            label = f"Auto-watch #{watch_id}"
            new_id = db.save_snapshot(target, result, label=label, mode=mode)
            new_snap = db.get_snapshot(new_id)
            if result.get("scan_health", {}).get("complete") is not True:
                error = "; ".join(result.get("scan_health", {}).get("errors", [])) or "Incomplete scan"
                db.update_watch_state(watch_id, status="incomplete", changes=0, error=error)
                return {"ok": False, "snapshot_id": new_id, "status": "incomplete",
                        "total_changes": 0, "error": error}

            total_changes = 0
            notes: list[str] = []
            webhook_err = ""
            if prev_snap and new_snap:
                diff = db.compute_diff(prev_snap, new_snap)
                total_changes = diff["total_changes"]
                notes = diff["priority_notes"]
                if total_changes > 0:
                    db.create_alert(
                        watch_id=watch_id,
                        target=target,
                        old_snapshot_id=prev_snap["id"],
                        new_snapshot_id=new_id,
                        total_changes=total_changes,
                        notes=notes,
                    )
                    if watch.get("webhook_url"):
                        err = scanner.send_webhook_alert(
                            watch["webhook_url"], target, total_changes, notes
                        )
                        if err:
                            webhook_err = f"Webhook error: {err}"

            status = "changed" if total_changes > 0 else ("baseline" if not prev_snap else "no-change")
            db.update_watch_state(
                watch_id, status=status, changes=total_changes, error=webhook_err
            )
            return {
                "ok": True,
                "snapshot_id": new_id,
                "status": status,
                "total_changes": total_changes,
                "error": webhook_err,
            }
        except Exception as exc:
            db.update_watch_state(watch_id, status="error", changes=0, error=str(exc))
            return {"ok": False, "error": str(exc)}


def _scheduler_loop(stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            for watch in db.due_watches():
                if stop_event.is_set():
                    break
                execute_watch(watch)
        except Exception as exc:
            print(f"[ReconDiff scheduler] error: {exc}")
        stop_event.wait(SCHEDULER_POLL_SECONDS)


class ReconDiffHandler(BaseHTTPRequestHandler):
    server_version = "ReconDiff/1.2"

    def _local_request(self) -> bool:
        """Require the local origin; prevent cross-site requests to the dashboard."""
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            allowed.update({"127.0.0.1", "localhost"})
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin")
        if (host not in allowed or
                (origin is not None and origin != "http://" + host) or
                self.headers.get("Sec-Fetch-Site") == "cross-site"):
            self._send_json({"error": "Only same-origin local requests are allowed."}, status=403)
            return False
        return True

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[ReconDiff] {self.address_string()} - {format % args}")

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self,
        text: str,
        *,
        content_type: str = "text/plain; charset=utf-8",
        filename: str | None = None,
    ) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{filename}"'
            )
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request body size out of allowed bounds.")
        if length == 0:
            return {}
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Request body must use application/json.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _serve_static(self, path: str) -> None:
        file_path = _safe_static_path(path)
        if not file_path:
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if not self._local_request():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            return self._send_json({"ok": True, "tool": "ReconDiff", "version": "1.2"})

        if path == "/api/targets":
            return self._send_json({"targets": db.list_targets()})

        if path == "/api/watches":
            return self._send_json({"watches": db.list_watches()})

        if path == "/api/alerts":
            alerts = db.list_alerts()
            unread = sum(1 for a in alerts if not a["seen"])
            return self._send_json({"alerts": alerts, "unread_count": unread})

        if path == "/api/snapshots":
            target = qs.get("target", [None])[0]
            return self._send_json({"snapshots": db.list_snapshots(target)})

        if path.startswith("/api/snapshots/"):
            raw_id = path.split("/")[-1]
            if not raw_id.isdigit():
                return self._send_json({"error": "Invalid snapshot ID"}, status=400)
            snap = db.get_snapshot(int(raw_id))
            if not snap:
                return self._send_json({"error": "Snapshot not found"}, status=404)
            return self._send_json({"snapshot": snap})

        if path == "/api/diff":
            old_raw = qs.get("old", [""])[0]
            new_raw = qs.get("new", [""])[0]
            if not old_raw.isdigit() or not new_raw.isdigit():
                return self._send_json(
                    {"error": "Query params 'old' and 'new' must be numeric snapshot IDs."},
                    status=400,
                )
            old_snap = db.get_snapshot(int(old_raw))
            new_snap = db.get_snapshot(int(new_raw))
            if not old_snap or not new_snap:
                return self._send_json({"error": "One or both snapshots not found."}, status=404)
            try:
                diff = db.compute_diff(old_snap, new_snap)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, status=400)
            return self._send_json({"diff": diff})

        if path == "/api/export":
            old_raw = qs.get("old", [""])[0]
            new_raw = qs.get("new", [""])[0]
            fmt = qs.get("format", ["md"])[0].lower()
            if not old_raw.isdigit() or not new_raw.isdigit():
                return self._send_json(
                    {"error": "Query params 'old' and 'new' must be numeric snapshot IDs."},
                    status=400,
                )
            old_snap = db.get_snapshot(int(old_raw))
            new_snap = db.get_snapshot(int(new_raw))
            if not old_snap or not new_snap:
                return self._send_json({"error": "Snapshot not found."}, status=404)
            try:
                diff = db.compute_diff(old_snap, new_snap)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, status=400)
            safe_name = "".join(
                ch if ch.isalnum() or ch in ".-_" else "_" for ch in diff["target"]
            )
            if fmt == "json":
                return self._send_text(
                    json.dumps(diff, indent=2),
                    content_type="application/json; charset=utf-8",
                    filename=f"recondiff-{safe_name}.json",
                )
            return self._send_text(
                db.diff_to_markdown(diff),
                content_type="text/markdown; charset=utf-8",
                filename=f"recondiff-{safe_name}.md",
            )

        return self._serve_static(path)

    def do_POST(self) -> None:
        if not self._local_request():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/demo":
            ids = db.seed_demo_data()
            return self._send_json(
                {
                    "ok": True,
                    "message": "Seeded two offline demo snapshots and one sample alert.",
                    **ids,
                }
            )

        if path == "/api/alerts/read-all":
            count = db.mark_all_alerts_seen()
            return self._send_json({"ok": True, "marked": count})

        if path == "/api/watches":
            try:
                body = self._read_json()
                target = str(body.get("target", "")).strip()
                authorized = body.get("authorized") is True
                if not authorized:
                    raise ValueError("Please confirm you have authorization to monitor this target.")
                host, origin = scanner.normalize_target(target)
                webhook_url = scanner.validate_webhook_url(str(body.get("webhook_url", "")))
                interval = int(body.get("interval_minutes", 60))
                use_crtsh = bool(body.get("use_crtsh", True))
                fetch_js = bool(body.get("fetch_js", True))
                probe_subs = body.get("probe_subs") is True
                run_now = bool(body.get("run_now", True))
            except (ValueError, TypeError) as exc:
                return self._send_json({"error": str(exc)}, status=400)

            wid = db.create_watch(
                origin,
                interval_minutes=interval,
                use_crtsh=use_crtsh,
                fetch_js=fetch_js,
                probe_subs=probe_subs,
                webhook_url=webhook_url,
            )
            watch = db.get_watch(wid)
            run_result = execute_watch(watch) if (run_now and watch) else None
            return self._send_json(
                {"ok": True, "watch": db.get_watch(wid), "run_result": run_result},
                status=HTTPStatus.CREATED,
            )

        if path.startswith("/api/watches/") and path.endswith("/toggle"):
            parts = path.strip("/").split("/")
            if len(parts) != 4 or not parts[2].isdigit():
                return self._send_json({"error": "Invalid watch ID"}, status=400)
            updated = db.toggle_watch(int(parts[2]))
            if not updated:
                return self._send_json({"error": "Watch not found"}, status=404)
            return self._send_json({"ok": True, "watch": updated})

        if path.startswith("/api/watches/") and path.endswith("/run"):
            parts = path.strip("/").split("/")
            if len(parts) != 4 or not parts[2].isdigit():
                return self._send_json({"error": "Invalid watch ID"}, status=400)
            watch = db.get_watch(int(parts[2]))
            if not watch:
                return self._send_json({"error": "Watch not found"}, status=404)
            result = execute_watch(watch)
            return self._send_json({"ok": result["ok"], "result": result, "watch": db.get_watch(watch["id"])})

        if path == "/api/scan":
            try:
                body = self._read_json()
                target = str(body.get("target", "")).strip()
                label = str(body.get("label", "")).strip()[:80]
                authorized = body.get("authorized") is True
                use_crtsh = bool(body.get("use_crtsh", True))
                fetch_js = bool(body.get("fetch_js", True))
                probe_subs = body.get("probe_subs") is True
                if not authorized:
                    raise ValueError("Please confirm you are authorized to scan this target.")
                host, origin = scanner.normalize_target(target)
                result = scanner.run_scan(
                    target,
                    use_crtsh=use_crtsh,
                    fetch_js=fetch_js,
                    probe_subs=probe_subs,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, status=400)

            mode = "+".join(
                [
                    "http",
                    "ct" if use_crtsh else "no-ct",
                    "probe" if probe_subs else "no-probe",
                    "js" if fetch_js else "no-js",
                ]
            )
            snap_id = db.save_snapshot(origin, result, label=label, mode=mode)
            return self._send_json(
                {
                    "ok": True,
                    "snapshot_id": snap_id,
                    "target": origin,
                    "summary": {
                        "subdomains": len(result["subdomains"]),
                        "probed_live": len(
                            [
                                p
                                for p in result["subdomain_probes"].values()
                                if p.get("status_code") is not None
                            ]
                        ),
                        "endpoints": len(result["endpoints"]),
                        "js_routes": len(result["js_routes"]),
                        "secret_alerts": len(result["secret_alerts"]),
                        "status_code": result["http"]["status_code"],
                    },
                    "notes": result["notes"],
                    "scan_health": result["scan_health"],
                },
                status=HTTPStatus.CREATED,
            )

        return self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        if not self._local_request():
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/api/snapshots/"):
            raw_id = parsed.path.split("/")[-1]
            if not raw_id.isdigit():
                return self._send_json({"error": "Invalid snapshot ID"}, status=400)
            if not db.delete_snapshot(int(raw_id)):
                return self._send_json({"error": "Snapshot not found"}, status=404)
            return self._send_json({"ok": True})

        if parsed.path.startswith("/api/watches/"):
            raw_id = parsed.path.split("/")[-1]
            if not raw_id.isdigit():
                return self._send_json({"error": "Invalid watch ID"}, status=400)
            if not db.delete_watch(int(raw_id)):
                return self._send_json({"error": "Watch not found"}, status=404)
            return self._send_json({"ok": True})

        return self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


def main() -> None:
    parser = argparse.ArgumentParser(description="ReconDiff local dashboard")
    parser.add_argument("--host", choices=["127.0.0.1"], default="127.0.0.1",
                        help="The local dashboard must bind to IPv4 loopback.")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    args = parser.parse_args()

    db.init_db()
    stop_event = threading.Event()
    scheduler = threading.Thread(
        target=_scheduler_loop, args=(stop_event,), daemon=True
    )
    scheduler.start()

    server = ThreadingHTTPServer((args.host, args.port), ReconDiffHandler)
    print(f"ReconDiff dashboard running at http://{args.host}:{args.port}/")
    print("Local-only bind · Background watch scheduler active · Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ReconDiff.")
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
