"""SQLite storage, snapshot history, watch monitors, alerts, and diff engine."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "recondiff.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@contextmanager
def get_conn(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                target      TEXT    NOT NULL,
                label       TEXT    NOT NULL DEFAULT '',
                created_at  TEXT    NOT NULL,
                mode        TEXT    NOT NULL DEFAULT 'standard',
                data_json   TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_target_time
                ON snapshots (target, id DESC);

            CREATE TABLE IF NOT EXISTS watches (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                target            TEXT    NOT NULL,
                interval_minutes  INTEGER NOT NULL DEFAULT 60,
                use_crtsh         INTEGER NOT NULL DEFAULT 1,
                fetch_js          INTEGER NOT NULL DEFAULT 1,
                probe_subs        INTEGER NOT NULL DEFAULT 1,
                webhook_url       TEXT    NOT NULL DEFAULT '',
                enabled           INTEGER NOT NULL DEFAULT 1,
                last_run_at       TEXT,
                last_status       TEXT    NOT NULL DEFAULT 'pending',
                last_changes      INTEGER NOT NULL DEFAULT 0,
                last_error        TEXT    NOT NULL DEFAULT '',
                created_at        TEXT    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                watch_id         INTEGER,
                target           TEXT    NOT NULL,
                old_snapshot_id  INTEGER NOT NULL,
                new_snapshot_id  INTEGER NOT NULL,
                total_changes    INTEGER NOT NULL,
                notes_json       TEXT    NOT NULL DEFAULT '[]',
                seen             INTEGER NOT NULL DEFAULT 0,
                created_at       TEXT    NOT NULL,
                FOREIGN KEY (watch_id) REFERENCES watches(id) ON DELETE SET NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_created
                ON alerts (id DESC);
            """
        )


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------

def save_snapshot(
    target: str,
    data: dict[str, Any],
    *,
    label: str = "",
    mode: str = "standard",
    created_at: str | None = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    ts = created_at or utc_now()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO snapshots (target, label, created_at, mode, data_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (target.lower().strip(), label.strip(), ts, mode, json.dumps(data)),
        )
        return int(cur.lastrowid)


def list_targets(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT target,
                   COUNT(*) AS snapshot_count,
                   MAX(created_at) AS last_scan,
                   MAX(id) AS latest_id
            FROM snapshots
            GROUP BY target
            ORDER BY latest_id DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def list_snapshots(
    target: str | None = None, db_path: Path | str = DEFAULT_DB_PATH
) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        if target:
            rows = conn.execute(
                """
                SELECT id, target, label, created_at, mode, data_json
                FROM snapshots
                WHERE target = ?
                ORDER BY id DESC
                """,
                (target.lower().strip(),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, target, label, created_at, mode, data_json
                FROM snapshots
                ORDER BY id DESC
                LIMIT 100
                """
            ).fetchall()

    results = []
    for r in rows:
        data = json.loads(r["data_json"])
        results.append(
            {
                "id": r["id"],
                "target": r["target"],
                "label": r["label"],
                "created_at": r["created_at"],
                "mode": r["mode"],
                "scan_health": data.get("scan_health"),
                "summary": {
                    "subdomains": len(data.get("subdomains", [])),
                    "probed_live": len(
                        [
                            p
                            for p in data.get("subdomain_probes", {}).values()
                            if p.get("status_code") is not None
                        ]
                    ),
                    "endpoints": len(data.get("endpoints", [])),
                    "js_routes": len(data.get("js_routes", [])),
                    "secret_alerts": len(data.get("secret_alerts", [])),
                    "status_code": data.get("http", {}).get("status_code"),
                    "ip_count": len(data.get("dns", {}).get("ips", [])),
                },
            }
        )
    return results


def get_snapshot(
    snapshot_id: int, db_path: Path | str = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT id, target, label, created_at, mode, data_json FROM snapshots WHERE id = ?",
            (snapshot_id,),
        ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "target": row["target"],
        "label": row["label"],
        "created_at": row["created_at"],
        "mode": row["mode"],
        "data": json.loads(row["data_json"]),
    }


def get_latest_snapshot_for_target(
    target: str, db_path: Path | str = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT id FROM snapshots WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target.lower().strip(),),
        ).fetchone()
    if not row:
        return None
    return get_snapshot(int(row["id"]), db_path=db_path)



def get_latest_comparable_snapshot(
    target: str, current: dict[str, Any], db_path: Path | str = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    """A monitor baseline must be complete, same origin, and same scan profile."""
    init_db(db_path)
    if not current.get("scan_health", {}).get("complete"):
        return None
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, target, label, created_at, mode, data_json FROM snapshots "
            "WHERE target = ? ORDER BY id DESC",
            (target.lower().strip(),),
        )
        for row in rows:
            data = json.loads(row["data_json"])
            if (data.get("scan_health", {}).get("complete") is True
                    and data.get("scan_origin") == current.get("scan_origin")
                    and data.get("scan_profile") == current.get("scan_profile")):
                return {"id": row["id"], "target": row["target"], "label": row["label"],
                        "created_at": row["created_at"], "mode": row["mode"], "data": data}
    return None


def delete_snapshot(snapshot_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM snapshots WHERE id = ?", (snapshot_id,))
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Watches & Alerts
# ---------------------------------------------------------------------------

def create_watch(
    target: str,
    *,
    interval_minutes: int = 60,
    use_crtsh: bool = True,
    fetch_js: bool = True,
    probe_subs: bool = False,
    webhook_url: str = "",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    clamped = max(5, min(int(interval_minutes), 10080))  # 5 min .. 7 days
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO watches
                (target, interval_minutes, use_crtsh, fetch_js, probe_subs, webhook_url, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                target.lower().strip(),
                clamped,
                1 if use_crtsh else 0,
                1 if fetch_js else 0,
                1 if probe_subs else 0,
                webhook_url.strip(),
                utc_now(),
            ),
        )
        return int(cur.lastrowid)


def list_watches(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute("SELECT * FROM watches ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["use_crtsh"] = bool(item["use_crtsh"])
        item["fetch_js"] = bool(item["fetch_js"])
        item["probe_subs"] = bool(item["probe_subs"])
        item["enabled"] = bool(item["enabled"])
        last_dt = _parse_utc(item.get("last_run_at"))
        if last_dt and item["enabled"]:
            next_dt = last_dt + timedelta(minutes=int(item["interval_minutes"]))
            item["next_run_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            item["next_run_at"] = None
        out.append(item)
    return out


def get_watch(
    watch_id: int, db_path: Path | str = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    for w in list_watches(db_path=db_path):
        if w["id"] == watch_id:
            return w
    return None


def update_watch_state(
    watch_id: int,
    *,
    status: str,
    changes: int = 0,
    error: str = "",
    last_run_at: str | None = None,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        conn.execute(
            """
            UPDATE watches
               SET last_run_at = ?, last_status = ?, last_changes = ?, last_error = ?
             WHERE id = ?
            """,
            (last_run_at or utc_now(), status, changes, error[:400], watch_id),
        )


def toggle_watch(
    watch_id: int, db_path: Path | str = DEFAULT_DB_PATH
) -> dict[str, Any] | None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT enabled FROM watches WHERE id = ?", (watch_id,)
        ).fetchone()
        if not row:
            return None
        new_val = 0 if row["enabled"] else 1
        conn.execute(
            "UPDATE watches SET enabled = ? WHERE id = ?", (new_val, watch_id)
        )
    return get_watch(watch_id, db_path=db_path)


def delete_watch(watch_id: int, db_path: Path | str = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM watches WHERE id = ?", (watch_id,))
        return cur.rowcount > 0


def due_watches(
    now_dt: datetime | None = None, db_path: Path | str = DEFAULT_DB_PATH
) -> list[dict[str, Any]]:
    now = now_dt or datetime.now(timezone.utc)
    ready: list[dict[str, Any]] = []
    for w in list_watches(db_path=db_path):
        if not w["enabled"]:
            continue
        last_dt = _parse_utc(w.get("last_run_at"))
        if last_dt is None:
            ready.append(w)
            continue
        if now >= last_dt + timedelta(minutes=int(w["interval_minutes"])):
            ready.append(w)
    return ready


def create_alert(
    *,
    watch_id: int | None,
    target: str,
    old_snapshot_id: int,
    new_snapshot_id: int,
    total_changes: int,
    notes: list[str],
    db_path: Path | str = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts
                (watch_id, target, old_snapshot_id, new_snapshot_id, total_changes, notes_json, seen, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                watch_id,
                target.lower().strip(),
                old_snapshot_id,
                new_snapshot_id,
                total_changes,
                json.dumps(notes),
                utc_now(),
            ),
        )
        return int(cur.lastrowid)


def list_alerts(
    limit: int = 50, db_path: Path | str = DEFAULT_DB_PATH
) -> list[dict[str, Any]]:
    init_db(db_path)
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["notes"] = json.loads(item.pop("notes_json", "[]"))
        item["seen"] = bool(item["seen"])
        out.append(item)
    return out


def mark_all_alerts_seen(db_path: Path | str = DEFAULT_DB_PATH) -> int:
    init_db(db_path)
    with get_conn(db_path) as conn:
        cur = conn.execute("UPDATE alerts SET seen = 1 WHERE seen = 0")
        return cur.rowcount


# ---------------------------------------------------------------------------
# Diff engine
# ---------------------------------------------------------------------------

def _set_diff(old_items: list[str], new_items: list[str]) -> dict[str, list[str]]:
    old_set = {str(x).strip() for x in old_items if str(x).strip()}
    new_set = {str(x).strip() for x in new_items if str(x).strip()}
    return {
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def _dict_diff(
    old_map: dict[str, Any], new_map: dict[str, Any]
) -> list[dict[str, Any]]:
    keys = sorted(set(old_map.keys()) | set(new_map.keys()))
    changes: list[dict[str, Any]] = []
    for k in keys:
        ov = old_map.get(k)
        nv = new_map.get(k)
        if ov != nv:
            status = (
                "added"
                if ov in (None, "")
                else ("removed" if nv in (None, "") else "changed")
            )
            changes.append({"key": k, "status": status, "old": ov, "new": nv})
    return changes


def _probe_summary(probe: dict[str, Any] | None) -> str:
    if not probe:
        return ""
    code = probe.get("status_code")
    title = probe.get("title") or ""
    if code is None:
        return "unreachable"
    return f"HTTP {code}" + (f" · {title}" if title else "")


def compute_diff(
    old_snap: dict[str, Any], new_snap: dict[str, Any]
) -> dict[str, Any]:
    """Compare two full snapshot records and return structured attack-surface deltas."""
    o = old_snap["data"]
    n = new_snap["data"]
    if old_snap["target"] != new_snap["target"]:
        raise ValueError("Cannot compare snapshots for different targets.")
    if o.get("scan_origin") != n.get("scan_origin"):
        raise ValueError("Cannot compare different origins or legacy and new snapshots.")
    if o.get("scan_profile") != n.get("scan_profile"):
        raise ValueError("Cannot compare snapshots collected with different scan profiles.")
    if any(x.get("scan_health", {}).get("complete") is False for x in (o, n)):
        raise ValueError("Cannot compare incomplete snapshots. Inspect the individual evidence instead.")
    comparison_warnings = []
    if any("scan_health" not in x for x in (o, n)):
        comparison_warnings.append("Legacy snapshots have no completeness metadata; review this comparison manually.")

    subdomains = _set_diff(o.get("subdomains", []), n.get("subdomains", []))
    ips = _set_diff(o.get("dns", {}).get("ips", []), n.get("dns", {}).get("ips", []))
    endpoints = _set_diff(o.get("endpoints", []), n.get("endpoints", []))
    js_routes = _set_diff(o.get("js_routes", []), n.get("js_routes", []))
    js_files = _set_diff(o.get("js_files", []), n.get("js_files", []))

    old_probes = {k: _probe_summary(v) for k, v in o.get("subdomain_probes", {}).items()}
    new_probes = {k: _probe_summary(v) for k, v in n.get("subdomain_probes", {}).items()}
    probe_changes = _dict_diff(old_probes, new_probes)

    old_alerts = [
        f"{a.get('kind', 'Pattern')} :: {a.get('source', '')} :: {a.get('preview', '')}"
        for a in o.get("secret_alerts", [])
    ]
    new_alerts = [
        f"{a.get('kind', 'Pattern')} :: {a.get('source', '')} :: {a.get('preview', '')}"
        for a in n.get("secret_alerts", [])
    ]
    secret_alerts = _set_diff(old_alerts, new_alerts)

    http_fields = ["status_code", "final_url", "title", "content_type", "body_sha256", "server"]
    old_http = o.get("http", {})
    new_http = n.get("http", {})
    http_changes = []
    for f in http_fields:
        ov = old_http.get(f)
        nv = new_http.get(f)
        if ov != nv:
            http_changes.append({"field": f, "old": ov, "new": nv})

    header_changes = _dict_diff(
        o.get("security_headers", {}), n.get("security_headers", {})
    )
    tech_header_changes = _dict_diff(
        o.get("tech_headers", {}), n.get("tech_headers", {})
    )

    total_changes = (
        len(subdomains["added"])
        + len(subdomains["removed"])
        + len(ips["added"])
        + len(ips["removed"])
        + len(endpoints["added"])
        + len(endpoints["removed"])
        + len(js_routes["added"])
        + len(js_routes["removed"])
        + len(js_files["added"])
        + len(js_files["removed"])
        + len(probe_changes)
        + len(secret_alerts["added"])
        + len(secret_alerts["removed"])
        + len(http_changes)
        + len(header_changes)
        + len(tech_header_changes)
    )

    priority_notes: list[str] = []
    if secret_alerts["added"]:
        priority_notes.append(
            f"{len(secret_alerts['added'])} new secret-shaped pattern(s) flagged in responses or JS."
        )
    if subdomains["added"]:
        priority_notes.append(
            f"{len(subdomains['added'])} new subdomain(s) discovered — confirm scope and check availability."
        )
    if probe_changes:
        priority_notes.append(
            f"{len(probe_changes)} subdomain probe status/title change(s) detected."
        )
    if js_routes["added"] or endpoints["added"]:
        count = len(js_routes["added"]) + len(endpoints["added"])
        priority_notes.append(
            f"{count} new endpoint or API route(s) surfaced — worth reviewing auth & access controls."
        )
    removed_sec = [
        h["key"] for h in header_changes if h["old"] and not h["new"]
    ]
    if removed_sec:
        priority_notes.append(
            f"Security header(s) removed: {', '.join(removed_sec)}."
        )

    return {
        "target": new_snap["target"],
        "old_snapshot": {
            "id": old_snap["id"],
            "label": old_snap["label"],
            "created_at": old_snap["created_at"],
        },
        "new_snapshot": {
            "id": new_snap["id"],
            "label": new_snap["label"],
            "created_at": new_snap["created_at"],
        },
        "total_changes": total_changes,
        "comparison_warnings": comparison_warnings,
        "priority_notes": priority_notes,
        "subdomains": subdomains,
        "subdomain_probe_changes": probe_changes,
        "ips": ips,
        "endpoints": endpoints,
        "js_files": js_files,
        "js_routes": js_routes,
        "secret_alerts": secret_alerts,
        "http_changes": http_changes,
        "security_header_changes": header_changes,
        "tech_header_changes": tech_header_changes,
    }


def diff_to_markdown(diff: dict[str, Any]) -> str:
    """Export a structured diff as a clean Markdown report."""
    lines = [
        f"# ReconDiff Report — `{diff['target']}`",
        "",
        f"- **Baseline:** Snapshot #{diff['old_snapshot']['id']} ({diff['old_snapshot']['created_at']}) {diff['old_snapshot']['label']}",
        f"- **Current:** Snapshot #{diff['new_snapshot']['id']} ({diff['new_snapshot']['created_at']}) {diff['new_snapshot']['label']}",
        f"- **Total Deltas:** {diff['total_changes']}",
        "",
    ]

    if diff.get("comparison_warnings"):
        lines.append("## Comparison Warnings")
        lines.extend(f"- {warning}" for warning in diff["comparison_warnings"])
        lines.append("")
    if diff["priority_notes"]:
        lines.append("## Priority Review Notes")
        for note in diff["priority_notes"]:
            lines.append(f"- {note}")
        lines.append("")

    def section(title: str, bucket: dict[str, list[str]]) -> None:
        if not bucket["added"] and not bucket["removed"]:
            return
        lines.append(f"## {title}")
        for item in bucket["added"]:
            lines.append(f"- **[NEW]** `{item}`")
        for item in bucket["removed"]:
            lines.append(f"- **[REMOVED]** `{item}`")
        lines.append("")

    section("Subdomains", diff["subdomains"])
    section("DNS IPs", diff["ips"])
    section("Endpoints", diff["endpoints"])
    section("JavaScript Files", diff["js_files"])
    section("Extracted JS / API Routes", diff["js_routes"])
    section("Secret-Shaped Pattern Alerts (Redacted)", diff["secret_alerts"])

    if diff["subdomain_probe_changes"]:
        lines.append("## Subdomain Live Probe Changes")
        for p in diff["subdomain_probe_changes"]:
            lines.append(
                f"- **{p['status'].upper()}** `{p['key']}`: `{p['old']}` → `{p['new']}`"
            )
        lines.append("")

    if diff["http_changes"]:
        lines.append("## HTTP Fingerprint Changes")
        for c in diff["http_changes"]:
            lines.append(f"- `{c['field']}`: `{c['old']}` → `{c['new']}`")
        lines.append("")

    if diff["security_header_changes"]:
        lines.append("## Security Header Changes")
        for h in diff["security_header_changes"]:
            lines.append(
                f"- **{h['status'].upper()}** `{h['key']}`: `{h['old']}` → `{h['new']}`"
            )
        lines.append("")

    if diff["tech_header_changes"]:
        lines.append("## Tech / Stack Header Changes")
        for h in diff["tech_header_changes"]:
            lines.append(
                f"- **{h['status'].upper()}** `{h['key']}`: `{h['old']}` → `{h['new']}`"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def seed_demo_data(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, int]:
    """Insert two offline demo snapshots + a sample alert for instant exploration."""
    baseline = {
        "target": "demo-app.example.local",
        "dns": {"ips": ["192.0.2.10"], "error": None},
        "subdomains": [
            "app.demo-app.example.local",
            "api.demo-app.example.local",
            "docs.demo-app.example.local",
        ],
        "subdomain_probes": {
            "app.demo-app.example.local": {"status_code": 200, "title": "Demo App"},
            "api.demo-app.example.local": {"status_code": 401, "title": "Unauthorized"},
            "docs.demo-app.example.local": {"status_code": 200, "title": "API Docs"},
        },
        "http": {
            "url": "https://demo-app.example.local/",
            "final_url": "https://demo-app.example.local/",
            "status_code": 200,
            "title": "Demo App — Portal",
            "content_type": "text/html; charset=utf-8",
            "server": "nginx/1.24.0",
            "body_length": 14820,
            "body_sha256": "a1b2c3d4e5f60001",
            "error": None,
        },
        "security_headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "",
        },
        "tech_headers": {
            "server": "nginx/1.24.0",
            "x-powered-by": "",
            "access-control-allow-origin": "",
        },
        "endpoints": [
            "/",
            "/login",
            "/docs",
            "/robots.txt",
            "/sitemap.xml",
            "/assets/app.js",
        ],
        "js_files": ["/assets/app.js"],
        "js_routes": [
            "/api/v1/auth/login",
            "/api/v1/profile",
            "/api/v1/health",
        ],
        "secret_alerts": [],
        "notes": ["Offline demo snapshot (baseline)."],
    }

    updated = {
        "target": "demo-app.example.local",
        "dns": {"ips": ["192.0.2.10", "198.51.100.24"], "error": None},
        "subdomains": [
            "app.demo-app.example.local",
            "api.demo-app.example.local",
            "staging-api.demo-app.example.local",
            "admin-beta.demo-app.example.local",
        ],
        "subdomain_probes": {
            "app.demo-app.example.local": {"status_code": 200, "title": "Demo App v2"},
            "api.demo-app.example.local": {"status_code": 401, "title": "Unauthorized"},
            "staging-api.demo-app.example.local": {"status_code": 200, "title": "Swagger UI"},
            "admin-beta.demo-app.example.local": {"status_code": 403, "title": "Forbidden"},
        },
        "http": {
            "url": "https://demo-app.example.local/",
            "final_url": "https://app.demo-app.example.local/",
            "status_code": 200,
            "title": "Demo App v2 — Workspace",
            "content_type": "text/html; charset=utf-8",
            "server": "cloudflare",
            "body_length": 19412,
            "body_sha256": "99ff0011223344aa",
            "error": None,
        },
        "security_headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "",
            "x-frame-options": "SAMEORIGIN",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()",
        },
        "tech_headers": {
            "server": "cloudflare",
            "x-powered-by": "Express",
            "access-control-allow-origin": "*",
        },
        "endpoints": [
            "/",
            "/login",
            "/robots.txt",
            "/sitemap.xml",
            "/assets/app.js",
            "/assets/admin-chunk.js",
            "/graphql",
            "/export/csv",
        ],
        "js_files": ["/assets/app.js", "/assets/admin-chunk.js"],
        "js_routes": [
            "/api/v1/auth/login",
            "/api/v1/profile",
            "/api/v2/users/export",
            "/api/v2/billing/invoice",
            "/api/internal/debug-flags",
            "/graphql",
        ],
        "secret_alerts": [
            {
                "kind": "Google API Key",
                "source": "/assets/admin-chunk.js",
                "preview": "AIza******ED (len=39)",
            }
        ],
        "notes": ["Offline demo snapshot (simulated deploy drift)."],
    }

    old_id = save_snapshot(
        "demo-app.example.local",
        baseline,
        label="Day 1 — Baseline",
        mode="demo",
        created_at="2026-12-20T09:00:00Z",
        db_path=db_path,
    )
    new_id = save_snapshot(
        "demo-app.example.local",
        updated,
        label="Day 4 — Post-Deploy",
        mode="demo",
        created_at="2026-12-24T05:30:00Z",
        db_path=db_path,
    )
    diff = compute_diff(
        get_snapshot(old_id, db_path=db_path),  # type: ignore[arg-type]
        get_snapshot(new_id, db_path=db_path),  # type: ignore[arg-type]
    )
    alert_id = create_alert(
        watch_id=None,
        target="demo-app.example.local",
        old_snapshot_id=old_id,
        new_snapshot_id=new_id,
        total_changes=diff["total_changes"],
        notes=diff["priority_notes"],
        db_path=db_path,
    )
    return {"old_id": old_id, "new_id": new_id, "alert_id": alert_id}
