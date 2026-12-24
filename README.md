# ReconDiff

A minimalist, **zero-dependency** local security dashboard for **authorized attack-surface monitoring and diffing**.

Runs entirely on your own machine (`127.0.0.1:8080`) using Python 3's standard library + SQLite. **No external hosting required.**

## Quick Start

```bash
python3 app.py
```

Open **`http://127.0.0.1:8080/`** in your browser.

- **Diff Viewer** — compare any two snapshots to see new subdomains, live probe changes, new JS/API routes, dropped security headers, and redacted secret-pattern alerts. Export as **Markdown** or **JSON**.
- **Monitors & Alerts** — schedule automatic local re-scans (`15m`, `1h`, `6h`, `24h`), get unread in-app alerts whenever changes are detected, and optionally forward concise summaries to an `https://` webhook (Discord/Slack/generic).
- **New Scan** — run an on-demand authorized snapshot with passive `crt.sh` discovery, optional live subdomain probing (max 10 hosts), and JS route/pattern mining (max 6 scripts).
- **Snapshots** — browse, inspect raw JSON, or delete stored snapshots.
- **How It Works** — quick architecture overview right inside the dashboard.

## Do I Need to Host a Website?

No. `python3 app.py` starts a local web server bound strictly to `127.0.0.1`. Hosting on a server/VPS is only needed if you want monitors running 24/7 while your laptop is asleep.

## Safety & Design Guardrails

- Local-only bind (`127.0.0.1`)
- Explicit authorization checkbox on scans and monitors
- Polite limits (512 KB response cap, max 6 JS files, max 10 subdomain probes, timeouts)
- Secret-shaped matches redacted (`AKIA******EF`) *before* saving or exporting
- Path-traversal-safe static file serving
- `https://`-only webhook validation

## Tests

```bash
python3 -m unittest discover -s tests -v
```
