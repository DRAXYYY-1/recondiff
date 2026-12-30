# ReconDiff 1.2

A minimalist, **zero-dependency** local security dashboard for **authorized attack-surface monitoring and diffing**.

Runs entirely on your own machine (`127.0.0.1:8080`) using Python 3's standard library + SQLite. **No external hosting required.**

## Quick Start

```bash
python3 app.py
```

Open **`http://127.0.0.1:8080/`** in your browser.

- **Diff Viewer** — compare compatible snapshots to see new subdomains, live probe changes, new JS/API routes, dropped security headers, and redacted secret-pattern alerts. Export as **Markdown** or **JSON**.
- **Monitors & Alerts** — schedule automatic local re-scans (`15m`, `1h`, `6h`, `24h`), get unread in-app alerts whenever changes are detected, and optionally forward concise summaries to an `https://` webhook (Discord/Slack/generic).
- **New Scan** — run an on-demand authorized snapshot with passive `crt.sh` discovery, optional live subdomain probing (max 10 hosts), and JS route/pattern mining (max 6 scripts).
- **Snapshots** — browse, inspect raw JSON, or delete stored snapshots.
- **How It Works** — quick architecture overview right inside the dashboard.

## Do I Need to Host a Website?

No. `python3 app.py` starts a local web server bound strictly to `127.0.0.1`. Monitors run while this local process is running. Do not expose the local dashboard directly to a network.

## Safety & Design Guardrails

- Enforced local-only bind (`127.0.0.1`), with Host and Origin checks
- Explicit authorization checkbox on scans and monitors; live subdomain probing is opt-in and requires authorization for the discovered hosts
- Polite limits (512 KB response cap, max 6 JS files, max 10 subdomain probes, timeouts)
- Secret-shaped matches redacted (`AKIA******EF`) *before* saving or exporting
- Path-traversal-safe static file serving
- `https://`-only webhook validation, with redirects disabled
- No automatic redirect following or HTTPS-to-HTTP downgrade for the primary target
- JavaScript requests remain on the exact origin (scheme, host and port)

## Upgrade notes (1.2)

- New scans and watches use a normalized origin (scheme, hostname, port) as the target identity. Paths entered in target URLs are still ignored, as in 1.1.
- Existing hostname-only snapshots remain available for historical review, but are not eligible as automated baselines. Existing hostname-only watches must be recreated with the exact authorized URL because their original scheme and port cannot be recovered.
- Monitor comparisons require complete evidence and matching scan settings. Incomplete scans are saved for review but do not send change alerts. Status codes that do not yield a successful primary response are treated conservatively as incomplete.
- Redirect responses are recorded without following the destination. Supply a verified authorized destination URL explicitly if needed.
- Discovered endpoints and secret-shaped patterns are observations, not confirmed vulnerabilities or validated credentials.
- These changes constrain URL-level scope; DNS/IP-level pinning and a job-wide request budget are future improvements. Passive CT lookups contact crt.sh when enabled; webhooks send change summaries to the configured destination.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
