"""Modular, polite, stdlib-only web recon engine for authorized targets."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

USER_AGENT = "ReconDiff/1.2 (Authorized Security Assessment; local tool)"
MAX_BODY_BYTES = 512 * 1024  # 512 KB cap per response
MAX_JS_FILES = 6             # Polite cap for script fetches
MAX_SUB_PROBES = 10          # Polite cap for subdomain HTTP probing
REQUEST_TIMEOUT = 8

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

TECH_HEADERS = [
    "server",
    "x-powered-by",
    "via",
    "x-aspnet-version",
    "access-control-allow-origin",
    "access-control-allow-credentials",
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    (
        "Generic API Key Assignment",
        re.compile(
            r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"]([A-Za-z0-9_\-]{20,})['"]"""
        ),
    ),
]

ROUTE_PATTERN = re.compile(
    r"""['"`](/(?:api|v[0-9]+|graphql|rest|auth|oauth|admin|internal|webhook|export|upload|download)[A-Za-z0-9_\-/:.?=&{}]*)['"`]""",
    re.IGNORECASE,
)

HREF_SRC_PATTERN = re.compile(
    r"""(?:href|src|action)\s*=\s*['"]([^'"#]+)['"]""", re.IGNORECASE
)
TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
LOC_PATTERN = re.compile(r"<loc[^>]*>(.*?)</loc>", re.IGNORECASE | re.DOTALL)


def normalize_target(raw: str) -> tuple[str, str]:
    """Validate and normalize a domain or URL into (hostname, base_url)."""
    text = raw.strip()
    if not text:
        raise ValueError("Target cannot be empty.")

    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in text):
        raise ValueError("Target contains whitespace or control characters.")
    if "://" not in text:
        try:
            ip = ipaddress.ip_address(text)
            text = f"https://[{ip}]" if ip.version == 6 else f"https://{ip}"
        except ValueError:
            text = "https://" + text

    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// targets are supported.")
    if not parsed.hostname:
        raise ValueError("Could not parse a valid hostname from target.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target must not contain credentials.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
        if "%" in host:
            raise ValueError("Scoped IPv6 addresses are not supported.")
        host = str(address)
        authority = f"[{host}]" if address.version == 6 else host
    except ValueError:
        labels = host.split(".")
        if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
            raise ValueError("Invalid target hostname or IP address.")
        authority = host
    port = parsed.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid target port.")
    default = 443 if parsed.scheme == "https" else 80
    port_part = f":{port}" if port is not None and port != default else ""
    base_url = f"{parsed.scheme}://{authority}{port_part}"
    return host, base_url


def validate_webhook_url(raw: str) -> str:
    """Only allow empty or https:// webhook URLs."""
    text = raw.strip()
    if not text:
        return ""
    parsed = urllib.parse.urlparse(text)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("Webhook URL must use https:// (or leave it empty).")
    return text


def is_in_scope(candidate_host: str, root_host: str) -> bool:
    c = candidate_host.lower().strip(".")
    r = root_host.lower().strip(".")
    return c == r or c.endswith("." + r)


def redact_secret(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return "****REDACTED"
    return f"{v[:4]}******{v[-2:]} (len={len(v)})"


def scan_for_secrets(text: str, source: str) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw_val = match.group(1) if match.groups() else match.group(0)
            preview = redact_secret(raw_val)
            key = (kind, preview)
            if key in seen:
                continue
            seen.add(key)
            alerts.append({"kind": kind, "source": source, "preview": preview})
            if len(alerts) >= 25:
                return alerts
    return alerts


def resolve_dns(host: str) -> dict[str, Any]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos})
        return {"ips": ips, "error": None}
    except Exception as exc:
        return {"ips": [], "error": str(exc)}


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _extract_title(body: str) -> str:
    m = TITLE_PATTERN.search(body)
    if not m:
        return ""
    return html.unescape(re.sub(r"\s+", " ", m.group(1)).strip())[:120]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never automatically contact the destination of a redirect."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect()
    )


def _fetch_url(
    url: str, *, timeout: int = REQUEST_TIMEOUT
) -> tuple[int | None, str, dict[str, str], str, str | None]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain,*/*",
        },
        method="GET",
    )
    try:
        with _opener().open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            final_url = resp.geturl()
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(MAX_BODY_BYTES + 1)
            truncated = len(raw) > MAX_BODY_BYTES
            text = raw[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
            return status, final_url, headers, text, "Response exceeded body cap." if truncated else None
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        if 300 <= err.code < 400:
            err.close()
            return err.code, url, headers, "", "Redirect not followed; validate destination scope."
        try:
            body = err.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        err.close()
        return err.code, url, headers, body, None
    except Exception as exc:
        return None, url, {}, "", str(exc)


def fetch_crtsh_subdomains(host: str) -> tuple[list[str], str | None]:
    if _is_ip_literal(host) or "." not in host or host.endswith((".local", ".test", ".internal", ".localhost")):
        return [], "Skipped passive CT lookup for local/IP target."

    encoded = urllib.parse.quote(f"%.{host}")
    url = f"https://crt.sh/?q={encoded}&output=json"
    status, _, _, body, err = _fetch_url(url, timeout=12)
    if err or status != 200 or not body:
        return [], err or f"crt.sh returned HTTP {status}"

    try:
        rows = json.loads(body)
    except json.JSONDecodeError:
        return [], "crt.sh returned non-JSON response."
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return [], "crt.sh returned unexpected JSON."

    found: set[str] = set()
    for row in rows:
        name_val = str(row.get("name_value", ""))
        for line in name_val.splitlines():
            sub = line.strip().lower().lstrip("*.")
            if sub and is_in_scope(sub, host) and sub != host:
                try:
                    normalized, _ = normalize_target(sub)
                    if normalized == sub:
                        found.add(sub)
                except ValueError:
                    continue
    return sorted(found), None


def probe_subdomain_list(
    subdomains: list[str], *, limit: int = MAX_SUB_PROBES
) -> dict[str, dict[str, Any]]:
    """Politely probe HTTP status & title for up to `limit` in-scope subdomains."""
    targets = subdomains[:max(0, min(limit, MAX_SUB_PROBES))]
    if not targets:
        return {}

    def _one(sub: str) -> tuple[str, dict[str, Any]]:
        status, final_url, _, body, error = _fetch_url(f"https://{sub}/", timeout=5)
        if status is None:
            status, final_url, _, body, error = _fetch_url(f"http://{sub}/", timeout=5)
        return sub, {
            "status_code": status,
            "final_url": final_url if status is not None else "",
            "title": _extract_title(body) if body else "",
            "error": error,
        }

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_one, sub) for sub in targets]
        for fut in as_completed(futs):
            sub, info = fut.result()
            results[sub] = info
    return dict(sorted(results.items()))


def send_webhook_alert(webhook_url: str, target: str, total_changes: int, notes: list[str]) -> str | None:
    """POST a concise JSON alert message (compatible with Discord/Slack/generic hooks)."""
    url = validate_webhook_url(webhook_url)
    if not url:
        return None
    summary = f"ReconDiff: {total_changes} change(s) detected on {target}"
    if notes:
        summary += "\n" + "\n".join(f"• {n}" for n in notes[:5])
    payload = json.dumps({"content": summary, "text": summary}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    try:
        with _opener().open(req, timeout=8):
            return None
    except Exception as exc:
        return str(exc)


def _normalize_path(href: str, base_url: str, root_host: str) -> str | None:
    candidate = href.strip()
    if not candidate or candidate.startswith(("mailto:", "tel:", "javascript:", "data:")):
        return None
    full = urllib.parse.urljoin(base_url, candidate)
    parsed = urllib.parse.urlparse(full)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    # The path will be requested on the original origin, not another host or port.
    try:
        candidate_host, candidate_origin = normalize_target(full)
        _, base_origin = normalize_target(base_url)
    except ValueError:
        return None
    if candidate_host != root_host or candidate_origin != base_origin:
        return None
    path = parsed.path or "/"
    if path.startswith("//"):
        return None
    return path


def run_scan(
    raw_target: str,
    *,
    use_crtsh: bool = True,
    fetch_js: bool = True,
    probe_subs: bool = False,
) -> dict[str, Any]:
    host, base_url = normalize_target(raw_target)
    notes: list[str] = []
    scan_errors: list[str] = []

    dns_info = resolve_dns(host)
    if dns_info["error"]:
        notes.append(f"DNS lookup note: {dns_info['error']}")
        scan_errors.append("DNS lookup incomplete")

    subdomains: list[str] = []
    subdomain_probes: dict[str, dict[str, Any]] = {}
    if use_crtsh:
        subs, ct_err = fetch_crtsh_subdomains(host)
        subdomains = subs
        if ct_err:
            notes.append(f"CT lookup: {ct_err}")
            if not ct_err.startswith("Skipped passive CT lookup"):
                scan_errors.append("Certificate Transparency lookup incomplete")
        elif probe_subs and subdomains:
            subdomain_probes = probe_subdomain_list(subdomains)
            if any(p.get("error") or p.get("status_code") is None or p.get("status_code") in (429, 503)
                   for p in subdomain_probes.values()):
                scan_errors.append("One or more subdomain probes incomplete")
            if len(subdomains) > MAX_SUB_PROBES:
                notes.append(
                    f"Probed first {MAX_SUB_PROBES} of {len(subdomains)} subdomains (polite cap)."
                )

    status, final_url, headers, body, err = _fetch_url(base_url + "/")
    if err or status is None or not 200 <= status < 300:
        scan_errors.append("Primary HTTP response incomplete or non-successful")
    if err:
        notes.append(f"HTTP probe error: {err}")
    elif status in (403, 429, 503):
        notes.append(
            f"Target returned HTTP {status} — check whether a proxy, sandbox, rate limiter, or WAF blocked the request."
        )

    body_sha = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:16] if body else ""

    http_info = {
        "url": base_url + "/",
        "final_url": final_url,
        "status_code": status,
        "title": _extract_title(body),
        "content_type": headers.get("content-type", ""),
        "server": headers.get("server", ""),
        "body_length": len(body),
        "body_sha256": body_sha,
        "error": err,
    }

    sec_headers = {h: headers.get(h, "") for h in SECURITY_HEADERS}
    tech_headers = {h: headers.get(h, "") for h in TECH_HEADERS}

    endpoints: set[str] = {"/"}
    js_files: set[str] = set()
    js_routes: set[str] = set()
    secret_alerts: list[dict[str, str]] = []

    if body:
        for match in HREF_SRC_PATTERN.finditer(body):
            path = _normalize_path(match.group(1), final_url, host)
            if path:
                endpoints.add(path)
                if path.lower().endswith(".js"):
                    js_files.add(path)
        for m in ROUTE_PATTERN.finditer(body):
            js_routes.add(m.group(1).split("?", 1)[0])
        secret_alerts.extend(scan_for_secrets(body, "/"))

    r_status, _, _, r_body, r_err = _fetch_url(base_url + "/robots.txt")
    if r_err or r_status not in (200, 404, 410):
        scan_errors.append("robots.txt probe incomplete")
    if r_status == 200 and r_body:
        endpoints.add("/robots.txt")
        for line in r_body.splitlines():
            line_clean = line.strip()
            if line_clean.lower().startswith(("allow:", "disallow:")):
                parts = line_clean.split(":", 1)
                if len(parts) == 2 and parts[1].strip().startswith("/"):
                    endpoints.add(parts[1].strip().split()[0])

    s_status, _, _, s_body, s_err = _fetch_url(base_url + "/sitemap.xml")
    if s_err or s_status not in (200, 404, 410):
        scan_errors.append("sitemap.xml probe incomplete")
    if s_status == 200 and s_body:
        endpoints.add("/sitemap.xml")
        for loc in LOC_PATTERN.findall(s_body)[:100]:
            path = _normalize_path(loc, base_url, host)
            if path:
                endpoints.add(path)

    if fetch_js and js_files:
        for js_path in sorted(js_files)[:MAX_JS_FILES]:
            j_status, _, _, j_body, j_err = _fetch_url(base_url + js_path)
            if j_err or j_status != 200:
                scan_errors.append("JavaScript inspection incomplete")
            if j_status == 200 and j_body:
                for m in ROUTE_PATTERN.finditer(j_body):
                    js_routes.add(m.group(1).split("?", 1)[0])
                secret_alerts.extend(scan_for_secrets(j_body, js_path))
        if len(js_files) > MAX_JS_FILES:
            notes.append(
                f"Inspected first {MAX_JS_FILES} of {len(js_files)} JS files (polite cap)."
            )

    return {
        "target": host,
        "scan_origin": base_url,
        "scan_profile": {"use_crtsh": use_crtsh, "fetch_js": fetch_js, "probe_subs": probe_subs},
        "scan_health": {"complete": not scan_errors, "errors": sorted(set(scan_errors))},
        "dns": dns_info,
        "subdomains": subdomains,
        "subdomain_probes": subdomain_probes,
        "http": http_info,
        "security_headers": sec_headers,
        "tech_headers": tech_headers,
        "endpoints": sorted(endpoints),
        "js_files": sorted(js_files),
        "js_routes": sorted(js_routes),
        "secret_alerts": secret_alerts[:25],
        "notes": notes,
    }
