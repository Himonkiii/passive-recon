"""Stage 2 FastAPI application for strictly passive OSINT domain recon."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any, AsyncIterator, Literal
import uuid

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import httpx
from pydantic import BaseModel, field_validator

from collectors.crtsh import collect_crtsh
from collectors.dns_headers import collect_dns_and_headers
from collectors.port_scanner import (
    MAX_CUSTOM_PORTS,
    _skipped_result as skipped_port_scan,
    collect_port_scan,
    compute_shodan_comparison,
)
from collectors.rdap import collect_rdap
from collectors.shodan_idb import collect_shodan_idb
from collectors.web_intel import collect_web_intel
from database import (
    compute_diff,
    delete_scan_by_id,
    delete_scans_bulk,
    delete_scans_by_domain,
    get_latest_scan_for_domain,
    get_recent_cached_scan,
    get_scan_by_id,
    init_db,
    list_scans,
    save_scan,
)

USER_AGENT = "osint-dashboard-stage2/0.2 (passive-recon)"
CACHE_TTL_MINUTES = 10
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema automatically on application startup."""
    init_db()
    yield


app = FastAPI(
    title="Passive OSINT Dashboard",
    description="Strictly passive, keyless domain reconnaissance API with SQLite history and diffing (Stage 2).",
    version="0.3.0",
    lifespan=lifespan,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"
if not STATIC_DIR.exists():
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
if not TEMPLATES_DIR.exists():
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)


def _load_dotenv(env_path: Path) -> None:
    """Lightweight stdlib .env loader (never overrides existing environment variables)."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
                val = val[1:-1]
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        return


_load_dotenv(BASE_DIR / ".env")

ACTIVE_SCAN_COOKIE_NAME = "active_scan_once"
SESSION_COOKIE_NAME = "pr_sid"
SESSION_COOKIE_MAX_AGE_S = 60 * 60 * 24 * 365  # 1 year
ACTIVE_SCAN_TOKEN_TTL_S = 300    # 5 minutes max before unused single-use token expires
ACTIVE_SCAN_VERCEL_TTL_S = 90    # Short fallback TTL for stateless Vercel cold invocations
ACTIVE_SCAN_RATE_LIMIT = 5       # max failed attempts per window
ACTIVE_SCAN_RATE_WINDOW_S = 60.0
_UNLOCK_FAILURES: dict[str, deque[float]] = defaultdict(deque)
_SINGLE_USE_TOKENS: dict[str, float] = {}


class ActiveScanUnlockRequest(BaseModel):
    """Authorization key submission payload."""

    key: str


def _get_client_ip(http_request: Request) -> str:
    fwd = http_request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip() or "unknown"
    client = http_request.client
    return client.host if client and client.host else "unknown"


def _is_https_request(http_request: Request) -> bool:
    proto = http_request.headers.get("x-forwarded-proto", "").lower()
    if proto == "https":
        return True
    if os.environ.get("VERCEL"):
        return True
    return http_request.url.scheme == "https"


def _is_valid_uuid(value: str) -> bool:
    if not value:
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return str(parsed) == value.lower()


def get_or_create_session_id(request: Request, response: Response) -> str:
    """Read anonymous per-browser pr_sid cookie or mint a new HttpOnly UUID cookie."""
    existing = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
    if _is_valid_uuid(existing):
        return existing.lower()
    new_sid = str(uuid.uuid4())
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=new_sid,
        max_age=SESSION_COOKIE_MAX_AGE_S,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    return new_sid


def _verify_active_scan_key(submitted: str) -> bool:
    """Verify submitted key against salted scrypt hash in ACTIVE_SCAN_KEY_HASH."""
    stored = os.environ.get("ACTIVE_SCAN_KEY_HASH", "").strip()
    if not stored or not submitted:
        return False
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        derived = hashlib.scrypt(
            submitted.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(derived, expected)


def _sign_active_cookie(exp_ts: int) -> str | None:
    secret = os.environ.get("ACTIVE_SCAN_COOKIE_SECRET", "").strip()
    if not secret:
        return None
    payload = str(exp_ts)
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _prune_single_use_tokens(now_ts: float) -> None:
    expired = [tok for tok, exp in _SINGLE_USE_TOKENS.items() if exp < now_ts]
    for tok in expired:
        _SINGLE_USE_TOKENS.pop(tok, None)


def _issue_single_use_cookie() -> tuple[str | None, int]:
    """Return (cookie_value, max_age) using server-side single-use store (or short HMAC on Vercel)."""
    now_ts = time.time()
    if os.environ.get("VERCEL"):
        exp_ts = int(now_ts) + ACTIVE_SCAN_VERCEL_TTL_S
        return _sign_active_cookie(exp_ts), ACTIVE_SCAN_VERCEL_TTL_S
    _prune_single_use_tokens(now_ts)
    tok = secrets.token_urlsafe(32)
    _SINGLE_USE_TOKENS[tok] = now_ts + ACTIVE_SCAN_TOKEN_TTL_S
    return tok, ACTIVE_SCAN_TOKEN_TTL_S


def _verify_hmac_token(token: str) -> bool:
    secret = os.environ.get("ACTIVE_SCAN_COOKIE_SECRET", "").strip()
    if not secret or not token or "." not in token:
        return False
    payload, sig = token.split(".", 1)
    if not payload.isdigit():
        return False
    try:
        exp_ts = int(payload)
    except ValueError:
        return False
    if exp_ts < int(time.time()):
        return False
    expected_sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected_sig)


def _is_active_scan_unlocked(http_request: Request) -> bool:
    token = http_request.cookies.get(ACTIVE_SCAN_COOKIE_NAME, "")
    if not token:
        return False
    if os.environ.get("VERCEL"):
        return _verify_hmac_token(token)
    now_ts = time.time()
    _prune_single_use_tokens(now_ts)
    exp = _SINGLE_USE_TOKENS.get(token)
    return bool(exp is not None and exp >= now_ts)


def _consume_active_scan_token(http_request: Request) -> bool:
    """Atomically verify AND consume (delete) the single-use active-scan token."""
    token = http_request.cookies.get(ACTIVE_SCAN_COOKIE_NAME, "")
    if not token:
        return False
    if os.environ.get("VERCEL"):
        return _verify_hmac_token(token)
    now_ts = time.time()
    _prune_single_use_tokens(now_ts)
    exp = _SINGLE_USE_TOKENS.pop(token, None)
    return bool(exp is not None and exp >= now_ts)


def _prune_rate_window(ip: str, now: float) -> deque[float]:
    bucket = _UNLOCK_FAILURES[ip]
    cutoff = now - ACTIVE_SCAN_RATE_WINDOW_S
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    return bucket

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.middleware("http")
async def add_static_cache_headers(request: Request, call_next: Any) -> Response:
    """Cache /static/ assets in the browser so new tabs avoid cold serverless fetches."""
    response = await call_next(request)
    if request.url.path.startswith("/static/") and "cache-control" not in response.headers:
        response.headers["Cache-Control"] = "public, max-age=86400, stale-while-revalidate=604800"
    return response


class ScanRequest(BaseModel):
    """Validated scan target payload."""

    domain: str
    force: bool = False
    active_port_scan: bool = False
    custom_ports: list[int] | None = None

    @field_validator("custom_ports", mode="before")
    @classmethod
    def validate_custom_ports(cls, value: Any) -> list[int] | None:
        if value is None:
            return None
        if not isinstance(value, list):
            raise ValueError("custom_ports must be a list of integers.")
        if not value:
            raise ValueError("custom_ports must not be empty when provided.")
        deduped: list[int] = []
        seen: set[int] = set()
        for item in value:
            if isinstance(item, bool) or not isinstance(item, int) or item < 1 or item > 65535:
                raise ValueError(f"Invalid TCP port '{item}'. Ports must be integers between 1 and 65535.")
            if item not in seen:
                seen.add(item)
                deduped.append(item)
        if len(deduped) > MAX_CUSTOM_PORTS:
            raise ValueError(f"Maximum of {MAX_CUSTOM_PORTS} custom ports allowed per scan.")
        return sorted(deduped)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        raw = value.strip().lower()
        if not raw:
            raise ValueError("Domain must not be empty.")

        # Strip a single trailing DNS root dot if supplied.
        if raw.endswith("."):
            raw = raw[:-1]

        if any(token in raw for token in ("://", "/", "?", "#", ":", "@", " ", "\t", "\n", "\\")):
            raise ValueError("Provide a bare domain name without scheme, path, port, or whitespace.")

        if len(raw) > 253:
            raise ValueError("Domain name exceeds maximum length of 253 characters.")

        try:
            ipaddress.ip_address(raw)
        except ValueError:
            pass
        else:
            raise ValueError("Provide a domain name, not a raw IP address.")

        labels = raw.split(".")
        if len(labels) < 2:
            raise ValueError("Domain must include at least one dot (e.g., example.com).")

        for label in labels:
            if not DOMAIN_LABEL_RE.match(label):
                raise ValueError(
                    f"Invalid domain label '{label}'. Use only letters, digits, and internal hyphens (1-63 chars)."
                )

        if not TLD_RE.match(labels[-1]):
            raise ValueError(f"Invalid top-level domain '{labels[-1]}'.")

        return raw


def _safe_exception_result(name: str, exc: BaseException) -> dict[str, Any]:
    """Fallback guard if a collector unexpectedly raises."""
    return {
        "status": "error",
        "error": f"Unhandled {name} collector failure: {exc}",
    }


def _build_summary(
    domain: str,
    scanned_at: str,
    duration_ms: int,
    dns_headers: dict[str, Any],
    rdap: dict[str, Any],
    crtsh: dict[str, Any],
    shodan_idb: dict[str, Any],
    web_intel: dict[str, Any] | None = None,
    port_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    web_intel = web_intel if isinstance(web_intel, dict) else {}
    port_scan = port_scan if isinstance(port_scan, dict) else {}
    dns_block = dns_headers.get("dns", {}) if isinstance(dns_headers.get("dns"), dict) else {}
    records = dns_block.get("records", {}) if isinstance(dns_block.get("records"), dict) else {}
    email_sec = (
        dns_block.get("email_security", {})
        if isinstance(dns_block.get("email_security"), dict)
        else {}
    )
    headers_block = (
        dns_headers.get("http_headers", {})
        if isinstance(dns_headers.get("http_headers"), dict)
        else {}
    )

    collector_statuses = {
        "dns_headers": dns_headers.get("status", "error"),
        "dns": dns_block.get("status", "error"),
        "http_headers": headers_block.get("status", "error"),
        "rdap": rdap.get("status", "error"),
        "crtsh": crtsh.get("status", "error"),
        "shodan_idb": shodan_idb.get("status", "error"),
        "web_intel": web_intel.get("status", "skipped"),
        "port_scan": port_scan.get("status", "skipped"),
    }

    core_statuses = [
        collector_statuses["dns_headers"],
        collector_statuses["rdap"],
        collector_statuses["crtsh"],
        collector_statuses["shodan_idb"],
    ]
    if all(status == "ok" for status in core_statuses):
        overall_status = "ok"
    elif all(status == "error" for status in core_statuses):
        overall_status = "error"
    else:
        overall_status = "partial"

    shodan_results = shodan_idb.get("results", [])
    ips_with_data = sum(
        1 for item in shodan_results if isinstance(item, dict) and item.get("status") == "ok"
    )

    tls_block = web_intel.get("tls", {}) if isinstance(web_intel.get("tls"), dict) else {}
    geo_block = web_intel.get("ip_geo", {}) if isinstance(web_intel.get("ip_geo"), dict) else {}
    surface_block = web_intel.get("surface", {}) if isinstance(web_intel.get("surface"), dict) else {}
    history_block = web_intel.get("history", {}) if isinstance(web_intel.get("history"), dict) else {}
    urlscan_block = history_block.get("urlscan", {}) if isinstance(history_block.get("urlscan"), dict) else {}
    wayback_block = history_block.get("wayback", {}) if isinstance(history_block.get("wayback"), dict) else {}
    geo_results = geo_block.get("results", []) if isinstance(geo_block.get("results"), list) else []
    first_geo_ok = next(
        (g for g in geo_results if isinstance(g, dict) and g.get("status") == "ok"),
        None,
    )

    return {
        "domain": domain,
        "scanned_at": scanned_at,
        "duration_ms": duration_ms,
        "overall_status": overall_status,
        "collector_statuses": collector_statuses,
        "ipv4_count": len(records.get("A", [])),
        "ipv6_count": len(records.get("AAAA", [])),
        "spf_present": bool(email_sec.get("spf_present", False)),
        "dmarc_present": bool(email_sec.get("dmarc_present", False)),
        "http_scheme_used": headers_block.get("scheme_used"),
        "http_status_code": headers_block.get("status_code"),
        "server_banner": headers_block.get("server"),
        "security_headers_present": headers_block.get("present_count", 0),
        "security_headers_total": headers_block.get("total_headers", 6),
        "registrar": rdap.get("registrar"),
        "subdomain_source": crtsh.get("source"),
        "subdomain_count": crtsh.get("subdomain_count", 0),
        "cert_count": crtsh.get("cert_count", 0),
        "shodan_ips_queried": len(shodan_idb.get("queried_ips", [])),
        "shodan_ips_with_data": ips_with_data,
        "open_port_count": len(shodan_idb.get("unique_ports", [])),
        "cve_count": len(shodan_idb.get("unique_vulns", [])),
        "tls_days_until_expiry": tls_block.get("days_until_expiry"),
        "tech_count": len(surface_block.get("tech_stack", []) or []),
        "cookie_issue_count": int(surface_block.get("cookie_issues_count", 0) or 0),
        "hosting_provider": (first_geo_ok.get("isp") or first_geo_ok.get("org")) if first_geo_ok else None,
        "urlscan_count": int(urlscan_block.get("total", 0) or 0),
        "wayback_count": int(wayback_block.get("count", 0) or 0),
        "active_scan_ran": port_scan.get("status") == "ok",
        "active_open_port_count": len(port_scan.get("open_port_numbers", []) or []),
    }


def _format_list_md(items: list[Any], empty: str = "_None_") -> str:
    if not items:
        return empty
    return ", ".join(f"`{item}`" for item in items)


def _render_markdown_report(record: dict[str, Any]) -> str:
    """Render a stored scan record as a clean Markdown recon brief."""
    scan_id = record["id"]
    domain = record["domain"]
    scanned_at = record["scanned_at"]
    overall_status = record["overall_status"]
    summary = record["summary"]
    diff = record["diff"]
    data = record["data"]

    dns_headers = data.get("dns_headers", {})
    dns = dns_headers.get("dns", {}) if isinstance(dns_headers, dict) else {}
    records = dns.get("records", {}) if isinstance(dns, dict) else {}
    email_sec = dns.get("email_security", {}) if isinstance(dns, dict) else {}
    http_headers = dns_headers.get("http_headers", {}) if isinstance(dns_headers, dict) else {}
    rdap = data.get("rdap", {})
    crtsh = data.get("crtsh", {})
    shodan = data.get("shodan_idb", {})

    lines: list[str] = [
        f"# OSINT Recon Brief: {domain}",
        "",
        f"- **Scan ID:** `{scan_id}`",
        f"- **Scanned At:** `{scanned_at}`",
        f"- **Overall Status:** `{overall_status}`",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Domain | `{domain}` |",
        f"| Duration | `{summary.get('duration_ms', 0)} ms` |",
        f"| IPv4 / IPv6 Count | `{summary.get('ipv4_count', 0)}` / `{summary.get('ipv6_count', 0)}` |",
        f"| SPF / DMARC | `{summary.get('spf_present', False)}` / `{summary.get('dmarc_present', False)}` |",
        f"| HTTP Scheme / Status | `{summary.get('http_scheme_used') or 'N/A'}` / `{summary.get('http_status_code') or 'N/A'}` |",
        f"| Server Banner | `{summary.get('server_banner') or 'N/A'}` |",
        f"| Security Headers Score | `{summary.get('security_headers_present', 0)}/{summary.get('security_headers_total', 6)}` |",
        f"| Registrar | `{summary.get('registrar') or 'N/A'}` |",
        f"| Subdomains ({summary.get('subdomain_source') or 'N/A'}) | `{summary.get('subdomain_count', 0)}` (certs: `{summary.get('cert_count', 0)}`) |",
        f"| Shodan Hosts (data/queried) | `{summary.get('shodan_ips_with_data', 0)}/{summary.get('shodan_ips_queried', 0)}` |",
        f"| Unique Open Ports / CVEs | `{summary.get('open_port_count', 0)}` / `{summary.get('cve_count', 0)}` |",
        "",
        "## Diff vs Previous Scan",
        "",
    ]

    if not diff.get("has_previous_scan"):
        lines.append("_No previous scan available for this domain._")
    else:
        lines.append(
            f"- **Previous Scan ID:** `{diff.get('previous_scan_id')}` (`{diff.get('previous_scanned_at')}`)"
        )
        lines.append(f"- **Has Changes:** `{diff.get('has_changes', False)}`")
        lines.append(f"- **New Subdomains:** {_format_list_md(diff.get('new_subdomains', []))}")
        lines.append(f"- **Removed Subdomains:** {_format_list_md(diff.get('removed_subdomains', []))}")
        lines.append(f"- **New Ports:** {_format_list_md(diff.get('new_ports', []))}")
        lines.append(f"- **Removed Ports:** {_format_list_md(diff.get('removed_ports', []))}")
        lines.append(f"- **New Vulns (CVEs):** {_format_list_md(diff.get('new_vulns', []))}")
        lines.append(f"- **Removed Vulns (CVEs):** {_format_list_md(diff.get('removed_vulns', []))}")
        hc = diff.get("header_score_changed")
        if isinstance(hc, dict):
            lines.append(
                f"- **Header Score Changed:** `{hc.get('old')}/{hc.get('total')}` -> `{hc.get('new')}/{hc.get('total')}`"
            )
        else:
            lines.append("- **Header Score Changed:** _No change_")

    lines.extend(["", "## RDAP", ""])
    lines.append(f"- **Status:** `{rdap.get('status', 'error')}`")
    lines.append(f"- **Queried Domain:** `{rdap.get('queried_domain') or domain}`")
    lines.append(f"- **Registrar:** `{rdap.get('registrar') or 'N/A'}`")
    lines.append(f"- **Domain Status:** {_format_list_md(rdap.get('domain_status', []))}")
    lines.append(f"- **Creation Date:** `{rdap.get('creation_date') or 'N/A'}`")
    lines.append(f"- **Expiration Date:** `{rdap.get('expiration_date') or 'N/A'}`")
    lines.append(f"- **Nameservers:** {_format_list_md(rdap.get('nameservers', []))}")
    if rdap.get("error"):
        lines.append(f"- **Error:** {rdap['error']}")

    lines.extend(["", "## DNS & Email Security", ""])
    lines.append(f"- **SPF Present:** `{email_sec.get('spf_present', False)}`")
    lines.append(f"- **DMARC Present:** `{email_sec.get('dmarc_present', False)}`")
    for rtype in ("A", "AAAA", "NS", "TXT", "_dmarc"):
        lines.append(f"- **{rtype}:** {_format_list_md(records.get(rtype, []))}")
    mx_records = records.get("MX", [])
    if mx_records:
        mx_fmt = ", ".join(f"`{m.get('preference')} {m.get('exchange')}`" for m in mx_records)
        lines.append(f"- **MX:** {mx_fmt}")
    else:
        lines.append("- **MX:** _None_")
    dns_errors = dns.get("errors", {})
    if dns_errors:
        lines.append("- **Errors:**")
        for rtype, msg in dns_errors.items():
            lines.append(f"  - `{rtype}`: {msg}")

    lines.extend(["", "## HTTP Headers", ""])
    lines.append(f"- **Status:** `{http_headers.get('status', 'error')}`")
    lines.append(f"- **URL:** `{http_headers.get('url') or 'N/A'}`")
    lines.append(f"- **HTTP Status Code:** `{http_headers.get('status_code') or 'N/A'}`")
    lines.append(f"- **Server Banner:** `{http_headers.get('server') or 'N/A'}`")
    lines.append(f"- **X-Powered-By:** `{http_headers.get('x_powered_by') or 'N/A'}`")
    lines.append(
        f"- **Score:** `{http_headers.get('present_count', 0)}/{http_headers.get('total_headers', 6)}`"
    )
    if http_headers.get("error"):
        lines.append(f"- **Error:** {http_headers['error']}")
    lines.extend(["", "| Header | Present | Value |", "| --- | --- | --- |"])
    sec_headers = http_headers.get("security_headers", {})
    for header_name, meta in sec_headers.items():
        present = bool(meta.get("present")) if isinstance(meta, dict) else False
        val = meta.get("value") if isinstance(meta, dict) else None
        escaped_val = str(val).replace("|", r"\|") if val else ""
        safe_val = f"`{escaped_val}`" if escaped_val else "—"
        lines.append(f"| `{header_name}` | `{'yes' if present else 'no'}` | {safe_val} |")
    if http_headers.get("notes"):
        lines.append("")
        lines.append("**Notes:**")
        for note in http_headers["notes"]:
            lines.append(f"- {note}")

    lines.extend(["", "## Shodan InternetDB (Hosts / Ports / CVEs)", ""])
    lines.append(f"- **Status:** `{shodan.get('status', 'error')}`")
    lines.append(f"- **Queried IPs:** {_format_list_md(shodan.get('queried_ips', []))}")
    if shodan.get("skipped_ips_count"):
        lines.append(f"- **Skipped IPs (cap 5):** `{shodan['skipped_ips_count']}`")
    for host in shodan.get("results", []):
        lines.extend(["", f"### Host `{host.get('ip')}` (`{host.get('status')}`)"])
        if host.get("error"):
            lines.append(f"- **Error:** {host['error']}")
            continue
        lines.append(f"- **Ports:** {_format_list_md(host.get('ports', []))}")
        lines.append(f"- **Hostnames:** {_format_list_md(host.get('hostnames', []))}")
        lines.append(f"- **Tags:** {_format_list_md(host.get('tags', []))}")
        lines.append(f"- **CPEs:** {_format_list_md(host.get('cpes', []))}")
        vulns = host.get("vulns", [])
        lines.append(f"- **CVEs ({len(vulns)}):** {_format_list_md(vulns)}")

    lines.extend(["", "## Subdomains", ""])
    lines.append(f"- **Status:** `{crtsh.get('status', 'error')}`")
    lines.append(f"- **Source:** `{crtsh.get('source') or 'N/A'}`")
    lines.append(f"- **Subdomain Count:** `{crtsh.get('subdomain_count', 0)}`")
    lines.append(f"- **Certificate Count:** `{crtsh.get('cert_count', 0)}`")
    if crtsh.get("error"):
        lines.append(f"- **Error:** {crtsh['error']}")
    if crtsh.get("notes"):
        for note in crtsh["notes"]:
            lines.append(f"- **Note:** {note}")

    top_issuers = crtsh.get("top_issuers", [])
    if top_issuers:
        lines.extend(["", "| Top Issuer | Certificates |", "| --- | --- |"])
        for issuer in top_issuers:
            safe_issuer = str(issuer.get("issuer", "")).replace("|", "\\|")
            lines.append(f"| {safe_issuer} | `{issuer.get('count', 0)}` |")

    subdomains = crtsh.get("subdomains", [])
    lines.append("")
    if subdomains:
        lines.append("```text")
        lines.extend(subdomains)
        lines.append("```")
    else:
        lines.append("_No subdomains found._")

    web_intel = data.get("web_intel")
    if isinstance(web_intel, dict):
        tls = web_intel.get("tls", {}) if isinstance(web_intel.get("tls"), dict) else {}
        ip_geo = web_intel.get("ip_geo", {}) if isinstance(web_intel.get("ip_geo"), dict) else {}
        surface = web_intel.get("surface", {}) if isinstance(web_intel.get("surface"), dict) else {}
        hist = web_intel.get("history", {}) if isinstance(web_intel.get("history"), dict) else {}
        urlscan = hist.get("urlscan", {}) if isinstance(hist.get("urlscan"), dict) else {}
        wayback = hist.get("wayback", {}) if isinstance(hist.get("wayback"), dict) else {}

        lines.extend(["", "## Web, TLS & Tech Intelligence", ""])
        lines.append("### Live TLS Certificate (port 443)")
        lines.append(f"- **Status:** `{tls.get('status', 'error')}`")
        if tls.get("error"):
            lines.append(f"- **Error:** {tls['error']}")
        else:
            lines.append(f"- **TLS Version:** `{tls.get('tls_version') or 'N/A'}`")
            lines.append(f"- **Subject CN:** `{tls.get('subject_cn') or 'N/A'}`")
            lines.append(f"- **Issuer:** `{tls.get('issuer') or 'N/A'}`")
            lines.append(f"- **Valid:** `{tls.get('valid_from') or 'N/A'}` -> `{tls.get('valid_to') or 'N/A'}` (`{tls.get('days_until_expiry')}` days left)")
            lines.append(f"- **SANs:** {_format_list_md(tls.get('sans', []))}")

        lines.extend(["", "### IP Geolocation & ASN"])
        geo_results = ip_geo.get("results", [])
        if not geo_results:
            lines.append("_No IP geolocation records._")
        else:
            for g in geo_results:
                if g.get("status") != "ok":
                    lines.append(f"- `{g.get('ip')}`: `{g.get('status')}` — {g.get('error') or 'unavailable'}")
                    continue
                loc = ", ".join(p for p in (g.get("city"), g.get("region"), g.get("country")) if p) or "Unknown"
                flags = []
                if g.get("hosting") is True:
                    flags.append("hosting")
                if g.get("proxy") is True:
                    flags.append("proxy")
                flag_txt = f" | flags: {', '.join(flags)}" if flags else ""
                lines.append(
                    f"- `{g.get('ip')}` ({g.get('source')}): **{loc}** | ISP: `{g.get('isp') or 'N/A'}` | ASN: `{g.get('asn') or 'N/A'}`{flag_txt}"
                )

        lines.extend(["", "### Tech Stack, Cookies & Public Surface"])
        lines.append(f"- **Title:** `{surface.get('title') or 'N/A'}`")
        if surface.get("meta_description"):
            lines.append(f"- **Description:** {surface['meta_description']}")
        if surface.get("meta_generator"):
            lines.append(f"- **Generator:** `{surface['meta_generator']}`")
        tech_names = [f"{t.get('name')} ({t.get('category')})" for t in surface.get("tech_stack", []) if isinstance(t, dict)]
        lines.append(f"- **Detected Tech:** {_format_list_md(tech_names)}")
        lines.append(f"- **Public Emails:** {_format_list_md(surface.get('public_emails', []))}")

        cookies = surface.get("cookies", [])
        if cookies:
            lines.extend(["", "| Cookie | HttpOnly | Secure | SameSite | Missing |", "| --- | --- | --- | --- | --- |"])
            for ck in cookies:
                missing_str = ", ".join(ck.get("missing_flags", [])) or "None"
                lines.append(
                    f"| `{ck.get('name')}` | `{'yes' if ck.get('http_only') else 'no'}` | `{'yes' if ck.get('secure') else 'no'}` | `{ck.get('same_site') or 'None'}` | `{missing_str}` |"
                )

        robots = surface.get("robots_txt", {}) if isinstance(surface.get("robots_txt"), dict) else {}
        sitemap = surface.get("sitemap_xml", {}) if isinstance(surface.get("sitemap_xml"), dict) else {}
        sec_txt = surface.get("security_txt", {}) if isinstance(surface.get("security_txt"), dict) else {}
        lines.append("")
        lines.append(f"- **robots.txt:** `{'present' if robots.get('exists') else 'missing'}` (Disallow: `{len(robots.get('disallow', []))}`, Sitemaps: `{len(robots.get('sitemaps', []))}`)")
        if robots.get("disallow"):
            lines.append(f"  - Disallow: {_format_list_md(robots['disallow'][:15])}")
        lines.append(f"- **sitemap.xml:** `{'present' if sitemap.get('exists') else 'missing'}` (URLs: `{sitemap.get('url_count', 0)}{'+' if sitemap.get('capped') else ''}`)")
        lines.append(f"- **security.txt:** `{'present' if sec_txt.get('present') else 'missing'}` (Contacts: {_format_list_md(sec_txt.get('contacts', []))})")

        lines.extend(["", "### Passive Third-Party History"])
        lines.append(f"- **urlscan.io:** `{urlscan.get('status', 'error')}` — total `{urlscan.get('total', 0)}` public scans")
        latest = urlscan.get("latest")
        if isinstance(latest, dict):
            lines.append(
                f"  - Latest: `{latest.get('timestamp') or 'N/A'}` | server: `{latest.get('server') or 'N/A'}` | title: `{latest.get('title') or 'N/A'}` | {latest.get('result_url') or ''}"
            )
        lines.append(f"- **Wayback Machine:** `{wayback.get('status', 'error')}` — `{wayback.get('count', 0)}` unique archived URLs")
        for wb in wayback.get("urls", [])[:15]:
            lines.append(f"  - `{wb.get('timestamp')}` [{wb.get('status_code')}] {wb.get('url')}")

    port_scan = data.get("port_scan")
    if isinstance(port_scan, dict) and port_scan.get("status") in {"ok", "error"}:
        lines.extend(["", "## Live TCP Connect Scan (Opt-in)", ""])
        lines.append(f"- **Status:** `{port_scan.get('status')}`")
        lines.append(f"- **Target IP:** `{port_scan.get('target_ip') or 'N/A'}`")
        lines.append(f"- **Ports Scanned:** `{port_scan.get('ports_scanned', 0)}` (`{port_scan.get('duration_ms', 0)} ms`)")
        if port_scan.get("error"):
            lines.append(f"- **Error:** {port_scan['error']}")
        open_items = port_scan.get("open_ports", [])
        if open_items:
            lines.extend(["", "| Port | Service | Latency | Banner |", "| --- | --- | --- | --- |"])
            for item in open_items:
                banner_txt = str(item.get("banner") or "—").replace("|", r"\|")
                lines.append(
                    f"| `{item.get('port')}` | `{item.get('service')}` | `{item.get('latency_ms')} ms` | `{banner_txt}` |"
                )
        comp = port_scan.get("comparison_with_shodan", {})
        if isinstance(comp, dict):
            lines.append("")
            lines.append(f"- **Both Live & Shodan:** {_format_list_md(comp.get('both', []))}")
            lines.append(f"- **Live Only:** {_format_list_md(comp.get('live_only', []))}")
            lines.append(f"- **Shodan Only:** {_format_list_md(comp.get('shodan_only', []))}")

    lines.append("")
    return "\n".join(lines)


@app.get("/", response_class=HTMLResponse)
async def root(request: Request) -> HTMLResponse:
    """Serve the Starter / Landing Page."""
    resp = templates.TemplateResponse(request=request, name="index.html")
    get_or_create_session_id(request, resp)
    return resp


@app.get("/report", response_class=HTMLResponse)
async def report_page(request: Request) -> HTMLResponse:
    """Serve the Live Scan Progress & Results Page (?domain=...&force=...)."""
    resp = templates.TemplateResponse(
        request=request,
        name="report.html",
        context={"scan_id": None},
    )
    get_or_create_session_id(request, resp)
    return resp


@app.get("/report/{scan_id}", response_class=HTMLResponse)
async def report_by_id_page(request: Request, scan_id: int) -> HTMLResponse:
    """Serve a bookmarkable saved scan report page scoped to this browser session."""
    probe = Response()
    session_id = get_or_create_session_id(request, probe)
    record = get_scan_by_id(scan_id, session_id=session_id) if scan_id > 0 else None
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    resp = templates.TemplateResponse(
        request=request,
        name="report.html",
        context={"scan_id": scan_id},
    )
    if "set-cookie" in probe.headers:
        resp.headers.append("set-cookie", probe.headers["set-cookie"])
    return resp


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    """Avoid spurious 404 favicon noise in browser and serverless logs."""
    return Response(status_code=204)


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@app.get("/api/active-scan/status")
async def active_scan_status(http_request: Request) -> dict[str, bool]:
    """Return whether the caller holds a valid signed active-scan authorization cookie."""
    return {"unlocked": _is_active_scan_unlocked(http_request)}


@app.post("/api/active-scan/lock")
async def active_scan_lock(http_request: Request) -> JSONResponse:
    """Immediately revoke any current single-use active-scan token and clear cookie."""
    _consume_active_scan_token(http_request)
    resp = JSONResponse(status_code=200, content={"unlocked": False})
    resp.delete_cookie(key=ACTIVE_SCAN_COOKIE_NAME, path="/")
    return resp


@app.post("/api/active-scan/unlock")
async def active_scan_unlock(payload: ActiveScanUnlockRequest, http_request: Request) -> JSONResponse:
    """Verify active port scan key via scrypt + issue single-use HttpOnly cookie."""
    client_ip = _get_client_ip(http_request)
    now = time.monotonic()
    bucket = _prune_rate_window(client_ip, now)
    if len(bucket) >= ACTIVE_SCAN_RATE_LIMIT:
        return JSONResponse(
            status_code=429,
            content={
                "unlocked": False,
                "detail": "Easy there—5 wrong tries already. Take a 60s breather and try again.",
            },
        )

    if not _verify_active_scan_key(payload.key):
        bucket.append(now)
        return JSONResponse(
            status_code=403,
            content={"unlocked": False, "detail": "Wrong key."},
        )

    bucket.clear()
    cookie_val, max_age = _issue_single_use_cookie()
    if not cookie_val:
        return JSONResponse(
            status_code=500,
            content={"unlocked": False, "detail": "Server authorization secret is not configured."},
        )

    resp = JSONResponse(status_code=200, content={"unlocked": True})
    resp.set_cookie(
        key=ACTIVE_SCAN_COOKIE_NAME,
        value=cookie_val,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(http_request),
        path="/",
    )
    return resp


@app.post("/api/scan")
async def scan_domain(request: ScanRequest, http_request: Request, response: Response) -> dict[str, Any]:
    """Run (or serve cached) passive OSINT recon with SQLite persistence and change diffing."""
    domain = request.domain
    session_id = get_or_create_session_id(http_request, response)

    if request.active_port_scan:
        if not _consume_active_scan_token(http_request):
            response.delete_cookie(key=ACTIVE_SCAN_COOKIE_NAME, path="/")
            raise HTTPException(
                status_code=403,
                detail="Active port scan requires authorization key",
            )
        # Always clear single-use cookie on active scan response
        response.delete_cookie(key=ACTIVE_SCAN_COOKIE_NAME, path="/")

    if not request.force:
        cached = get_recent_cached_scan(
            domain,
            max_age_minutes=CACHE_TTL_MINUTES,
            session_id=session_id,
        )
        if cached is not None:
            cached_ps = cached["data"].get("port_scan", {})
            needs_active = request.active_port_scan and (
                not isinstance(cached_ps, dict) or cached_ps.get("status") != "ok"
            )
            if not needs_active:
                return {
                    **cached["data"],
                    "scan_id": cached["id"],
                    "cached": True,
                    "diff": cached["diff"],
                }

    started = time.perf_counter()
    scanned_at = datetime.now(timezone.utc).isoformat()

    async with httpx.AsyncClient(
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
    ) as client:
        dns_headers_raw, rdap_raw, crtsh_raw = await asyncio.gather(
            collect_dns_and_headers(domain, client=client),
            collect_rdap(domain, client=client),
            collect_crtsh(domain, client=client),
            return_exceptions=True,
        )

        dns_headers = (
            _safe_exception_result("dns_headers", dns_headers_raw)
            if isinstance(dns_headers_raw, BaseException)
            else dns_headers_raw
        )
        rdap = (
            _safe_exception_result("rdap", rdap_raw)
            if isinstance(rdap_raw, BaseException)
            else rdap_raw
        )
        crtsh = (
            _safe_exception_result("crtsh", crtsh_raw)
            if isinstance(crtsh_raw, BaseException)
            else crtsh_raw
        )

        ipv4_addresses: list[str] = []
        dns_block = dns_headers.get("dns")
        if isinstance(dns_block, dict):
            records = dns_block.get("records")
            if isinstance(records, dict):
                raw_a = records.get("A", [])
                if isinstance(raw_a, list):
                    ipv4_addresses = [str(ip) for ip in raw_a]

        tasks = [
            collect_shodan_idb(ipv4_addresses, client=client),
            collect_web_intel(domain, ipv4_addresses=ipv4_addresses, client=client),
        ]
        if request.active_port_scan:
            tasks.append(
                collect_port_scan(
                    ipv4_addresses=ipv4_addresses,
                    custom_ports=request.custom_ports,
                )
            )

        second_stage = await asyncio.gather(*tasks, return_exceptions=True)
        shodan_raw = second_stage[0]
        web_intel_raw = second_stage[1]
        port_scan_raw = second_stage[2] if len(second_stage) > 2 else None

        shodan_idb = (
            _safe_exception_result("shodan_idb", shodan_raw)
            if isinstance(shodan_raw, BaseException)
            else shodan_raw
        )
        web_intel = (
            _safe_exception_result("web_intel", web_intel_raw)
            if isinstance(web_intel_raw, BaseException)
            else web_intel_raw
        )

        if not request.active_port_scan:
            port_scan = skipped_port_scan()
        elif isinstance(port_scan_raw, BaseException):
            port_scan = _safe_exception_result("port_scan", port_scan_raw)
        else:
            port_scan = port_scan_raw
            if isinstance(port_scan, dict) and port_scan.get("status") == "ok":
                primary_ip = port_scan.get("target_ip")
                shodan_ports: list[int] = []
                for entry in shodan_idb.get("results", []) if isinstance(shodan_idb, dict) else []:
                    if isinstance(entry, dict) and entry.get("ip") == primary_ip:
                        shodan_ports = [int(p) for p in entry.get("ports", []) if isinstance(p, int)]
                        break
                if not shodan_ports and isinstance(shodan_idb, dict):
                    shodan_ports = [int(p) for p in shodan_idb.get("unique_ports", []) if isinstance(p, int)]
                port_scan["comparison_with_shodan"] = compute_shodan_comparison(
                    port_scan.get("open_port_numbers", []),
                    shodan_ports,
                )

    duration_ms = round((time.perf_counter() - started) * 1000)
    summary = _build_summary(
        domain=domain,
        scanned_at=scanned_at,
        duration_ms=duration_ms,
        dns_headers=dns_headers,
        rdap=rdap,
        crtsh=crtsh,
        shodan_idb=shodan_idb,
        web_intel=web_intel,
        port_scan=port_scan,
    )

    report_data = {
        "domain": domain,
        "summary": summary,
        "dns_headers": dns_headers,
        "rdap": rdap,
        "crtsh": crtsh,
        "shodan_idb": shodan_idb,
        "web_intel": web_intel,
        "port_scan": port_scan,
    }

    previous = get_latest_scan_for_domain(domain, session_id=session_id)
    diff = compute_diff(previous, report_data)

    scan_id = save_scan(
        domain=domain,
        scanned_at=scanned_at,
        overall_status=summary["overall_status"],
        summary=summary,
        data=report_data,
        diff=diff,
        session_id=session_id,
    )

    return {
        **report_data,
        "scan_id": scan_id,
        "cached": False,
        "diff": diff,
    }


class BulkDeleteRequest(BaseModel):
    """Validated payload for bulk-deleting scans by ID."""

    scan_ids: list[int]

    @field_validator("scan_ids")
    @classmethod
    def validate_scan_ids(cls, values: list[int]) -> list[int]:
        if not values:
            raise ValueError("scan_ids must contain at least one scan ID.")
        deduped: list[int] = []
        seen: set[int] = set()
        for item in values:
            if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
                raise ValueError(f"Invalid scan ID '{item}'. All IDs must be positive integers.")
            if item not in seen:
                seen.add(item)
                deduped.append(item)
        if len(deduped) > 500:
            raise ValueError("Cannot delete more than 500 scans in a single request.")
        return deduped


@app.get("/api/history")
async def get_history(
    http_request: Request,
    response: Response,
    limit: int = Query(default=25, ge=1, le=500),
    domain: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return recent persisted scans for this browser session, optionally filtered by domain."""
    session_id = get_or_create_session_id(http_request, response)
    normalized_domain = domain.strip().lower().rstrip(".") if domain else None
    scans = list_scans(limit=limit, domain=normalized_domain or None, session_id=session_id)
    return {
        "count": len(scans),
        "scans": scans,
    }


@app.delete("/api/history")
async def delete_history_for_domain(
    http_request: Request,
    response: Response,
    domain: str | None = Query(default=None),
) -> dict[str, Any]:
    """Delete all saved scans in this browser session matching a required domain query parameter."""
    session_id = get_or_create_session_id(http_request, response)
    normalized_domain = (domain or "").strip().lower().rstrip(".")
    if not normalized_domain:
        raise HTTPException(
            status_code=400,
            detail="Query parameter 'domain' is required and must not be empty.",
        )

    deleted_count = delete_scans_by_domain(normalized_domain, session_id=session_id)
    if deleted_count == 0:
        raise HTTPException(
            status_code=404,
            detail=f"No saved scans found for domain '{normalized_domain}'.",
        )

    return {
        "domain": normalized_domain,
        "deleted_count": deleted_count,
    }


@app.post("/api/scans/bulk-delete")
async def bulk_delete_scans(
    request: BulkDeleteRequest,
    http_request: Request,
    response: Response,
) -> dict[str, Any]:
    """Delete multiple scans in this browser session in a single SQLite transaction."""
    session_id = get_or_create_session_id(http_request, response)
    deleted_ids = delete_scans_bulk(request.scan_ids, session_id=session_id)
    return {
        "deleted_count": len(deleted_ids),
        "deleted_ids": deleted_ids,
    }


@app.delete("/api/scans/{scan_id}")
async def delete_scan(
    scan_id: int,
    http_request: Request,
    response: Response,
) -> dict[str, Any]:
    """Delete a single saved scan by ID in this browser session."""
    session_id = get_or_create_session_id(http_request, response)
    if scan_id <= 0:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    deleted = delete_scan_by_id(scan_id, session_id=session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    return {
        "deleted": True,
        "scan_id": scan_id,
    }


@app.get("/api/scans/{scan_id}")
async def get_scan(
    scan_id: int,
    http_request: Request,
    response: Response,
) -> dict[str, Any]:
    """Return full stored scan JSON for a given scan ID owned by this browser session."""
    session_id = get_or_create_session_id(http_request, response)
    record = get_scan_by_id(scan_id, session_id=session_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")

    return {
        **record["data"],
        "scan_id": record["id"],
        "scanned_at": record["scanned_at"],
        "overall_status": record["overall_status"],
        "diff": record["diff"],
    }


MEME_ALLOWED_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MEME_MAX_COUNT = 60


@app.get("/api/memes")
async def list_memes() -> dict[str, Any]:
    """Return allowlisted flat meme image URLs from static/memes/."""
    memes_dir = (STATIC_DIR / "memes").resolve()
    images: list[str] = []
    by_name: dict[str, str] = {}

    if memes_dir.is_dir():
        for entry in sorted(memes_dir.iterdir(), key=lambda p: p.name.lower()):
            if len(images) >= MEME_MAX_COUNT:
                break
            try:
                if not entry.is_file() or entry.is_symlink():
                    continue
                resolved = entry.resolve()
                if resolved.parent != memes_dir:
                    continue
            except OSError:
                continue
            if entry.suffix.lower() not in MEME_ALLOWED_EXTS:
                continue
            url = f"/static/memes/{entry.name}"
            images.append(url)
            by_name[entry.stem.lower()] = url

    return {"images": images, "by_name": by_name}


@app.get("/api/scans/{scan_id}/export")
async def export_scan(
    scan_id: int,
    http_request: Request,
    format: Literal["markdown", "json"] = Query(default="markdown"),
) -> Response:
    """Export a stored scan as a downloadable Markdown brief or JSON file (session-scoped)."""
    probe = Response()
    session_id = get_or_create_session_id(http_request, probe)
    record = get_scan_by_id(scan_id, session_id=session_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")

    safe_domain = re.sub(r"[^a-z0-9.-]", "_", record["domain"].lower())
    if format == "json":
        payload = {
            **record["data"],
            "scan_id": record["id"],
            "scanned_at": record["scanned_at"],
            "overall_status": record["overall_status"],
            "diff": record["diff"],
        }
        resp = Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="osint-{safe_domain}-scan-{scan_id}.json"'
            },
        )
    else:
        markdown = _render_markdown_report(record)
        resp = Response(
            content=markdown,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="osint-{safe_domain}-scan-{scan_id}.md"'
            },
        )
    if "set-cookie" in probe.headers:
        resp.headers.append("set-cookie", probe.headers["set-cookie"])
    return resp
