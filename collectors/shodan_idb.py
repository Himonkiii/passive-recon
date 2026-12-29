"""Passive IP enrichment via Shodan InternetDB (keyless, no active scanning)."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import httpx

USER_AGENT = "osint-dashboard-stage1/0.1 (passive-recon)"
INTERNETDB_BASE_URL = "https://internetdb.shodan.io"
INTERNETDB_TIMEOUT = httpx.Timeout(10.0, connect=6.0)
MAX_IPS = 5


def _filter_ipv4_addresses(ips: list[str]) -> tuple[list[str], int]:
    """Deduplicate valid IPv4 addresses, capped at MAX_IPS."""
    valid: list[str] = []
    seen: set[str] = set()

    for raw_ip in ips:
        candidate = str(raw_ip).strip()
        if not candidate or candidate in seen:
            continue
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address):
            canonical = str(parsed)
            if canonical not in seen:
                seen.add(canonical)
                valid.append(canonical)

    selected = valid[:MAX_IPS]
    skipped = max(0, len(valid) - len(selected))
    return selected, skipped


async def _lookup_ip(ip: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Query Shodan InternetDB for a single IPv4 address."""
    url = f"{INTERNETDB_BASE_URL}/{ip}"
    base: dict[str, Any] = {
        "ip": ip,
        "status": "error",
        "source_url": url,
        "ports": [],
        "cpes": [],
        "hostnames": [],
        "tags": [],
        "vulns": [],
        "error": None,
    }

    try:
        response = await client.get(
            url,
            timeout=INTERNETDB_TIMEOUT,
            headers={"Accept": "application/json"},
        )
    except httpx.TimeoutException:
        base["error"] = f"Shodan InternetDB timed out for {ip}"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"Shodan InternetDB request error for {ip}: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected Shodan InternetDB error for {ip}: {exc}"
        return base

    if response.status_code == 404:
        base["status"] = "not_found"
        base["error"] = None
        return base

    if response.status_code == 429:
        base["status"] = "rate_limited"
        base["error"] = f"Shodan InternetDB rate limit exceeded (HTTP 429) for {ip}"
        return base

    if response.status_code >= 400:
        base["error"] = f"Shodan InternetDB returned HTTP {response.status_code} for {ip}"
        return base

    try:
        payload = response.json()
    except ValueError as exc:
        base["error"] = f"Shodan InternetDB returned invalid JSON for {ip}: {exc}"
        return base

    if not isinstance(payload, dict):
        base["error"] = f"Shodan InternetDB returned unexpected payload for {ip}"
        return base

    ports = sorted({int(p) for p in payload.get("ports", []) if isinstance(p, int)})
    cpes = sorted({str(c) for c in payload.get("cpes", []) if c})
    hostnames = sorted({str(h).lower() for h in payload.get("hostnames", []) if h})
    tags = sorted({str(t) for t in payload.get("tags", []) if t})
    vulns = sorted({str(v) for v in payload.get("vulns", []) if v})

    base.update(
        {
            "status": "ok",
            "ports": ports,
            "cpes": cpes,
            "hostnames": hostnames,
            "tags": tags,
            "vulns": vulns,
            "error": None,
        }
    )
    return base


async def collect_shodan_idb(
    ips: list[str],
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Query Shodan InternetDB concurrently for up to 5 resolved IPv4 addresses."""
    selected_ips, skipped_count = _filter_ipv4_addresses(ips)

    if not selected_ips:
        return {
            "status": "skipped",
            "queried_ips": [],
            "skipped_ips_count": 0,
            "results": [],
            "unique_ports": [],
            "unique_vulns": [],
            "error": None,
        }

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=INTERNETDB_TIMEOUT,
        )

    try:
        results = await asyncio.gather(*(_lookup_ip(ip, client) for ip in selected_ips))
    finally:
        if owns_client:
            await client.aclose()

    statuses = [item["status"] for item in results]
    if all(s == "ok" for s in statuses):
        overall_status = "ok"
    elif all(s == "not_found" for s in statuses):
        overall_status = "not_found"
    elif all(s in {"ok", "not_found"} for s in statuses):
        overall_status = "ok"
    elif any(s in {"ok", "not_found"} for s in statuses):
        overall_status = "partial"
    elif all(s == "rate_limited" for s in statuses):
        overall_status = "rate_limited"
    else:
        overall_status = "error"

    unique_ports = sorted({port for item in results for port in item["ports"]})
    unique_vulns = sorted({vuln for item in results for vuln in item["vulns"]})

    return {
        "status": overall_status,
        "queried_ips": selected_ips,
        "skipped_ips_count": skipped_count,
        "results": results,
        "unique_ports": unique_ports,
        "unique_vulns": unique_vulns,
        "error": None,
    }
