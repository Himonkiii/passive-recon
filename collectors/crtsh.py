"""Passive certificate transparency lookup via crt.sh with HackerTarget fallback."""

from __future__ import annotations

from collections import Counter
import ipaddress
from typing import Any

import httpx

USER_AGENT = "osint-dashboard-stage2/0.2 (passive-recon)"
CRTSH_BASE_URL = "https://crt.sh/"
CRTSH_TIMEOUT = httpx.Timeout(25.0, connect=8.0)
HACKERTARGET_BASE_URL = "https://api.hackertarget.com/hostsearch/"
HACKERTARGET_TIMEOUT = httpx.Timeout(15.0, connect=8.0)
FALLBACK_HTTP_STATUSES = {429, 502, 503, 504}


def _normalize_hostname(raw: str, domain: str) -> str | None:
    """Normalize a SAN/common-name entry and keep only hostnames under domain."""
    host = raw.strip().lower().rstrip(".")
    if not host or "@" in host or " " in host:
        return None
    if host.startswith("*."):
        host = host[2:]
    if host == domain or host.endswith(f".{domain}"):
        return host
    return None


def _base_result(url: str) -> dict[str, Any]:
    return {
        "status": "error",
        "source": None,
        "source_url": url,
        "subdomains": [],
        "subdomain_count": 0,
        "cert_count": 0,
        "top_issuers": [],
        "retry_after": None,
        "error": None,
        "notes": [],
    }


def _parse_hackertarget_hostsearch(body: str, domain: str) -> tuple[list[str], str | None]:
    """Parse HackerTarget hostsearch 'subdomain,ip' plain-text lines."""
    text = body.strip()
    if not text:
        return [], None

    lowered = text.lower()
    if lowered.startswith("error ") or "api count exceeded" in lowered or "no records found" in lowered:
        if "no records found" in lowered:
            return [], None
        return [], f"HackerTarget returned message: {text[:200]}"

    subdomains: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        raw_host, raw_ip = line.split(",", 1)
        ip_candidate = raw_ip.strip()
        try:
            ipaddress.ip_address(ip_candidate)
        except ValueError:
            continue
        normalized = _normalize_hostname(raw_host, domain)
        if normalized:
            subdomains.add(normalized)

    return sorted(subdomains), None


async def _query_hackertarget(
    domain: str,
    client: httpx.AsyncClient,
    crtsh_reason: str,
    base: dict[str, Any],
) -> dict[str, Any]:
    """Fallback passive subdomain enumeration via HackerTarget hostsearch API."""
    ht_url = f"{HACKERTARGET_BASE_URL}?q={domain}"
    notes = list(base.get("notes", []))
    notes.append(f"crt.sh failed ({crtsh_reason}); falling back to HackerTarget hostsearch.")

    try:
        response = await client.get(
            ht_url,
            follow_redirects=True,
            timeout=HACKERTARGET_TIMEOUT,
            headers={"Accept": "text/plain"},
        )
    except httpx.TimeoutException:
        base.update(
            {
                "status": "error",
                "notes": notes,
                "error": f"{crtsh_reason}; HackerTarget fallback timed out for {domain}",
            }
        )
        return base
    except httpx.RequestError as exc:
        base.update(
            {
                "status": "error",
                "notes": notes,
                "error": f"{crtsh_reason}; HackerTarget fallback request error: {exc}",
            }
        )
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base.update(
            {
                "status": "error",
                "notes": notes,
                "error": f"{crtsh_reason}; unexpected HackerTarget error: {exc}",
            }
        )
        return base

    if response.status_code == 429:
        base.update(
            {
                "status": "rate_limited",
                "notes": notes,
                "error": f"{crtsh_reason}; HackerTarget fallback rate limited (HTTP 429)",
            }
        )
        return base

    if response.status_code >= 400:
        base.update(
            {
                "status": "error",
                "notes": notes,
                "error": f"{crtsh_reason}; HackerTarget fallback returned HTTP {response.status_code}",
            }
        )
        return base

    subdomains, parse_error = _parse_hackertarget_hostsearch(response.text, domain)
    if parse_error:
        base.update(
            {
                "status": "error",
                "notes": notes,
                "error": f"{crtsh_reason}; {parse_error}",
            }
        )
        return base

    base.update(
        {
            "status": "ok",
            "source": "hackertarget_fallback",
            "source_url": ht_url,
            "subdomains": subdomains,
            "subdomain_count": len(subdomains),
            "cert_count": 0,
            "top_issuers": [],
            "error": None,
            "notes": notes,
        }
    )
    return base


async def collect_crtsh(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Query crt.sh for CT entries matching %.{domain}, falling back to HackerTarget on transient failures."""
    url = f"{CRTSH_BASE_URL}?q=%25.{domain}&output=json"
    result = _base_result(url)

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=CRTSH_TIMEOUT,
            follow_redirects=True,
        )

    try:
        try:
            response = await client.get(
                url,
                follow_redirects=True,
                timeout=CRTSH_TIMEOUT,
                headers={"Accept": "application/json"},
            )
        except httpx.TimeoutException:
            return await _query_hackertarget(
                domain=domain,
                client=client,
                crtsh_reason=f"crt.sh request timed out for {domain}",
                base=result,
            )
        except httpx.RequestError as exc:
            result["error"] = f"crt.sh request error for {domain}: {exc}"
            return result
        except Exception as exc:  # pragma: no cover - defensive guard
            result["error"] = f"Unexpected crt.sh error for {domain}: {exc}"
            return result

        if response.status_code in FALLBACK_HTTP_STATUSES:
            retry_after = response.headers.get("Retry-After")
            if response.status_code == 429:
                result["retry_after"] = retry_after
                reason = "crt.sh rate limit exceeded (HTTP 429)"
                if retry_after:
                    reason += f"; retry after {retry_after}s"
            else:
                reason = f"crt.sh temporarily unavailable (HTTP {response.status_code})"
            return await _query_hackertarget(
                domain=domain,
                client=client,
                crtsh_reason=reason,
                base=result,
            )

        if response.status_code >= 400:
            result["error"] = f"crt.sh returned HTTP {response.status_code} for {domain}"
            return result

        try:
            payload = response.json()
        except ValueError as exc:
            result["error"] = f"crt.sh returned invalid JSON for {domain}: {exc}"
            return result

        if not isinstance(payload, list):
            result["error"] = f"crt.sh returned unexpected payload type for {domain}"
            return result

        subdomains: set[str] = set()
        issuer_counter: Counter[str] = Counter()
        seen_cert_ids: set[Any] = set()
        unidentified_cert_count = 0

        for entry in payload:
            if not isinstance(entry, dict):
                continue

            cert_id = entry.get("id")
            is_new_cert = True
            if cert_id is not None:
                if cert_id in seen_cert_ids:
                    is_new_cert = False
                else:
                    seen_cert_ids.add(cert_id)
            else:
                unidentified_cert_count += 1

            if is_new_cert:
                issuer_name = entry.get("issuer_name")
                if issuer_name and str(issuer_name).strip():
                    issuer_counter[str(issuer_name).strip()] += 1

            name_value = entry.get("name_value")
            if isinstance(name_value, str):
                for raw_name in name_value.splitlines():
                    normalized = _normalize_hostname(raw_name, domain)
                    if normalized:
                        subdomains.add(normalized)

            common_name = entry.get("common_name")
            if isinstance(common_name, str):
                normalized = _normalize_hostname(common_name, domain)
                if normalized:
                    subdomains.add(normalized)

        sorted_subdomains = sorted(subdomains)
        cert_count = len(seen_cert_ids) + unidentified_cert_count
        top_issuers = [
            {"issuer": issuer, "count": count}
            for issuer, count in issuer_counter.most_common(5)
        ]

        result.update(
            {
                "status": "ok",
                "source": "crt.sh",
                "subdomains": sorted_subdomains,
                "subdomain_count": len(sorted_subdomains),
                "cert_count": cert_count,
                "top_issuers": top_issuers,
                "error": None,
            }
        )
        return result
    finally:
        if owns_client:
            await client.aclose()
