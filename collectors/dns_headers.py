"""Passive DNS record resolution and HTTP security header auditing."""

from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

SECURITY_HEADERS: tuple[str, ...] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

USER_AGENT = "osint-dashboard-stage1/0.1 (passive-recon)"
DNS_TIMEOUT = 2.5
DNS_LIFETIME = 5.0
HTTP_TIMEOUT = httpx.Timeout(10.0, connect=6.0)


def _decode_txt_rdata(rdata: Any) -> str:
    """Join multi-string TXT rdata chunks into a single UTF-8 string."""
    strings = getattr(rdata, "strings", None)
    if strings:
        return "".join(
            part.decode("utf-8", errors="replace") if isinstance(part, (bytes, bytearray)) else str(part)
            for part in strings
        )
    return str(rdata).strip('"')


async def _resolve_record_type(
    resolver: dns.asyncresolver.Resolver,
    qname: str,
    rdtype: str,
) -> tuple[list[Any], str | None]:
    """Resolve a single DNS record type, returning (items, error_message)."""
    try:
        answer = await resolver.resolve(qname, rdtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except dns.resolver.NoNameservers:
        return [], f"No nameservers responded for {rdtype} query on {qname}"
    except dns.exception.Timeout:
        return [], f"DNS timeout for {rdtype} query on {qname}"
    except dns.exception.DNSException as exc:
        return [], f"DNS error for {rdtype} query on {qname}: {exc}"
    except Exception as exc:  # pragma: no cover - defensive guard
        return [], f"Unexpected DNS error for {rdtype} query on {qname}: {exc}"

    if rdtype in {"A", "AAAA"}:
        return sorted({str(rdata.address) for rdata in answer}), None
    if rdtype == "NS":
        return sorted({str(rdata.target).rstrip(".").lower() for rdata in answer}), None
    if rdtype == "MX":
        records = [
            {
                "preference": int(rdata.preference),
                "exchange": str(rdata.exchange).rstrip(".").lower(),
            }
            for rdata in answer
        ]
        records.sort(key=lambda item: (item["preference"], item["exchange"]))
        return records, None
    if rdtype == "TXT":
        return [_decode_txt_rdata(rdata) for rdata in answer], None

    return [str(rdata) for rdata in answer], None


async def collect_dns(domain: str) -> dict[str, Any]:
    """Resolve A, AAAA, MX, NS, TXT, and _dmarc TXT records for a domain."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME

    dmarc_qname = f"_dmarc.{domain}"
    tasks = [
        _resolve_record_type(resolver, domain, "A"),
        _resolve_record_type(resolver, domain, "AAAA"),
        _resolve_record_type(resolver, domain, "MX"),
        _resolve_record_type(resolver, domain, "NS"),
        _resolve_record_type(resolver, domain, "TXT"),
        _resolve_record_type(resolver, dmarc_qname, "TXT"),
    ]
    results = await asyncio.gather(*tasks)

    record_names = ("A", "AAAA", "MX", "NS", "TXT", "DMARC")
    records: dict[str, list[Any]] = {}
    errors: dict[str, str] = {}
    for name, (items, err) in zip(record_names, results):
        records[name] = items
        if err:
            errors[name] = err

    spf_records = [txt for txt in records["TXT"] if txt.strip().lower().startswith("v=spf1")]
    dmarc_records = [txt for txt in records["DMARC"] if txt.strip().lower().startswith("v=dmarc1")]

    has_any_records = any(bool(items) for items in records.values())
    if not errors:
        status = "ok"
    elif has_any_records or len(errors) < len(record_names):
        status = "partial"
    else:
        status = "error"

    return {
        "status": status,
        "records": {
            "A": records["A"],
            "AAAA": records["AAAA"],
            "MX": records["MX"],
            "NS": records["NS"],
            "TXT": records["TXT"],
            "_dmarc": records["DMARC"],
        },
        "email_security": {
            "spf_present": bool(spf_records),
            "spf_records": spf_records,
            "dmarc_present": bool(dmarc_records),
            "dmarc_records": dmarc_records,
        },
        "errors": errors,
    }


async def collect_http_headers(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch HTTPS (falling back to HTTP) and audit the 6 core security headers."""
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
            follow_redirects=True,
        )

    notes: list[str] = []
    last_error: str | None = None
    response: httpx.Response | None = None
    scheme_used: str | None = None

    try:
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            try:
                response = await client.get(
                    url,
                    follow_redirects=True,
                    timeout=HTTP_TIMEOUT,
                )
                scheme_used = scheme
                break
            except httpx.TimeoutException:
                last_error = f"Timed out connecting to {url}"
                notes.append(last_error)
            except httpx.RequestError as exc:
                last_error = f"Request error for {url}: {exc}"
                notes.append(last_error)
            except Exception as exc:  # pragma: no cover - defensive guard
                last_error = f"Unexpected error for {url}: {exc}"
                notes.append(last_error)
    finally:
        if owns_client:
            await client.aclose()

    empty_headers = {
        header: {"present": False, "value": None}
        for header in SECURITY_HEADERS
    }

    if response is None:
        return {
            "status": "error",
            "url": None,
            "scheme_used": None,
            "status_code": None,
            "server": None,
            "x_powered_by": None,
            "security_headers": empty_headers,
            "present_count": 0,
            "total_headers": len(SECURITY_HEADERS),
            "missing_headers": list(SECURITY_HEADERS),
            "error": last_error or "Failed to fetch HTTP headers",
            "notes": notes,
        }

    if scheme_used == "http" and notes:
        notes.append("HTTPS failed; audited HTTP fallback instead.")

    audit: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    present_count = 0

    for header in SECURITY_HEADERS:
        value = response.headers.get(header)
        if value is not None and value.strip() != "":
            audit[header] = {"present": True, "value": value}
            present_count += 1
        else:
            audit[header] = {"present": False, "value": None}
            missing.append(header)

    return {
        "status": "ok",
        "url": str(response.url),
        "scheme_used": scheme_used,
        "status_code": response.status_code,
        "server": response.headers.get("Server"),
        "x_powered_by": response.headers.get("X-Powered-By"),
        "security_headers": audit,
        "present_count": present_count,
        "total_headers": len(SECURITY_HEADERS),
        "missing_headers": missing,
        "error": None,
        "notes": notes,
    }


async def collect_dns_and_headers(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Run passive DNS resolution and HTTP security header audit concurrently."""
    dns_result, headers_result = await asyncio.gather(
        collect_dns(domain),
        collect_http_headers(domain, client=client),
    )

    statuses = {dns_result["status"], headers_result["status"]}
    if statuses == {"ok"}:
        status = "ok"
    elif "ok" in statuses or "partial" in statuses:
        status = "partial"
    else:
        status = "error"

    return {
        "status": status,
        "dns": dns_result,
        "http_headers": headers_result,
    }
