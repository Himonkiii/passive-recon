"""Passive domain registration lookup via RDAP (https://rdap.org/domain/{domain})."""

from __future__ import annotations

from typing import Any

import httpx

USER_AGENT = "osint-dashboard-stage2/0.2 (passive-recon)"
RDAP_BASE_URL = "https://rdap.org/domain"
RDAP_TIMEOUT = httpx.Timeout(12.0, connect=6.0)


def _extract_registrar(payload: dict[str, Any]) -> str | None:
    """Extract the registrar display name from RDAP entities."""
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles", []) if role]
        if "registrar" not in roles:
            continue

        vcard_array = entity.get("vcardArray")
        if isinstance(vcard_array, list) and len(vcard_array) >= 2 and isinstance(vcard_array[1], list):
            for prop in vcard_array[1]:
                if (
                    isinstance(prop, list)
                    and len(prop) >= 4
                    and str(prop[0]).lower() == "fn"
                    and prop[3]
                ):
                    return str(prop[3]).strip()

        handle = entity.get("handle")
        if handle:
            return str(handle).strip()

    return None


def _extract_event_date(payload: dict[str, Any], action: str) -> str | None:
    """Return eventDate for a matching RDAP eventAction."""
    events = payload.get("events")
    if not isinstance(events, list):
        return None

    target = action.lower()
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() == target:
            date_val = event.get("eventDate")
            if date_val:
                return str(date_val)
    return None


def _extract_nameservers(payload: dict[str, Any]) -> list[str]:
    """Return sorted, deduplicated lowercase nameserver hostnames."""
    raw_ns = payload.get("nameservers")
    if not isinstance(raw_ns, list):
        return []

    nameservers: set[str] = set()
    for ns in raw_ns:
        if isinstance(ns, dict):
            ldh = ns.get("ldhName") or ns.get("unicodeName")
            if ldh:
                nameservers.add(str(ldh).strip().rstrip(".").lower())
    return sorted(nameservers)


def _base_result(domain: str, url: str) -> dict[str, Any]:
    return {
        "status": "error",
        "source_url": url,
        "queried_domain": domain,
        "registrar": None,
        "domain_status": [],
        "creation_date": None,
        "expiration_date": None,
        "nameservers": [],
        "error": None,
    }


def _apex_candidate(domain: str) -> str | None:
    """Return the 2-label apex domain if domain has 3+ labels, else None."""
    labels = [label for label in domain.split(".") if label]
    if len(labels) >= 3:
        return ".".join(labels[-2:])
    return None


async def _fetch_rdap(
    target_domain: str,
    client: httpx.AsyncClient,
) -> tuple[httpx.Response | None, str | None]:
    """Fetch RDAP JSON response for a single domain candidate."""
    url = f"{RDAP_BASE_URL}/{target_domain}"
    try:
        response = await client.get(
            url,
            follow_redirects=True,
            timeout=RDAP_TIMEOUT,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        return response, None
    except httpx.TimeoutException:
        return None, f"RDAP request timed out for {target_domain}"
    except httpx.RequestError as exc:
        return None, f"RDAP request error for {target_domain}: {exc}"
    except Exception as exc:  # pragma: no cover - defensive guard
        return None, f"Unexpected RDAP error for {target_domain}: {exc}"


async def collect_rdap(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Query rdap.org for domain registration metadata, retrying once on the apex domain if needed."""
    queried_domain = domain
    url = f"{RDAP_BASE_URL}/{queried_domain}"
    result = _base_result(queried_domain, url)

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
            timeout=RDAP_TIMEOUT,
            follow_redirects=True,
        )

    try:
        response, req_error = await _fetch_rdap(queried_domain, client)
        if req_error:
            result["error"] = req_error
            return result

        assert response is not None
        apex = _apex_candidate(domain)
        if response.status_code in {400, 404} and apex:
            initial_status = response.status_code
            apex_response, apex_error = await _fetch_rdap(apex, client)
            queried_domain = apex
            url = f"{RDAP_BASE_URL}/{queried_domain}"
            result["queried_domain"] = queried_domain
            result["source_url"] = url

            if apex_error:
                result["error"] = (
                    f"RDAP returned HTTP {initial_status} for {domain}; apex retry failed: {apex_error}"
                )
                return result
            assert apex_response is not None
            response = apex_response
    finally:
        if owns_client:
            await client.aclose()

    if response.status_code == 404:
        result["status"] = "not_found"
        result["error"] = f"No RDAP record found for '{queried_domain}'."
        return result

    if response.status_code == 429:
        retry_after = response.headers.get("Retry-After")
        result["status"] = "rate_limited"
        msg = "RDAP rate limit exceeded (HTTP 429)"
        if retry_after:
            msg += f"; retry after {retry_after}s"
        result["error"] = msg
        return result

    if response.status_code >= 400:
        result["error"] = f"RDAP returned HTTP {response.status_code} for {queried_domain}"
        return result

    try:
        payload = response.json()
    except ValueError as exc:
        result["error"] = f"RDAP returned invalid JSON for {queried_domain}: {exc}"
        return result

    if not isinstance(payload, dict):
        result["error"] = f"RDAP returned unexpected payload type for {queried_domain}"
        return result

    raw_status = payload.get("status", [])
    domain_status = (
        [str(item) for item in raw_status if item]
        if isinstance(raw_status, list)
        else []
    )

    result.update(
        {
            "status": "ok",
            "queried_domain": queried_domain,
            "source_url": url,
            "registrar": _extract_registrar(payload),
            "domain_status": domain_status,
            "creation_date": _extract_event_date(payload, "registration"),
            "expiration_date": _extract_event_date(payload, "expiration"),
            "nameservers": _extract_nameservers(payload),
            "error": None,
        }
    )
    return result
