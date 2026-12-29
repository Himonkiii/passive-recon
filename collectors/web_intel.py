"""Keyless deep web, live TLS, IP geolocation/ASN, cookie, and passive history collector."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import html
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import unquote

import httpx

USER_AGENT = "osint-dashboard-stage3/0.3 (passive-recon)"
TLS_TIMEOUT = 5.0
HOME_TIMEOUT = httpx.Timeout(10.0, connect=6.0)
TINY_GET_TIMEOUT = httpx.Timeout(6.0, connect=4.0)
GEO_TIMEOUT = httpx.Timeout(6.0, connect=4.0)
URLSCAN_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
WAYBACK_TIMEOUT = httpx.Timeout(8.0, connect=4.0)

MAX_GEO_IPS = 3
MAX_HTML_BYTES = 512 * 1024
MAX_SITEMAP_URLS = 5000
MAX_ROBOTS_DISALLOW = 50
MAX_ROBOTS_SITEMAPS = 20
MAX_EMAILS = 50

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
META_TAG_RE = re.compile(r"<meta\s+[^>]*>", re.IGNORECASE)
ATTR_RE = re.compile(r'([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')
MAILTO_RE = re.compile(r'href\s*=\s*["\']mailto:([^"\'?\s#<>]+)', re.IGNORECASE)
EMAIL_VALID_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,63}$")
LOC_TAG_RE = re.compile(r"<loc\s*>", re.IGNORECASE)
WHITESPACE_RE = re.compile(r"\s+")

# Common frameworks, CDNs, servers, analytics, and CMS signatures
TECH_SIGNATURES: tuple[dict[str, Any], ...] = (
    {
        "name": "Next.js",
        "category": "framework",
        "headers": (("x-powered-by", "next.js"), ("x-nextjs-cache", "")),
        "html": ("/_next/", "__NEXT_DATA__", "__next"),
    },
    {
        "name": "Nuxt",
        "category": "framework",
        "headers": (),
        "html": ("/_nuxt/", "__NUXT__", "data-n-head"),
    },
    {
        "name": "Vite",
        "category": "build",
        "headers": (),
        "html": ("/@vite/", "data-vite-dev-id", "__vite_plugin_react"),
    },
    {
        "name": "React",
        "category": "frontend",
        "headers": (),
        "html": ("data-reactroot", "__REACT_DEVTOOLS", "react-dom", "/_next/static/"),
    },
    {
        "name": "Vue.js",
        "category": "frontend",
        "headers": (),
        "html": ("__VUE__", "vue.runtime", "vue.min.js", "data-v-"),
    },
    {
        "name": "SvelteKit",
        "category": "framework",
        "headers": (),
        "html": ("/_app/immutable/", "__sveltekit"),
    },
    {
        "name": "Astro",
        "category": "framework",
        "headers": (),
        "html": ("astro-island", "data-astro-cid", 'content="Astro'),
    },
    {
        "name": "Angular",
        "category": "frontend",
        "headers": (),
        "html": ("ng-version=", "ng-app="),
    },
    {
        "name": "WordPress",
        "category": "cms",
        "headers": (("x-powered-by", "wordpress"),),
        "html": ("/wp-content/", "/wp-includes/", "wp-emoji-release"),
    },
    {
        "name": "Shopify",
        "category": "ecommerce",
        "headers": (("x-shopify-stage", ""), ("x-shopid", "")),
        "html": ("cdn.shopify.com", "Shopify.theme"),
    },
    {
        "name": "Webflow",
        "category": "cms",
        "headers": (),
        "html": ("data-wf-site", "assets.website-files.com"),
    },
    {
        "name": "Tailwind CSS",
        "category": "css",
        "headers": (),
        "html": ("tailwindcss", "cdn.tailwindcss.com", "@tailwindcss/"),
    },
    {
        "name": "Bootstrap",
        "category": "css",
        "headers": (),
        "html": ("bootstrap.min.css", "bootstrap.bundle.min.js"),
    },
    {
        "name": "Cloudflare",
        "category": "cdn",
        "headers": (("cf-ray", ""), ("server", "cloudflare")),
        "html": ("challenges.cloudflare.com", "static.cloudflareinsights.com"),
    },
    {
        "name": "Vercel",
        "category": "hosting",
        "headers": (("x-vercel-id", ""), ("server", "vercel")),
        "html": (),
    },
    {
        "name": "Netlify",
        "category": "hosting",
        "headers": (("x-nf-request-id", ""), ("server", "netlify")),
        "html": (),
    },
    {
        "name": "Fastly",
        "category": "cdn",
        "headers": (("x-fastly-request-id", ""), ("via", "varnish")),
        "html": (),
    },
    {
        "name": "AWS CloudFront",
        "category": "cdn",
        "headers": (("x-amz-cf-id", ""), ("via", "cloudfront")),
        "html": (),
    },
    {
        "name": "Google Analytics",
        "category": "analytics",
        "headers": (),
        "html": ("googletagmanager.com", "google-analytics.com", "gtag("),
    },
    {
        "name": "Plausible Analytics",
        "category": "analytics",
        "headers": (),
        "html": ("plausible.io/js/",),
    },
    {
        "name": "Sentry",
        "category": "monitoring",
        "headers": (),
        "html": ("browser.sentry-cdn.com", "ingest.sentry.io"),
    },
    {
        "name": "Stripe",
        "category": "payments",
        "headers": (),
        "html": ("js.stripe.com",),
    },
)


def _clean_text(value: str, max_len: int) -> str:
    collapsed = WHITESPACE_RE.sub(" ", html.unescape(value)).strip()
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


def _looks_like_html(body: str) -> bool:
    head = body.lstrip()[:200].lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def _extract_x509_attr(entries: Any, key: str) -> str | None:
    if not entries:
        return None
    for rdn in entries:
        for attr_key, attr_val in rdn:
            if attr_key == key and attr_val:
                return str(attr_val)
    return None


def _format_x509_name(entries: Any) -> str | None:
    if not entries:
        return None
    parts: list[str] = []
    for preferred in ("commonName", "organizationName", "countryName"):
        val = _extract_x509_attr(entries, preferred)
        if val:
            short = {"commonName": "CN", "organizationName": "O", "countryName": "C"}[preferred]
            parts.append(f"{short}={val}")
    return ", ".join(parts) if parts else None


def _fetch_tls_cert_sync(domain: str) -> dict[str, Any]:
    """Blocking TLS certificate inspection helper intended for asyncio.to_thread."""
    base: dict[str, Any] = {
        "status": "error",
        "port": 443,
        "tls_version": None,
        "issuer": None,
        "subject_cn": None,
        "valid_from": None,
        "valid_to": None,
        "days_until_expiry": None,
        "sans": [],
        "error": None,
    }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=TLS_TIMEOUT) as raw_sock:
            raw_sock.settimeout(TLS_TIMEOUT)
            with context.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert()
                tls_version = tls_sock.version()
    except ssl.SSLCertVerificationError as exc:
        base["error"] = f"TLS certificate verification failed: {exc}"
        return base
    except ssl.SSLError as exc:
        base["error"] = f"TLS handshake error on port 443: {exc}"
        return base
    except (socket.timeout, TimeoutError):
        base["error"] = f"TLS connection timed out for {domain}:443"
        return base
    except OSError as exc:
        base["error"] = f"Could not connect to {domain}:443 ({exc})"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected TLS inspection error: {exc}"
        return base

    if not cert:
        base["tls_version"] = tls_version
        base["error"] = "Peer did not present a parseable TLS certificate."
        return base

    valid_from: str | None = None
    valid_to: str | None = None
    days_until_expiry: int | None = None

    not_before = cert.get("notBefore")
    if isinstance(not_before, str):
        try:
            dt_from = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_before), tz=timezone.utc)
            valid_from = dt_from.isoformat()
        except Exception:
            valid_from = not_before

    not_after = cert.get("notAfter")
    if isinstance(not_after, str):
        try:
            dt_to = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            valid_to = dt_to.isoformat()
            days_until_expiry = int((dt_to - datetime.now(timezone.utc)).total_seconds() // 86400)
        except Exception:
            valid_to = not_after

    sans = sorted(
        {
            str(value).strip().lower()
            for kind, value in cert.get("subjectAltName", ())
            if kind == "DNS" and value
        }
    )

    base.update(
        {
            "status": "ok",
            "tls_version": tls_version,
            "issuer": _format_x509_name(cert.get("issuer")),
            "subject_cn": _extract_x509_attr(cert.get("subject"), "commonName"),
            "valid_from": valid_from,
            "valid_to": valid_to,
            "days_until_expiry": days_until_expiry,
            "sans": sans,
            "error": None,
        }
    )
    return base


async def collect_live_tls(domain: str) -> dict[str, Any]:
    """Async wrapper for live port 443 TLS certificate metadata extraction."""
    try:
        return await asyncio.to_thread(_fetch_tls_cert_sync, domain)
    except Exception as exc:  # pragma: no cover - defensive guard
        return {
            "status": "error",
            "port": 443,
            "tls_version": None,
            "issuer": None,
            "subject_cn": None,
            "valid_from": None,
            "valid_to": None,
            "days_until_expiry": None,
            "sans": [],
            "error": f"TLS worker error: {exc}",
        }


def _filter_ipv4_ips(ips: list[str], cap: int = MAX_GEO_IPS) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for raw in ips:
        cand = str(raw).strip()
        if not cand:
            continue
        try:
            parsed = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address):
            canonical = str(parsed)
            if canonical not in seen:
                seen.add(canonical)
                unique.append(canonical)
    return unique[:cap]


def _extract_rate_limit_meta(headers: httpx.Headers) -> dict[str, str]:
    meta: dict[str, str] = {}
    for key in ("retry-after", "x-rl", "x-ttl"):
        val = headers.get(key)
        if val is not None and val.strip() != "":
            meta[key] = val.strip()
    return meta


async def _lookup_ip_geo(ip: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Lookup geolocation/ASN via FreeIPAPI v1 with ip-api.com fallback."""
    base: dict[str, Any] = {
        "ip": ip,
        "status": "error",
        "source": None,
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "isp": None,
        "org": None,
        "asn": None,
        "reverse": None,
        "hosting": None,
        "proxy": None,
        "rate_limit": {},
        "error": None,
    }

    primary_error: str | None = None
    primary_url = f"https://free.freeipapi.com/api/v1/json/{ip}"
    try:
        resp = await client.get(
            primary_url,
            timeout=GEO_TIMEOUT,
            headers={"Accept": "application/json"},
        )
        rl_meta = _extract_rate_limit_meta(resp.headers)
        if rl_meta:
            base["rate_limit"] = rl_meta

        if resp.status_code == 200:
            payload = resp.json()
            if isinstance(payload, dict):
                asn_val = payload.get("asn") or payload.get("as")
                asn_org = payload.get("asnOrganization") or payload.get("org")
                asn_display = None
                if asn_val and asn_org and str(asn_org).lower() not in str(asn_val).lower():
                    prefix = str(asn_val) if str(asn_val).upper().startswith("AS") else f"AS{asn_val}"
                    asn_display = f"{prefix} {asn_org}"
                elif asn_val:
                    asn_display = str(asn_val) if str(asn_val).upper().startswith("AS") else f"AS{asn_val}"

                base.update(
                    {
                        "status": "ok",
                        "source": "freeipapi",
                        "country": payload.get("countryName") or payload.get("country"),
                        "country_code": payload.get("countryCode"),
                        "region": payload.get("regionName") or payload.get("region"),
                        "city": payload.get("cityName") or payload.get("city"),
                        "isp": payload.get("isp") or asn_org,
                        "org": asn_org,
                        "asn": asn_display,
                        "reverse": payload.get("reverse"),
                        "hosting": payload.get("isHosting") if "isHosting" in payload else payload.get("hosting"),
                        "proxy": payload.get("isProxy") if "isProxy" in payload else payload.get("proxy"),
                        "error": None,
                    }
                )
                return base
            primary_error = "FreeIPAPI returned unexpected JSON format"
        elif resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After")
            primary_error = f"FreeIPAPI rate limited (HTTP 429){f'; retry after {retry_after}s' if retry_after else ''}"
        else:
            primary_error = f"FreeIPAPI returned HTTP {resp.status_code}"
    except httpx.TimeoutException:
        primary_error = f"FreeIPAPI timed out for {ip}"
    except (httpx.RequestError, ValueError) as exc:
        primary_error = f"FreeIPAPI error for {ip}: {exc}"
    except Exception as exc:  # pragma: no cover - defensive guard
        primary_error = f"Unexpected FreeIPAPI error: {exc}"

    # Fallback: ip-api.com
    fallback_url = (
        f"http://ip-api.com/json/{ip}"
        "?fields=status,country,countryCode,regionName,city,isp,org,as,reverse,hosting,proxy"
    )
    try:
        resp = await client.get(
            fallback_url,
            timeout=GEO_TIMEOUT,
            headers={"Accept": "application/json"},
        )
        rl_meta = _extract_rate_limit_meta(resp.headers)
        if rl_meta:
            base["rate_limit"] = {**base["rate_limit"], **rl_meta}

        if resp.status_code == 429:
            ttl = resp.headers.get("X-Ttl")
            base["status"] = "rate_limited"
            base["error"] = (
                f"{primary_error}; ip-api.com rate limited (HTTP 429)"
                f"{f'; reset in {ttl}s' if ttl else ''}"
            )
            return base

        if resp.status_code >= 400:
            base["error"] = f"{primary_error}; ip-api.com returned HTTP {resp.status_code}"
            return base

        payload = resp.json()
        if isinstance(payload, dict) and payload.get("status") == "success":
            base.update(
                {
                    "status": "ok",
                    "source": "ip-api_fallback",
                    "country": payload.get("country"),
                    "country_code": payload.get("countryCode"),
                    "region": payload.get("regionName"),
                    "city": payload.get("city"),
                    "isp": payload.get("isp"),
                    "org": payload.get("org"),
                    "asn": payload.get("as"),
                    "reverse": payload.get("reverse") or None,
                    "hosting": payload.get("hosting"),
                    "proxy": payload.get("proxy"),
                    "error": None,
                }
            )
            return base

        base["error"] = f"{primary_error}; ip-api.com returned non-success status"
        return base
    except httpx.TimeoutException:
        base["error"] = f"{primary_error}; ip-api.com timed out for {ip}"
        return base
    except (httpx.RequestError, ValueError) as exc:
        base["error"] = f"{primary_error}; ip-api.com error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"{primary_error}; unexpected ip-api.com error: {exc}"
        return base


async def collect_ip_geo(
    ipv4_addresses: list[str],
    client: httpx.AsyncClient,
) -> dict[str, Any]:
    """Query geolocation/ASN metadata for up to 3 resolved IPv4 addresses."""
    selected = _filter_ipv4_ips(ipv4_addresses, cap=MAX_GEO_IPS)
    if not selected:
        return {
            "status": "skipped",
            "queried_ips": [],
            "results": [],
            "error": None,
        }

    results = await asyncio.gather(*(_lookup_ip_geo(ip, client) for ip in selected))
    statuses = [r["status"] for r in results]
    if all(s == "ok" for s in statuses):
        overall = "ok"
    elif any(s == "ok" for s in statuses):
        overall = "partial"
    elif all(s == "rate_limited" for s in statuses):
        overall = "rate_limited"
    else:
        overall = "error"

    return {
        "status": overall,
        "queried_ips": selected,
        "results": list(results),
        "error": None,
    }


def _parse_set_cookies(headers: httpx.Headers) -> list[dict[str, Any]]:
    """Audit Set-Cookie headers for missing HttpOnly, Secure, and SameSite flags."""
    audited: list[dict[str, Any]] = []
    raw_cookies = headers.get_list("set-cookie")

    for raw in raw_cookies:
        parts = [segment.strip() for segment in raw.split(";") if segment.strip()]
        if not parts:
            continue
        name_part = parts[0]
        cookie_name = name_part.split("=", 1)[0].strip() if "=" in name_part else name_part.strip()
        if not cookie_name:
            continue

        http_only = False
        secure = False
        same_site: str | None = None

        for attr in parts[1:]:
            lower = attr.lower()
            if lower == "httponly":
                http_only = True
            elif lower == "secure":
                secure = True
            elif lower.startswith("samesite="):
                val = attr.split("=", 1)[1].strip()
                if val:
                    same_site = val.capitalize()

        missing_flags: list[str] = []
        if not http_only:
            missing_flags.append("HttpOnly")
        if not secure:
            missing_flags.append("Secure")
        if not same_site:
            missing_flags.append("SameSite")

        audited.append(
            {
                "name": cookie_name,
                "http_only": http_only,
                "secure": secure,
                "same_site": same_site,
                "missing_flags": missing_flags,
            }
        )

    return audited


def _parse_meta_tags(body: str) -> tuple[str | None, str | None]:
    """Extract meta description and meta generator values safely."""
    description: str | None = None
    generator: str | None = None

    for match in META_TAG_RE.finditer(body):
        attrs: dict[str, str] = {}
        for attr_match in ATTR_RE.finditer(match.group(0)):
            key = attr_match.group(1).lower()
            val = attr_match.group(2) or attr_match.group(3) or attr_match.group(4) or ""
            attrs[key] = val

        name = attrs.get("name", "").lower()
        content = attrs.get("content", "").strip()
        if not content:
            continue
        if name == "description" and description is None:
            description = _clean_text(content, 350)
        elif name == "generator" and generator is None:
            generator = _clean_text(content, 120)

    return description, generator


def _fingerprint_tech(
    headers: httpx.Headers,
    body: str,
    generator: str | None,
) -> list[dict[str, str]]:
    """Fingerprint common frameworks, CDNs, servers, CMS, and analytics passively."""
    found: dict[str, dict[str, str]] = {}
    lower_body = body.lower()

    for sig in TECH_SIGNATURES:
        matched_evidence: str | None = None
        for header_name, needle in sig["headers"]:
            val = headers.get(header_name)
            if val is not None:
                if not needle or needle.lower() in val.lower():
                    matched_evidence = f"header:{header_name}"
                    break

        if not matched_evidence:
            for pattern in sig["html"]:
                if pattern.lower() in lower_body:
                    matched_evidence = f"html:{pattern}"
                    break

        if matched_evidence:
            found[sig["name"]] = {
                "name": sig["name"],
                "category": sig["category"],
                "evidence": matched_evidence,
            }

    # Server / X-Powered-By direct hints
    server = (headers.get("server") or "").strip()
    server_lower = server.lower()
    for token, label in (
        ("apache", "Apache"),
        ("nginx", "Nginx"),
        ("caddy", "Caddy"),
        ("microsoft-iis", "IIS"),
        ("litespeed", "LiteSpeed"),
        ("openresty", "OpenResty"),
    ):
        if token in server_lower and label not in found:
            found[label] = {"name": label, "category": "server", "evidence": "header:server"}

    powered = (headers.get("x-powered-by") or "").strip()
    powered_lower = powered.lower()
    for token, label in (
        ("php", "PHP"),
        ("asp.net", "ASP.NET"),
        ("express", "Express"),
    ):
        if token in powered_lower and label not in found:
            found[label] = {"name": label, "category": "runtime", "evidence": "header:x-powered-by"}

    if generator and generator not in found:
        gen_lower = generator.lower()
        if "wordpress" in gen_lower:
            found.setdefault(
                "WordPress",
                {"name": "WordPress", "category": "cms", "evidence": "meta:generator"},
            )
        elif "astro" in gen_lower:
            found.setdefault(
                "Astro",
                {"name": "Astro", "category": "framework", "evidence": "meta:generator"},
            )
        else:
            found[generator] = {
                "name": generator,
                "category": "generator",
                "evidence": "meta:generator",
            }

    return sorted(found.values(), key=lambda item: (item["category"], item["name"].lower()))


def _extract_mailto_emails(body: str) -> list[str]:
    """Extract publicly visible mailto: email addresses."""
    emails: set[str] = set()
    for match in MAILTO_RE.finditer(body):
        raw = html.unescape(unquote(match.group(1))).strip().lower()
        # Handle comma-separated mailto lists
        for candidate in raw.split(","):
            addr = candidate.strip()
            if EMAIL_VALID_RE.match(addr):
                emails.add(addr)
                if len(emails) >= MAX_EMAILS:
                    return sorted(emails)
    return sorted(emails)


async def _fetch_robots_txt(origin: str, client: httpx.AsyncClient) -> dict[str, Any]:
    url = f"{origin}/robots.txt"
    base: dict[str, Any] = {
        "exists": False,
        "status_code": None,
        "url": url,
        "disallow": [],
        "sitemaps": [],
        "error": None,
    }
    try:
        resp = await client.get(url, follow_redirects=True, timeout=TINY_GET_TIMEOUT)
        base["status_code"] = resp.status_code
        if resp.status_code != 200:
            return base
        text = resp.text[:128 * 1024]
        if _looks_like_html(text):
            return base

        disallow: list[str] = []
        sitemaps: list[str] = []
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or ":" not in clean:
                continue
            key, val = clean.split(":", 1)
            key_lower = key.strip().lower()
            val_clean = val.strip()
            if key_lower == "disallow" and val_clean and len(disallow) < MAX_ROBOTS_DISALLOW:
                if val_clean not in disallow:
                    disallow.append(val_clean)
            elif key_lower == "sitemap" and val_clean and len(sitemaps) < MAX_ROBOTS_SITEMAPS:
                if val_clean not in sitemaps:
                    sitemaps.append(val_clean)

        base.update({"exists": True, "disallow": disallow, "sitemaps": sitemaps})
        return base
    except httpx.TimeoutException:
        base["error"] = "robots.txt timed out"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"robots.txt error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected robots.txt error: {exc}"
        return base


async def _fetch_sitemap_xml(origin: str, client: httpx.AsyncClient) -> dict[str, Any]:
    url = f"{origin}/sitemap.xml"
    base: dict[str, Any] = {
        "exists": False,
        "status_code": None,
        "url": url,
        "url_count": 0,
        "capped": False,
        "error": None,
    }
    try:
        resp = await client.get(url, follow_redirects=True, timeout=TINY_GET_TIMEOUT)
        base["status_code"] = resp.status_code
        if resp.status_code != 200:
            return base
        text = resp.text[:1024 * 1024]
        lower_head = text.lstrip()[:400].lower()
        if _looks_like_html(text) and "<urlset" not in lower_head and "<sitemapindex" not in lower_head:
            return base
        if "<urlset" not in text.lower() and "<sitemapindex" not in text.lower() and "<loc" not in text.lower():
            return base

        raw_count = len(LOC_TAG_RE.findall(text))
        capped = raw_count >= MAX_SITEMAP_URLS
        base.update(
            {
                "exists": True,
                "url_count": min(raw_count, MAX_SITEMAP_URLS),
                "capped": capped,
            }
        )
        return base
    except httpx.TimeoutException:
        base["error"] = "sitemap.xml timed out"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"sitemap.xml error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected sitemap.xml error: {exc}"
        return base


async def _fetch_security_txt(origin: str, client: httpx.AsyncClient) -> dict[str, Any]:
    url = f"{origin}/.well-known/security.txt"
    base: dict[str, Any] = {
        "present": False,
        "status_code": None,
        "url": url,
        "contacts": [],
        "expires": None,
        "policy": None,
        "error": None,
    }
    try:
        resp = await client.get(url, follow_redirects=True, timeout=TINY_GET_TIMEOUT)
        base["status_code"] = resp.status_code
        if resp.status_code != 200:
            return base
        text = resp.text[:64 * 1024]
        if _looks_like_html(text):
            return base

        contacts: list[str] = []
        expires: str | None = None
        policy: str | None = None
        for line in text.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#") or ":" not in clean:
                continue
            key, val = clean.split(":", 1)
            key_lower = key.strip().lower()
            val_clean = val.strip()
            if not val_clean:
                continue
            if key_lower == "contact" and len(contacts) < 15:
                contacts.append(val_clean)
            elif key_lower == "expires" and expires is None:
                expires = val_clean
            elif key_lower == "policy" and policy is None:
                policy = val_clean

        if contacts or expires or policy:
            base.update(
                {
                    "present": True,
                    "contacts": contacts,
                    "expires": expires,
                    "policy": policy,
                }
            )
        return base
    except httpx.TimeoutException:
        base["error"] = "security.txt timed out"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"security.txt error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected security.txt error: {exc}"
        return base


async def collect_surface(domain: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Fetch homepage once (fingerprinting, cookies, metadata, emails) + 3 well-known files."""
    origin_used: str | None = None
    response: httpx.Response | None = None
    last_error: str | None = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            response = await client.get(url, follow_redirects=True, timeout=HOME_TIMEOUT)
            origin_used = f"{response.url.scheme}://{response.url.host}"
            break
        except httpx.TimeoutException:
            last_error = f"Timed out fetching {url}"
        except httpx.RequestError as exc:
            last_error = f"Error fetching {url}: {exc}"
        except Exception as exc:  # pragma: no cover - defensive guard
            last_error = f"Unexpected error fetching {url}: {exc}"

    probe_origin = origin_used or f"https://{domain}"
    robots_task = _fetch_robots_txt(probe_origin, client)
    sitemap_task = _fetch_sitemap_xml(probe_origin, client)
    security_task = _fetch_security_txt(probe_origin, client)

    robots, sitemap, security_txt = await asyncio.gather(
        robots_task,
        sitemap_task,
        security_task,
    )

    if response is None:
        return {
            "status": "partial" if (robots["exists"] or sitemap["exists"] or security_txt["present"]) else "error",
            "url": None,
            "status_code": None,
            "title": None,
            "meta_description": None,
            "meta_generator": None,
            "tech_stack": [],
            "cookies": [],
            "cookie_issues_count": 0,
            "public_emails": [],
            "robots_txt": robots,
            "sitemap_xml": sitemap,
            "security_txt": security_txt,
            "error": last_error or "Could not fetch homepage",
        }

    raw_bytes = response.content[:MAX_HTML_BYTES]
    encoding = response.encoding or "utf-8"
    try:
        body = raw_bytes.decode(encoding, errors="replace")
    except LookupError:
        body = raw_bytes.decode("utf-8", errors="replace")

    title_match = TITLE_RE.search(body)
    title = _clean_text(title_match.group(1), 200) if title_match else None
    meta_description, meta_generator = _parse_meta_tags(body)
    tech_stack = _fingerprint_tech(response.headers, body, meta_generator)
    cookies = _parse_set_cookies(response.headers)
    cookie_issues_count = sum(1 for c in cookies if c["missing_flags"])
    public_emails = _extract_mailto_emails(body)

    return {
        "status": "ok",
        "url": str(response.url),
        "status_code": response.status_code,
        "title": title,
        "meta_description": meta_description,
        "meta_generator": meta_generator,
        "tech_stack": tech_stack,
        "cookies": cookies,
        "cookie_issues_count": cookie_issues_count,
        "public_emails": public_emails,
        "robots_txt": robots,
        "sitemap_xml": sitemap,
        "security_txt": security_txt,
        "error": None,
    }


async def _fetch_urlscan(domain: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Anonymous passive lookup on urlscan.io search API."""
    url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=10"
    base: dict[str, Any] = {
        "status": "error",
        "source_url": url,
        "total": 0,
        "returned_count": 0,
        "latest": None,
        "recent": [],
        "error": None,
    }
    try:
        resp = await client.get(
            url,
            timeout=URLSCAN_TIMEOUT,
            headers={"Accept": "application/json"},
        )
    except httpx.TimeoutException:
        base["error"] = f"urlscan.io timed out for {domain}"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"urlscan.io request error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected urlscan.io error: {exc}"
        return base

    if resp.status_code == 429:
        retry_after = resp.headers.get("Retry-After")
        base["status"] = "rate_limited"
        base["error"] = f"urlscan.io rate limited (HTTP 429){f'; retry after {retry_after}s' if retry_after else ''}"
        return base

    if resp.status_code >= 400:
        base["error"] = f"urlscan.io returned HTTP {resp.status_code}"
        return base

    try:
        payload = resp.json()
    except ValueError as exc:
        base["error"] = f"urlscan.io returned invalid JSON: {exc}"
        return base

    if not isinstance(payload, dict):
        base["error"] = "urlscan.io returned unexpected payload"
        return base

    raw_results = payload.get("results", [])
    items: list[dict[str, Any]] = []
    if isinstance(raw_results, list):
        for entry in raw_results[:10]:
            if not isinstance(entry, dict):
                continue
            task = entry.get("task") if isinstance(entry.get("task"), dict) else {}
            page = entry.get("page") if isinstance(entry.get("page"), dict) else {}
            result_url = entry.get("result")
            if isinstance(result_url, str) and not result_url.startswith(("https://", "http://")):
                result_url = None
            items.append(
                {
                    "timestamp": task.get("time"),
                    "server": page.get("server"),
                    "title": _clean_text(str(page.get("title")), 160) if page.get("title") else None,
                    "ip": page.get("ip"),
                    "country": page.get("country"),
                    "result_url": result_url,
                }
            )

    total_val = payload.get("total")
    base.update(
        {
            "status": "ok",
            "total": int(total_val) if isinstance(total_val, int) else len(items),
            "returned_count": len(items),
            "latest": items[0] if items else None,
            "recent": items[:5],
            "error": None,
        }
    )
    return base


async def _fetch_wayback(domain: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Passive archived URL lookup via Wayback Machine CDX API."""
    url = (
        f"https://web.archive.org/cdx/search/cdx?url={domain}"
        "&matchType=domain&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=25"
    )
    base: dict[str, Any] = {
        "status": "error",
        "source_url": url,
        "count": 0,
        "urls": [],
        "error": None,
    }
    try:
        resp = await client.get(
            url,
            timeout=WAYBACK_TIMEOUT,
            headers={"Accept": "application/json"},
        )
    except httpx.TimeoutException:
        base["error"] = f"Wayback Machine timed out for {domain}"
        return base
    except httpx.RequestError as exc:
        base["error"] = f"Wayback Machine request error: {exc}"
        return base
    except Exception as exc:  # pragma: no cover - defensive guard
        base["error"] = f"Unexpected Wayback Machine error: {exc}"
        return base

    if resp.status_code == 429:
        retry_after = resp.headers.get("Retry-After")
        base["status"] = "rate_limited"
        base["error"] = f"Wayback Machine rate limited (HTTP 429){f'; retry after {retry_after}s' if retry_after else ''}"
        return base

    if resp.status_code >= 400:
        base["error"] = f"Wayback Machine returned HTTP {resp.status_code}"
        return base

    try:
        payload = resp.json()
    except ValueError as exc:
        base["error"] = f"Wayback Machine returned invalid JSON: {exc}"
        return base

    if not isinstance(payload, list):
        base["error"] = "Wayback Machine returned unexpected payload"
        return base

    urls: list[dict[str, Any]] = []
    # First row is usually header ["original", "timestamp", "statuscode"]
    data_rows = payload[1:] if payload and payload[0] == ["original", "timestamp", "statuscode"] else payload
    for row in data_rows[:25]:
        if not isinstance(row, list) or len(row) < 3:
            continue
        orig, ts, status_code = str(row[0]), str(row[1]), str(row[2])
        if not orig.startswith(("http://", "https://")):
            continue
        formatted_ts = (
            f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}"
            if len(ts) >= 8 and ts[:8].isdigit()
            else ts
        )
        urls.append(
            {
                "url": orig,
                "timestamp": formatted_ts,
                "raw_timestamp": ts,
                "status_code": status_code,
                "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
            }
        )

    base.update(
        {
            "status": "ok",
            "count": len(urls),
            "urls": urls,
            "error": None,
        }
    )
    return base


async def collect_passive_history(domain: str, client: httpx.AsyncClient) -> dict[str, Any]:
    """Query urlscan.io and Wayback Machine CDX concurrently."""
    urlscan, wayback = await asyncio.gather(
        _fetch_urlscan(domain, client),
        _fetch_wayback(domain, client),
    )
    statuses = {urlscan["status"], wayback["status"]}
    if statuses == {"ok"}:
        status = "ok"
    elif "ok" in statuses:
        status = "partial"
    else:
        status = "error"

    return {
        "status": status,
        "urlscan": urlscan,
        "wayback": wayback,
    }


async def collect_web_intel(
    domain: str,
    ipv4_addresses: list[str] | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Run all passive web, TLS, IP geo/ASN, cookie, and third-party history enrichments."""
    ips = ipv4_addresses or []
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
        )

    try:
        tls_res, geo_res, surface_res, history_res = await asyncio.gather(
            collect_live_tls(domain),
            collect_ip_geo(ips, client),
            collect_surface(domain, client),
            collect_passive_history(domain, client),
            return_exceptions=True,
        )
    finally:
        if owns_client:
            await client.aclose()

    def _guard(name: str, res: Any) -> dict[str, Any]:
        if isinstance(res, BaseException):
            return {"status": "error", "error": f"Unhandled {name} error: {res}"}
        return res

    tls = _guard("tls", tls_res)
    ip_geo = _guard("ip_geo", geo_res)
    surface = _guard("surface", surface_res)
    history = _guard("history", history_res)

    statuses = [tls.get("status"), ip_geo.get("status"), surface.get("status"), history.get("status")]
    if all(s in {"ok", "skipped"} for s in statuses):
        overall = "ok"
    elif any(s in {"ok", "partial"} for s in statuses):
        overall = "partial"
    else:
        overall = "error"

    return {
        "status": overall,
        "tls": tls,
        "ip_geo": ip_geo,
        "surface": surface,
        "history": history,
    }
