"""Opt-in, polite async TCP connect port scanner using Python stdlib asyncio only."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Any

MAX_CONCURRENCY = 25
CONNECT_TIMEOUT_S = 1.5
BANNER_TIMEOUT_S = 0.6
MAX_BANNER_BYTES = 160
MAX_CUSTOM_PORTS = 50

# Curated 28 common TCP ports -> (service, plain-English meaning)
DEFAULT_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "File transfer"),
    22: ("SSH", "Remote server login"),
    23: ("Telnet", "Unencrypted remote login"),
    25: ("SMTP", "Mail server"),
    53: ("DNS", "Domain resolution"),
    80: ("HTTP", "Unencrypted web"),
    110: ("POP3", "Mail retrieval"),
    143: ("IMAP", "Mail retrieval"),
    443: ("HTTPS", "Encrypted web"),
    445: ("SMB", "Windows file sharing"),
    465: ("SMTPS", "Encrypted mail"),
    587: ("SMTP Submission", "Outgoing mail"),
    993: ("IMAPS", "Encrypted mail"),
    995: ("POP3S", "Encrypted mail"),
    1433: ("MSSQL", "SQL Server database"),
    1521: ("Oracle DB", "Oracle database"),
    3000: ("Dev Web", "Dev Web / Node"),
    3306: ("MySQL", "Database"),
    3389: ("RDP", "Windows remote desktop"),
    5432: ("PostgreSQL", "Database"),
    5900: ("VNC", "Remote desktop"),
    6379: ("Redis", "In-memory store"),
    8000: ("HTTP-Alt", "Alternate web server"),
    8080: ("HTTP-Alt", "HTTP Proxy / Alt Web"),
    8443: ("HTTPS-Alt", "Alternate encrypted web"),
    9929: ("Nping Echo", "Nmap testing service"),
    27017: ("MongoDB", "Database"),
    31337: ("Elite", "Elite / Test service"),
}

BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("0.0.0.0/8"),       # unspecified / "this host"
)

CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_banner(raw: bytes) -> str | None:
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    cleaned = CONTROL_CHARS_RE.sub(" ", text).strip()
    if not cleaned:
        return None
    return cleaned[:MAX_BANNER_BYTES]


def _check_target_ip(ip_str: str) -> tuple[str | None, str | None]:
    """Validate IPv4 address and block link-local, metadata, unspecified, multicast, and reserved ranges."""
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return None, f"Invalid target IP address: {ip_str}"

    if not isinstance(ip, ipaddress.IPv4Address):
        return None, f"Only IPv4 addresses are supported for active TCP checks (got {ip})."

    for net in BLOCKED_NETWORKS:
        if ip in net:
            return None, f"Blocked target IP {ip} (link-local, metadata, or unspecified range)."

    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return None, f"Blocked target IP {ip} (reserved, multicast, or link-local range)."

    return str(ip), None


def _skipped_result(error: str | None = None, target_ip: str | None = None) -> dict[str, Any]:
    return {
        "status": "skipped",
        "mode": "active_tcp_connect",
        "target_ip": target_ip,
        "ports_scanned": 0,
        "duration_ms": 0,
        "open_ports": [],
        "open_port_numbers": [],
        "comparison_with_shodan": {
            "both": [],
            "live_only": [],
            "shodan_only": [],
        },
        "error": error,
    }


def compute_shodan_comparison(
    live_ports: list[int],
    shodan_ports: list[int],
) -> dict[str, list[int]]:
    """Diff live TCP connect open ports against passive Shodan InternetDB ports."""
    live_set = {int(p) for p in live_ports if isinstance(p, int)}
    shodan_set = {int(p) for p in shodan_ports if isinstance(p, int)}
    return {
        "both": sorted(live_set & shodan_set),
        "live_only": sorted(live_set - shodan_set),
        "shodan_only": sorted(shodan_set - live_set),
    }


async def _probe_port(
    ip: str,
    port: int,
    semaphore: asyncio.Semaphore,
) -> dict[str, Any] | None:
    """Attempt a polite TCP connect + optional greeting banner peek on one port."""
    async with semaphore:
        started = time.perf_counter()
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=CONNECT_TIMEOUT_S,
            )
            latency_ms = round((time.perf_counter() - started) * 1000)
        except Exception:
            return None

        banner: str | None = None
        try:
            raw = await asyncio.wait_for(
                reader.read(MAX_BANNER_BYTES),
                timeout=BANNER_TIMEOUT_S,
            )
            banner = _clean_banner(raw)
        except Exception:
            banner = None
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
                except Exception:
                    pass

        service, meaning = DEFAULT_PORTS.get(port, ("Custom", "Custom TCP service"))
        return {
            "port": port,
            "service": service,
            "meaning": meaning,
            "latency_ms": latency_ms,
            "banner": banner,
        }


async def collect_port_scan(
    ipv4_addresses: list[str],
    custom_ports: list[int] | None = None,
    shodan_ports: list[int] | None = None,
) -> dict[str, Any]:
    """Run a bounded async TCP connect scan against the primary resolved IPv4 address."""
    if not ipv4_addresses:
        return _skipped_result(error="No IPv4 address resolved for active port scan.")

    target_ip, block_reason = _check_target_ip(ipv4_addresses[0])
    if block_reason or not target_ip:
        return _skipped_result(error=block_reason or "Target IP blocked.", target_ip=str(ipv4_addresses[0]))

    if custom_ports is not None:
        ports_to_scan = sorted({int(p) for p in custom_ports})[:MAX_CUSTOM_PORTS]
    else:
        ports_to_scan = sorted(DEFAULT_PORTS.keys())

    if not ports_to_scan:
        return _skipped_result(error="No ports specified to scan.", target_ip=target_ip)

    started = time.perf_counter()
    semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

    try:
        probes = await asyncio.gather(*(_probe_port(target_ip, port, semaphore) for port in ports_to_scan))
    except Exception as exc:  # pragma: no cover - defensive guard
        return {
            "status": "error",
            "mode": "active_tcp_connect",
            "target_ip": target_ip,
            "ports_scanned": len(ports_to_scan),
            "duration_ms": round((time.perf_counter() - started) * 1000),
            "open_ports": [],
            "open_port_numbers": [],
            "comparison_with_shodan": {"both": [], "live_only": [], "shodan_only": []},
            "error": f"Active port scan failed: {exc}",
        }

    open_ports = sorted(
        (item for item in probes if item is not None),
        key=lambda item: item["port"],
    )
    open_port_numbers = [item["port"] for item in open_ports]
    comparison = compute_shodan_comparison(open_port_numbers, shodan_ports or [])
    duration_ms = round((time.perf_counter() - started) * 1000)

    return {
        "status": "ok",
        "mode": "active_tcp_connect",
        "target_ip": target_ip,
        "ports_scanned": len(ports_to_scan),
        "duration_ms": duration_ms,
        "open_ports": open_ports,
        "open_port_numbers": open_port_numbers,
        "comparison_with_shodan": comparison,
        "error": None,
    }
