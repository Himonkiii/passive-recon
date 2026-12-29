"""SQLite persistence, 10-minute scan caching, and change diffing for OSINT Dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

_BASE_DIR = Path(__file__).resolve().parent


def _resolve_db_path() -> Path:
    """Resolve SQLite path safely for both local dev and read-only serverless runtimes."""
    env_path = (os.getenv("DB_PATH") or "").strip()
    if env_path:
        return Path(env_path)
    if os.getenv("VERCEL") or not os.access(_BASE_DIR, os.W_OK):
        return Path("/tmp/osint.db")
    return _BASE_DIR / "osint.db"


DEFAULT_DB_PATH = _resolve_db_path()
DB_PATH = DEFAULT_DB_PATH


def _connect(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Create the scans table and index if they do not already exist."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with _connect(target) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                overall_status TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                data_json TEXT NOT NULL,
                diff_json TEXT NOT NULL
            )
            """
        )
        # Migrate existing databases safely without dropping local history
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "session_id" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_domain_scanned_at
            ON scans (domain, scanned_at DESC, id DESC)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_session_domain
            ON scans (session_id, domain, id DESC)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_session_id
            ON scans (session_id, id DESC)
            """
        )
        conn.commit()


def _deserialize_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "session_id": row["session_id"],
        "domain": row["domain"],
        "scanned_at": row["scanned_at"],
        "overall_status": row["overall_status"],
        "summary": json.loads(row["summary_json"]),
        "data": json.loads(row["data_json"]),
        "diff": json.loads(row["diff_json"]),
    }


def save_scan(
    domain: str,
    scanned_at: str,
    overall_status: str,
    summary: dict[str, Any],
    data: dict[str, Any],
    diff: dict[str, Any],
    session_id: str = "",
    db_path: Path = DB_PATH,
) -> int:
    """Persist a completed scan report scoped to session_id and return its database ID."""
    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (session_id, domain, scanned_at, overall_status, summary_json, data_json, diff_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                domain,
                scanned_at,
                overall_status,
                json.dumps(summary),
                json.dumps(data),
                json.dumps(diff),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_latest_scan_for_domain(
    domain: str,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Fetch the most recent stored scan for a domain (scoped to session_id when provided)."""
    with _connect(db_path) as conn:
        if session_id is not None:
            row = conn.execute(
                """
                SELECT id, session_id, domain, scanned_at, overall_status, summary_json, data_json, diff_json
                FROM scans
                WHERE domain = ? AND session_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (domain, session_id),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT id, session_id, domain, scanned_at, overall_status, summary_json, data_json, diff_json
                FROM scans
                WHERE domain = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (domain,),
            ).fetchone()
    return _deserialize_row(row) if row else None


def get_recent_cached_scan(
    domain: str,
    max_age_minutes: int = 10,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Return the latest scan for domain if it was recorded within max_age_minutes."""
    latest = get_latest_scan_for_domain(domain, session_id=session_id, db_path=db_path)
    if latest is None:
        return None

    scanned_at_raw = latest.get("scanned_at")
    if not isinstance(scanned_at_raw, str):
        return None

    try:
        scanned_dt = datetime.fromisoformat(scanned_at_raw)
    except ValueError:
        return None

    if scanned_dt.tzinfo is None:
        scanned_dt = scanned_dt.replace(tzinfo=timezone.utc)

    age_seconds = (datetime.now(timezone.utc) - scanned_dt).total_seconds()
    if age_seconds <= max_age_minutes * 60:
        return latest
    return None


def get_scan_by_id(
    scan_id: int,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Fetch a single stored scan by primary key ID (scoped to session_id when provided)."""
    with _connect(db_path) as conn:
        if session_id is not None:
            row = conn.execute(
                """
                SELECT id, session_id, domain, scanned_at, overall_status, summary_json, data_json, diff_json
                FROM scans
                WHERE id = ? AND session_id = ?
                """,
                (scan_id, session_id),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT id, session_id, domain, scanned_at, overall_status, summary_json, data_json, diff_json
                FROM scans
                WHERE id = ?
                """,
                (scan_id,),
            ).fetchone()
    return _deserialize_row(row) if row else None


def list_scans(
    limit: int = 25,
    domain: str | None = None,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    """List recent scans ordered newest-first, optionally filtered by session_id and domain."""
    clauses: list[str] = []
    params: list[Any] = []
    if session_id is not None:
        clauses.append("session_id = ?")
        params.append(session_id)
    if domain:
        clauses.append("domain = ?")
        params.append(domain)
    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, domain, scanned_at, overall_status, summary_json, diff_json
            FROM scans
            {where_clause}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        diff = json.loads(row["diff_json"])
        results.append(
            {
                "id": int(row["id"]),
                "domain": row["domain"],
                "scanned_at": row["scanned_at"],
                "overall_status": row["overall_status"],
                "summary": json.loads(row["summary_json"]),
                "has_changes": bool(diff.get("has_changes", False)),
            }
        )
    return results


def delete_scan_by_id(
    scan_id: int,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> bool:
    """Delete a single scan by primary key ID (scoped to session_id when provided)."""
    with _connect(db_path) as conn:
        if session_id is not None:
            cursor = conn.execute(
                "DELETE FROM scans WHERE id = ? AND session_id = ?",
                (scan_id, session_id),
            )
        else:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cursor.rowcount > 0


def delete_scans_bulk(
    scan_ids: list[int],
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> list[int]:
    """Delete multiple scans in a single transaction (scoped to session_id when provided)."""
    if not scan_ids:
        return []
    unique_ids = list(dict.fromkeys(int(i) for i in scan_ids))
    placeholders = ",".join("?" for _ in unique_ids)
    params: list[Any] = list(unique_ids)
    where_sql = f"id IN ({placeholders})"
    if session_id is not None:
        where_sql += " AND session_id = ?"
        params.append(session_id)
    with _connect(db_path) as conn:
        conn.execute("BEGIN")
        existing_rows = conn.execute(
            f"SELECT id FROM scans WHERE {where_sql} ORDER BY id ASC",
            params,
        ).fetchall()
        deleted_ids = [int(row["id"]) for row in existing_rows]
        if deleted_ids:
            del_placeholders = ",".join("?" for _ in deleted_ids)
            del_params: list[Any] = list(deleted_ids)
            del_where = f"id IN ({del_placeholders})"
            if session_id is not None:
                del_where += " AND session_id = ?"
                del_params.append(session_id)
            conn.execute(
                f"DELETE FROM scans WHERE {del_where}",
                del_params,
            )
        conn.commit()
    return deleted_ids


def delete_scans_by_domain(
    domain: str,
    session_id: str | None = None,
    db_path: Path = DB_PATH,
) -> int:
    """Delete all stored scans for a normalized domain (scoped to session_id when provided)."""
    with _connect(db_path) as conn:
        if session_id is not None:
            cursor = conn.execute(
                "DELETE FROM scans WHERE domain = ? AND session_id = ?",
                (domain, session_id),
            )
        else:
            cursor = conn.execute("DELETE FROM scans WHERE domain = ?", (domain,))
        conn.commit()
        return int(cursor.rowcount)


def _extract_subdomains(data: dict[str, Any]) -> set[str]:
    crtsh = data.get("crtsh")
    if isinstance(crtsh, dict) and isinstance(crtsh.get("subdomains"), list):
        return {str(s) for s in crtsh["subdomains"] if s}
    return set()


def _extract_ports(data: dict[str, Any]) -> set[int]:
    shodan = data.get("shodan_idb")
    if isinstance(shodan, dict) and isinstance(shodan.get("unique_ports"), list):
        return {int(p) for p in shodan["unique_ports"] if isinstance(p, int)}
    return set()


def _extract_vulns(data: dict[str, Any]) -> set[str]:
    shodan = data.get("shodan_idb")
    if isinstance(shodan, dict) and isinstance(shodan.get("unique_vulns"), list):
        return {str(v) for v in shodan["unique_vulns"] if v}
    return set()


def _extract_header_score(data: dict[str, Any]) -> tuple[int, int]:
    summary = data.get("summary")
    if isinstance(summary, dict):
        present = summary.get("security_headers_present")
        total = summary.get("security_headers_total", 6)
        if isinstance(present, int) and isinstance(total, int):
            return present, total

    dns_headers = data.get("dns_headers")
    if isinstance(dns_headers, dict):
        http_headers = dns_headers.get("http_headers")
        if isinstance(http_headers, dict):
            return int(http_headers.get("present_count", 0)), int(http_headers.get("total_headers", 6))

    return 0, 6


def compute_diff(
    previous_record: dict[str, Any] | None,
    current_data: dict[str, Any],
) -> dict[str, Any]:
    """Compare current scan data against the most recent previous scan for the same domain."""
    if previous_record is None:
        return {
            "has_previous_scan": False,
            "previous_scan_id": None,
            "previous_scanned_at": None,
            "new_subdomains": [],
            "removed_subdomains": [],
            "new_ports": [],
            "removed_ports": [],
            "new_vulns": [],
            "removed_vulns": [],
            "header_score_changed": None,
            "has_changes": False,
        }

    previous_data = previous_record.get("data", {})

    prev_subs = _extract_subdomains(previous_data)
    curr_subs = _extract_subdomains(current_data)
    new_subdomains = sorted(curr_subs - prev_subs)
    removed_subdomains = sorted(prev_subs - curr_subs)

    prev_ports = _extract_ports(previous_data)
    curr_ports = _extract_ports(current_data)
    new_ports = sorted(curr_ports - prev_ports)
    removed_ports = sorted(prev_ports - curr_ports)

    prev_vulns = _extract_vulns(previous_data)
    curr_vulns = _extract_vulns(current_data)
    new_vulns = sorted(curr_vulns - prev_vulns)
    removed_vulns = sorted(prev_vulns - curr_vulns)

    old_score, old_total = _extract_header_score(previous_data)
    new_score, new_total = _extract_header_score(current_data)
    header_score_changed: dict[str, int] | None = None
    if old_score != new_score or old_total != new_total:
        header_score_changed = {
            "old": old_score,
            "new": new_score,
            "total": new_total,
        }

    has_changes = any(
        (
            new_subdomains,
            removed_subdomains,
            new_ports,
            removed_ports,
            new_vulns,
            removed_vulns,
            header_score_changed is not None,
        )
    )

    return {
        "has_previous_scan": True,
        "previous_scan_id": previous_record.get("id"),
        "previous_scanned_at": previous_record.get("scanned_at"),
        "new_subdomains": new_subdomains,
        "removed_subdomains": removed_subdomains,
        "new_ports": new_ports,
        "removed_ports": removed_ports,
        "new_vulns": new_vulns,
        "removed_vulns": removed_vulns,
        "header_score_changed": header_score_changed,
        "has_changes": has_changes,
    }
