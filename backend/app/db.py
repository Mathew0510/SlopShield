from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).resolve().parent.parent / "slopshield_v4.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_cache (
            sha256 TEXT PRIMARY KEY,
            package_name TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            package_name TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            verdict TEXT NOT NULL,
            overall_risk REAL NOT NULL,
            intent_divergence REAL NOT NULL,
            slopsquatting_risk REAL NOT NULL,
            summary TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS policy_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            block_threshold REAL NOT NULL DEFAULT 0.70,
            warn_threshold REAL NOT NULL DEFAULT 0.40,
            block_hallucination_suffixes INTEGER NOT NULL DEFAULT 1,
            block_install_hooks INTEGER NOT NULL DEFAULT 1,
            live_registry_enabled INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    cur.execute(
        """
        INSERT OR IGNORE INTO policy_config (
            id, block_threshold, warn_threshold,
            block_hallucination_suffixes, block_install_hooks, live_registry_enabled
        ) VALUES (1, 0.70, 0.40, 1, 1, 1)
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS quarantine_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            package_name TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(package_name, ecosystem)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT NOT NULL,
            target_value TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            last_checked_at TEXT,
            last_verdict TEXT DEFAULT 'PENDING',
            last_risk REAL DEFAULT 0.0,
            ai_triage_summary TEXT DEFAULT 'Awaiting initial sweep',
            created_at TEXT NOT NULL,
            UNIQUE(target_type, target_value, ecosystem)
        )
        """
    )
    # Seed default watchlist targets if empty so autonomous monitor works out of the box
    cnt = cur.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
    if cnt == 0:
        now = datetime.now(timezone.utc).isoformat()
        cur.execute(
            """
            INSERT INTO watchlist (target_type, target_value, ecosystem, last_verdict, last_risk, ai_triage_summary, created_at)
            VALUES
                ('package', 'date-format-helper-ai', 'pypi', 'PENDING', 0.0, 'Scheduled for AI Sentinel sweep', ?),
                ('package', 'lodahs-utils', 'npm', 'PENDING', 0.0, 'Scheduled for AI Sentinel sweep', ?),
                ('package', 'requests', 'pypi', 'PENDING', 0.0, 'Scheduled for AI Sentinel sweep', ?)
            """,
            (now, now, now),
        )
    conn.commit()
    conn.close()


def get_cached_scan(sha256: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    row = conn.execute(
        "SELECT payload_json FROM scan_cache WHERE sha256 = ?", (sha256,)
    ).fetchone()
    conn.close()
    if row:
        return json.loads(row["payload_json"])
    return None


def save_cached_scan(sha256: str, package_name: str, ecosystem: str, payload: Dict[str, Any]) -> None:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT OR REPLACE INTO scan_cache (sha256, package_name, ecosystem, payload_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (sha256, package_name, ecosystem, json.dumps(payload), now),
    )
    conn.commit()
    conn.close()


def count_scans() -> int:
    conn = get_conn()
    c = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0]
    conn.close()
    return int(c)


def log_alert(
    package_name: str,
    ecosystem: str,
    verdict: str,
    overall_risk: float,
    intent_divergence: float,
    slopsquatting_risk: float,
    summary: str,
) -> None:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO alerts (
            package_name, ecosystem, verdict, overall_risk,
            intent_divergence, slopsquatting_risk, summary, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            package_name,
            ecosystem,
            verdict,
            overall_risk,
            intent_divergence,
            slopsquatting_risk,
            summary,
            now,
        ),
    )
    conn.commit()
    conn.close()


def list_alerts(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_policy() -> Dict[str, Any]:
    conn = get_conn()
    row = conn.execute("SELECT * FROM policy_config WHERE id = 1").fetchone()
    conn.close()
    if not row:
        return {
            "block_threshold": 0.70,
            "warn_threshold": 0.40,
            "block_hallucination_suffixes": True,
            "block_install_hooks": True,
            "live_registry_enabled": True,
        }
    return {
        "block_threshold": float(row["block_threshold"]),
        "warn_threshold": float(row["warn_threshold"]),
        "block_hallucination_suffixes": bool(row["block_hallucination_suffixes"]),
        "block_install_hooks": bool(row["block_install_hooks"]),
        "live_registry_enabled": bool(row["live_registry_enabled"]),
    }


def update_policy(cfg: Dict[str, Any]) -> Dict[str, Any]:
    conn = get_conn()
    conn.execute(
        """
        UPDATE policy_config
        SET block_threshold = ?,
            warn_threshold = ?,
            block_hallucination_suffixes = ?,
            block_install_hooks = ?,
            live_registry_enabled = ?
        WHERE id = 1
        """,
        (
            float(cfg["block_threshold"]),
            float(cfg["warn_threshold"]),
            1 if cfg["block_hallucination_suffixes"] else 0,
            1 if cfg["block_install_hooks"] else 0,
            1 if cfg["live_registry_enabled"] else 0,
        ),
    )
    conn.commit()
    conn.close()
    return get_policy()


def list_rules() -> List[Dict[str, Any]]:
    conn = get_conn()
    rows = conn.execute("SELECT * FROM quarantine_rules ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def upsert_rule(package_name: str, ecosystem: str, action: str, reason: str) -> Dict[str, Any]:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO quarantine_rules (package_name, ecosystem, action, reason, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(package_name, ecosystem) DO UPDATE SET
            action = excluded.action,
            reason = excluded.reason,
            created_at = excluded.created_at
        """,
        (package_name.lower(), ecosystem, action, reason, now),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM quarantine_rules WHERE package_name = ? AND ecosystem = ?",
        (package_name.lower(), ecosystem),
    ).fetchone()
    conn.close()
    return dict(row)


def delete_rule(rule_id: int) -> bool:
    conn = get_conn()
    cur = conn.execute("DELETE FROM quarantine_rules WHERE id = ?", (rule_id,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def find_rule(package_name: str, ecosystem: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM quarantine_rules WHERE package_name = ? AND ecosystem = ?",
        (package_name.lower(), ecosystem),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def list_watchlist() -> List[Dict[str, Any]]:
    conn = get_conn()
    rows = conn.execute("SELECT * FROM watchlist ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_watchlist_item(target_type: str, target_value: str, ecosystem: str) -> Dict[str, Any]:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT OR IGNORE INTO watchlist (target_type, target_value, ecosystem, last_verdict, last_risk, ai_triage_summary, created_at)
        VALUES (?, ?, ?, 'PENDING', 0.0, 'Scheduled for AI Sentinel sweep', ?)
        """,
        (target_type, target_value.strip(), ecosystem, now),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM watchlist WHERE target_type = ? AND target_value = ? AND ecosystem = ?",
        (target_type, target_value.strip(), ecosystem),
    ).fetchone()
    conn.close()
    return dict(row)


def update_watchlist_status(item_id: int, verdict: str, risk: float, ai_summary: str) -> None:
    conn = get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE watchlist
        SET last_checked_at = ?, last_verdict = ?, last_risk = ?, ai_triage_summary = ?
        WHERE id = ?
        """,
        (now, verdict, float(risk), ai_summary, item_id),
    )
    conn.commit()
    conn.close()


def delete_watchlist_item(item_id: int) -> bool:
    conn = get_conn()
    cur = conn.execute("DELETE FROM watchlist WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0
