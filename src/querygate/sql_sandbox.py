"""Read-only SQL sandbox with relation allowlist, LIMIT clamping, and SQLite authorizer."""

from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path
from typing import Any

ALLOWED_TABLES = frozenset({"finance_kpis", "logistics_otif", "incident_tickets"})

_FORBIDDEN_SQL_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|GRANT|REVOKE|"
    r"LOAD_EXTENSION|RANDOMBLOB|ZEROBLOB|SQLITE_[A-Z0-9_]*|PRAGMA_[A-Z0-9_]*|PG_[A-Z0-9_]*|INFORMATION_SCHEMA)\b",
    re.I,
)
_COMMENT_OR_STACK_RE = re.compile(r"--|/\*|\*/|;")
_LIMIT_RE = re.compile(r"\bLIMIT\s+(-?\d+)\b", re.I)
_OFFSET_RE = re.compile(r"\bOFFSET\s+(-?\d+)\b", re.I)
_CTE_DECL_RE = re.compile(r"\b(?:WITH|,)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s*\(", re.I)
_FROM_CLAUSE_RE = re.compile(
    r"\bFROM\s+((?:[a-zA-Z_][a-zA-Z0-9_]*(?:\s+(?:AS\s+)?[a-zA-Z_][a-zA-Z0-9_]*)?\s*,\s*)*[a-zA-Z_][a-zA-Z0-9_]*)",
    re.I,
)
_JOIN_TABLE_RE = re.compile(r"\bJOIN\s+([a-zA-Z_][a-zA-Z0-9_]*)\b", re.I)


class SqlSafetyViolation(ValueError):
    """Raised when an untrusted query fails read-only SQL sandbox checks."""


def _extract_referenced_tables(sql: str) -> set[str]:
    # Normalize `FROM(` / `JOIN(` so subqueries cannot evade table extraction
    norm_sql = re.sub(r"\b(FROM|JOIN)\s*\(", r"\1 ( ", sql, flags=re.I)
    tables: set[str] = {m.group(1).lower() for m in _JOIN_TABLE_RE.finditer(norm_sql)}
    for from_match in _FROM_CLAUSE_RE.finditer(norm_sql):
        segment = from_match.group(1)
        for item in segment.split(","):
            head = item.strip().split()[0].lower() if item.strip() else ""
            if head:
                tables.add(head)
    return tables


def validate_readonly_sql(sql: str, *, max_limit: int = 100) -> str:
    """Enforce single-statement SELECT/WITH, table allowlist, and clamped LIMIT/OFFSET bounds."""
    cleaned = (sql or "").strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    if not cleaned:
        raise SqlSafetyViolation("Empty SQL query rejected")
    if _COMMENT_OR_STACK_RE.search(cleaned):
        raise SqlSafetyViolation("SQL comments or stacked statements are blocked")
    if not re.match(r"^(?:SELECT|WITH)\b", cleaned, re.I):
        raise SqlSafetyViolation("Only SELECT / WITH read-only statements are permitted")
    if _FORBIDDEN_SQL_RE.search(cleaned):
        raise SqlSafetyViolation("Mutating, administrative, or system-introspection SQL is prohibited")

    declared_ctes = {m.group(1).lower() for m in _CTE_DECL_RE.finditer(cleaned)}
    referenced_tables = _extract_referenced_tables(cleaned)
    disallowed_tables = referenced_tables - ALLOWED_TABLES - declared_ctes
    if disallowed_tables:
        raise SqlSafetyViolation(f"Access denied to non-allowlisted relation(s): {sorted(disallowed_tables)}")

    for off_m in _OFFSET_RE.finditer(cleaned):
        off_val = int(off_m.group(1))
        if off_val < 0 or off_val > 10_000:
            raise SqlSafetyViolation("OFFSET out of safe analytical bounds (0..10000)")

    def _clamp_limit(match: re.Match[str]) -> str:
        n = int(match.group(1))
        if n <= 0:
            raise SqlSafetyViolation("LIMIT must be a positive integer")
        return f"LIMIT {min(n, max_limit)}"

    if _LIMIT_RE.search(cleaned):
        cleaned = _LIMIT_RE.sub(_clamp_limit, cleaned)
    elif _OFFSET_RE.search(cleaned):
        cleaned = _OFFSET_RE.sub(lambda m: f"LIMIT {max_limit} {m.group(0)}", cleaned, count=1)
    else:
        cleaned = f"{cleaned} LIMIT {max_limit}"
    return cleaned


def _readonly_sqlite_authorizer(action: int, arg1: str | None, arg2: str | None, _db: str | None, _trigger: str | None) -> int:
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if (arg1 or "").lower() in ALLOWED_TABLES:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        if (arg2 or "").lower() in {"load_extension", "randomblob", "zeroblob"}:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class OpsAnalyticsStore:
    """SQLite analytical & incident store guarded by compile-time set_authorizer."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._seed()

    def sync_from_dwh_sqlite(self, dwh_db_path: str | Path) -> dict[str, int]:
        """Pull aggregated Plan-vs-Actual SG&A and regional OTIF marts from Commercial DWH SQLite DB."""
        src = Path(dwh_db_path)
        if not src.exists():
            raise FileNotFoundError(f"Commercial DWH SQLite database not found: {src}")
        ext = sqlite3.connect(str(src))
        try:
            fin_rows = ext.execute(
                """
                SELECT period_month, cost_center,
                       ROUND(SUM(budget_rub), 2),
                       ROUND(SUM(actual_rub), 2),
                       ROUND((SUM(actual_rub) - SUM(budget_rub)) * 100.0 / NULLIF(SUM(budget_rub), 0), 2)
                FROM mart_finance_plan_fact
                GROUP BY period_month, cost_center
                ORDER BY period_month, cost_center
                """
            ).fetchall()
            otif_rows = ext.execute(
                """
                SELECT region,
                       SUM(orders_count),
                       ROUND(AVG(otif_pct), 2),
                       ROUND(AVG(CASE WHEN on_time_flag = 0 THEN 6.0 ELSE 1.5 END), 2)
                FROM (
                    SELECT c.region, 1 AS orders_count, o.on_time_flag * 100.0 AS otif_pct, o.on_time_flag
                    FROM fct_orders o
                    JOIN dim_customer_golden c ON c.golden_id = o.golden_id
                )
                GROUP BY region
                """
            ).fetchall()
        finally:
            ext.close()

        if fin_rows:
            self.conn.execute("DELETE FROM finance_kpis")
            self.conn.executemany("INSERT INTO finance_kpis VALUES (?, ?, ?, ?, ?)", fin_rows)
        if otif_rows:
            self.conn.execute("DELETE FROM logistics_otif")
            self.conn.executemany("INSERT INTO logistics_otif VALUES (?, ?, ?, ?)", otif_rows)
        self.conn.commit()
        return {"finance_rows": len(fin_rows), "otif_rows": len(otif_rows)}

    def _seed(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS finance_kpis (
                period_month TEXT NOT NULL,
                cost_center TEXT NOT NULL,
                budget_rub REAL NOT NULL,
                actual_rub REAL NOT NULL,
                variance_pct REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS logistics_otif (
                region TEXT PRIMARY KEY,
                orders_count INTEGER NOT NULL,
                otif_pct REAL NOT NULL,
                avg_delay_h REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_tickets (
                ticket_id TEXT PRIMARY KEY,
                system_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                sla_minutes INTEGER NOT NULL,
                elapsed_minutes INTEGER NOT NULL,
                summary TEXT NOT NULL
            );
            """
        )
        if self.conn.execute("SELECT COUNT(*) FROM finance_kpis").fetchone()[0] == 0:
            self.conn.executemany(
                "INSERT INTO finance_kpis VALUES (?, ?, ?, ?, ?)",
                [
                    ("2026-10", "Commercial SG&A", 9800000.0, 10192000.0, 4.0),
                    ("2026-10", "Supply Chain", 4650000.0, 4984800.0, 7.2),
                    ("2026-11", "Commercial SG&A", 9950000.0, 9751000.0, -2.0),
                    ("2026-11", "IT & Data Ops", 1250000.0, 1212500.0, -3.0),
                    ("2026-11", "Medical & Regulatory", 1900000.0, 2033000.0, 7.0),
                ],
            )
            self.conn.executemany(
                "INSERT INTO logistics_otif VALUES (?, ?, ?, ?)",
                [
                    ("Moscow", 160, 94.5, 1.2),
                    ("Saint Petersburg", 75, 91.2, 3.8),
                    ("Yekaterinburg", 65, 88.4, 6.5),
                    ("Kazan", 60, 93.1, 2.1),
                ],
            )
            self.conn.executemany(
                "INSERT INTO incident_tickets VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    ("INC-401", "SAP_ERP", "P2", "OPEN", 30, 52, "HTTP 504 gateway timeout on order batch webhook"),
                    ("INC-402", "SFA_MOBILE", "P2", "OPEN", 60, 74, "HTTP 429 rate limit during tablet queue flush"),
                    ("INC-403", "CLICKHOUSE_ETL", "P3", "RESOLVED", 120, 28, "Partition merge lag resolved automatically"),
                ],
            )
            self.conn.commit()

    def execute_safe_query(self, raw_sql: str) -> dict[str, Any]:
        safe_sql = validate_readonly_sql(raw_sql)
        t0 = time.perf_counter()
        self.conn.set_authorizer(_readonly_sqlite_authorizer)
        try:
            cur = self.conn.execute(safe_sql)
            rows = [dict(r) for r in cur.fetchall()]
        except sqlite3.DatabaseError as ex:
            raise SqlSafetyViolation(f"SQLite sandbox rejected query execution: {ex}") from ex
        finally:
            self.conn.set_authorizer(None)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {"sql": safe_sql, "row_count": len(rows), "latency_ms": elapsed_ms, "rows": rows}

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM incident_tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
        return dict(row) if row else None

    def create_ticket(self, ticket_id: str, system_name: str, severity: str, summary: str) -> dict[str, Any]:
        self.conn.execute(
            """
            INSERT INTO incident_tickets (ticket_id, system_name, severity, status, sla_minutes, elapsed_minutes, summary)
            VALUES (?, ?, ?, 'OPEN', 30, 0, ?)
            ON CONFLICT(ticket_id) DO UPDATE SET summary=excluded.summary
            """,
            (ticket_id, system_name, severity, summary),
        )
        self.conn.commit()
        return self.get_ticket(ticket_id) or {"ticket_id": ticket_id, "status": "OPEN"}

    def close(self) -> None:
        self.conn.close()
