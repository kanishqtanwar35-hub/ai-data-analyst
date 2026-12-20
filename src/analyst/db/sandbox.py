"""Sandboxed execution.

The validator decides whether a statement is *allowed*. This decides what it is
allowed to *consume*. They are separate concerns and both are necessary: a
perfectly legitimate `SELECT` over a cross join is not a security problem and
will still take the database down.

Five independent limits, each of which would be a real incident on its own:

  1. **Read-only connection.** Belt to the validator's braces. Even if a
     mutating statement got past validation, the connection cannot write.
  2. **Table access, checked by SQLite.** The database itself refuses to read a
     table that was not published, whatever the validator thought of the SQL.
  3. **Statement timeout.** A query that runs for an hour is an outage whether
     or not anyone meant it.
  4. **Row cap.** Fetching 40 million rows into a web process is an OOM.
  5. **Cell truncation.** One enormous text column can blow the response size
     even inside the row cap.

Defence in depth is the point: any single one of these failing should not be
sufficient.
"""

import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from src.analyst.logger import logger


@dataclass
class QueryResult:
    ok: bool
    columns: List[str] = field(default_factory=list)
    rows: List[List[Any]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    elapsed_ms: int = 0
    error: str = ""


class SQLSandbox:
    def __init__(self, db_path: str, allowed_tables: Set[str], timeout_s: float = 5.0,
                 max_rows: int = 500, max_cell_chars: int = 500):
        self.db_path = db_path
        self.allowed_tables = {t.lower() for t in allowed_tables}
        self.timeout_s = timeout_s
        self.max_rows = max_rows
        self.max_cell_chars = max_cell_chars

    def _connect(self) -> sqlite3.Connection:
        # `mode=ro` is enforced by SQLite itself, not by convention. Any write
        # raises sqlite3.OperationalError regardless of what the SQL says.
        conn = sqlite3.connect(
            f"file:{self.db_path}?mode=ro", uri=True, timeout=self.timeout_s,
        )
        # A statement that exceeds the deadline is interrupted by the progress
        # handler. Without this, `timeout` only covers lock acquisition — a
        # long-running SELECT would run to completion regardless.
        deadline = time.monotonic() + self.timeout_s

        def _interrupt() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn.set_progress_handler(_interrupt, 10_000)
        self._restrict_to_allowed_tables(conn)
        return conn

    def _restrict_to_allowed_tables(self, conn: sqlite3.Connection) -> None:
        """Let SQLite itself refuse every table that was not published.

        SQLite calls the authorizer while it compiles a statement, after it has
        worked out which table every name really means. So this does not depend
        on our own reading of the SQL being right.
        """
        existing = {row[0].lower() for row in
                    conn.execute("SELECT name FROM sqlite_master")}

        def _authorize(action, table, column, _database, _source) -> int:
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION,
                          sqlite3.SQLITE_RECURSIVE):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ:
                name = table.lower()
                if name in self.allowed_tables:
                    return sqlite3.SQLITE_OK
                # `SELECT COUNT(*) FROM x` reports x with an empty column, also
                # when x is a CTE. A name that exists nowhere is a CTE.
                if (not column and name not in existing
                        and not name.startswith(("sqlite_", "pragma_"))):
                    return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        conn.set_authorizer(_authorize)

    def _truncate(self, value: Any) -> Any:
        if isinstance(value, str) and len(value) > self.max_cell_chars:
            return value[: self.max_cell_chars] + "…"
        return value

    def execute(self, sql: str) -> QueryResult:
        start = time.perf_counter()
        conn = None

        try:
            conn = self._connect()
            cursor = conn.execute(sql)
            columns = [d[0] for d in (cursor.description or [])]

            # Fetch one more than the cap so truncation is detectable rather
            # than silent — a result that says 500 rows when there were 90,000
            # is a misleading answer, not a limited one.
            raw = cursor.fetchmany(self.max_rows + 1)
            truncated = len(raw) > self.max_rows
            rows = [[self._truncate(v) for v in row] for row in raw[: self.max_rows]]

            elapsed = int((time.perf_counter() - start) * 1000)
            logger.info(
                "query ok: %d rows%s in %dms",
                len(rows), " (truncated)" if truncated else "", elapsed,
            )
            return QueryResult(
                ok=True, columns=columns, rows=rows, row_count=len(rows),
                truncated=truncated, elapsed_ms=elapsed,
            )

        except sqlite3.OperationalError as e:
            elapsed = int((time.perf_counter() - start) * 1000)
            message = str(e)
            if "interrupted" in message.lower():
                message = f"query exceeded the {self.timeout_s}s timeout"
            logger.warning("query failed after %dms: %s", elapsed, message)
            return QueryResult(ok=False, error=message, elapsed_ms=elapsed)

        except Exception as e:
            elapsed = int((time.perf_counter() - start) * 1000)
            logger.warning("query failed: %s", e)
            return QueryResult(ok=False, error=str(e), elapsed_ms=elapsed)

        finally:
            if conn is not None:
                conn.close()

    def explain(self, sql: str) -> Optional[str]:
        """Query plan, for cost checking before execution.

        A plan containing SCAN over a large table where an index exists is the
        cheapest available signal that a query will be expensive — and it costs
        nothing to look.
        """
        try:
            conn = self._connect()
            try:
                rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}").fetchall()
                return "\n".join(str(r[-1]) for r in rows)
            finally:
                conn.close()
        except Exception as e:
            logger.debug("could not explain: %s", e)
            return None

    def plan_is_expensive(self, sql: str, scan_limit: int = 2) -> Dict:
        plan = self.explain(sql) or ""
        scans = plan.upper().count("SCAN")
        return {
            "plan": plan,
            "full_scans": scans,
            "expensive": scans > scan_limit,
        }
