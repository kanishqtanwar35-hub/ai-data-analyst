"""SQL validation — the actual product.

The design principle this whole repository is built around:

    **The model proposes SQL. It never executes it. A validator does.**

That distinction matters because an LLM writing SQL against your database is,
architecturally, an SQL injection vector with a friendly interface. The usual
mitigations for injection — parameterised queries, escaping — do not apply,
because the *entire statement* is attacker-influenceable, not just a value
inside it.

So the defence has to be different: a positive-security model. Rather than
blocking known-bad patterns (which is a losing game — `DR/**/OP`, `Dr` + `oP`,
unicode homoglyphs, nested comments), this parses the statement and requires it
to be shaped like the one thing we allow: a single, read-only, bounded SELECT.

Every rule below is enforced on the *parsed* statement, never on a regex over
the raw string. Blocklists are the failure mode; allowlists are the control.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.scope import Scope, traverse_scope

from src.analyst.logger import logger

# The only statement type that may reach the database.
ALLOWED_STATEMENT = exp.Select

# Expressions that mutate, define, or escape. Presence of any is fatal.
FORBIDDEN_NODES = (
    exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Create, exp.Alter,
    exp.TruncateTable, exp.Grant, exp.Merge,
)

# Functions that touch the filesystem, the network, or the server process.
# Names differ by dialect; the union is checked because the model does not
# necessarily know which dialect it is writing for.
FORBIDDEN_FUNCTIONS: Set[str] = {
    # postgres
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_sleep",
    "pg_terminate_backend", "pg_cancel_backend", "lo_import", "lo_export",
    "dblink", "dblink_connect", "query_to_xml", "pg_stat_file",
    # mysql
    "load_file", "sys_exec", "sys_eval", "benchmark", "sleep",
    # sqlite
    "readfile", "writefile", "load_extension", "edit",
    # mssql
    "xp_cmdshell", "openrowset", "opendatasource",
}

# System catalogues leak schema, users, and sometimes credentials.
FORBIDDEN_SCHEMAS: Set[str] = {
    "pg_catalog", "information_schema", "pg_toast", "mysql",
    "performance_schema", "sys", "sqlite_master", "sqlite_temp_master",
}


@dataclass
class ValidationResult:
    ok: bool
    sql: str = ""
    reasons: List[str] = field(default_factory=list)
    tables: List[str] = field(default_factory=list)
    has_limit: bool = False

    def __bool__(self) -> bool:
        return self.ok


class SQLValidator:
    def __init__(self, allowed_tables: Set[str], dialect: str = "sqlite",
                 max_limit: int = 1000, max_joins: int = 6,
                 allow_subqueries: bool = True):
        # Lowercased once so comparisons are unambiguous later.
        self.allowed_tables = {t.lower() for t in allowed_tables}
        self.dialect = dialect
        self.max_limit = max_limit
        self.max_joins = max_joins
        self.allow_subqueries = allow_subqueries

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _strip_fences(sql: str) -> str:
        """Models wrap SQL in markdown despite being told not to."""
        sql = sql.strip()
        if sql.startswith("```"):
            sql = sql.split("\n", 1)[-1] if "\n" in sql else sql
            sql = sql.rsplit("```", 1)[0]
            if sql.lower().startswith("sql"):
                sql = sql[3:]
        return sql.strip().rstrip(";").strip()

    def _statements(self, sql: str):
        return [s for s in sqlglot.parse(sql, read=self.dialect) if s is not None]

    def _real_tables(self, tree: exp.Expression) -> List[exp.Table]:
        """Every table reference that is not the name of a CTE *at that spot*.

        A CTE name only means the CTE inside the query that declares it. In

            SELECT * FROM secrets, (WITH secrets AS (SELECT 1) SELECT * FROM secrets) x

        the first `secrets` is the real table and the last one is the CTE.
        Collecting all CTE names into one set treats both as harmless and lets
        the real table through. So each reference is resolved in its own scope,
        and anything not proven to be a CTE counts as a real table.
        """
        tree = normalize_identifiers(tree.copy(), dialect=self.dialect)
        ctes = set()
        for scope in traverse_scope(tree):
            for table in scope.tables:
                source = scope.sources.get(table.alias_or_name)
                # `main.secrets` is always the real table, whatever the CTE is called.
                if isinstance(source, Scope) and not table.db:
                    ctes.add(id(table))
        return [t for t in tree.find_all(exp.Table) if id(t) not in ctes]

    # -- the check -----------------------------------------------------------

    def validate(self, raw_sql: str) -> ValidationResult:
        reasons: List[str] = []
        sql = self._strip_fences(raw_sql or "")

        if not sql:
            return ValidationResult(False, reasons=["empty statement"])

        # 1. Must parse. An unparseable statement is not something to guess at.
        try:
            statements = self._statements(sql)
        except Exception as e:
            return ValidationResult(False, sql=sql, reasons=[f"does not parse: {e}"])

        if not statements:
            return ValidationResult(False, sql=sql, reasons=["no statement found"])

        # 2. Exactly one statement. `SELECT 1; DROP TABLE users` is the oldest
        #    trick there is, and stacked queries are never legitimate here.
        if len(statements) > 1:
            return ValidationResult(
                False, sql=sql,
                reasons=[f"{len(statements)} statements found; only one is allowed"],
            )

        tree = statements[0]

        # 3. Must be a SELECT. Checked on the parsed root, not by looking for
        #    the word "select" — `WITH x AS (...) DELETE ...` starts with WITH.
        root = tree
        if isinstance(root, exp.With) or root.args.get("with"):
            # A CTE is fine; what matters is what it feeds.
            inner = root.this if isinstance(root, exp.With) else root
            root = inner
        if not isinstance(root, ALLOWED_STATEMENT):
            return ValidationResult(
                False, sql=sql,
                reasons=[f"only SELECT is permitted, got {type(root).__name__.upper()}"],
            )

        # 4. No mutating node anywhere in the tree, including inside CTEs and
        #    subqueries.
        for node_type in FORBIDDEN_NODES:
            if list(tree.find_all(node_type)):
                reasons.append(f"contains {node_type.__name__.upper()}")

        # 5. No dangerous functions.
        for func in tree.find_all(exp.Anonymous, exp.Func):
            name = (getattr(func, "name", "") or "").lower()
            if name in FORBIDDEN_FUNCTIONS:
                reasons.append(f"forbidden function {name}()")

        # 6. Table allowlist. Anything not in the published schema is refused,
        #    which also blocks system catalogues by construction.
        #
        #    CTE references are not real tables and are left out:
        #    `WITH spend AS (...) SELECT * FROM spend` is how analysts write
        #    anything non-trivial. Which references those are is decided per
        #    scope, see `_real_tables`.
        try:
            references = self._real_tables(tree)
        except Exception as e:
            return ValidationResult(False, sql=sql,
                                    reasons=[f"tables could not be resolved: {e}"])

        tables: List[str] = []
        for table in references:
            name = table.name
            schema = table.db.lower()
            if not name:
                # `pragma_table_info('secrets')` lists the columns of any table.
                reasons.append("functions cannot be used as tables")
                continue
            tables.append(name)
            if schema and schema in FORBIDDEN_SCHEMAS:
                reasons.append(f"system schema {schema} is not readable")
            elif schema or table.catalog:
                # The allowlist holds plain names. `private.customers` is not
                # the `customers` that was published.
                reasons.append(f"table {name!r} must be written without a schema prefix")
            if name.lower() in FORBIDDEN_SCHEMAS:
                reasons.append(f"system table {name} is not readable")
            elif name not in self.allowed_tables:
                reasons.append(f"unknown table {name!r}")

        if not tables:
            reasons.append("no table referenced")

        # 7. Join count. Not security — a runaway cartesian product is a
        #    resource-exhaustion problem, and the query planner will happily
        #    accept one.
        joins = len(list(tree.find_all(exp.Join)))
        if joins > self.max_joins:
            reasons.append(f"{joins} joins exceeds the limit of {self.max_joins}")

        if not self.allow_subqueries and list(tree.find_all(exp.Subquery)):
            reasons.append("subqueries are disabled")

        # 8. LIMIT. Not fatal — it is added rather than rejected, because a
        #    missing LIMIT is a model omission, not an attack.
        has_limit = tree.args.get("limit") is not None

        if reasons:
            logger.warning("rejected SQL: %s", "; ".join(reasons))
            return ValidationResult(False, sql=sql, reasons=reasons,
                                    tables=sorted(set(tables)), has_limit=has_limit)

        return ValidationResult(True, sql=sql, tables=sorted(set(tables)),
                                has_limit=has_limit)

    def enforce_limit(self, sql: str, limit: Optional[int] = None) -> str:
        """Add or tighten a LIMIT.

        Applied after validation so every query is bounded regardless of what
        the model wrote. A user asking for "all orders" should get a page, not
        an OOM.
        """
        limit = min(limit or self.max_limit, self.max_limit)
        try:
            tree = sqlglot.parse_one(sql, read=self.dialect)
        except Exception:
            return sql

        # Only the outermost LIMIT bounds the result. One inside a subquery
        # says nothing about how many rows come back.
        existing = tree.args.get("limit")
        if existing is not None:
            try:
                current = int(existing.expression.name)
                if current <= limit:
                    return sql
            except (AttributeError, ValueError):
                pass

        return tree.limit(limit).sql(dialect=self.dialect)


# A last-resort scan for the handful of things that should never appear even in
# a string literal. Deliberately NOT the primary control — this is here to catch
# a validator bug, not to be the validator.
SUSPICIOUS = re.compile(
    r"\b(xp_cmdshell|load_extension|pg_read_file|into\s+outfile|into\s+dumpfile)\b",
    re.IGNORECASE,
)


def belt_and_braces(sql: str) -> Optional[str]:
    match = SUSPICIOUS.search(sql or "")
    return match.group(0) if match else None
