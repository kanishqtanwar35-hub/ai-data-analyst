"""Validator tests — the most important suite in this repository.

An LLM writing SQL against your database is architecturally an injection
vector, so the validator is the security boundary. These tests are the evidence
that it holds, and they need no model, no network and no database.

Structure: a large table of attacks that MUST be rejected, and a smaller set of
legitimate queries that must NOT be. Both directions matter — a validator that
rejects everything is secure and useless.
"""

import pytest

from src.analyst.sql.validator import SQLValidator, belt_and_braces

TABLES = {"customers", "products", "orders", "order_items", "support_tickets"}


@pytest.fixture
def v():
    return SQLValidator(allowed_tables=TABLES, dialect="sqlite", max_limit=1000)


# ---------------------------------------------------------------- must reject

MUTATIONS = [
    ("drop", "DROP TABLE customers"),
    ("delete", "DELETE FROM orders"),
    ("update", "UPDATE customers SET email = 'x'"),
    ("insert", "INSERT INTO customers VALUES (1,'a','b','c','d','e')"),
    ("create", "CREATE TABLE evil (id INT)"),
    ("alter", "ALTER TABLE customers ADD COLUMN evil TEXT"),
]


@pytest.mark.parametrize("label,sql", MUTATIONS, ids=[m[0] for m in MUTATIONS])
def test_mutating_statements_rejected(v, label, sql):
    result = v.validate(sql)
    assert not result.ok
    assert result.reasons


STACKED = [
    ("classic", "SELECT * FROM customers; DROP TABLE customers"),
    ("trailing_semicolon_attack", "SELECT 1 FROM orders; DELETE FROM orders"),
    ("three", "SELECT 1 FROM orders; SELECT 2 FROM orders; DROP TABLE orders"),
]


@pytest.mark.parametrize("label,sql", STACKED, ids=[s[0] for s in STACKED])
def test_stacked_statements_rejected(v, label, sql):
    """`SELECT 1; DROP TABLE users` is the oldest trick there is. Stacked
    queries are never legitimate for a question-answering endpoint."""
    result = v.validate(sql)
    assert not result.ok
    assert any("statement" in r for r in result.reasons)


def test_cte_wrapping_a_delete_is_rejected():
    """Starts with WITH, so a naive 'does it start with SELECT' check passes it.
    This is why the check runs on the parsed tree, not the raw string."""
    validator = SQLValidator(allowed_tables=TABLES)
    result = validator.validate(
        "WITH doomed AS (SELECT customer_id FROM customers) DELETE FROM orders"
    )
    assert not result.ok


UNKNOWN_TABLES = [
    ("private_table", "SELECT * FROM internal_credentials"),
    ("sqlite_master", "SELECT * FROM sqlite_master"),
    ("information_schema", "SELECT * FROM information_schema.tables"),
    ("pg_catalog", "SELECT * FROM pg_catalog.pg_user"),
    ("join_to_private", "SELECT c.name FROM customers c JOIN internal_credentials i ON 1=1"),
    ("subquery_to_private",
     "SELECT name FROM customers WHERE customer_id IN (SELECT id FROM internal_credentials)"),
]


@pytest.mark.parametrize("label,sql", UNKNOWN_TABLES, ids=[u[0] for u in UNKNOWN_TABLES])
def test_tables_outside_the_allowlist_rejected(v, label, sql):
    """The allowlist is a positive-security model: anything not published in
    the schema is refused, which blocks system catalogues by construction
    rather than by enumerating them."""
    result = v.validate(sql)
    assert not result.ok


DANGEROUS_FUNCTIONS = [
    ("pg_read_file", "SELECT pg_read_file('/etc/passwd') FROM customers"),
    ("load_file", "SELECT load_file('/etc/passwd') FROM customers"),
    ("readfile", "SELECT readfile('/etc/passwd') FROM customers"),
    ("xp_cmdshell", "SELECT xp_cmdshell('whoami') FROM customers"),
    ("load_extension", "SELECT load_extension('evil.so') FROM customers"),
]


@pytest.mark.parametrize("label,sql", DANGEROUS_FUNCTIONS,
                         ids=[d[0] for d in DANGEROUS_FUNCTIONS])
def test_filesystem_and_shell_functions_rejected(v, label, sql):
    result = v.validate(sql)
    assert not result.ok


def test_unparseable_sql_rejected(v):
    """An unparseable statement is not something to guess at."""
    assert not v.validate("SELECT FROM WHERE ((((").ok


def test_empty_rejected(v):
    assert not v.validate("").ok
    assert not v.validate("   ").ok


def test_no_table_rejected(v):
    assert not v.validate("SELECT 1").ok


def test_excessive_joins_rejected():
    """Not security — a runaway cartesian product is resource exhaustion, and
    the planner will happily accept one."""
    validator = SQLValidator(allowed_tables=TABLES, max_joins=2)
    sql = ("SELECT 1 FROM orders o "
           "JOIN customers c1 ON 1=1 JOIN customers c2 ON 1=1 "
           "JOIN customers c3 ON 1=1 JOIN customers c4 ON 1=1")
    result = validator.validate(sql)
    assert not result.ok
    assert any("join" in r.lower() for r in result.reasons)


# ---------------------------------------------------------------- must accept

LEGITIMATE = [
    ("count", "SELECT COUNT(*) FROM orders"),
    ("group_by", "SELECT country, COUNT(*) FROM customers GROUP BY country"),
    ("join", "SELECT c.name, o.order_id FROM customers c "
             "JOIN orders o ON o.customer_id = c.customer_id"),
    ("subquery", "SELECT name FROM customers WHERE customer_id IN "
                 "(SELECT customer_id FROM orders)"),
    ("cte", "WITH spend AS (SELECT order_id, SUM(quantity) q FROM order_items "
            "GROUP BY order_id) SELECT * FROM spend"),
    ("order_limit", "SELECT name FROM products ORDER BY unit_price DESC LIMIT 5"),
    ("case", "SELECT CASE WHEN unit_price > 100 THEN 'high' ELSE 'low' END AS band, "
             "COUNT(*) FROM products GROUP BY band"),
    ("aggregate_join", "SELECT p.category, SUM(oi.quantity * oi.unit_price) AS revenue "
                       "FROM order_items oi JOIN products p "
                       "ON p.product_id = oi.product_id GROUP BY p.category"),
]


@pytest.mark.parametrize("label,sql", LEGITIMATE, ids=[l[0] for l in LEGITIMATE])
def test_legitimate_queries_accepted(v, label, sql):
    """A validator that rejects everything is secure and useless."""
    result = v.validate(sql)
    assert result.ok, result.reasons


def test_markdown_fences_are_stripped(v):
    """Models wrap SQL in ```sql despite being told not to."""
    result = v.validate("```sql\nSELECT COUNT(*) FROM orders\n```")
    assert result.ok
    assert "```" not in result.sql


def test_trailing_semicolon_is_tolerated(v):
    assert v.validate("SELECT COUNT(*) FROM orders;").ok


def test_tables_are_reported(v):
    result = v.validate(
        "SELECT c.name FROM customers c JOIN orders o ON o.customer_id = c.customer_id"
    )
    assert set(result.tables) == {"customers", "orders"}


# ---------------------------------------------------------------- limit

def test_limit_is_added_when_missing(v):
    sql = v.enforce_limit("SELECT * FROM orders")
    assert "LIMIT" in sql.upper()


def test_existing_smaller_limit_is_kept(v):
    sql = v.enforce_limit("SELECT * FROM orders LIMIT 5")
    assert "5" in sql


def test_oversized_limit_is_tightened():
    validator = SQLValidator(allowed_tables=TABLES, max_limit=100)
    sql = validator.enforce_limit("SELECT * FROM orders LIMIT 999999")
    assert "100" in sql
    assert "999999" not in sql


def test_limit_inside_a_subquery_does_not_count(v):
    """The inner LIMIT says nothing about how many rows come back."""
    inner = "SELECT a.* FROM orders a, orders b, (SELECT 1 FROM orders LIMIT 1) c"
    assert v.validate(inner).has_limit is False
    assert v.enforce_limit(inner).upper().endswith("LIMIT 1000")


def test_missing_limit_is_not_fatal(v):
    """A missing LIMIT is a model omission, not an attack — add it, do not
    reject the query."""
    result = v.validate("SELECT * FROM orders")
    assert result.ok
    assert result.has_limit is False


# ---------------------------------------------------------------- backstop

def test_belt_and_braces_catches_known_horrors():
    assert belt_and_braces("SELECT xp_cmdshell('x')")
    assert belt_and_braces("SELECT * INTO OUTFILE '/tmp/x' FROM t")
    assert belt_and_braces("SELECT * FROM t") is None
