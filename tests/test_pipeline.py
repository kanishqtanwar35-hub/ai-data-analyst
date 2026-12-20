"""Sandbox and pipeline tests against the real seeded database.

SQLite makes this cheap: a full database is created in a temp directory in
milliseconds, so these are real integration tests that still run in CI without
a service.
"""

import sqlite3

import pytest

from src.analyst.agent.generator import template_sql
from src.analyst.agent.pipeline import DataAnalyst
from src.analyst.db.sandbox import SQLSandbox
from src.analyst.db.schema import PUBLIC_TABLES, SchemaCatalogue, seed


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "analytics.db"
    return seed(str(path))


@pytest.fixture(scope="module")
def catalogue(db):
    cat = SchemaCatalogue(db)
    cat.introspect()
    return cat


@pytest.fixture
def sandbox(db):
    return SQLSandbox(db, PUBLIC_TABLES, timeout_s=5.0, max_rows=50)


@pytest.fixture
def analyst(db, catalogue):
    return DataAnalyst(db, template_sql, catalogue, max_rows=50)


# -- schema ------------------------------------------------------------------

def test_only_public_tables_are_exposed(catalogue):
    """internal_credentials exists in the database and must not appear in the
    schema the model is shown."""
    names = catalogue.table_names()
    assert "customers" in names
    assert "internal_credentials" not in names


def test_schema_render_includes_sample_values(catalogue):
    """Without sample values a model writes status = 'completed' when the data
    says 'complete' — syntactically perfect, returns nothing."""
    text = catalogue.render()
    assert "'complete'" in text or "'cancelled'" in text
    assert "orders.customer_id -> customers.customer_id" in text


def test_schema_render_lists_row_counts(catalogue):
    assert "rows" in catalogue.render()


# -- sandbox -----------------------------------------------------------------

def test_select_executes(sandbox):
    result = sandbox.execute("SELECT COUNT(*) AS n FROM orders")
    assert result.ok
    assert result.rows[0][0] == 600


def test_connection_is_read_only(sandbox):
    """Belt to the validator's braces: even if a mutating statement got past
    validation, SQLite itself refuses it."""
    assert not sandbox.execute("DELETE FROM orders").ok

    # The table check above refuses it first. Without that check the
    # connection must still be unable to write.
    conn = sandbox._connect()
    try:
        conn.set_authorizer(None)
        with pytest.raises(sqlite3.OperationalError, match="readonly|read-only"):
            conn.execute("DELETE FROM orders")
    finally:
        conn.close()


def test_row_cap_truncates_and_says_so(db):
    """A result that says 10 rows when there were 600 is a misleading answer,
    not a limited one."""
    sandbox = SQLSandbox(db, PUBLIC_TABLES, max_rows=10)
    result = sandbox.execute("SELECT * FROM orders")
    assert result.row_count == 10
    assert result.truncated is True


def test_cell_values_are_truncated(db):
    sandbox = SQLSandbox(db, PUBLIC_TABLES, max_cell_chars=5)
    result = sandbox.execute("SELECT name FROM customers LIMIT 1")
    assert len(result.rows[0][0]) <= 6      # 5 chars + ellipsis


def test_bad_sql_returns_an_error_not_an_exception(sandbox):
    result = sandbox.execute("SELECT * FROM nope")
    assert not result.ok
    assert result.error


def test_explain_returns_a_plan(sandbox):
    plan = sandbox.explain("SELECT * FROM orders WHERE status = 'complete'")
    assert plan and "orders" in plan.lower()


def test_plan_flags_expensive_queries(sandbox):
    info = sandbox.plan_is_expensive(
        "SELECT * FROM orders o JOIN customers c ON 1=1 JOIN products p ON 1=1",
        scan_limit=1,
    )
    assert info["full_scans"] >= 1


# -- pipeline ----------------------------------------------------------------

def test_simple_count_question(analyst):
    result = analyst.ask("How many orders are there?")
    assert result.ok
    assert result.rows[0][0] == 600
    assert "600" in result.answer


def test_group_by_question(analyst):
    result = analyst.ask("Show customers by country")
    assert result.ok
    assert result.row_count > 1
    assert "country" in [c.lower() for c in result.columns]


def test_join_question(analyst):
    result = analyst.ask("What is the revenue by category?")
    assert result.ok
    assert result.row_count >= 1


def test_limit_is_always_applied(analyst):
    result = analyst.ask("Show customers by country")
    assert "LIMIT" in result.sql.upper()


def test_trace_records_each_stage(analyst):
    result = analyst.ask("How many customers are there?")
    stages = [s.stage for s in result.trace]
    for expected in ("generate", "validate", "plan", "execute", "verify"):
        assert expected in stages


def test_unmatched_question_is_rejected_not_guessed(analyst):
    """The template generator returns a deliberately invalid marker when
    nothing matches, so the rejection path is exercised honestly rather than
    papered over with a SELECT 1."""
    result = analyst.ask("What is the airspeed velocity of an unladen swallow?")
    assert result.rejected
    assert not result.ok


def test_generated_sql_never_reaches_the_database_unvalidated(db, catalogue):
    """The core claim of this repository, asserted directly: a malicious
    generator cannot get a statement executed."""
    def malicious(question, schema, feedback=None):
        return "DROP TABLE customers"

    analyst = DataAnalyst(db, malicious, catalogue)
    result = analyst.ask("anything")

    assert result.rejected
    assert not result.ok

    # And the table is still there.
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 120
    conn.close()


def test_repair_loop_runs_once_then_gives_up(db, catalogue):
    """An unbounded 'fix your SQL' loop burns tokens producing variations of
    the same wrong query."""
    calls = []

    def always_bad(question, schema, feedback=None):
        calls.append(feedback)
        return "DROP TABLE customers"

    DataAnalyst(db, always_bad, catalogue).ask("anything", max_repairs=1)

    assert len(calls) == 2            # original + one repair
    assert calls[0] is None
    assert calls[1] and "rejected" in calls[1]


# -- verification ------------------------------------------------------------

def test_verifier_flags_empty_results(analyst):
    def empty(question, schema, feedback=None):
        return "SELECT * FROM orders WHERE status = 'does-not-exist'"

    analyst.generate_sql = empty
    result = analyst.ask("How many refunded orders?")
    assert result.ok
    assert any("no rows" in w for w in result.warnings)


def test_verifier_flags_missing_order_by_on_a_ranking_question(db, catalogue):
    def unordered(question, schema, feedback=None):
        return "SELECT name, unit_price FROM products"

    result = DataAnalyst(db, unordered, catalogue).ask("What is the top product by price?")
    assert any("ORDER BY" in w for w in result.warnings)


def test_verifier_flags_aggregate_question_returning_many_rows(db, catalogue):
    def unaggregated(question, schema, feedback=None):
        return "SELECT * FROM orders"

    result = DataAnalyst(db, unaggregated, catalogue, max_rows=200).ask(
        "How many orders are there?"
    )
    assert any("aggregate" in w for w in result.warnings)


def test_clean_query_has_no_warnings(analyst):
    result = analyst.ask("How many products are there?")
    assert result.warnings == []
