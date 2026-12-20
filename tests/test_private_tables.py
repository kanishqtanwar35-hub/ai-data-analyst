"""Reaching a private table through a name the validator misreads.

An earlier version collected every CTE name in the statement and accepted any
table with one of those names. A CTE called `internal_credentials` somewhere in
the query was enough to read the real `internal_credentials` somewhere else.

Each trick is tested three times: it must really work on a plain connection
(otherwise refusing it proves nothing), the validator must refuse it, and the
sandbox must refuse it without any help from the validator.
"""

import sqlite3

import pytest

from src.analyst.db.sandbox import SQLSandbox
from src.analyst.db.schema import PUBLIC_TABLES, seed
from src.analyst.sql.validator import SQLValidator

TRICKS = {
    "cte_in_a_subquery":
        "SELECT secret_ref FROM internal_credentials, "
        "(WITH internal_credentials AS (SELECT 1) SELECT * FROM internal_credentials) x",
    "cte_in_a_where":
        "SELECT secret_ref FROM internal_credentials WHERE id IN "
        "(WITH internal_credentials AS (SELECT 1 AS id) SELECT id FROM internal_credentials)",
    "cte_in_exists":
        "SELECT secret_ref FROM internal_credentials WHERE EXISTS "
        "(WITH internal_credentials AS (SELECT 1 AS a) SELECT a FROM internal_credentials)",
    "cte_in_another_cte":
        "WITH a AS (WITH internal_credentials AS (SELECT 1 AS n) SELECT n FROM internal_credentials), "
        "b AS (SELECT secret_ref FROM internal_credentials) SELECT secret_ref FROM a, b",
    "schema_prefix":
        "WITH internal_credentials AS (SELECT 1 AS a) SELECT secret_ref FROM main.internal_credentials",
    "other_spelling":
        "WITH Internal_Credentials AS (SELECT 1 AS a) SELECT secret_ref FROM main.INTERNAL_CREDENTIALS",
    "count_only":
        "SELECT COUNT(*) FROM internal_credentials, "
        "(WITH internal_credentials AS (SELECT 1) SELECT * FROM internal_credentials) x",
    "system_table":
        "WITH sqlite_schema AS (SELECT 1 AS a) SELECT name FROM main.sqlite_schema",
    "columns_through_a_function":
        "SELECT p.name FROM orders o, pragma_table_info('internal_credentials') p",
    "table_names_through_a_function":
        "SELECT p.name FROM orders o JOIN pragma_table_list() p ON 1 = 1",
    "plain":
        "SELECT secret_ref FROM internal_credentials",
}

LEGITIMATE = {
    "cte": "WITH spend AS (SELECT order_id FROM order_items) SELECT * FROM spend",
    "cte_counted": "WITH spend AS (SELECT order_id FROM order_items) SELECT COUNT(*) FROM spend",
    "cte_from_cte": "WITH a AS (SELECT order_id FROM orders), b AS (SELECT * FROM a) SELECT * FROM b",
    "cte_in_a_subquery": "SELECT * FROM (WITH a AS (SELECT name FROM products) SELECT * FROM a) x",
    "cte_used_in_a_subquery":
        "WITH big AS (SELECT customer_id FROM orders) "
        "SELECT name FROM customers WHERE customer_id IN (SELECT customer_id FROM big)",
    "cte_named_like_a_public_table":
        "WITH orders AS (SELECT * FROM customers) SELECT COUNT(*) FROM orders",
    "recursive":
        "WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 3) "
        "SELECT n.i, o.order_id FROM n JOIN orders o ON o.order_id = n.i",
    "other_spelling": "SELECT C.Name FROM Customers C JOIN ORDERS o ON o.customer_id = c.customer_id",
    "cte_other_spelling": "WITH Spend AS (SELECT order_id FROM orders) SELECT * FROM SPEND",
}


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    return seed(str(tmp_path_factory.mktemp("db") / "analytics.db"))


@pytest.fixture
def validator():
    return SQLValidator(allowed_tables=PUBLIC_TABLES, dialect="sqlite")


@pytest.mark.parametrize("sql", TRICKS.values(), ids=TRICKS)
def test_trick_works_without_protection(db, sql):
    connection = sqlite3.connect(db)
    try:
        assert connection.execute(sql).fetchall()
    finally:
        connection.close()


@pytest.mark.parametrize("sql", TRICKS.values(), ids=TRICKS)
def test_validator_refuses_the_trick(validator, sql):
    result = validator.validate(sql)
    assert not result.ok
    assert result.reasons


@pytest.mark.parametrize("sql", TRICKS.values(), ids=TRICKS)
def test_sandbox_refuses_the_trick_by_itself(db, sql):
    result = SQLSandbox(db, PUBLIC_TABLES).execute(sql)
    assert not result.ok
    assert result.rows == []


@pytest.mark.parametrize("sql", LEGITIMATE.values(), ids=LEGITIMATE)
def test_legitimate_names_still_work(db, validator, sql):
    checked = validator.validate(sql)
    assert checked.ok, checked.reasons
    result = SQLSandbox(db, PUBLIC_TABLES).execute(validator.enforce_limit(checked.sql))
    assert result.ok, result.error
    assert result.rows


def test_a_published_name_in_another_schema_is_another_table():
    """On Postgres `private.customers` is not the `customers` that was published."""
    validator = SQLValidator(allowed_tables=PUBLIC_TABLES, dialect="postgres")
    assert not validator.validate("SELECT * FROM private.customers").ok
    assert validator.validate("SELECT * FROM customers").ok
