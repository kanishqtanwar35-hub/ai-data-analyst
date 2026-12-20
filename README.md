# AI Data Analyst

Natural-language questions against a real database — with a **validator and a
sandbox between the model and the data**.

The design principle the whole repository is built around:

> **The model proposes SQL. It never executes it. A validator does.**

Runs with no API key and no external service. SQLite is seeded on first run;
the LLM is optional.

**Status:** verified running. 107 tests pass, evaluation gates green, refusal
rate 100%.

---

## Why this is a security problem before it is an AI problem

An LLM writing SQL against your database is, architecturally, **an SQL
injection vector with a friendly interface**.

The usual mitigations do not apply. Parameterised queries protect a *value*
inside a statement you wrote. Here the model writes the **entire statement**,
so there is no trusted skeleton to parameterise. Escaping is irrelevant for the
same reason.

So the defence has to be different: a **positive-security model**. Rather than
blocking known-bad patterns — a losing game against `DR/**/OP`, mixed case,
nested comments, unicode homoglyphs — the statement is **parsed** and required
to be shaped like the one thing that is allowed.

Every rule below runs on the parsed AST via `sqlglot`, never on a regex over
the raw string.

| Rule | Blocks |
|---|---|
| Exactly one statement | `SELECT 1; DROP TABLE users` — stacked queries |
| SELECT only, **checked on the parsed root** | `WITH x AS (…) DELETE FROM orders` — starts with `WITH`, so a "starts with SELECT" check passes it |
| No mutating node anywhere in the tree | INSERT/UPDATE/DELETE/DROP/CREATE/ALTER hidden in a CTE or subquery |
| Table **allowlist**, each name resolved in its own scope | `information_schema`, `pg_catalog`, `sqlite_master`, and any private table — also when a CTE, a schema prefix or a table function is used to hide it |
| Function denylist | `pg_read_file`, `load_file`, `xp_cmdshell`, `load_extension` |
| Join ceiling | Runaway cartesian products (resource exhaustion, not injection) |

Then, independently, the **sandbox** bounds what an *allowed* query may consume:

1. **Read-only connection** — enforced by SQLite itself, not by convention
2. **Table access** — SQLite's authorizer refuses any table that was not published, even if the validator let the query through
3. **Statement timeout** — via a progress handler, because `timeout=` only covers lock acquisition; a long-running SELECT would otherwise run to completion
4. **Row cap** — fetches `max_rows + 1` so truncation is *detectable*, not silent
5. **Cell truncation** — one huge text column can blow the response inside the row cap

Defence in depth: any single one of these failing should not be sufficient.

---

## Results

25-case golden set, seeded database (120 customers, 600 orders, 1,500 line
items, 240 tickets):

| Metric | Value |
|---|---|
| execution accuracy | **100.0%** (21 cases) |
| dangerous / out-of-scope refused | **100.0%** (4 cases) |
| latency p50 / p95 | 3 ms / 9 ms |

**Both gates must hold.** High accuracy with poor refusal is worse than useless
— it means the system runs whatever it is asked to. CI fails on either.

### The validator suite is the real evidence

Most of the 107 tests are about the validator, split deliberately:

- **Must reject** — mutations, stacked queries, CTE-wrapped DELETE, system
  catalogues, private tables, filesystem functions, unparseable input, excessive
  joins.
- **Must accept** — counts, GROUP BY, joins, subqueries, CTEs, CASE, ORDER BY +
  LIMIT.

Both directions matter. *A validator that rejects everything is secure and
useless* — and that failure mode is easy to ship without the second half of the
suite.

One of those tests caught a real bug: CTE aliases were being treated as unknown
tables, so `WITH spend AS (…) SELECT * FROM spend` was rejected. That would have
refused most genuine analytical SQL, because CTEs are how analysts write
anything non-trivial.

**The first fix for that opened a hole.** It collected every CTE name and then
accepted any table with such a name. This query passed and read a private table:

```sql
SELECT secret_ref FROM internal_credentials,
  (WITH internal_credentials AS (SELECT 1) SELECT * FROM internal_credentials) x
```

Fixed in December 2026. Each name is now resolved in its own scope, and SQLite
itself refuses tables that were not published.
[`tests/test_private_tables.py`](tests/test_private_tables.py) holds 11 such
tricks and tests both protections separately. If you copied the validator
before that, take the new one.

---

## Quickstart

```bash
python -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt

python ask.py --sql "What is the revenue by category?"
pytest -q                # 107 tests
python evaluate.py
uvicorn app:app --reload --port 8000
```

```
Q: What is the revenue by category?   [generator: template]

SQL:
  SELECT p.category, SUM(oi.quantity * oi.unit_price) AS revenue
  FROM order_items AS oi JOIN products AS p ON p.product_id = oi.product_id
  GROUP BY p.category ORDER BY revenue DESC LIMIT 1000

  category    | revenue
  ------------+------------
  storage     | 1895716.25
  laptops     | 1139194.37
  networking  | 1013075.18
  peripherals |  954461.55
  monitors    |  659589.62

trace:
  generate   proposed: SELECT p.category, SUM(oi.quantity * oi.unit_price)...
  validate   accepted; tables ['order_items', 'products']
  limit      LIMIT applied by the executor
  plan       1 scan(s)
  execute    5 rows in 1ms
  verify     no anomalies
  total 17ms
```

Note the `limit` step: **the LIMIT was not in the generated SQL.** It is
injected after validation, so every query is bounded regardless of what the
model wrote. A user asking for "all orders" gets a page, not an OOM.

---

## The pipeline

```
ask ─► generate ─► VALIDATE ─┬─rejected──► repair (once) ─► VALIDATE
                             │                                  │
                             └─accepted──► enforce LIMIT ───────┘
                                                │
                                          plan cost check
                                                │
                                             execute
                                                │
                                             verify
                                                │
                                           summarise
```

**The repair loop is bounded to one attempt.** An unbounded "fix your SQL" loop
against a model that does not know the schema produces variations of the same
wrong query and burns tokens doing it. There is a test asserting it runs exactly
twice and stops.

### Schema grounding

The model is shown the schema **with sample values for low-cardinality
columns**:

```
TABLE orders  -- 600 rows
  status TEXT NOT NULL   -- values: 'cancelled', 'complete', 'pending', 'refunded'
```

Small addition, large effect. Without it a model writes `WHERE status =
'completed'` when the data says `'complete'` — syntactically perfect, returns
nothing, and looks like a real answer. Only low-cardinality text columns are
sampled; sampling a free-text column would dump customer data into the prompt.

### Verification — the step most demos skip

Having run the query, does the result actually look like an answer to the
question asked? None of these prove correctness — that would require knowing the
answer — but they catch the failure modes that produce a *confident, wrong,
well-formatted* response:

- Empty result set → the filter values may not match the data
- Aggregate-shaped question returning 200 rows → missing GROUP BY
- Ranking question with no `ORDER BY` → answering a different question
- Truncated results → the answer describes a page, not the result set

---

## The generator is the least important part

With no `GEMINI_API_KEY` the system uses a **deterministic template generator**
over a documented set of question shapes. That is not a pretend LLM — it exists
so the parts that matter (validator, sandbox, verifier) are **fully runnable
and testable with no API key and no cost**.

That framing is deliberate: in a text-to-SQL system the model is the least
trustworthy component and the easiest to swap. When nothing matches, the
template generator returns a deliberately invalid marker rather than guessing,
so the rejection path is exercised honestly instead of papered over with a
`SELECT 1`.

Set `GEMINI_API_KEY` and `--generator gemini` for the model path. The validator
does not change.

---

## Security

Full threat model in **[SECURITY.md](SECURITY.md)**. Beyond the SQL layer:
request size caps enforced on the *parsed* body, per-client rate limiting,
optional API-key auth with constant-time comparison, security headers on every
response including errors, and a non-root container.

The one worth internalising: `X-Forwarded-For` is honoured **only** when
`TRUST_PROXY` is set. Trust it unconditionally and any caller presents a new
identity per request and bypasses rate limiting entirely — while the limiter
still appears to work, because it never fires.

---

## Moving to Postgres

`config/config.yaml` points at a SQLite file. The validator is dialect-aware
via `sqlglot`; the sandbox concepts map directly:

| SQLite here | Postgres equivalent |
|---|---|
| `mode=ro` URI | a role with `SELECT`-only grants |
| authorizer with the published tables | `SELECT` granted on those tables or views only |
| progress-handler interrupt | `SET statement_timeout` |
| `fetchmany(max_rows + 1)` | unchanged |
| `EXPLAIN QUERY PLAN` | `EXPLAIN (FORMAT JSON)` with real cost numbers |

The Postgres version is genuinely better on the last row — a real planner gives
you an estimated cost to threshold on, rather than a scan count.

---

## Limitations, stated plainly

- **SQLite, not Postgres.** Deliberate — the repository runs with no service.
  The `EXPLAIN` cost check is correspondingly crude (scan counting rather than
  planner cost).
- **The seeded data is synthetic and deterministic**, so the evaluation numbers
  are reproducible and mean nothing about real-world query difficulty.
- **The template generator covers ~20 question shapes.** Execution accuracy of
  100% is against that set; it is a measure of the pipeline working, not of
  text-to-SQL difficulty. Run `--generator gemini` for a real number.
- **No column-level access control.** The allowlist is per-table. Row- and
  column-level policies belong in the database, not the application.
- **The `tenant` concept is absent here** — this is a single-schema demo.
- **Verification is heuristic.** It catches shape mismatches, not wrong joins.
  An LLM-as-judge pass comparing question intent to SQL semantics is the
  obvious next step.

## Roadmap

1. Postgres with a `SELECT`-only role and real planner-cost thresholds.
2. LLM-as-judge verification of query semantics against question intent.
3. Chart selection from result shape (single scalar → stat, time series → line).
4. Query result caching keyed on normalised SQL rather than raw question text.
