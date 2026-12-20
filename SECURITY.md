# Security

An LLM writing SQL against your database is **an SQL injection vector with a
friendly interface**. That is the whole threat model, and everything here
follows from it.

Controls live in [`src/analyst/sql/validator.py`](src/analyst/sql/validator.py)
(the boundary), [`src/analyst/db/sandbox.py`](src/analyst/db/sandbox.py)
(resource limits), and [`src/analyst/security.py`](src/analyst/security.py)
(request handling). Most of the 107 tests exercise the validator.

---

## 1. Why the usual mitigations do not apply

Parameterised queries protect a **value** inside a statement you wrote:

```sql
SELECT * FROM users WHERE id = ?      -- the skeleton is trusted
```

Here the model writes the **entire statement**. There is no trusted skeleton to
parameterise, and escaping is meaningless for the same reason.

**Blocklists lose.** `DROP` can be written `DR/**/OP`, `dRoP`, with unicode
homoglyphs, or reached through a CTE. Any regex you write, someone writes
around.

**So the model is positive-security:** parse the statement, and require it to
be shaped like the one thing that is allowed — a single, read-only, bounded
SELECT over published tables. Anything else is refused by default rather than
matched against a list of known attacks.

## 2. What the validator enforces

Every check runs on the **parsed AST**, never on the raw string.

| # | Rule | The attack it stops |
|---|---|---|
| 1 | Must parse | An unparseable statement is not something to guess at |
| 2 | Exactly one statement | `SELECT 1; DROP TABLE users` — the oldest trick there is |
| 3 | SELECT only, checked on the **parsed root** | `WITH x AS (…) DELETE FROM orders` starts with `WITH`, so a "starts with SELECT" check waves it through |
| 4 | No mutating node **anywhere in the tree** | INSERT/UPDATE/DELETE/DROP hidden inside a CTE or subquery |
| 5 | Table allowlist, resolved per scope | `information_schema`, `pg_catalog`, `sqlite_master`, private tables — blocked *by construction*, not by enumeration. Schema prefixes and table functions are refused too |
| 6 | Function denylist | `pg_read_file`, `load_file`, `xp_cmdshell`, `load_extension`, `dblink` |
| 7 | Join ceiling | Runaway cartesian product — resource exhaustion, not injection |
| 8 | LIMIT injected | Unbounded result sets |

### The allowlist is the important one

Rule 5 does more work than 4, 6 and 8 combined. Because only tables published
in the schema may be referenced, every system catalogue, every private table
and every table added to the database next year is refused without anyone
updating a denylist. Enumerating dangerous tables is a maintenance treadmill;
enumerating safe ones is a fixed, reviewable list.

The demo database contains an `internal_credentials` table that is **never**
shown to the model, precisely so the allowlist can be demonstrated rather than
asserted. A query against it is refused.

### A false positive is a real bug too

The suite caught one: CTE aliases were treated as unknown tables, so
`WITH spend AS (…) SELECT * FROM spend` was rejected. That would have refused
most genuine analytical SQL, because CTEs are how analysts write anything
non-trivial.

### And the fix for it opened a hole

The first fix collected all CTE names in the statement and accepted any table
with one of those names. But a CTE name only means the CTE *inside the query
that declares it*:

```sql
SELECT secret_ref FROM internal_credentials,
  (WITH internal_credentials AS (SELECT 1) SELECT * FROM internal_credentials) x
```

The first `internal_credentials` is the real table. This passed the validator,
and nothing behind it checked table access, so the private rows came back. The
same table could be reached with a `main.` prefix, and
`pragma_table_info('internal_credentials')` listed its columns, because
functions used as tables have no name and were skipped.

Fixed in December 2026, in two independent places:

1. **Validator.** Every table reference is resolved in its own scope. Whatever
   is not proven to be a CTE counts as a real table and must be on the
   allowlist.
2. **Sandbox.** SQLite's authorizer refuses tables that were not published. It
   runs after SQLite has worked out what each name means, so it does not depend
   on the validator reading the SQL correctly.

[`tests/test_private_tables.py`](tests/test_private_tables.py) proves that each
trick works without protection, then tests both protections separately.

The lesson: "any single one of these failing should not be sufficient" was
written here before it was true for table access.

> A validator that rejects everything is secure and useless. Both halves of the
> suite — must-reject and must-accept — are load-bearing.

## 3. What the sandbox bounds

The validator decides whether a statement is *allowed*. The sandbox decides
what it may *consume*. Separate concerns, both necessary: a perfectly
legitimate `SELECT` over a cross join is not a security problem and will still
take the database down.

| Limit | Default | The subtlety |
|---|---|---|
| Read-only connection | always | Enforced by SQLite via `mode=ro`, not by convention. Belt to the validator's braces |
| Table access | published tables only | SQLite's authorizer. It sees the resolved table, not the name as written |
| Statement timeout | 5 s | Via a **progress handler**. `sqlite3.connect(timeout=)` only covers lock acquisition — a long-running SELECT would run to completion regardless |
| Row cap | 500 | Fetches `max_rows + 1` so truncation is **detectable**. A result claiming 500 rows when there were 90,000 is misleading, not limited |
| Cell truncation | 500 chars | One huge text column blows the response even inside the row cap |
| Plan cost check | advisory | Counts full scans before executing |

## 4. Request-level controls

| Control | Default | The subtlety |
|---|---|---|
| Body size | 1 MB | `Content-Length` is client-supplied and can lie. The **parsed** question length is the real check |
| Question length | 2,000 chars | Enforced after parsing, same reason |
| Rate limit | 60 / 60 s per client | `429` with `Retry-After` |
| API key | off unless `API_KEY` set | `hmac.compare_digest`, never `==` |
| Security headers | always | Middleware, so **error responses get them too** |

**Client identity.** `X-Forwarded-For` is just a header — anyone can send one.
Trust it unconditionally and an attacker presents a new value per request,
appears as a new client each time, and the rate limiter does nothing **while
still appearing to work, because it never fires**. Honoured only when
`TRUST_PROXY` is explicitly set. Tests pin both directions.

**Constant-time comparison.** `==` on strings short-circuits at the first
differing byte, leaking the secret one byte at a time through timing.
Realistically exploitable over the internet? Usually not. `compare_digest`
costs nothing.

## 5. Container and supply chain

Non-root (UID 1000), multi-stage build, writable directories pre-created and
chowned before the `USER` switch — miss that and the first runtime write fails
with `EACCES`, a failure that only ever appears in the container.

`gitleaks` scans **full history** in CI (a secret removed in the latest commit
is still in the repository), and `pip-audit` runs advisorially.

---

## Deliberately not done

- **No column-level access control.** The allowlist is per-table. Row- and
  column-level policies belong in the database, where they cannot be bypassed
  by a bug in this application.
- **No query result caching.** Caching by question text would serve one user's
  results to another the moment tenancy is added.
- **No audit log.** A real deployment logging *who asked what and which SQL
  ran* is not optional. This does not have one.
- **No tenancy.** Single schema, single trust domain. Do not add a `tenant`
  parameter without binding it to authenticated identity.
- **`EXPLAIN` cost checking is crude** — scan counting, because SQLite does not
  expose planner cost. On Postgres, threshold on real estimated cost instead.

## Checklist for your own text-to-SQL system

1. **Parse the statement. Never regex it.**
2. Allowlist tables; do not denylist system catalogues.
3. Check the statement type on the **parsed root**, not the leading keyword.
4. Reject stacked statements outright.
5. Use a genuinely read-only connection **that can only see the published tables**, as well as validation.
6. Set a statement timeout that covers execution, not just lock waits.
7. Inject a LIMIT rather than trusting the model to include one.
8. Test that legitimate queries are **accepted** — including CTEs.
9. Verify the result shape against the question before presenting it.
10. Write down what you did **not** protect against.
