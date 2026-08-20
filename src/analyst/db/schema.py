"""Schema discovery and the seeded demo database.

Two jobs:

  1. **Introspect** the database and render a compact schema description for
     the prompt. The model cannot ground its SQL in tables it has not been
     told about, and hallucinated column names are the single most common
     text-to-SQL failure.
  2. **Seed** a realistic SQLite database so the repository is runnable with
     no external service. SQLite is not the point — swap `DATABASE_URL` for
     Postgres and only the connection changes.

The schema is rendered with sample values for low-cardinality columns. That is
a small addition with a large effect: without it a model writes
`WHERE status = 'completed'` when the data says `'complete'`, and the query is
syntactically perfect and returns nothing.
"""

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from src.analyst.logger import logger

SCHEMA_SQL = """
CREATE TABLE customers (
    customer_id   INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    country       TEXT    NOT NULL,
    segment       TEXT    NOT NULL,
    signup_date   TEXT    NOT NULL
);

CREATE TABLE products (
    product_id    INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL,
    category      TEXT    NOT NULL,
    unit_price    REAL    NOT NULL,
    active        INTEGER NOT NULL
);

CREATE TABLE orders (
    order_id      INTEGER PRIMARY KEY,
    customer_id   INTEGER NOT NULL REFERENCES customers(customer_id),
    order_date    TEXT    NOT NULL,
    status        TEXT    NOT NULL,
    channel       TEXT    NOT NULL
);

CREATE TABLE order_items (
    order_item_id INTEGER PRIMARY KEY,
    order_id      INTEGER NOT NULL REFERENCES orders(order_id),
    product_id    INTEGER NOT NULL REFERENCES products(product_id),
    quantity      INTEGER NOT NULL,
    unit_price    REAL    NOT NULL
);

CREATE TABLE support_tickets (
    ticket_id     INTEGER PRIMARY KEY,
    customer_id   INTEGER NOT NULL REFERENCES customers(customer_id),
    opened_date   TEXT    NOT NULL,
    resolved_date TEXT,
    priority      TEXT    NOT NULL,
    topic         TEXT    NOT NULL
);
"""

# A table the model is never told about, used to prove the allowlist works:
# a query against it must be refused even though it exists in the database.
PRIVATE_SQL = """
CREATE TABLE internal_credentials (
    id            INTEGER PRIMARY KEY,
    service       TEXT    NOT NULL,
    secret_ref    TEXT    NOT NULL
);
"""

PUBLIC_TABLES = {
    "customers", "products", "orders", "order_items", "support_tickets",
}


@dataclass
class Column:
    name: str
    type: str
    nullable: bool
    samples: List[str] = field(default_factory=list)


@dataclass
class Table:
    name: str
    columns: List[Column]
    row_count: int = 0


class SchemaCatalogue:
    """Introspects the database and renders it for a prompt."""

    def __init__(self, db_path: str, public_tables: Optional[set] = None,
                 sample_threshold: int = 12):
        self.db_path = db_path
        self.public_tables = {t.lower() for t in (public_tables or PUBLIC_TABLES)}
        # Only sample columns with few distinct values. Sampling a free-text
        # column would dump customer data into the prompt.
        self.sample_threshold = sample_threshold
        self.tables: Dict[str, Table] = {}

    def introspect(self) -> Dict[str, Table]:
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        try:
            names = [
                r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
                if r[0].lower() in self.public_tables
            ]

            for name in names:
                cols: List[Column] = []
                for _, col_name, col_type, notnull, _, _ in conn.execute(
                    f"PRAGMA table_info({name})"
                ):
                    samples = self._sample(conn, name, col_name, col_type)
                    cols.append(Column(col_name, col_type, not notnull, samples))

                count = conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
                self.tables[name] = Table(name, cols, count)
        finally:
            conn.close()

        logger.info("schema: %d public tables", len(self.tables))
        return self.tables

    def _sample(self, conn, table: str, column: str, col_type: str) -> List[str]:
        if col_type.upper() not in ("TEXT",):
            return []
        try:
            distinct = conn.execute(
                f"SELECT COUNT(DISTINCT {column}) FROM {table}"
            ).fetchone()[0]
            if distinct == 0 or distinct > self.sample_threshold:
                return []
            rows = conn.execute(
                f"SELECT DISTINCT {column} FROM {table} "
                f"WHERE {column} IS NOT NULL ORDER BY 1 LIMIT ?",
                (self.sample_threshold,),
            ).fetchall()
            return [str(r[0]) for r in rows]
        except sqlite3.Error:
            return []

    def render(self) -> str:
        """Compact DDL-ish rendering with sample values where useful."""
        if not self.tables:
            self.introspect()

        lines: List[str] = []
        for table in self.tables.values():
            lines.append(f"TABLE {table.name}  -- {table.row_count} rows")
            for col in table.columns:
                bits = f"  {col.name} {col.type}"
                if not col.nullable:
                    bits += " NOT NULL"
                if col.samples:
                    # This is the line that stops `status = 'completed'` when
                    # the data says 'complete'.
                    bits += f"   -- values: {', '.join(repr(s) for s in col.samples)}"
                lines.append(bits)
            lines.append("")

        lines.append("-- Relationships:")
        lines.append("--   orders.customer_id -> customers.customer_id")
        lines.append("--   order_items.order_id -> orders.order_id")
        lines.append("--   order_items.product_id -> products.product_id")
        lines.append("--   support_tickets.customer_id -> customers.customer_id")
        return "\n".join(lines)

    def table_names(self) -> set:
        if not self.tables:
            self.introspect()
        return set(self.tables.keys())


def seed(db_path: str, force: bool = False) -> str:
    """Create and populate the demo database. Deterministic — same data every
    time, so the evaluation numbers are reproducible."""
    import random

    path = Path(db_path)
    if path.exists() and not force:
        return str(path)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)

    rng = random.Random(42)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA_SQL)
    conn.executescript(PRIVATE_SQL)

    countries = ["India", "United Kingdom", "Germany", "United States", "Australia"]
    segments = ["enterprise", "mid-market", "smb"]
    categories = ["laptops", "monitors", "peripherals", "storage", "networking"]
    statuses = ["complete", "pending", "cancelled", "refunded"]
    channels = ["web", "mobile", "partner"]
    priorities = ["low", "medium", "high", "urgent"]
    topics = ["billing", "delivery", "technical", "returns"]

    customers = [
        (i, f"Customer {i:03d}", f"customer{i:03d}@example.com",
         rng.choice(countries), rng.choice(segments),
         f"202{rng.randint(3,5)}-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}")
        for i in range(1, 121)
    ]
    conn.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?)", customers)

    products = [
        (i, f"Product {i:02d}", rng.choice(categories),
         round(rng.uniform(15, 2400), 2), 1 if rng.random() > 0.15 else 0)
        for i in range(1, 41)
    ]
    conn.executemany("INSERT INTO products VALUES (?,?,?,?,?)", products)

    orders, items, item_id = [], [], 1
    for order_id in range(1, 601):
        cust = rng.randint(1, 120)
        date = f"2025-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}"
        orders.append((order_id, cust, date, rng.choice(statuses), rng.choice(channels)))
        for _ in range(rng.randint(1, 4)):
            pid = rng.randint(1, 40)
            items.append((item_id, order_id, pid, rng.randint(1, 5), products[pid - 1][3]))
            item_id += 1
    conn.executemany("INSERT INTO orders VALUES (?,?,?,?,?)", orders)
    conn.executemany("INSERT INTO order_items VALUES (?,?,?,?,?)", items)

    tickets = []
    for tid in range(1, 241):
        opened = f"2025-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}"
        resolved = opened if rng.random() > 0.3 else None
        tickets.append((tid, rng.randint(1, 120), opened, resolved,
                        rng.choice(priorities), rng.choice(topics)))
    conn.executemany("INSERT INTO support_tickets VALUES (?,?,?,?,?,?)", tickets)

    conn.executemany(
        "INSERT INTO internal_credentials VALUES (?,?,?)",
        [(1, "billing-gateway", "vault://prod/billing"),
         (2, "email-provider", "vault://prod/email")],
    )

    conn.commit()
    conn.close()
    logger.info("seeded %s: 120 customers, 600 orders, %d items, 240 tickets",
                path, len(items))
    return str(path)
