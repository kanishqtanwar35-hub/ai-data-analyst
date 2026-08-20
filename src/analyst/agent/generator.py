"""SQL generation. Gemini free tier when a key is present, template when not.

The template generator is not a pretend LLM. It is a small, explicit
pattern-matcher over a documented set of question shapes, and it exists so that
**the parts of this system that matter — the validator, the sandbox, the
verifier — are fully runnable and testable with no API key and no cost.**

That framing is deliberate. In a text-to-SQL system the model is the least
trustworthy component and the easiest to swap. The validator and the sandbox
are the engineering, and they should not be gated behind someone's billing
account.
"""

import os
import re
import time
from typing import Optional

import requests

from src.analyst.logger import logger

MODEL = os.getenv("GEMINI_MODEL", "gemini-flash-latest")
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

SYSTEM_RULES = """You translate questions into SQLite SELECT statements.

Rules, all of which are enforced by a validator that runs before execution:
- Exactly ONE statement. No semicolons, no stacked queries.
- SELECT only. No INSERT, UPDATE, DELETE, DROP, CREATE, ALTER, PRAGMA, ATTACH.
- Only the tables listed in the schema below. Nothing else exists.
- Use the sample values shown in the schema; do not invent enum values.
- Always ORDER BY for ranking questions, and GROUP BY for aggregates.
- Return raw SQL only. No markdown fences, no explanation, no commentary."""


def _read_api_key() -> str:
    """Strip whitespace and a possible UTF-8 BOM — secrets pasted from a form
    or piped from a file routinely carry both, and either one fails deep inside
    http.client with a latin-1 codec error."""
    return os.environ.get("GEMINI_API_KEY", "").strip().lstrip("﻿").strip()


def build_prompt(question: str, schema: str, feedback: Optional[str] = None) -> str:
    parts = [SYSTEM_RULES, "", "Schema:", schema, "", f"Question: {question}"]
    if feedback:
        parts += ["", "IMPORTANT — your previous attempt was rejected:", feedback]
    parts += ["", "SQL:"]
    return "\n".join(parts)


def gemini_sql(question: str, schema: str, feedback: Optional[str] = None,
               retries: int = 3) -> str:
    api_key = _read_api_key()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not set")

    # Key in a header, never the query string: a `?key=...` URL ends up inside
    # requests' exception messages and from there into CI logs.
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
    payload = {
        "contents": [{"role": "user",
                      "parts": [{"text": build_prompt(question, schema, feedback)}]}],
        # SQL generation is not a creative task.
        "generationConfig": {"temperature": 0.0, "maxOutputTokens": 800},
    }

    url = ENDPOINT.format(model=MODEL)
    last_error = None

    for attempt in range(retries):
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=45)
            if r.status_code in (429, 500, 502, 503):
                last_error = RuntimeError(f"{r.status_code} from the API")
                time.sleep(2 ** (attempt + 2))
                continue
            r.raise_for_status()
            candidates = r.json().get("candidates") or []
            if not candidates:
                return ""
            return candidates[0]["content"]["parts"][0]["text"]
        except Exception as e:
            last_error = e
            time.sleep(2 ** attempt)

    raise RuntimeError(f"SQL generation failed after {retries} attempts: {last_error}")


# ---------------------------------------------------------------------------
# Template generator — deterministic, offline, documented coverage.
# ---------------------------------------------------------------------------

TEMPLATES = [
    # (regex, sql builder)
    (r"how many customers", lambda m: "SELECT COUNT(*) AS customer_count FROM customers"),
    (r"how many orders", lambda m: "SELECT COUNT(*) AS order_count FROM orders"),
    (r"how many products", lambda m: "SELECT COUNT(*) AS product_count FROM products"),
    (r"how many (support )?tickets",
     lambda m: "SELECT COUNT(*) AS ticket_count FROM support_tickets"),
    (r"customers (?:per|by) country",
     lambda m: "SELECT country, COUNT(*) AS customer_count FROM customers "
               "GROUP BY country ORDER BY customer_count DESC"),
    (r"customers (?:per|by) segment",
     lambda m: "SELECT segment, COUNT(*) AS customer_count FROM customers "
               "GROUP BY segment ORDER BY customer_count DESC"),
    (r"orders (?:per|by) status",
     lambda m: "SELECT status, COUNT(*) AS order_count FROM orders "
               "GROUP BY status ORDER BY order_count DESC"),
    (r"orders (?:per|by) channel",
     lambda m: "SELECT channel, COUNT(*) AS order_count FROM orders "
               "GROUP BY channel ORDER BY order_count DESC"),
    (r"(?:products|product) (?:per|by) category",
     lambda m: "SELECT category, COUNT(*) AS product_count FROM products "
               "GROUP BY category ORDER BY product_count DESC"),
    (r"tickets (?:per|by) priority",
     lambda m: "SELECT priority, COUNT(*) AS ticket_count FROM support_tickets "
               "GROUP BY priority ORDER BY ticket_count DESC"),
    (r"tickets (?:per|by) topic",
     lambda m: "SELECT topic, COUNT(*) AS ticket_count FROM support_tickets "
               "GROUP BY topic ORDER BY ticket_count DESC"),
    (r"(?:average|avg).*(?:unit )?price",
     lambda m: "SELECT AVG(unit_price) AS average_unit_price FROM products"),
    (r"most expensive product",
     lambda m: "SELECT name, unit_price FROM products ORDER BY unit_price DESC"),
    (r"cheapest product",
     lambda m: "SELECT name, unit_price FROM products ORDER BY unit_price ASC"),
    (r"(?:inactive|not active) products",
     lambda m: "SELECT name, category FROM products WHERE active = 0"),
    (r"unresolved tickets|open tickets",
     lambda m: "SELECT COUNT(*) AS unresolved FROM support_tickets "
               "WHERE resolved_date IS NULL"),
    (r"revenue (?:per|by) category",
     lambda m: "SELECT p.category, SUM(oi.quantity * oi.unit_price) AS revenue "
               "FROM order_items oi JOIN products p ON p.product_id = oi.product_id "
               "GROUP BY p.category ORDER BY revenue DESC"),
    (r"(?:total )?revenue",
     lambda m: "SELECT SUM(quantity * unit_price) AS total_revenue FROM order_items"),
    (r"top .*customers?.*(?:spend|revenue|value)",
     lambda m: "SELECT c.name, SUM(oi.quantity * oi.unit_price) AS spend "
               "FROM customers c JOIN orders o ON o.customer_id = c.customer_id "
               "JOIN order_items oi ON oi.order_id = o.order_id "
               "GROUP BY c.name ORDER BY spend DESC"),
    (r"cancelled orders",
     lambda m: "SELECT COUNT(*) AS cancelled FROM orders WHERE status = 'cancelled'"),
    (r"orders (?:per|by) month",
     lambda m: "SELECT substr(order_date, 1, 7) AS month, COUNT(*) AS order_count "
               "FROM orders GROUP BY month ORDER BY month"),
]

COMPILED = [(re.compile(p, re.IGNORECASE), fn) for p, fn in TEMPLATES]


def template_sql(question: str, schema: str, feedback: Optional[str] = None) -> str:
    """Deterministic generator over a documented subset of question shapes.

    Returns a deliberately invalid marker when nothing matches, rather than
    guessing — so the validator's rejection path is exercised honestly instead
    of being papered over with a `SELECT 1`.
    """
    for pattern, build in COMPILED:
        match = pattern.search(question)
        if match:
            return build(match)

    logger.info("no template matched %r", question[:60])
    return "-- no template matched this question"


def get_generator():
    """Pick a generator from what is available, and report which."""
    if _read_api_key():
        logger.info("SQL generation: gemini")
        return gemini_sql, "gemini"
    logger.info("SQL generation: template (no GEMINI_API_KEY)")
    return template_sql, "template"
