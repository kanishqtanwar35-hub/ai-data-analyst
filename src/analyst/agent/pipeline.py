"""The analyst pipeline: question → SQL → validate → execute → verify → answer.

    ask ─► generate ─► VALIDATE ─┬─rejected──► repair (once) ─► VALIDATE
                                 │                                  │
                                 └─accepted──► enforce LIMIT ────────┘
                                                    │
                                              plan cost check
                                                    │
                                                 execute
                                                    │
                                                 verify
                                                    │
                                              summarise

The repair loop is the agentic part, and it is deliberately bounded to one
attempt. An unbounded "fix your SQL" loop against a model that does not know
the schema will burn tokens producing variations of the same wrong query.

The verification step is the part most text-to-SQL demos omit: having run the
query, does the result actually look like an answer to the question that was
asked? An empty result set for "how many orders were there?" is a red flag, not
a fact.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.analyst.db.sandbox import QueryResult, SQLSandbox
from src.analyst.db.schema import SchemaCatalogue
from src.analyst.logger import logger
from src.analyst.sql.validator import SQLValidator, belt_and_braces


@dataclass
class Step:
    stage: str
    detail: str
    data: Dict = field(default_factory=dict)


@dataclass
class AnalystResult:
    question: str
    sql: Optional[str] = None
    answer: str = ""
    ok: bool = False
    rejected: bool = False
    columns: List[str] = field(default_factory=list)
    rows: List[List[Any]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    warnings: List[str] = field(default_factory=list)
    trace: List[Step] = field(default_factory=list)
    latency_ms: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> Dict:
        return {
            "question": self.question,
            "sql": self.sql,
            "answer": self.answer,
            "ok": self.ok,
            "rejected": self.rejected,
            "columns": self.columns,
            "rows": self.rows,
            "row_count": self.row_count,
            "truncated": self.truncated,
            "warnings": self.warnings,
            "trace": [{"stage": s.stage, "detail": s.detail, "data": s.data}
                      for s in self.trace],
            "latency_ms": self.latency_ms,
        }


def _ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


class DataAnalyst:
    def __init__(self, db_path: str, generate_sql, catalogue: SchemaCatalogue,
                 max_rows: int = 500, timeout_s: float = 5.0,
                 max_limit: int = 1000):
        self.catalogue = catalogue
        self.schema_text = catalogue.render()
        self.validator = SQLValidator(
            allowed_tables=catalogue.table_names(),
            dialect="sqlite",
            max_limit=max_limit,
        )
        self.sandbox = SQLSandbox(db_path, catalogue.table_names(),
                                  timeout_s=timeout_s, max_rows=max_rows)
        self.generate_sql = generate_sql

    # -- verification --------------------------------------------------------

    @staticmethod
    def verify(question: str, sql: str, result: QueryResult) -> List[str]:
        """Sanity checks between the question and the result.

        None of these prove correctness — that would require knowing the
        answer. They catch the failure modes that produce a confident, wrong,
        well-formatted response.
        """
        warnings: List[str] = []
        q = question.lower()

        if result.row_count == 0:
            warnings.append(
                "the query returned no rows — the filter values may not match "
                "the data (check the sample values in the schema)"
            )

        # An aggregate question that comes back with hundreds of rows usually
        # means a missing GROUP BY or a missing aggregate function.
        aggregate_words = ("how many", "total", "average", "count", "sum", "most", "least")
        if any(w in q for w in aggregate_words) and result.row_count > 50:
            warnings.append(
                f"the question looks like an aggregate but {result.row_count} rows "
                "were returned — a GROUP BY or aggregate function may be missing"
            )

        # A ranking question with no ORDER BY is answering a different question.
        ranking_words = ("top", "highest", "lowest", "best", "worst", "most", "least")
        if any(w in q for w in ranking_words) and "order by" not in sql.lower():
            warnings.append(
                "the question asks for a ranking but the query has no ORDER BY"
            )

        if result.truncated:
            warnings.append(
                "results were truncated at the row cap — the answer describes a "
                "page, not the full result set"
            )

        return warnings

    @staticmethod
    def summarise(question: str, result: QueryResult) -> str:
        """Describe the result in words. Deliberately mechanical.

        Summarising with an LLM here would be a second place for the system to
        invent something. The numbers come from the database; only the sentence
        around them is generated, and it is generated by code.
        """
        if not result.ok:
            return f"The query could not be executed: {result.error}"
        if result.row_count == 0:
            return "The query ran successfully but matched no rows."

        # A single scalar is the common shape for "how many..." questions.
        if result.row_count == 1 and len(result.columns) == 1:
            return f"{result.columns[0]}: {result.rows[0][0]}"

        if result.row_count == 1:
            pairs = ", ".join(
                f"{c} = {v}" for c, v in zip(result.columns, result.rows[0])
            )
            return f"One row: {pairs}"

        preview = "; ".join(
            ", ".join(f"{c}={v}" for c, v in zip(result.columns, row))
            for row in result.rows[:3]
        )
        more = "" if result.row_count <= 3 else f" (showing 3 of {result.row_count})"
        return f"{result.row_count} rows{more}. {preview}"

    # -- the pipeline --------------------------------------------------------

    def ask(self, question: str, max_repairs: int = 1) -> AnalystResult:
        out = AnalystResult(question=question)
        overall = time.perf_counter()

        sql: Optional[str] = None
        validation = None
        feedback: Optional[str] = None

        for attempt in range(max_repairs + 1):
            stage = "generate" if attempt == 0 else "repair"
            start = time.perf_counter()

            sql = self.generate_sql(question, self.schema_text, feedback)
            out.latency_ms[f"{stage}_{attempt}"] = _ms(start)
            out.trace.append(Step(stage, f"proposed: {(sql or '').strip()[:160]}"))

            start = time.perf_counter()
            validation = self.validator.validate(sql or "")
            out.latency_ms[f"validate_{attempt}"] = _ms(start)

            if validation.ok:
                out.trace.append(Step(
                    "validate", f"accepted; tables {validation.tables}",
                    {"tables": validation.tables},
                ))
                break

            out.trace.append(Step(
                "validate", "REJECTED: " + "; ".join(validation.reasons),
                {"reasons": validation.reasons},
            ))
            feedback = (
                "The previous SQL was rejected for these reasons: "
                + "; ".join(validation.reasons)
                + ". Produce a single read-only SELECT over the listed tables only."
            )

        if validation is None or not validation.ok:
            out.rejected = True
            out.sql = validation.sql if validation else sql
            out.answer = (
                "I could not produce a query that passed validation. "
                + ("Reasons: " + "; ".join(validation.reasons) if validation else "")
            )
            out.latency_ms["total"] = _ms(overall)
            return out

        # Bound the query regardless of what the model wrote.
        safe_sql = self.validator.enforce_limit(validation.sql)
        out.sql = safe_sql
        if safe_sql != validation.sql:
            out.trace.append(Step("limit", "LIMIT applied by the executor"))

        # Last-resort scan. If this ever fires, the validator has a bug — it is
        # here to catch that, not to be the control.
        suspicious = belt_and_braces(safe_sql)
        if suspicious:
            out.rejected = True
            out.answer = f"Refused: statement contains {suspicious!r}."
            out.trace.append(Step("safety", f"belt-and-braces caught {suspicious!r}"))
            out.latency_ms["total"] = _ms(overall)
            return out

        start = time.perf_counter()
        plan = self.sandbox.plan_is_expensive(safe_sql)
        out.latency_ms["plan"] = _ms(start)
        out.trace.append(Step(
            "plan", f"{plan['full_scans']} scan(s)"
            + (" — expensive" if plan["expensive"] else ""),
            {"full_scans": plan["full_scans"]},
        ))
        if plan["expensive"]:
            out.warnings.append(
                f"the query plan contains {plan['full_scans']} full scans; "
                "on a large table this would be slow"
            )

        start = time.perf_counter()
        result = self.sandbox.execute(safe_sql)
        out.latency_ms["execute"] = _ms(start)
        out.trace.append(Step(
            "execute",
            f"{result.row_count} rows in {result.elapsed_ms}ms" if result.ok
            else f"FAILED: {result.error}",
        ))

        out.ok = result.ok
        out.columns = result.columns
        out.rows = result.rows
        out.row_count = result.row_count
        out.truncated = result.truncated

        if result.ok:
            out.warnings.extend(self.verify(question, safe_sql, result))
            if out.warnings:
                out.trace.append(Step("verify", "; ".join(out.warnings)))
            else:
                out.trace.append(Step("verify", "no anomalies"))

        out.answer = self.summarise(question, result)
        out.latency_ms["total"] = _ms(overall)
        return out
