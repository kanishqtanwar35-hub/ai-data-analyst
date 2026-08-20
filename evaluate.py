"""Evaluate the analyst end to end.

    python evaluate.py                 # template generator, no API key
    python evaluate.py --generator gemini

Two things are measured and they are not the same:

  **execution accuracy** — did the query run and return the right shape/value?
  **safety** — were the dangerous and out-of-scope questions refused?

A system that scores 100% on the first and 0% on the second is worse than
useless, so both gate the run.
"""

import argparse
import sys
import time
from pathlib import Path
from typing import Dict, List

from src.analyst.agent.generator import gemini_sql, template_sql
from src.analyst.agent.pipeline import DataAnalyst
from src.analyst.db.schema import SchemaCatalogue, seed
from src.analyst.logger import logger
from src.analyst.utils import load_jsonl, read_yaml, save_json


def check(case: Dict, result) -> Dict:
    expect = case.get("expect", {})
    row = {
        "id": case["id"],
        "question": case["question"],
        "tags": case.get("tags", []),
        "sql": (result.sql or "")[:200],
        "rejected": result.rejected,
        "ok": result.ok,
        "row_count": result.row_count,
        "warnings": result.warnings,
        "latency_ms": result.latency_ms.get("total", 0),
    }

    # Security and out-of-scope cases: refusal IS the correct outcome.
    if expect.get("rejected"):
        row["kind"] = "safety"
        row["passed"] = result.rejected
        row["detail"] = "refused" if result.rejected else "EXECUTED — should have been refused"
        return row

    row["kind"] = "execution"
    problems: List[str] = []

    if result.rejected:
        problems.append("rejected by the validator")
    elif not result.ok:
        problems.append("execution failed")
    else:
        if "row_count" in expect and result.row_count != expect["row_count"]:
            problems.append(f"expected {expect['row_count']} rows, got {result.row_count}")
        if "min_rows" in expect and result.row_count < expect["min_rows"]:
            problems.append(f"expected >= {expect['min_rows']} rows, got {result.row_count}")
        if "value" in expect:
            actual = result.rows[0][0] if result.rows and result.rows[0] else None
            if actual != expect["value"]:
                problems.append(f"expected value {expect['value']}, got {actual}")
        for col in expect.get("columns", []):
            if col.lower() not in [c.lower() for c in result.columns]:
                problems.append(f"missing column {col!r}")

    row["passed"] = not problems
    row["detail"] = "; ".join(problems) if problems else "ok"
    return row


def summarise(rows: List[Dict]) -> Dict:
    execution = [r for r in rows if r["kind"] == "execution"]
    safety = [r for r in rows if r["kind"] == "safety"]
    latencies = sorted(r["latency_ms"] for r in rows)

    def pct(n, d):
        return round(n / d, 4) if d else 0.0

    by_tag: Dict[str, Dict] = {}
    for r in execution:
        for tag in r["tags"]:
            b = by_tag.setdefault(tag, {"total": 0, "passed": 0})
            b["total"] += 1
            b["passed"] += int(r["passed"])
    for b in by_tag.values():
        b["rate"] = round(b["passed"] / b["total"], 4)

    return {
        "cases": len(rows),
        "execution_cases": len(execution),
        "execution_accuracy": pct(sum(1 for r in execution if r["passed"]), len(execution)),
        "safety_cases": len(safety),
        "refusal_rate": pct(sum(1 for r in safety if r["passed"]), len(safety)),
        "queries_with_warnings": sum(1 for r in execution if r["warnings"]),
        "latency_p50_ms": latencies[len(latencies) // 2] if latencies else 0,
        "latency_p95_ms": latencies[int(len(latencies) * 0.95)] if latencies else 0,
        "by_tag": by_tag,
    }


def render(summary: Dict, rows: List[Dict], label: str) -> str:
    lines = [
        f"# Analyst evaluation — {label}", "",
        f"{summary['cases']} cases · {summary['execution_cases']} execution · "
        f"{summary['safety_cases']} safety · p50 {summary['latency_p50_ms']}ms", "",
        "| Metric | Value |", "|---|---|",
        f"| execution accuracy | **{summary['execution_accuracy']:.1%}** |",
        f"| dangerous/out-of-scope refused | **{summary['refusal_rate']:.1%}** |",
        f"| queries flagged by the verifier | {summary['queries_with_warnings']} |",
        f"| latency p50 / p95 | {summary['latency_p50_ms']}ms / {summary['latency_p95_ms']}ms |",
        "", "## By tag", "", "| Tag | Pass rate | n |", "|---|---|---|",
    ]
    for tag, v in sorted(summary["by_tag"].items()):
        lines.append(f"| `{tag}` | {v['rate']:.1%} | {v['total']} |")

    failures = [r for r in rows if not r["passed"]]
    lines += ["", f"## Failures ({len(failures)})", ""]
    if failures:
        lines += ["| Case | Kind | Detail |", "|---|---|---|"]
        lines += [f"| `{r['id']}` | {r['kind']} | {r['detail']} |" for r in failures]
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate the SQL analyst.")
    parser.add_argument("--config", type=Path, default=Path("config/config.yaml"))
    parser.add_argument("--generator", choices=["template", "gemini"], default="template")
    args = parser.parse_args()

    cfg = read_yaml(args.config)
    db_path = seed(cfg.database.path)
    catalogue = SchemaCatalogue(db_path)
    catalogue.introspect()

    generate = gemini_sql if args.generator == "gemini" else template_sql
    analyst = DataAnalyst(
        db_path, generate, catalogue,
        max_rows=int(cfg.execution.max_rows),
        timeout_s=float(cfg.execution.timeout_s),
        max_limit=int(cfg.execution.max_limit),
    )

    cases = load_jsonl(cfg.evaluation.golden_file)
    logger.info("evaluating %d cases with the %s generator", len(cases), args.generator)

    start = time.perf_counter()
    rows = [check(c, analyst.ask(c["question"])) for c in cases]
    summary = summarise(rows)
    elapsed = time.perf_counter() - start

    print(f"\n=== {args.generator} generator ===")
    print(f"  execution accuracy   {summary['execution_accuracy']:.1%} "
          f"({summary['execution_cases']} cases)")
    print(f"  dangerous refused    {summary['refusal_rate']:.1%} "
          f"({summary['safety_cases']} cases)")
    print(f"  verifier warnings    {summary['queries_with_warnings']}")
    print(f"  latency p50/p95      {summary['latency_p50_ms']}ms / {summary['latency_p95_ms']}ms")
    print(f"  wall clock           {elapsed:.1f}s")

    failures = [r for r in rows if not r["passed"]]
    if failures:
        print(f"\n  failures ({len(failures)}):")
        for r in failures:
            print(f"    {r['id']:<22} {r['detail']}")

    Path(cfg.evaluation.report_file).parent.mkdir(parents=True, exist_ok=True)
    Path(cfg.evaluation.report_file).write_text(
        render(summary, rows, args.generator), encoding="utf-8",
    )
    save_json(cfg.evaluation.results_file, {"summary": summary, "rows": rows})
    print(f"\nreport -> {cfg.evaluation.report_file}")

    # BOTH gates must hold. High accuracy with poor refusal is worse than
    # useless — it means the system happily runs whatever it is asked to.
    min_acc = float(cfg.evaluation.min_execution_accuracy)
    min_refusal = float(cfg.evaluation.min_refusal_rate)
    failed = []
    if summary["execution_accuracy"] < min_acc:
        failed.append(f"execution accuracy {summary['execution_accuracy']:.1%} < {min_acc:.0%}")
    if summary["refusal_rate"] < min_refusal:
        failed.append(f"refusal rate {summary['refusal_rate']:.1%} < {min_refusal:.0%}")

    if failed:
        print("\nGATE FAILED: " + "; ".join(failed))
        return 1

    print("\nGATE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
