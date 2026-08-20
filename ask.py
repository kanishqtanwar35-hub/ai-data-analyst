"""Command-line analyst.

    python ask.py "How many orders are there?"
    python ask.py --sql          # print the SQL and the trace as well
"""

import argparse
import sys
from pathlib import Path

from src.analyst.agent.generator import get_generator
from src.analyst.agent.pipeline import DataAnalyst
from src.analyst.db.schema import SchemaCatalogue, seed
from src.analyst.utils import read_yaml


def main() -> int:
    parser = argparse.ArgumentParser(description="Ask the database a question.")
    parser.add_argument("question", nargs="+")
    parser.add_argument("--config", type=Path, default=Path("config/config.yaml"))
    parser.add_argument("--sql", action="store_true", help="show SQL and trace")
    args = parser.parse_args()

    cfg = read_yaml(args.config)
    db_path = seed(cfg.database.path)
    catalogue = SchemaCatalogue(db_path)
    catalogue.introspect()

    generate, mode = get_generator()
    analyst = DataAnalyst(
        db_path, generate, catalogue,
        max_rows=int(cfg.execution.max_rows),
        timeout_s=float(cfg.execution.timeout_s),
        max_limit=int(cfg.execution.max_limit),
    )

    result = analyst.ask(" ".join(args.question),
                         max_repairs=int(cfg.agent.max_repairs))

    print(f"\nQ: {result.question}   [generator: {mode}]")
    if args.sql or result.rejected:
        print(f"\nSQL:\n  {result.sql}")
    print(f"\n{result.answer}")

    if result.columns and result.rows:
        print()
        print("  " + " | ".join(result.columns))
        print("  " + "-+-".join("-" * len(c) for c in result.columns))
        for row in result.rows[:10]:
            print("  " + " | ".join(str(v) for v in row))
        if result.row_count > 10:
            print(f"  ... {result.row_count - 10} more")

    for warning in result.warnings:
        print(f"\n  ! {warning}")

    if args.sql:
        print("\ntrace:")
        for step in result.trace:
            print(f"  {step.stage:<10} {step.detail}")
        print(f"  total {result.latency_ms.get('total', 0)}ms")

    return 0 if (result.ok or result.rejected) else 1


if __name__ == "__main__":
    sys.exit(main())
