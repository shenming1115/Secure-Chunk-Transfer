#!/usr/bin/env python3
"""Run the pre-registered analysis.

usage: python3 analysis/analyze.py RUNS_ROOT [-c analysis/hypotheses.json] [-o OUT_DIR] [--stage5-historical]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from trustan import hypotheses, report  # noqa: E402
from trustan.runs import DuplicateRunIdError, discover_runs  # noqa: E402
from trustan.s2 import S2AnalysisError  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs_root", help="directory containing one sub-directory per run")
    parser.add_argument("-c", "--config", default=str(Path(__file__).resolve().parent / "hypotheses.json"))
    parser.add_argument("-o", "--out", default="analysis-output")
    parser.add_argument("--stage5-historical", action="store_true",
                        help="historical stage5 data without run.json: read result.json and map MANUAL_CHECK to INCOMPLETE")
    args = parser.parse_args(argv)
    config = hypotheses.load_config(args.config)
    # Formal data: every run.json budget_seconds must equal the pre-registered
    # formal budget; historical stage5 data is exempt.
    formal_budget = None if args.stage5_historical else config.get("formal_budget_seconds")
    try:
        runs = discover_runs(args.runs_root, historical=args.stage5_historical, formal_budget_seconds=formal_budget)
    except DuplicateRunIdError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    if not runs:
        print(f"no runs found below {args.runs_root}", file=sys.stderr)
        return 2
    try:
        evaluation = hypotheses.evaluate(config, runs)
    except S2AnalysisError as exc:
        # S2: a pre-registered consistency check failed; no output is written.
        print(f"error: S2 analysis stopped: {exc}", file=sys.stderr)
        return 4
    out = report.write(evaluation, args.out)
    print(f"{evaluation['runs_total']} runs ({evaluation['runs_valid']} valid, {evaluation['runs_incomplete']} INCOMPLETE); results in {out}/results.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
