"""Command line: sigmatest test | lint | scan."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .modifiers import RuleError
from .report import to_json, to_junit, to_text
from .rule import load_rules
from .testing import lint, load_tests, read_events, run_tests, scan


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigmatest", description="Unit-test and lint Sigma-style detection rules.")
    p.add_argument("--version", action="version", version=f"sigmatest {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("test", help="run match / no_match test cases for each rule")
    t.add_argument("rules")
    t.add_argument("--tests", required=True, help="folder or file of rule test cases")
    t.add_argument("--format", choices=("text", "json"), default="text")
    t.add_argument("--junit", help="also write JUnit XML here (for CI test reports)")
    t.add_argument("--require-tests", action="store_true", help="fail if any rule has no tests")

    li = sub.add_parser("lint", help="check rules for unused or undefined selections and missing metadata")
    li.add_argument("rules")

    s = sub.add_parser("scan", help="run rules over a JSONL log and count hits")
    s.add_argument("rules")
    s.add_argument("events", help="JSONL file, one event per line")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
        if args.cmd == "lint":
            problems = lint(rules)
            for line in problems:
                print(line)
            print(f"{len(rules)} rules, {len(problems)} problem(s)")
            return 1 if problems else 0
        if args.cmd == "scan":
            events = read_events(args.events)
            counts, examples = scan(rules, events)
            print(f"events: {len(events)}  rules: {len(rules)}  rules with hits: {len(counts)}")
            for r in sorted(rules, key=lambda r: (-counts[r.id], r.title)):
                if counts[r.id]:
                    lines = ", ".join(map(str, examples[r.id]))
                    print(f"  {counts[r.id]:>5}  [{r.level}] {r.title}  (lines {lines})")
            return 0
        rep = run_tests(rules, load_tests(args.tests))
    except (RuleError, OSError) as exc:
        print(f"sigmatest: error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(to_text(rep, rules) if args.format == "text" else to_json(rep, rules))
    if args.junit:
        Path(args.junit).write_text(to_junit(rep), encoding="utf-8")
    if not rep.ok or (args.require_tests and rep.untested):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
