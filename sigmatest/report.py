"""Text, JSON and JUnit XML output for test runs."""
from __future__ import annotations

import json
from xml.etree import ElementTree as ET

from .rule import Rule
from .testing import TestReport


def to_text(rep: TestReport, rules: list[Rule]) -> str:
    total, failed = len(rep.cases), len(rep.failed)
    tested = len(rules) - len(rep.untested)
    lines = [f"rules: {len(rules)}  tested: {tested}  cases: {total}  passed: {total - failed}  failed: {failed}"]
    for c in rep.failed:
        want = "should match" if c.kind == "match" else "should NOT match"
        label = f" '{c.name}'" if c.name else ""
        lines.append(f"FAIL {c.rule_id} {c.kind}[{c.index}]{label}: {want}" + (f" ({c.error})" if c.error else ""))
    for rid in rep.untested:
        lines.append(f"UNTESTED {rid}")
    for rid, kind in rep.one_sided:
        lines.append(f"WARN {rid}: no '{kind}' cases (only one side is tested)")
    for rid, sels in rep.dead_selections.items():
        lines.append(f"WARN {rid}: selection(s) never true in any test event: {', '.join(sels)}")
    for rid in rep.orphan_tests:
        lines.append(f"FAIL tests reference unknown rule id {rid}")
    if rep.techniques:
        lines.append(f"ATT&CK techniques covered: {len(rep.techniques)} ({', '.join(sorted(rep.techniques))})")
    lines.append("result: " + ("OK" if rep.ok else "FAILED"))
    return "\n".join(lines) + "\n"


def to_json(rep: TestReport, rules: list[Rule]) -> str:
    return json.dumps({
        "summary": {"rules": len(rules), "cases": len(rep.cases), "failed": len(rep.failed), "ok": rep.ok},
        "failures": [c.__dict__ for c in rep.failed],
        "untested": rep.untested,
        "one_sided": [{"rule": r, "missing": k} for r, k in rep.one_sided],
        "dead_selections": rep.dead_selections,
        "orphan_tests": rep.orphan_tests,
        "techniques": rep.techniques,
    }, indent=2)


def to_junit(rep: TestReport) -> str:
    suite = ET.Element("testsuite", name="sigmatest", tests=str(len(rep.cases)), failures=str(len(rep.failed)))
    for c in rep.cases:
        tc = ET.SubElement(suite, "testcase", classname=c.rule_id,
                           name=f"{c.kind}[{c.index}]" + (f" {c.name}" if c.name else ""))
        if not c.passed:
            msg = c.error or ("expected a match" if c.kind == "match" else "expected no match")
            ET.SubElement(tc, "failure", message=msg)
    return ET.tostring(suite, encoding="unicode")
