"""Run rule test cases, compute coverage, lint rules and scan logs."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .modifiers import RuleError
from .rule import Rule


@dataclass
class CaseResult:
    rule_id: str
    rule_title: str
    kind: str  # "match" or "no_match"
    index: int
    passed: bool
    name: str = ""
    error: str = ""


@dataclass
class TestReport:
    cases: list[CaseResult] = field(default_factory=list)
    untested: list[str] = field(default_factory=list)
    one_sided: list[tuple[str, str]] = field(default_factory=list)  # (rule id, missing kind)
    dead_selections: dict[str, list[str]] = field(default_factory=dict)
    orphan_tests: list[str] = field(default_factory=list)
    techniques: dict[str, list[str]] = field(default_factory=dict)

    @property
    def failed(self) -> list[CaseResult]:
        return [c for c in self.cases if not c.passed]

    @property
    def ok(self) -> bool:
        return not self.failed and not self.orphan_tests


def load_tests(path: str | Path) -> dict[str, dict]:
    """Read test files. Each names its rule (by id) and lists match / no_match events."""
    p = Path(path)
    files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
    out: dict[str, dict] = {}
    for f in files:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict) or "rule" not in doc:
            raise RuleError(f"{f}: test file needs a 'rule' key with the rule id")
        entry = out.setdefault(str(doc["rule"]), {"match": [], "no_match": []})
        for kind in ("match", "no_match"):
            cases = doc.get(kind) or []
            if not isinstance(cases, list) or not all(isinstance(c, dict) for c in cases):
                raise RuleError(f"{f}: '{kind}' must be a list of events")
            entry[kind].extend(cases)
    return out


def _case_event(case: dict) -> tuple[str, dict]:
    """A case is either a bare event or {name: ..., event: {...}}."""
    if set(case) <= {"name", "event"} and isinstance(case.get("event"), dict):
        return str(case.get("name", "")), case["event"]
    return "", case


def run_tests(rules: list[Rule], tests: dict[str, dict]) -> TestReport:
    rep = TestReport()
    by_id = {r.id: r for r in rules}
    rep.orphan_tests = sorted(set(tests) - set(by_id))
    for rule in rules:
        for t in rule.techniques:
            rep.techniques.setdefault(t, []).append(rule.id)
        spec = tests.get(rule.id)
        if not spec or not (spec["match"] or spec["no_match"]):
            rep.untested.append(rule.id)
            continue
        for kind in ("match", "no_match"):
            if not spec[kind]:
                rep.one_sided.append((rule.id, kind))
        seen_true: set[str] = set()
        for kind in ("match", "no_match"):
            for i, case in enumerate(spec[kind]):
                name, event = _case_event(case)
                try:
                    got = rule.matches(event)
                    seen_true |= rule.selection_hits(event)
                    rep.cases.append(CaseResult(rule.id, rule.title, kind, i, got == (kind == "match"), name))
                except RuleError as exc:
                    rep.cases.append(CaseResult(rule.id, rule.title, kind, i, False, name, str(exc)))
        dead = sorted(set(rule.selections) - seen_true)
        if dead:
            rep.dead_selections[rule.id] = dead
    return rep


def lint(rules: list[Rule]) -> list[str]:
    problems = []
    for r in rules:
        for name in r.unused_selections():
            problems.append(f"{r.id} ({r.path}): selection '{name}' is never used by the condition")
        for name in r.undefined_references():
            problems.append(f"{r.id} ({r.path}): condition uses undefined selection '{name}'")
        if not r.techniques:
            problems.append(f"{r.id} ({r.path}): no ATT&CK technique tag (attack.tNNNN)")
        if not r.description:
            problems.append(f"{r.id} ({r.path}): no description")
    return problems


def read_events(path: str | Path) -> list[dict]:
    events = []
    with Path(path).open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RuleError(f"{path} line {n}: invalid JSON: {exc.msg}") from exc
            if isinstance(obj, dict):
                events.append(obj)
    return events


def scan(rules: list[Rule], events: list[dict]) -> tuple[Counter, dict[str, list[int]]]:
    """Return hit counts per rule id and the line indexes of the first few hits."""
    counts: Counter = Counter()
    examples: dict[str, list[int]] = {}
    for i, ev in enumerate(events):
        for r in rules:
            if r.matches(ev):
                counts[r.id] += 1
                ex = examples.setdefault(r.id, [])
                if len(ex) < 3:
                    ex.append(i + 1)
    return counts, examples
