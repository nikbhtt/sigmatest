"""Load Sigma-style YAML rules and evaluate them against events."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import condition as cond
from .modifiers import RuleError, match_values, parse_field_key

LEVELS = ("informational", "low", "medium", "high", "critical")
_MISSING = object()


def get_field(event: dict, name: str) -> Any:
    """Look up a field, trying the literal key first, then a dotted path."""
    if name in event:
        return event[name]
    cur: Any = event
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _all_strings(obj) -> list[str]:
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _all_strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _all_strings(v)]
    return [] if obj is None else [str(obj)]


@dataclass
class FieldTest:
    field: str
    mods: list[str]
    value: Any

    def __call__(self, event: dict) -> bool:
        return match_values(get_field(event, self.field), self.value, self.mods)


@dataclass
class Selection:
    """A selection is OR over alternatives; each alternative is AND over field tests.

    A list of plain strings is a keyword selection: any string value in the event
    containing any keyword matches.
    """
    name: str
    alternatives: list[list[FieldTest]] = field(default_factory=list)
    keywords: list[str] | None = None

    def __call__(self, event: dict) -> bool:
        if self.keywords is not None:
            values = _all_strings(event)
            return any(match_values(v, self.keywords, ["contains"]) for v in values)
        return any(all(t(event) for t in alt) for alt in self.alternatives)


def _compile_map(name: str, mapping: dict) -> list[FieldTest]:
    tests = []
    for key, value in mapping.items():
        fname, mods = parse_field_key(str(key))
        if "re" in mods:
            import re as _re
            for v in (value if isinstance(value, list) else [value]):
                try:
                    _re.compile(str(v))
                except _re.error as exc:
                    raise RuleError(f"selection {name!r}: bad regular expression {v!r}: {exc}") from exc
        tests.append(FieldTest(fname, mods, value))
    if not tests:
        raise RuleError(f"selection {name!r} is empty")
    return tests


def compile_selection(name: str, body: Any) -> Selection:
    if isinstance(body, dict):
        return Selection(name, [_compile_map(name, body)])
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        return Selection(name, [_compile_map(name, x) for x in body])
    if isinstance(body, list) and body and all(isinstance(x, (str, int)) for x in body):
        return Selection(name, keywords=[str(x) for x in body])
    raise RuleError(f"selection {name!r} must be a map, a list of maps or a list of keywords")


@dataclass
class Rule:
    title: str
    id: str
    level: str
    tags: list[str]
    logsource: dict
    selections: dict[str, Selection]
    condition_text: str
    path: str = ""
    description: str = ""
    _tree: Any = None

    def __post_init__(self):
        self._tree = cond.parse(self.condition_text)

    def matches(self, event: dict) -> bool:
        names = list(self.selections)
        return cond.evaluate(self._tree, names, lambda n: self.selections[n](event))

    def selection_hits(self, event: dict) -> set[str]:
        return {n for n, s in self.selections.items() if s(event)}

    def unused_selections(self) -> list[str]:
        used = cond.referenced(self._tree, list(self.selections))
        return sorted(set(self.selections) - used)

    def undefined_references(self) -> list[str]:
        refs = set()

        def walk(node):
            if isinstance(node, cond.Name):
                refs.add(node.name)
            elif isinstance(node, cond.Not):
                walk(node.node)
            elif isinstance(node, cond.BinOp):
                walk(node.left)
                walk(node.right)
        walk(self._tree)
        return sorted(refs - set(self.selections))

    @property
    def techniques(self) -> list[str]:
        return sorted({t.split(".", 1)[1].upper() for t in self.tags
                       if t.lower().startswith("attack.t")})


def rule_from_dict(doc: dict, path: str = "") -> Rule:
    if not isinstance(doc, dict):
        raise RuleError(f"{path}: rule must be a YAML mapping")
    missing = [k for k in ("title", "id", "logsource", "detection") if k not in doc]
    if missing:
        raise RuleError(f"{path}: missing required field(s): {', '.join(missing)}")
    det = doc["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError(f"{path}: detection needs a condition")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        raise RuleError(f"{path}: level must be one of {', '.join(LEVELS)}")
    cond_text = det["condition"]
    if isinstance(cond_text, list):
        if len(cond_text) != 1:
            raise RuleError(f"{path}: only one condition is supported")
        cond_text = cond_text[0]
    selections = {}
    for name, body in det.items():
        if name in ("condition", "timeframe"):
            continue
        try:
            selections[name] = compile_selection(name, body)
        except RuleError as exc:
            raise RuleError(f"{path}: {exc}") from exc
    try:
        return Rule(title=str(doc["title"]), id=str(doc["id"]), level=level,
                    tags=[str(t) for t in doc.get("tags") or []], logsource=doc.get("logsource") or {},
                    selections=selections, condition_text=str(cond_text), path=path,
                    description=str(doc.get("description", "")))
    except RuleError as exc:
        raise RuleError(f"{path}: {exc}") from exc


def load_rules(path: str | Path) -> list[Rule]:
    """Load every .yml/.yaml rule under path (or a single file). Rule ids must be unique."""
    p = Path(path)
    files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for f in files:
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleError(f"{f}: invalid YAML: {exc}") from exc
        rule = rule_from_dict(doc, str(f))
        if rule.id in seen:
            raise RuleError(f"duplicate rule id {rule.id} in {f} and {seen[rule.id]}")
        seen[rule.id] = str(f)
        rules.append(rule)
    if not rules:
        raise RuleError(f"no rules found in {p}")
    return rules
