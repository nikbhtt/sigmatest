import json
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from sigmatest import cli, testing
from sigmatest.condition import parse
from sigmatest.modifiers import RuleError, match_values
from sigmatest.report import to_junit
from sigmatest.rule import rule_from_dict

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "examples" / "rules"
TESTS = ROOT / "examples" / "rule_tests"


def make_rule(detection, **extra):
    doc = {"title": "t", "id": "r1", "logsource": {"product": "x"}, "detection": detection,
           "description": "d", "tags": ["attack.t1000"]}
    doc.update(extra)
    return rule_from_dict(doc)


def test_string_modifiers_and_case_insensitive_wildcards():
    assert match_values("C:\\Windows\\cmd.exe", "\\cmd.exe", ["endswith"])
    assert match_values("Hello World", "hello*", [])
    assert match_values("abc", "a?c", [])
    assert not match_values("abcd", "a?c", [])
    assert match_values("x urlcache y http", ["urlcache", "http"], ["contains", "all"])
    assert not match_values("x urlcache y", ["urlcache", "http"], ["contains", "all"])
    assert match_values("cmd", ["powershell", "cmd"], [])  # list = OR


def test_numeric_cidr_regex_and_exists():
    assert match_values(10, 5, ["gt"]) and not match_values(5, 5, ["gt"]) and match_values(5, 5, ["gte"])
    assert match_values("10.20.3.4", "10.20.0.0/16", ["cidr"])
    assert not match_values("10.21.3.4", "10.20.0.0/16", ["cidr"])
    assert not match_values("not-an-ip", "10.20.0.0/16", ["cidr"])
    assert match_values("-enc QUJD", r"-enc\s+\w+", ["re"])
    r = make_rule({"sel": {"a": "x"}, "f": {"err|exists": True}, "condition": "sel and not f"})
    assert r.matches({"a": "x"}) and not r.matches({"a": "x", "err": "Denied"})


def test_null_matches_missing_or_empty_field():
    r = make_rule({"sel": {"user": None}, "condition": "sel"})
    assert r.matches({}) and r.matches({"user": ""}) and not r.matches({"user": "bob"})


def test_unknown_modifier_is_an_error():
    with pytest.raises(RuleError):
        make_rule({"sel": {"a|sortof": "x"}, "condition": "sel"})


def test_condition_precedence_and_parentheses():
    names = ["a", "b", "c"]
    from sigmatest.condition import evaluate
    vals = {"a": True, "b": False, "c": False}
    # and binds tighter than or: a or (b and c) -> True
    assert evaluate(parse("a or b and c"), names, vals.get)
    assert not evaluate(parse("(a or b) and c"), names, vals.get)
    assert evaluate(parse("not b and a"), names, vals.get)


def test_quantifiers_one_of_all_of_them():
    det = {"s_one": {"x": 1}, "s_two": {"y": 2}, "condition": "1 of s_*"}
    assert make_rule(det).matches({"y": 2})
    det["condition"] = "all of s_*"
    assert not make_rule(det).matches({"y": 2})
    assert make_rule(det).matches({"x": 1, "y": 2})
    det["condition"] = "all of them"
    assert make_rule(det).matches({"x": 1, "y": 2})


def test_keywords_dotted_fields_and_list_of_maps():
    kw = make_rule({"keywords": ["mimikatz", "sekurlsa"], "condition": "keywords"})
    assert kw.matches({"msg": {"text": "ran sekurlsa::logonpasswords"}})
    assert not kw.matches({"msg": "hello"})
    dotted = make_rule({"sel": {"user.type": "IAMUser"}, "condition": "sel"})
    assert dotted.matches({"user": {"type": "IAMUser"}})
    assert dotted.matches({"user.type": "IAMUser"})  # literal flat key also works
    either = make_rule({"sel": [{"a": 1}, {"b": 2}], "condition": "sel"})
    assert either.matches({"b": 2}) and not either.matches({"c": 3})


def test_lint_finds_unused_and_undefined_selections():
    r = make_rule({"sel": {"a": 1}, "spare": {"b": 2}, "condition": "sel and missing"}, tags=[])
    problems = "\n".join(testing.lint([r]))
    assert "'spare' is never used" in problems
    assert "undefined selection 'missing'" in problems
    assert "no ATT&CK technique" in problems


def test_rule_validation():
    with pytest.raises(RuleError):
        rule_from_dict({"title": "t", "id": "x", "logsource": {}, "detection": {"sel": {"a": 1}}})
    with pytest.raises(RuleError):
        make_rule({"sel": {"a": 1}, "condition": "sel"}, level="spicy")


def test_failing_case_dead_selection_and_orphan_test():
    r = make_rule({"sel": {"a": 1}, "flt": {"b": 2}, "condition": "sel and not flt"})
    tests = {
        "r1": {"match": [{"name": "wrong", "event": {"a": 2}}], "no_match": [{"a": 3}]},
        "ghost": {"match": [{"a": 1}], "no_match": []},
    }
    rep = testing.run_tests([r], tests)
    assert [c.name for c in rep.failed] == ["wrong"]
    assert rep.dead_selections == {"r1": ["flt", "sel"]}
    assert rep.orphan_tests == ["ghost"] and not rep.ok


def test_junit_output_counts_failures():
    r = make_rule({"sel": {"a": 1}, "condition": "sel"})
    rep = testing.run_tests([r], {"r1": {"match": [{"a": 1}, {"a": 2}], "no_match": []}})
    xml = ET.fromstring(to_junit(rep))
    assert xml.get("tests") == "2" and xml.get("failures") == "1"
    assert len(xml.findall(".//failure")) == 1


def test_bundled_examples_all_pass_and_lint_clean(capsys):
    assert cli.main(["lint", str(RULES)]) == 0
    assert cli.main(["test", str(RULES), "--tests", str(TESTS), "--require-tests", "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    assert out["summary"]["ok"] and out["summary"]["rules"] == 8
    assert len(out["techniques"]) == 8 and not out["dead_selections"]


def test_cli_exit_codes(tmp_path):
    bad_tests = tmp_path / "t.yml"
    bad_tests.write_text("rule: 7f0c2a10-5b1e-4c55-9e0a-1a2b3c4d5e04\nmatch:\n  - Image: 'C:\\\\x\\\\notepad.exe'\n")
    assert cli.main(["test", str(RULES), "--tests", str(bad_tests)]) == 1
    broken = tmp_path / "rules"
    broken.mkdir()
    (broken / "r.yml").write_text("title: x\nid: y\nlogsource: {}\ndetection:\n  sel: {a: 1}\n  condition: sel and (\n")
    assert cli.main(["lint", str(broken)]) == 2


def test_scan_finds_only_planted_attacks(tmp_path):
    events = tmp_path / "e.jsonl"
    subprocess.run([sys.executable, str(ROOT / "examples" / "make_events.py"), str(events)], check=True)
    from sigmatest.rule import load_rules
    counts, _ = testing.scan(load_rules(RULES), testing.read_events(events))
    assert sum(counts.values()) == 8 and len(counts) == 8
