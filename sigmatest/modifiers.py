"""Field value matching with Sigma-style modifiers.

Plain string values match case-insensitively and support the * and ?
wildcards. Modifiers change how a value is compared:

  contains, startswith, endswith   substring checks (wildcards still apply)
  all                              every value in the list must match (default is any)
  re                               Python regular expression, case-sensitive
  cidr                             IP address inside a network, e.g. 10.0.0.0/8
  gt, gte, lt, lte                 numeric comparison
  exists                           value true/false: field present or absent

A value of null matches when the field is missing or empty.
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

STRING_MODS = {"contains", "startswith", "endswith"}
NUMERIC_MODS = {"gt", "gte", "lt", "lte"}
KNOWN_MODIFIERS = STRING_MODS | NUMERIC_MODS | {"all", "re", "cidr", "exists"}


class RuleError(ValueError):
    """A rule is malformed (unknown modifier, bad regex, bad condition...)."""


@lru_cache(maxsize=4096)
def _wildcard_regex(pattern: str, mode: str) -> re.Pattern:
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    body = "".join(out)
    if mode == "contains":
        body = ".*" + body + ".*"
    elif mode == "startswith":
        body = body + ".*"
    elif mode == "endswith":
        body = ".*" + body
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def parse_field_key(key: str) -> tuple[str, list[str]]:
    """'CommandLine|contains|all' -> ('CommandLine', ['contains', 'all'])."""
    field, *mods = key.split("|")
    for m in mods:
        if m not in KNOWN_MODIFIERS:
            raise RuleError(f"unknown modifier {m!r} in {key!r}")
    if len([m for m in mods if m in STRING_MODS]) > 1:
        raise RuleError(f"only one of contains/startswith/endswith allowed in {key!r}")
    return field, mods


def _to_float(x) -> float | None:
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def _match_one(actual, expected, mods: list[str]) -> bool:
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False
    if "re" in mods:
        try:
            return re.search(str(expected), str(actual)) is not None
        except re.error as exc:
            raise RuleError(f"bad regular expression {expected!r}: {exc}") from exc
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    num = [m for m in mods if m in NUMERIC_MODS]
    if num:
        a, e = _to_float(actual), _to_float(expected)
        if a is None or e is None:
            return False
        return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[num[0]]
    if isinstance(expected, bool) or isinstance(actual, bool):
        return str(actual).lower() == str(expected).lower()
    if isinstance(expected, (int, float)) and not isinstance(actual, str):
        return _to_float(actual) == float(expected)
    mode = next((m for m in mods if m in STRING_MODS), "exact")
    return _wildcard_regex(str(expected), mode).fullmatch(str(actual)) is not None


def match_values(actual, expected, mods: list[str]) -> bool:
    """Match an event value against one expected value or a list of them.

    If the event value is itself a list, the condition holds when any element matches.
    """
    if "exists" in mods:
        present = actual is not None and actual != ""
        return present == bool(expected)
    expected_list = expected if isinstance(expected, list) else [expected]
    actual_list = actual if isinstance(actual, list) else [actual]

    def hit(exp) -> bool:
        return any(_match_one(a, exp, mods) for a in actual_list)

    if "all" in mods:
        return all(hit(e) for e in expected_list)
    return any(hit(e) for e in expected_list)
