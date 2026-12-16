"""Parse and evaluate a Sigma condition expression.

Grammar (lowest to highest precedence):
    expr   := term ('or' term)*
    term   := factor ('and' factor)*
    factor := 'not' factor | '(' expr ')' | quant | NAME
    quant  := ('1' | 'all' | N) 'of' (PATTERN | 'them')

PATTERN may end in * to select every selection whose name starts with it.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Callable, Union

from .modifiers import RuleError

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*.\-]+)")


def tokenize(text: str) -> list[str]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"cannot parse condition near {text[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return out


@dataclass
class Name:
    name: str


@dataclass
class Not:
    node: "Node"


@dataclass
class BinOp:
    op: str
    left: "Node"
    right: "Node"


@dataclass
class Quant:
    count: str  # "1", "all" or a number
    pattern: str  # selection name pattern or "them"


Node = Union[Name, Not, BinOp, Quant]


class _Parser:
    def __init__(self, tokens: list[str]):
        self.toks = tokens
        self.i = 0

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise RuleError("condition ended unexpectedly")
        self.i += 1
        return tok

    def expr(self) -> Node:
        node = self.term()
        while (self.peek() or "").lower() == "or":
            self.take()
            node = BinOp("or", node, self.term())
        return node

    def term(self) -> Node:
        node = self.factor()
        while (self.peek() or "").lower() == "and":
            self.take()
            node = BinOp("and", node, self.factor())
        return node

    def factor(self) -> Node:
        tok = self.take()
        low = tok.lower()
        if low == "not":
            return Not(self.factor())
        if tok == "(":
            node = self.expr()
            if self.take() != ")":
                raise RuleError("missing closing parenthesis in condition")
            return node
        if (low == "all" or tok.isdigit()) and (self.peek() or "").lower() == "of":
            self.take()
            return Quant(low, self.take())
        if low in ("and", "or", "of", ")"):
            raise RuleError(f"unexpected {tok!r} in condition")
        return Name(tok)


def parse(text: str) -> Node:
    if not text or not text.strip():
        raise RuleError("empty condition")
    p = _Parser(tokenize(text))
    node = p.expr()
    if p.peek() is not None:
        raise RuleError(f"unexpected {p.peek()!r} in condition")
    return node


def referenced(node: Node, names: list[str]) -> set[str]:
    """Selection names a condition can reach (used by lint)."""
    if isinstance(node, Name):
        return {node.name}
    if isinstance(node, Not):
        return referenced(node.node, names)
    if isinstance(node, BinOp):
        return referenced(node.left, names) | referenced(node.right, names)
    return set(_expand(node.pattern, names))


def _expand(pattern: str, names: list[str]) -> list[str]:
    if pattern == "them":
        return [n for n in names if not n.startswith("_")]
    return [n for n in names if fnmatch.fnmatchcase(n, pattern)]


def evaluate(node: Node, names: list[str], check: Callable[[str], bool]) -> bool:
    if isinstance(node, Name):
        if node.name not in names:
            raise RuleError(f"condition uses undefined selection {node.name!r}")
        return check(node.name)
    if isinstance(node, Not):
        return not evaluate(node.node, names, check)
    if isinstance(node, BinOp):
        if node.op == "and":
            return evaluate(node.left, names, check) and evaluate(node.right, names, check)
        return evaluate(node.left, names, check) or evaluate(node.right, names, check)
    targets = _expand(node.pattern, names)
    if not targets:
        raise RuleError(f"'{node.count} of {node.pattern}' matches no selection")
    hits = sum(1 for t in targets if check(t))
    if node.count == "all":
        return hits == len(targets)
    return hits >= int(node.count)
