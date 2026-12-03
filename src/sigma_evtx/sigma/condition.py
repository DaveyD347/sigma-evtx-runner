"""Parser and evaluator for Sigma detection conditions.

Grammar (lowest to highest precedence)::

    expr    := and_expr ("or" and_expr)*
    and_expr:= not_expr ("and" not_expr)*
    not_expr:= "not" not_expr | atom
    atom    := "(" expr ")" | quant "of" target | IDENTIFIER
    quant   := "1" | "any" | "all"
    target  := "them" | IDENTIFIER-PATTERN      (``*`` wildcards, e.g. selection_*)

``them`` covers every search identifier except those starting with an underscore.
The deprecated aggregation syntax (``selection | count() by X > 5``) is rejected
with a pointer to correlation rules.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .values import SigmaError, UnsupportedFeature


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Not:
    operand: Node


@dataclass(frozen=True)
class And:
    operands: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    operands: tuple[Node, ...]


@dataclass(frozen=True)
class Quantified:
    """``1 of X`` / ``all of X`` after the pattern has been resolved to identifiers."""

    require_all: bool
    names: tuple[str, ...]


Node = Ident | Not | And | Or | Quantified

_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def tokenize(text: str) -> list[str]:
    tokens = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            break
        tokens.append(match.group(1))
        pos = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], identifiers: list[str]):
        self.tokens = tokens
        self.pos = 0
        self.identifiers = identifiers

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaError("condition ended unexpectedly")
        self.pos += 1
        return token

    def parse(self) -> Node:
        node = self.expr()
        if self.peek() is not None:
            raise SigmaError(f"unexpected {self.peek()!r} in condition")
        return node

    def expr(self) -> Node:
        operands = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.take()
            operands.append(self.and_expr())
        return operands[0] if len(operands) == 1 else Or(tuple(operands))

    def and_expr(self) -> Node:
        operands = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.take()
            operands.append(self.not_expr())
        return operands[0] if len(operands) == 1 else And(tuple(operands))

    def not_expr(self) -> Node:
        if (self.peek() or "").lower() == "not":
            self.take()
            return Not(self.not_expr())
        return self.atom()

    def atom(self) -> Node:
        token = self.take()
        if token == "(":
            node = self.expr()
            if self.take() != ")":
                raise SigmaError("missing ')' in condition")
            return node
        if token == ")":
            raise SigmaError("unbalanced ')' in condition")
        lowered = token.lower()
        if lowered in ("1", "any", "all") and (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            return Quantified(lowered == "all", self.resolve(target))
        if lowered in ("and", "or", "of"):
            raise SigmaError(f"unexpected {token!r} in condition")
        if token not in self.identifiers:
            raise SigmaError(f"condition references unknown search identifier {token!r}")
        return Ident(token)

    def resolve(self, target: str) -> tuple[str, ...]:
        if target.lower() == "them":
            names = [n for n in self.identifiers if not n.startswith("_")]
        else:
            names = [n for n in self.identifiers if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaError(f"'of {target}' matches no search identifier")
        return tuple(names)


def parse_condition(text: str, identifiers: list[str]) -> Node:
    if "|" in text:
        raise UnsupportedFeature(
            "aggregation in condition ('| count() ...') is deprecated; use a correlation rule instead"
        )
    tokens = tokenize(text)
    if not tokens:
        raise SigmaError("empty condition")
    return _Parser(tokens, identifiers).parse()


def evaluate(node: Node, test: Callable[[str], bool]) -> bool:
    """Evaluate ``node``; ``test(name)`` says whether a search identifier matched."""
    if isinstance(node, Ident):
        return test(node.name)
    if isinstance(node, And):
        return all(evaluate(n, test) for n in node.operands)
    if isinstance(node, Or):
        return any(evaluate(n, test) for n in node.operands)
    if isinstance(node, Not):
        return not evaluate(node.operand, test)
    if node.require_all:
        return all(test(name) for name in node.names)
    return any(test(name) for name in node.names)


def compile_node(node: Node, searches: Mapping[str, Callable[[Any], bool]]) -> Callable[[Any], bool]:
    """Turn a condition tree into nested closures (much faster than re-walking the tree)."""
    if isinstance(node, Ident):
        return searches[node.name]
    if isinstance(node, Not):
        inner = compile_node(node.operand, searches)
        return lambda event: not inner(event)
    if isinstance(node, Quantified):
        parts = tuple(searches[name] for name in node.names)
    else:
        parts = tuple(compile_node(n, searches) for n in node.operands)
    if len(parts) == 1:
        return parts[0]
    if isinstance(node, And) or (isinstance(node, Quantified) and node.require_all):
        if len(parts) == 2:
            a, b = parts
            return lambda event: a(event) and b(event)

        def all_of(event: Any) -> bool:
            for part in parts:
                if not part(event):
                    return False
            return True

        return all_of
    if len(parts) == 2:
        a, b = parts
        return lambda event: a(event) or b(event)

    def any_of(event: Any) -> bool:
        for part in parts:
            if part(event):
                return True
        return False

    return any_of


def identifiers_in(node: Node) -> set[str]:
    if isinstance(node, Ident):
        return {node.name}
    if isinstance(node, Not):
        return identifiers_in(node.operand)
    if isinstance(node, Quantified):
        return set(node.names)
    out: set[str] = set()
    for operand in node.operands:
        out |= identifiers_in(operand)
    return out


def to_text(node: Node) -> str:
    """Render a parsed condition back to text (used in tests and ``rules --verbose``)."""
    if isinstance(node, Ident):
        return node.name
    if isinstance(node, Not):
        return f"not {to_text(node.operand)}"
    if isinstance(node, Quantified):
        return f"{'all' if node.require_all else '1'} of ({', '.join(node.names)})"
    joiner = " and " if isinstance(node, And) else " or "
    return "(" + joiner.join(to_text(n) for n in node.operands) + ")"


def evaluate_with(node: Node, results: Mapping[str, bool]) -> bool:
    return evaluate(node, results.__getitem__)
