"""Compile Sigma field conditions (``Field|mod1|mod2: values``) into fast matchers.

The Sigma value model, briefly:

* Plain strings match the whole field value, case-insensitively. ``*`` and ``?`` are
  wildcards; a backslash escapes ``*``, ``?`` or another backslash and is literal
  anywhere else. So ``\\cmd.exe`` is a plain path, while a wildcard that follows a
  backslash needs it doubled: ``C:\\Users\\\\*``.
* A list of values is OR-ed, unless the ``all`` modifier makes it AND.
* Modifiers are applied left to right. Transformations (``windash``, ``wide``,
  ``base64offset``, ``expand`` ...) turn one value into one or more concrete patterns;
  match-type modifiers (``contains``, ``startswith``, ``re``, ``cidr``, ``gt`` ...)
  decide how a pattern is compared against the field.
* ``null`` matches a missing or empty field.

Each rule value becomes a *group* of alternative patterns (``windash`` turns ``-enc``
into ``-enc`` OR ``/enc`` OR ...). A field condition matches when any group matches,
or every group with ``all``.
"""

from __future__ import annotations

import base64
import ipaddress
import itertools
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from ..events import FieldValue, parse_timestamp


class SigmaError(ValueError):
    """A rule is malformed."""


class UnsupportedFeature(SigmaError):
    """A rule is valid Sigma but uses something this runner cannot evaluate."""


class FieldSource(Protocol):
    def lookup(self, name: str) -> FieldValue | None: ...  # pragma: no cover


MATCH_TYPES = {"contains", "startswith", "endswith"}
TRANSFORMS = {"windash", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "expand"}
NUMERIC = {"gt", "gte", "lt", "lte"}
TIME_PARTS = {"minute", "hour", "day", "week", "month", "year"}
FLAGS = {"all", "cased", "neq", "fieldref", "exists", "cidr", "re", "i", "m", "s", "ignorecase", "multiline", "dotall"}
KNOWN_MODIFIERS = MATCH_TYPES | TRANSFORMS | NUMERIC | TIME_PARTS | FLAGS

_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


# --- Patterns -------------------------------------------------------------------------
class Pattern(Protocol):
    def test(self, value: str, source: FieldSource) -> bool: ...  # pragma: no cover


@dataclass(frozen=True)
class StringPattern:
    """Literal or wildcard comparison with a match type."""

    kind: str  # "eq", "contains", "startswith", "endswith" or "regex"
    needle: str
    regex: re.Pattern[str] | None
    cased: bool

    def test(self, value: str, source: FieldSource) -> bool:
        if self.regex is not None:
            return self.regex.fullmatch(value) is not None
        hay = value if self.cased else value.lower()
        if self.kind == "eq":
            return hay == self.needle
        if self.kind == "contains":
            return self.needle in hay
        if self.kind == "startswith":
            return hay.startswith(self.needle)
        return hay.endswith(self.needle)


@dataclass(frozen=True)
class RegexPattern:
    regex: re.Pattern[str]

    def test(self, value: str, source: FieldSource) -> bool:
        return self.regex.search(value) is not None


@dataclass(frozen=True)
class CidrPattern:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network

    def test(self, value: str, source: FieldSource) -> bool:
        try:
            address = ipaddress.ip_address(value.strip().strip("[]").split("%")[0])
        except ValueError:
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped and self.network.version == 4:
            address = address.ipv4_mapped
        return address.version == self.network.version and address in self.network


@dataclass(frozen=True)
class NumericPattern:
    op: str
    number: float

    def test(self, value: str, source: FieldSource) -> bool:
        parsed = to_number(value)
        if parsed is None:
            return False
        return {
            "gt": parsed > self.number,
            "gte": parsed >= self.number,
            "lt": parsed < self.number,
            "lte": parsed <= self.number,
            "eq": parsed == self.number,
        }[self.op]


@dataclass(frozen=True)
class FieldRefPattern:
    """Compare against another field of the same event (``fieldref`` modifier)."""

    other: str
    kind: str
    cased: bool

    def test(self, value: str, source: FieldSource) -> bool:
        other = source.lookup(self.other)
        if other is None:
            return False
        others = other if isinstance(other, list) else [other]
        hay = value if self.cased else value.lower()
        for item in others:
            needle = item if self.cased else item.lower()
            if (
                (self.kind == "eq" and hay == needle)
                or (self.kind == "contains" and needle in hay)
                or (self.kind == "startswith" and hay.startswith(needle))
                or (self.kind == "endswith" and hay.endswith(needle))
            ):
                return True
        return False


def to_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, int | float):
        return float(value)
    text = str(value).strip()
    try:
        if text.lower().startswith(("0x", "-0x")):
            return float(int(text, 16))
        return float(text)
    except ValueError:
        return None


# --- Sigma string handling ------------------------------------------------------------
def tokenize_sigma_string(text: str) -> list[str]:
    """Split a Sigma string into literal characters and the wildcard tokens ``*`` / ``?``.

    Wildcards are returned as the sentinels ``"\\0*"`` and ``"\\0?"`` so an escaped
    ``\\*`` (a literal star) stays distinguishable from a wildcard.
    """
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(text[i + 1])
            i += 2
            continue
        if ch in "*?":
            out.append("\0" + ch)
        else:
            out.append(ch)
        i += 1
    return out


def escape_sigma(text: str) -> str:
    """Escape a literal so that it survives :func:`tokenize_sigma_string` unchanged."""
    return re.sub(r"([*?\\])", r"\\\1", text)


def string_pattern(tokens: list[str], kind: str, cased: bool) -> StringPattern:
    if kind == "contains":
        tokens = ["\0*", *tokens, "\0*"]
        kind = "eq"
    elif kind == "startswith":
        tokens = [*tokens, "\0*"]
        kind = "eq"
    elif kind == "endswith":
        tokens = ["\0*", *tokens]
        kind = "eq"
    # Collapse leading/trailing stars into a fast match type where possible.
    stripped = list(tokens)
    lead = trail = False
    while stripped and stripped[0] == "\0*":
        stripped.pop(0)
        lead = True
    while stripped and stripped[-1] == "\0*":
        stripped.pop()
        trail = True
    if not any(t in ("\0*", "\0?") for t in stripped):
        literal = "".join(stripped)
        needle = literal if cased else literal.lower()
        if lead and trail:
            fast = "contains"
        elif lead:
            fast = "endswith"
        elif trail:
            fast = "startswith"
        else:
            fast = "eq"
        return StringPattern(fast, needle, None, cased)
    parts = []
    for token in tokens:
        if token == "\0*":
            parts.append(".*")
        elif token == "\0?":
            parts.append(".")
        else:
            parts.append(re.escape(token))
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    return StringPattern("regex", "", re.compile("".join(parts), flags), cased)


def windash_variants(text: str) -> list[str]:
    """Every permutation of dash-like characters at positions holding ``-`` or ``/``."""
    positions = [i for i, ch in enumerate(text) if ch in _DASHES]
    if not positions:
        return [text]
    if len(positions) > 6:  # 5**7 variants would be silly; vary all dashes together instead
        return [re.sub("[" + re.escape("".join(_DASHES)) + "]", d, text) for d in _DASHES]
    variants = []
    for combo in itertools.product(_DASHES, repeat=len(positions)):
        chars = list(text)
        for pos, dash in zip(positions, combo, strict=True):
            chars[pos] = dash
        variants.append("".join(chars))
    return variants


def base64offset_variants(raw: bytes) -> list[str]:
    """The three stable base64 fragments of ``raw`` at byte offsets 0, 1 and 2."""
    start = (0, 2, 3)
    end = (None, -3, -2)
    out = []
    for i in range(3):
        encoded = base64.b64encode(i * b" " + raw)
        out.append(encoded[start[i] : end[(len(raw) + i) % 3]].decode("ascii"))
    return out


# --- Compiled field condition ---------------------------------------------------------
def _fast_test(patterns: list[StringPattern]) -> Callable[[str], bool]:
    """Build one predicate for an all-literal, case-insensitive OR of patterns.

    It uses C-level string operations (set membership, ``str.startswith`` with a
    tuple, one alternation regex for many substrings) and only the checks the
    patterns need, which keeps the common case to a single call per value.
    """
    eq = frozenset(p.needle for p in patterns if p.kind == "eq")
    starts = tuple(p.needle for p in patterns if p.kind == "startswith")
    ends = tuple(p.needle for p in patterns if p.kind == "endswith")
    needles = [p.needle for p in patterns if p.kind == "contains"]
    checks: list[Callable[[str], bool]] = []
    if eq:
        checks.append(eq.__contains__)
    if starts:
        checks.append(lambda v: v.startswith(starts))
    if ends:
        checks.append(lambda v: v.endswith(ends))
    if len(needles) == 1:
        needle = needles[0]
        checks.append(lambda v: needle in v)
    elif needles:
        search = re.compile("|".join(re.escape(n) for n in sorted(needles, key=len, reverse=True))).search
        checks.append(lambda v: search(v) is not None)
    if len(checks) == 1:
        return checks[0]
    return lambda v: any(check(v) for check in checks)


def _is_fast(pattern: Pattern) -> bool:
    return isinstance(pattern, StringPattern) and pattern.regex is None and not pattern.cased


@dataclass
class FieldCondition:
    """One ``Field|modifiers: values`` entry of a detection map."""

    field: str | None  # None: keyword search over every value
    groups: list[list[Pattern]]
    match_all: bool = False
    null: bool = False  # the value list was just ``null``
    exists: bool | None = None
    negate: bool = False
    extract: Callable[[str], str | None] | None = None  # time part modifiers

    def __post_init__(self) -> None:
        # An OR of literal patterns is by far the most common shape; give it a fast path.
        flat = [p for group in self.groups for p in group]
        simple = self.extract is None and self.exists is None and not self.null and not self.match_all
        if flat and simple and all(map(_is_fast, flat)):
            self.matches = self._compile_fast(_fast_test(flat))  # type: ignore[arg-type, method-assign]

    def _compile_fast(self, test: Callable[[str], bool]) -> Callable[[Any], bool]:
        field, negate = self.field, self.negate

        def fast_matches(event: Any) -> bool:
            lowered = event.lookup_lower(field)
            if lowered is None:
                return negate
            for value in lowered:
                if test(value):
                    return not negate
            return negate

        return fast_matches

    def matches(self, event: Any) -> bool:
        if self.field is None:
            values = list(event.values())
        else:
            raw = event.lookup(self.field)
            if self.exists is not None:
                return (raw is not None) == self.exists
            if self.null:
                return raw is None or raw == "" or raw == []
            if raw is None:
                return self.negate
            values = raw if isinstance(raw, list) else [raw]
        if self.extract is not None:
            values = [v for v in (self.extract(x) for x in values) if v is not None]
        result = self._test(values, event)
        return not result if self.negate else result

    def _test(self, values: Sequence[str], event: Any) -> bool:
        def group_ok(group: list[Pattern]) -> bool:
            return any(p.test(v, event) for p in group for v in values)

        if self.match_all:
            return all(group_ok(g) for g in self.groups)
        return any(group_ok(g) for g in self.groups)


def _time_extractor(part: str) -> Callable[[str], str | None]:
    def extract(value: str) -> str | None:
        try:
            dt: datetime = parse_timestamp(value)
        except ValueError:
            return None
        if part == "week":
            return str(dt.isocalendar()[1])
        return str(getattr(dt, part))

    return extract


def compile_field(key: str, value: Any, placeholders: dict[str, list[str]] | None = None) -> FieldCondition:
    """Compile one detection map entry. ``key`` is ``Field|mod|mod`` (field may be empty)."""
    field_name, *modifiers = key.split("|")
    field = field_name or None
    unknown = [m for m in modifiers if m not in KNOWN_MODIFIERS]
    if unknown:
        raise UnsupportedFeature(f"unknown modifier(s) {', '.join(unknown)} on {key!r}")
    mods = set(modifiers)
    if mods & {"contains", "startswith", "endswith"} and len(mods & MATCH_TYPES) > 1:
        raise SigmaError(f"conflicting match modifiers on {key!r}")

    values = value if isinstance(value, list) else [value]
    if "exists" in mods:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise SigmaError(f"'exists' needs a single true/false value on {key!r}")
        return FieldCondition(field, [], exists=values[0])
    if field is not None and values == [None]:
        return FieldCondition(field, [], null=True)

    cased = "cased" in mods
    kind = next((m for m in modifiers if m in MATCH_TYPES), "eq")
    part = next((m for m in modifiers if m in TIME_PARTS), None)
    groups: list[list[Pattern]] = []
    for raw in values:
        if raw is None:
            raise UnsupportedFeature(f"null inside a value list on {key!r}")
        groups.append(_compile_value(raw, modifiers, kind, cased, key, placeholders))
    if field is None and kind == "eq" and not (mods & ({"re", "cidr", "fieldref"} | NUMERIC)):
        # Keywords are full-text searches: an unmodified keyword may appear anywhere.
        groups = [[_as_contains(p) for p in group] for group in groups]
    return FieldCondition(
        field,
        groups,
        match_all="all" in mods,
        negate="neq" in mods,
        extract=_time_extractor(part) if part else None,
    )


def _as_contains(pattern: Pattern) -> Pattern:
    if isinstance(pattern, StringPattern) and pattern.kind == "eq" and pattern.regex is None:
        return StringPattern("contains", pattern.needle, None, pattern.cased)
    if isinstance(pattern, StringPattern) and pattern.regex is not None:
        flags = pattern.regex.flags
        return StringPattern("regex", "", re.compile(".*(?:" + pattern.regex.pattern + ").*", flags), pattern.cased)
    return pattern


def _compile_value(
    raw: Any, modifiers: list[str], kind: str, cased: bool, key: str, placeholders: dict[str, list[str]] | None
) -> list[Pattern]:
    mods = set(modifiers)
    numeric_op = next((m for m in modifiers if m in NUMERIC), None)
    if numeric_op:
        number = to_number(raw)
        if number is None:
            raise SigmaError(f"{numeric_op} needs a number, got {raw!r} on {key!r}")
        return [NumericPattern(numeric_op, number)]
    if isinstance(raw, bool):
        raw = "true" if raw else "false"
    if isinstance(raw, int | float) and not isinstance(raw, bool):
        if mods & (TRANSFORMS | {"re", "cidr"}):
            raw = str(raw)
        else:
            return [StringPattern("eq", str(raw), None, True), NumericPattern("eq", float(raw))]
    if not isinstance(raw, str):
        raise SigmaError(f"unsupported value type {type(raw).__name__} on {key!r}")

    if "re" in mods:
        flags = 0
        if mods & {"i", "ignorecase"}:
            flags |= re.IGNORECASE
        if mods & {"m", "multiline"}:
            flags |= re.MULTILINE
        if mods & {"s", "dotall"}:
            flags |= re.DOTALL
        try:
            return [RegexPattern(re.compile(raw, flags))]
        except re.error as exc:
            raise UnsupportedFeature(f"regex not supported by Python re on {key!r}: {exc}") from None
    if "cidr" in mods:
        try:
            return [CidrPattern(ipaddress.ip_network(raw.strip(), strict=False))]
        except ValueError as exc:
            raise SigmaError(f"bad CIDR {raw!r} on {key!r}: {exc}") from None
    if "fieldref" in mods:
        return [FieldRefPattern(raw, kind, cased)]

    # Transformations, in rule order. Each candidate is (text_or_bytes, is_literal):
    # once a value is encoded, wildcards are meaningless and the result is literal.
    candidates: list[tuple[str | bytes, bool]] = [(raw, False)]
    for mod in modifiers:
        if mod == "expand":
            candidates = [(c, lit) for text, lit in candidates for c in _expand(text, key, placeholders)]
        elif mod == "windash":
            candidates = [(v, lit) for text, lit in candidates for v in windash_variants(_as_text(text))]
        elif mod in ("wide", "utf16le"):
            candidates = [(_literal(text, lit).encode("utf-16-le"), True) for text, lit in candidates]
        elif mod == "utf16be":
            candidates = [(_literal(text, lit).encode("utf-16-be"), True) for text, lit in candidates]
        elif mod == "utf16":
            candidates = [(b"\xff\xfe" + _literal(text, lit).encode("utf-16-le"), True) for text, lit in candidates]
        elif mod == "base64":
            candidates = [(base64.b64encode(_as_bytes(text, lit)).decode("ascii"), True) for text, lit in candidates]
        elif mod == "base64offset":
            candidates = [(v, True) for text, lit in candidates for v in base64offset_variants(_as_bytes(text, lit))]
    patterns: list[Pattern] = []
    for text, literal in candidates:
        if isinstance(text, bytes):
            text, literal = text.decode("latin-1"), True
        tokens = list(text) if literal else tokenize_sigma_string(text)
        patterns.append(string_pattern(tokens, kind, cased))
    return patterns


def _as_text(value: str | bytes) -> str:
    return value.decode("latin-1") if isinstance(value, bytes) else value


def _literal(value: str | bytes, literal: bool) -> str:
    """The literal text of a (possibly wildcard-escaped) Sigma string."""
    if isinstance(value, bytes):
        return value.decode("latin-1")
    if literal:
        return value
    return "".join(t[1] if t.startswith("\0") else t for t in tokenize_sigma_string(value))


def _as_bytes(value: str | bytes, literal: bool) -> bytes:
    return value if isinstance(value, bytes) else _literal(value, literal).encode("utf-8")


_PLACEHOLDER = re.compile(r"%(\w+)%")


def _expand(text: str | bytes, key: str, placeholders: dict[str, list[str]] | None) -> list[str]:
    text = _as_text(text)
    names = _PLACEHOLDER.findall(text)
    if not names:
        return [text]
    missing = [n for n in names if not placeholders or n not in placeholders]
    if missing:
        raise UnsupportedFeature(
            f"placeholder(s) {', '.join('%' + n + '%' for n in missing)} not defined (pass --placeholders) on {key!r}"
        )
    assert placeholders is not None
    out = [text]
    for name in dict.fromkeys(names):
        out = [t.replace(f"%{name}%", v) for t in out for v in placeholders[name]]  # values may use wildcards
    return out
