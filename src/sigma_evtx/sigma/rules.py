"""Load and compile Sigma detection, correlation and filter rules from YAML.

A file may hold one rule or several YAML documents (``---``). Three document kinds
are recognised:

* **detection rules** (``detection:``), compiled into :class:`SigmaRule`
* **correlation rules** (``correlation:``), :class:`CorrelationRule`
* **global filters** (``filter:``), :class:`FilterRule`, which suppress matches of
  the rules they name (useful for tuning community rules without editing them)

Legacy rule collections that use ``action: global`` / ``reset`` / ``repeat`` are
expanded the way the old Sigma converter did.
"""

from __future__ import annotations

import copy
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from . import condition as cond
from .logsource import LogsourceError, MappedEvent, Target, resolve
from .values import FieldCondition, SigmaError, UnsupportedFeature, compile_field

log = logging.getLogger(__name__)

LEVELS = ("informational", "low", "medium", "high", "critical")
LEVEL_RANK = {name: i for i, name in enumerate(LEVELS)}
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")


def level_rank(level: str | None) -> int:
    return LEVEL_RANK.get((level or "medium").lower(), LEVEL_RANK["medium"])


# --- Detection --------------------------------------------------------------------------
@dataclass
class SearchIdentifier:
    """One named search (``selection_img: ...``): an OR of AND-ed field conditions."""

    name: str
    alternatives: list[list[FieldCondition]]

    def compile(self) -> Callable[[Any], bool]:
        conjunctions = [_conjunction([fc.matches for fc in conj]) for conj in self.alternatives]
        if len(conjunctions) == 1:
            return conjunctions[0]

        def any_alternative(event: Any) -> bool:
            for test in conjunctions:
                if test(event):
                    return True
            return False

        return any_alternative

    def matches(self, event: Any) -> bool:
        return self.compile()(event)

    def fields(self) -> set[str]:
        return {fc.field for conj in self.alternatives for fc in conj if fc.field}


def _conjunction(tests: list[Callable[[Any], bool]]) -> Callable[[Any], bool]:
    if len(tests) == 1:
        return tests[0]

    def all_fields(event: Any) -> bool:
        for test in tests:
            if not test(event):
                return False
        return True

    return all_fields


def compile_search(name: str, body: Any, placeholders: dict[str, list[str]] | None) -> SearchIdentifier:
    if isinstance(body, dict):
        return SearchIdentifier(name, [_compile_map(body, placeholders)])
    if isinstance(body, list):
        if body and all(isinstance(item, dict) for item in body):
            return SearchIdentifier(name, [_compile_map(item, placeholders) for item in body])
        if any(isinstance(item, dict | list) for item in body):
            raise SigmaError(f"search identifier {name!r} mixes maps and plain values")
        return SearchIdentifier(name, [[compile_field("", body, placeholders)]])
    if isinstance(body, str | int | float):
        return SearchIdentifier(name, [[compile_field("", [body], placeholders)]])
    raise SigmaError(f"search identifier {name!r} has an unsupported shape ({type(body).__name__})")


def _compile_map(body: dict[str, Any], placeholders: dict[str, list[str]] | None) -> list[FieldCondition]:
    if not body:
        raise SigmaError("empty detection map")
    return [compile_field(str(key), value, placeholders) for key, value in body.items()]


@dataclass
class Detection:
    searches: dict[str, SearchIdentifier]
    condition: cond.Node
    event_ids: frozenset[int] | None = None  # the only EventIDs that can match, when knowable

    def __post_init__(self) -> None:
        self.matches: Callable[[Any], bool] = cond.compile_node(
            self.condition, {name: search.compile() for name, search in self.searches.items()}
        )

    def fields(self) -> list[str]:
        seen: dict[str, None] = {}
        for name in sorted(cond.identifiers_in(self.condition)):
            for f in sorted(self.searches[name].fields()):
                seen.setdefault(f, None)
        return list(seen)


def compile_detection(detection: Any, placeholders: dict[str, list[str]] | None = None) -> Detection:
    if not isinstance(detection, dict):
        raise SigmaError("'detection' must be a map")
    raw_condition = detection.get("condition")
    if raw_condition is None:
        raise SigmaError("detection has no condition")
    if "timeframe" in detection:
        raise UnsupportedFeature("'timeframe' belongs to deprecated aggregations; use a correlation rule")
    searches = {
        str(name): compile_search(str(name), body, placeholders)
        for name, body in detection.items()
        if name != "condition"
    }
    if not searches:
        raise SigmaError("detection has no search identifiers")
    names = list(searches)
    if isinstance(raw_condition, list):  # deprecated: several conditions, OR-ed
        nodes = [cond.parse_condition(str(c), names) for c in raw_condition]
        node: cond.Node = nodes[0] if len(nodes) == 1 else cond.Or(tuple(nodes))
    else:
        node = cond.parse_condition(str(raw_condition), names)
    known = {str(name): _search_event_ids(body) for name, body in detection.items() if name != "condition"}
    return Detection(searches, node, _condition_event_ids(node, known))


def _search_event_ids(body: Any) -> frozenset[int] | None:
    """EventIDs a search requires (plain ``EventID: x`` or a list), or None if it does not pin them."""
    maps = [body] if isinstance(body, dict) else body if isinstance(body, list) else []
    if not maps or not all(isinstance(m, dict) for m in maps):
        return None
    ids: set[int] = set()
    for item in maps:
        value = item.get("EventID")
        values = value if isinstance(value, list) else [value]
        try:
            ids |= {int(v) for v in values if not isinstance(v, bool)}
        except (TypeError, ValueError):
            return None
        if value is None or len(ids) == 0:
            return None
    return frozenset(ids)


def _condition_event_ids(node: cond.Node, known: dict[str, frozenset[int] | None]) -> frozenset[int] | None:
    """Statically narrow a condition to the EventIDs it can match (None = any).

    Used to index service-based rules (``service: security``) by event ID, so a 4624
    is not tested against every Security rule. Only positive requirements count:
    anything under ``not`` is ignored, an AND takes the narrowest known side, and an
    OR is only narrowed when every branch is.
    """
    if isinstance(node, cond.Ident):
        return known.get(node.name)
    if isinstance(node, cond.Not):
        return None
    if isinstance(node, cond.Quantified):
        parts = [known.get(n) for n in node.names]
        require_all = node.require_all
    else:
        parts = [_condition_event_ids(n, known) for n in node.operands]
        require_all = isinstance(node, cond.And)
    if require_all:
        narrowed = [p for p in parts if p is not None]
        if not narrowed:
            return None
        result = narrowed[0]
        for p in narrowed[1:]:
            result = result & p
        return result
    if any(p is None for p in parts):
        return None
    return frozenset().union(*parts)  # type: ignore[arg-type]


# --- Rule models -----------------------------------------------------------------------
@dataclass
class RuleMeta:
    title: str
    id: str | None = None
    name: str | None = None
    status: str | None = None
    level: str | None = None
    description: str = ""
    author: str = ""
    date: str | None = None
    modified: str | None = None
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    path: str = ""

    @property
    def key(self) -> str:
        return self.id or self.name or f"{self.path}:{self.title}"

    @property
    def attack(self) -> list[str]:
        """ATT&CK technique IDs from the tags (``attack.t1059.001`` -> ``T1059.001``)."""
        out = []
        for tag in self.tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag.lower())
            if m:
                out.append(m.group(1).upper())
        return out

    @property
    def tactics(self) -> list[str]:
        known = {
            "reconnaissance",
            "resource_development",
            "initial_access",
            "execution",
            "persistence",
            "privilege_escalation",
            "defense_evasion",
            "credential_access",
            "discovery",
            "lateral_movement",
            "collection",
            "command_and_control",
            "exfiltration",
            "impact",
        }
        out = []
        for tag in self.tags:
            name = tag.lower().removeprefix("attack.").replace("-", "_")
            if tag.lower().startswith("attack.") and name in known:
                out.append(name)
        return out


@dataclass(eq=False)
class SigmaRule:
    meta: RuleMeta
    logsource: dict[str, Any]
    targets: tuple[Target, ...]
    detection: Detection
    filters: list[Detection] = field(default_factory=list)

    def match(self, event: Any) -> Any | None:
        """Return the (possibly field-mapped) event view when the rule matches, else None."""
        return self.match_targets(event, [t for t in self.targets if t.accepts(event.channel, event.event_id)])

    def match_targets(self, event: Any, targets: Iterable[Target]) -> Any | None:
        """Like :meth:`match`, for targets already known to accept the event."""
        for target in targets:
            view = MappedEvent(event, target.field_map) if target.field_map else event
            if self.detection.matches(view):
                if self.filters and any(f.matches(view) for f in self.filters):
                    continue
                return view
        return None


@dataclass
class CorrelationRule:
    meta: RuleMeta
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: timedelta
    condition: dict[str, Any]
    aliases: dict[str, dict[str, str]] = field(default_factory=dict)
    generate: bool = False
    value_field: list[str] = field(default_factory=list)


@dataclass
class FilterRule:
    meta: RuleMeta
    rules: list[str]
    logsource: dict[str, Any]
    detection: Detection


@dataclass
class Problem:
    """A rule that could not be used, and why."""

    path: str
    title: str
    reason: str
    kind: str  # "unsupported", "not-applicable", "invalid"


@dataclass
class RuleSet:
    rules: list[SigmaRule] = field(default_factory=list)
    correlations: list[CorrelationRule] = field(default_factory=list)
    filters: list[FilterRule] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    skipped_status: int = 0

    def summary(self) -> dict[str, int]:
        counts = {
            "detection": len(self.rules),
            "correlation": len(self.correlations),
            "filter": len(self.filters),
            "skipped_by_status": self.skipped_status,
        }
        for problem in self.problems:
            counts[problem.kind] = counts.get(problem.kind, 0) + 1
        return counts


# --- Loading ---------------------------------------------------------------------------
CORRELATION_TYPES = {"event_count", "value_count", "temporal", "temporal_ordered"}
_TIMESPAN = re.compile(r"^(\d+)([smhdwMy])$")


def parse_timespan(text: Any) -> timedelta:
    match = _TIMESPAN.match(str(text).strip())
    if not match:
        raise SigmaError(f"bad timespan {text!r} (expected e.g. 30s, 5m, 1h, 2d)")
    number, unit = int(match.group(1)), match.group(2)
    seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "M": 2_592_000, "y": 31_536_000}[unit]
    return timedelta(seconds=number * seconds)


def _str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, date | datetime):
        return value.isoformat()
    return str(value)


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def _meta(doc: dict[str, Any], path: str) -> RuleMeta:
    return RuleMeta(
        title=str(doc.get("title") or Path(path).stem),
        id=_str(doc.get("id")),
        name=_str(doc.get("name")),
        status=_str(doc.get("status")),
        level=_str(doc.get("level")),
        description=str(doc.get("description") or "").strip(),
        author=str(doc.get("author") or ""),
        date=_str(doc.get("date")),
        modified=_str(doc.get("modified")),
        tags=_str_list(doc.get("tags")),
        references=_str_list(doc.get("references")),
        falsepositives=_str_list(doc.get("falsepositives")),
        fields=_str_list(doc.get("fields")),
        path=path,
    )


def _deep_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def expand_collection(docs: list[Any]) -> Iterator[dict[str, Any]]:
    """Apply legacy ``action: global|reset|repeat`` semantics to a multi-document file."""
    glob: dict[str, Any] = {}
    previous: dict[str, Any] | None = None
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        action = doc.get("action")
        body = {k: v for k, v in doc.items() if k != "action"}
        if action == "global":
            glob = body
        elif action == "reset":
            glob = {}
        elif action == "repeat":
            if previous is None:
                raise SigmaError("'action: repeat' without a previous rule")
            previous = _deep_merge(previous, body)
            yield previous
        else:
            previous = _deep_merge(glob, body) if glob else body
            yield previous


def iter_rule_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            yield from sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".yml", ".yaml"))
        elif p.is_file():
            yield p
        else:
            raise FileNotFoundError(f"no such rule file or directory: {p}")


_BaseLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # libyaml when available: ~5x faster


class _Loader(_BaseLoader):  # type: ignore[valid-type, misc]
    """Safe loader that keeps timestamps as strings (Sigma dates are just labels)."""


_Loader.yaml_implicit_resolvers = {
    key: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_rules(
    paths: Iterable[str | Path],
    *,
    statuses: Iterable[str] | None = None,
    placeholders: dict[str, list[str]] | None = None,
) -> RuleSet:
    """Load every rule under ``paths``.

    ``statuses`` limits detection rules by ``status`` (rules without a status always
    load). Rules that cannot run are recorded in :attr:`RuleSet.problems` rather than
    raising, so one odd rule never stops a scan.
    """
    allowed = {s.lower() for s in statuses} if statuses is not None else None
    ruleset = RuleSet()
    for path in iter_rule_files(paths):
        try:
            docs = list(yaml.load_all(path.read_text(encoding="utf-8-sig"), Loader=_Loader))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            ruleset.problems.append(Problem(str(path), path.stem, f"YAML error: {exc}".splitlines()[0], "invalid"))
            continue
        try:
            documents = list(expand_collection(docs))
        except SigmaError as exc:
            ruleset.problems.append(Problem(str(path), path.stem, str(exc), "invalid"))
            continue
        for doc in documents:
            _load_document(doc, str(path), ruleset, allowed, placeholders)
    _attach_filters(ruleset, placeholders)
    _check_correlations(ruleset)
    return ruleset


def _load_document(
    doc: dict[str, Any],
    path: str,
    ruleset: RuleSet,
    allowed: set[str] | None,
    placeholders: dict[str, list[str]] | None,
) -> None:
    meta = _meta(doc, path)
    try:
        if "correlation" in doc:
            ruleset.correlations.append(compile_correlation(doc, meta))
        elif "filter" in doc:
            ruleset.filters.append(compile_filter(doc, meta, placeholders))
        elif "detection" in doc:
            if allowed is not None and meta.status and meta.status.lower() not in allowed:
                ruleset.skipped_status += 1
                return
            logsource = doc.get("logsource") or {}
            if not isinstance(logsource, dict):
                raise SigmaError("'logsource' must be a map")
            try:
                targets = resolve(logsource)
            except LogsourceError as exc:
                ruleset.problems.append(Problem(path, meta.title, str(exc), "not-applicable"))
                return
            detection = compile_detection(doc["detection"], placeholders)
            ruleset.rules.append(SigmaRule(meta, logsource, targets, detection))
        else:
            raise SigmaError("document has no detection, correlation or filter section")
    except UnsupportedFeature as exc:
        ruleset.problems.append(Problem(path, meta.title, str(exc), "unsupported"))
    except SigmaError as exc:
        ruleset.problems.append(Problem(path, meta.title, str(exc), "invalid"))


def compile_correlation(doc: dict[str, Any], meta: RuleMeta) -> CorrelationRule:
    body = doc["correlation"]
    if not isinstance(body, dict):
        raise SigmaError("'correlation' must be a map")
    ctype = str(body.get("type", "")).lower()
    if ctype not in CORRELATION_TYPES:
        if ctype in ("value_sum", "value_avg", "value_percentile"):
            raise UnsupportedFeature(f"correlation type '{ctype}' is not supported yet")
        raise SigmaError(f"unknown correlation type {ctype!r}")
    rules = _str_list(body.get("rules"))
    if not rules:
        raise SigmaError("correlation has no 'rules'")
    if "timespan" not in body and "timeframe" not in body:
        raise SigmaError("correlation has no 'timespan'")
    timespan = parse_timespan(body.get("timespan", body.get("timeframe")))
    raw_condition = body.get("condition")
    condition: dict[str, Any] = {}
    value_field: list[str] = []
    if raw_condition is None:
        if ctype in ("event_count", "value_count"):
            raise SigmaError(f"{ctype} correlation needs a condition")
        condition = {"gte": len(rules)}
    elif isinstance(raw_condition, dict):
        for key, value in raw_condition.items():
            if key == "field":
                value_field = _str_list(value)
            elif key in ("gt", "gte", "lt", "lte", "eq", "neq"):
                condition[key] = int(value)
            else:
                raise SigmaError(f"unknown correlation condition operator {key!r}")
        if not condition:
            raise SigmaError("correlation condition has no comparison")
    else:
        raise SigmaError("correlation condition must be a map like {gte: 10}")
    if ctype == "value_count" and not value_field:
        raise SigmaError("value_count correlation needs condition.field")
    aliases = body.get("aliases") or {}
    if not isinstance(aliases, dict):
        raise SigmaError("'aliases' must be a map")
    return CorrelationRule(
        meta=meta,
        type=ctype,
        rules=rules,
        group_by=_str_list(body.get("group-by")),
        timespan=timespan,
        condition=condition,
        aliases={str(k): {str(r): str(f) for r, f in (v or {}).items()} for k, v in aliases.items()},
        generate=bool(body.get("generate", doc.get("generate", False))),
        value_field=value_field,
    )


def compile_filter(doc: dict[str, Any], meta: RuleMeta, placeholders: dict[str, list[str]] | None) -> FilterRule:
    body = doc["filter"]
    if not isinstance(body, dict):
        raise SigmaError("'filter' must be a map")
    rules = _str_list(body.get("rules"))
    if not rules:
        raise SigmaError("filter has no 'rules'")
    detection = {k: v for k, v in body.items() if k != "rules"}
    return FilterRule(meta, rules, doc.get("logsource") or {}, compile_detection(detection, placeholders))


def _attach_filters(ruleset: RuleSet, placeholders: dict[str, list[str]] | None) -> None:
    by_ref = rule_index(ruleset)
    for flt in ruleset.filters:
        for ref in flt.rules:
            target = by_ref.get(ref)
            if isinstance(target, SigmaRule):
                target.filters.append(flt.detection)
            else:
                log.info("filter %r: rule %r not loaded", flt.meta.title, ref)


def rule_index(ruleset: RuleSet) -> dict[str, SigmaRule | CorrelationRule]:
    index: dict[str, SigmaRule | CorrelationRule] = {}
    for item in [*ruleset.rules, *ruleset.correlations]:
        if item.meta.id:
            index[item.meta.id] = item
        if item.meta.name:
            index[item.meta.name] = item
    return index


def _check_correlations(ruleset: RuleSet) -> None:
    """Drop correlations that reference missing rules or form cycles."""
    changed = True
    while changed:
        changed = False
        index = rule_index(ruleset)
        for corr in list(ruleset.correlations):
            missing = [r for r in corr.rules if r not in index]
            if missing:
                ruleset.correlations.remove(corr)
                ruleset.problems.append(
                    Problem(
                        corr.meta.path,
                        corr.meta.title,
                        f"references rule(s) not loaded: {', '.join(missing)}",
                        "unsupported",
                    )
                )
                changed = True
    index = rule_index(ruleset)

    def visit(corr: CorrelationRule, stack: tuple[str, ...]) -> None:
        if corr.meta.key in stack:
            raise SigmaError("correlation cycle: " + " -> ".join([*stack, corr.meta.key]))
        for ref in corr.rules:
            child = index.get(ref)
            if isinstance(child, CorrelationRule):
                visit(child, (*stack, corr.meta.key))

    for corr in list(ruleset.correlations):
        try:
            visit(corr, ())
        except SigmaError as exc:
            ruleset.correlations.remove(corr)
            ruleset.problems.append(Problem(corr.meta.path, corr.meta.title, str(exc), "invalid"))
