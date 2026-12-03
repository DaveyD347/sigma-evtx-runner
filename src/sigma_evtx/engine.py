"""Run a :class:`RuleSet` over events: single-event matching, then correlation.

Matching is indexed so each event is only tested against rules whose logsource can
apply to it: rules are bucketed by channel and event ID once, and the candidate list
for each ``(channel, event_id)`` pair is computed on first use and cached.

Correlation rules run after every event has been seen, over the matches sorted by
time, so logs from several hosts and files can be scanned together in any order.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .events import Event, FieldValue
from .sigma.logsource import Target
from .sigma.rules import CorrelationRule, RuleMeta, RuleSet, SigmaRule, level_rank, rule_index

log = logging.getLogger(__name__)

MAX_EVIDENCE = 50


@dataclass
class Hit:
    """One reportable result: a single-event detection or a correlation."""

    rule: RuleMeta
    kind: str  # "detection" or "correlation"
    level: str
    first_seen: datetime
    last_seen: datetime
    events: list[Event]
    event_count: int
    fields: dict[str, str] = field(default_factory=dict)
    correlation_type: str | None = None
    summary: str = ""

    @property
    def computers(self) -> list[str]:
        return sorted({e.computer for e in self.events if e.computer})

    @property
    def rank(self) -> int:
        return level_rank(self.level)


@dataclass
class ScanStats:
    events: int = 0
    events_in_scope: int = 0
    rule_evaluations: int = 0
    first_event: datetime | None = None
    last_event: datetime | None = None
    computers: set[str] = field(default_factory=set)
    channels: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    rule_errors: dict[str, str] = field(default_factory=dict)


@dataclass
class ScanResult:
    hits: list[Hit]
    stats: ScanStats
    ruleset: RuleSet

    def counts_by_level(self) -> dict[str, int]:
        counts = {level: 0 for level in ("critical", "high", "medium", "low", "informational")}
        for hit in self.hits:
            counts[hit.level] = counts.get(hit.level, 0) + 1
        return counts


@dataclass
class _Item:
    """Something a correlation can count: a rule match or a lower-level correlation hit."""

    timestamp: datetime
    ref: str  # the reference (id or name) it satisfies in the correlation's rule list
    view: Any  # object with lookup(), or None for correlation hits
    group: dict[str, str]
    events: list[Event]


class Engine:
    def __init__(self, ruleset: RuleSet):
        self.ruleset = ruleset
        self._by_channel: dict[str, list[SigmaRule]] = defaultdict(list)
        self._any_channel: list[SigmaRule] = []
        for rule in ruleset.rules:
            channels: set[str] = set()
            for target in rule.targets:
                if target.channels is None:
                    channels = set()
                    self._any_channel.append(rule)
                    break
                channels |= target.channels
            for channel in channels:
                self._by_channel[channel].append(rule)
        self._candidates: dict[tuple[str, int], list[tuple[SigmaRule, tuple[Target, ...]]]] = {}

    def candidates(self, channel: str, event_id: int) -> list[tuple[SigmaRule, tuple[Target, ...]]]:
        """Rules (with the targets that accept it) that can apply to this channel and event ID."""
        key = (channel.lower(), event_id)
        cached = self._candidates.get(key)
        if cached is None:
            cached = []
            for rule in dict.fromkeys((*self._by_channel.get(key[0], ()), *self._any_channel)):
                ids = rule.detection.event_ids
                if ids is not None and event_id not in ids:
                    continue
                targets = tuple(t for t in rule.targets if t.accepts(channel, event_id))
                if targets:
                    cached.append((rule, targets))
            self._candidates[key] = cached
        return cached

    # --------------------------------------------------------------------------------
    def scan(self, events: Iterable[Event]) -> ScanResult:
        stats = ScanStats()
        matches: dict[str, list[tuple[Event, Any]]] = defaultdict(list)
        seen: set[tuple[str, str, int | None, int, datetime]] = set()
        for event in events:
            if event.record_id is not None:  # the same record exported twice (EVTX + JSON, overlapping copies)
                key = (event.computer.lower(), event.channel.lower(), event.record_id, event.event_id, event.timestamp)
                if key in seen:
                    continue
                seen.add(key)
            stats.events += 1
            stats.channels[event.channel or "(none)"] += 1
            if event.computer:
                stats.computers.add(event.computer)
            if stats.first_event is None or event.timestamp < stats.first_event:
                stats.first_event = event.timestamp
            if stats.last_event is None or event.timestamp > stats.last_event:
                stats.last_event = event.timestamp
            rules = self.candidates(event.channel, event.event_id)
            if rules:
                stats.events_in_scope += 1
            stats.rule_evaluations += len(rules)
            for rule, targets in rules:
                try:
                    view = rule.match_targets(event, targets)
                except Exception as exc:  # one broken rule must not stop the scan
                    stats.rule_errors.setdefault(rule.meta.key, f"{type(exc).__name__}: {exc}")
                    continue
                if view is not None:
                    matches[rule.meta.key].append((event, view))

        hits, suppressed = self._correlate(matches)
        for rule in self.ruleset.rules:
            if rule.meta.key in suppressed:
                continue
            for event, view in matches.get(rule.meta.key, ()):
                hits.append(self._detection_hit(rule, event, view))
        hits.sort(key=lambda h: (h.first_seen, -h.rank, h.rule.title))
        return ScanResult(hits, stats, self.ruleset)

    @staticmethod
    def _detection_hit(rule: SigmaRule, event: Event, view: Any) -> Hit:
        wanted = [*rule.meta.fields, *rule.detection.fields()]
        shown: dict[str, str] = {}
        for name in wanted:
            if name in shown or name in ("EventID", "Channel", "Provider_Name"):
                continue
            value = view.lookup(name)
            if value not in (None, "", []):
                shown[name] = _flat(value)
        return Hit(
            rule.meta,
            "detection",
            (rule.meta.level or "medium").lower(),
            event.timestamp,
            event.timestamp,
            [event],
            1,
            shown,
        )

    # --- Correlation ----------------------------------------------------------------------
    def _correlate(self, matches: dict[str, list[tuple[Event, Any]]]) -> tuple[list[Hit], set[str]]:
        index = rule_index(self.ruleset)
        results: dict[str, list[_Item]] = {}  # correlation key -> its hits as items for parents
        hits: list[Hit] = []
        suppressed: set[str] = set()
        generated: set[str] = set()
        for corr in self.ruleset.correlations:
            for ref in corr.rules:
                child = index[ref]
                # Detection rules that only feed a correlation are not reported on their own
                # (Sigma's default, ``generate: false``). Correlations always are: an
                # intermediate one such as "password spray" is worth seeing even when the
                # chain above it never completes.
                if isinstance(child, SigmaRule):
                    (generated if corr.generate else suppressed).add(child.meta.key)
        suppressed -= generated

        def run(corr: CorrelationRule) -> list[_Item]:
            if corr.meta.key in results:
                return results[corr.meta.key]
            items: list[_Item] = []
            for ref in corr.rules:
                child = index[ref]
                if isinstance(child, CorrelationRule):
                    for item in run(child):
                        items.append(_Item(item.timestamp, ref, None, item.group, item.events))
                else:
                    for event, view in matches.get(child.meta.key, ()):
                        items.append(_Item(event.timestamp, ref, view, {}, [event]))
            items.sort(key=lambda i: i.timestamp)
            found = list(self._evaluate(corr, items, index))
            results[corr.meta.key] = [_Item(h.last_seen, corr.meta.key, None, dict(h.fields), h.events) for h in found]
            for hit in found:
                hit.level = (corr.meta.level or self._max_level(corr, index)).lower()
            hits.extend(found)
            return results[corr.meta.key]

        for corr in self.ruleset.correlations:
            run(corr)
        return hits, suppressed

    @staticmethod
    def _max_level(corr: CorrelationRule, index: dict[str, Any]) -> str:
        levels = [index[r].meta.level or "medium" for r in corr.rules]
        return max(levels, key=level_rank)

    def _evaluate(self, corr: CorrelationRule, items: list[_Item], index: dict[str, Any]) -> Iterable[Hit]:
        groups: dict[tuple[str, ...], list[_Item]] = defaultdict(list)
        for item in items:
            groups[self._group_key(corr, item, index)].append(item)
        for key, members in groups.items():
            group = dict(zip(corr.group_by, key, strict=True))
            if corr.type == "temporal_ordered":
                yield from self._ordered(corr, members, group)
            else:
                yield from self._windowed(corr, members, group)

    @staticmethod
    def _group_key(corr: CorrelationRule, item: _Item, index: dict[str, Any]) -> tuple[str, ...]:
        names = {item.ref}
        target = index.get(item.ref)
        if target is not None:
            names |= {n for n in (target.meta.id, target.meta.name) if n}
        values = []
        for field_name in corr.group_by:
            alias = corr.aliases.get(field_name, {})
            actual = next((alias[n] for n in names if n in alias), field_name)
            if item.view is not None:
                values.append(_flat(item.view.lookup(actual)))
            else:
                values.append(item.group.get(actual, item.group.get(field_name, "")))
        return tuple(values)

    def _windowed(self, corr: CorrelationRule, members: list[_Item], group: dict[str, str]) -> Iterable[Hit]:
        """Count over time windows within one group.

        With only lower bounds (``gt``/``gte``) the window slides: each item opens a
        window, so a burst is found wherever it starts, and the scan resumes after a hit
        so one burst is reported once. Upper bounds (``lt``, ``lte``, ``eq``, ``neq``)
        would be satisfied by the tail of any burst under a sliding window, so those use
        consecutive fixed windows instead, each starting at the first item after the last.
        """
        sliding = set(corr.condition) <= {"gt", "gte"}
        i = 0
        while i < len(members):
            end = members[i].timestamp + corr.timespan
            j = i
            while j < len(members) and members[j].timestamp <= end:
                j += 1
            window = members[i:j]
            value, detail = self._measure(corr, window)
            if value is not None and _compare(value, corr.condition):
                yield self._correlation_hit(corr, window, group, detail)
                i = j
            else:
                i = i + 1 if sliding else j

    def _measure(self, corr: CorrelationRule, window: list[_Item]) -> tuple[int | None, str]:
        if corr.type == "event_count":
            return len(window), f"{len(window)} events"
        if corr.type == "value_count":
            values = set()
            for item in window:
                parts = [self._value(item, f) for f in corr.value_field]
                if all(p not in (None, "") for p in parts):
                    values.add(tuple(parts))
            label = "+".join(corr.value_field)
            return len(values), f"{len(values)} distinct {label} in {len(window)} events"
        refs = {item.ref for item in window}
        return len(refs), f"{len(refs)} of {len(corr.rules)} rules"

    @staticmethod
    def _value(item: _Item, field_name: str) -> str | None:
        if item.view is not None:
            raw = item.view.lookup(field_name)
            return None if raw is None else _flat(raw)
        return item.group.get(field_name)

    def _ordered(self, corr: CorrelationRule, members: list[_Item], group: dict[str, str]) -> Iterable[Hit]:
        i = 0
        while i < len(members):
            if members[i].ref != corr.rules[0]:
                i += 1
                continue
            end = members[i].timestamp + corr.timespan
            chain = [members[i]]
            step = 1
            k = i + 1
            while k < len(members) and members[k].timestamp <= end and step < len(corr.rules):
                if members[k].ref == corr.rules[step]:
                    chain.append(members[k])
                    step += 1
                k += 1
            if step == len(corr.rules):
                yield self._correlation_hit(corr, chain, group, " -> ".join(corr.rules))
                i = k
            else:
                i += 1

    @staticmethod
    def _correlation_hit(corr: CorrelationRule, window: list[_Item], group: dict[str, str], detail: str) -> Hit:
        events: list[Event] = []
        total = 0
        for item in window:
            total += len(item.events)
            for event in item.events:
                if len(events) < MAX_EVIDENCE:
                    events.append(event)
        span = window[-1].timestamp - window[0].timestamp
        summary = f"{detail} within {_fmt_span(span)} (window {_fmt_span(corr.timespan)})"
        return Hit(
            corr.meta,
            "correlation",
            corr.meta.level or "medium",
            window[0].timestamp,
            window[-1].timestamp,
            events,
            total,
            {k: v for k, v in group.items()},
            corr.type,
            summary,
        )


def _compare(value: int, condition: dict[str, int]) -> bool:
    ops = {
        "gt": value.__gt__,
        "gte": value.__ge__,
        "lt": value.__lt__,
        "lte": value.__le__,
        "eq": value.__eq__,
        "neq": value.__ne__,
    }
    return all(ops[op](limit) for op, limit in condition.items())


def _flat(value: FieldValue | None) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return " | ".join(value)
    return value


def _fmt_span(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}m"
    if seconds < 172800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"
