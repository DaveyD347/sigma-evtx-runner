"""Correlation rules: event_count, value_count, temporal, temporal_ordered, chaining and aliases."""

from __future__ import annotations

import pytest

from sigma_evtx.engine import Engine
from sigma_evtx.sigma.rules import load_rules

from .conftest import make

BASE = """
title: Failed logon
id: 00000000-0000-0000-0000-000000004625
name: failed_logon
level: low
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection
---
title: Successful logon
name: success
level: informational
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4624}
  condition: selection
---
title: User created
name: user_created
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4720}
  condition: selection
---
title: Added to group
name: added
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4732}
  condition: selection
"""


def scan(write_rule, correlation: str, events, tmp_path):
    write_rule(BASE, "base.yml")
    write_rule(correlation, "corr.yml")
    ruleset = load_rules([tmp_path])
    assert not ruleset.problems, ruleset.problems
    return Engine(ruleset).scan(events).hits


def failures(n, ip="198.51.100.9", start=0, step=10, users=None):
    return [
        make(
            4625,
            start + i * step,
            record_id=1000 + start + i,
            IpAddress=ip,
            TargetUserName=(users[i] if users else "alice"),
        )
        for i in range(n)
    ]


EVENT_COUNT = """
title: Brute force
level: high
correlation:
  type: event_count
  rules: [failed_logon]
  group-by: [IpAddress]
  timespan: 2m
  condition: {gte: 5}
"""


def test_event_count(write_rule, tmp_path):
    hits = scan(write_rule, EVENT_COUNT, failures(6), tmp_path)
    corr = [h for h in hits if h.kind == "correlation"]
    assert len(corr) == 1
    assert corr[0].event_count == 6 and corr[0].fields == {"IpAddress": "198.51.100.9"}
    assert corr[0].level == "high"
    # The base rule only feeds the correlation, so it is not reported on its own.
    assert all(h.kind == "correlation" for h in hits)


def test_event_count_respects_window_and_groups(write_rule, tmp_path):
    spread = failures(6, step=60)  # 6 failures over 5 minutes: never 5 within 2m
    other = failures(3, ip="203.0.113.5", start=1) + failures(3, ip="203.0.113.6", start=2)
    assert scan(write_rule, EVENT_COUNT, spread + other, tmp_path) == []


def test_event_count_reports_separate_bursts(write_rule, tmp_path):
    events = failures(5) + failures(5, start=3600)
    assert len(scan(write_rule, EVENT_COUNT, events, tmp_path)) == 2


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("{gt: 5}", 1),
        ("{gt: 6}", 0),
        ("{lte: 6}", 1),
        ("{lt: 3}", 0),
        ("{eq: 6}", 1),
        ("{neq: 6}", 0),
        ("{gte: 4, lte: 8}", 1),
    ],
)
def test_condition_operators(write_rule, tmp_path, condition, expected):
    rule = EVENT_COUNT.replace("{gte: 5}", condition).replace("2m", "1h")
    assert len(scan(write_rule, rule, failures(6), tmp_path)) == expected


VALUE_COUNT = """
title: Password spray
name: spray
level: high
correlation:
  type: value_count
  rules: [00000000-0000-0000-0000-000000004625]
  group-by: [IpAddress]
  timespan: 10m
  condition:
    field: TargetUserName
    gte: 4
"""


def test_value_count_counts_distinct_values(write_rule, tmp_path):
    same_user = failures(10)
    assert scan(write_rule, VALUE_COUNT, same_user, tmp_path) == []
    spray = failures(5, users=["a", "b", "c", "d", "a"])
    (hit,) = scan(write_rule, VALUE_COUNT, spray, tmp_path)
    assert "4 distinct TargetUserName" in hit.summary


def test_temporal_ordered_chain_of_correlations(write_rule, tmp_path):
    chain = (
        VALUE_COUNT
        + """---
title: Spray then success
level: critical
correlation:
  type: temporal_ordered
  rules: [spray, success]
  group-by: [IpAddress]
  timespan: 30m
"""
    )
    spray = failures(5, users=["a", "b", "c", "d", "e"])
    success = [make(4624, 600, record_id=1, IpAddress="198.51.100.9", TargetUserName="e")]
    success_elsewhere = [make(4624, 600, record_id=2, IpAddress="192.0.2.1", TargetUserName="e")]
    hits = scan(write_rule, chain, spray + success + success_elsewhere, tmp_path)
    titles = sorted(h.rule.title for h in hits)
    # The intermediate correlation is still reported; the 4624 base rule is not.
    assert titles == ["Password spray", "Spray then success"]
    top = next(h for h in hits if h.rule.title == "Spray then success")
    assert top.level == "critical"
    assert top.event_count == 6


def test_temporal_ordered_needs_order(write_rule, tmp_path):
    rule = """
title: Created then added
correlation:
  type: temporal_ordered
  rules: [user_created, added]
  group-by: [TargetSid]
  timespan: 10m
"""
    right = [make(4720, 0, TargetSid="S-1"), make(4732, 60, TargetSid="S-1")]
    wrong = [make(4732, 0, TargetSid="S-2"), make(4720, 60, TargetSid="S-2")]
    late = [make(4720, 0, TargetSid="S-3"), make(4732, 3600, TargetSid="S-3")]
    hits = scan(write_rule, rule, right + wrong + late, tmp_path)
    assert [h.fields for h in hits] == [{"TargetSid": "S-1"}]
    assert hits[0].level == "medium"  # no level given: highest of the referenced rules (default medium)


def test_temporal_is_unordered_and_condition_defaults_to_all(write_rule, tmp_path):
    rule = """
title: Created and added
correlation:
  type: temporal
  rules: [user_created, added]
  group-by: [TargetSid]
  timespan: 10m
"""
    events = [make(4732, 0, TargetSid="S-2"), make(4720, 60, TargetSid="S-2"), make(4720, 0, TargetSid="S-9")]
    hits = scan(write_rule, rule, events, tmp_path)
    assert [h.fields for h in hits] == [{"TargetSid": "S-2"}]


def test_aliases_group_by_different_fields(write_rule, tmp_path):
    rule = """
title: Created then added (aliases)
correlation:
  type: temporal_ordered
  rules: [user_created, added]
  group-by: [account]
  aliases:
    account:
      user_created: TargetSid
      added: MemberSid
  timespan: 10m
"""
    events = [make(4720, 0, TargetSid="S-1-5-21-1"), make(4732, 30, MemberSid="S-1-5-21-1", TargetSid="S-1-5-32-544")]
    (hit,) = scan(write_rule, rule, events, tmp_path)
    assert hit.fields == {"account": "S-1-5-21-1"}


def test_generate_true_keeps_base_rule_hits(write_rule, tmp_path):
    rule = EVENT_COUNT.replace("correlation:", "correlation:\n  generate: true")
    hits = scan(write_rule, rule, failures(5), tmp_path)
    assert sum(h.kind == "detection" for h in hits) == 5
    assert sum(h.kind == "correlation" for h in hits) == 1


def test_events_from_several_files_are_correlated_in_time_order(write_rule, tmp_path):
    events = failures(5)
    assert len(scan(write_rule, EVENT_COUNT, list(reversed(events)), tmp_path)) == 1


def test_missing_reference_and_cycles_are_problems(write_rule, tmp_path):
    write_rule("""
title: Dangling
correlation: {type: event_count, rules: [nope], group-by: [x], timespan: 1m, condition: {gte: 1}}
---
title: A
name: a
correlation: {type: event_count, rules: [b], group-by: [x], timespan: 1m, condition: {gte: 1}}
---
title: B
name: b
correlation: {type: event_count, rules: [a], group-by: [x], timespan: 1m, condition: {gte: 1}}
---
title: Sum
correlation: {type: value_sum, rules: [a], group-by: [x], timespan: 1m, condition: {gte: 1}}
---
title: No condition
correlation: {type: event_count, rules: [a], group-by: [x], timespan: 1m}
""")
    ruleset = load_rules([tmp_path])
    assert ruleset.correlations == []
    reasons = [p.reason for p in ruleset.problems]
    assert any("not loaded: nope" in r for r in reasons)
    assert any("cycle" in r for r in reasons)
    assert any("value_sum" in r for r in reasons)
    assert any("needs a condition" in r for r in reasons)


def test_duplicate_records_are_counted_once(write_rule, tmp_path):
    events = failures(5)
    events_twice = events + [
        make(e.event_id, (e.timestamp - events[0].timestamp).total_seconds(), record_id=e.record_id, **e.data)
        for e in events
    ]
    (hit,) = scan(write_rule, EVENT_COUNT, events_twice, tmp_path)
    assert hit.event_count == 5
