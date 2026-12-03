"""Rule loading: detection rules, logsources, problems, collections and filters."""

from __future__ import annotations

from datetime import timedelta

import pytest

from sigma_evtx.engine import Engine
from sigma_evtx.sigma.logsource import resolve
from sigma_evtx.sigma.rules import load_rules, parse_timespan
from sigma_evtx.sigma.values import SigmaError

from .conftest import make, sysmon

PROC = """
title: Whoami
id: 11111111-1111-1111-1111-111111111111
status: {status}
level: low
date: 2026-01-01
tags: [attack.discovery, attack.t1033]
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  condition: selection
"""


def test_load_detection_rule(write_rule):
    path = write_rule(PROC.format(status="test"))
    ruleset = load_rules([path])
    assert len(ruleset.rules) == 1
    rule = ruleset.rules[0]
    assert rule.meta.title == "Whoami"
    assert rule.meta.date == "2026-01-01"  # YAML dates stay strings
    assert rule.meta.attack == ["T1033"]
    assert rule.meta.tactics == ["discovery"]
    assert rule.match(sysmon(1, Image="C:\\Windows\\System32\\whoami.exe")) is not None
    assert rule.match(sysmon(1, Image="C:\\Windows\\System32\\cmd.exe")) is None
    assert rule.match(sysmon(3, Image="C:\\Windows\\System32\\whoami.exe")) is None  # wrong event ID


def test_status_filter(write_rule, tmp_path):
    write_rule(PROC.format(status="deprecated"))
    ruleset = load_rules([tmp_path], statuses=["stable", "test"])
    assert ruleset.rules == []
    assert ruleset.skipped_status == 1


def test_process_creation_runs_on_security_4688(write_rule):
    rule = load_rules([write_rule(PROC.format(status="test"))]).rules[0]
    event = make(
        4688,
        NewProcessName="C:\\Windows\\System32\\whoami.exe",
        SubjectUserName="alice",
        SubjectDomainName="CORP",
        ParentProcessName="C:\\Windows\\explorer.exe",
        MandatoryLabel="S-1-16-12288",
        NewProcessId="0x1a4",
    )
    view = rule.match(event)
    assert view is not None
    assert view.lookup("Image") == "C:\\Windows\\System32\\whoami.exe"
    assert view.lookup("User") == "CORP\\alice"
    assert view.lookup("IntegrityLevel") == "High"
    assert view.lookup("ProcessId") == "420"
    assert view.lookup("ParentImage") == "C:\\Windows\\explorer.exe"


def test_logsource_resolution():
    assert [t.label for t in resolve({"product": "windows", "category": "process_creation"})] == [
        "Sysmon 1",
        "Security 4688",
    ]
    (target,) = resolve({"product": "windows", "service": "security"})
    assert target.accepts("security", 4624) and not target.accepts("System", 4624)
    (sysmon_only,) = resolve({"product": "windows", "category": "process_creation", "service": "sysmon"})
    assert sysmon_only.label == "Sysmon 1"
    (anything,) = resolve({"product": "windows"})
    assert anything.accepts("Whatever", 1)


def test_problems_are_recorded_not_raised(write_rule, tmp_path):
    write_rule("title: Linux\nlogsource: {product: linux, service: auditd}\ndetection: {s: {a: b}, condition: s}\n")
    write_rule(
        "title: ETW\nlogsource: {product: windows, category: file_access}\ndetection: {s: {a: b}, condition: s}\n"
    )
    write_rule(
        "title: Bad condition\nlogsource: {product: windows, service: security}\n"
        "detection: {s: {a: b}, condition: s and nothing}\n"
    )
    write_rule(
        "title: Old aggregation\nlogsource: {product: windows, service: security}\n"
        "detection: {s: {a: b}, condition: s | count() > 5}\n"
    )
    write_rule(
        "title: Unknown modifier\nlogsource: {product: windows, service: security}\n"
        "detection: {s: {a|frobnicate: b}, condition: s}\n"
    )
    write_rule("not: [valid: yaml", "broken.yml")
    write_rule("title: Nothing\nfoo: bar\n")
    ruleset = load_rules([tmp_path])
    kinds = sorted(p.kind for p in ruleset.problems)
    assert kinds == ["invalid", "invalid", "invalid", "not-applicable", "not-applicable", "unsupported", "unsupported"]
    assert ruleset.rules == []
    reasons = " ".join(p.reason for p in ruleset.problems)
    assert "linux" in reasons and "file_access" in reasons and "frobnicate" in reasons


def test_detection_shapes(write_rule):
    text = """
title: Shapes
logsource: {product: windows, service: security}
detection:
  list_of_maps:
    - TargetUserName: alice
    - TargetUserName: bob
  keywords:
    - 'evil.example'
  single_keyword: 'mimikatz'
  condition: list_of_maps and (keywords or single_keyword)
"""
    rule = load_rules([write_rule(text)]).rules[0]
    assert rule.match(make(4624, TargetUserName="bob", Url="http://evil.example/x"))
    assert rule.match(make(4624, TargetUserName="alice", Cmd="Mimikatz.exe"))
    assert not rule.match(make(4624, TargetUserName="carol", Url="http://evil.example/x"))
    assert not rule.match(make(4624, TargetUserName="alice"))


def test_condition_list_is_or(write_rule):
    text = """
title: Two conditions
logsource: {product: windows, service: security}
detection:
  a: {EventID: 1}
  b: {EventID: 2}
  condition: [a, b]
"""
    rule = load_rules([write_rule(text)]).rules[0]
    assert rule.match(make(2)) and rule.match(make(1)) and not rule.match(make(3))


def test_multi_document_and_legacy_collections(write_rule):
    text = """
action: global
title: Collection
logsource: {product: windows}
detection:
  condition: selection
level: high
---
logsource: {service: security}
detection:
  selection: {EventID: 4720}
---
logsource: {service: system}
detection:
  selection: {EventID: 7045}
"""
    rules = load_rules([write_rule(text)]).rules
    assert len(rules) == 2
    assert all(r.meta.level == "high" for r in rules)
    assert rules[0].match(make(4720)) and not rules[0].match(make(7045, channel="System"))
    assert rules[1].match(make(7045, channel="System"))


def test_global_filter_suppresses_matches(write_rule, tmp_path):
    write_rule(PROC.format(status="test"))
    write_rule("""
title: Ignore whoami from the monitoring agent
logsource: {product: windows, category: process_creation}
filter:
  rules: [11111111-1111-1111-1111-111111111111]
  selection:
    ParentImage|endswith: '\\agent.exe'
  condition: selection
""")
    ruleset = load_rules([tmp_path])
    rule = ruleset.rules[0]
    assert len(ruleset.filters) == 1 and len(rule.filters) == 1
    assert rule.match(sysmon(1, Image="C:\\x\\whoami.exe", ParentImage="C:\\x\\cmd.exe"))
    assert not rule.match(sysmon(1, Image="C:\\x\\whoami.exe", ParentImage="C:\\x\\agent.exe"))


def test_placeholders_enable_expand_rules(write_rule):
    text = """
title: Admin logon from unexpected host
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    TargetUserName|expand: '%admins%'
  condition: selection
"""
    path = write_rule(text)
    assert load_rules([path]).problems[0].kind == "unsupported"
    rule = load_rules([path], placeholders={"admins": ["adm_*"]}).rules[0]
    assert rule.match(make(4624, TargetUserName="adm_bob"))
    assert not rule.match(make(4624, TargetUserName="bob"))


@pytest.mark.parametrize(("text", "delta"), [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400)])
def test_timespan(text, delta):
    assert parse_timespan(text) == timedelta(seconds=delta)


def test_bad_timespan():
    with pytest.raises(SigmaError):
        parse_timespan("five minutes")


def test_engine_indexes_by_channel_and_event_id(write_rule):
    ruleset = load_rules([write_rule(PROC.format(status="test"))])
    engine = Engine(ruleset)
    assert len(engine.candidates("Microsoft-Windows-Sysmon/Operational", 1)) == 1
    assert len(engine.candidates("microsoft-windows-sysmon/operational", 1)) == 1
    assert engine.candidates("Microsoft-Windows-Sysmon/Operational", 3) == []
    assert len(engine.candidates("Security", 4688)) == 1
    assert engine.candidates("Security", 4624) == []


def test_bundled_rules_all_load():
    from .conftest import RULES

    ruleset = load_rules([RULES])
    assert ruleset.problems == []
    assert len(ruleset.rules) >= 20 and len(ruleset.correlations) >= 5 and len(ruleset.filters) >= 1
    assert all(r.meta.id for r in [*ruleset.rules, *ruleset.correlations])
    ids = [r.meta.id for r in [*ruleset.rules, *ruleset.correlations]]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        ("{s: {EventID: [4624, 4625]}, f: {EventID: 1}, condition: s and not f}", {4624, 4625}),
        ("{s: {EventID: 4624}, t: {EventID: [4624, 4625], X: y}, condition: s and t}", {4624}),
        ("{s: [{EventID: 1}, {EventID: 2, X: y}], condition: s}", {1, 2}),
        ("{s: {EventID: 1}, t: {EventID: 2}, condition: 1 of them}", {1, 2}),
        ("{s: {EventID: 1}, t: {X: y}, condition: s or t}", None),
        ("{s: [{EventID: 1}, {X: y}], condition: s}", None),
        ("{s: {EventID|gt: 1}, condition: s}", None),
        ("{s: {X: y}, condition: not s}", None),
    ],
)
def test_event_ids_inferred_from_detection(write_rule, tmp_path, detection, expected):
    write_rule(f"title: t\nlogsource: {{product: windows, service: security}}\ndetection: {detection}\n")
    (rule,) = load_rules([tmp_path]).rules
    assert rule.detection.event_ids == (frozenset(expected) if expected is not None else None)
    if expected is not None:
        engine = Engine(load_rules([tmp_path]))
        assert engine.candidates("Security", 4688) == []
        assert len(engine.candidates("Security", min(expected))) == 1
