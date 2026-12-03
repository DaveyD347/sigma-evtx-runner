"""Loading events from JSON, JSON Lines, CSV and EVTX, and timestamp parsing."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from sigma_evtx.events import LoadError, detect_format, from_mapping, load, parse_timestamp

from .conftest import SAMPLES


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-03-14T09:02:10.1234567Z", datetime(2026, 3, 14, 9, 2, 10, 123456, tzinfo=timezone.utc)),
        ("2026-03-14T09:02:10Z", datetime(2026, 3, 14, 9, 2, 10, tzinfo=timezone.utc)),
        ("2026-03-14 09:02:10.123", datetime(2026, 3, 14, 9, 2, 10, 123000, tzinfo=timezone.utc)),
        ("2026-03-14T10:02:10+01:00", datetime(2026, 3, 14, 9, 2, 10, tzinfo=timezone.utc)),
        ("1773478930", datetime(2026, 3, 14, 9, 2, 10, tzinfo=timezone.utc)),
        ("1773478930000", datetime(2026, 3, 14, 9, 2, 10, tzinfo=timezone.utc)),
    ],
)
def test_parse_timestamp(text, expected):
    assert parse_timestamp(text) == expected


def test_parse_timestamp_rejects_garbage():
    with pytest.raises(ValueError):
        parse_timestamp("yesterday")
    with pytest.raises(ValueError):
        parse_timestamp("")


FLAT = {
    "EventID": 4624,
    "TimeCreated": "2026-03-14T09:00:00Z",
    "Computer": "DC01",
    "Channel": "Security",
    "Provider": "Microsoft-Windows-Security-Auditing",
    "EventRecordID": 7,
    "EventData": {"TargetUserName": "alice", "LogonType": 3},
}
EVTX_DUMP = {
    "Event": {
        "System": {
            "EventID": {"#text": 1, "#attributes": {"Qualifiers": 0}},
            "TimeCreated": {"#attributes": {"SystemTime": "2026-03-14T09:00:00.0000000Z"}},
            "Computer": "WS01",
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
            "EventRecordID": 8,
        },
        "EventData": {"Image": "C:\\x.exe", "ProcessId": 42},
    }
}
WINLOGBEAT = {
    "@timestamp": "2026-03-14T09:00:00.000Z",
    "winlog": {
        "event_id": 4625,
        "computer_name": "DC01",
        "channel": "Security",
        "record_id": 9,
        "provider_name": "Microsoft-Windows-Security-Auditing",
        "event_data": {"TargetUserName": "bob", "Status": "0xc000006d"},
    },
}


def test_json_shapes():
    flat = from_mapping(FLAT)
    assert (flat.event_id, flat.computer, flat.record_id) == (4624, "DC01", 7)
    assert flat.data == {"TargetUserName": "alice", "LogonType": "3"}
    dump = from_mapping(EVTX_DUMP)
    assert (dump.event_id, dump.provider, dump.data["ProcessId"]) == (1, "Microsoft-Windows-Sysmon", "42")
    beat = from_mapping(WINLOGBEAT)
    assert (beat.event_id, beat.channel, beat.data["TargetUserName"]) == (4625, "Security", "bob")


def test_unusable_records_are_skipped():
    assert from_mapping({"EventID": "x", "TimeCreated": "2026-01-01T00:00:00Z"}) is None
    assert from_mapping({"EventID": 1}) is None


def test_json_array_lines_and_concatenated(tmp_path):
    array = tmp_path / "a.json"
    array.write_text(json.dumps([FLAT, WINLOGBEAT]))
    lines = tmp_path / "b.jsonl"
    lines.write_text(json.dumps(FLAT) + "\n\n{broken\n" + json.dumps(EVTX_DUMP) + "\n")
    pretty = tmp_path / "c.json"
    pretty.write_text(json.dumps(FLAT, indent=2) + "\n" + json.dumps(EVTX_DUMP, indent=2))
    assert [e.event_id for e in load([array])] == [4624, 4625]
    assert [e.event_id for e in load([lines])] == [4624, 1]
    assert [e.event_id for e in load([pretty])] == [4624, 1]


def test_csv(tmp_path):
    path = tmp_path / "events.csv"
    path.write_text(
        "EventID,TimeCreated,Computer,Channel,TargetUserName,EventData\n"
        '4624,2026-03-14T09:00:00Z,DC01,Security,alice,"{""LogonType"": ""3""}"\n'
    )
    (event,) = load([path])
    assert event.data == {"TargetUserName": "alice", "LogonType": "3"}


def test_detect_format_by_content(tmp_path):
    evtx = next(SAMPLES.glob("attack/*.evtx"))
    copy = tmp_path / "nosuffix"
    copy.write_bytes(evtx.read_bytes())
    assert detect_format(copy) == "evtx"
    (tmp_path / "j").write_text('  {"a": 1}')
    assert detect_format(tmp_path / "j") == "json"


def test_directory_walk_and_missing_path(tmp_path):
    events = list(load([SAMPLES / "attack"]))
    assert len(events) > 20
    assert {e.channel for e in events} >= {"Security", "System", "Microsoft-Windows-Sysmon/Operational"}
    with pytest.raises(LoadError):
        list(load([tmp_path / "missing"]))


def test_not_evtx_raises_load_error(tmp_path):
    bad = tmp_path / "bad.evtx"
    bad.write_bytes(b"MZ" + bytes(5000))
    with pytest.raises(LoadError):
        list(load([bad]))
