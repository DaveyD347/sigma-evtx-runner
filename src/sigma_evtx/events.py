"""Normalised Windows events and loaders for EVTX, JSON / JSON Lines and CSV.

Every input format ends up as an :class:`Event`: a handful of ``System`` fields plus a
flat ``EventData`` mapping. Sigma rules address both through :meth:`Event.lookup`, so a
rule can say ``EventID: 4624`` or ``Provider_Name: Microsoft-Windows-Sysmon`` as well as
``TargetUserName: alice``.

Supported JSON shapes (auto-detected per record):

* flat:        ``{"EventID": 4624, "TimeCreated": "...", "Computer": "...", "EventData": {...}}``
* evtx_dump:   ``{"Event": {"System": {...}, "EventData": {...}}}`` (``evtx_dump -o json``)
* Winlogbeat:  ``{"@timestamp": "...", "winlog": {"event_id": 4624, "event_data": {...}}}``
"""

from __future__ import annotations

import csv
import json
import logging
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evtx import EvtxError, EvtxReader
from .evtx.binxml import Element

log = logging.getLogger(__name__)

FieldValue = str | list[str]

#: System-level fields that rules may reference, mapped to Event attributes.
SYSTEM_FIELDS = {
    "eventid": "event_id",
    "channel": "channel",
    "computer": "computer",
    "computername": "computer",
    "hostname": "computer",
    "provider_name": "provider",
    "provider": "provider",
    "eventrecordid": "record_id",
    "timecreated": "time_created",
    "systemtime": "time_created",
}


@dataclass
class Event:
    """A Windows event, independent of the on-disk format it came from."""

    event_id: int
    timestamp: datetime
    computer: str = ""
    channel: str = ""
    provider: str = ""
    record_id: int | None = None
    data: dict[str, FieldValue] = field(default_factory=dict)
    source: str = ""
    _folded: dict[str, str] | None = field(default=None, repr=False, compare=False)
    _lower: dict[str | None, list[str] | None] = field(default_factory=dict, repr=False, compare=False)

    @property
    def time_created(self) -> str:
        return format_timestamp(self.timestamp)

    def lookup(self, name: str) -> FieldValue | None:
        """Return a field value by Sigma field name, or None when the event lacks it.

        EventData wins over System fields. Matching falls back to a lookup that ignores
        case and spaces: exports differ in casing, and some providers (Windows Defender)
        name fields "New Value" where Sigma rules say ``NewValue``.
        """
        value = self.data.get(name)
        if value is not None:
            return value
        system = SYSTEM_FIELDS.get(name.lower())
        if system is not None:
            raw = getattr(self, system)
            return None if raw is None else str(raw)
        if self._folded is None:
            self._folded = {_fold(k): k for k in self.data}
        key = self._folded.get(_fold(name))
        return self.data.get(key) if key is not None else None

    def lookup_lower(self, name: str | None) -> list[str] | None:
        """Lower-cased value(s) of a field (``None``: every value), cached per event.

        Thousands of rules test the same few fields (``CommandLine``, ``Image``) of each
        event, so lower-casing once per event instead of once per rule matters.
        """
        try:
            return self._lower[name]
        except KeyError:
            pass
        if name is None:
            result: list[str] | None = [v.lower() for v in self.values()]
        else:
            raw = self.lookup(name)
            result = None if raw is None else [v.lower() for v in (raw if isinstance(raw, list) else [raw])]
        self._lower[name] = result
        return result

    def values(self) -> Iterator[str]:
        """Every value in the event, for Sigma keyword searches."""
        for value in self.data.values():
            if isinstance(value, list):
                yield from value
            else:
                yield value

    def to_dict(self) -> dict[str, Any]:
        return {
            "EventID": self.event_id,
            "TimeCreated": self.time_created,
            "Computer": self.computer,
            "Channel": self.channel,
            "Provider_Name": self.provider,
            "EventRecordID": self.record_id,
            "EventData": dict(self.data),
            "source": self.source,
        }


def _fold(name: str) -> str:
    return name.replace(" ", "").lower()


# --- Time handling -------------------------------------------------------------------
_FRACTION = re.compile(r"(\.\d+)")  # group includes the dot, so [:7] keeps 6 digits


def parse_timestamp(value: Any) -> datetime:
    """Parse the timestamp formats seen in EVTX, evtx_dump, Winlogbeat and CSV exports."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.isdigit():  # epoch seconds or milliseconds
        number = int(text)
        return datetime.fromtimestamp(number / 1000 if number > 10**11 else number, tz=timezone.utc)
    text = text.replace(" ", "T", 1) if "T" not in text and " " in text else text
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Windows writes 7 fractional digits; datetime keeps at most 6.
    text = _FRACTION.sub(lambda m: m.group(1)[:7], text, count=1)
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def format_timestamp(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- Loading -------------------------------------------------------------------------
class LoadError(ValueError):
    pass


LOG_SUFFIXES = {".evtx", ".json", ".jsonl", ".ndjson", ".csv", ".tsv"}


def detect_format(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return "evtx"
    if suffix in (".json", ".jsonl", ".ndjson"):
        return "json"
    if suffix in (".csv", ".tsv"):
        return "csv"
    with path.open("rb") as fh:
        head = fh.read(8)
    if head.startswith(b"ElfFile"):
        return "evtx"
    if head.lstrip()[:1] in (b"{", b"["):
        return "json"
    return "csv"


def iter_paths(paths: Iterable[str | Path]) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            yield from sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in LOG_SUFFIXES)
        elif p.exists():
            yield p
        else:
            raise LoadError(f"no such file or directory: {p}")


def load(paths: Iterable[str | Path], fmt: str = "auto") -> Iterator[Event]:
    """Yield events from every file under ``paths`` (files or directories)."""
    loaders = {"evtx": load_evtx, "json": load_json, "csv": load_csv}
    for path in iter_paths(paths):
        kind = detect_format(path) if fmt == "auto" else fmt
        loader = loaders.get(kind)
        if loader is None:
            raise LoadError(f"unknown format {kind!r}")
        count = 0
        for event in loader(path):
            count += 1
            yield event
        log.info("loaded %d events from %s (%s)", count, path, kind)


# --- EVTX ----------------------------------------------------------------------------
def load_evtx(path: Path) -> Iterator[Event]:
    try:
        reader = EvtxReader.open(path)
    except EvtxError as exc:
        raise LoadError(f"{path}: {exc}") from exc
    for record in reader.records():
        event = event_from_element(record.root, record.record_id, record.timestamp, str(path))
        if event is not None:
            yield event
    if reader.stats.warnings:
        log.warning(
            "%s: %d parse warnings, %d unreadable records", path, len(reader.stats.warnings), reader.stats.bad_records
        )


def event_from_element(root: Element, record_id: int, fallback_time: datetime, source: str) -> Event | None:
    system = root.find("System") or Element("System")
    event_id_el = system.find("EventID")
    try:
        event_id = int(_text(event_id_el).strip())
    except ValueError:
        return None
    provider = system.find("Provider")
    time_created = system.find("TimeCreated")
    stamp = time_created.attr("SystemTime") if time_created else None
    try:
        timestamp = parse_timestamp(stamp) if stamp else fallback_time
    except ValueError:
        timestamp = fallback_time
    return Event(
        event_id=event_id,
        timestamp=timestamp,
        computer=_text(system.find("Computer")),
        channel=_text(system.find("Channel")),
        provider=(provider.attr("Name") or "") if provider else "",
        record_id=record_id,
        data=_event_data(root),
        source=source,
    )


def _event_data(root: Element) -> dict[str, FieldValue]:
    data: dict[str, FieldValue] = {}
    section = root.find("EventData")
    if section is not None:
        unnamed: list[str] = []
        for item in section.elements():
            name = item.attr("Name")
            if name:
                data[name] = _text(item)
            elif item.name == "Data":
                unnamed.append(_text(item))
            else:
                data[item.name] = _text(item)
        if unnamed:
            # Classic logs (e.g. "Windows PowerShell" 400/800) use anonymous <Data> items.
            # Sigma rules address them as ``Data``; any item may match.
            data["Data"] = unnamed if len(unnamed) > 1 else unnamed[0]
        return data
    user = root.find("UserData")
    if user is not None and user.elements():
        _flatten(user.elements()[0], data)
    return data


def _flatten(element: Element, out: dict[str, FieldValue]) -> None:
    for item in element.elements():
        if item.elements():
            _flatten(item, out)
        else:
            out[item.name] = _text(item)


def _text(el: Element | None) -> str:
    if el is None:
        return ""
    return "".join(child if isinstance(child, str) else _text(child) for child in el.children)


# --- JSON ----------------------------------------------------------------------------
def load_json(path: Path) -> Iterator[Event]:
    """Read a JSON array, JSON Lines, or a stream of concatenated (pretty-printed) objects."""
    text = path.read_text(encoding="utf-8-sig")
    for record in _json_records(text, path):
        if isinstance(record, dict):
            event = from_mapping(record, str(path))
            if event is not None:
                yield event


def _json_records(text: str, path: Path) -> Iterator[Any]:
    decoder = json.JSONDecoder()
    pos = 0
    length = len(text)
    while True:
        while pos < length and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= length:
            return
        try:
            value, pos = decoder.raw_decode(text, pos)
        except json.JSONDecodeError as exc:
            line = text.count("\n", 0, exc.pos) + 1
            log.warning("%s:%d: skipping unreadable JSON (%s)", path, line, exc.msg)
            nxt = text.find("\n", exc.pos)
            if nxt < 0:
                return
            pos = nxt + 1
            continue
        if isinstance(value, list):
            yield from value
        else:
            yield value


# --- CSV -----------------------------------------------------------------------------
def load_csv(path: Path) -> Iterator[Event]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(4096)
        fh.seek(0)
        delimiter = "\t" if path.suffix.lower() == ".tsv" or sample.count("\t") > sample.count(",") else ","
        for row in csv.DictReader(fh, delimiter=delimiter):
            mapping: dict[str, Any] = {k: v for k, v in row.items() if k is not None}
            blob = mapping.pop("EventData", None)
            if blob:
                try:
                    mapping["EventData"] = json.loads(blob)
                except json.JSONDecodeError:
                    pass
            event = from_mapping(mapping, str(path))
            if event is not None:
                yield event


# --- Normalisation of mappings -------------------------------------------------------
_SYSTEM_KEYS = {
    "eventid": "EventID",
    "event_id": "EventID",
    "id": "EventID",
    "timecreated": "TimeCreated",
    "systemtime": "TimeCreated",
    "timestamp": "TimeCreated",
    "@timestamp": "TimeCreated",
    "time": "TimeCreated",
    "computer": "Computer",
    "computername": "Computer",
    "computer_name": "Computer",
    "hostname": "Computer",
    "channel": "Channel",
    "logname": "Channel",
    "provider": "Provider",
    "provider_name": "Provider",
    "providername": "Provider",
    "source": "Provider",
    "eventrecordid": "EventRecordID",
    "record_id": "EventRecordID",
    "recordid": "EventRecordID",
    "recordnumber": "EventRecordID",
}
_IGNORED_KEYS = {"message", "level", "keywords", "task", "opcode", "version", "eventdata", "userdata", "event_data"}


def from_mapping(record: dict[str, Any], source: str = "") -> Event | None:
    """Convert any supported JSON / CSV record shape into an :class:`Event` (None if unusable)."""
    if isinstance(record.get("Event"), dict):
        record = _from_evtx_dump(record["Event"])
    elif isinstance(record.get("winlog"), dict):
        record = _from_winlogbeat(record)

    system: dict[str, Any] = {}
    data: dict[str, Any] = {}
    for key, value in record.items():
        canon = _SYSTEM_KEYS.get(key.lower())
        if canon and canon not in system:
            system[canon] = value
        elif key.lower() in ("eventdata", "userdata", "event_data") and isinstance(value, dict):
            data.update(value)
        elif key.lower() not in _IGNORED_KEYS:
            data[key] = value

    try:
        event_id = int(str(_unwrap(system.get("EventID", ""))).strip())
        timestamp = parse_timestamp(system.get("TimeCreated", ""))
    except (TypeError, ValueError):
        log.debug("%s: skipping record without usable EventID/timestamp", source)
        return None
    record_id = system.get("EventRecordID")
    try:
        record_id = int(record_id) if record_id not in (None, "") else None
    except (TypeError, ValueError):
        record_id = None
    clean: dict[str, FieldValue] = {}
    for key, value in data.items():
        converted = _to_field_value(value)
        if converted is not None:
            clean[key] = converted
    return Event(
        event_id=event_id,
        timestamp=timestamp,
        computer=str(system.get("Computer") or ""),
        channel=str(system.get("Channel") or ""),
        provider=str(system.get("Provider") or ""),
        record_id=record_id,
        data=clean,
        source=source,
    )


def _unwrap(value: Any) -> Any:
    return value.get("#text") if isinstance(value, dict) else value


def _to_field_value(value: Any) -> FieldValue | None:
    value = _unwrap(value)
    if value is None:
        return None
    if isinstance(value, list):
        return [_scalar_text(v) for v in value]
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return _scalar_text(value)


def _scalar_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def _from_evtx_dump(event: dict[str, Any]) -> dict[str, Any]:
    system = event.get("System", {}) or {}

    def attr(v: Any, name: str) -> Any:
        return v.get("#attributes", {}).get(name) if isinstance(v, dict) else None

    data = event.get("EventData") or {}
    if not isinstance(data, dict):
        data = {"Data": data}
    data = {k: v for k, v in data.items() if not k.startswith("#")}
    user = event.get("UserData")
    if isinstance(user, dict) and user:
        inner = next(iter(user.values()))
        if isinstance(inner, dict):
            data.update({k: v for k, v in inner.items() if not k.startswith("#")})
    return {
        "EventID": _unwrap(system.get("EventID")),
        "TimeCreated": attr(system.get("TimeCreated"), "SystemTime"),
        "Computer": system.get("Computer"),
        "Channel": system.get("Channel"),
        "Provider": attr(system.get("Provider"), "Name"),
        "EventRecordID": system.get("EventRecordID"),
        "EventData": data,
    }


def _from_winlogbeat(record: dict[str, Any]) -> dict[str, Any]:
    w = record["winlog"]
    data = dict(w.get("event_data") or {})
    data.update(w.get("user_data") or {})
    return {
        "EventID": w.get("event_id"),
        "TimeCreated": record.get("@timestamp"),
        "Computer": w.get("computer_name"),
        "Channel": w.get("channel"),
        "Provider": w.get("provider_name"),
        "EventRecordID": w.get("record_id"),
        "EventData": data,
    }
