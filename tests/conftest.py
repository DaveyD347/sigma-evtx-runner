from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sigma_evtx.events import Event

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
RULES = ROOT / "rules"
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def make(
    event_id: int,
    seconds: float = 0,
    *,
    channel: str = "Security",
    computer: str = "HOST1",
    record_id: int | None = None,
    **data,
) -> Event:
    return Event(
        event_id=event_id,
        timestamp=T0 + timedelta(seconds=seconds),
        computer=computer,
        channel=channel,
        provider="Microsoft-Windows-Security-Auditing" if channel == "Security" else "Microsoft-Windows-Sysmon",
        record_id=record_id,
        data={k: v if isinstance(v, list) else str(v) for k, v in data.items()},
    )


def sysmon(event_id: int, seconds: float = 0, **data) -> Event:
    return make(event_id, seconds, channel=SYSMON, **data)


@pytest.fixture
def write_rule(tmp_path):
    """Write YAML text to a rule file and return its path."""
    counter = iter(range(10_000))

    def _write(text: str, name: str | None = None) -> Path:
        path = tmp_path / (name or f"rule_{next(counter)}.yml")
        path.write_text(text, encoding="utf-8")
        return path

    return _write
