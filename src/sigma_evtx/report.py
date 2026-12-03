"""Render scan results as text, JSON, JSON Lines, CSV, Markdown or a standalone HTML page."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .engine import Hit, ScanResult
from .events import format_timestamp
from .sigma.rules import LEVELS

LEVEL_ORDER = list(reversed(LEVELS))  # critical first
_ANSI = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;91m",
    "medium": "\033[1;93m",
    "low": "\033[1;96m",
    "informational": "\033[2m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _short(value: str, limit: int = 160) -> str:
    value = " ".join(value.split())
    return value if len(value) <= limit else value[: limit - 3] + "..."


# --- Structured -----------------------------------------------------------------------
def hit_to_dict(hit: Hit, *, include_events: bool = True) -> dict[str, Any]:
    meta = hit.rule
    out: dict[str, Any] = {
        "level": hit.level,
        "kind": hit.kind,
        "first_seen": format_timestamp(hit.first_seen),
        "last_seen": format_timestamp(hit.last_seen),
        "rule": {
            "id": meta.id,
            "name": meta.name,
            "title": meta.title,
            "status": meta.status,
            "level": meta.level,
            "description": meta.description,
            "author": meta.author,
            "tags": meta.tags,
            "attack": meta.attack,
            "references": meta.references,
            "falsepositives": meta.falsepositives,
            "path": meta.path,
        },
        "computers": hit.computers,
        "event_count": hit.event_count,
        "fields": hit.fields,
    }
    if hit.kind == "correlation":
        out["correlation_type"] = hit.correlation_type
        out["summary"] = hit.summary
    if include_events:
        out["events"] = [e.to_dict() for e in hit.events]
    return out


def summary_dict(result: ScanResult) -> dict[str, Any]:
    stats = result.stats
    return {
        "events": stats.events,
        "events_in_scope": stats.events_in_scope,
        "computers": sorted(stats.computers),
        "first_event": format_timestamp(stats.first_event) if stats.first_event else None,
        "last_event": format_timestamp(stats.last_event) if stats.last_event else None,
        "channels": dict(sorted(stats.channels.items(), key=lambda kv: -kv[1])),
        "rules": result.ruleset.summary(),
        "hits": len(result.hits),
        "hits_by_level": result.counts_by_level(),
        "rules_matched": len({h.rule.key for h in result.hits}),
        "rule_errors": stats.rule_errors,
    }


def render_json(result: ScanResult) -> str:
    doc = {
        "tool": "sigma-evtx",
        "version": __version__,
        "summary": summary_dict(result),
        "hits": [hit_to_dict(h) for h in result.hits],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def render_jsonl(result: ScanResult) -> str:
    return "".join(json.dumps(hit_to_dict(h), ensure_ascii=False) + "\n" for h in result.hits)


def render_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "first_seen",
            "last_seen",
            "level",
            "kind",
            "rule_title",
            "rule_id",
            "attack",
            "computers",
            "event_count",
            "record_ids",
            "fields",
            "summary",
        ]
    )
    for hit in result.hits:
        writer.writerow(
            [
                format_timestamp(hit.first_seen),
                format_timestamp(hit.last_seen),
                hit.level,
                hit.kind,
                hit.rule.title,
                hit.rule.id or "",
                " ".join(hit.rule.attack),
                " ".join(hit.computers),
                hit.event_count,
                " ".join(str(e.record_id) for e in hit.events if e.record_id is not None),
                json.dumps(hit.fields, ensure_ascii=False),
                hit.summary,
            ]
        )
    return buf.getvalue()


# --- Rule summary (shared) ------------------------------------------------------------
def rule_summary(result: ScanResult) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for hit in result.hits:
        row = rows.setdefault(
            hit.rule.key,
            {
                "title": hit.rule.title,
                "level": hit.level,
                "kind": hit.kind,
                "count": 0,
                "first": hit.first_seen,
                "last": hit.last_seen,
                "computers": set(),
                "attack": hit.rule.attack,
                "id": hit.rule.id,
            },
        )
        row["count"] += 1
        row["first"] = min(row["first"], hit.first_seen)
        row["last"] = max(row["last"], hit.last_seen)
        row["computers"] |= set(hit.computers)
    return sorted(
        rows.values(), key=lambda r: (LEVEL_ORDER.index(r["level"]) if r["level"] in LEVEL_ORDER else 9, r["first"])
    )


def attack_summary(result: ScanResult) -> list[tuple[str, int, list[str]]]:
    techniques: dict[str, set[str]] = defaultdict(set)
    counts: Counter[str] = Counter()
    for hit in result.hits:
        for technique in hit.rule.attack:
            techniques[technique].add(hit.rule.title)
            counts[technique] += 1
    return [(t, counts[t], sorted(techniques[t])) for t in sorted(techniques)]


# --- Text -----------------------------------------------------------------------------
def render_text(result: ScanResult, *, color: bool = False, summary_only: bool = False, max_per_rule: int = 0) -> str:
    paint: Callable[[str, str], str] = (lambda s, code: f"{code}{s}{_RESET}") if color else (lambda s, code: s)
    s = summary_dict(result)
    rules = s["rules"]
    lines = ["sigma-evtx report"]
    lines.append(f"  events          : {s['events']:,} ({s['events_in_scope']:,} in scope of at least one rule)")
    if s["computers"]:
        lines.append(f"  hosts           : {', '.join(s['computers'])}")
    if result.stats.first_event and result.stats.last_event:
        lines.append(f"  time range      : {_ts(result.stats.first_event)}  ->  {_ts(result.stats.last_event)}")
    skipped = rules.get("not-applicable", 0) + rules.get("unsupported", 0) + rules.get("invalid", 0)
    lines.append(
        f"  rules           : {rules['detection']} detection, {rules['correlation']} correlation, "
        f"{rules['filter']} filter ({skipped} skipped, see 'sigma-evtx rules --problems')"
    )
    counts = "  ".join(f"{lvl} {n}" for lvl, n in s["hits_by_level"].items())
    lines.append(f"  hits            : {s['hits']} from {s['rules_matched']} rules  ({counts})")
    if s["rule_errors"]:
        lines.append(f"  rule errors     : {len(s['rule_errors'])} (see JSON output)")
    lines.append("")
    if not result.hits:
        lines.append("No rule matched.")
        return "\n".join(lines) + "\n"

    lines.append("Rules that matched")
    for row in rule_summary(result):
        lvl = paint(f"{row['level'].upper():<13}", _ANSI.get(row["level"], ""))
        attack = f"  [{', '.join(row['attack'])}]" if row["attack"] else ""
        kind = " (correlation)" if row["kind"] == "correlation" else ""
        lines.append(f"  {lvl} {row['count']:>4}x  {row['title']}{kind}{paint(attack, _DIM)}")
    if summary_only:
        return "\n".join(lines) + "\n"

    lines.append("")
    lines.append("Timeline")
    shown: Counter[str] = Counter()
    hidden: Counter[str] = Counter()
    for hit in result.hits:
        if max_per_rule and shown[hit.rule.key] >= max_per_rule:
            hidden[hit.rule.key] += 1
            continue
        shown[hit.rule.key] += 1
        lines.extend(_text_hit(hit, paint))
    if hidden:
        lines.append("")
        lines.append(
            f"({sum(hidden.values())} more hits from {len(hidden)} rules not shown; "
            f"raise --max-per-rule or use -f json)"
        )
    return "\n".join(lines) + "\n"


def _text_hit(hit: Hit, paint: Callable[[str, str], str]) -> list[str]:
    lvl = paint(f"{hit.level.upper():<13}", _ANSI.get(hit.level, ""))
    when = _ts(hit.first_seen)
    if hit.kind == "correlation" and hit.last_seen != hit.first_seen:
        when += f" -> {_ts(hit.last_seen)[11:]}"
    out = ["", f"{lvl} {when}  {hit.rule.title}"]
    pad = " " * 14
    meta = []
    if hit.computers:
        meta.append("host=" + ",".join(hit.computers))
    if hit.rule.attack:
        meta.append("att&ck=" + ",".join(hit.rule.attack))
    if hit.kind == "detection" and hit.events and hit.events[0].record_id is not None:
        e = hit.events[0]
        meta.append(f"event={e.channel or '?'}/{e.event_id}#{e.record_id}")
    if meta:
        out.append(pad + paint("  ".join(meta), _DIM))
    if hit.kind == "correlation":
        out.append(f"{pad}{hit.correlation_type}: {hit.summary}")
    for key, value in list(hit.fields.items())[:8]:
        out.append(f"{pad}{key}: {_short(value)}")
    if hit.kind == "correlation":
        for event in hit.events[:6]:
            out.append(
                pad
                + paint(
                    f"  - {_ts(event.timestamp)[11:]} {event.computer} {event.channel}/"
                    f"{event.event_id}#{event.record_id}",
                    _DIM,
                )
            )
        if hit.event_count > 6:
            out.append(pad + paint(f"  - ... {hit.event_count - 6} more", _DIM))
    return out


# --- Markdown -------------------------------------------------------------------------
def _md(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult, *, max_per_rule: int = 0) -> str:
    s = summary_dict(result)
    out = ["# sigma-evtx report", ""]
    out.append("| | |")
    out.append("|---|---|")
    out.append(f"| Events | {s['events']:,} ({s['events_in_scope']:,} in scope) |")
    out.append(f"| Hosts | {', '.join(s['computers']) or '-'} |")
    if result.stats.first_event and result.stats.last_event:
        out.append(f"| Time range | {_ts(result.stats.first_event)} to {_ts(result.stats.last_event)} |")
    r = s["rules"]
    out.append(f"| Rules loaded | {r['detection']} detection, {r['correlation']} correlation, {r['filter']} filter |")
    out.append(f"| Hits | {s['hits']} from {s['rules_matched']} rules |")
    out.append("")
    out.append("| Level | Hits |")
    out.append("|---|---:|")
    for level, n in s["hits_by_level"].items():
        out.append(f"| {level} | {n} |")
    out.append("")
    if not result.hits:
        out.append("No rule matched.")
        return "\n".join(out) + "\n"

    out.append("## Rules that matched")
    out.append("")
    out.append("| Level | Rule | Hits | First seen | Hosts | ATT&CK |")
    out.append("|---|---|---:|---|---|---|")
    for row in rule_summary(result):
        kind = " *(correlation)*" if row["kind"] == "correlation" else ""
        out.append(
            f"| {row['level']} | {_md(row['title'])}{kind} | {row['count']} | {_ts(row['first'])} | "
            f"{', '.join(sorted(row['computers']))} | {', '.join(row['attack'])} |"
        )
    out.append("")
    techniques = attack_summary(result)
    if techniques:
        out.append("## ATT&CK techniques")
        out.append("")
        out.append("| Technique | Hits | Rules |")
        out.append("|---|---:|---|")
        for technique, count, titles in techniques:
            url = f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"
            out.append(f"| [{technique}]({url}) | {count} | {_md('; '.join(titles))} |")
        out.append("")
    out.append("## Timeline")
    out.append("")
    shown: Counter[str] = Counter()
    for hit in result.hits:
        if max_per_rule and shown[hit.rule.key] >= max_per_rule:
            continue
        shown[hit.rule.key] += 1
        when = _ts(hit.first_seen)
        if hit.kind == "correlation" and hit.last_seen != hit.first_seen:
            when += f" to {_ts(hit.last_seen)[11:]}"
        out.append(f"### `{hit.level.upper()}` {when} · {_md(hit.rule.title)}")
        out.append("")
        details = []
        if hit.computers:
            details.append(f"**Host:** {', '.join(hit.computers)}")
        if hit.rule.attack:
            details.append(f"**ATT&CK:** {', '.join(hit.rule.attack)}")
        if hit.kind == "correlation":
            details.append(f"**Correlation:** `{hit.correlation_type}`, {hit.summary}")
        elif hit.events:
            e = hit.events[0]
            details.append(f"**Event:** {e.channel} {e.event_id} (record {e.record_id})")
        out.append(" · ".join(details))
        out.append("")
        if hit.fields:
            out.append("| Field | Value |")
            out.append("|---|---|")
            for key, value in hit.fields.items():
                out.append(f"| {_md(key)} | `{_md(_short(value, 300))}` |")
            out.append("")
    return "\n".join(out) + "\n"


# --- HTML -----------------------------------------------------------------------------
_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--muted:#5d6878;--line:#e3e6eb;--code:#f0f2f5;
--critical:#b3123b;--high:#d1451b;--medium:#b77900;--low:#1f78b4;--informational:#6b7280;--accent:#3b5bdb;
--lvfg:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#171e28;--fg:#e6e9ee;--muted:#98a3b3;--line:#273142;
--code:#1f2835;--critical:#ff5c7c;--high:#ff8a4c;--medium:#f2c14e;--low:#5fb3f0;--informational:#9aa4b2;--accent:#7c9cff;--lvfg:#10151c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 16px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.sub{color:var(--muted);margin-bottom:20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card .n{font-size:24px;font-weight:650}.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;
letter-spacing:.04em}
.lv{display:inline-block;min-width:92px;text-align:center;border-radius:6px;padding:1px 8px;font-size:12px;
font-weight:650;color:var(--lvfg);text-transform:uppercase;letter-spacing:.03em}
.lv.critical{background:var(--critical)}.lv.high{background:var(--high)}.lv.medium{background:var(--medium)}
.lv.low{background:var(--low)}.lv.informational{background:var(--informational)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;margin-top:12px;background:var(--line)}
.bar span{display:block}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;
overflow:hidden}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}.nw{white-space:nowrap}
.chip{display:inline-block;background:var(--code);border-radius:5px;padding:0 6px;margin:1px 2px;font-size:12px}
a{color:var(--accent)}
.hit{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--informational);
border-radius:8px;margin:10px 0;padding:10px 14px}
.hit.critical{border-left-color:var(--critical)}.hit.high{border-left-color:var(--high)}
.hit.medium{border-left-color:var(--medium)}.hit.low{border-left-color:var(--low)}
.hit .head{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.hit .t{font-weight:600}
.hit .when{color:var(--muted);font-variant-numeric:tabular-nums}
.meta{color:var(--muted);font-size:12px;margin:2px 0 6px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:6px 0 0}
dt{color:var(--muted)}dd{margin:0;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;
word-break:break-all}
details{margin-top:6px}summary{cursor:pointer;color:var(--accent);font-size:12px}
pre{background:var(--code);border-radius:6px;padding:10px;overflow:auto;font-size:12px;max-height:340px}
.filters{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}
.filters button{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:16px;
padding:3px 12px;cursor:pointer;font:inherit;font-size:12px}.filters button.on{border-color:var(--accent);
color:var(--accent);font-weight:600}
@media (max-width:640px){.hide-sm{display:none}}
"""

_JS = """
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
const lv=b.dataset.level;document.querySelectorAll('.hit').forEach(h=>{
h.style.display=(lv==='all'||h.classList.contains(lv))?'':'none';});}));
"""


def render_html(result: ScanResult, *, title: str = "sigma-evtx report", max_events: int = 20) -> str:
    esc = html.escape
    s = summary_dict(result)
    counts = s["hits_by_level"]
    total = max(1, s["hits"])
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>{esc(title)}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>{esc(title)}</h1>",
    ]
    stats = result.stats
    if stats.first_event and stats.last_event:
        span = f"{_ts(stats.first_event)} to {_ts(stats.last_event)}"
    else:
        span = "no events"
    parts.append(
        f"<div class='sub'>{s['events']:,} events from {len(s['computers'])} host(s) · {esc(span)} · "
        f"generated by sigma-evtx {esc(__version__)}</div>"
    )
    r = s["rules"]
    parts.append("<div class='cards'>")
    for label, value in (
        ("Hits", s["hits"]),
        ("Rules matched", s["rules_matched"]),
        ("Rules loaded", r["detection"] + r["correlation"]),
        ("Events", f"{s['events']:,}"),
    ):
        parts.append(f"<div class='card'><div class='n'>{value}</div><div class='l'>{label}</div></div>")
    for level in ("critical", "high", "medium"):
        parts.append(
            f"<div class='card'><div class='n' style='color:var(--{level})'>{counts.get(level, 0)}</div>"
            f"<div class='l'>{level}</div></div>"
        )
    parts.append("</div><div class='bar'>")
    for level in LEVEL_ORDER:
        n = counts.get(level, 0)
        if n:
            parts.append(
                f"<span style='width:{100 * n / total:.2f}%;background:var(--{level})' title='{level}: {n}'></span>"
            )
    parts.append("</div>")

    if result.hits:
        parts.append(
            "<h2>Rules that matched</h2><table><tr><th>Level</th><th>Rule</th><th class='num'>Hits</th>"
            "<th class='hide-sm'>First seen</th><th class='hide-sm'>Hosts</th><th>ATT&amp;CK</th></tr>"
        )
        for row in rule_summary(result):
            kind = " <span class='chip'>correlation</span>" if row["kind"] == "correlation" else ""
            chips = "".join(f"<span class='chip'>{esc(t)}</span>" for t in row["attack"])
            parts.append(
                f"<tr><td><span class='lv {row['level']}'>{row['level']}</span></td><td>{esc(row['title'])}{kind}</td>"
                f"<td class='num'>{row['count']}</td><td class='hide-sm nw'>{esc(_ts(row['first']))}</td>"
                f"<td class='hide-sm'>{esc(', '.join(sorted(row['computers'])))}</td><td>{chips}</td></tr>"
            )
        parts.append("</table>")
        parts.append("<h2>Timeline</h2><div class='filters'><button class='on' data-level='all'>All</button>")
        for level in LEVEL_ORDER:
            if counts.get(level):
                parts.append(f"<button data-level='{level}'>{level} ({counts[level]})</button>")
        parts.append("</div>")
        for hit in result.hits:
            parts.append(_html_hit(hit, max_events))
    else:
        parts.append("<h2>No rule matched</h2>")
    parts.append(f"</main><script>{_JS}</script></body></html>\n")
    return "".join(parts)


def _html_hit(hit: Hit, max_events: int) -> str:
    esc = html.escape
    when = _ts(hit.first_seen)
    if hit.kind == "correlation" and hit.last_seen != hit.first_seen:
        when += f" → {_ts(hit.last_seen)[11:]}"
    meta = []
    if hit.computers:
        meta.append(f"host {', '.join(hit.computers)}")
    if hit.rule.attack:
        meta.append(", ".join(hit.rule.attack))
    if hit.kind == "correlation":
        meta.append(f"{hit.correlation_type}: {hit.summary}")
    elif hit.events:
        e = hit.events[0]
        meta.append(f"{e.channel} {e.event_id} · record {e.record_id}")
    fields = "".join(f"<dt>{esc(k)}</dt><dd>{esc(_short(v, 400))}</dd>" for k, v in hit.fields.items())
    events = json.dumps([e.to_dict() for e in hit.events[:max_events]], indent=2, ensure_ascii=False)
    desc = f"<div class='meta'>{esc(hit.rule.description)}</div>" if hit.rule.description else ""
    return (
        f"<div class='hit {hit.level}'><div class='head'><span class='lv {hit.level}'>{hit.level}</span>"
        f"<span class='when'>{esc(when)}</span><span class='t'>{esc(hit.rule.title)}</span></div>"
        f"<div class='meta'>{esc(' · '.join(meta))}</div>"
        f"{f'<dl>{fields}</dl>' if fields else ''}"
        f"<details><summary>rule details and {hit.event_count} event(s)</summary>{desc}"
        f"<pre>{esc(events)}</pre></details></div>"
    )


RENDERERS = {
    "json": render_json,
    "jsonl": render_jsonl,
    "csv": render_csv,
}
