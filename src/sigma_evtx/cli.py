"""Command line interface: ``sigma-evtx scan``, ``sigma-evtx rules``, ``sigma-evtx dump``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path

import yaml

from . import __version__
from .engine import Engine, ScanResult
from .events import Event, LoadError, load, parse_timestamp
from .report import RENDERERS, render_html, render_markdown, render_text
from .sigma.rules import LEVELS, STATUSES, CorrelationRule, RuleSet, level_rank, load_rules, rule_index

log = logging.getLogger("sigma_evtx")

EXIT_OK, EXIT_HITS, EXIT_ERROR = 0, 1, 2
DEFAULT_STATUSES = "stable,test,experimental"
FORMATS = ["text", "json", "jsonl", "csv", "markdown", "html"]


def _level(value: str) -> str:
    value = value.lower()
    if value == "info":
        value = "informational"
    if value not in LEVELS:
        raise argparse.ArgumentTypeError(f"unknown level {value!r} (one of: {', '.join(LEVELS)})")
    return value


def _statuses(value: str) -> list[str]:
    items = [v.strip().lower() for v in value.split(",") if v.strip()]
    if items == ["all"]:
        return list(STATUSES)
    bad = [v for v in items if v not in STATUSES]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown status {', '.join(bad)} (use: {', '.join(STATUSES)} or all)")
    return items


def _time(value: str) -> datetime:
    try:
        return parse_timestamp(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a timestamp: {value!r} (e.g. 2026-03-14T09:00:00Z)") from None


def _add_rule_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-r",
        "--rules",
        action="append",
        metavar="PATH",
        help="Sigma rule file or directory (repeatable; default: ./rules)",
    )
    p.add_argument(
        "--status",
        type=_statuses,
        default=_statuses(DEFAULT_STATUSES),
        metavar="LIST",
        help=f"rule statuses to load, comma separated, or 'all' (default {DEFAULT_STATUSES})",
    )
    p.add_argument(
        "--placeholders",
        metavar="FILE",
        help="YAML map of %%placeholder%% names to value lists, for rules using the 'expand' modifier",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-evtx",
        description="Run Sigma detection and correlation rules against Windows event logs (EVTX, JSON, CSV).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--log-level",
        default="warning",
        choices=["debug", "info", "warning", "error"],
        help="verbosity of diagnostics on stderr (default warning)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="run rules over logs and report the hits",
        description="Scan EVTX / JSON / CSV logs (files or directories) as one timeline.",
    )
    scan.add_argument("paths", nargs="+", help="log files or directories")
    _add_rule_args(scan)
    scan.add_argument("-f", "--format", default="text", choices=FORMATS)
    scan.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    scan.add_argument("--input-format", default="auto", choices=["auto", "evtx", "json", "csv"])
    scan.add_argument(
        "--min-level",
        type=_level,
        default="informational",
        metavar="LEVEL",
        help="hide hits below LEVEL (informational|low|medium|high|critical)",
    )
    scan.add_argument(
        "--tag",
        action="append",
        metavar="PREFIX",
        help="only run rules with a tag starting with PREFIX, e.g. attack.credential_access "
        "or attack.t1003 (repeatable)",
    )
    scan.add_argument("--since", type=_time, metavar="TIME", help="ignore events before TIME")
    scan.add_argument("--until", type=_time, metavar="TIME", help="ignore events after TIME")
    scan.add_argument(
        "--fail-on",
        type=_level,
        metavar="LEVEL",
        help="exit with status 1 if any hit is at or above LEVEL (for scripts and CI)",
    )
    scan.add_argument("--summary", action="store_true", help="text format: only list the rules that matched")
    scan.add_argument(
        "--max-per-rule",
        type=int,
        default=10,
        metavar="N",
        help="text/markdown: show at most N hits per rule in the timeline (0 = all; default 10)",
    )
    scan.add_argument("--color", default="auto", choices=["auto", "always", "never"])

    rules = sub.add_parser(
        "rules",
        help="list the rules that load, and the ones that cannot run",
        description="Load rules and report what will run and what is skipped (and why).",
    )
    _add_rule_args(rules)
    rules.add_argument("--problems", action="store_true", help="list rules that were skipped and why")
    rules.add_argument("--json", action="store_true", help="machine-readable output")

    dump = sub.add_parser("dump", help="convert logs to JSON Lines (handy when writing rules)")
    dump.add_argument("paths", nargs="+")
    dump.add_argument("--input-format", default="auto", choices=["auto", "evtx", "json", "csv"])
    dump.add_argument("--event-id", type=int, nargs="+", metavar="ID", help="only these event IDs")
    return parser


# --- helpers -------------------------------------------------------------------------
def _rule_paths(args: argparse.Namespace) -> list[str]:
    if args.rules:
        return args.rules
    if Path("rules").is_dir():
        return ["rules"]
    raise SystemExit("sigma-evtx: no rules given; pass -r PATH (a Sigma rule file or directory)")


def _placeholders(path: str | None) -> dict[str, list[str]] | None:
    if not path:
        return None
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise SystemExit(f"sigma-evtx: {path}: expected a map of placeholder names to values")
    return {str(k): [str(v) for v in (vals if isinstance(vals, list) else [vals])] for k, vals in data.items()}


def _load(args: argparse.Namespace) -> RuleSet:
    ruleset = load_rules(_rule_paths(args), statuses=args.status, placeholders=_placeholders(args.placeholders))
    if getattr(args, "tag", None):
        prefixes = [t.lower() for t in args.tag]

        def tagged(tags: list[str]) -> bool:
            return any(tag.lower().startswith(p) for tag in tags for p in prefixes)

        ruleset.correlations = [c for c in ruleset.correlations if tagged(c.meta.tags)]
        # Keep every rule a selected correlation depends on, even when it lacks the tag.
        needed: set[str] = set()
        index = rule_index(ruleset)
        pending = [ref for c in ruleset.correlations for ref in c.rules]
        while pending:
            child = index.get(pending.pop())
            if child is not None and child.meta.key not in needed:
                needed.add(child.meta.key)
                if isinstance(child, CorrelationRule):
                    pending.extend(child.rules)
                    if child not in ruleset.correlations:
                        ruleset.correlations.append(child)
        ruleset.rules = [r for r in ruleset.rules if tagged(r.meta.tags) or r.meta.key in needed]
    return ruleset


def _window(events: Iterable[Event], since: datetime | None, until: datetime | None) -> Iterator[Event]:
    for event in events:
        if since and event.timestamp < since:
            continue
        if until and event.timestamp > until:
            continue
        yield event


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        log.info("wrote %s", output)
    else:
        sys.stdout.write(text)


def _use_color(choice: str, output: str | None) -> bool:
    if choice == "always":
        return True
    if choice == "never" or output or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


# --- commands ------------------------------------------------------------------------
def cmd_scan(args: argparse.Namespace) -> int:
    ruleset = _load(args)
    if not ruleset.rules:
        log.error("no usable rules loaded")
        return EXIT_ERROR
    events = _window(load(args.paths, args.input_format), args.since, args.until)
    result = Engine(ruleset).scan(events)
    floor = level_rank(args.min_level)
    result = ScanResult([h for h in result.hits if h.rank >= floor], result.stats, result.ruleset)
    for key, error in result.stats.rule_errors.items():
        log.warning("rule %s raised %s", key, error)

    if args.format == "text":
        text = render_text(
            result, color=_use_color(args.color, args.output), summary_only=args.summary, max_per_rule=args.max_per_rule
        )
    elif args.format == "markdown":
        text = render_markdown(result, max_per_rule=args.max_per_rule)
    elif args.format == "html":
        text = render_html(result)
    else:
        text = RENDERERS[args.format](result)
    _write(text, args.output)

    if args.fail_on and any(h.rank >= level_rank(args.fail_on) for h in result.hits):
        return EXIT_HITS
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    ruleset = _load(args)
    if args.json:
        doc = {
            "summary": ruleset.summary(),
            "rules": [
                {
                    "id": r.meta.id,
                    "title": r.meta.title,
                    "level": r.meta.level,
                    "status": r.meta.status,
                    "logsource": [t.label for t in r.targets],
                    "tags": r.meta.tags,
                    "path": r.meta.path,
                }
                for r in ruleset.rules
            ],
            "correlations": [
                {
                    "id": c.meta.id,
                    "title": c.meta.title,
                    "type": c.type,
                    "rules": c.rules,
                    "group_by": c.group_by,
                    "timespan_seconds": c.timespan.total_seconds(),
                    "path": c.meta.path,
                }
                for c in ruleset.correlations
            ],
            "filters": [{"title": f.meta.title, "rules": f.rules, "path": f.meta.path} for f in ruleset.filters],
            "problems": [vars(p) for p in ruleset.problems],
        }
        sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        return EXIT_OK

    out = []
    s = ruleset.summary()
    out.append(
        f"{_n(s['detection'], 'detection rule')}, {_n(s['correlation'], 'correlation rule')}, "
        f"{_n(s['filter'], 'filter')}"
    )
    skipped = {k: v for k, v in s.items() if k in ("not-applicable", "unsupported", "invalid") and v}
    if skipped or s["skipped_by_status"]:
        parts = [f"{v} {k}" for k, v in skipped.items()]
        if s["skipped_by_status"]:
            parts.append(f"{s['skipped_by_status']} excluded by --status")
        out.append("skipped: " + ", ".join(parts))
    out.append("")
    if args.problems:
        for problem in sorted(ruleset.problems, key=lambda p: (p.kind, p.path)):
            out.append(f"[{problem.kind}] {problem.title}  ({problem.path})")
            out.append(f"    {problem.reason}")
    else:
        for rule in sorted(ruleset.rules, key=lambda r: (-level_rank(r.meta.level), r.meta.title)):
            sources = ", ".join(t.label for t in rule.targets)
            out.append(f"{(rule.meta.level or 'medium'):<13} {rule.meta.title}  [{sources}]")
        for corr in ruleset.correlations:
            out.append(
                f"{(corr.meta.level or '-'):<13} {corr.meta.title}  "
                f"[correlation: {corr.type} of {', '.join(corr.rules)} by {', '.join(corr.group_by) or '-'} "
                f"within {int(corr.timespan.total_seconds())}s]"
            )
        for flt in ruleset.filters:
            out.append(f"{'filter':<13} {flt.meta.title}  [applies to {', '.join(flt.rules)}]")
    sys.stdout.write("\n".join(out) + "\n")
    return EXIT_OK


def cmd_dump(args: argparse.Namespace) -> int:
    wanted = set(args.event_id or [])
    for event in load(args.paths, args.input_format):
        if wanted and event.event_id not in wanted:
            continue
        sys.stdout.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="sigma-evtx: %(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    handlers = {"scan": cmd_scan, "rules": cmd_rules, "dump": cmd_dump}
    try:
        return handlers[args.command](args)
    except BrokenPipeError:  # pragma: no cover - e.g. piping into head
        return EXIT_OK
    except (LoadError, OSError) as exc:
        log.error("%s", exc)
        return EXIT_ERROR
