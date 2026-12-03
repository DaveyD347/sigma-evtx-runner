#!/usr/bin/env python3
"""Regenerate the sample reports and the rule reference in ``docs/``.

    python scripts/gen_docs.py

Writes docs/sample-output.txt, docs/sample-report.{md,json,html} (the bundled rules
run over samples/attack) and docs/rules.md.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sigma_evtx.engine import Engine  # noqa: E402
from sigma_evtx.events import load  # noqa: E402
from sigma_evtx.report import render_html, render_json, render_markdown, render_text  # noqa: E402
from sigma_evtx.sigma.rules import level_rank, load_rules  # noqa: E402


def rel(path: str) -> str:
    return Path(path).resolve().relative_to(ROOT).as_posix()


def rules_doc() -> str:
    ruleset = load_rules([ROOT / "rules"])
    out = [
        "# Bundled rules",
        "",
        "Original Sigma rules written for this repository (MIT licensed). They follow the",
        "[Sigma specification](https://github.com/SigmaHQ/sigma-specification) and run unchanged in other",
        "Sigma tools. Point `sigma-evtx` at the [SigmaHQ](https://github.com/SigmaHQ/sigma) repository for",
        "thousands more.",
        "",
        "Regenerate this page with `python scripts/gen_docs.py`.",
        "",
        "## Detection rules",
        "",
        "| Level | Title | Log source | ATT&CK | File |",
        "|---|---|---|---|---|",
    ]
    for rule in sorted(ruleset.rules, key=lambda r: (-level_rank(r.meta.level), r.meta.title)):
        sources = ", ".join(t.label for t in rule.targets)
        out.append(
            f"| {rule.meta.level} | {rule.meta.title} | {sources} | {', '.join(rule.meta.attack)} | "
            f"[{Path(rule.meta.path).name}](../{rel(rule.meta.path)}) |"
        )
    out += [
        "",
        "## Correlation rules",
        "",
        "| Level | Title | Type | Rules | Group by | Window | File |",
        "|---|---|---|---|---|---|---|",
    ]
    for corr in ruleset.correlations:
        out.append(
            f"| {corr.meta.level} | {corr.meta.title} | `{corr.type}` | {', '.join(f'`{r}`' for r in corr.rules)} | "
            f"{', '.join(corr.group_by)} | {int(corr.timespan.total_seconds() // 60)} min | "
            f"[{Path(corr.meta.path).name}](../{rel(corr.meta.path)}) |"
        )
    out += ["", "## Filters", "", "| Title | Applies to | File |", "|---|---|---|"]
    index = {r.meta.id: r.meta.title for r in ruleset.rules}
    for flt in ruleset.filters:
        targets = ", ".join(index.get(r, r) for r in flt.rules)
        out.append(f"| {flt.meta.title} | {targets} | [{Path(flt.meta.path).name}](../{rel(flt.meta.path)}) |")
    return "\n".join(out) + "\n"


def main() -> None:
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    ruleset = load_rules([ROOT / "rules"])
    events = [e for e in load([ROOT / "samples" / "attack"])]
    for event in events:  # keep paths in the committed reports relative and OS-independent
        event.source = rel(event.source)
    for rule in [*ruleset.rules, *ruleset.correlations]:
        rule.meta.path = rel(rule.meta.path)
    result = Engine(ruleset).scan(events)
    outputs = {
        "sample-output.txt": render_text(result, max_per_rule=0),
        "sample-report.md": render_markdown(result),
        "sample-report.json": render_json(result),
        "sample-report.html": render_html(result, title="sigma-evtx report: samples/attack"),
        "rules.md": rules_doc(),
    }
    for name, text in outputs.items():
        (docs / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"docs/{name}")


if __name__ == "__main__":
    main()
