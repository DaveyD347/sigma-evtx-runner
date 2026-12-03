#!/usr/bin/env python3
"""Check sigma-evtx against the SigmaHQ rule set and its regression samples.

SigmaHQ ships real EVTX captures for many of its rules under ``regression_data/``,
each with an ``info.yml`` that names the rule and how many matches it must produce.
This script loads every SigmaHQ rule, runs each regression sample through the rule it
belongs to, and compares the match count. Where a JSON export of the same sample is
present it also checks that the JSON and EVTX copies give the same result, which
cross-checks the EVTX parser against SigmaHQ's own conversion.

    git clone --depth 1 https://github.com/SigmaHQ/sigma.git /tmp/sigma
    python scripts/sigmahq_regression.py /tmp/sigma

Exit status is 1 when any sample does not produce its expected count.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sigma_evtx.engine import Engine  # noqa: E402
from sigma_evtx.events import load  # noqa: E402
from sigma_evtx.sigma.rules import RuleSet, load_rules  # noqa: E402

RULE_DIRS = ("rules", "rules-threat-hunting", "rules-emerging-threats")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sigma", type=Path, help="path to a clone of github.com/SigmaHQ/sigma")
    parser.add_argument("-v", "--verbose", action="store_true", help="list every skipped rule")
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR)

    started = time.perf_counter()
    ruleset = load_rules([args.sigma / d for d in RULE_DIRS if (args.sigma / d).is_dir()])
    load_seconds = time.perf_counter() - started
    summary = ruleset.summary()
    print(f"Loaded SigmaHQ rules in {load_seconds:.1f}s: {summary['detection']} detection rules compile")
    reasons = Counter((p.kind, p.reason.split(" on ")[0]) for p in ruleset.problems)
    for kind in ("unsupported", "invalid", "not-applicable"):
        total = sum(n for (k, _), n in reasons.items() if k == kind)
        if total:
            print(f"  {total:5} {kind}")
            if args.verbose or kind != "not-applicable":
                for (k, reason), n in reasons.most_common():
                    if k == kind:
                        print(f"          {n:4}  {reason}")

    by_id = {r.meta.id: r for r in ruleset.rules}
    passed = failed = missing = parity = 0
    failures: list[str] = []
    events_total = 0
    scan_seconds = 0.0
    for info in sorted(args.sigma.glob("regression_data/**/info.yml")):
        doc = yaml.safe_load(info.read_text(encoding="utf-8")) or {}
        meta = (doc.get("rule_metadata") or [{}])[0]
        for test in doc.get("regression_tests_info") or []:
            if test.get("type") != "evtx":
                continue
            rule = by_id.get(meta.get("id"))
            if rule is None:
                missing += 1
                failures.append(f"MISSING  {meta.get('title')} ({meta.get('id')}): rule did not load")
                continue
            engine = Engine(RuleSet(rules=[rule]))
            sample = args.sigma / test["path"]
            events = list(load([sample]))
            events_total += len(events)
            t0 = time.perf_counter()
            got = len(engine.scan(events).hits)
            scan_seconds += time.perf_counter() - t0
            want = test.get("match_count")
            ok = got == want if want is not None else got >= 1
            json_copy = sample.with_suffix(".json")
            if json_copy.exists():
                if len(engine.scan(load([json_copy])).hits) != got:
                    parity += 1
                    failures.append(f"PARITY   {rule.meta.title}: EVTX and JSON copies disagree")
            if ok:
                passed += 1
            else:
                failed += 1
                failures.append(
                    f"FAIL     {rule.meta.title}: {got} matches, expected {want or '>= 1'} ({test['path']})"
                )

    print(
        f"\nRegression samples: {passed} passed, {failed} failed, {missing} rule not loaded, "
        f"{parity} EVTX/JSON mismatches"
    )
    for line in failures:
        print("  " + line)

    # Throughput: every SigmaHQ Windows rule against every regression sample at once.
    all_events = list(load([args.sigma / "regression_data"]))
    engine = Engine(ruleset)
    t0 = time.perf_counter()
    result = engine.scan(all_events)
    seconds = time.perf_counter() - t0
    print(
        f"\nFull scan: {len(ruleset.rules)} rules x {result.stats.events} events in {seconds:.2f}s "
        f"({result.stats.events / seconds:,.0f} events/s, {result.stats.rule_evaluations / seconds:,.0f} "
        f"rule evaluations/s), {len(result.hits)} hits, {len(result.stats.rule_errors)} rule errors"
    )
    return 1 if failed or missing or parity else 0


if __name__ == "__main__":
    raise SystemExit(main())
