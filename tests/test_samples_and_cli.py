"""End to end: the bundled rules against the synthetic samples, through the CLI."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import subprocess
import sys

import pytest

from sigma_evtx.cli import main
from sigma_evtx.engine import Engine
from sigma_evtx.events import load
from sigma_evtx.sigma.rules import load_rules

from .conftest import ROOT, RULES, SAMPLES

EXPECTED_ATTACK = {
    "Password Spray From One Source",
    "Password Spray Followed by a Successful Logon",
    "Office Application Spawns a Shell",
    "PowerShell With Encoded Command",
    "Encoded PowerShell Command Contains a Download Cradle",
    "PowerShell Download Cradle in Script Block",
    "AMSI Bypass Attempt in PowerShell Script Block",
    "DNS Query for Paste Site or Tunnelling Service",
    "PowerShell Connects to a Public IP Address",
    "Run Key Points at a User-Writable or Script Path",
    "Discovery Burst - Several Recon Commands in a Short Time",
    "Kerberoasting - RC4 Tickets for Many SPNs",
    "LSASS Dump via comsvcs.dll MiniDump",
    "Suspicious Process Access to LSASS",
    "Service Installed That Runs a Shell or Lives in a Writable Path",
    "NTDS.dit Copy via ntdsutil IFM",
    "New Account Added to a Privileged Group",
    "Shadow Copies Deleted",
    "Security Audit Log Cleared",
}


@pytest.fixture(scope="module")
def attack_result():
    return Engine(load_rules([RULES])).scan(load([SAMPLES / "attack"]))


def test_attack_scenario_hits_every_stage(attack_result):
    titles = [h.rule.title for h in attack_result.hits]
    assert set(titles) == EXPECTED_ATTACK
    assert len(titles) == len(EXPECTED_ATTACK)  # each stage detected once, no duplicates
    assert attack_result.counts_by_level()["critical"] == 3


def test_attack_hits_carry_evidence(attack_result):
    ntds = next(h for h in attack_result.hits if h.rule.title.startswith("NTDS"))
    assert ntds.events[0].event_id == 4688  # detected through the Security 4688 field mapping
    assert ntds.fields["Image"].endswith("ntdsutil.exe") and ntds.fields["User"] == "CORP\\svc_backup"
    chain = next(h for h in attack_result.hits if h.rule.title.startswith("Password Spray Followed"))
    assert chain.fields == {"IpAddress": "198.51.100.66"}
    assert chain.event_count == 10


def test_baseline_is_quiet():
    result = Engine(load_rules([RULES])).scan(load([SAMPLES / "baseline"]))
    assert result.hits == []
    assert result.stats.events > 20


def test_filter_is_what_keeps_sccm_quiet(tmp_path):
    """Without the global filter, the SCCM client's encoded PowerShell in the baseline would fire."""
    rules = load_rules([RULES / "windows", RULES / "correlations"])
    titles = [h.rule.title for h in Engine(rules).scan(load([SAMPLES / "baseline"])).hits]
    assert titles == ["PowerShell With Encoded Command"]


def test_samples_are_reproducible(tmp_path):
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in SAMPLES.rglob("*.evtx")}
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_samples.py")], check=True, capture_output=True)
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in SAMPLES.rglob("*.evtx")}
    assert before == after


# --- CLI ----------------------------------------------------------------------------
def run_cli(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_text(capsys):
    code, out, _ = run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "--color", "never")
    assert code == 0
    assert "hits            : 19 from 19 rules" in out
    assert "CRITICAL" in out and "Password Spray Followed by a Successful Logon" in out
    assert "\033[" not in out


def test_cli_summary_and_min_level(capsys):
    _, out, _ = run_cli(
        capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "--summary", "--min-level", "critical"
    )
    assert "Timeline" not in out
    assert out.count("CRITICAL") == 3


def test_cli_json(capsys):
    _, out, _ = run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "json")
    doc = json.loads(out)
    assert doc["summary"]["hits"] == 19
    assert doc["summary"]["rules"]["detection"] == 22
    hit = next(h for h in doc["hits"] if h["rule"]["title"] == "Shadow Copies Deleted")
    assert hit["level"] == "critical" and hit["rule"]["attack"] == ["T1490"]
    assert hit["events"][0]["EventData"]["CommandLine"] == "vssadmin.exe delete shadows /all /quiet"


def test_cli_jsonl_and_csv(capsys):
    _, out, _ = run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "jsonl")
    assert len(out.splitlines()) == 19
    _, out, _ = run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "csv")
    rows = list(csv.DictReader(io.StringIO(out)))
    assert len(rows) == 19 and {"first_seen", "level", "rule_title", "fields"} <= set(rows[0])


def test_cli_markdown_and_html(tmp_path, capsys):
    md = tmp_path / "r.md"
    page = tmp_path / "r.html"
    run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "markdown", "-o", str(md))
    run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "html", "-o", str(page))
    text = md.read_text(encoding="utf-8")
    assert "## Rules that matched" in text and "[T1003.001](https://attack.mitre.org/techniques/T1003/001/)" in text
    html = page.read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and "Shadow Copies Deleted" in html
    assert "<script>alert" not in html


def test_html_escapes_event_content(tmp_path):
    from sigma_evtx.report import render_html

    rule = tmp_path / "r.yml"
    rule.write_text(
        "title: Any 4688\nlogsource: {product: windows, service: security}\n"
        "detection: {s: {EventID: 4688}, fields: x, condition: s}\n".replace(", fields: x", "")
    )
    events = tmp_path / "e.jsonl"
    events.write_text(
        json.dumps(
            {
                "EventID": 4688,
                "TimeCreated": "2026-01-01T00:00:00Z",
                "Channel": "Security",
                "Computer": "<b>host</b>",
                "CommandLine": "<script>alert(1)</script>",
            }
        )
    )
    result = Engine(load_rules([rule])).scan(load([events]))
    page = render_html(result)
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_cli_fail_on(capsys):
    code, _, _ = run_cli(
        capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "--fail-on", "critical", "-f", "jsonl"
    )
    assert code == 1
    code, _, _ = run_cli(capsys, "scan", str(SAMPLES / "baseline"), "-r", str(RULES), "--fail-on", "low")
    assert code == 0


def test_cli_tag_and_time_window(capsys):
    _, out, _ = run_cli(
        capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "jsonl", "--tag", "attack.credential_access"
    )
    titles = {json.loads(line)["rule"]["title"] for line in out.splitlines()}
    assert "LSASS Dump via comsvcs.dll MiniDump" in titles and "Shadow Copies Deleted" not in titles
    _, out, _ = run_cli(
        capsys, "scan", str(SAMPLES / "attack"), "-r", str(RULES), "-f", "jsonl", "--since", "2026-03-14T09:29:00Z"
    )
    titles = {json.loads(line)["rule"]["title"] for line in out.splitlines()}
    assert titles == {"Shadow Copies Deleted", "Security Audit Log Cleared"}


def test_cli_rules(capsys, tmp_path):
    code, out, _ = run_cli(capsys, "rules", "-r", str(RULES))
    assert code == 0
    assert out.startswith("22 detection rules, 5 correlation rules, 1 filter")
    assert "[Sysmon 1, Security 4688]" in out
    (tmp_path / "linux.yml").write_text("title: L\nlogsource: {product: linux}\ndetection: {s: {a: b}, condition: s}\n")
    _, out, _ = run_cli(capsys, "rules", "-r", str(tmp_path), "--problems")
    assert "[not-applicable] L" in out
    _, out, _ = run_cli(capsys, "rules", "-r", str(RULES), "--json")
    assert len(json.loads(out)["correlations"]) == 5


def test_cli_dump(capsys):
    _, out, _ = run_cli(capsys, "dump", str(SAMPLES / "attack" / "DC01-Security.evtx"), "--event-id", "4769")
    lines = [json.loads(line) for line in out.splitlines()]
    assert len(lines) == 4 and all(e["EventID"] == 4769 for e in lines)


def test_cli_errors(capsys, caplog, tmp_path):
    code, _, _ = run_cli(capsys, "scan", str(tmp_path / "missing"), "-r", str(RULES))
    assert code == 2 and "no such file" in caplog.text
    (tmp_path / "empty").mkdir()
    code, _, _ = run_cli(capsys, "scan", str(SAMPLES / "attack"), "-r", str(tmp_path / "empty"))
    assert code == 2 and "no usable rules" in caplog.text


def test_module_entry_point():
    proc = subprocess.run([sys.executable, "-m", "sigma_evtx", "--version"], capture_output=True, text=True)
    assert proc.returncode == 0 and "sigma-evtx" in proc.stdout
