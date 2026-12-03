# sigma-evtx-runner

[![CI](https://github.com/DaveyD347/sigma-evtx-runner/actions/workflows/ci.yml/badge.svg)](https://github.com/DaveyD347/sigma-evtx-runner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)
![SigmaHQ regression](https://img.shields.io/badge/SigmaHQ%20regression%20samples-474%2F474-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Run Sigma detection rules against Windows event logs, offline, and get a report of what fired.**

Point `sigma-evtx` at `.evtx` files collected from one or many hosts, plus a folder of [Sigma](https://github.com/SigmaHQ/sigma-specification) rules: the 28 bundled ones, the ~2,400 Windows rules in [SigmaHQ](https://github.com/SigmaHQ/sigma), or your own. It reads the logs with its own pure-Python EVTX parser, evaluates every rule, runs **correlation rules** across hosts and files (password spray, then a successful logon from the same IP), and writes a report as text, JSON, CSV, Markdown or a standalone HTML page.

There's no SIEM to stand up and no rule conversion step. The only dependency is PyYAML.

![HTML report for the bundled attack sample](docs/screenshot.png)

* **Implements Sigma v2, not just the easy parts.** It handles all modifiers, including `windash`, `base64offset`, `wide`, `cidr`, `re` with `i`/`m`/`s` flags, `fieldref`, `exists`, numeric and time comparisons, and `expand` placeholders. Conditions support `1 of`/`all of`/`them`, keyword searches, global filters, and legacy `action: global` collections.
* **Correlation rules.** It supports `event_count`, `value_count`, `temporal` and `temporal_ordered`, with `group-by`, field `aliases`, chained correlations and `generate`.
* **Checked against SigmaHQ's own test data.** All 474 SigmaHQ regression samples (real EVTX captures that ship with the rules) produce exactly the expected number of matches, and every sample's JSON copy agrees with its EVTX copy. 2,862 of the SigmaHQ rules compile; the rest target other platforms or need site-specific placeholders. See [Validation](#validation-against-sigmahq).
* **Logsource mapping that matches the Sigma taxonomy.** A `process_creation` rule written for Sysmon also runs on **Security 4688** events: `Image`, `ParentImage`, `User` and `IntegrityLevel` are mapped onto the 4688 fields, so DCs without Sysmon are still covered.
* **Synthetic sample logs included.** The repo ships a phishing-to-ransomware intrusion across three hosts, which the bundled rules flag at every stage, and a benign baseline of the same network that produces zero hits.

---

## Quick start

```bash
git clone https://github.com/DaveyD347/sigma-evtx-runner.git
cd sigma-evtx-runner
pip install .                  # or: pipx install .
sigma-evtx scan samples/attack -r rules
```

```text
sigma-evtx report
  events          : 34 (34 in scope of at least one rule)
  hosts           : DC01.corp.example, FS01.corp.example, WS01.corp.example
  time range      : 2026-03-14 08:58:00Z  ->  2026-03-14 09:31:00Z
  rules           : 22 detection, 5 correlation, 1 filter (0 skipped, see 'sigma-evtx rules --problems')
  hits            : 19 from 19 rules  (critical 3  high 12  medium 4  low 0  informational 0)

Rules that matched
  CRITICAL         1x  Password Spray Followed by a Successful Logon (correlation)  [T1110.003, T1078]
  CRITICAL         1x  LSASS Dump via comsvcs.dll MiniDump  [T1003.001]
  CRITICAL         1x  Shadow Copies Deleted  [T1490]
  HIGH             1x  Password Spray From One Source (correlation)  [T1110.003]
  HIGH             1x  Office Application Spawns a Shell  [T1566.001, T1204.002]
  HIGH             1x  Encoded PowerShell Command Contains a Download Cradle  [T1059.001, T1105]
  ...

Timeline

CRITICAL      2026-03-14 08:58:48Z -> 09:02:10Z  Password Spray Followed by a Successful Logon
              host=DC01.corp.example  att&ck=T1110.003,T1078
              temporal_ordered: password_spray -> network_logon within 3m (window 30m)
              IpAddress: 198.51.100.66
                - 08:58:00Z DC01.corp.example Security/4625#1
                ...

HIGH          2026-03-14 09:22:00Z  NTDS.dit Copy via ntdsutil IFM
              host=DC01.corp.example  att&ck=T1003.003  event=Security/4688#16
              CommandLine: ntdsutil.exe "ac i ntds" "ifm" "create full C:\Windows\Temp\x" q q
              User: CORP\svc_backup
              Image: C:\Windows\System32\ntdsutil.exe
```

The full output is in [`docs/sample-output.txt`](docs/sample-output.txt). Then scan an ordinary morning on the same fictional network. It produces no hits, partly because a [global filter](rules/filters/filter_sccm_encoded_powershell.yml) removes the SCCM client's encoded PowerShell:

```bash
sigma-evtx scan samples/baseline -r rules
```

## Using the SigmaHQ rules

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git
sigma-evtx rules -r sigma/rules/windows                   # what loads, and what is skipped and why
sigma-evtx scan ./collected-logs/ -r sigma/rules/windows --min-level high -f html -o report.html
```

Run against the synthetic attack, the stock SigmaHQ Windows rules flag every stage of it on their own: 45 hits from 29 rules, including *smbexec.py Service Installation*, *Process Memory Dump Via Comsvcs.DLL*, *Suspicious Process Patterns NTDS.DIT Exfil* and *PowerShell Base64 Encoded IEX Cmdlet*. (A few SigmaHQ rules about public IPs also fire on the baseline, because the sample network uses the RFC 5737 documentation ranges, which those rules treat as internet addresses.)

By default only rules with status `stable`, `test` or `experimental` load. Use `--status all` to include `deprecated` and `unsupported`. Rules that use `|expand` need values for their placeholders:

```yaml
# placeholders.yml
Admins_Workstations: ['ADMWS-*']
Domain_Controller: ['DC01', 'DC02']
```

```bash
sigma-evtx scan logs/ -r sigma/rules-placeholder --placeholders placeholders.yml
```

## Usage

```bash
# Several hosts and channels at once (EVTX, JSON, JSON Lines and CSV can be mixed); one timeline
sigma-evtx scan ./triage/DC01 ./triage/WS01 -r rules -r ~/sigma/rules/windows

# Only some rules, a time window, a severity floor
sigma-evtx scan logs/ -r rules --tag attack.credential_access --tag attack.t1059
sigma-evtx scan logs/ -r rules --since 2026-03-14T09:00:00Z --until 2026-03-14T10:00:00Z --min-level medium

# Reports
sigma-evtx scan logs/ -r rules --summary                 # just the list of rules that matched
sigma-evtx scan logs/ -r rules -f json     -o hits.json  # one document with a summary block
sigma-evtx scan logs/ -r rules -f jsonl | jq 'select(.level=="critical")'
sigma-evtx scan logs/ -r rules -f csv      -o hits.csv
sigma-evtx scan logs/ -r rules -f markdown -o report.md
sigma-evtx scan logs/ -r rules -f html     -o report.html

# Gate a script or pipeline: exit status 1 when anything is high or worse
sigma-evtx scan logs/ -r rules --fail-on high

# See which rules load, which are skipped and why, and what each one runs against
sigma-evtx rules -r rules
sigma-evtx rules -r ~/sigma/rules --problems

# Convert logs to JSON Lines, handy when writing a rule
sigma-evtx dump Security.evtx --event-id 4624 4625 | jq .EventData
```

Exit status: `0` OK, `1` hits at or above `--fail-on`, `2` error (unreadable input, no usable rules). Diagnostics go to stderr; `--log-level info` lists every file as it is read.

| Report | Contents |
|---|---|
| `text` (default) | Summary, rules that matched, then a timeline with the fields each rule looked at. Colour when writing to a terminal. |
| `json` / `jsonl` | Every hit with rule metadata (id, tags, ATT&CK IDs, references, false positives), matched fields and the full evidence events. [Example](docs/sample-report.json) |
| `csv` | One row per hit, for spreadsheets. |
| `markdown` | Summary tables, an ATT&CK technique table with links, and the timeline. [Example](docs/sample-report.md) |
| `html` | A single self-contained page (no external assets) with level filters and expandable evidence. [Example](docs/sample-report.html) |

### Input formats

| Format | Notes |
|---|---|
| `.evtx` | Parsed directly: file and chunk headers, CRC32 checks, BinXML templates and substitutions. Dirty or truncated logs copied off live systems still yield every complete record, and checksum problems are reported rather than fatal. |
| JSON / JSON Lines | Flat records, `evtx_dump` output (`{"Event": {"System": ..., "EventData": ...}}`), or Winlogbeat (`{"winlog": {...}}`), as an array, one per line, or concatenated pretty-printed objects. |
| CSV / TSV | One event per row with `EventID`, `TimeCreated`, `Computer`, `Channel` columns. Other columns, or an `EventData` column holding JSON, become fields. |

The same record seen twice (say an EVTX and its JSON export, or two overlapping collections) is only counted once.

## Sigma support

| Feature | Status |
|---|---|
| Detection maps, lists of maps, keyword lists, `\|all` keywords | ✔ |
| Conditions: `and` / `or` / `not`, parentheses, `1 of` / `any of` / `all of` with wildcards, `them` (skips `_` identifiers), condition lists | ✔ |
| Wildcards `*` `?` with Sigma's backslash escaping, case-insensitive by default | ✔ |
| `contains` `startswith` `endswith` `all` `cased` `exists` `neq` | ✔ |
| `windash` `base64` `base64offset` `wide` / `utf16le` `utf16be` `utf16` | ✔ in any order (e.g. `\|wide\|base64offset\|contains`) |
| `re` with `i` `m` `s` | ✔ (Python `re`; the rare PCRE-only construct is reported as unsupported) |
| `cidr` (IPv4, IPv6, v4-mapped v6), `gt` `gte` `lt` `lte`, `minute` `hour` `day` `week` `month` `year` | ✔ |
| `fieldref` (alone or with `contains`/`startswith`/`endswith`) | ✔ |
| `expand` placeholders | ✔ with `--placeholders` |
| `null` values (field missing or empty) | ✔ |
| Correlation: `event_count` `value_count` `temporal` `temporal_ordered`, `group-by`, `aliases`, chaining, `generate` | ✔ |
| Correlation: `value_sum` `value_avg` `value_percentile` | Not yet; reported as unsupported |
| Global filters (`filter:` documents) | ✔ |
| Legacy collections (`action: global` / `reset` / `repeat`) | ✔ |
| Deprecated aggregations (`condition: x \| count() > 5`) | Rejected with a pointer to correlation rules |

Field lookups try the exact name first, then fall back to ignoring case and spaces, because Windows Defender logs `New Value` where rules say `NewValue`. `EventID`, `Channel`, `Computer`, `Provider_Name` and `EventRecordID` come from the event's System section. Classic logs with unnamed `<Data>` items (Windows PowerShell 400/600/800) expose them as a multi-valued `Data` field.

### Log sources

`logsource` maps to channels and event IDs following the [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md): every Sysmon category (`process_creation` = Sysmon 1, `network_connection` = 3, `process_access` = 10, `registry_set` = 13, `dns_query` = 22, ...), the PowerShell categories (`ps_script` = 4104, `ps_module` = 4103, `ps_classic_*` = 400/600/800), and 48 Windows services (`security`, `system`, `windefend`, `taskscheduler`, `bits-client`, ...). Run `sigma-evtx rules` to see the mapping for each rule.

`process_creation` additionally covers Security 4688 with this field mapping:

| Sigma field | Security 4688 |
|---|---|
| `Image` | `NewProcessName` |
| `ParentImage` | `ParentProcessName` |
| `CommandLine` | `CommandLine` (needs "Include command line in process creation events") |
| `User` | `SubjectDomainName\SubjectUserName` |
| `IntegrityLevel` | `MandatoryLabel`, translated from the SID (`S-1-16-12288` becomes `High`) |
| `ProcessId` / `ParentProcessId` | `NewProcessId` / `ProcessId`, hex converted to decimal |
| `LogonId` | `SubjectLogonId` |

Fields that 4688 does not have, such as `OriginalFileName` or `Hashes`, are simply missing, so a selection that requires them does not match.

Rules for other products (Linux, macOS, cloud, proxies, web servers) and ETW-only categories (`file_access`, `file_rename`) are skipped and listed by `sigma-evtx rules --problems`.

### Correlation semantics

Correlations run after all events are read, over every rule match sorted by time, so files can be given in any order and events from different hosts correlate with each other.

* **Windows.** With only lower bounds (`gte: 10`) the window slides: every event can open a window, so a burst is found wherever it starts. Upper bounds (`lt`, `lte`, `eq`, `neq`) use consecutive fixed windows instead, because under a sliding window the tail end of any burst would satisfy "fewer than N".
* **One burst, one hit.** After a window matches, scanning resumes after it.
* **`temporal_ordered`** finds the rules in the listed order within the timespan, starting from each occurrence of the first rule.
* **Chaining.** A correlation can reference another correlation (*spray then success* references *password spray*). The inner correlation's `group-by` values are passed up.
* **`generate`.** Detection rules referenced by a correlation are not reported on their own, per the spec's default `generate: false`. Correlations are always reported, so an intermediate result like *password spray* still shows up when the chain above it never completes.
* **Level.** A correlation without its own `level` takes the highest level of the rules it references.

## Bundled rules and samples

[`rules/`](rules) holds 22 detection rules, 5 correlations and 1 filter, all written for this project and covering the sample intrusion end to end. They are listed in [`docs/rules.md`](docs/rules.md). They are plain Sigma and run in other Sigma tools too. A few show off the less common features:

* [Encoded PowerShell Command Contains a Download Cradle](rules/windows/process_creation/proc_creation_powershell_encoded_iex.yml) finds `DownloadString` inside a `-EncodedCommand` payload without decoding it, using `|wide|base64offset|contains`.
* [Password Spray Followed by a Successful Logon](rules/correlations/corr_spray_then_success.yml) is a `temporal_ordered` correlation built on another correlation (`value_count` of distinct accounts per source IP).
* [New Account Added to a Privileged Group](rules/correlations/corr_backdoor_account.yml) uses `aliases` to join 4720 and 4728 events on the account SID, which the two events store under different field names.
* [PowerShell Connects to a Public IP Address](rules/windows/network_connection/net_connection_powershell_public_ip.yml) excludes private ranges with `|cidr`.

[`samples/`](samples) holds EVTX files written by [`scripts/make_samples.py`](scripts/make_samples.py), one per host and channel the way logs are actually collected. Everything is fabricated: the `CORP` domain, documentation IP ranges, made-up users. Field names and values follow what Windows and Sysmon log. The script is deterministic and the tests check that.

| Sample | Contents |
|---|---|
| `samples/attack/` | Password spray, then a phishing document that runs an encoded PowerShell stager with an AMSI bypass, a Run key, a discovery burst, Kerberoasting, a comsvcs LSASS dump, an smbexec-style service on the DC, NTDS extraction seen only via 4688, a backdoor Domain Admin, shadow copy deletion, and finally clearing the Security log. |
| `samples/baseline/` | The same network on a normal morning: logons, a couple of mistyped passwords, AES Kerberos tickets, Chrome and Teams, an SCCM compliance script, Defender reading LSASS, a legitimate service install. No hits. |

For real attack data, the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) collection works well with this tool.

## Validation against SigmaHQ

SigmaHQ keeps [regression data](https://github.com/SigmaHQ/sigma/tree/master/regression_data): real EVTX captures for its rules, each with the number of matches the rule must produce. [`scripts/sigmahq_regression.py`](scripts/sigmahq_regression.py) loads every SigmaHQ rule, runs each sample through its rule, compares the count, and checks that the sample's JSON export gives the same result as the EVTX. CI runs it on every push and weekly against the latest upstream.

Against SigmaHQ at commit `9688134` (2 December 2026):

```text
Loaded SigmaHQ rules: 2862 detection rules compile
      2 unsupported      (placeholder %known_cdcs% not defined)
    915 not-applicable   (Linux, macOS, cloud, proxy, web server and ETW-only rules)

Regression samples: 474 passed, 0 failed, 0 rule not loaded, 0 EVTX/JSON mismatches

Full scan: 2862 rules x 974 events in 2.25s (433 events/s, 390,761 rule evaluations/s), 1776 hits, 0 rule errors
```

The full scan is the worst case: almost every regression event is a Sysmon process creation, the category with the most rules (about 1,400 are tested against each one). Logs with a more ordinary mix go much faster. With the 2,418 SigmaHQ Windows rules on one core, the bundled samples repeated to 18,600 events scan at about 1,500 events/s, and Security-log events alone at about 8,000 events/s. Loading the Windows rules takes under two seconds.

## How it works

```text
             +--------------------+     +---------------------+
 .evtx ----> | evtx/  reader      |     | sigma/rules.py      | <---- *.yml
 .json ----> | events.py loaders  |     |  YAML -> RuleSet    |
 .csv  ----> |  -> Event          |     |  values.py: modifiers -> compiled predicates
             +---------+----------+     |  condition.py: parser -> closures
                       |                |  logsource.py: taxonomy -> (channel, event IDs, field map)
                       v                +----------+----------+
             +--------------------+                |
             | engine.py          | <--------------+
             |  index rules by (channel, event ID), evaluate candidates only
             |  then correlations over matches sorted by time
             +---------+----------+
                       v
             report.py: text / json / jsonl / csv / markdown / html
```

Speed comes from a few choices. Rules are bucketed by channel and event ID, so each event is only tested against rules that can apply to it. For service-based rules (`service: security`), the event IDs are also inferred from the detection itself (`EventID: 4624` in a required selection). Conditions compile to nested closures instead of being re-interpreted per event. The common case of a field compared with an OR of literal strings becomes a single predicate built on C-level string operations (`str.endswith` with a tuple, set membership, one alternation regex for many substrings). Each event lower-cases a field once and caches it, rather than once per rule.

The EVTX reader started life in [evtx-triage](https://github.com/DaveyD347/evtx-triage), a companion project with hand-written, stateful detections for credential theft and lateral movement. This project takes the other approach: no detection logic in code, only community-maintained rules.

## Limitations

* Everything is loaded into memory, which suits host triage collections of hundreds of MB, not months of domain-wide logs. Use a SIEM for that.
* Event message strings (the text in Event Viewer) are not rendered, since they come from provider DLLs on the source system. Rules match structured fields, as Sigma intends.
* `value_sum`, `value_avg` and `value_percentile` correlations are not implemented yet.
* Regular expressions use Python's `re`. Sigma restricts rules to a common PCRE subset, so in practice no SigmaHQ rule hits a difference.

## Development

```bash
pip install -e ".[dev]"
pytest                               # 151 tests: modifiers, conditions, rules, correlations, EVTX, loaders, CLI, samples
ruff check . && ruff format --check .
python scripts/make_samples.py       # regenerate samples/ (deterministic)
python scripts/gen_docs.py           # regenerate docs/ reports and the rule reference
python scripts/sigmahq_regression.py /path/to/sigma
```

## License

[MIT](LICENSE). The rules in `rules/` are MIT licensed too. SigmaHQ rules are under the [Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License) and are not included in this repository.
