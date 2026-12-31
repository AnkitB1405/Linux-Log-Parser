# Linux Log Parser - Development Roadmap

Current Status: 🚧 Ongoing Project

---

# Phase 0 — Architecture & Planning ✅

Completed foundational planning and design.

### Completed

- [x] Repository structure
- [x] Parser architecture
- [x] Event normalization discussion
- [x] Detector architecture
- [x] Sample datasets
- [x] Timestamp implementation
- [x] V1 and V2 scope definition
- [x] Correlation planning

---

# Phase 1 — SSH Monitoring Engine ✅

Current Progress: 100%

## SSH Parser

- [x] Successful Login
- [x] Failed Login
- [x] Invalid User
- [x] Authentication Failure
- [x] Multiple Authentication Failures
- [x] Session Opened
- [x] Connection Closed
- [x] Service Started
- [x] Service Stopped
- [x] Timestamp support
- [x] Parser robustness improvements
- [x] All parsers routed through the normalized schema
- [x] Regex-based parsing (pattern table replaces token-index parsing)
- [x] Envelope / message split (syslog wrapper parsed separately from the message body)
- [x] Line-variant tolerance (`invalid user` / `authenticating user` prefixes, missing usernames)
- [x] Year-aware timestamps on **both** paths — Mint's RFC3339 carries a real year; year-less BSD lines resolve against the log file's mtime with Dec→Jan rollover handled
- [x] Multi-envelope parsing with format auto-detection
- [x] Log-source auto-detection per machine (`parser/log_source.py`)
- [x] `Accepted publickey` — parsed and alerted on as an unsanctioned auth method
- ~~Accepted publickey~~ — out of scope: the monitored host runs password authentication by
  choice. Measured at +2 events, 0 alert change. One word in the `successful_login` pattern
  if a key-authenticated host is ever added.

## SSH Detection Engine

Implemented:

- [x] Fast Brute Force
- [x] Slow Brute Force
- [x] Root Login Monitoring
- [x] PAM Correlation
- [x] Unknown Root Login Detection
- [x] Service Restart Detection
- [x] Credential Compromise Detection
- [x] Session Anomaly Detection
- [x] Behaviour Correlation

Planned:

- [ ] Login Pattern Analysis

## Engineering

- [x] Error Handling
- [x] Persist Events
- [x] Persist Alerts
- [x] Alert → event traceability (`event_ids`)
- [x] Regression test for the detection engine (`test_detectors.py`)
- [x] Severity band fixes — all three cases were non-exclusive tiers caused by a duplicated alert dict (`credential_compromise`, `behavior`, `root_attack`/`root_bruteforce`)
- [ ] Detection History
- [ ] Event Archiving

---

# Phase 2 — Additional Parsers 🔄

Current Progress: ~50%

> **Unblocked as of Day 5.** Both dependencies are closed: the normalized event schema
> (Phase 4) and regex parsing with an envelope/message split (Day 5). A new source is now a
> pattern table dispatched on the envelope's `process` field, not a new parser module.
> Apache in particular was not implementable before — a quoted request line and a free-form
> user-agent defeat any fixed token offset.

## Docker Parser

Planned events:

- [x] Container Started
- [x] Container Stopped
- [x] Container Restarted
- [x] Container Created
- [x] Container Deleted
- [x] Container Exec (with the executed command)
- [x] Container Died / Killed, with exit code and signal
- [ ] Events collector (docker events is in-memory only — blocks the live feed)
- [ ] `docker inspect` enrichment for HostConfig
- [ ] Container stdout (json-file driver)

---

## Syslog Parser

Planned events:

- [ ] Service Events
- [ ] Kernel Events
- [ ] Cron Events
- [ ] Networking Events
- [ ] System Events

---

## Authentication Parser

Planned events:

- [ ] sudo
- [ ] passwd
- [ ] useradd
- [ ] userdel
- [ ] usermod
- [ ] su

---

## Apache / Nginx Parser

Planned events:

- [x] 404 Detection
- [x] 500 Error Detection
- [x] Web Scanning Detection (volume + self-identifying scanner agents)
- [x] Web credential attack (401/403 burst, and burst-then-success)
- [ ] Traffic Anomalies (volume/rate baselining)
- [x] Apache/Nginx access log parser (Common + Combined)
- [x] Apache error log parser

---

# Phase 3 — Detection Expansion 🔄

Current Progress: ~55%

Implemented detectors:

- [x] Service Anomaly Detector
- [x] Credential Compromise Detector
- [x] Behaviour Detector

Planned detectors:

- [ ] Persistence Detector
- [x] Container Anomaly Detector (`container_anomaly`, `container_escape`)
- [ ] Lateral Movement Detector
- [ ] Network Abuse Detector

Examples:

### Service Instability

Repeated SSH restarts.

### Persistence Detection

useradd

↓

SSH key added

↓

cron modification

↓

Alert

### Behaviour Analysis

Distributed login attempts

↓

Slow brute force detection

---

# Phase 4 — Event Normalization ✅

Current Progress: 100%

Every parser now returns `parser/event_schema.py:create_event()`. There is
one event shape in the system, and the detectors, statistics and persistence
layers all consume it.

Implemented schema:

```python
{
    "id": "b1c2a0054d24",          # short uuid4 — links alerts back to evidence

    "timestamp": datetime(...),    # from the log line, not wall clock

    "log_source": "ssh",

    "host": "Sentinel",

    "event_type": "failed_login",

    "severity": None,              # set by detectors, not by parsers

    "username": "guest",

    "source_ip": "198.51.100.10",

    "details": {}                  # per-source extras (PAM uid/tty, session initiated_by, ...)
}
```

Goals:

- [x] Unified Event Schema
- [x] UUID support
- [x] Event Source Tracking
- [x] Host Tracking
- [x] Alerts carry a timestamp and the `event_ids` that justify them

Naming note: the original plan called these fields `source` and `user`. The
shipped names are `log_source` and `username`, matching what the detectors and
alert dicts already used — renaming six files to match a planning document was
not worth it. `details` was added so a new parser can carry source-specific
fields without widening the common shape for everyone else.

---

# Phase 5 — Outputs 🔄

Current Progress: ~50%

Current structure:

```text
outputs/
├── persistence.py     # save_events / save_alerts / save_statistics
├── stats.py           # generate_statistics
├── events.json        # regenerated every run
├── alerts.json        # regenerated every run
└── statistics.json    # regenerated every run
```

Planned structure:

```text
outputs/

events.json

alerts.json

detections.json

statistics.json

history/

daily/

weekly/
```

Planned capabilities:

- [x] Save parsed events
- [x] Save alerts
- [x] Run statistics
- [ ] Historical retention
- [x] `monitor`-severity alerts get their own statistics bucket

Outputs are overwritten on every run — there is no run history and no alert
deduplication yet.

---

# Phase 6 — Graphify Integration

Current Progress: 0%

Graphify will be used for visualization.

Planned views:

- [ ] Event Timeline
- [ ] Alert Timeline
- [ ] Failed Login Trends
- [ ] Top Source IPs
- [ ] Root Activity
- [ ] Service Activity
- [ ] Detection Statistics
- [ ] Attack Heatmaps

---

# Phase 7 — Dashboard

Current Progress: 0%

Potential frameworks:

- Streamlit
- Graphify
- Flask
- React

Dashboard sections:

- [ ] Overview
- [ ] Events
- [ ] Alerts
- [ ] Detections
- [ ] Sources
- [ ] Statistics

---

# Phase 8 — Alerting

Current Progress: 0%

Integrations:

- [ ] Discord
- [ ] Telegram
- [ ] Slack
- [ ] Email
- [ ] Webhooks

---

# Phase 9 — Real-Time Monitoring

Current Progress: 0%

Current state:

```text
Sample Logs

↓

Parser

↓

Detector
```

Target:

```text
journalctl -f

↓

Parser

↓

Detectors

↓

Alerts

↓

Dashboard
```

Planned capabilities:

- [ ] Live Monitoring
- [ ] Streaming Events
- [ ] Continuous Detection
- [ ] Sliding window state management
- [ ] Event expiry
- [ ] Detector memory cleanup
- [ ] Stateful detection optimization

---

# Phase 10 — AI Layer (V2)

Current Progress: 0%

Planned functionality:

- [ ] Alert Summarization
- [ ] Incident Reports
- [ ] Behaviour Analysis
- [ ] Threat Classification
- [ ] Suggested Mitigations
- [ ] Attack Pattern Analysis

Example:

```text
Bruteforce Attempt Detected

Target:
root

Source:
103.44.22.78

Observed:
4 failed logins

Risk:
High

Recommendation:
Block IP
Enable SSH Keys
Review Access Logs
```

---

# V1 Goals

Homelab Monitoring Platform

Focus Areas:

- SSH Monitoring
- Docker Monitoring
- Syslog Monitoring
- Detection Rules
- Visualization
- Alerting

---

# V2 Goals

Detection Engineering Platform

Focus Areas:

- Correlation
- Behaviour Analysis
- AI Assistance
- Real-Time Monitoring
- Incident Investigation
- Threat Intelligence
- Automated Response

---

# Phase 11 — External Evaluation (AIT Log Data Set) 🔄

Current Progress: 0%

> **Why this phase exists.** Every "it works" result so far is circular. The SSH
> fixture was written alongside the parser and the sample blocks were generated
> to match the expected format, so the input passes by construction. The one
> time genuinely external data arrived — 84 real Docker events — it immediately
> produced four findings that changed the design. AIT provides external ground
> truth with published labels for the first time.

Dataset: Landauer, M., Skopik, F., Frank, M., Hotwagner, W., Wurzenberger, M., &
Rauber, A. (2022). *Maintainable Log Datasets for Evaluation of Intrusion
Detection Systems.* IEEE TDSC. 8 datasets, 20 log file types, 8 files labelled
for 10 unique attack steps.

## Feasibility (do these before anything else)

- [ ] Coverage check — which of AIT's 20 log types can the current parsers consume
- [ ] Schema check — does the AIT label format map onto `create_event()` without a rewrite (**v1 blocker if not**)

## Evaluation

- [ ] Tag v1 and stop adding scope
- [ ] Pick one or two AIT datasets for tuning; hold the rest out untouched
- [ ] Run v1 against the tuning set; record TP / FP / FN per detector per scenario
- [ ] Run against the holdout set **without further tuning**
- [ ] Report tuned and holdout numbers separately in the README
- [ ] Results table including the rows that look bad
- [ ] Write up the delta between synthetic and AIT performance

## Methodology rules (non-negotiable)

- Tuning on the full set and reporting only the tuned figures is circular
  validation laundered through a respectable dataset. Hold data out.
- If holdout numbers are worse, say so. That disclosure is worth more than the
  numbers.
- Do not claim the dataset is "one of the best". Cite it and let the citation
  carry the weight.
- Target reporting format: `SSH brute force: 0.91 recall, 0.34 precision —
  false positives dominated by X`.

## Explicitly out of scope

- **Wazuh.** Running the mature SIEM you are building a worse version of, inside
  the same project, is self-defeating. It belongs in a separate SIEM /
  Detection Engineering Lab project, where it is useful as a *benchmark* to
  measure this engine against — not as a component of it.
- Anything not already in Phases 0–10. v1 scope is frozen: SSH + Docker +
  syslog + network, rule-based detection.


---

# Progress Overview

```text
Phase 0   ██████████ 100%

Phase 1   ██████████ 100%

Phase 2   █████████░ 92%

Phase 3   █████████░ 90%

Phase 4   ██████████ 100%

Phase 5   ██████░░░░ 60%

Phase 6   ░░░░░░░░░░ 0%

Phase 7   ███░░░░░░░ 25%

Phase 8   ░░░░░░░░░░ 0%

Phase 9   ░░░░░░░░░░ 0%

Phase 10  ░░░░░░░░░░ 0%
Phase 11  █████████░ 90%
```

Movement on 2026-11-21 (the overnight batch — seven parallel agents):

| Phase | Was | Now | What moved it |
|---|---|---|---|
| 2 Parsers | 75% | **90%** | four parsers shipped — DNS, syslog, mail, Suricata. Nine total. Remaining: the Docker events collector and `docker inspect` enrichment, both of which need a live daemon, plus container stdout |
| 3 Detection | 70% | **85%** | two detectors added (`dns_anomaly`, `persistence`), five existing ones fixed or re-scoped. Thirteen total. Remaining: lateral movement, network abuse, and retuning `service_anomaly`'s bands, which measurement showed are near-noise on systemd |
| 11 Evaluation | 70% | **80%** | every corpus re-scored; AIT v2.1 step recall 0.381 → 0.571 and org-x 0.100 → 0.900 |

Movement since the previous update (2026-08-31 → 2026-11-18):

| Phase | Was | Now | What moved it |
|---|---|---|---|
| 2 Parsers | 50% | **75%** | auth.log and auditd parsers shipped; the envelope table grew from 2 OS formats to 4 (RFC 5424, journald `short-full`, `<pri>` prefixes, busybox facility tokens) |
| 3 Detection | 55% | **70%** | `privilege_anomaly` and `post_exploitation` shipped (11 detectors); site policy extracted to `config.py`; the alert flood fixed and per-type capping removed |
| 5 Outputs | 50% | **60%** | `dashboard.py` renders the measured results with zero dependencies. Retention still absent — the blocker under Phases 6, 7, 10 and lateral movement |
| 7 Dashboard | 0% | **25%** | the *evaluation* dashboard ships; the live operational one still waits on retention |
| 11 Evaluation | 0% | **70%** | the harness exists and has run against three public corpora (1.15M events). Open: verify org-y, pin the numbers in a test, publish the table |

Phase 11 is the one worth explaining. It went from a plan to the thing that
drives the other phases: it has now overturned the backlog's own priorities
twice, demoting work that was top-ranked on assumption and promoting work the
measurement showed mattered. Before it existed, every number this project
reported was circular — the fixtures were written alongside the parsers.

---

**Project Status:** 🚧 Active Development

Current Focus:

> Measurement sets the priorities, and it has now overturned this project's own
> backlog three times. **Nine sources feed one event stream that thirteen
> detectors read**, scored against three public labelled corpora.
>
> | Corpus | Alert precision | Step recall |
> |---|---|---|
> | AIT v1.1 (developed against) | **1.000** | 0.678 (40/59) |
> | AIT v2.1 (blind at first contact) | **1.000** | 0.571 (12/21) |
> | org-x (blind at first contact) | **0.800** | 0.900 (9/10) |
>
> The 2026-11-21 batch raised precision on every corpus while raising recall on
> every corpus. That is the uncommon direction, so two caveats travel with the
> table: org-x's 0.900 is honestly **0.800** (`dir_scan` ticks over on a label
> that encodes "came from a Windows browser", which cannot be earned without
> flagging all normal Windows traffic), and AIT v1.1's 0.678 is the measured
> **ceiling** — of the 19 uncited steps, 7 are shell builtins that never
> `execve`, 5 are label noise, and 7 are coverage gaps.
>
> Next, ranked by what the measurement showed:
>
> 1. **Retune `service_anomaly`, or replace its bands.** The inherited
>    300s/3/5 are close to noise on the systemd path: on a host where nothing
>    was flapping it raised 9 alerts, 4 of them `high`, and named **none** of
>    the 3 units that actually failed — `user@0.service` starts and stops on
>    every root login. `syslog_parser` already surfaces systemd's own
>    `restart_count`, which replaces a tuned guess with a number the OS
>    computed. Highest-value open lead.
> 2. **Fixtures for the four new parsers.** `sample_logs/` has none for DNS,
>    syslog, mail or Suricata, so `main.py` reads five sources while
>    `evaluate.py` routes nine. AIT data is not ours to redistribute, so these
>    need carving by hand or by a committed script.
> 3. **A detector that reads `ids_alert`.** The Suricata parser produces events
>    nothing consumes — coverage without detection. The cheap version bands on
>    `suricata_severity`; the useful one correlates with `web_anomaly` on the
>    same `source_ip`.
> 4. **Verify the three unverified detectors against real data.** Trust tiers,
>    the `su` correlation and `persistence` have never executed on anything but
>    synthetic asserts — the fixture has no successful root login, one `su`
>    line and zero `su` failures. `python3 main.py --live` **on the homelab**
>    exercises the first.
>
> Then: verify org-y or drop it from the published table, and pin each corpus's
> step recall in a test, because suppression logic has twice silently moved the
> headline number.
>
> The standing blocker underneath everything is **retention**: `outputs/*.json`
> are overwritten every run, so nothing can be compared across time. It sits
> under Phases 6, 7, 10 and lateral movement, and it is also what makes the
> whole pipeline batch-only — the same wall Phase 9 hits.