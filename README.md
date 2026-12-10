# Homelab Log Parser (Linux) 

An ongoing cybersecurity project focused on building a lightweight log analysis and detection engine for Linux systems.

The project normalizes logs from nine sources into one event schema, detects suspicious behaviour through rule-based analysis over sliding time windows, and is **measured against public labelled attack datasets** rather than against its own fixtures.

Pure Python standard library — no dependencies, no framework, no database. 8,790 lines across parsers, detectors and the evaluation harness.

---

## Objectives

This project is intended to evolve into a small-scale SIEM-like platform capable of:

- Parsing Linux log sources
- Normalizing events into a common schema
- Detecting malicious or anomalous behaviour
- Generating alerts
- Providing visual analytics
- Supporting AI-assisted incident analysis (future work)

---

## Documentation

The following documents and artifacts are maintained as part of the project engineering process.

| Resource | Purpose | Status |
|----------|---------|--------|
| [DOCUMENTATION.md](DOCUMENTATION.md) | Development Journal | ✅ |
| [ROADMAP.md](ROADMAP.md) | Project Roadmap | ✅ |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System Design | 🚧 |
| [SECURITY.md](SECURITY.md) | Threat Model | 🚧 |
| [screenshots/](screenshots/) | Visual Assets | 🚧 |
| journal/ | Personal notes and runnable learning labs — kept local, gitignored | — |
| [outputs/](outputs/) | Events and Alerts | ✅ |
| [test_detectors.py](test_detectors.py) | Detection Regression Test | ✅ |

---

## Measured against public labelled datasets

Until October 2026 every number this project reported was circular: the test
fixtures were written alongside the parsers, so they agreed with them by
construction and could not falsify anything. `evaluate.py` scores the real
pipeline against corpora whose attack labels were published by someone else.

| Corpus | Events | Alerts | Alert precision | Step recall | Role |
|---|---|---|---|---|---|
| AIT Log Data Set v1.1 | 643,442 | 110 | **1.000** | 0.678 (40/59) | developed against |
| AIT Log Data Set v2.1 | 657,435 | 12 | **1.000** | 0.810 (17/21) | **held back** |
| Web Server Log Dataset, org-x | 223,508 | 10 | **0.800** | 0.900 (9/10) | **held back** |

Measured 2026-12-10. Floors are pinned in `check_scores.py`, which re-runs the
harness and fails if a score falls below what was measured — because
suppression logic has twice silently moved these numbers and both times it was
found by hand, weeks later.

```bash
python3 check_scores.py       # skips any corpus whose data is absent
```

**Near-uniform precision across three corpora, two of them held back.** An
earlier version of this project reported precision 1.000 / 0.800 / 0.500 and
called that descending spread the headline finding — the engine was tuned to
one corpus and degraded on data it had never seen. That gap has since been
closed by work the gap itself identified: extracting site policy out of the
detectors, and then nine parsers and fifteen detectors ranked by where the
measurement said recall was actually lost.

The honest caveats now live in the recall column rather than the precision one:

**org-x's 0.900 is really 0.800.** One of the nine steps, `dir_scan`, ticks over
on label overlap and cannot be earned. Of 53,493 identical `/1.php` requests,
47,502 are unlabelled and 5,989 are labelled `dir_scan` — same client, same
request, same 302 response. The only difference is the user agent (uptime
monitors versus a Windows browser), so the label encodes *"came from a Windows
browser"*, which is the dataset's own YAML rule. Earning it means flagging all
normal Windows traffic.

**AIT v2.1's 0.810 is near its ceiling.** The four remaining steps:
`crack_passwords` lives in a logstash **CPU-metrics** file, so detecting it
means parsing telemetry and building a resource-anomaly detector — a different
kind of system, deliberately out of scope; `exfiltration-service` is 2 lines;
and `webshell_cmd`/`webshell_upload` would need re-admitting `python-requests`
as a scanner agent, which this project excludes on purpose because treating
automation as attack is a documented mistake here.

**A fourth corpus is deliberately excluded, and it is not a gap in the
evidence.** The Web Server Log Dataset's org-y (10.4M events) is not scored:

- **Its step metric is not meaningful.** Six of its ten "attack steps" are one
  or two labelled lines each — three of them the same action suffixed `_1`/`_2`
  — while a seventh is 777,978 lines. A step recall computed over that mostly
  measures how many single-line steps are invisible.
- **Its labels share org-x's defects**, and org-x already represents that
  dataset family.
- **Scoring it needs ~13 GB** and was OOM-killed twice on a 15 GB machine.

Its real contributions came from reading its component logs directly rather
than from any scored run: the evidence that `service_anomaly`'s density bands
were near-noise on systemd (9 alerts, 4 `high`, **none** of the 3 units that
actually failed), and live malware in its cron — `curl -k -s https://…/…sh -o …
&& chmod +x … && /bin/sh …`, as root, every ~15 minutes.

**AIT v1.1's ceiling is 0.678, not higher.** Of the 19 steps still uncited,
7 are shell builtins (`cd`, `pwd`, `history` — a builtin never `execve`s, so
no audit record can exist at any volume), 5 are label noise whose audit groups
contain only Dovecot traffic that happened to fall inside the attack window,
and 7 are coverage gaps whose only parsed lines are Horde `access.log` POSTs.
None can be bought without false positives.

**Holding data back is what makes the numbers mean anything.** AIT v2.1 and
org-x were never tuned against, and the generalization gap this project used to
report — precision 1.000 / 0.800 / 0.500 — was found precisely because more
than one corpus was used. A single number from a single corpus would have read
as success. Closing that gap took the measurement that exposed it; it did not
close itself.

Two caveats, stated rather than buried:

- **Only AIT ships per-line ground truth.** The Web Server Log Dataset ships
  coarse YAML *rules* — `rce_shell` is literally the pattern `POST`, so every
  POST request carries an attack label. Its precision figure is not comparable
  to AIT's; its value here is parse coverage on real production traffic.
- **Recall is split by where it is lost.** A labelled line no parser consumed
  is a *coverage* gap (fix a parser); a line parsed but never cited is a
  *detection* gap (fix a detector). Reporting one blended "recall" tells you
  which neither. Step recall above is the headline; event recall is reported in
  `outputs/evaluation-*.json` as a footnote, because one alert cites one window
  rather than every line in it.

Reproduce:

```bash
python3 fetch_ait.py get mail.cup.com ait/   # reads the zip index over HTTP range requests
python3 evaluate.py ait                      # score one corpus
python3 dashboard.py                         # render outputs/dashboard.html
```

Dataset licences: AIT is CC BY-NC-SA (share-alike); the Web Server Log Dataset
is MIT. Neither corpus is committed to this repository.

---

## Current Features

### Five log sources, one event shape

| Source | Parser | Strategy | What it answers |
|---|---|---|---|
| **SSH** | `parser/ssh_parser.py` | regex — 4-row envelope table + 16-row message table | who got in, and who tried |
| **auth.log** | `parser/auth_parser.py` | regex — 20 patterns, shares the envelope | what they did next: sudo, su, cron, polkit, every PAM consumer |
| **Apache / Nginx** | `parser/web_parser.py` | regex — quoted-field aware | web scanning, payloads, credential attacks, application errors |
| **Docker** | `parser/docker_parser.py` | `json.loads` + action table — deliberately **not** regex | container lifecycle and access |
| **auditd** | `parser/audit_parser.py` | regex + multi-line record assembly | what happened *after* a break-in |
| **DNS** | `parser/dns_parser.py` | regex — 4 rows + an answer→type table | exfiltration over DNS, subdomain enumeration |
| **syslog** | `parser/syslog_parser.py` | regex — 15 rows + a verb→type table | systemd units, kernel, **what cron actually ran**, networking |
| **mail** | `parser/mail_parser.py` | regex — 20 patterns over two formats | Exim transactions, VRFY enumeration, IMAP guessing |
| **Suricata** | `parser/suricata_parser.py` | `json.loads` + a 3-type allowlist | IDS alerts, blocked traffic, TLS sessions |

Four of these were added on 2026-11-21. Two of them taught something worth
keeping:

**Disjointness by asking, not by copying.** `syslog_parser` shares the
`systemd` and `CRON` process names with the SSH and auth parsers. Instead of
duplicating their patterns, it asks the owning parser whether it claims a line
and declines if so — so adding a row to one parser cannot silently create an
overlap. Measured: **0 doubly-claimed lines** across 155,716 real syslog lines.

**JSON generalises where regex overfits.** `suricata_parser` was written
against one host and read **100.0%** of its allowlisted records on three hosts
it had never seen, including a signature the tuned host never produced. There
is no pattern to overfit. The regex parsers are each tuned on one corpus, so
their thresholds are provisional by comparison.

The guiding rule: **regex is for text written to be read by humans;
`json.loads` is for text written to be parsed by machines.** The Docker parser
was written the day after the regex migration and deliberately does not use it.

### Parsing is two layers, split by author

```text
Jun 11 15:00:00 Sentinel sshd-session[200020]: Failed password for root from 203.0.113.40 port 55110 ssh2
|---------------- envelope ----------------|  |------------------- message --------------------------|
          written by the OS                                    written by OpenSSH
```

The two halves vary independently, which is the whole point. The envelope
changes when you change machine; the message changes only when the application
itself changes. So **a new machine costs an envelope row and a new application
costs a message table — neither costs a parser.**

`parser/envelope.py` currently reads **four OS formats**, auto-detected from
the line itself with nothing declaring which:

| Envelope | Where it comes from |
|---|---|
| `rfc3339` | Linux Mint (the primary target); journald `-o short-iso[-precise]` |
| `rfc5424` | the IETF standard — rsyslog forwarding, `systemd-journal-remote` |
| `bsd` | Kali (journald `-o short`), Metasploitable, busybox/OpenWrt/Alpine |
| `short_full` | journald `-o short-full` |

A `<pri>` prefix, a `facility.severity` token and the hostname itself are all
optional across every row, because they cut across formats rather than
identifying one. Measured: before those rows existed, eight real-world formats
were silently skipped and none were mis-parsed.

### One normalized event

Every parser routes through `parser/event_schema.py:create_event()`, so no
detector can tell which source produced an event — that is what made the
second, third, fourth and fifth source cost a pattern table each instead of a
rewrite:

```python
{
    "id": "b1c2a0054d24",          # short uuid4 — lets alerts reference evidence
    "timestamp": datetime(...),    # taken from the log line, not wall clock
    "log_source": "ssh",
    "host": "Sentinel",
    "event_type": "failed_login",
    "severity": None,              # set by detectors, not by parsers
    "username": "guest",
    "source_ip": "198.51.100.10",
    "details": {}                  # source-specific extras (PAM uid/tty, ...)
}
```

### Site policy is separated from detection logic

`config.py` holds the three values that are claims about **these machines**
and false anywhere else: password-only authentication, the tailnet addresses
allowed to log in as root, and the one container expected to hold
`/var/run/docker.sock`. `config.foreign_logs()` drops all three, and
`evaluate.py` calls it before scoring any corpus that this site did not write.

That separation was not tidiness. Stating local policy as universal fact was
the engine's **only** source of false positives, and it produced one on every
corpus it was not written for.

---

## Detection Engine

The detection engine runs **thirteen** independent detectors over the normalized event stream, which carries events from **nine log sources** (SSH, auth.log, Apache/Nginx, Docker, auditd, DNS, syslog, mail, Suricata).

Detection is **time-window based, never a raw count** — five failures ever is normal, five in ten seconds is an attack. Each window is the *densest run anywhere in the data*, found with two pointers: an earlier version anchored the window on the last event in the file and a labelled brute force of 286 failures in 222 seconds went entirely undetected, because that file's last line was 24 hours later.

Severity bands are ordered highest-first and mutually exclusive, in a `BANDS` table per detector. Three separate bugs in this project were non-exclusive tiers — `>= 5` tested before `>= 8` makes the `high` branch unreachable.

### Current Detections

Eleven detectors, one file each, one concern each. `detectors/registry.py`
holds the list, imported by both the pipeline and the test so the two cannot
drift — an earlier version kept two copies and the test silently stopped
covering a detector that was running.

| Detector | Detects | Source |
|---|---|---|
| **bruteforce** | fast/slow brute force, root targeting, PAM correlation, unknown root logins | ssh, auth |
| **credential_compromise** | failed-login burst then a success on the same user + IP | ssh, auth |
| **behavior** | patterned attacker activity across sliding windows | ssh |
| **session_anomaly** | sessions opening and closing within seconds | ssh |
| **service_anomaly** | repeated service start/stop cycles | any |
| **auth_anomaly** | a successful login by a method these hosts never use — a *persistence* indicator, not an intrusion attempt | ssh |
| **privilege_anomaly** | sudo abuse, credential spray, backdoor accounts, privileged group changes, privilege recon | auth |
| **post_exploitation** | a service account running interactive commands; reads of the credential store | auditd |
| **web_anomaly** | scanning, web credential attacks, repeated 5xx | web |
| **container_anomaly** | `docker exec` into a running container, health-check probes suppressed | docker |
| **container_escape** | containers configured with a route onto the host | docker |
| **dns_anomaly** | DNS exfiltration via stuffed subdomain labels; subdomain enumeration | dns |
| **persistence** | chains of install mechanisms — key, cron job, unit, account, privileged group | auditd + auth |

### Detection is time-windowed, and the window slides

Every count is over a window, never a raw total — five failures ever is
normal, five in ten seconds is an attack. The window is the **densest run
anywhere in the data**, found with two pointers.

That is not a detail. The window was previously anchored on the most recent
event in the file, so only the tail of a log was ever examined, and a labelled
brute force of **286 failures in 222 seconds went entirely undetected** because
the last line in that file was 24 hours later.

| Detector | Window | Bands |
|---|---|---|
| `bruteforce` — PAM | 180s | 1 signal → medium; ≥2 in window → high |
| `bruteforce` — root | 600s | ≥3 → medium; PAM-correlated → high |
| `bruteforce` — slow | 600s | 5–7 → medium; ≥8 → high |
| `service_anomaly` | 300s | ≥3 → medium; ≥5 → high |
| `credential_compromise` | 600s | ≥5 → medium; ≥8 → high |
| `behavior` | 1800s | ≥2 windows → medium; ≥4 → high |
| `session_anomaly` | ≤20s open→close | short session |
| `web_anomaly` — scanning | 60s | ≥8 → medium; ≥20 or a named tool → high |
| `auth_anomaly`, `container_*` | per event | — |

**Bands are ordered highest-first and mutually exclusive**, in a table per
detector rather than an if-chain. Three separate bugs in this project were
non-exclusive tiers — `>= 5` tested before `>= 8` makes the `high` branch
unreachable — and each was caused by a duplicated alert dict letting the
branches drift apart.

### Suppression is part of the design

Two detectors would be unusable without it, and both cases came from real data:
Portainer legitimately holds `/var/run/docker.sock` every second of every day,
and containers with a `HEALTHCHECK` exec a probe every few seconds forever.
A detector that alerts on your own infrastructure is a detector you will mute.

At the output, `detectors/registry.py:rate_limit()` **collapses identical
findings** and holds total output under a ceiling. One detector once emitted
318,116 alerts in a single run — 98.5% of everything the engine said, burying
4,809 correct alerts underneath it.

A per-type cap was tried there and **removed**: it deleted 1,752 true positives
on one corpus and cost step recall twice. Volume is not a defect; duplication
is. The governing rule is that **suppression may cut rows an analyst reads, but
it may not destroy evidence the engine holds** — every summary row carries
event ids sampled across what it replaced.

### Alert Format

Every alert is anchored in time and in evidence — it records **when** the
condition became true, and the ids of the exact events that raised it:

```python
{
    "severity": "medium",
    "alert_type": "credential_compromise",
    "service": "ssh",
    "username": "analyst",
    "source_ip": "192.0.2.20",
    "failed_attempts": 5,
    "timestamp": datetime(...),                    # from the log, not the clock
    "event_ids": ["7f3a...", "9c11...", ...],      # resolvable against events.json
    "recommended_action": "verify login"
}
```

This makes an alert auditable: `event_ids` resolve against
`outputs/events.json` to reconstruct the raw lines behind any detection.

---

## Testing

```bash
python3 test_detectors.py
```

A dependency-free regression check (plain `assert`, no framework) — **10 checks
over all nine sources**, currently 418 events producing 40 alerts.

The source list is **imported from `main.py`, not restated**. An earlier version
kept its own list of five fixtures, so when four more parsers landed the suite
silently stopped covering them — 36 alerts here against the pipeline's 40, with
nothing failing. That is the same drift the detector registry exists to prevent,
one level up, and it is why `main.py`'s body sits under
`if __name__ == "__main__"`. It pins the
alert set, the event mix, the normalized shape, event id uniqueness, and the
invariant that no alert may predate its own evidence. Any threshold, window or
parser change that moves the result set fails it, so behaviour changes have to
be deliberate.

**Each check pins a bug that actually shipped**, which is the reason to read
them rather than just run them:

| Check | The bug it prevents coming back |
|---|---|
| `check_escaped_quotes` | 100 of 100,445 real Apache lines failed to parse — and all 100 were XSS or command-injection payloads, failing on an escaped quote |
| `check_timestamps` | year-less BSD stamps landed in 1900, and a Dec→Jan span produced a delta of about minus 365 days, silently stopping every time-window detector |
| `check_envelopes` | 13 OS log formats across the 4 envelope rows, plus the timezone-awareness invariant — `aware - naive` raises `TypeError`, and every detector subtracts timestamps |
| `check_rate_limit` | 5,000 identical alerts collapse to one row; 5,076 *distinct* ones are all kept; a runaway is capped with its evidence preserved |
| `check_site_policy` | local policy must apply here and go silent on a foreign log — and the switch must reach an already-imported module |
| `check_escape_assessment` | 4 findings on a captured privileged config, 0 on every real data-volume layout |
| `check_docker` | health-check probes are seen and *rejected*, not merely absent |
| `check_envelopes` (Feb 29) | AIT was captured in a leap year; its 22,036 `Feb 29` lines raised `ValueError` against a non-leap reference, killing a whole file's parse rather than one line |

**A caveat worth stating.** The SSH fixture is synthetic and was written
alongside its parser, so it agrees with it by construction and cannot falsify
it. The Docker, web, auth and audit fixtures are real captures. That asymmetry
is why the evaluation harness above exists — a passing test suite here is
necessary but not sufficient.

---

## Project Structure

```text
Log_Parser/
├── main.py                      # the whole orchestration: parse -> detect -> persist
├── config.py                    # site policy: what is true of THESE machines only
│
├── parser/
│   ├── envelope.py              # the syslog envelope — 4 OS formats, shared by ssh + auth
│   ├── event_schema.py          # create_event() — the one 9-field shape
│   ├── ssh_parser.py            # regex, 16-row message table
│   ├── auth_parser.py           # regex, 20 patterns — sudo/su/cron/PAM
│   ├── web_parser.py            # regex, quoted-field aware — Apache/Nginx
│   ├── docker_parser.py         # json.loads + action table, deliberately NOT regex
│   ├── audit_parser.py          # auditd — multi-line record assembly
│   └── log_source.py            # which log does this machine keep?
│
├── detectors/                   # contract: detect_x(events) -> [alert dicts]
│   ├── registry.py              # the detector list + rate_limit(), one place
│   ├── bruteforce.py            ├── session_anomaly.py
│   ├── service_anomaly.py       ├── auth_anomaly.py
│   ├── credential_compromise.py ├── container_anomaly.py
│   ├── behavior.py              ├── container_escape.py
│   ├── web_anomaly.py           ├── privilege_anomaly.py
│   └── post_exploitation.py
│
├── evaluate.py                  # score the pipeline against published labels
├── fetch_ait.py                 # read a 3.4 GB zip over HTTP range requests
├── slice_audit.py               # cut 59.5M audit lines down to a measurable slice
├── prepare_web.py               # YAML attack rules -> per-line labels
├── dashboard.py                 # -> outputs/dashboard.html, zero dependencies
│
├── sample_logs/                 # nine fixtures, eight of them real captures
├── outputs/
│   ├── persistence.py, stats.py
│   ├── events.json, alerts.json, statistics.json
│   ├── dashboard.html
│   └── evaluation-*.json        # one per scored corpus
│
├── test_detectors.py            # 10 checks, plain asserts, no framework
│
├── DOCUMENTATION.md  ARCHITECTURE.md  SECURITY.md  ROADMAP.md  README.md
└── journal/                     # personal study notes + runnable labs (gitignored)
```

Not committed: `ait/`, `ait2/`, `web*/` (the evaluation corpora), `journal/`,
`CLAUDE.md`.

---

## Workflow

```text
Raw Logs

↓

Parsers

↓

Normalized Events

↓

Detection Engine

↓

Alerts

↓

Dashboard / Graphify

↓

Analyst Review
```

---

# Graphify Support

Graphify is planned as the primary visualization component for this project.

Potential visualizations include:

- Failed login trends
- Alert timelines
- Top attacker IPs
- Service activity
- Detection statistics
- Event distributions
- Historical behaviour analysis

Graphify integration is currently under development.

---

# Roadmap

## V1

Focus on foundational log parsing and detections.

### Parsers

- [x] SSH
- [x] Docker (events API)
- [ ] Syslog
- [ ] Authentication Logs
- [ ] Apache/Nginx

### Detectors

- [x] Brute force
- [x] Service anomaly
- [x] Credential compromise
- [x] Behaviour analysis
- [x] Session anomaly
- [x] Root activity monitoring
- [ ] Persistence indicators

### Alerting

- [ ] Local alerts
- [ ] Dashboard alerts
- [ ] Export functionality

---

## V2

Advanced analytics and AI-assisted investigation.

Planned capabilities:

- Event correlation
- Baseline behaviour modelling
- Docker monitoring
- Container anomaly detection
- AI-powered incident summaries
- Recommendations engine
- External integrations
- Real-time monitoring
- Alert forwarding
- Incident timelines

---

## Design Philosophy

This project is being developed primarily as a learning-oriented cybersecurity engineering exercise.

Goals:

- Understand Linux internals
- Learn detection engineering
- Build practical parser pipelines
- Explore SIEM concepts
- Experiment with event correlation
- Develop security analytics workflows

---

## Status

🚧 Ongoing Project

Actively being developed and expanded.

Current focus:

> Phase 1 is complete. Two log sources — SSH and Docker — feed one merged event stream that
> eight detectors run over. Next is the Docker events collector, which unblocks both the live
> feed and container-escape enrichment.

---

## AI Assistance

Claude (Anthropic) is used on this project for **documentation, research,
learning and debugging only**. All source code — parsers, detectors, the event
schema and tests — is written by me.

The git history reflects this: code commits are authored by `AnkitB1405`,
while documentation and generated-artifact commits are authored by `Claude`.
Both are committed by `AnkitB1405`.

---

## Author

Ankit Bembalgi

Cybersecurity Enthusiast • AI Engineer • Automation Builder
