# Architecture — Homelab Log Parser (Linux)

**Status:** implemented unless a section says otherwise. Planned work is
confined to the two sections at the end and is labelled as such.

Three log sources feed one normalized event stream that nine detectors read.
A run is 1,772 lines of stdlib Python — no dependencies, no framework, no
database.

---

## The shape of a run

```
    log lines                       (three sources, three formats)
        │
        ▼
    PARSERS         ssh_parser · docker_parser · web_parser
        │           each answers only for the source it understands
        ▼
    create_event()  the one place an event is constructed
        │
        ▼
    events[]        one list, one shape, source-agnostic
        │
        ▼
    DETECTORS       nine, each filtering by event_type
        │
        ▼
    alerts[]        severity, evidence, recommended action
        │
        ▼
    outputs/*.json  events · alerts · statistics
```

`main.py` is the whole orchestration and holds no logic of its own: it reads
each source, hands lines to the matching parser, runs every detector in
`detectors/registry.py` over the merged list, and persists the result.

**Batch, in memory.** The full event list is held at once and every detector
scans it. Streaming is Phase 9 and is not built.

---

## Two decisions everything else rests on

### 1. One event shape, constructed in one place

`parser/event_schema.py:create_event()` is the only constructor. Every parser
returns its output. Nine fields, always present:

```python
{
    "id":         "b1c2a0054d24",     # short uuid4 — what alerts point at
    "timestamp":  datetime(...),      # from the log line, never wall clock
    "log_source": "ssh",              # ssh | docker | web
    "host":       "Sentinel",
    "event_type": "failed_login",
    "severity":   None,               # detectors set this, parsers never do
    "username":   "guest",
    "source_ip":  "198.51.100.10",
    "details":    {}                  # everything source-specific
}
```

`username` and `source_ip` are promoted to the top level because every
detector correlates on one or both. Everything else lives in `details`, so a
new parser never widens the common shape.

This is why a second and third log source cost a pattern table each rather
than a rewrite: **no detector contains the words "ssh" or "docker"**. They
read `event_type`, `source_ip`, `timestamp`. When the Docker parser landed,
zero detectors changed.

Two honest exceptions. `web_anomaly` gates on `log_source == "web"` because
several of its event types could plausibly be emitted by a future source and it
should not claim them. `service_anomaly` *buckets* on `log_source`, which is
too coarse now that Docker exists — every container collapses into one
"docker" bucket, so three unrelated containers restarting once each read as
instability. That is a known defect, not a design.

A source that genuinely has no value for a promoted field leaves it `None`.
Docker events carry neither a user nor an address; inventing one would be
worse than an empty field.

### 2. Envelope and message are parsed separately

A syslog line has two halves written by two different programs:

```
Aug 19 10:09:15 shadow sshd[3344602]: Failed password for root from 45.155.205.211
└──────────── ENVELOPE ────────────┘  └──────────── MESSAGE ──────────────────┘
     written by the OS                       written by OpenSSH
```

They vary independently. The envelope changes when you change machine; the
message changes only when the application itself changes, which is almost
never and identically across distributions.

So a new **machine** costs an envelope row, and a new **application** costs a
message table. Neither costs a parser.

---

## Parsers

Nine modules, one event shape. No detector can tell which produced an event.

| Module | Reads | Strategy |
|---|---|---|
| `parser/ssh_parser.py` | sshd via journald or `auth.log` | regex — shared envelope + 16-row message table |
| `parser/auth_parser.py` | sudo, su, cron, polkit, every PAM consumer | regex — 20 patterns, shares the envelope |
| `parser/web_parser.py` | Apache/Nginx access and error logs | regex — quoted-field aware |
| `parser/docker_parser.py` | `docker events --format '{{json .}}'` | `json.loads` + action table |
| `parser/audit_parser.py` | auditd | regex + **multi-line** record assembly |
| `parser/dns_parser.py` | dnsmasq | regex — 4 rows + an answer→type table |
| `parser/syslog_parser.py` | systemd units, kernel, cron commands, networking | regex — 15 rows + a verb→type table |
| `parser/mail_parser.py` | Exim `mainlog` and Dovecot `mail.log` | regex — 20 patterns, two formats |
| `parser/suricata_parser.py` | Suricata `eve.json` | `json.loads` + a 3-type allowlist |
| `parser/envelope.py` | — | the shared syslog envelope, four OS formats |
| `parser/log_source.py` | — | works out which log *this machine* keeps |

Four of the nine were added on 2026-11-21. Two points are worth carrying
forward from measuring them:

**Disjointness is enforced by asking, not by copying.** `syslog_parser` shares
`systemd` and `CRON` with `ssh_parser` and `auth_parser`. Rather than keep its
own copy of their patterns, it asks the owning parser whether it claims the
line and refuses if so. Neither side knows the other's table, so adding a row
to one cannot silently create an overlap. Measured: 0 doubly-claimed lines
across 155,716 real syslog lines, with the genuine collision
(`Started ssh.service`) asserted directly.

**JSON generalises where regex overfits.** `suricata_parser` was written
against one AIT host and read **100.0%** of its allowlisted records on three
hosts it had never seen — including a signature the tuned host never produced.
There is no pattern to overfit. That is the real argument for `json.loads`
over regex, beyond tidiness.

### Why they don't all use regex

Regex is for text written to be **read**. `json.loads` is for text written to
be **parsed**.

Docker emits JSON, so re-deriving that structure with patterns would be slower
and would break on any value containing a brace or quote. The envelope/message
split still holds there — JSON structure is Docker's envelope, and the
`(Type, Action)` table is its message layer.

PAM's `key=value` context is likewise scanned for pairs rather than matched
positionally, because PAM does not guarantee key order.

### Format and machine auto-detection

Two separate questions, answered separately.

**Which format is this line?** `ENVELOPES` is an ordered table of
`(name, timestamp_parser, pattern)`; the first to match wins. Nothing declares
the format, and a file mixing formats parses line by line.

| Envelope | Shape | Where it comes from |
|---|---|---|
| `rfc3339` | `2026-08-19T10:09:15.247212+05:30 host sshd[123]:` | Linux Mint homelab — the primary target; also journald `-o short-iso[-precise]`, whose offset has no colon |
| `rfc5424` | `<34>1 2026-08-19T10:09:15.003Z host sshd 123 ID47 - msg` | The IETF standard — rsyslog forwarding over the network, `systemd-journal-remote` |
| `bsd` | `Aug 19 10:09:15 host sshd-session[123]:` | Kali (journald `-o short`), Metasploitable (classic syslog), busybox/OpenWrt/Alpine, anything `<pri>`-prefixed |
| `short_full` | `Wed 2026-08-19 10:09:15 IST host sshd[123]:` | journald `-o short-full` |

Two modifiers are optional on the **three classic rows** that share `_TAIL`,
rather than rows of their own, because they appear across formats: a `<pri>`
prefix (present on forwarded lines, absent on local files) and a
`facility.severity` token between host and process (busybox syslogd). RFC 5424
is the exception — that row is built separately and *requires* `<pri>`, the
version digit and a hostname. That token's severities are **enumerated** rather
than matched as `\w+\.\w+`, but not for the reason given here for months: both
forms were tested on 294 fixture lines and the loose one does **not** lose a
dotted process name like `systemd.service` — the row backtracks and hands it
back, zero differences. The enumeration buys failing closed instead, so
`host foo.bar baz: hi` is skipped rather than read as severity `foo.bar` plus
process `baz`.

These four rows replaced two after measuring the gap: **seven real-world
formats were silently skipped, and none were mis-parsed.** Silent skipping is
the better failure, since nothing is corrupted, but a log the parser cannot
read is a log the detectors cannot see. Most of the gap closed by loosening the
two existing rows; only RFC 5424 and `short_full` needed rows of their own.

RFC3339 and RFC 5424 carry a real year. The BSD-family rows do not, so those
timestamps resolve against a reference point — the log file's mtime — with
December→January rollover handled explicitly.

**Timezone awareness is load-bearing.** `aware - naive` raises `TypeError`, so
a file producing both would crash the first time-window subtraction a detector
makes. There are exactly two classes and no row may add a third: the ISO rows
are always aware (an offset is **required**, never optional, so a missing one
cannot silently yield a naive timestamp in an aware file), and the BSD rows are
always naive. `short_full`'s zone is an abbreviation — `IST` is India, Israel
and Irish Standard Time, and no stdlib call resolves it — so it is dropped
rather than guessed, since guessing shifts every timestamp by hours. What keeps
the two classes from meeting is the deployment model below, not luck.

macOS unified logging is deliberately **not** supported: there is no Mac in
this fleet, and its line layout shares nothing with syslog. It stays unparsed
rather than half-parsed.

**Which log does this machine keep?** `parser/log_source.py:detect_ssh_log()`
prefers `/var/log/auth.log` where it exists and is readable, and falls back to
`journalctl`. Mint and Metasploitable have the file; Kali ships none.

One copy of the project runs on each device and reads only that device's logs.
There is no multi-host correlation, and logs are never merged across machines.

### A parser only answers for what it understands

`auth.log` is not an SSH log. It is the authentication log, shared with cron,
sudo, dovecot and anything else touching PAM. `ssh_parser` therefore refuses
lines whose envelope names a process outside
`{sshd, sshd-session, sshd-auth, systemd}`.

Without that check, real data produced 1,224 events labelled `log_source:
"ssh"` from a file containing no sshd at all — cron jobs as SSH sessions, a
mail brute force as SSH authentication failure. Silent, confident, and wholly
wrong.

---

## Detectors

Contract: `detect_x(events) -> [alert dicts]`. One file, one concern, stateless
across runs, never calls another detector. `detectors/registry.py` holds the
list, imported by both `main.py` and the test so the two cannot drift.

| Detector | Watches | Correlates on |
|---|---|---|
| `bruteforce` | fast/slow brute force, root targeting, PAM bursts, unknown root login | source IP |
| `service_anomaly` | repeated service start/stop | service |
| `credential_compromise` | failure burst then success | (username, IP) |
| `behavior` | patterned activity across sliding windows | source IP |
| `session_anomaly` | sessions opening and closing in seconds | username |
| `auth_anomaly` | login by an authentication method these hosts never use | per event |
| `container_anomaly` | `docker exec` into a running container | container |
| `container_escape` | containers configured to reach the host | container |
| `web_anomaly` | scanning, web credential attack, repeated 5xx | source IP |
| `privilege_anomaly` | sudo abuse, credential spray, backdoor accounts, group changes | username / source IP |
| `post_exploitation` | a service account running *any* interactive command, credential-file **writes** to unsanctioned destinations, cron-file writes | username |
| `dns_anomaly` | DNS exfiltration via stuffed subdomain labels; subdomain enumeration | client IP |
| `persistence` | chains of install mechanisms — key, cron job, unit, account, privileged group | username |

### Alerts

```python
{
    "severity":    "high",              # monitor | medium | high
    "alert_type":  "slow_bruteforce",
    "source_ip":   "203.0.113.40",
    "timestamp":   datetime(...),       # from the evidence, not the clock
    "event_ids":   ["7f3a...", ...],    # resolves against events.json
    "recommended_action": "block_ip and report",
}
```

`event_ids` is what makes an alert auditable — every alert can be traced back
to the exact lines that raised it, and the test asserts no alert predates its
own evidence.

### Detection is time-windowed, and the window slides

Every count is over a window, and the window is the **densest run anywhere in
the data**, found with two pointers.

This is not a detail. The window was previously anchored on the most recent
event, so only the tail of a log was ever examined. A labelled brute force of
286 failures in 222 seconds went entirely undetected because the last event in
that file was 24 hours later.

| Detector | Window | Bands |
|---|---|---|
| `bruteforce` — PAM | 180s | 1 signal → medium; ≥2 in window → high |
| `bruteforce` — root | 600s | ≥3 → medium; PAM-correlated → high |
| `bruteforce` — slow | 600s | ≥5 → medium; ≥8 → high |
| `service_anomaly` | 300s | ≥3 → medium; ≥5 → high |
| `credential_compromise` | 600s | ≥5 → medium; ≥8 → high |
| `behavior` | 1800s | ≥2 windows → medium; ≥4 → high |
| `session_anomaly` | ≤20s open→close | short session |
| `web_anomaly` — scanning | 60s | ≥8 → medium; ≥20 or named tool → high |
| `web_anomaly` — auth | 300s | ≥5 → medium; ≥10 → high |
| `auth_anomaly`, `container_*` | per event | — |

**Bands are ordered highest-first and mutually exclusive.** Three separate bugs
in this project were non-exclusive tiers — the same evidence raising two alerts,
or a `high` branch made unreachable by the `medium` test above it. Each was
caused by duplicated alert dicts letting the branches drift, so each detector
now has one alert dict fed by a bands table.

### Suppression is part of the design

Two detectors would be unusable without it, and both were found by real data:

- **Health-check execs.** Containers with a `HEALTHCHECK` exec a probe every
  few seconds forever, and the event stream does not mark them as probes.
  Suppressed on command pattern.
- **Expected privilege.** Portainer legitimately holds `/var/run/docker.sock`
  every second of every day. `container_escape` alerts on findings *not
  expected for that container*, keyed on container **name** — ids change on
  every `docker compose up`.

Likewise `web_anomaly` excludes curl, wget and python-requests from its
scanner list: those are generic clients, and treating automation as attack is
the same mistake.

### Suppression at the output, and what it may not do

`detectors/registry.py:rate_limit()` runs over the concatenated output of
every detector. It exists because `session_anomaly` once emitted 318,116
alerts in a single run — 98.5% of everything the engine said, burying 4,809
correct brute-force alerts. The detector bug was fixed, but a detector *able*
to flood is a structural gap: any future rule can make the same mistake, and
an analyst only ever sees the flood.

It does one thing: **collapse identical findings.** Two alerts agreeing on
every field except timestamp, event ids and recommended action are the same
statement twice, so one survives and a summary row reports how many there
were. That incident was 318,116 copies of one finding, which is why this is
the mechanism that fixes it — org-y's 10.4M-line corpus now yields a single
`short_session` alert.

**A per-type cap was tried here and removed, because on real data it only
ever deleted true positives.** AIT's 70 distinct webshell commands lost their
last 20, and four attack steps lost their only citation: step recall 0.600 →
0.527. Org-y's 1,802 distinct `behaviour_anomaly` alerts — every one of them
citing a labelled attack line, precision 1.000 — lost 1,752, and `dir_scan`
lost its only citation: step recall 0.300 → 0.200. Both losses came from
suppression alone, with no detector changed.

The lesson is that volume is not a defect. 1,802 alerts on a corpus holding
777,978 labelled attack lines is the attack volume, and a cap tight enough to
catch a bad detector is tight enough to delete the findings of a good one.
Distinctness, not count, is what separates a flood from a busy day.

What remains is a ceiling on total output — 10,000, where a real result
cannot reach it — present only so a misfiring detector cannot emit unbounded
output. Past it, output truncates worst-severity-first, and the overflow row's
recommended action is to fix the detector rather than to read the summary.

**The governing rule: suppression may cut rows an analyst reads, but it may
not destroy evidence the engine already holds.** Every summary row carries
event ids sampled evenly across what it replaced, so a suppressed finding
stays traceable at one row's cost. The earlier version carried only the
surviving alert's own ids, which is how org-y's `dir_scan` became
unreachable.

---

## Outputs

`outputs/persistence.py` writes `outputs/{events,alerts,statistics}.json`.
`outputs/stats.py` counts by severity name, so an unlisted severity gets a
bucket rather than silently vanishing.

**These are rebuilt on every run.** There is no history, which is the single
largest structural gap — see below.

---

## Testing

`test_detectors.py`, plain asserts, no framework. It pins the alert set, the
event mix, the normalized shape, id uniqueness, and that no alert predates its
evidence — plus regression checks for specific bugs found in real data.

It runs the same detector list as `main.py` by importing the registry. An
earlier version kept its own copy and had already silently stopped covering a
detector that was running in production.

**Fixture provenance matters.** The Docker and web fixtures are real captured
data. The SSH fixture is synthetic and was written alongside the parser, which
means it agrees with it by construction and cannot falsify it. That asymmetry
is the reason for Phase 11.

---

## Site policy vs. detection logic

`config.py` holds the claims that are true of **these three machines** and of
nothing else. Three values live there, and all three were found to be wrong
when pointed at someone else's logs:

| Value | Claim | Why it is site policy |
|---|---|---|
| `SANCTIONED_AUTH_METHODS` | password auth only | A deliberate local choice. Most servers prefer keys. |
| `TRUSTED_ROOT_TIERS` | root logins are expected from the tailnet | Which address *tiers* this site trusts. The ranges themselves (RFC1918, Tailscale CGNAT + ULA) are facts about the address space and live in `detectors/bruteforce.py:TIER_NETWORKS` |
| `EXPECTED_PRIVILEGE` | Portainer may hold docker.sock | Keyed on the owner's own container names |

`foreign_logs()` drops all three, and `evaluate.py` calls it before every run.
Two of them become *more* sensitive — with no basis to trust an address or a
container, nothing is suppressed — while the auth-method policy goes silent,
because an unknown policy cannot be violated.

**This was not tidiness.** `unauthorized_auth_method` was the only false
positive the engine produced, and it produced one on every corpus it was not
written for. Declaring the corpora foreign removed all five and raised alert
precision on AIT v2.1 from 0.667 to 0.800 and on org-x from 0.333 to 0.500,
with step recall unchanged on all three — no detection was traded for it.

What is deliberately **not** in `config.py`: log formats, anything about Linux
itself, and the expected readers of `/etc/shadow`. That last one is the useful
counter-example — it names PAM helpers, `cron` and `run-parts`, it was measured
against *AIT's* machines rather than the owner's, and it generalised unchanged.
A value being an allowlist does not make it site policy; being a claim about
this site does.

Detectors read these names at call time, never binding them at import, so the
switch reaches a module that is already loaded. The test covers that
specifically, since it is the one way this silently stops working.

---

## Known structural gaps

- **No history.** `outputs/*.json` are overwritten each run, so nothing can be
  compared over time. This blocks the dashboard, the AI layer, lateral-movement
  detection and real escape baselining.
- **Batch only.** The whole file is read, then processed, then the program
  exits. Nothing follows a live log.
- **Detection thresholds are in code.** Windows and severity bands are
  literals in each detector. That is deliberate — a band is part of what a
  detector *means*, and moving it away from the logic it governs makes both
  harder to read. **Site policy is not**: see below.
- **Every detector rescans the full list.** Fine at fixture volume, and 57,000
  lines/sec on real data, but unbounded for a long-running process.
- **`container_escape` cannot fire yet.** It needs `docker inspect` enrichment
  that no collector produces, and correctly reports nothing rather than
  assuming un-enriched containers are safe.

---

## Planned — not implemented

**Streaming (Phase 9).** `log_source.py` already resolves the right input per
machine; streaming adds `journalctl -f` / `tail -F` and incremental detection.
That requires bounded state: expiring events past the widest window (1800s) and
dropping per-key state once a source goes quiet.

**Retention (Phase 5).** A durable store behind `persistence.py` so runs
accumulate instead of overwriting. Everything in the list above depends on it.

**External evaluation (Phase 11).** Measuring precision and recall against the
AIT Log Data Set's published labels, with tuning and holdout sets kept
separate. See `ROADMAP.md`.
