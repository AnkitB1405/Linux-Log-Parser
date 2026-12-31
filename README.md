<div align="center">

# Linux Log Parser

**A detection engine for a Linux homelab — ten log sources normalised into one
event stream that fourteen detectors read.**

Pure Python standard library. No dependencies, no framework, no database.

`alert precision 1.000` · `1.5M labelled events scored` · `2 of 3 corpora scored blind first`

</div>

---

## The result

The engine is scored against **public labelled attack corpora**, not against
its own test fixtures. Two of the three were held back until first contact —
and first contact was bad: **alert precision 0.667 and 0.333, step recall
0.381 and 0.100.** The gaps those two runs exposed were then closed by work
that used those corpora, so the figures below are not blind-holdout scores.
What they show is a gap found and fixed, which is the more useful claim and
the only one the git history supports.

| Corpus | Events | Alerts | Alert precision | Step recall | Role |
|:---|---:|---:|:---:|:---:|:---|
| AIT Log Data Set v1.1 | 643,442 | 110 | **1.000** | 0.678 | developed against |
| AIT Log Data Set v2.1 | 657,435 | 12 | **1.000** | 0.810 | blind at first contact |
| Web Server Log Dataset, org-x | 223,508 | 10 | **0.800** | 0.900 | blind at first contact |

```bash
python3 check_scores.py     # re-runs the harness; fails if a score drops
```

Those floors are pinned in the repository, because suppression logic twice
silently moved the headline number and both times it was found by hand, weeks
later.

<details>
<summary><b>The caveats, which belong next to the numbers</b></summary>

<br>

**org-x's 0.900 is honestly 0.800.** One of the nine steps, `dir_scan`, ticks
over on label overlap and cannot be earned. Take one exact request —
`GET /1.php` answered 302 — which appears **27,097** times: **24,034 are
unlabelled, 3,061 are labelled `dir_scan`**, and 2 carry a different label.
One client address, one protocol version. The only difference is the user agent
(uptime monitors versus a Windows browser), so the label encodes *"came from a
Windows browser"*, which is the dataset's own rule. Earning it means flagging
all normal Windows traffic.

**AIT v1.1's 0.678 is the corpus ceiling, not a shortfall.** Of the 19 steps
still uncited: 7 are shell builtins — `cd`, `pwd`, `history` — and a builtin
never calls `execve`, so no audit record exists at any volume; 5 are label
noise whose audit groups contain only Dovecot traffic that happened to fall
inside the attack window; 7 are coverage gaps whose only parsed lines are
Horde `access.log` POSTs. None can be bought without false positives.

**AIT v2.1's 0.810 is near its ceiling too.** `crack_passwords` lives in a
logstash **CPU-metrics** file, so detecting it means parsing telemetry and
building a resource-anomaly detector — a different kind of system, out of
scope by choice. `exfiltration-service` is 2 lines. `webshell_cmd` and
`webshell_upload` would need re-admitting `python-requests` as a scanner
agent, which this engine excludes on purpose.

**Only AIT ships per-line ground truth.** The Web Server Log Dataset ships
coarse YAML *rules* — `rce_shell` is literally the pattern `POST`, so every
POST request carries an attack label. Its precision is not comparable to
AIT's; its value here is parse coverage on real production traffic.

**A fourth corpus is excluded by decision.** The Web Server Log Dataset's
org-y (10.4M lines) is not scored: six of its ten "attack steps" are one or
two labelled lines each — three of them the same action suffixed `_1`/`_2` —
while a seventh is 777,978 lines, so a step recall over that mostly measures
how many single-line steps are invisible. Its real contributions came from
reading its component logs directly: the evidence that `service_anomaly`'s
density bands were near-noise on systemd, and **live malware in its cron**
fetching and executing a remote script as root every 15 minutes.

</details>

---

## Dashboard

```bash
python3 dashboard.py     # -> outputs/dashboard.html
```

![Log Parser dashboard](screenshots/dashboard-light.png)

One file that opens from disk — no server, no network, no build step. Every
chart is SVG written by `dashboard.py` itself, for the same reason the engine
has no `requirements.txt`. It reads whatever evaluation runs are present and
omits the rest, and it follows the system light/dark preference.

<details>
<summary>Dark theme</summary>

<br>

![Log Parser dashboard, dark theme](screenshots/dashboard-dark.png)

</details>

---

## Quick start

```bash
git clone https://github.com/AnkitB1405/Linux-Log-Parser
cd Linux-Log-Parser

python3 main.py              # the reproducible fixture run
python3 test_detectors.py    # 10 checks, plain asserts, no framework
python3 dashboard.py         # -> outputs/dashboard.html
```

No install step, no virtualenv, no `requirements.txt`. Python 3.10+.

**To run it against your own machine**, see [`deploy/`](deploy/) — a collector
and an installer for the three sources that need configuring before they log
anything.

---

## How it works

### Two authors per line

The single idea the whole engine rests on:

```
Aug 19 10:09:15 shadow sshd[3344602]: Failed password for root from 45.155.205.211
└──────────── ENVELOPE ────────────┘  └──────────── MESSAGE ──────────────────┘
         written by the OS                      written by OpenSSH
```

The two halves change independently. The envelope changes when you change
machine; the message changes only when the application itself changes. So **a
new machine costs an envelope row and a new application costs a message table
— neither costs a parser.**

`parser/envelope.py` reads four OS formats, auto-detected from the line itself
with nothing declaring which: `rfc3339` (Mint, journald `-o short-iso`),
`rfc5424` (the IETF standard, rsyslog forwarding), `bsd` (Kali, classic
syslog, busybox) and `short_full` (journald `-o short-full`). A `<pri>`
prefix, a `facility.severity` token and the hostname itself are all optional
across every row, because they cut across formats rather than identifying one.

### Ten sources, one event

| Source | Parser | Strategy | What it answers |
|:---|:---|:---|:---|
| **SSH** | `ssh_parser.py` | regex — 16-row message table | who got in, and who tried |
| **auth.log** | `auth_parser.py` | regex — 20 patterns | sudo, su, cron, every PAM consumer |
| **Apache / Nginx** | `web_parser.py` | regex — quoted-field aware | scanning, payloads, credential attacks |
| **Docker** | `docker_parser.py` | `json.loads` + action table | container lifecycle and access |
| **auditd** | `audit_parser.py` | regex + multi-line assembly | what happened *after* a break-in |
| **DNS** | `dns_parser.py` | regex — 4 rows | exfiltration, enumeration, reverse sweeps |
| **syslog** | `syslog_parser.py` | regex — 15 rows | systemd units, kernel, **what cron ran** |
| **mail** | `mail_parser.py` | regex — two formats | Exim transactions, VRFY enumeration |
| **Suricata** | `suricata_parser.py` | `json.loads` + allowlist | IDS alerts, blocked traffic, TLS |
| **OpenVPN** | `vpn_parser.py` | regex — own envelope | sessions, and where they came from |

Everything routes through `parser/event_schema.py:create_event()`, so **no
detector can tell which source produced an event.** That is what made the
tenth source cost a pattern table instead of a rewrite.

> **Regex is for text written to be read by humans. `json.loads` is for text
> written to be parsed by machines.** The Docker parser was written the day
> after the regex migration and deliberately does not use it.
>
> That choice turned out to be measurable: `suricata_parser` was written
> against one host and read **100.0%** of its allowlisted records on three
> hosts it had never seen, including a signature the tuned host never
> produced. There is no pattern to overfit.

### Fourteen detectors

One file each, one concern each, stateless across runs, and none calls
another. `detectors/registry.py` holds the list, imported by both the pipeline
and the test so the two cannot drift.

| Detector | Detects |
|:---|:---|
| `bruteforce` | fast/slow brute force, root targeting by **trust tier**, PAM correlation |
| `credential_compromise` | a failure burst then a success on the same user + address |
| `behavior` | patterned activity across sliding windows |
| `session_anomaly` | sessions opening and closing within seconds |
| `service_anomaly` | units that will not stay up — systemd's own failure signal where it exists |
| `auth_anomaly` | a login by a method these hosts never use — a *persistence* indicator |
| `privilege_anomaly` | sudo abuse, credential spray, backdoor accounts, `su` guessing |
| `post_exploitation` | a service account running **anything** interactive, or authenticating as someone else |
| `persistence` | *chains* of install mechanisms — key, cron job, unit, account, group |
| `web_anomaly` | scanning, SQLi/RCE/XSS/traversal payloads, credential attacks, 5xx bursts |
| `dns_anomaly` | exfiltration via stuffed labels, subdomain enumeration, reverse sweeps |
| `vpn_anomaly` | a known account's first session from an address it has never used |
| `container_anomaly` | `docker exec` into a running container |
| `container_escape` | containers configured with a route onto the host |

**Detection is time-windowed, never a raw count** — five failures ever is
normal, five in ten seconds is an attack. Each window is the **densest run
anywhere in the data**, found with two pointers. That is not a detail: the
window used to be anchored on the file's last event, and a labelled brute
force of **286 failures in 222 seconds went entirely undetected** because that
file's last *failure* was 24 hours later.

Severity bands are ordered highest-first and mutually exclusive, in a table
per detector. Three separate bugs here were non-exclusive tiers.

---

## How it is measured

The signature idea, and the most useful thing in the project:

```
labelled  ->  parsed  ->  cited by an alert
          ↑             ↑
   coverage gap     detection gap
  (fix a PARSER)   (fix a DETECTOR)
```

A labelled attack line no parser consumed is a **coverage** ceiling. A line
that was parsed but no detector mentioned is a **detection** miss. Same missed
attack, completely different fix — and one blended "recall" number tells you
which neither.

Precision splits too. **Alert precision** — the fraction of alerts citing at
least one labelled attack line — is what an analyst experiences. **Event
precision** is flattered by a single alert citing ten thousand lines. Both are
reported; alert precision is the headline.

`fetch_ait.py` reads the 3.4 GB AIT archive over **HTTP range requests** —
the file index costs 0.2 MB instead of 3,405 MB, and single members are
inflated from their recorded offsets, including nested stored zips.

---

## What the measurement found

Every one of these was invisible to a passing test suite and surfaced within
minutes of pointing the code at data it was not written against.

**99.90% of Apache lines parsed, and the missing 0.10% was 100% attacks.**
Against 100,445 real lines the web parser failed on 100 — every one an XSS or
command-injection payload, all failing on an escaped quote inside the request
field. Attack payloads carry quotes; ordinary browsing does not.

**1,224 confident events from a file with no SSH in it.** The SSH parser
captured the process name and ignored it. Pointed at a real `auth.log` — 910
cron lines, 314 Dovecot lines, no sshd at all — it produced 1,224 events
labelled as SSH. Worse than a parse failure, because a failure is visible.

**One finding, repeated 318,116 times.** Three faults in one detector: an open
session was read but never removed, so every close re-matched every open still
in the list; a close from a *failed* login was counted as closing a session;
and one alert per session pair was the wrong granularity even when correct.
98.5% of all output, burying 4,809 correct alerts.

**The fix for that flood then deleted 1,752 correct answers.** A cap of 50
alerts per type was added to make flooding impossible. Probing the uncapped
output later showed one detector raising 1,802 alerts, every one distinct and
every one citing a labelled attack line. The cap kept 50. **Volume is not a
defect; duplication is** — the cap is gone, and collapsing identical findings
does the work.

**A security policy that was only true in one house.** These machines run
password authentication only, so a successful publickey login means a key
nobody installed. Written as a fact about Linux rather than a choice about
this fleet, it produced a confident high-severity false positive on every
corpus it was not written for. Site policy now lives in one file.

**`sh -c` was excluded on evidence nobody could see.** Post-exploitation
deliberately ignored it, because every benign occurrence was Horde webmail
calling `sendmail`. True — but all six carry their command line in one
*unquoted hex* argument the parser never matched. The exclusion rested on a
payload that was being silently dropped.

**Every failed PAM authentication was typed as a success.** auditd wraps the
payload in `msg='...'`, so `res` is the last field inside it and the closing
single quote was never stripped: `res=failed'` never equalled `"failed"`.
Found by building the first consumer of those events — nothing had ever read
them.

**The detector meant to find unstable services found none of them.** Measured
against real syslog from a host where nothing was flapping, the density bands
raised 9 alerts, 4 of them `high`, and named **none of the 3 units that had
actually failed**. `user@0.service` starts and stops on every root login. It
now uses systemd's own `Failed with result` and restart counter instead.

**`Feb 29` killed a whole file's parse.** AIT was captured in 2020, a leap
year, and carries 22,036 such lines. Resolved against a non-leap reference
year they raised `ValueError` — aborting the file rather than one line.

---

## Running it on your own machines

```bash
bash deploy/install.sh                      # dry run — prints, changes nothing
sudo bash deploy/install.sh --apply         # auditd rules, docker capture, dnsmasq
python3 deploy/collect.py                   # survey what this machine has
sudo python3 deploy/collect.py --out live/  # collect it
```

**Why automated collection was never wired into the pipeline here, and why it
ships anyway.**

Three machines — a laptop, an always-on homelab and a deliberately vulnerable
Metasploitable VM — could not between them produce anything close to the
volume or the variety of a public corpus. **No matter what was tried, their
combined output never came near what AIT and the org datasets gave.** A quiet
home network generates very little: a handful of SSH logins, cron running on
schedule, a web server nobody is attacking. The interesting lines are the ones
an attacker writes, and nobody was attacking.

One AIT host alone carried **12.4 GB of auditd across 59.5 million lines**.
The corpora here hold **1.5 million labelled events** between them, including
a real `dnsteal` exfiltration channel, a live `hydra` run, a webshell with 37
distinct post-exploitation commands, and an intruder arriving on a VPN with
stolen credentials.

Two things follow, and both are why collection is a deliberate step rather
than part of `main.py`:

- **Own logs cannot measure detection quality.** Precision and recall need
  *labels* — somebody has to have recorded which lines were the attack. Local
  logs have none, so the engine can report what it read and what fired, but
  not whether it was right. Every number in this project comes from labelled
  data for that reason.
- **`main.py` has to stay reproducible.** The test suite pins 442 events and
  41 alerts. A pipeline that read whatever today's machine happened to log
  could not be pinned to anything.

So collection was left until the detection was worth deploying. **It is ready
now** — [`deploy/`](deploy/) holds a collector that surveys all ten sources
and reports what it cannot read, plus an installer for the three that log
nothing until they are configured (auditd rules, Docker event capture,
dnsmasq query logging). The installer is a dry run by default.

On the laptop this was written on, `collect.py` finds **4 of 10 sources
readable and 6 absent** — the same finding as above, in miniature.

Before trusting the output on your own hosts, read the site-policy section of
[`deploy/README.md`](deploy/README.md). Three values in `config.py` are claims
about *these three machines* — most importantly `SANCTIONED_AUTH_METHODS =
{"password"}`, which will raise `high` on **every** login if you use SSH keys.

---

## Testing

```bash
python3 test_detectors.py    # 10 checks, 442 events -> 41 alerts
python3 check_scores.py      # corpus score floors
```

Plain `assert`, no framework. The source list is **imported from `main.py`,
not restated** — an earlier version kept its own list and silently stopped
covering four of nine parsers, with nothing failing.

**Each check pins a bug that actually shipped**, which is the reason to read
them rather than just run them:

| Check | The bug it prevents coming back |
|:---|:---|
| `check_escaped_quotes` | the 100 unparsed Apache lines that were all attacks |
| `check_timestamps` | year-less stamps landing in 1900, and a Dec→Jan span going backwards |
| `check_envelopes` | 13 OS formats across 4 rows, plus the timezone-awareness invariant — `aware - naive` raises `TypeError` and every detector subtracts timestamps |
| `check_rate_limit` | 5,000 identical alerts collapse to one row; 5,076 *distinct* ones are all kept |
| `check_site_policy` | local policy applies here and goes silent on a foreign log |
| `check_escape_assessment` | 4 findings on a captured privileged config, 0 on every real data-volume layout |
| `check_docker` | health-check probes are seen and *rejected*, not merely absent |

Nine of the ten fixtures are real captures. The SSH one is synthetic and was
written alongside its parser, so it agrees with it by construction and cannot
falsify it — which is why the evaluation harness exists.

---

## Project structure

```text
Linux-Log-Parser/
├── main.py                  # parse -> detect -> persist
├── config.py                # site policy: true of THESE machines only
├── evaluate.py              # score against published labels
├── check_scores.py          # floors, so a score cannot silently drop
├── dashboard.py             # -> outputs/dashboard.html, zero deps
├── fetch_ait.py             # read a 3.4 GB zip over HTTP range requests
├── slice_audit.py           # cut 59.5M audit lines to a measurable slice
├── prepare_web.py           # YAML attack rules -> per-line labels
│
├── parser/                  # ten parsers + the shared envelope + the schema
├── detectors/               # fourteen detectors + the registry and rate limiter
├── deploy/                  # collector and installer for a real machine
├── sample_logs/             # ten fixtures, nine of them real captures
├── outputs/                 # events, alerts, statistics, dashboard, scores
├── screenshots/             # dashboard captures
├── social/                  # write-up drafts
└── test_detectors.py        # 10 checks
```

Not committed: the evaluation corpora, and `journal/` (personal study notes).

---

## Potential upgrades

Everything below is a deliberate next step rather than a gap — the engine is
complete and measured as it stands.

**Historical retention.** `outputs/*.json` are rebuilt every run, so nothing
is compared across time. This is the single dependency under a live
operational dashboard, lateral-movement detection and any trend analysis.

**Streaming instead of batch.** The whole corpus is held in memory and every
detector rescans the full list. There is no measured ceiling for that — this
file claimed "around 5M events per run" for months with nothing behind it, and
org-y's 10.4M-line run contradicts it. A windowed event buffer that evicts
anything older than the widest window (1800s) fixes the design regardless, and is the same piece of work as following a
live log rather than reading it once.

**A detector that reads `ids_alert`.** The Suricata parser produces events
nothing consumes — coverage without detection. The useful version correlates
IDS alerts with `web_anomaly`'s findings on the same address.

**Multi-host correlation.** One copy runs per device and reads only that
device's log, so there is no cross-host view. An attacker moving from the
laptop to the homelab is two unrelated findings today.

**Resource-anomaly detection.** One labelled attack in AIT v2.1 is only
visible as a CPU spike in a metrics file. Catching that class means reading
telemetry as well as logs.

**Trust tiers from a live interface list.** The tiers are correct but their
ranges are static; deriving them from the host's own routing table would mean
a new VPN subnet needed no edit.

---

## Design philosophy

Built as a learning-oriented security engineering exercise, with one rule that
turned out to matter more than any other: **measure, then decide.**

The measurement overturned the project's own plans three separate times. A
mail parser sat at priority 1 on the assumption it would recover missed
attacks; measurement showed those were detection gaps, not coverage gaps, and
building it recovered nothing — exactly as predicted. A path-based web rule was
demoted on one corpus's evidence and re-promoted on another's. An IDS feed,
526 MB of it, turned out to be 94% one signature already caught elsewhere.

Every threshold in the engine has the number behind it written next to it, and
several rules exist in the form of a *documented refusal* — recall that was
left on the table because buying it would have cost precision.

---

## AI assistance

Claude (Anthropic) is used on this project for **documentation, research,
learning and debugging only**. All source code — parsers, detectors, the event
schema and tests — is written by me.

The git history reflects this: code commits are authored by `AnkitB1405`,
documentation and generated-artifact commits by `Claude`. Both are committed
by `AnkitB1405`.

---

## Datasets

- **AIT Log Data Set** v1.1 and v2.1 — Landauer et al., AIT Austrian Institute
  of Technology. CC BY-NC-SA. [Zenodo](https://zenodo.org/records/4264796)
- **Web Server Log Dataset** — MIT licensed.

Neither corpus is redistributed in this repository.

---

<div align="center">

**Ankit Bembalgi**

Cybersecurity Enthusiast • AI Engineer • Automation Builder

[github.com/AnkitB1405/Linux-Log-Parser](https://github.com/AnkitB1405/Linux-Log-Parser)

</div>
