"""
Suricata `eve.json` — the IDS feed.

Deliberately not regex, for the same reason as `parser/docker_parser.py`:
eve.json is one JSON object per line, written to be parsed by a machine.
`json.loads` plus two dict lookups does the whole job. The `suricata/fast.log`
sitting next to it is the same findings rendered for a human to read, and it is
deliberately NOT parsed here — see WHY NOT fast.log below.

VOLUME IS THE WHOLE PROBLEM

AIT's mail.cup.com eve.json is 932,689 lines and 526 MB for ONE host and ONE
month. Measured over the whole member:

      368,339  39.49%  dns
      282,039  30.24%  flow
      105,553  11.32%  fileinfo
       91,931   9.86%  http
       75,302   8.07%  stats
        6,678   0.72%  alert
        2,847   0.31%  tls

Reading all of it would hand the engine 923,164 records that are not findings
and then make all eleven detectors rescan them. That is the auditd mistake
(`parser/audit_parser.py`, `slice_audit.py`) with a different file name. So
EVENT_TYPES is an allowlist and keeps 1.03% of the member — 9,525 events.

Why each excluded type is excluded:

  `stats`     Suricata's own telemetry. One line carries ~250 counters and no
              per-event security content at all. 8% of the volume.
  `flow`      One record per expired flow: packet and byte counts, no content.
              A flow record cannot tell you what happened inside it; that is
              what the alert is for. 30% of the volume.
  `http`      Already parsed. `parser/web_parser.py` reads this same host's
  `fileinfo`  Apache access log, and AIT ships both. Emitting Suricata's copy
              too would double every HTTP request into every detector's time
              window and inflate every count-based band. 21% of the volume,
              and zero new facts.
  `dns`       The largest single contributor, and on this host 368,339 records
              that are overwhelmingly the mail server's own PTR lookups. DNS
              exfiltration and DGA beaconing are real signals, but no detector
              consumes DNS. Add the row when one does.

WHY NOT fast.log

Not laziness — awareness. fast.log stamps a line `02/29/2020-00:00:13.674931`
with no offset, so it can only ever be parsed naive. eve.json stamps the same
alert `2020-02-29T00:00:13.674931+0000`, where the offset is always present, so
it is always aware. A parser that emitted both classes would be the exact bug
CLAUDE.md spends a paragraph on: `aware - naive` raises TypeError, and one
source producing both crashes the first time-window subtraction.

And there is nothing to gain by taking that risk. fast.log is a strict subset:
6,678 lines against eve.json's 6,678 `alert` records — the same findings with
fewer fields (no flow_id, no action, no request context). So fast.log is used
here as independent ground truth for the alert count, not as an input.

SEVERITY

Suricata's scale is inverted (1 = most severe) and runs 1-4; the project's is
monitor/medium/high. Passing the number through would mean the opposite of
what the project's bands mean, so SEVERITIES translates it — and translates it
DOWN, because measured against AIT's labels Suricata's severity is inversely
correlated with precision on this corpus:

    sev=1   375  ET POLICY Http Client Body contains pass= in cleartext
                 -> 230 of them are ordinary users logging in to webmail,
                    144 are hydra, 1 is the upload. 40% precision.
    sev=1     6  ET WEB_SERVER ColdFusion access            -> all nikto
    sev=2     2  GPL ATTACK_RESPONSE id check returned root -> all webshell
    sev=3 6,294  SURICATA HTTP METHOD terminated by
                 non-compliant character                    -> all nikto

Every one of the 230 false positives in the whole member sits at Suricata
severity 1. So severity 1 does not mean `high` here. More to the point, `high`
in this project is what a detector says after correlating a window of events —
one IDS line is a signal, not a conclusion, the same reason `bruteforce` needs
two PAM signals before it says `high`. Nothing in this parser emits `high`;
the raw number stays in `details["suricata_severity"]` so a detector can band
on it later without having to know Suricata's scale is backwards.
"""

import json
import os
import sys
from collections import Counter
from datetime import datetime

from parser.event_schema import create_event

LOG_SOURCE = "suricata"

# eve.json event_type -> project event_type. Everything not named here is
# dropped; the docstring has the volume numbers and the reason for each.
#
# The names say "ids", not "suricata", because they describe the class of fact
# rather than the vendor: a Snort or Zeek parser would emit the same three and
# any detector reading them would work unchanged.
EVENT_TYPES = {
    "alert": "ids_alert",
    # Suricata in IPS mode. Same shape — a `drop` record carries the same
    # `alert` sub-object — so this is one row and no extra code. It is here
    # because collapsing it into ids_alert would lose the difference between
    # an attack detected and an attack prevented, and leaving it out of the
    # allowlist would discard the record of a blocked attack silently.
    # ponytail: untested — no AIT host runs Suricata inline, so there is not
    # one `drop` record in the corpus. Verify against a real IPS before
    # trusting it.
    "drop": "ids_blocked",
    # 0.31% of the member, and the only plaintext fact here that nothing else
    # in the project can see — no other parser is given a certificate. All 26
    # tls records sampled from mail.cup.com carry `issuerdn: CN=ChangeMe`,
    # which is a real finding about the host and invisible everywhere else.
    "tls": "tls_session",
}

# Suricata severity (1 = most severe, 4 = informational) -> project severity.
# Deliberately tops out at `medium`: see SEVERITY in the module docstring.
# Anything unrecognised or absent lands on `monitor` — severity is never
# invented upward.
SEVERITIES = {1: "medium", 2: "medium", 3: "monitor", 4: "monitor"}

# Sub-object -> the keys worth promoting into `details`. Same reasoning as
# docker_parser's KEPT_ATTRIBUTES: an alert record offers 12 top-level keys and
# three nested objects, and copying all of them buries the four that matter.
#
# Left out on purpose:
#   alert.gid, alert.rev   ruleset bookkeeping, not facts about the traffic
#   alert.severity         kept, but under its own name below, so the
#                          translation above stays auditable
#   src_port               ephemeral; flow_id is the pivot back to the pcap
#   in_iface               one value for the whole file on a single-homed host
#   tls.fingerprint        20 bytes of hex with no consumer
#   tls.notbefore/notafter cert lifetime is a finding, but needs a detector
#   http.http_user_agent   web_parser already does scanner-agent matching on
#                          the same requests; this would duplicate it
KEPT_FIELDS = {
    # The finding itself. Without the signature and its sid an alert is not
    # evidence, it is a timestamp.
    "alert": ("signature", "signature_id", "category", "action"),
    "tls": ("subject", "issuerdn", "sni", "version"),
    # Present on 6,676 of 6,678 alerts: the request that tripped the rule.
    # Same role as docker_parser's details["command"] on an exec event — it is
    # the difference between a finding and a rumour.
    "http": ("url", "http_method"),
}

# Promoted from the top level of every record. dest_ip/dest_port are what was
# attacked; flow_id is the join key back to the full eve.json record, which is
# how an alert cites its own evidence.
KEPT_TOP = ("dest_ip", "dest_port", "proto", "flow_id")


def identify_event(line):
    """One eve.json line to a normalized event, or None."""

    line = line.strip()

    if not line:
        return None

    try:
        raw = json.loads(line)
    except json.JSONDecodeError:
        return None

    # A bare list or string is valid JSON and has no .get().
    if not isinstance(raw, dict):
        return None

    event_type = EVENT_TYPES.get(raw.get("event_type"))

    if event_type is None:
        return None

    alert = raw.get("alert") or {}

    details = {}

    for section, keys in KEPT_FIELDS.items():
        body = raw.get(section) or {}
        details.update({key: body[key] for key in keys if key in body})

    details.update({key: raw.get(key) for key in KEPT_TOP})

    # The untranslated number, so the mapping above can be checked against the
    # event it produced rather than taken on trust.
    details["suricata_severity"] = alert.get("severity")

    return create_event(
        # Always aware: eve.json's offset is not optional. See WHY NOT
        # fast.log — this parser emits exactly one awareness class.
        timestamp=datetime.fromisoformat(raw["timestamp"]),
        log_source=LOG_SOURCE,
        event_type=event_type,
        severity=SEVERITIES.get(alert.get("severity"), "monitor"),
        # eve.json carries no hostname unless `sensor-name` is configured, and
        # no user concept at all — it reads packets, not sessions. Left None
        # rather than invented.
        host=None,
        username=None,
        source_ip=raw.get("src_ip"),
        details={key: value for key, value in details.items() if value is not None},
    )


# A sample of AIT mail.cup.com's eve.json: every `alert` record and every
# labelled line, plus every 150th line for context — 28,654 of 932,689. Built
# this way because a flat prefix of a chronological log holds almost no alerts.
EVE_SAMPLE = "ait/data-mail.cup.com-suricata-eve-sample.json"
FAST_LOG = "ait/data-mail.cup.com-suricata-fast.log"


def _lines(path):
    """
    The local sample if it is on disk, else a 1 MB prefix pulled from AIT.

    `fetch_ait` is imported here and not at module scope on purpose: main.py
    imports this parser, and the pipeline must not pull in urllib to parse a
    local file.
    """

    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            yield from handle

        return

    import fetch_ait

    print(f"  {path} not on disk - inflating a 1 MB prefix from AIT instead")
    entry = fetch_ait.index()["data/mail.cup.com/suricata/eve.json"]

    yield from fetch_ait.stream_lines(entry, 1.0)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else EVE_SAMPLE

    seen, kept, severities = Counter(), Counter(), Counter()
    events = []

    for line in _lines(path):
        line = line.strip()

        if not line:
            continue

        try:
            seen[json.loads(line).get("event_type")] += 1
        except (json.JSONDecodeError, AttributeError):
            seen["<unparseable>"] += 1

        event = identify_event(line)

        if event:
            events.append(event)
            kept[event["event_type"]] += 1
            severities[event["severity"]] += 1

    total = sum(seen.values())
    claimed = sum(count for name, count in seen.items() if name in EVENT_TYPES)
    coverage = 100 * len(events) / claimed if claimed else 0.0

    print(f"\n{path}\n")
    print(f"  {total:,} lines read")
    # Against the whole 932,689-line member this is 1.03%; the sample is
    # alert-weighted on purpose, so its ratio is not the real-world one.
    print(f"  {len(events):,} events kept"
          f"  ({100 * len(events) / total:.2f}% of the lines in THIS file)")
    print(f"  {claimed:,} lines of an allowlisted type"
          f"  -> {coverage:.1f}% coverage of what this parser claims\n")

    print(f"  {'eve.json type':<16}{'lines':>10}   project event_type")

    for name, count in seen.most_common():
        print(f"  {str(name):<16}{count:>10,}   {EVENT_TYPES.get(name, '-- dropped --')}")

    print(f"\n  {'project severity':<16}{'events':>10}")

    for name, count in severities.most_common():
        print(f"  {name:<16}{count:>10,}")

    # --- invariants ---------------------------------------------------------

    assert events, f"no events parsed from {path} - wrong file?"

    # The load-bearing one. `aware - naive` raises TypeError, so one source
    # producing both classes crashes the first time-window subtraction. Every
    # eve.json timestamp carries an offset, so every event here is aware.
    assert all(e["timestamp"].tzinfo is not None for e in events), "naive timestamp"

    assert all(e["log_source"] == LOG_SOURCE for e in events)
    assert all(e["event_type"] in EVENT_TYPES.values() for e in events)
    assert all(e["severity"] in ("monitor", "medium", "high") for e in events)

    # Nothing in this parser may emit `high`: one IDS line is a signal, not a
    # correlated conclusion.
    assert "high" not in severities, "a raw IDS line must not claim high"

    # Promoted to the top level because every detector correlates on it.
    assert all(e["source_ip"] for e in events), "source_ip not promoted"

    # Pins the field allowlist: a widened KEPT_FIELDS is a deliberate act, not
    # something that drifts in because a record happened to carry more keys.
    declared = {key for keys in KEPT_FIELDS.values() for key in keys}
    declared |= set(KEPT_TOP) | {"suricata_severity"}
    assert all(set(e["details"]) <= declared for e in events), "undeclared detail key"

    alerts = [e for e in events if e["event_type"] == "ids_alert"]

    assert alerts, "a Suricata feed with no alerts in it is not a useful check"
    assert all(e["details"].get("signature") and e["details"].get("signature_id")
               for e in alerts), "an alert without its rule is not evidence"

    # The translation, checked against the events it produced rather than read.
    assert all(SEVERITIES.get(e["details"].get("suricata_severity"), "monitor")
               == e["severity"] for e in alerts), "severity mapping drifted"

    assert identify_event("") is None
    assert identify_event("   \n") is None
    assert identify_event("02/29/2020-00:00:13 [**] not json [**]") is None
    assert identify_event('["valid json, not an object"]') is None
    assert identify_event('{"event_type":"stats","stats":{"uptime":1}}') is None
    assert identify_event('{"event_type":"flow","src_ip":"1.2.3.4"}') is None

    # fast.log is the same findings written for a human, one line per alert, so
    # its line count is ground truth for the alert count that is independent of
    # anything above. Only meaningful against the full-alert sample.
    if path == EVE_SAMPLE and os.path.exists(FAST_LOG):
        with open(FAST_LOG, encoding="utf-8", errors="replace") as handle:
            fast = sum(1 for line in handle if line.strip())

        assert len(alerts) == fast, f"{len(alerts)} alerts vs {fast} fast.log lines"
        print(f"\n  cross-check  {len(alerts):,} ids_alert events"
              f" == {fast:,} fast.log lines")

    print("\n  all invariants hold\n")
