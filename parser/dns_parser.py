"""
dnsmasq query log — DNS as a data channel.

DNS is the one protocol that leaves almost every network unfiltered, so it is
also the one an intruder reaches for when the egress rules close. The queries
themselves are the payload: a name is just bytes the resolver will carry
outward on your behalf, and the attacker's own nameserver is the far end.

    Jan 15 00:00:03 dnsmasq[14522]: query[A] <226 chars of base32> ... from 10.35.33.111
    └──────────── ENVELOPE ────────┘  └──────────────── MESSAGE ───────────────────────┘

Two things about this envelope are worth naming, because both broke something:

  NO HOSTNAME. dnsmasq writes the process directly after the timestamp, with
  no host field at all. `parser.envelope` makes the host optional for exactly
  this reason; before that, all 240,582 lines of the AIT v2.1 dnsmasq log were
  skipped silently. `host` comes back None here and that is correct.

  NAIVE TIMESTAMPS. These are BSD-family lines with no year, so the year is
  resolved against `envelope.REFERENCE` — set it from the file's mtime when
  reading an archive, the way main.py does for the SSH fixture.

One query produces three or four lines (query, forwarded, reply, sometimes
cached), so an event count roughly three times the query count is right, not
double-counting. Only the `query` line names the client, which is why
`source_ip` is populated there and nowhere else: the upstream resolver on a
`forwarded` line is infrastructure, not a party to the request, and lives in
`details` as `resolver`.
"""

import re

from parser.envelope import parse_line
from parser.event_schema import create_event

LOG_SOURCE = "dns"

# Which processes this parser is entitled to speak for.
#
# dnsmasq is also a DHCP server and writes that half of its work under a
# separate `dnsmasq-dhcp` tag — DHCPACK, DHCPREQUEST, lease traffic. Those are
# not DNS events and claiming them would put lease churn in a DNS event
# stream, the same mistake SSH_PROCESSES exists to prevent on auth.log.
DNS_PROCESSES = {"dnsmasq"}

# --- Message patterns -----------------------------------------------------
#
# One row per shape, matched against the message body only. Named group
# `source_ip` is promoted onto the event; every other group lands in
# `details`. Adding a message shape is adding a row, not editing control flow.
#
# Ordering is not load-bearing: each row is pinned by its own leading verb, so
# no row can claim another's lines. Anchored at both ends on purpose — `$`
# is what guarantees the `\S+` domain group swallowed the whole name rather
# than stopping somewhere convenient.
#
# The record type is `[^\]]+` rather than `[A-Z]+` because dnsmasq spells a
# type it does not know as `query[type=65]`. A tighter class would drop those
# lines, and an unrecognised record type is more interesting than a normal
# one, not less.
DNS_PATTERNS = [
    ("dns_query", re.compile(
        r"^query\[(?P<record_type>[^\]]+)\] (?P<domain>\S+) "
        r"from (?P<source_ip>\S+)$")),

    ("dns_forwarded", re.compile(
        r"^forwarded (?P<domain>\S+) to (?P<resolver>\S+)$")),

    # reply / cached / config / /etc/hosts all share this shape. The verb says
    # where the answer came from and the answer says what it was; both matter,
    # so the verb picks the event type and a negative answer overrides it —
    # see classify() below.
    ("dns_reply", re.compile(
        r"^(?P<served_from>reply|cached|config|/etc/hosts) (?P<domain>\S+) "
        r"is (?P<answer>.+)$")),

    ("dns_resolver_refused", re.compile(
        r"^nameserver (?P<resolver>\S+) refused to do a recursive query$")),
]

# The verb's own event type. `config` and `/etc/hosts` both mean "answered
# locally, never left this box", which is one finding with two spellings.
SERVED_FROM_EVENTS = {
    "reply": "dns_reply",
    "cached": "dns_cached",
    "config": "dns_local_reply",
    "/etc/hosts": "dns_local_reply",
}

# A negative answer outranks the verb, because event_type is what every
# detector filters on and "this name does not exist" is the fact worth
# filtering for — a burst of them is subdomain enumeration or a tunnel whose
# far end stopped answering. Same shape as web_parser's HTTP status classes:
# the class becomes the event type, the raw value stays in details.
#
# NODATA arrives spelled `NODATA`, `NODATA-IPv4` and `NODATA-IPv6`, so these
# are prefix tests rather than equality.
ANSWER_EVENTS = [
    ("NXDOMAIN", "dns_nxdomain"),
    ("NODATA", "dns_nodata"),
]

SCHEMA_FIELDS = ("username", "source_ip")


def identify_event(line):
    """
    Parse one dnsmasq log line into a normalized event, or None if no pattern
    claims it. The log format is detected from the line itself.
    """

    envelope = parse_line(line)

    if envelope is None:
        return None

    timestamp, host, process, message = envelope

    # The file may hold other daemons' lines — a firewall host's syslog
    # usually does.
    if process not in DNS_PROCESSES:
        return None

    for event_type, pattern in DNS_PATTERNS:

        match = pattern.match(message)

        if not match:
            continue

        fields = {k: v for k, v in match.groupdict().items() if v is not None}
        details = {
            key: fields.pop(key)
            for key in list(fields)
            if key not in SCHEMA_FIELDS
        }

        if event_type == "dns_reply":
            event_type = classify(details["served_from"], details["answer"])

        return create_event(
            timestamp=timestamp,
            log_source=LOG_SOURCE,
            event_type=event_type,
            host=host,
            details=details,
            **fields
        )

    return None


def classify(served_from, answer):
    """Event type for a reply: the answer's class if negative, else the verb."""

    for prefix, event_type in ANSWER_EVENTS:
        if answer.startswith(prefix):
            return event_type

    return SERVED_FROM_EVENTS[served_from]


# --- self-check -----------------------------------------------------------
#
# Run from the repo root: python3 -m parser.dns_parser
#
# Measured against the real AIT v2.1 firewall dnsmasq log rather than a
# fixture, because the things that break a parser — a missing host field, a
# 243-character query name, an answer of `<CNAME>` — are things only real data
# thinks to write.

if __name__ == "__main__":
    import json
    import os
    from collections import Counter
    from datetime import datetime

    from parser.envelope import set_reference_time

    DATA = "ait2/data-inet-firewall-logs-dnsmasq.log"
    LABELS = "ait2/labels-inet-firewall-logs-dnsmasq.log"

    if not os.path.exists(DATA):
        raise SystemExit(f"{DATA} not found — run from the repo root")

    # Year-less BSD timestamps anchored to the file's own mtime, so an archived
    # log is read in the year it was written.
    set_reference_time(datetime.fromtimestamp(os.path.getmtime(DATA)))

    with open(DATA) as handle:
        lines = handle.read().splitlines()

    labelled = {}

    with open(LABELS) as handle:
        for row in handle:
            record = json.loads(row)
            labelled[record["line"]] = record["labels"]

    kinds = Counter()
    parsed_labelled = 0
    skipped = []

    for number, line in enumerate(lines, 1):
        event = identify_event(line)

        if event is None:
            skipped.append((number, line))
            continue

        kinds[event["event_type"]] += 1

        if number in labelled:
            parsed_labelled += 1

    print(f"lines             {len(lines):,}")
    print(f"events            {sum(kinds.values()):,}"
          f"  ({sum(kinds.values()) / len(lines):.4%})")
    print(f"skipped           {len(skipped):,}")

    for kind, count in kinds.most_common():
        print(f"  {kind:<22} {count:>8,}")

    print(f"labelled lines    {len(labelled):,}")
    print(f"  parsed          {parsed_labelled:,}"
          f"  ({parsed_labelled / len(labelled):.4%})")

    for number, line in skipped[:5]:
        print(f"  skipped {number}: {line[:90]}")

    # Coverage. The one line this parser does not claim is dnsmasq's own
    # startup complaint about a missing resolv.conf — an operational message,
    # not DNS traffic.
    assert sum(kinds.values()) == len(lines) - 1, sum(kinds.values())
    assert parsed_labelled == len(labelled), parsed_labelled

    # Every query line names its client and nothing else does. A detector that
    # correlates per client depends on this being true, not usually true.
    queries = [identify_event(line) for line in lines[:400]]
    queries = [e for e in queries if e]

    assert all(e["source_ip"] for e in queries if e["event_type"] == "dns_query")
    assert not any(e["source_ip"] for e in queries
                   if e["event_type"] != "dns_query")
    assert all(e["host"] is None for e in queries), "dnsmasq writes no hostname"
    assert all(e["log_source"] == LOG_SOURCE for e in queries)

    # The exfil shape, parsed whole: a 232-character name must survive intact,
    # since its length is the entire signal the detector reads.
    exfil = identify_event(lines[0])

    assert exfil["event_type"] == "dns_query", exfil["event_type"]
    assert exfil["details"]["record_type"] == "A"
    assert exfil["source_ip"] == "10.35.33.111"
    assert exfil["details"]["domain"].endswith(".ycgjslfptkev.com")
    assert len(exfil["details"]["domain"]) == 232, exfil["details"]["domain"]

    # Negative answers outrank the verb, and the verb survives in details.
    nx = identify_event("Jan 15 00:26:56 dnsmasq[14522]: cached mail is NXDOMAIN")

    assert nx["event_type"] == "dns_nxdomain", nx["event_type"]
    assert nx["details"]["served_from"] == "cached"

    nodata = identify_event(
        "Jan 15 00:31:51 dnsmasq[14522]: reply a.fox.org is NODATA-IPv6")

    assert nodata["event_type"] == "dns_nodata", nodata["event_type"]

    # An unknown record type is kept, not dropped.
    odd = identify_event(
        "Jan 15 00:31:51 dnsmasq[14522]: query[type=65] a.fox.org from 10.0.0.1")

    assert odd["details"]["record_type"] == "type=65", odd

    # And lines another parser owns are refused outright.
    assert identify_event(
        "Aug 19 10:09:15 shadow sshd[123]: Failed password for root "
        "from 1.2.3.4 port 22 ssh2") is None
    assert identify_event(
        "Jan 15 00:00:03 fw dnsmasq-dhcp[14522]: DHCPACK(eth0) 10.35.33.111") is None

    print("\nOK")
