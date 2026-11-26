"""
DNS exfiltration and subdomain enumeration in dnsmasq query logs.

Two findings, both correlated per client address, both counts over a window:

  dns_exfiltration     one client asking for long, distinct names — data
                       encoded into the labels, carried out by the resolver
  dns_subdomain_scan   one client asking for many distinct children of a
                       single parent domain — enumeration, or a tunnel

A DNS exfil channel cannot hide what it is. The name IS the payload, and a
name has 253 bytes to work with, so a tool moving a spreadsheet packs every
one of them. That is the signal, and it is enormous. Measured over the 240,582
real lines of AIT v2.1's firewall dnsmasq log:

    benign query names   49,262 queries, median 20 chars, LONGEST 82
    dnsteal query names  14,862 queries, median 230 chars

Those distributions do not touch, which is why LONG_NAME sits at 100 — past
anything benign on that corpus, and still less than half of what the attack
produces. Not every long-name idea separates this cleanly, and two that look
obvious do not:

  MAX LABEL LENGTH is nearly useless. dnsteal pads labels to 61 characters;
  benign device-fingerprinting names (`...am1.e.aa.online-metrix.net`) reach
  59. A 2-character gap is not a detector. TOTAL name length works because
  exfil needs several stuffed labels and fingerprinting needs one.

  TXT VOLUME is pure false positive here. All 722 TXT queries in the corpus
  are benign — a mail server doing SPF and DKIM lookups. Exfil over A records
  is both more common and what this data actually contains, so keying on TXT
  would have missed the attack and alerted on the mail server.

  LABEL ENTROPY is redundant. The fingerprinting names above are high-entropy
  too, so entropy adds false positives to signals that already separate
  perfectly without it.

WHAT THIS DETECTOR DOES NOT SEE

Reverse-DNS sweeps — AIT's `network_scan`, `service_scan` and `traceroute`
steps — are not reported, deliberately. A sweep of 10.35.32.0/24 spreads
across one `in-addr.arpa` parent per /24, so its fan-out per parent peaks at 4
distinct names where ordinary benign PTR traffic reaches 3. There is no
threshold between those, and widening the key to a /16 raises the benign side
with it. Reverse sweeps are network recon rather than a DNS data channel; they
belong to a port-scan detector that sees the connections, not to this one.
"""

from collections import Counter

# Exfil is SLOW by design — dnsteal paces itself at roughly one query every
# 15 seconds so it does not look like a flood, and 10 minutes is what it takes
# for that trickle to become a count worth banding. The fan-out window is
# tighter because enumeration is the opposite: a tool working through a
# wordlist as fast as the resolver answers.
EXFIL_WINDOW = 600
FANOUT_WINDOW = 300

# Characters in the whole query name. Benign traffic on the measured corpus
# tops out at 82.
LONG_NAME = 100

# Bands are ordered highest-first and mutually exclusive, so exactly one
# fires. Check this ordering before trusting a severity: `>= 5` tested before
# `>= 20` makes `high` unreachable, and that bug has shipped three times in
# this codebase already.
#
# Distinct long names in the window. The measured corpus holds ZERO benign
# queries over LONG_NAME from any client, so the floor is set for margin on
# some other network's traffic rather than to clear a false positive here —
# the real exfil reaches 49 in a 600s window.
EXFIL_BANDS = [
    (20, "high", "block the parent domain and treat the client as compromised "
                 "— this is data leaving, not a lookup"),
    (5, "medium", "capture the query names and decode them before blocking"),
]

# Distinct children of one parent in the window. Benign traffic peaks at 15
# (ad networks and CDNs fan out hard), the labelled DNS scan reaches 129.
FANOUT_BANDS = [
    (60, "high", "block_ip — this is enumeration at machine speed"),
    (30, "medium", "monitor — check whether this client should be walking "
                   "that domain at all"),
]


def detect_dns_anomaly(events):

    long_names = {}   # ip -> [(timestamp, event_id, domain), ...]
    fanout = {}       # (ip, parent) -> [(timestamp, event_id, domain), ...]

    alerts = []

    for event in events:

        # Only the query line names the client. forwarded/reply lines carry
        # the same domain with no idea who asked for it, so counting them
        # would triple every number here.
        if event["event_type"] != "dns_query":
            continue

        ip = event["source_ip"]
        domain = event["details"].get("domain")

        if not ip or not domain:
            continue

        entry = (event["timestamp"], event["id"], domain)

        if len(domain) >= LONG_NAME:
            long_names.setdefault(ip, []).append(entry)

        # Parent is the name minus its leftmost label: `a.b.fox.org` is a
        # child of `b.fox.org`.
        #
        # Deliberately NOT the registered domain. Keying on the last two
        # labels lumps every `*.co.jp` and `*.com.br` name together, and the
        # benign fan-out that produces is 24 distinct names — above the
        # labelled attack's own in-addr.arpa fan-out, which is where a
        # threshold has to go. Keying on the real parent drops benign fan-out
        # to 15 while the attack stays at 129, and it needs no public-suffix
        # list to do it.
        _label, _, parent = domain.partition(".")

        if parent:
            fanout.setdefault((ip, parent), []).append(entry)

    # --- exfiltration -------------------------------------------------------

    for ip, entries in long_names.items():
        entries.sort()
        window = densest(entries, EXFIL_WINDOW)
        severity, action = band(EXFIL_BANDS, distinct(window))

        if not severity:
            continue

        # The domain to block is the IOC, so name it rather than making an
        # analyst eyeball 49 base32 strings for the common suffix.
        channel = suffix(window)

        alerts.append({
            "severity": severity,
            "alert_type": "dns_exfiltration",
            "service": "dns",
            "source_ip": ip,
            "channel_domain": channel,
            "long_names": distinct(window),
            # The window is the evidence; the run is the scale. Citing only
            # the window would report 49 queries for an attack that sent
            # 14,627 of them.
            "long_names_total": len(entries),
            "timestamp": max(e[0] for e in window),
            "event_ids": [e[1] for e in window],
            "recommended_action": f"{action} ({channel})",
        })

    # --- subdomain enumeration ----------------------------------------------

    for (ip, parent), entries in fanout.items():
        entries.sort()
        window = densest(entries, FANOUT_WINDOW)
        severity, action = band(FANOUT_BANDS, distinct(window))

        if not severity:
            continue

        alerts.append({
            "severity": severity,
            "alert_type": "dns_subdomain_scan",
            "service": "dns",
            "source_ip": ip,
            "parent_domain": parent,
            "subdomains": distinct(window),
            "timestamp": max(e[0] for e in window),
            "event_ids": [e[1] for e in window],
            "recommended_action": action,
        })

    return alerts


def densest(entries, window):
    """
    The run of entries inside any `window` seconds that holds the most
    DISTINCT names, anywhere in the list. `entries` must be sorted and shaped
    (timestamp, event_id, name).

    Distinct is the point, not volume. A client refetching one name a thousand
    times is a stale cache or a retry loop; a client asking for a thousand
    different names under one parent is reading data out or walking a
    wordlist. A plain count cannot tell those apart, and on this corpus the
    benign side is all repetition.

    Anchoring on the most recent entry instead — which is what the first
    version of bruteforce.within did — would only ever examine the tail of the
    file. That cost it an entire labelled attack, and it would cost more here:
    the dnsteal run sits at the START of this log and the last query in the
    file is three days later.

    Two pointers with a live Counter, so it stays linear rather than rebuilding
    a set per window.
    """

    best, best_count = [], 0
    live = Counter()
    start = 0

    for end, entry in enumerate(entries):

        live[entry[2]] += 1

        while (entry[0] - entries[start][0]).total_seconds() > window:
            leaving = entries[start][2]
            live[leaving] -= 1

            if not live[leaving]:
                del live[leaving]

            start += 1

        if len(live) > best_count:
            best, best_count = entries[start:end + 1], len(live)

    return best


def distinct(window):
    return len({entry[2] for entry in window})


def suffix(window):
    """The registered domain most of these names share — the thing to block."""

    common = Counter(".".join(entry[2].split(".")[-2:]) for entry in window)

    return common.most_common(1)[0][0]


def band(bands, count):
    """First band whose threshold is met. (None, None) below the lowest."""

    for threshold, severity, action in bands:
        if count >= threshold:
            return severity, action

    return None, None


# --- self-check -----------------------------------------------------------
#
# Run from the repo root: python3 -m detectors.dns_anomaly
#
# Measured against AIT v2.1's labelled firewall dnsmasq log, because precision
# is the whole question here: 195,982 of those 240,582 lines are ordinary
# browsing, and a detector that flags ordinary browsing is worse than no
# detector. The numbers below are counted against the labels, not asserted
# from taste.

if __name__ == "__main__":
    import json
    import os
    from datetime import datetime

    from parser.dns_parser import identify_event
    from parser.envelope import set_reference_time

    DATA = "ait2/data-inet-firewall-logs-dnsmasq.log"
    LABELS = "ait2/labels-inet-firewall-logs-dnsmasq.log"

    if not os.path.exists(DATA):
        raise SystemExit(f"{DATA} not found — run from the repo root")

    set_reference_time(datetime.fromtimestamp(os.path.getmtime(DATA)))

    with open(DATA) as handle:
        lines = handle.read().splitlines()

    labels = {}

    with open(LABELS) as handle:
        for row in handle:
            record = json.loads(row)
            labels[record["line"]] = set(record["labels"])

    events = []
    origin = {}       # event id -> the 1-indexed line it came from

    for number, line in enumerate(lines, 1):
        event = identify_event(line)

        if event:
            events.append(event)
            origin[event["id"]] = number

    alerts = detect_dns_anomaly(events)

    print(f"{len(lines):,} lines, {len(events):,} events, "
          f"{len(alerts)} alerts\n")

    # An alert is a true positive when the evidence it cites is labelled
    # attack traffic. A false positive on benign lines is the number that
    # matters, so count the benign lines cited too — an alert can be "right"
    # about an attack while dragging in half the network as evidence.
    true_positives = 0
    cited_benign = 0
    cited_attack = 0
    steps = set()

    for alert in alerts:
        numbers = [origin[i] for i in alert["event_ids"]]
        attack = [n for n in numbers if n in labels]

        cited_attack += len(attack)
        cited_benign += len(numbers) - len(attack)

        if attack:
            true_positives += 1
            steps |= {s for n in attack for s in labels[n]}

        print(f"  {alert['severity']:<7} {alert['alert_type']:<19} "
              f"{alert['source_ip']:<15} "
              f"evidence={len(numbers):>4} labelled={len(attack):>4} "
              f"{alert.get('channel_domain') or alert.get('parent_domain')}")

    precision = true_positives / len(alerts)

    # The harder question: left alone with nothing but this network's ordinary
    # browsing, does the detector stay quiet? Every unlabelled line is benign
    # by construction, so re-running over only those is a direct false-positive
    # count — 195,982 lines of real traffic and no attack anywhere in them.
    benign = [e for e in events if origin[e["id"]] not in labels]
    benign_alerts = detect_dns_anomaly(benign)

    print(f"\nalerts              {len(alerts)}")
    print(f"true positives      {true_positives}")
    print(f"false positives     {len(alerts) - true_positives}")
    print(f"precision           {precision:.3f}")
    print(f"evidence lines      {cited_attack:,} labelled, "
          f"{cited_benign:,} benign")
    print(f"attack steps cited  {sorted(steps)}")
    print(f"\nbenign-only run     {len(benign):,} unlabelled lines -> "
          f"{len(benign_alerts)} alerts")

    for alert in benign_alerts:
        print(f"  FALSE POSITIVE {alert}")

    assert not benign_alerts, len(benign_alerts)

    # Precision is the requirement, so it is the assert. Every alert this
    # raises on the corpus cites labelled attack traffic.
    assert precision == 1.0, precision
    assert cited_benign == 0, cited_benign

    # Both findings fire, on the two steps they are built for. dnsteal is the
    # exfil; dns_scan is the enumeration.
    assert "dnsteal" in steps, steps
    assert "dns_scan" in steps, steps
    assert {a["alert_type"] for a in alerts} == {
        "dns_exfiltration", "dns_subdomain_scan"}, alerts

    # The exfil alert must report the scale of the run, not just its window,
    # and must name the channel domain an analyst has to block.
    exfil = next(a for a in alerts if a["alert_type"] == "dns_exfiltration")

    assert exfil["severity"] == "high", exfil
    assert exfil["long_names_total"] > 10_000, exfil["long_names_total"]
    assert exfil["channel_domain"] == "ycgjslfptkev.com", exfil
    assert exfil["long_names"] <= exfil["long_names_total"]

    # Bands must be mutually exclusive and ordered highest-first, or `high` is
    # unreachable and every real attack reports as medium.
    for bands in (EXFIL_BANDS, FANOUT_BANDS):
        thresholds = [t for t, _s, _a in bands]
        assert thresholds == sorted(thresholds, reverse=True), bands

    assert band(EXFIL_BANDS, 100)[0] == "high"
    assert band(EXFIL_BANDS, 5)[0] == "medium"
    assert band(EXFIL_BANDS, 4)[0] is None

    # densest() must find a burst in the MIDDLE of a list, not only at its end.
    # This is the bug that cost bruteforce a whole labelled attack.
    base = datetime(2026, 1, 1)
    burst = [(base.replace(minute=i % 60), f"e{i}", f"n{i}") for i in range(40)]
    burst.append((datetime(2026, 1, 3), "late", "n-late"))

    assert len(densest(burst, EXFIL_WINDOW)) > 1, "densest anchored on the tail"

    # And it must count names, not lines: one name repeated is not fan-out.
    repeat = [(base.replace(second=i), f"e{i}", "same.fox.org") for i in range(50)]

    assert distinct(densest(repeat, FANOUT_WINDOW)) == 1
    assert detect_dns_anomaly([]) == []

    print("\nOK")
