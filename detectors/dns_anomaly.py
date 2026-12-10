"""
DNS exfiltration, subdomain enumeration and reverse sweeps in dnsmasq logs.

Three findings, all correlated per client address, all counts over a window:

  dns_exfiltration     one client asking for long, distinct names — data
                       encoded into the labels, carried out by the resolver
  dns_subdomain_scan   one client asking for many distinct children of a
                       single parent domain — enumeration, or a tunnel
  dns_reverse_sweep    one client reverse-resolving many distinct addresses —
                       network recon mapping what is on the wire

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

REVERSE SWEEPS NEED A DIFFERENT KEY, NOT A DIFFERENT THRESHOLD

The fan-out rule above cannot see a reverse sweep, and no threshold fixes
that. A sweep of 10.35.32.0/24 spreads across one `in-addr.arpa` parent per
/24, so its fan-out PER PARENT peaks at 4 distinct names where benign PTR
traffic reaches 3, and widening the key to a /16 raises the benign side with
it. That was measured, and it is still true.

What separates is dropping the parent from the key entirely and counting
distinct reverse names PER CLIENT. A scanner walks addresses across every
range it can reach; a host doing legitimate reverse lookups resolves the few
peers it actually talks to, over and over. Measured over the same 240,582
lines, in the densest 1800s window per client:

    benign                        6 distinct reverse names (172.17.131.81,
                                  1,766 reverse lookups of 11 names)
    labelled scanner             20 distinct reverse names in 30 queries

Only 5 clients in this corpus do reverse lookups at all, so the benign side is
a sample of four and the gap is wider than the evidence for it. REVERSE_BANDS'
floor is set for margin on that, not to clear this corpus — see the comment on
it, which also says what the rule would cost on a busier network.
"""

from collections import Counter

# Exfil is SLOW by design — dnsteal paces itself at roughly one query every
# 15 seconds so it does not look like a flood, and 10 minutes is what it takes
# for that trickle to become a count worth banding. The fan-out window is
# tighter because enumeration is the opposite: a tool working through a
# wordlist as fast as the resolver answers.
EXFIL_WINDOW = 600
FANOUT_WINDOW = 300

# Recon is paced by the tool, not by the resolver, and the labelled run spreads
# its three sweeps over 18 minutes. 1800s is the measured ceiling: it is the
# widest window where the busiest benign client stays at 6 distinct names, and
# it is the narrowest that holds all three sweep phases in one window —
# 300s catches two of them, 3600s adds no coverage and lifts benign to 7.
REVERSE_WINDOW = 1800

# A reverse lookup is a reverse lookup whatever record type carries it, and
# these two zones are the whole of reverse DNS. Gating on the NAME rather than
# on `record_type == "PTR"` also leaves out DNS-SD/Bonjour service discovery,
# which is PTR, fans out hard, and is benign by construction. On this corpus
# the two gates are identical — every PTR query here is a reverse name.
REVERSE_ZONES = (".in-addr.arpa", ".ip6.arpa")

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

# Distinct reverse names from one client in the window.
#
# 12 is TWICE the measured benign ceiling of 6, and 60% of the labelled
# scanner's 20. It is deliberately not snug: the benign side here is four
# clients, and a monitoring box, a mail server doing reverse checks, or a
# NetFlow collector on a busier network would clear 6 without trying. 12 says
# "this host resolved a dozen different addresses in half an hour", which a
# monitor talking to a fixed set of peers does not do however busy it is.
#
# What it would cost on a busier network: anything that reverse-resolves
# addresses it does not talk to is a false positive waiting to happen —
# an IDS annotating flow records, a log pipeline enriching web access logs, a
# mail server doing FCrDNS on every sender. Those are real and this corpus has
# none of them, so on a network that runs one, expect this rule to name it on
# day one and to need an allowlist of collector addresses before it is worth
# keeping. It is a recon signal, not a safe-anywhere default.
#
# `high` is reasoned from the address space rather than measured: a /24 holds
# 254 usable addresses, so 64 distinct names in one window is a quarter of a
# range walked in half an hour. Nothing in this corpus reaches it — the
# labelled sweep reports `medium` — so treat that row as untuned.
REVERSE_BANDS = [
    (64, "high", "block_ip — a contiguous address range is being walked"),
    (12, "medium", "monitor — confirm this client has a reason to reverse-"
                   "resolve addresses it does not talk to"),
]


def detect_dns_anomaly(events):

    long_names = {}   # ip -> [(timestamp, event_id, domain), ...]
    fanout = {}       # (ip, parent) -> [(timestamp, event_id, domain), ...]
    reverse = {}      # ip -> [(timestamp, event_id, domain), ...]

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

        # Keyed on the client alone — the parent key below is structurally
        # blind to these, see the module docstring. Lowercased because the
        # zone suffix has case and the distinct count must not split on it.
        name = domain.lower()

        if name.endswith(REVERSE_ZONES):
            reverse.setdefault(ip, []).append(
                (event["timestamp"], event["id"], name))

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

    # --- reverse sweeps -----------------------------------------------------

    for ip, entries in reverse.items():
        entries.sort()
        window = densest(entries, REVERSE_WINDOW)
        severity, action = band(REVERSE_BANDS, distinct(window))

        if not severity:
            continue

        # Which ranges were mapped is the finding an analyst acts on, and it is
        # not readable from 20 reversed-digit names. Reported raw rather than
        # rendered back into CIDR: that conversion is only correct for
        # /24-aligned in-addr.arpa parents and silently wrong for everything
        # else, including every ip6.arpa name.
        zones = sorted({entry[2].partition(".")[2] for entry in window})

        alerts.append({
            "severity": severity,
            "alert_type": "dns_reverse_sweep",
            "service": "dns",
            "source_ip": ip,
            "reverse_names": distinct(window),
            # Same reason the exfil alert carries a total: the window is the
            # evidence, the run is the scale.
            "reverse_names_total": len({e[2] for e in entries}),
            "swept_zones": zones,
            "timestamp": max(e[0] for e in window),
            "event_ids": [e[1] for e in window],
            "recommended_action": f"{action} ({len(zones)} ranges)",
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
    from datetime import datetime, timedelta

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

    def subject(alert):
        """What the alert is about, whichever finding raised it."""

        return (alert.get("channel_domain")
                or alert.get("parent_domain")
                or f"{alert['reverse_names']} addresses in "
                   f"{len(alert['swept_zones'])} ranges")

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
              f"{subject(alert)}")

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

    # All three findings fire, on the steps they are built for. dnsteal is the
    # exfil, dns_scan the enumeration, and the three recon steps are the sweep.
    assert "dnsteal" in steps, steps
    assert "dns_scan" in steps, steps
    assert {a["alert_type"] for a in alerts} == {
        "dns_exfiltration", "dns_subdomain_scan", "dns_reverse_sweep"}, alerts

    # The sweep's evidence, checked against the labels rather than assumed.
    # `service_scan` is in here only because REVERSE_WINDOW is 1800s: the
    # service-scan phase runs 13 minutes after the network scan, so a 300s
    # window cites the other two steps and misses it.
    sweep = next(a for a in alerts if a["alert_type"] == "dns_reverse_sweep")
    sweep_steps = {s for i in sweep["event_ids"] for s in labels[origin[i]]}

    assert sweep["source_ip"] == "172.17.130.196", sweep
    assert sweep["reverse_names"] == 20, sweep["reverse_names"]
    assert sweep["severity"] == "medium", sweep
    assert len(sweep["swept_zones"]) == 9, sweep["swept_zones"]
    assert all(z.endswith(".in-addr.arpa") for z in sweep["swept_zones"])
    assert {"network_scan", "service_scan", "traceroute"} <= sweep_steps, \
        sweep_steps

    # The client with 1,766 benign reverse lookups must stay silent. It is the
    # only thing standing in for "a busy network's monitoring", so if a future
    # threshold change starts alerting on it, that is the warning.
    assert not any(a["source_ip"] == "172.17.131.81" for a in alerts), alerts

    # The exfil alert must report the scale of the run, not just its window,
    # and must name the channel domain an analyst has to block.
    exfil = next(a for a in alerts if a["alert_type"] == "dns_exfiltration")

    assert exfil["severity"] == "high", exfil
    assert exfil["long_names_total"] > 10_000, exfil["long_names_total"]
    assert exfil["channel_domain"] == "ycgjslfptkev.com", exfil
    assert exfil["long_names"] <= exfil["long_names_total"]

    # Bands must be mutually exclusive and ordered highest-first, or `high` is
    # unreachable and every real attack reports as medium.
    for bands in (EXFIL_BANDS, FANOUT_BANDS, REVERSE_BANDS):
        thresholds = [t for t, _s, _a in bands]
        assert thresholds == sorted(thresholds, reverse=True), bands

    assert band(EXFIL_BANDS, 100)[0] == "high"
    assert band(EXFIL_BANDS, 5)[0] == "medium"
    assert band(EXFIL_BANDS, 4)[0] is None

    # The sweep's `high` row is unreachable on this corpus, so it is pinned
    # here instead — a quarter of a /24 walked in one window.
    assert band(REVERSE_BANDS, 64)[0] == "high"
    assert band(REVERSE_BANDS, 12)[0] == "medium"
    assert band(REVERSE_BANDS, 11)[0] is None

    # densest() must find a burst in the MIDDLE of a list, not only at its end.
    # This is the bug that cost bruteforce a whole labelled attack.
    base = datetime(2026, 1, 1)
    burst = [(base.replace(minute=i % 60), f"e{i}", f"n{i}") for i in range(40)]
    burst.append((datetime(2026, 1, 3), "late", "n-late"))

    assert len(densest(burst, EXFIL_WINDOW)) > 1, "densest anchored on the tail"

    # And it must count names, not lines: one name repeated is not fan-out.
    repeat = [(base.replace(second=i), f"e{i}", "same.fox.org") for i in range(50)]

    assert distinct(densest(repeat, FANOUT_WINDOW)) == 1

    # The sweep rule, end to end on synthetic events, because the corpus only
    # exercises one shape of it.
    def query(second, ip, domain):
        return {
            "event_type": "dns_query",
            "source_ip": ip,
            "id": f"{ip}/{second}/{domain}",
            "timestamp": base + timedelta(seconds=second),
            "details": {"domain": domain},
        }

    # A /24 walk, one address a second. 20 names is what the labelled scanner
    # managed, so this is the floor case, not a generous one.
    walk = [query(i, "10.0.0.9", f"{i}.0.0.10.in-addr.arpa") for i in range(20)]
    walked = detect_dns_anomaly(walk)

    assert [a["alert_type"] for a in walked] == ["dns_reverse_sweep"], walked
    assert walked[0]["reverse_names"] == 20, walked[0]
    assert walked[0]["swept_zones"] == ["0.0.10.in-addr.arpa"], walked[0]

    # A monitoring host hammering the four peers it actually talks to: 400
    # reverse lookups, four names, and no alert. Volume is not the signal.
    monitor = [query(i, "10.0.0.8", f"{i % 4}.0.0.10.in-addr.arpa")
               for i in range(400)]

    assert detect_dns_anomaly(monitor) == [], detect_dns_anomaly(monitor)

    # Reverse lookups spread thin do not add up either — 20 names, but one an
    # hour, so no window holds more than one.
    slow = [query(i * 3600, "10.0.0.7", f"{i}.0.0.10.in-addr.arpa")
            for i in range(20)]

    assert detect_dns_anomaly(slow) == [], detect_dns_anomaly(slow)

    # And forward names of the same shape are not reverse lookups. `arpa` as a
    # plain label must not count, or `in-addr.arpa.example.com` would.
    forward = [query(i, "10.0.0.6", f"{i}.0.0.10.in-addr.arpa.fox.org")
               for i in range(20)]

    assert detect_dns_anomaly(forward) == [], detect_dns_anomaly(forward)

    assert detect_dns_anomaly([]) == []

    print("\nOK")
