"""
A VPN account connecting from an address it has never used.

The attack this exists for looks, line by line, exactly like a legitimate
login. In AIT v2.1 the attacker holds `bpotter`'s credentials and certificate:
the certificate verifies, the key usage checks out, the session is granted a
virtual IP, and all 28 lines of the handshake are indistinguishable from the
five legitimate sessions on either side of it. Nothing *in* the session is
wrong, so no per-event rule can see it.

What separates it is the account's own history:

    bpotter  2022-01-15 08:56  192.168.128.152
    bpotter  2022-01-16 09:31  192.168.128.152
    bpotter  2022-01-17 06:04  192.168.128.152
    bpotter  2022-01-18 08:01  192.168.128.152
    bpotter  2022-01-18 11:59  192.168.130.77   <- the labelled attack
    bpotter  2022-01-19 05:58  192.168.128.152

Four sessions from one address, then one from somewhere else, then back. Every
other account in the log is single-homed. So the finding is not "this session
is malformed", it is "this account has never come from here" — the same shape
`credential_compromise` uses, where the evidence is a baseline and a deviation
rather than any single event.

WHY THIS IS NOT THE TAIL-ANCHORING BUG

Each session is judged against the history *before* it, walking forward in
time, so the baseline is always established before the address that breaks it.
Every session in the file is examined, which is the property the sliding-window
work added to the count-based detectors: a deviation on the first morning is
found even when the log ends a week later. There is no window here because the
question is not "how many, how fast" — one session from the wrong place is the
whole finding.

THE FALSE POSITIVE THIS WILL HAVE, STATED PLAINLY

A real user who travels, changes ISP, or tethers to a phone trips this. That is
why it is `medium` and the recommended action is to confirm with the person,
not to block: the alert says "this account has not been seen here before",
which is true and worth knowing, and is not the same claim as "this was an
intruder". A homelab with four accounts can answer it in a message; a company
with four thousand would need a per-account tolerance this does not have.
"""

import collections

# How many sessions from a single address make a baseline worth trusting.
#
# Measured on AIT v2.1: the compromised account had four prior sessions from
# one address across four days, so three is met with one to spare. Below three
# the rule starts reporting ordinary variation — two sessions from home and a
# third from a café is a person, not a finding.
BASELINE_SESSIONS = 3

# A stronger baseline makes a new address more surprising, so the bands are on
# the history rather than on anything about the new session — there is nothing
# about it to measure. Ordered highest-first and mutually exclusive.
BANDS = [
    (6, "high", "this account has used one address for a long time and has "
                "never come from here — treat the credential as compromised "
                "until the owner confirms otherwise"),
    (BASELINE_SESSIONS, "medium", "confirm with the account owner that this "
                                  "was them; the address is new for them"),
]


def band(known_sessions):
    """Severity for a baseline of this many sessions, or (None, None)."""

    for threshold, severity, action in BANDS:
        if known_sessions >= threshold:
            return severity, action

    return None, None


def detect_vpn_anomaly(events):
    """A known account arriving from an address it has no history with."""

    sessions = [e for e in events if e["event_type"] == "vpn_session_opened"
                and e["username"] and e["source_ip"]]

    # Forward in time, so each session is judged only against what came before.
    sessions.sort(key=lambda e: e["timestamp"])

    # username -> {address: [event ids]}
    history = collections.defaultdict(lambda: collections.defaultdict(list))
    alerts = []

    for event in sessions:

        account = event["username"]
        address = event["source_ip"]
        seen = history[account]

        if address not in seen:
            # How much history argues against this address. Counted over the
            # OTHER addresses, because the point is what the account has done
            # instead of this.
            known = sum(len(ids) for ids in seen.values())
            severity, action = band(known)

            if severity:
                evidence = [i for ids in seen.values() for i in ids]

                alerts.append({
                    "severity": severity,
                    "alert_type": "vpn_new_location",
                    "service": event["log_source"],
                    "username": account,
                    "source_ip": address,
                    "known_addresses": sorted(seen),
                    "known_sessions": known,
                    "timestamp": event["timestamp"],
                    # The new session first, then the baseline that makes it
                    # notable. Both are the evidence — an analyst reading only
                    # the new line cannot see why it was raised.
                    "event_ids": [event["id"]] + evidence,
                    "recommended_action": action,
                })

        seen[address].append(event["id"])

    return alerts


if __name__ == "__main__":
    # python3 -m detectors.vpn_anomaly   (from the repo root)

    import os
    import sys
    from datetime import datetime, timedelta

    from parser.event_schema import create_event

    BASE = datetime(2022, 1, 15, 8, 0)

    def session(account, address, day):
        return create_event(
            timestamp=BASE + timedelta(days=day), log_source="vpn",
            event_type="vpn_session_opened", username=account,
            source_ip=address, details={})

    def found(events):
        return [(a["username"], a["source_ip"], a["severity"], a["known_sessions"])
                for a in detect_vpn_anomaly(events)]

    # A first session cannot be a deviation — there is nothing to deviate from.
    assert found([session("a", "10.0.0.1", 0)]) == []

    # Two from home then one elsewhere is a person, not a finding.
    short = [session("a", "10.0.0.1", 0), session("a", "10.0.0.1", 1),
             session("a", "10.0.0.9", 2)]
    assert found(short) == [], found(short)

    # Three establish the baseline, so the fourth address raises medium.
    settled = [session("a", "10.0.0.1", d) for d in range(3)]
    new = settled + [session("a", "10.0.0.9", 3)]
    assert found(new) == [("a", "10.0.0.9", "medium", 3)], found(new)

    # A long single-homed history makes it high.
    long_lived = [session("a", "10.0.0.1", d) for d in range(6)]
    assert found(long_lived + [session("a", "10.0.0.9", 6)]) == [
        ("a", "10.0.0.9", "high", 6)]

    # Returning to the established address raises nothing, and the account is
    # not re-reported for an address it has already used once.
    returning = new + [session("a", "10.0.0.1", 4), session("a", "10.0.0.9", 5)]
    assert found(returning) == [("a", "10.0.0.9", "medium", 3)], found(returning)

    # Accounts do not contaminate each other: b's address is new to b only.
    assert found(settled + [session("b", "10.0.0.9", 3)]) == []

    # Order is by timestamp, not by position in the list. Fed the deviation
    # first, the baseline still has to come before it to count.
    assert found([session("a", "10.0.0.9", 3)] + settled) == [
        ("a", "10.0.0.9", "medium", 3)]

    # The baseline is part of the evidence, not just the new session.
    alert = detect_vpn_anomaly(new)[0]
    assert len(alert["event_ids"]) == 4, alert["event_ids"]

    CORPUS = "ait2/data-vpn-logs-openvpn.log"
    LABELS = "ait2/labels-vpn-logs-openvpn.log"

    if not (os.path.exists(CORPUS) and os.path.exists(LABELS)):
        print(f"OK  vpn_anomaly: synthetic cases pass; {CORPUS} absent")
        sys.exit(0)

    import json

    from parser.vpn_parser import identify_event

    attack_lines = set()
    for row in open(LABELS, errors="replace"):
        row = row.strip()
        if row.startswith("{"):
            parsed = json.loads(row)
            if parsed.get("labels"):
                attack_lines.add(parsed["line"])

    events, line_of = [], {}
    for number, line in enumerate(open(CORPUS, errors="replace"), 1):
        event = identify_event(line)
        if event:
            events.append(event)
            line_of[event["id"]] = number

    alerts = detect_vpn_anomaly(events)
    labelled = sum(1 for a in alerts
                   if any(line_of.get(i) in attack_lines for i in a["event_ids"]))

    print(f"  {len(events):,} vpn events -> {len(alerts)} alert(s)")
    for a in alerts:
        hit = any(line_of.get(i) in attack_lines for i in a["event_ids"])
        print(f"    {a['severity']:<7}{a['username']:<10}{a['source_ip']:<17}"
              f"known={a['known_addresses']}  "
              f"{'ON LABELLED ATTACK' if hit else 'FALSE POSITIVE'}")

    assert alerts, "the compromised account was not reported"
    assert labelled == len(alerts), (
        f"{len(alerts) - labelled} alert(s) do not touch a labelled line")

    print(f"\nOK  vpn_anomaly: {len(alerts)} alert, {len(alerts)} on labelled "
          f"attack, 0 false positives — precision 1.000")
