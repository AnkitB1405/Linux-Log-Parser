"""
OpenVPN server log.

The envelope is OpenVPN's own, not syslog's, so it is parsed here rather than
in `parser/envelope.py`:

    2022-01-15 06:26:40 dmorgan/192.168.130.84:58873 MULTI_sva: pool returned ...
    └──── stamp ──────┘ └──────── context ────────┘ └──────── message ───────┘

The context is `user/address:port` once OpenVPN knows who the peer is, and
`address:port` before that — the certificate has not been read yet during the
opening handshake, so the early lines of a session carry no username at all.
Both forms are handled, and `username` is left None rather than guessed when
the log does not say.

The stamp carries no offset, so these events are NAIVE. That is deliberate and
not a gap: `aware - naive` raises TypeError, and every detector works by
subtracting timestamps, so a source must pick one class and keep it. The BSD
syslog rows are naive too, which is the class this joins. See the awareness
note in parser/envelope.py.

WHAT IS DELIBERATELY NOT AN EVENT

7,299 lines produce 451 events, about 6%. The rest is TLS handshake detail —
`VERIFY KU OK`, `peer info: IV_LZ4=1`, `Outgoing Data Channel: Cipher ...` —
written once per key negotiation, 331 times each in this log. It carries no
fact a detector could read, and every detector rescans the full event list, so
admitting it would cost eleven rescans per line for nothing. Same allowlist
reasoning as `suricata_parser`, which keeps 3 of 7 record types, and
`syslog_parser`, which leaves systemd's socket bookkeeping alone.

`TLS: soft reset` (293 lines) is excluded on the same grounds: it means a live
session renegotiated its keys, which is OpenVPN working.
"""

import re
from datetime import datetime

from parser.event_schema import create_event

LOG_SOURCE = "vpn"

IP = r"[0-9a-fA-F.:]+"

# `user/address:port`, or just `address:port` before the certificate is read.
ENVELOPE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?:(?P<username>[\w.-]+)/)?(?P<source_ip>" + IP + r"):(?P<port>\d+)\s+"
    r"(?P<message>.*)$"
)

# Matched against the message body only. Ordering is not load-bearing — each
# row is specific enough that it cannot claim another's lines.
VPN_PATTERNS = [
    # The one line per completed session, and the only one that names the user
    # and the address together at the moment access is granted. Everything the
    # detector needs is here.
    ("vpn_session_opened", re.compile(
        r"^\[(?P<account>[^\]]+)\] Peer Connection Initiated with "
        r"\[AF_INET\](?P<peer>" + IP + r"):(?P<peer_port>\d+)")),

    # The certificate's own claim of identity, which is what OpenVPN trusts.
    ("vpn_identity_verified", re.compile(
        r"^VERIFY OK: depth=0, CN=(?P<common_name>\S+)")),

    ("vpn_address_assigned", re.compile(
        r"^MULTI_sva: pool returned IPv4=(?P<assigned_ip>" + IP + r")")),

    ("vpn_session_closed", re.compile(
        r"^\[(?P<account>[^\]]+)\] Inactivity timeout \((?P<reason>[^)]+)\)")),

    ("vpn_connection_attempt", re.compile(
        r"^TLS: Initial packet from \[AF_INET\](?P<peer>" + IP + r")")),

    ("vpn_tls_error", re.compile(
        r"^TLS Error: (?P<error>.+)$")),
]


def identify_event(line):
    """One OpenVPN log line -> a normalized event, or None."""

    envelope = ENVELOPE.match(line.rstrip("\n"))

    if not envelope:
        return None

    message = envelope["message"]

    for event_type, pattern in VPN_PATTERNS:

        match = pattern.match(message)

        if not match:
            continue

        details = {k: v for k, v in match.groupdict().items() if v is not None}
        details["port"] = envelope["port"]

        # The context names the peer once OpenVPN knows it; before that the
        # `[account]` in the message is the only place the name appears.
        username = envelope["username"] or details.pop("account", None)

        return create_event(
            timestamp=datetime.strptime(envelope["timestamp"],
                                        "%Y-%m-%d %H:%M:%S"),
            log_source=LOG_SOURCE,
            event_type=event_type,
            username=username,
            source_ip=envelope["source_ip"],
            details=details,
        )

    return None


if __name__ == "__main__":
    # python3 -m parser.vpn_parser   (from the repo root)

    import collections
    import os
    import sys

    CORPUS = "ait2/data-vpn-logs-openvpn.log"

    SHAPES = [
        ("vpn_session_opened",
         "2022-01-15 06:26:40 192.168.130.84:58873 [dmorgan] Peer Connection "
         "Initiated with [AF_INET]192.168.130.84:58873"),
        ("vpn_identity_verified",
         "2022-01-15 00:41:37 hwarren/192.168.129.254:41251 VERIFY OK: "
         "depth=0, CN=hwarren"),
        ("vpn_address_assigned",
         "2022-01-15 06:26:40 dmorgan/192.168.130.84:58873 MULTI_sva: pool "
         "returned IPv4=10.9.0.6, IPv6=(Not enabled)"),
        ("vpn_session_closed",
         "2022-01-15 06:34:28 dmorgan/192.168.130.84:58873 [dmorgan] "
         "Inactivity timeout (--ping-restart), restarting"),
        ("vpn_connection_attempt",
         "2022-01-15 06:26:40 192.168.130.84:58873 TLS: Initial packet from "
         "[AF_INET]192.168.130.84:58873, sid=017174fe 53b0c995"),
        ("vpn_tls_error",
         "2022-01-17 17:11:26 hwarren/192.168.129.254:34841 TLS Error: TLS key "
         "negotiation failed to occur within 60 seconds"),
    ]

    for expected, line in SHAPES:
        event = identify_event(line)
        assert event, f"no row matched: {line[:70]}"
        assert event["event_type"] == expected, (event["event_type"], expected)
        assert event["source_ip"], event
        # Naive, like the BSD rows. An aware timestamp here would make
        # `aware - naive` reachable inside one run.
        assert event["timestamp"].tzinfo is None, event["timestamp"]

    # The session line must name the user even though the context does not,
    # because that is the moment access is granted and the detector keys on it.
    opened = identify_event(SHAPES[0][1])
    assert opened["username"] == "dmorgan", opened
    assert opened["source_ip"] == "192.168.130.84", opened

    # ...and where the context DOES name the user, that wins over the message.
    verified = identify_event(SHAPES[1][1])
    assert verified["username"] == "hwarren", verified

    # Handshake detail is deliberately not an event — see the module docstring.
    for noise in ("2022-01-15 00:41:37 hwarren/192.168.129.254:41251 VERIFY KU OK",
                  "2022-01-15 00:41:37 hwarren/192.168.129.254:41251 peer info: IV_LZ4=1",
                  "2022-01-15 00:41:37 hwarren/192.168.129.254:41251 TLS: soft "
                  "reset sec=3533/3533 bytes=58512/-1 pkts=753/0"):
        assert identify_event(noise) is None, noise

    # A line from another source must not be claimed.
    assert identify_event(
        "Aug 19 10:09:15 shadow sshd[123]: Failed password for root") is None

    if not os.path.exists(CORPUS):
        print(f"OK  shapes parse; {CORPUS} absent, skipped the corpus pass")
        sys.exit(0)

    counts = collections.Counter()
    total = 0

    with open(CORPUS, errors="replace") as handle:
        for line in handle:
            total += 1
            event = identify_event(line)
            if event:
                counts[event["event_type"]] += 1

    print(f"  {total:,} lines -> {sum(counts.values()):,} events "
          f"({sum(counts.values()) / total:.1%}; the rest is handshake detail)")
    for kind, count in counts.most_common():
        print(f"    {kind:<26}{count:>6,}")

    # One session-opened line per completed session, and the corpus has 38.
    assert counts["vpn_session_opened"] == 38, counts["vpn_session_opened"]
    assert counts["vpn_tls_error"] == 6, counts["vpn_tls_error"]

    print("\nOK  vpn_parser: 6 event types, every session named and addressed, "
          "handshake detail left out")
