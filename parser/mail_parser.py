"""
Exim and Dovecot — the mail server, from both sides of the same incident.

Mail is two files in two different formats:

    exim4/mainlog   Exim's OWN format, not syslog: its own `YYYY-MM-DD
                    HH:MM:SS` stamp, an optional message id, then a one- or
                    two-character verb (`<=` `=>` `**` `==`) and `KEY=value`
                    field tags. It does not go through parser.envelope.

    mail.log        the syslog-side view, so an ordinary envelope and
                    parse_line() like auth.log. On AIT's mail.cup.com it is
                    100% Dovecot — zero exim4 lines.

Both are read here because the two halves see different things: Exim sees the
SMTP transaction (who connected, what they asked for, what was refused),
Dovecot sees the mailbox (who logged in, from where). Enumeration appears only
in Exim; credential guessing appears in both.

WHAT THIS DOES NOT DO

Measured first, built second. The evaluation harness had already shown AIT
v1.1's mail-related misses (`vrfy`, `upload`) to be *detection* gaps, not
coverage gaps, so reading these files was never going to recover them, and it
does not — no attack step goes from unconsumed to consumed. What it adds is
the 130,156 lines themselves, in full, and with them the four shapes an
Exim-aware detector would need, each noted at its pattern below. Three of the
four reach no detector yet.

AWARENESS

Both paths are NAIVE, the same class as auth.log, which keeps `aware - naive`
off the table (see parser/envelope.py). Exim's `log_timezone = true` appends
` +0000` to its stamp; that offset is matched and then DISCARDED, deliberately,
so one setting on one host cannot split a run into two awareness classes. The
offset Exim writes is the writing host's own zone, which is the assumption the
envelope's `short_full` row already makes.

DISJOINT FROM auth_parser

auth_parser lists `dovecot` in AUTH_PROCESSES, so both parsers are offered the
same process name, but neither can claim the other's line: every auth_parser
row that reaches dovecot requires the literal `pam_unix(`, which PAM writes
under process `auth` and which Dovecot never writes itself. Measured: 0
occurrences of `pam_unix` in 122,813 lines of mail.log. Pinned below.

Line shapes were read off the real corpus before any pattern was written. Four
classes are absent from it, are marked unverified where they appear below, and
are pinned against Exim's documented strings in the self-check instead.
"""

import re
from datetime import datetime

from parser.envelope import parse_line
from parser.event_schema import create_event

LOG_SOURCE = "mail"

# Processes this parser answers for on the syslog path. Postfix is absent: its
# grammar is nothing like Exim's, no row below would match it, and listing it
# would promise coverage that does not exist.
MAIL_PROCESSES = {"dovecot", "exim", "exim4"}

# Exim's own stamp. The message id is `1j7pbY-0008Ht-Oi` — base-62 runs of
# 6/6/2 — distinctive enough that the id-less lines (`Start queue run: pid=`,
# `no host name found ...`) cannot have their first word taken for one.
EXIM_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?(?: [+-]\d{4})?"
    r"(?: (?P<message_id>[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{2}))?"
    r" (?P<message>.*)$"
)

# Exim tags its context with single- or double-UPPERCASE keys plus `id`:
#
#   H=host  U=local uid  P=protocol  S=size  T=transport  F=sender
#   R=router (on `=>`) or reference (on a bounce's `<=`)  A=authenticator
#   C=SMTP confirmation  CV=cert verification  DT/QT=delivery/queue time
#   id=the message's own Message-ID header
#
# Scanned, not read positionally, for the reason PAM's key=value context is:
# the tag set varies per router, transport and log_selector, so no fixed layout
# describes a real file. They land in `details["tags"]` under their RAW Exim
# keys — `R` means two different things depending on the verb, so renaming it
# would put a wrong label on real data.
#
# The uppercase-only key is what keeps this off the Dovecot path: every Dovecot
# key (user, method, rip, lip, mpid, session, in, out, euid) is lowercase and
# longer than two characters. Verified — no mail_login event carries tags.
EXIM_TAGS = re.compile(r"\b([A-Z]{1,2}|id)=(\S+)")

# Exim brackets a remote address wherever it mentions one, so one scan serves
# every row instead of an `H=` fragment repeated eight times. Charset is
# ssh_parser's: IPv4 plus the IPv6 forms a tailnet produces.
BRACKET_IP = re.compile(r"\[([0-9a-fA-F.:]+)\]")

# Shared by `**` (failed) and `==` (deferred): one layout, two outcomes.
#
# The recipient is `\S+` rather than `.*?` because a deferral puts field tags
# between the address and the reason (`== user@host R=dnslookup T=remote_smtp
# defer (-53): retry time not reached`), and a lazy `.*?` swallows them into
# the address. A single token is right even for the CVE-2019-10149 payload:
# Exim writes its tabs as the literal text `\t`, so `${run{...}}@localhost`
# contains no whitespace. The tag run between is skipped, not captured —
# EXIM_TAGS already has it.
_OUTCOME = (
    r"(?P<recipient>\S+)(?: <(?P<recipient_address>[^>]*)>)?"
    r"[^:]*: (?P<reason>.*)$"
)

# Dovecot's `user=<name>, method=PLAIN, rip=1.2.3.4, lip=..., session=<..>`.
# `rip` is the REMOTE address and `lip` the local one; promoting the wrong one
# points every alert at the mail server itself.
_DOVECOT_WHO = (
    r"user=<(?P<username>[^>]*)>"
    r"(?:, method=(?P<auth_method>[^,]+))?"
    r".*?rip=(?P<source_ip>[^,\s]+)"
)

# Matched against the MESSAGE only. Ordering is not load-bearing: each row is
# specific enough that it cannot claim another's lines, which the self-check
# pins by requiring every line of both files to land on exactly one row.
MAIL_PATTERNS = [

    # --- Exim: the message lifecycle --------------------------------------
    # `<= kelsey@mail.cup.com U=www-data P=local S=2324 id=...`
    # `<= <> H=localhost [127.0.0.1] P=smtp S=704`   null sender, inbound
    ("mail_received", re.compile(r"^<= (?P<sender><>|\S+)")),

    # `=> latrice <latrice@mail.cup.com> R=local_user T=mail_spool`
    # `=> /var/mail/mail (root@x) <postmaster@x> R=mail4root T=address_file`
    # `->` is an extra recipient of the same delivery and `>>` a cutthrough —
    # the same event. Two spellings, one event_type, per house convention.
    ("mail_delivered", re.compile(
        r"^(?:=>|->|>>) (?P<recipient>\S+)"
        r"(?: \((?P<original_recipient>[^)]*)\))?"
        r"(?: <(?P<recipient_address>[^>]*)>)?")),

    # `** ${run{\x2fbin\x2fsh\t-c\t\x22nc\t-e\t...}}@localhost: Too many
    #  "Received" headers - suspected mail loop`
    #
    # CVE-2019-10149 after the fact: the ${run{...}} expansion Exim was tricked
    # into evaluating survives verbatim in the recipient field. Kept raw and
    # unjudged — classifying it is a detector's job, and the field one would
    # read is `details["recipient"]`. Note the IP inside that payload is the
    # attacker's LISTENER, not the connection source, so it is deliberately
    # not promoted to source_ip.
    ("mail_delivery_failed", re.compile(r"^\*\* " + _OUTCOME)),

    # Exim's deferral marker. Absent from AIT v1.1 — unverified, but `=>`,
    # `**` and `==` are the three delivery outcomes and covering two of three
    # leaves a hole that silently eats lines.
    ("mail_delivery_deferred", re.compile(r"^== " + _OUTCOME)),

    ("mail_completed", re.compile(r"^Completed")),

    # `Frozen (delivery error message)`, then `Message is frozen` every half
    # hour after. A frozen bounce is how the exploit attempt above ends.
    ("mail_frozen", re.compile(r"^(?:Frozen|Message is frozen)")),

    ("mail_queue_run", re.compile(
        r"^(?P<phase>Start|End) queue run: pid=(?P<pid>\d+)")),

    # --- Exim: who is knocking --------------------------------------------
    # 160 of these, 159 labelled `vrfy`: the enumerating host had no reverse
    # DNS and Exim says so once per connection. Noise alone; alongside a VRFY
    # run it is the address to block.
    ("mail_no_reverse_dns", re.compile(
        r"^no host name found for IP address (?P<source_ip>[0-9a-fA-F.:]+)")),

    # `VRFY failed for zonia@cup.com H=(x) [192.168.10.238]`
    #
    # THE enumeration signal: smtp-user-enum and Metasploit's smtp_enum both
    # walk a name list through VRFY (or EXPN for list expansion) and read back
    # which addresses the server admits exist.
    #
    # Typed `service_user_unknown` rather than something mail-specific because
    # it means exactly what auth_parser's row of that name means — an account
    # probe that came back negative — and privilege_anomaly's credential_spray
    # already counts distinct usernames per source for that type.
    ("service_user_unknown", re.compile(
        r"^(?P<verb>VRFY|EXPN) failed for (?P<address>\S+)")),

    # --- Exim: credentials and refusals (absent from AIT v1.1, unverified) -
    # `dovecot_login authenticator failed for (x) [1.2.3.4]: 535 Incorrect
    #  authentication data (set_id=bob)`
    #
    # `service_auth_failure` is what makes this reach a detector at all:
    # bruteforce.py is source-agnostic and counts that type per source IP
    # whichever daemon rejected the credential. The attempted account is in
    # `set_id=`, which is why it is pulled out of the tail rather than left in
    # the reason text.
    ("service_auth_failure", re.compile(
        r"^(?P<authenticator>[\w-]+) authenticator failed for [^:]*: "
        r"(?P<reason>.*?)(?: \(set_id=(?P<username>[^)]*)\))?$")),

    # `H=(x) [1.2.3.4] F=<a@b> rejected RCPT <c@d>: relay not permitted`
    # `H=(x) [1.2.3.4] rejected EHLO or HELO x: syntactically invalid`
    ("mail_rejected", re.compile(
        r"rejected (?P<command>[A-Z]{4,8}(?: or HELO)?)"
        r"(?: (?P<argument>[^:]*))?(?:: (?P<reason>.*))?$")),

    # `SMTP connection from [1.2.3.4] closed by DROP in ACL`
    # `SMTP call from x [1.2.3.4] dropped: too many syntax or protocol errors`
    ("mail_connection_dropped", re.compile(
        r"^SMTP (?:connection|call) from .*"
        r"(?P<disposition>closed by [\w ]+|dropped)(?:: (?P<reason>.*))?$")),

    # `TLS error on connection from (x) [1.2.3.4] (SSL_accept): error:1408A0C1:
    #  ...:no shared cipher`. The stage and reason are not split: Exim's TLS
    # strings vary by library and version, and BRACKET_IP already has the
    # address, which is the part a detector would key on.
    ("mail_tls_error", re.compile(
        r"^TLS error on connection from (?P<reason>.*)$")),

    # --- Dovecot (syslog path) --------------------------------------------
    # `imap-login: Disconnected (auth failed, 2 attempts in 12 secs):
    #  user=<sunni>, method=PLAIN, rip=127.0.0.1, lip=127.0.0.1, secured, ...`
    #
    # AIT's hydra step from the mailbox side — and the reason it is weak
    # evidence: hydra hit Horde webmail over HTTP, so IMAP saw the auth come
    # from localhost. All 157 of these carry rip=127.0.0.1, and auth.log's 314
    # dovecot PAM failures agree (rhost=127.0.0.1). The attacker's real
    # address, 192.168.10.238, appears only in the Apache log. bruteforce.py
    # groups by source_ip, so these corroborate the HTTP-side finding rather
    # than adding a new one.
    ("service_auth_failure", re.compile(
        r"^(?P<service>[\w-]+)-login: Disconnected \(auth failed, "
        r"(?P<attempts>\d+) attempts? in (?P<seconds>\d+) secs?\): "
        + _DOVECOT_WHO)),

    # `imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=...`
    # Connected, spoke, offered no credential, left. One line in this corpus
    # and it is labelled `nmap` — what a port scan leaves in a mail log.
    ("mail_probe", re.compile(
        r"^(?P<service>[\w-]+)-login: Disconnected \(no auth attempts in "
        r"(?P<seconds>\d+) secs?\): " + _DOVECOT_WHO)),

    # NOT typed `successful_login`, deliberately. auth_anomaly raises `high`
    # on any successful_login whose auth_method is outside
    # config.SANCTIONED_AUTH_METHODS — `{"password"}` here — so that type
    # would raise `high` on every one of the homelab's IMAP logins, 41,962 of
    # them in this corpus, none of them findings.
    # ponytail: own event type until a detector wants IMAP logins; if one
    # does, it reads `mail_login` rather than this changing to suit it.
    ("mail_login", re.compile(
        r"^(?P<service>[\w-]+)-login: Login: " + _DOVECOT_WHO)),

    ("mail_logout", re.compile(
        r"^[\w-]+\((?P<username>[^)]*)\): Logged out"
        r"(?: in=(?P<bytes_in>\d+) out=(?P<bytes_out>\d+))?")),

    # `imap(karri): Error: file_dotlock_create(/var/mail/karri) failed: ...`
    # `imap-login: Error: anvil: Anvil queries timed out after 5 secs`
    # One row, two shapes: the parenthesised user is optional.
    ("mail_error", re.compile(
        r"^[\w-]+(?:\((?P<username>[^)]*)\))?: Error: (?P<reason>.*)$")),
]

SCHEMA_FIELDS = ("username", "source_ip")

INTEGER_FIELDS = ("attempts", "seconds", "pid", "bytes_in", "bytes_out")


def identify_event(line):
    """One Exim mainlog or mail.log line to a normalized event, or None."""

    line = line.rstrip("\n")

    if not line.strip():
        return None

    native = EXIM_LINE.match(line)

    if native:
        timestamp = datetime.fromisoformat(native["timestamp"])
        host, message = None, native["message"]
        message_id = native["message_id"]

    else:
        envelope = parse_line(line)

        if envelope is None:
            return None

        timestamp, host, process, message = envelope
        message_id = None

        # Other daemons share mail.log on some hosts, and auth.log's dovecot
        # lines belong to auth_parser. Gate on process, as the others do.
        if process not in MAIL_PROCESSES:
            return None

    for event_type, pattern in MAIL_PATTERNS:

        match = pattern.search(message)

        if not match:
            continue

        fields = {k: v for k, v in match.groupdict().items() if v is not None}
        details = {
            key: fields.pop(key)
            for key in list(fields)
            if key not in SCHEMA_FIELDS
        }

        # The enumerated account is the local part: `zonia@cup.com` is one
        # guess at the user `zonia`, and a detector counting distinct
        # usernames per source has to see it that way.
        if "address" in details:
            fields.setdefault("username", details["address"].split("@")[0])

        if message_id:
            details["message_id"] = message_id

        tags = dict(EXIM_TAGS.findall(message))

        if tags:
            details["tags"] = tags

        # The row's own group wins where it has one; otherwise take whatever
        # address Exim bracketed.
        if not fields.get("source_ip"):
            found = BRACKET_IP.search(message)

            if found:
                fields["source_ip"] = found.group(1)

        for key in INTEGER_FIELDS:
            if key in details:
                details[key] = int(details[key])

        return create_event(
            timestamp=timestamp,
            log_source=LOG_SOURCE,
            event_type=event_type,
            host=host,
            details=details,
            **fields
        )

    return None


if __name__ == "__main__":
    import collections
    import os

    from parser import auth_parser, envelope, ssh_parser

    # AIT v1.1 was captured in March 2020, so mail.log's year-less BSD stamps
    # anchor there as evaluate.py does, or every delta spans six years.
    # mainlog is unaffected — it carries real years.
    envelope.set_reference_time(datetime(2020, 3, 6))

    FILES = [
        ("ait/data-mail.cup.com-exim4-mainlog",
         "ait/labels-mail.cup.com-exim4-mainlog"),
        ("ait/data-mail.cup.com-mail.log",
         "ait/labels-mail.cup.com-mail.log"),
    ]

    BENIGN = {"0", ""}

    total = parsed = 0
    types = collections.Counter()
    labelled = collections.Counter()
    consumed = collections.Counter()
    unmatched = collections.Counter()
    events = []

    for data_path, label_path in FILES:

        if not os.path.exists(data_path):
            raise SystemExit(
                f"missing {data_path} — run `python3 fetch_ait.py get "
                f"mail.cup.com/exim4 ait/`, then `... mail.cup.com/mail.log ait/`")

        with open(label_path, errors="replace") as handle:
            labels = [{v.strip() for v in row.split(",")} - BENIGN
                      for row in handle]

        with open(data_path, errors="replace") as handle:
            lines = [row.rstrip("\n") for row in handle]

        print(f"\n  {data_path}  {len(lines):,} lines")

        for index, line in enumerate(lines):

            if not line.strip():
                continue

            total += 1
            steps = labels[index] if index < len(labels) else set()

            for step in steps:
                labelled[step] += 1

            event = identify_event(line)

            if event is None:
                unmatched[line[:70]] += 1
                continue

            parsed += 1
            types[event["event_type"]] += 1
            events.append(event)

            for step in steps:
                consumed[step] += 1

    print(f"\n  COVERAGE  {parsed:,} of {total:,} lines consumed"
          f"  = {parsed / total:.3f}")

    if unmatched:
        print(f"\n  {sum(unmatched.values()):,} lines unmatched, "
              f"{len(unmatched)} distinct shapes:")
        for shape, count in unmatched.most_common(10):
            print(f"       {count:7,}  {shape}")

    print("\n  event types")
    for event_type, count in types.most_common():
        print(f"       {count:7,}  {event_type}")

    print(f"\n  {'labelled attack step':<24} {'lines':>8} {'consumed':>9} "
          f"{'coverage':>9}")
    print("  " + "-" * 54)
    for step, count in labelled.most_common():
        print(f"  {step:<24} {count:>8,} {consumed[step]:>9,} "
              f"{consumed[step] / count:>9.3f}")

    # --- invariants. Every number below was read off a run, not expected. ---

    # Every line of both files lands on exactly one row. A mail parser that
    # silently skips shapes is the blind spot parser/envelope.py warns about,
    # and this is also what pins "ordering is not load-bearing".
    assert (total, parsed) == (130_156, 130_156), (total, parsed)

    # One awareness class, naive, same as auth.log. A single aware timestamp
    # crashes the first time-window subtraction in any detector seeing both.
    assert all(e["timestamp"].tzinfo is None for e in events), "aware timestamp"

    # Disjoint from the parsers already reading syslog — the claim evaluate.py
    # would otherwise only test once this is wired in.
    for data_path, _ in FILES:
        for line in open(data_path, errors="replace"):
            if identify_event(line):
                assert ssh_parser.identify_event(line) is None, line
                assert auth_parser.identify_event(line) is None, line

    # The enumeration signal, the whole reason to read Exim: every VRFY line
    # must yield the probed username AND the prober's address, or
    # credential_spray has nothing to count. 158 distinct names, one source.
    vrfy = [e for e in events if e["event_type"] == "service_user_unknown"]
    assert len(vrfy) == 158, len(vrfy)
    assert len({e["username"] for e in vrfy}) == 158, "usernames collapsed"
    assert {e["source_ip"] for e in vrfy} == {"192.168.10.238"}
    assert all("@" in e["details"]["address"] for e in vrfy)

    # CVE-2019-10149: the ${run{...}} expansion must survive into details
    # verbatim — it is the only evidence of the attempt that reaches the event
    # list. source_ip stays None: the address in the payload is the attacker's
    # listener, and promoting it would name the wrong end of the connection.
    failed = [e for e in events if e["event_type"] == "mail_delivery_failed"]
    assert len(failed) == 1, len(failed)
    assert "${run{" in failed[0]["details"]["recipient"]
    assert "nc\\t-e" in failed[0]["details"]["recipient"]
    assert failed[0]["source_ip"] is None

    # Dovecot: rip, never lip. 127.0.0.1 is the true value here, not a bug —
    # see the note on the pattern. 10 accounts guessed, which is what makes
    # this spraying rather than brute force against one name.
    guesses = [e for e in events if e["event_type"] == "service_auth_failure"]
    assert len(guesses) == 157, len(guesses)
    assert {e["source_ip"] for e in guesses} == {"127.0.0.1"}
    assert len({e["username"] for e in guesses}) == 10
    assert all(e["details"]["attempts"] >= 1 for e in guesses)

    # The nmap probe: connected, offered nothing, left — and unlike the hydra
    # lines it does carry the attacker's real address.
    probes = [e for e in events if e["event_type"] == "mail_probe"]
    assert len(probes) == 1 and probes[0]["source_ip"] == "192.168.10.238"

    # Exim field tags reach details under raw keys on every arrival, and
    # Dovecot's lowercase keys never leak into them.
    arrivals = [e for e in events if e["event_type"] == "mail_received"]
    assert len(arrivals) == 1_986, len(arrivals)
    assert all({"tags", "message_id"} <= e["details"].keys() for e in arrivals)
    assert all(e["details"]["tags"]["P"] in ("local", "smtp") for e in arrivals)
    assert not any("tags" in e["details"]
                   for e in events if e["event_type"] == "mail_login")

    # The four classes this corpus does not contain. They are the only rows
    # with no coverage above, which makes them the only rows where a regex
    # typo would be invisible — so they are pinned against Exim's documented
    # strings instead, as (message, event_type, source_ip, username).
    #
    # The expected address is per-row, not a constant: a *local* deferral has
    # no remote address at all, because nothing connected — "retry time not
    # reached" is a decision Exim makes about its own queue. Asserting one
    # here would be encoding a belief rather than the format.
    DOCUMENTED = [
        ("dovecot_login authenticator failed for (x) [10.0.0.9]: "
         "535 Incorrect authentication data (set_id=bob)",
         "service_auth_failure", "10.0.0.9", "bob"),
        ("H=(x) [10.0.0.9] F=<a@b.com> rejected RCPT <c@d.com>: "
         "relay not permitted", "mail_rejected", "10.0.0.9", None),
        ("H=(x) [10.0.0.9] rejected EHLO or HELO x: syntactically invalid",
         "mail_rejected", "10.0.0.9", None),
        ("SMTP connection from [10.0.0.9] closed by DROP in ACL",
         "mail_connection_dropped", "10.0.0.9", None),
        ("SMTP call from x [10.0.0.9] dropped: too many protocol errors",
         "mail_connection_dropped", "10.0.0.9", None),
        ("TLS error on connection from (x) [10.0.0.9] (SSL_accept): "
         "error:1408A0C1:no shared cipher", "mail_tls_error", "10.0.0.9", None),
        ("1j9ZoZ-0002Jk-9W == user@host H=mx.example [10.0.0.9] R=dnslookup "
         "T=remote_smtp defer (-53): connection timed out",
         "mail_delivery_deferred", "10.0.0.9", None),
        ("1j9ZoZ-0002Jk-9W == user@host R=dnslookup T=remote_smtp "
         "defer (-53): retry time not reached",
         "mail_delivery_deferred", None, None),
    ]

    for message, expected_type, expected_ip, expected_user in DOCUMENTED:
        event = identify_event(f"2020-03-04 19:21:48 {message}")

        assert event, message
        assert event["event_type"] == expected_type, (event["event_type"], message)
        assert event["source_ip"] == expected_ip, (event["source_ip"], message)
        assert event["username"] == expected_user, (event["username"], message)

    # A deferral puts field tags between address and reason; they belong in
    # tags, never in the recipient. See the note on _OUTCOME.
    deferred = identify_event(
        "2020-03-04 19:21:48 1j9ZoZ-0002Jk-9W == user@host R=dnslookup "
        "T=remote_smtp defer (-53): retry time not reached")
    assert deferred["details"]["recipient"] == "user@host", deferred["details"]
    assert deferred["details"]["tags"]["T"] == "remote_smtp"

    print(f"\n  all invariants hold over {len(events):,} events, "
          f"plus {len(DOCUMENTED)} documented shapes absent from this corpus")
