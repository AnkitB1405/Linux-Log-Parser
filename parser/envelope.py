"""
The syslog envelope — shared by every parser that reads a syslog-family file.

A syslog line has two halves written by two different programs:

    Aug 19 10:09:15 shadow sshd[3344602]: Failed password for root from 1.2.3.4
    └──────────── ENVELOPE ────────────┘  └──────────── MESSAGE ──────────────┘
         written by the OS                     written by the application

They vary independently. The envelope changes when you change machine; the
message changes only when the application itself changes. So a new machine
costs an envelope row here, and a new application costs a message table in its
own parser — neither costs a parser.

This module owns the envelope and nothing else. `ssh_parser` and `auth_parser`
both read it, which is the point: they parse different applications out of the
same wrapper, and `auth.log` genuinely contains both.

FOUR FAMILIES, NOT FOUR PARSERS

The formats below were measured against the two rows that existed first: seven
real-world shapes were silently SKIPPED, and none were mis-parsed. Silent
skipping is the better failure (no corrupted data) but it is still a blind
spot, and most of it closed by relaxing the two existing rows rather than
adding rows:

  journald -o short-precise   Aug 19 10:09:15.247212 ...   -> bsd + fraction
  journald -o short-iso       2026-08-19T10:09:15+0530 ... -> rfc3339, offset w/o colon
  rsyslog forwarded / dev-log <13>Aug 19 10:09:15 ...       -> optional <pri> prefix
  busybox, OpenWrt, Alpine    ... host authpriv.info sshd[123]: -> optional facility token

Only two needed a row of their own: RFC 5424, which has a different field
layout entirely, and journald's `-o short-full`.

TIMEZONE AWARENESS IS LOAD-BEARING HERE

`aware - naive` raises TypeError, so if one file produced both, every
time-window detector would crash on the first subtraction. There are therefore
exactly two awareness classes and no row may invent a third:

  aware  — the ISO rows (rfc3339, rfc5424). An offset is REQUIRED, never
           optional, precisely so a missing offset cannot silently yield a
           naive timestamp in an otherwise-aware file.
  naive  — the BSD rows (bsd, short_full), which carry no usable zone.

What keeps the two from meeting is the deployment model, not luck: one copy of
this project runs on each device and reads only that device's own log, so a
single run sees a single OS's format.
"""

import calendar
import re
from datetime import datetime

# rsyslog and anything reading /dev/log prefix the PRI value, e.g. `<13>`.
# Present on forwarded lines and absent on locally-written files, so it is
# optional on the three classic rows that share _TAIL rather than a row of its
# own. RFC 5424 is the exception: that row is built separately and *requires*
# <pri>, the version digit and a hostname.
_PRI = r"(?:<\d{1,3}>)?"

# busybox syslogd (OpenWrt, Alpine, many containers) inserts the
# `facility.severity` pair between host and process. The severities are
# enumerated rather than matched as `\w+\.\w+` on purpose -- but NOT for the
# reason this comment gave for months. Tested both forms on 294 fixture lines:
# the loose pattern does NOT lose a dotted PROCESS name like `systemd.service`,
# because the row backtracks and hands the name back. Zero differences.
# What the enumeration actually buys is failing closed on an unknown shape:
# `host foo.bar baz: hi` is SKIPPED rather than parsed as severity `foo.bar`
# plus process `baz`. Guessing a program name is worse than reading no line.
_FACILITY = (
    r"(?:\s+\w+\.(?:emerg|alert|crit|err|error|warn|warning|notice|info|debug))?"
)

# The host field is OPTIONAL, because not every daemon's log carries one:
# AIT's dnsmasq writes `Jan 15 00:00:03 dnsmasq[14522]: query[A] ...` with the
# process directly after the timestamp, and 240,582 such lines were skipped
# entirely before this.
#
# What disambiguates host from process is the colon: a process token always
# ends with `:` (optionally after `[pid]`), a hostname never contains one. So
# `[^\s:]+` tries the host first and backtracks out of the group when the next
# token turns out to be the process. The known limit is a literal IPv6 address
# used as a syslog hostname, which would contain colons — names and IPv4 are
# what syslog actually writes there.
_TAIL = (
    r"(?:\s+(?P<host>[^\s:]+))?"
    + _FACILITY
    + r"\s+(?P<process>[\w./-]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)$"
)

# An ISO-8601 stamp with a MANDATORY offset — see the awareness note above.
_ISO = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)"

# BSD syslog lines carry no year, so one has to be supplied. The reference
# point is the log file's mtime where the caller knows it (see
# set_reference_time), otherwise now — which is right for a live tail and for
# a file being written today.
REFERENCE = datetime.now()


def set_reference_time(when):
    """Anchor year-less BSD timestamps to a known point, e.g. a file's mtime."""

    global REFERENCE
    REFERENCE = when


def _parse_rfc3339(stamp):
    """
    rsyslog's default on modern Debian/Mint, and journald's `-o short-iso`.

    `fromisoformat` already accepts every offset spelling these emit —
    `+05:30`, `+0530` and `Z` — so the variants cost a looser regex and no
    extra parsing code.
    """

    return datetime.fromisoformat(stamp)


def _parse_bsd(stamp):
    """
    A year-less `Aug 19 10:09:15`, resolved against REFERENCE.

    Rollover matters: a file written in January still holds December lines from
    the year before. A month later than the reference is therefore last year's,
    not next year's — without this a Dec->Jan span produces a delta of roughly
    minus 365 days and every time-window detector silently stops firing.

    Fractional seconds are accepted and kept, because journald's
    `-o short-precise` writes `Aug 19 10:09:15.247212` on the same shape.

    Feb 29 is the other trap. The stamp is parsed against a known leap year
    first so the date is always valid here, and the real year is chosen after.
    AIT v1.1 was captured in 2020 and carries 22,036 `Feb 29` lines; resolved
    against a non-leap reference they raised ValueError, which killed the parse
    for the whole file rather than one line. evaluate.py only escaped it by
    pinning the reference to 2020.
    """

    stamp, _, fraction = stamp.partition(".")

    parsed = datetime.strptime(f"2020 {stamp}", "%Y %b %d %H:%M:%S")

    if fraction:
        parsed = parsed.replace(microsecond=int(fraction.ljust(6, "0")[:6]))

    year = REFERENCE.year - 1 if parsed.month > REFERENCE.month else REFERENCE.year

    try:
        return parsed.replace(year=year)
    except ValueError:
        # Feb 29 and `year` is not a leap year, so the line cannot be from it.
        # The nearest preceding leap year is where it must have come from.
        while not calendar.isleap(year):
            year -= 1

        return parsed.replace(year=year)


def _parse_short_full(stamp):
    """
    journald `-o short-full`: `Wed 2026-08-19 10:09:15 IST`.

    The weekday is redundant and the zone is an ABBREVIATION, which is not
    resolvable: IST is India, Israel and Irish Standard Time, and no stdlib
    call maps it to an offset. Guessing an offset would silently shift every
    timestamp by hours, so the abbreviation is dropped and the result is naive
    — the same class as the other BSD-family row.

    That is correct under this project's deployment model, where a log is read
    on the machine that wrote it and local time is the machine's own.
    """

    _weekday, date, clock, *_zone = stamp.split()

    return datetime.fromisoformat(f"{date}T{clock}")


# Tried in order; first match wins. This is the format auto-detection — no
# caller declares which distro produced a line, and a file mixing formats
# parses correctly line by line.
#
# Order is not load-bearing between these four: rfc5424 is pinned by its
# `<pri>1 ` version field, and short_full by its leading weekday, so neither
# can be claimed by the looser rows. Verified in test_detectors.check_envelopes.
ENVELOPES = [
    # Mint homelab (the primary target) and journald -o short-iso[-precise].
    ("rfc3339", _parse_rfc3339, re.compile(
        r"^" + _PRI + r"(?P<timestamp>" + _ISO + r")" + _TAIL)),

    # RFC 5424 — the IETF standard, and what rsyslog emits when forwarding
    # over the network (RSYSLOG_SyslogProtocol23Format). Its own row because
    # the layout differs: a version digit, then PROCID, MSGID and
    # STRUCTURED-DATA fields between the app name and the message, any of
    # which may be the NILVALUE `-`.
    ("rfc5424", _parse_rfc3339, re.compile(
        r"^<\d{1,3}>1\s+(?P<timestamp>" + _ISO + r")"
        r"\s+(?P<host>\S+)"
        r"\s+(?P<process>\S+)"
        r"\s+(?P<procid>\S+)"
        r"\s+(?P<msgid>\S+)"
        r"\s+(?:-|(?P<structured>\[[^\]]*\](?:\[[^\]]*\])*))"
        r"\s+﻿?(?P<message>.*)$")),

    # Kali (journald -o short), Metasploitable (classic syslog), busybox
    # syslogd, and anything forwarded with a <pri> prefix.
    ("bsd", _parse_bsd, re.compile(
        r"^" + _PRI + r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
        + _TAIL)),

    # journald -o short-full.
    ("short_full", _parse_short_full, re.compile(
        r"^" + _PRI + r"(?P<timestamp>\w{3}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\w{2,5})"
        + _TAIL)),
]


def parse_line(line):
    """Split a raw line into (timestamp, host, process, message), or None."""

    for _name, parse_timestamp, pattern in ENVELOPES:

        match = pattern.match(line)

        if match:
            return (
                parse_timestamp(match["timestamp"]),
                match["host"],
                match["process"],
                match["message"],
            )

    return None


# Several daemons write context as `key=value` tokens rather than prose:
#
#   PAM      logname= uid=0 tty=ssh ruser= rhost=45.155.205.211  user=root
#   dockerd  time="2026-08-21T13:24:48+05:30" level=info msg="Daemon started"
#
# Order is not guaranteed, so scan for pairs instead of describing a layout.
# The value is either a quoted run — which may contain spaces — or a bare
# token. Quoted is tried first: with a plain `\S*` the dockerd line above
# truncates msg to `"Daemon`, silently dropping the rest of the message.
KEY_VALUE = re.compile(r'(\w+)=("[^"]*"|\S*)')


def key_values(message):
    """`key=value` pairs from a message, quotes stripped, empties as None."""

    return {
        key: value.strip('"') or None
        for key, value in KEY_VALUE.findall(message)
    }
