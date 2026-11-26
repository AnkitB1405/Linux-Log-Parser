import ipaddress

import config

PAM_WINDOW = 180
ROOT_WINDOW = 600
SLOW_WINDOW = 600

# Root targeting needs a real attempt count. This previously read `>= 1`,
# which can never be false — `recent` is filtered against `latest`, and
# `latest - latest` is always 0 — so every single failed root login raised an
# alert.
ROOT_MIN = 3

# Any credential rejection, whatever service rejected it. A dovecot, exim or
# vsftpd failure is the same signal as an sshd one, and this detector is
# source-agnostic by design — keying only on the SSH event type made it blind
# to every other service in auth.log.
#
# Found by the AIT run: 286 labelled brute-force attempts against one account,
# all parsed correctly into events, produced no alert at all, because the
# parser emits `service_auth_failure` and this detector only knew
# `authentication_failure`.
FAILURE_EVENTS = {
    "failed_login",
    "authentication_failure",
    "service_auth_failure",
}

SLOW_BANDS = [
    (8, "high", "block_ip and report"),
    (5, "medium", "monitor"),
]

# The volume threshold that means `high`, borrowed rather than restated so the
# root ladder below cannot drift away from the one above it.
SLOW_HIGH = SLOW_BANDS[0][0]

# Root targeting, highest band first, exactly one row firing per address.
#
#   (min_attempts, requires_pam, severity, alert_type, recommended_action)
#
# `requires_pam` False means "no requirement", not "must not have PAM": the
# first matching row wins, so a PAM-correlated address never reaches the rows
# below it. Written as a table because the three bugs this project has shipped
# in a severity ladder were all non-exclusive tiers built from duplicated
# alert dicts — `>= 5` tested before `>= 8` made `high` unreachable.
#
# The middle row exists so that suppressing the duplicate `slow_bruteforce`
# below cannot lose a severity: without it, 8 root failures and no PAM line
# would be reported as `medium` when the volume ladder would have said `high`.
ROOT_BANDS = [
    (ROOT_MIN,  True,  "high",   "root_bruteforce", "block_ip and report"),
    (SLOW_HIGH, False, "high",   "root_attack",     "block_ip and report"),
    (ROOT_MIN,  False, "medium", "root_attack",     "monitor"),
]

# Where an address lives, as a fact about the address space rather than a claim
# about this site. RFC1918 is the LAN on any network; 100.64.0.0/10 (RFC6598
# CGNAT) and fd7a:115c:a1e0::/48 are the ranges Tailscale itself assigns, so
# they identify a tailnet peer anywhere Tailscale runs. Which of these tiers
# this site actually trusts for a root login is the policy half, and that lives
# in config.
#
# Order IS load-bearing here, unlike the pattern tables in the parsers:
# fd7a:115c:a1e0::/48 sits inside fc00::/7, so the tailnet row must be tried
# before the LAN row or every tailnet peer reads as LAN.
TIER_NETWORKS = [
    ("tailnet", [ipaddress.ip_network("100.64.0.0/10"),
                 ipaddress.ip_network("fd7a:115c:a1e0::/48")]),
    ("lan", [ipaddress.ip_network(cidr) for cidr in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16",
        "fc00::/7", "fe80::/10", "::1/128")]),
]

# What an unexpected root login is worth, by tier. A dict rather than an ordered
# band table because tiers are categorical — exactly one applies by
# construction, so there is no ordering to get wrong.
#
# `tailnet` has a row because this is also the no-policy case: on a foreign log
# nothing may be suppressed, but an address Tailscale handed out is still not
# the open internet, and calling it `high` would be the same mistake
# `unauthorized_auth_method` made before config.py existed.
TIER_RESPONSE = {
    "public":  ("high",    "block_ip and confirm how root was reachable"),
    "lan":     ("medium",  "verify source"),
    "tailnet": ("monitor", "verify source"),
}


def trust_tier(ip):
    """
    tailnet / lan / public for one address.

    An address that will not parse is public. This gates whether a root login
    gets suppressed, so the unknown case has to fail towards alerting — `IP` in
    ssh_parser is `[0-9a-fA-F.:]+`, which will happily yield something
    `ipaddress` refuses.
    """

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "public"

    for tier, networks in TIER_NETWORKS:
        if any(address in network for network in networks):
            return tier

    return "public"


def trusted_tiers():
    """
    The tiers whose root logins this site expects. Read at call time, never
    bound at import, so config.foreign_logs() reaches an already-loaded module.
    """

    return config.TRUSTED_ROOT_TIERS


def detect_bruteforce(events):

    # each maps ip -> [(timestamp, event_id), ...]
    failed_attempts = {}
    pam_attempts = {}
    root_attempts = {}

    alerts = []

    for event in events:

        ip = event.get("source_ip")

        if not ip:
            continue

        entry = (event["timestamp"], event["id"])
        event_type = event["event_type"]

        if event_type in FAILURE_EVENTS:

            failed_attempts.setdefault(ip, []).append(entry)

            if event["username"] == "root":
                root_attempts.setdefault(ip, []).append(entry)

        elif event_type == "multiple_auth_failures":

            pam_attempts.setdefault(ip, []).append(entry)

        elif event_type == "successful_login":

            # A root login is routine from a tailnet peer, unusual from the LAN
            # and an incident from the internet. That is a property of the
            # address RANGE, not of three addresses that happened to be the
            # peers on the day the allowlist was written.
            if event["username"] == "root":
                tier = trust_tier(ip)

                if tier not in trusted_tiers():
                    severity, action = TIER_RESPONSE[tier]

                    alerts.append(build(
                        severity, "unknown_root_login", ip, [entry], action,
                        trust_tier=tier))

    # PAM signals

    for ip, entries in pam_attempts.items():
        entries.sort()

        if len(entries) >= 2 and delta(entries) <= PAM_WINDOW:
            alerts.append(build(
                "high", "bruteforce", ip, entries, "block_ip and report"))
        else:
            alerts.append(build(
                "medium", "bruteforce", ip, entries, "monitor"))

    # Root targeting. One ordered table, one alert dict, exactly one row firing.

    root_evidence = {}      # ip -> every root-failure id, for the check below

    for ip, entries in root_attempts.items():
        entries.sort()
        recent = within(entries, ROOT_WINDOW)
        pam = pam_attempts.get(ip)

        row = next((r for r in ROOT_BANDS
                    if len(recent) >= r[0] and (pam if r[1] else True)), None)

        if row is None:
            continue

        _minimum, with_pam, severity, alert_type, action = row

        alerts.append(build(
            severity, alert_type, ip, recent + (pam if with_pam else []),
            action, attempts=len(recent)))

        root_evidence[ip] = {e[1] for e in entries}

    # Slow brute force — volume from one address, whoever it targets

    for ip, entries in failed_attempts.items():
        entries.sort()
        recent = within(entries, SLOW_WINDOW)
        severity, action = band(SLOW_BANDS, len(recent))

        if not severity:
            continue

        # WHICH account was attacked and HOW MUCH are different questions, and
        # an address that sprays a hundred accounts *and* tries root has two
        # facts worth reporting. So these stay separate rules.
        #
        # They are one fact in exactly one case: when every failure in the
        # densest window is a root failure. Then `root_attack` already carries
        # the same events, the same count and — because ROOT_BANDS borrows
        # SLOW_HIGH — the same severity, and this row is that finding printed a
        # second time. Suppressed there and nowhere else.
        #
        # The test is on event ids, not on counts, so suppression can only ever
        # drop evidence the surviving alert still holds. It is sound because
        # SLOW_WINDOW == ROOT_WINDOW: the densest window over a subset of the
        # failures is the same window when the subset is all of them.
        if {e[1] for e in recent} <= root_evidence.get(ip, frozenset()):
            continue

        alerts.append(build(
            severity, "slow_bruteforce", ip, recent, action,
            attempts=len(recent)))

    return alerts


def build(severity, alert_type, ip, entries, action, **extra):
    """One alert shape. Timestamp and evidence always come from the events."""

    return {
        "severity": severity,
        "alert_type": alert_type,
        "source_ip": ip,
        "timestamp": max(e[0] for e in entries),
        "event_ids": [e[1] for e in entries],
        "recommended_action": action,
        **extra,
    }


def within(entries, seconds):
    """
    The densest run of entries inside any `seconds` window, anywhere in the
    list. `entries` must be sorted.

    This previously anchored on the most recent entry, which meant only the
    tail of the log was ever examined. Measured against the AIT Log Data Set:
    a labelled hydra attack of 286 authentication failures in 222 seconds went
    completely undetected, because the last failure in the file was 24 hours
    later and the 600-second window from there excluded the entire burst.

    Batch analysis has to look everywhere, not just at the end. Two pointers,
    so this stays linear.
    """

    best = []
    start = 0

    for end in range(len(entries)):
        while (entries[end][0] - entries[start][0]).total_seconds() > seconds:
            start += 1

        if end - start + 1 > len(best):
            best = entries[start:end + 1]

    return best


def delta(entries):
    """Seconds between the last two entries."""

    return (entries[-1][0] - entries[-2][0]).total_seconds()


def band(bands, count):
    """First band whose threshold is met. (None, None) below the lowest."""

    for threshold, severity, action in bands:
        if count >= threshold:
            return severity, action

    return None, None


if __name__ == "__main__":
    # python3 -m detectors.bruteforce   (from the repo root)

    from datetime import datetime, timedelta

    from parser.event_schema import create_event

    BASE = datetime(2026, 11, 20, 2, 0)

    def failure(ip, user, offset, event_type="failed_login"):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="ssh",
            event_type=event_type, username=user, source_ip=ip, details={})

    def login(ip, user="root"):
        return create_event(
            timestamp=BASE, log_source="ssh", event_type="successful_login",
            username=user, source_ip=ip, details={"auth_method": "password"})

    def types(events):
        return sorted(a["alert_type"] for a in detect_bruteforce(events))

    # --- item 1: one fact, one alert ------------------------------------
    # 6 root failures and nothing else: root_attack covers it, and the volume
    # row would be the same six events said again.
    root_only = [failure("198.51.100.7", "root", i * 20) for i in range(6)]
    assert types(root_only) == ["root_attack"], types(root_only)

    # ...but the severity must not go down with it. 9 root failures is what the
    # volume ladder calls `high`, so the root row has to say `high` too.
    loud = [failure("198.51.100.7", "root", i * 20) for i in range(9)]
    alerts = detect_bruteforce(loud)
    assert [(a["alert_type"], a["severity"]) for a in alerts] == [
        ("root_attack", "high")], alerts

    # Mixed targets are two facts: root was attacked AND the address has
    # volume against other accounts. Both survive.
    mixed = ([failure("198.51.100.8", "root", i * 10) for i in range(4)]
             + [failure("198.51.100.8", f"user{i}", 100 + i * 10)
                for i in range(6)])
    assert types(mixed) == ["root_attack", "slow_bruteforce"], types(mixed)

    # A PAM correlation still outranks everything and reports once.
    pam = root_only + [create_event(
        timestamp=BASE + timedelta(seconds=130), log_source="ssh",
        event_type="multiple_auth_failures", username="root",
        source_ip="198.51.100.7", details={"count": 3})]
    assert types(pam) == ["bruteforce", "root_bruteforce"], types(pam)

    # benign: below every threshold, nothing at all
    assert detect_bruteforce([failure("198.51.100.9", "root", 0)]) == []
    assert detect_bruteforce([failure("198.51.100.9", "sam", i * 30)
                              for i in range(4)]) == []

    # --- item 2: trust tiers -------------------------------------------
    assert trust_tier("100.112.185.127") == "tailnet"
    assert trust_tier("fd7a:115c:a1e0::b201:1f2c") == "tailnet"
    assert trust_tier("192.168.1.40") == "lan"
    assert trust_tier("10.8.0.1") == "lan"
    assert trust_tier("172.17.0.1") == "lan"
    assert trust_tier("203.0.113.40") == "public"
    assert trust_tier("2606:4700::1111") == "public"
    # a tailnet ULA is inside fc00::/7, so row order decides this one
    assert trust_tier("fc00::1") == "lan"
    # ssh_parser's IP class admits things ipaddress refuses; fail towards alert
    assert trust_tier("ffff.1") == "public"

    saved = getattr(config, "TRUSTED_ROOT_TIERS", None)
    try:
        config.TRUSTED_ROOT_TIERS = {"tailnet"}

        assert detect_bruteforce([login("100.112.185.127")]) == [], (
            "root over the tailnet is routine here and must stay silent")

        for address, expected in (("192.168.1.40", "medium"),
                                  ("203.0.113.40", "high")):
            got = detect_bruteforce([login(address)])
            assert [a["severity"] for a in got] == [expected], got
            assert got[0]["alert_type"] == "unknown_root_login", got

        # a non-root login is nobody's business here, from anywhere
        assert detect_bruteforce([login("203.0.113.40", "sam")]) == []

        # no policy at all: nothing is trusted, nothing is silent
        config.TRUSTED_ROOT_TIERS = frozenset()
        got = detect_bruteforce([login("100.112.185.127")])
        assert [a["severity"] for a in got] == ["monitor"], got
    finally:
        if saved is None:
            del config.TRUSTED_ROOT_TIERS
        else:
            config.TRUSTED_ROOT_TIERS = saved

    print("OK  bruteforce: root volume reported once, severity preserved, "
          "trust tiers classify v4/v6 and honour empty policy")
