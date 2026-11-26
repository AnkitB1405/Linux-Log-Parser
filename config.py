"""
Site policy: claims about THESE machines, and nothing more.

Everything in this file is true because of how the owner configured the Mint
homelab, the Kali laptop and the Metasploitable VM. None of it is true of Linux
in general, and asserting it against a log from somewhere else produces a
confident alert about a policy that server never had.

That is not hypothetical. `unauthorized_auth_method` was the project's only
source of false positives, and it produced one on every corpus it was not
written for — 1 on AIT v2.1, 1 on org-x, 3 on org-y, 0 of them real — purely
because `{"password"}` was stated as a fact rather than as a local setting.

WHAT BELONGS HERE: a value that would be wrong on a machine the owner does not
administer. WHAT DOES NOT: detection thresholds (they define what a detector
means, and live beside it), log formats, and facts about Linux itself. The
expected readers of /etc/shadow are not here, for instance, because PAM
helpers, cron and run-parts behave the same everywhere — that list was measured
against AIT's machines, not the owner's, and generalised unchanged.

Reading someone else's logs: call `foreign_logs()` first. Detectors read these
names at call time, never at import, so the switch takes effect for a run
already loaded.
"""

# Authentication methods these hosts are configured to accept.
#
# All three run password authentication only, deliberately — the password is a
# second factor against someone with physical access. So a *successful* login
# by any other method means a credential exists that nobody installed on
# purpose; writing a key into ~/.ssh/authorized_keys is the standard way an
# intruder keeps access after the original break-in, and it survives a password
# change.
#
# None means the policy for this log is unknown, and the detector asserts
# nothing — silence is correct when the sanctioned method is not knowable.
SANCTIONED_AUTH_METHODS = {"password"}

# Trust tiers whose root logins are expected here.
#
# Every root login on these three machines arrives over Tailscale, so a root
# login from a tailnet peer is routine; one from the LAN is unusual and one
# from the public internet is an incident. This replaced three literal
# addresses, which were only ever the tailnet peers that existed the day the
# list was written — a new peer had to be added by hand, and the rule said
# nothing about the address it was actually making a claim about.
#
# The RANGES are facts about the address space (RFC1918, Tailscale's CGNAT and
# ULA prefixes) and live in detectors/bruteforce.py:TIER_NETWORKS. Only the
# claim about which of them THIS site trusts belongs here.
TRUSTED_ROOT_TIERS = {"tailnet"}

# Escape findings that are expected for a given container, keyed on NAME rather
# than id: compose destroys and recreates containers, so ids change on every
# `up` and an id-keyed baseline would re-alert on every restart.
#
# Seeded from the homelab's containers as of 2026-08-23. A finding listed here
# is known and deliberate; anything else on that container is new.
EXPECTED_PRIVILEGE = {
    "portainer": {"docker_socket"},
}


def foreign_logs():
    """
    Drop every assumption about local policy, for a log this site did not write.

    Two of these become MORE sensitive, which is the right direction: with no
    basis for trusting an address or a container, nothing gets suppressed. The
    auth-method policy instead goes silent, because an unknown policy cannot be
    violated — raising `high` on a server whose owner chose key authentication
    is not a detection, it is a guess about somebody else's configuration.
    """

    global SANCTIONED_AUTH_METHODS, TRUSTED_ROOT_TIERS, EXPECTED_PRIVILEGE

    SANCTIONED_AUTH_METHODS = None
    TRUSTED_ROOT_TIERS = frozenset()
    EXPECTED_PRIVILEGE = {}
