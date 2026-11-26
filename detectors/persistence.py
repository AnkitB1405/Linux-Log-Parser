"""
How an intruder survives a reboot or a password change.

Every other detector here watches a way IN — a login, a scan, a credential
attack — or a privilege gained. This one watches what gets LEFT BEHIND: a key
in authorized_keys, a cron entry, a unit enabled at boot, a preload library.
Each of those is also something an administrator does on an ordinary Tuesday,
which is why no single one of them is reported here. The finding is the
SEQUENCE: two different persistence mechanisms installed inside one window is
not maintenance, it is somebody making sure they can come back.

WHY THIS IS NOT A SECOND COPY OF privilege_anomaly

That detector's first statement is `if event["log_source"] != "auth": continue`,
so it is structurally blind to everything auditd records — and auditd is where
key installs, cron installs, unit enables and /etc/ld.so.preload live. It owns
exactly one chain, `backdoor_account`: an account created and then added to a
privileged group. That pair is therefore excluded here rather than raised a
second time under a new name — a window whose mechanisms are only `account` and
`privileged_group` is its finding, not a new one.

What this adds over it: the four audit-sourced mechanisms it cannot see, and
the cross-source correlation between those and the auth.log pair.

DELIBERATELY NOT HERE

`password_changed`: setting a password on a brand-new account is the same
action as creating it — the fixture's own useradd/chpasswd/usermod sequence
would otherwise read as three mechanisms instead of privilege_anomaly's one.

The publickey LOGIN: detectors/auth_anomaly.py owns that. A key being
installed and a key being used are different events at different times, and
only the install is a mechanism.
"""

from detectors.bruteforce import band
from detectors.post_exploitation import basename, program_of
from detectors.privilege_anomaly import PRIVILEGED_GROUPS

# An intruder bedding in does these minutes apart, inside one session. Same
# window as privilege_anomaly.CHAIN_WINDOW, which was measured on the same kind
# of sequence — the fixture's useradd-to-usermod gap is 8 seconds, and half an
# hour is generous for a human working through a checklist.
CHAIN_WINDOW = 1800

# Mechanisms privilege_anomaly already correlates into backdoor_account. A
# window holding nothing but these is its alert, not ours.
AUTH_OWNED = {"account", "privileged_group"}

# Graded on how many DIFFERENT mechanisms were installed, not on how many
# events: three ways back is a deliberate foothold, two could still be one task.
# Ordered highest-first and mutually exclusive — `>= 2` tested before `>= 3`
# would make `high` unreachable, which is the bug this project shipped three
# times.
BANDS = [
    (3, "high",
     "treat the host as compromised — rotate credentials, then remove every "
     "mechanism listed before rebooting"),
    (2, "medium",
     "confirm these were installed by the same person, on purpose, in one "
     "sitting"),
]

# The floor for a chain, taken from the lowest band so the two cannot drift.
CHAIN_MIN = BANDS[-1][0]

# Files whose appearance IS the mechanism. Substring match, because the path is
# per-user: /home/sam/.ssh/authorized_keys and /root/.ssh/authorized_keys are
# the same finding.
PATH_MECHANISMS = (
    ("authorized_keys", "ssh_key"),
    ("/root/.ssh", "ssh_key"),
    ("id_rsa", "ssh_key"),
    ("id_ed25519", "ssh_key"),
    ("/etc/crontab", "cron_job"),
    ("/etc/ld.so.preload", "preload"),
)

# Processes that open those files as their JOB.
#
# This matters more here than it looks: sshd opens authorized_keys on every
# single login, so without this list the ssh_key mechanism fires on normal use
# of the machine and the detector is switched off in a day. Same shape and same
# reason as post_exploitation.EXPECTED_SHADOW_READERS.
#
# This list is now a second line of defence rather than the only one. The
# ceiling it was written against — the parser keeping the opened path but not
# the open flags, so a file merely TOUCHED read as a file written — was closed
# on 2026-11-21: audit_sensitive_file events now carry details["wrote"], set
# only when the syscall or nametype says the file actually changed. The
# mechanism check below requires it, so a read installs nothing whoever ran it.
# The list stays because it is cheap and because a write by sshd or ldconfig is
# still routine (host key regeneration, cache rebuilds).
EXPECTED_READERS = {
    "sshd", "sshd-session", "sshd-auth", "ssh", "ssh-agent", "ssh-add",
    "ssh-keygen", "sftp-server", "scp",
    "cron", "crond", "run-parts", "anacron",
    "systemd", "systemd-sysv-generator", "ldconfig",
}

# Executions that install rather than inspect. The subcommand decides: `crontab
# -l` lists, `systemctl status` reports, and neither leaves anything behind.
#
# (programs, argv tokens that mean "install", mechanism). A token set of None
# means the program only ever installs.
INSTALLERS = (
    ({"crontab", "at", "batch"}, None,                   "cron_job"),
    ({"systemctl"},              {"enable", "link"},     "systemd_unit"),
    ({"update-rc.d"},            {"defaults", "enable"}, "systemd_unit"),
    ({"chkconfig"},              {"on"},                 "systemd_unit"),
)

# `crontab -l` is the one common read-only use of a program in that table.
LISTING_TOKENS = {"-l", "--list"}

# useradd/usermod are deliberately absent from INSTALLERS even though auditd
# records them: auth.log reports the same action WITH the group name, so taking
# both would double-count one useradd and still not know which group it was.


def mechanism(event):
    """The persistence mechanism an event installs, or None."""

    details = event["details"]
    event_type = event["event_type"]

    if event_type == "account_created":
        return "account"

    if event_type == "group_membership_added":
        if details.get("group") in PRIVILEGED_GROUPS:
            return "privileged_group"

        return None

    if event_type == "audit_sensitive_file":
        # An install WRITES. Reading ~/.ssh/authorized_keys is what sshd does on
        # every single login, so counting a read as an install made this
        # detector fire on normal use of the machine.
        if not details.get("wrote"):
            return None

        if basename(details.get("comm") or "") in EXPECTED_READERS:
            return None

        path = details.get("path") or ""

        return next((kind for marker, kind in PATH_MECHANISMS
                     if marker in path), None)

    if event_type == "process_executed":
        argv = details.get("argv") or []
        program = program_of(argv, details.get("comm"))
        tokens = set(argv)

        if tokens & LISTING_TOKENS:
            return None

        return next((kind for programs, required, kind in INSTALLERS
                     if program in programs
                     and (tokens & required if required else True)), None)

    return None


def chains(steps, seconds):
    """
    Non-overlapping windows holding enough DIFFERENT mechanisms to be a chain.

    A forward sliding scan, not an anchor on the last event: a chain installed
    in the morning has to be found when the file ends at midnight. That is the
    bug that hid a 286-event attack from bruteforce.within() for a release, and
    it is the same mistake whatever the detector counts.

    A window that qualifies is reported and then skipped past, so one burst
    becomes one alert rather than N alerts over the same evidence. A window that
    does not qualify only advances the start by one, so the steps inside it stay
    available to the next window — which is what lets an auth.log pair that is
    privilege_anomaly's finding still combine with an audit step just after it.

    `steps` must be sorted. (timestamp, event_id, mechanism, actor, source)
    """

    found = []
    start = 0

    while start < len(steps):
        end = start

        while (end + 1 < len(steps)
               and (steps[end + 1][0] - steps[start][0]).total_seconds() <= seconds):
            end += 1

        window = steps[start:end + 1]
        kinds = {step[2] for step in window}

        if len(kinds) >= CHAIN_MIN and not kinds <= AUTH_OWNED:
            found.append(window)
            start = end + 1
        else:
            start += 1

    return found


def detect_persistence(events):

    steps = []

    for event in events:
        kind = mechanism(event)

        if kind is None:
            continue

        steps.append((
            event["timestamp"],
            event["id"],
            kind,
            # Who did it, as well as the log can say. auth.log names the
            # account being changed, auditd names the account running the
            # command, and neither is reliably present.
            event["details"].get("target_user") or event["username"],
            event["log_source"],
        ))

    # Timestamps from two sources, so sort before windowing. Mixed awareness
    # cannot happen inside one run — see the note in parser/envelope.py.
    steps.sort(key=lambda step: step[0])

    alerts = []

    for window in chains(steps, CHAIN_WINDOW):
        kinds = sorted({step[2] for step in window})
        severity, action = band(BANDS, len(kinds))

        alerts.append({
            "severity": severity,
            "alert_type": "persistence_chain",
            # No one log owns this finding, so the sources that contributed are
            # the honest answer to "where did this come from".
            "service": "+".join(sorted({step[4] for step in window})),
            "mechanisms": kinds,
            "accounts": sorted({step[3] for step in window if step[3]}),
            "steps": len(window),
            "timestamp": window[-1][0],
            "event_ids": [step[1] for step in window],
            "recommended_action": action,
        })

    return alerts


if __name__ == "__main__":
    # python3 -m detectors.persistence   (from the repo root)

    from datetime import datetime, timedelta

    from parser.event_schema import create_event

    BASE = datetime(2025, 10, 12, 5, 0)

    def auth(event_type, offset, **details):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="auth",
            event_type=event_type, username="root", host="mail",
            details={"process": "usermod", **details})

    def execution(offset, argv, user="root", comm=None):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="audit",
            event_type="process_executed", username=user,
            details={"argv": argv, "command": " ".join(argv),
                     "comm": comm or argv[0]})

    def touched(offset, path, comm, wrote=True):
        """`wrote=False` is a READ, which installs nothing whoever ran it."""

        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="audit",
            event_type="audit_sensitive_file", username="root",
            details={"path": path, "comm": comm, "wrote": wrote})

    def found(events):
        return [(a["severity"], tuple(a["mechanisms"]), a["service"])
                for a in detect_persistence(events)]

    # --- the chain -------------------------------------------------------
    # a key dropped in and a cron job installed, two minutes apart
    chain = [touched(0, "/root/.ssh/authorized_keys", "tee"),
             execution(120, ["crontab", "/tmp/j"])]
    assert found(chain) == [
        ("medium", ("cron_job", "ssh_key"), "audit")], found(chain)

    # A READ of the same path by the same non-allowlisted program installs
    # nothing. This is the ceiling that used to make the detector fire on
    # normal use: sshd opens authorized_keys on every single login.
    read_only = [touched(0, "/root/.ssh/authorized_keys", "tee", wrote=False),
                 execution(120, ["crontab", "/tmp/j"])]
    assert found(read_only) == [], found(read_only)

    # three different mechanisms is a foothold, not a task
    deep = chain + [execution(200, ["systemctl", "enable", "evil.service"])]
    assert found(deep) == [
        ("high", ("cron_job", "ssh_key", "systemd_unit"), "audit")], found(deep)

    # the cross-source case privilege_anomaly structurally cannot see: its own
    # account pair, plus an audit step it has no visibility into
    crossed = [auth("account_created", 0, target_user="svc-backup"),
               auth("group_membership_added", 8, target_user="svc-backup",
                    group="sudo"),
               touched(300, "/home/svc-backup/.ssh/authorized_keys", "tee")]
    alerts = detect_persistence(crossed)
    assert [a["severity"] for a in alerts] == ["high"], alerts
    assert alerts[0]["service"] == "audit+auth", alerts
    # both names are the point: root installed the key, svc-backup received it
    assert alerts[0]["accounts"] == ["root", "svc-backup"], alerts
    # every step is cited, and the alert cannot predate its own evidence
    assert len(alerts[0]["event_ids"]) == 3, alerts
    assert alerts[0]["timestamp"] == crossed[-1]["timestamp"], alerts

    # a window that is only privilege_anomaly's pair must still be able to
    # combine with a step just outside it
    assert found(crossed) and found(crossed[:2]) == []

    # --- benign: none of these may alert ---------------------------------
    # privilege_anomaly's backdoor_account, which it already reports
    assert found([auth("account_created", 0, target_user="svc-backup"),
                  auth("group_membership_added", 8, target_user="svc-backup",
                       group="sudo")]) == []

    # one mechanism on its own is maintenance
    assert found([execution(0, ["crontab", "/tmp/j"])]) == []
    assert found([touched(0, "/root/.ssh/authorized_keys", "tee")]) == []

    # sshd reading authorized_keys on every login, and cron reading /etc/crontab
    assert found([touched(0, "/root/.ssh/authorized_keys", "/usr/sbin/sshd"),
                  touched(60, "/etc/crontab", "cron"),
                  execution(90, ["crontab", "/tmp/j"])]) == []

    # inspecting is not installing
    assert found([execution(0, ["crontab", "-l"]),
                  execution(10, ["systemctl", "status", "ssh"]),
                  execution(20, ["systemctl", "daemon-reload"])]) == []

    # a non-privileged group is not a mechanism
    assert found([auth("group_membership_added", 0, target_user="sam",
                       group="audio"),
                  execution(10, ["crontab", "/tmp/j"])]) == []

    # two installs a day apart are two days' work, not a chain
    assert found([execution(0, ["crontab", "/tmp/j"]),
                  touched(86_400, "/root/.ssh/authorized_keys", "tee")]) == []

    # the same mechanism twice is one mechanism
    assert found([execution(0, ["crontab", "/tmp/j"]),
                  execution(60, ["at", "now"])]) == []

    print("OK  persistence: 2 mechanisms -> medium, 3 -> high, cross-source "
          "chain found; backdoor_account, sshd's own reads and `crontab -l` "
          "stay silent")
