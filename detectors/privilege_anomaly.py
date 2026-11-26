"""
Attacks that show up in auth.log rather than in a login log.

SSH tells you who got in. auth.log tells you what happened next — and the
"next" is where an intrusion becomes persistent. Six findings:

  credential_spray        many accounts tried from one source
  backdoor_account        an account created and then privileged
  privileged_group_change an existing account gaining root-equivalent rights
  privilege_recon         somebody probing what sudo will let them do
  sensitive_command       sudo used to read the credential store
  su_credential_compromise  su guessed wrong repeatedly, then guessed right

Nothing here looks at a single line in isolation except `sensitive_command`.
The rest are patterns across events, because a single `sudo` or a single failed
password is a Tuesday.
"""

from detectors.bruteforce import band as severity_band

SPRAY_WINDOW = 300
RECON_WINDOW = 600
CHAIN_WINDOW = 1800

# `su` spells its failure as a PAM auth failure and its success as a PAM
# session, so the two halves of this correlation arrive as different event
# types from different patterns — joined on the account being switched TO.
SU_SERVICES = {"su", "su-l"}

# Same window as credential_compromise uses for logins. The shape being
# correlated is identical, and a second number here would be a second thing to
# tune for no stated reason.
SU_WINDOW = 600

# su and sudo both give a caller three tries before PAM gives up on the
# invocation. So three failures then a success means the actor exhausted one
# whole `su` and came back for another — not somebody fat-fingering a password
# once. Five is two full rounds.
#
# Ordered highest-first and mutually exclusive, like every band table here:
# `>= 3` tested before `>= 5` is the bug that made `high` unreachable in three
# separate detectors.
SU_BANDS = [
    (5, "high",
     "treat the target account as compromised — the password was guessed, not "
     "known"),
    (3, "medium",
     "confirm the account owner was the one retrying"),
]

# Membership in any of these is root, or one command away from it. `docker` is
# included deliberately: anyone who can talk to the Docker socket can start a
# privileged container and mount the host filesystem.
PRIVILEGED_GROUPS = {
    "sudo", "wheel", "admin", "adm", "root", "docker",
    "lxd", "disk", "shadow", "sudoers",
}

# Reading any of these is reading credentials, not administering a machine.
SENSITIVE_PATHS = (
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/passwd",
    "authorized_keys", "id_rsa", "id_ed25519", "/root/.ssh",
    "/etc/ssh/ssh_host", ".aws/credentials", ".kube/config",
)

# One account guessed many times is brute force; many accounts guessed once
# each is spraying. The discriminator is distinct usernames, not volume —
# which is why this cannot simply be bruteforce.py's job: that one keys on
# source IP and counts attempts.
SPRAY_MIN_USERS = 8

RECON_BANDS = [
    (5, "high", "block the account and check what it was probing for"),
    (3, "medium", "confirm who was testing their privileges"),
]


def detect_privilege_anomaly(events):

    failures = {}       # ip -> [(timestamp, event_id, username), ...]
    recon = {}          # username -> [(timestamp, event_id), ...]
    created = {}        # account -> (timestamp, event_id)
    privileged = []     # (timestamp, event_id, account, group)
    su_failures = {}    # target account -> [(timestamp, event_id), ...]
    su_successes = []   # (timestamp, event_id, target account, actor)
    alerts = []

    for event in events:

        if event["log_source"] != LOG_SOURCE:
            continue

        entry = (event["timestamp"], event["id"])
        details = event["details"]
        event_type = event["event_type"]

        if event_type in ("service_auth_failure", "service_user_unknown"):
            ip = event["source_ip"]
            if ip:
                failures.setdefault(ip, []).append(entry + (event["username"],))

            # A local `su` has no rhost, so it never reaches the spray rule
            # above — the two collections do not compete for the same events.
            # auth_parser promotes PAM's `user=` to username, which for su is
            # the account being switched TO; that is what the success below
            # names too, so it is the join key.
            if details.get("pam_service") in SU_SERVICES and event["username"]:
                su_failures.setdefault(event["username"], []).append(entry)

        elif event_type == "privilege_session_opened":
            if details.get("pam_service") in SU_SERVICES:
                su_successes.append(entry + (details.get("target_user"),
                                             event["username"] or None))

        elif event_type in ("sudo_denied", "sudo_auth_failure"):
            if event["username"]:
                recon.setdefault(event["username"], []).append(entry)

        elif event_type == "account_created":
            created.setdefault(details.get("target_user"), entry)

        elif event_type == "group_membership_added":
            if details.get("group") in PRIVILEGED_GROUPS:
                privileged.append(entry + (details.get("target_user"),
                                           details.get("group")))

        elif event_type == "sudo_command":
            command = details.get("command") or ""
            hit = next((p for p in SENSITIVE_PATHS if p in command), None)

            if hit:
                alerts.append({
                    "severity": "high",
                    "alert_type": "sensitive_command",
                    "service": LOG_SOURCE,
                    "username": event["username"],
                    "target": details.get("target_user"),
                    "path": hit,
                    "command": command,
                    "timestamp": event["timestamp"],
                    "event_ids": [event["id"]],
                    "recommended_action":
                    "confirm this read was authorised; treat the credentials as exposed",
                })

    # --- spraying: many accounts, one source --------------------------------

    for ip, entries in failures.items():
        entries.sort()
        window = densest(entries, SPRAY_WINDOW)
        users = {u for _, _, u in window if u}

        if len(users) >= SPRAY_MIN_USERS:
            alerts.append({
                "severity": "high",
                "alert_type": "credential_spray",
                "service": LOG_SOURCE,
                "source_ip": ip,
                "accounts_tried": len(users),
                "attempts": len(window),
                "timestamp": window[-1][0],
                "event_ids": [e[1] for e in window],
                "recommended_action":
                "block_ip — one source guessing many accounts is enumeration, "
                "not a user mistyping",
            })

    # --- the persistence chain ----------------------------------------------
    # An account created and then handed root is the quietest way to keep
    # access. Reported instead of privileged_group_change for that account,
    # not alongside it — one fact, one alert.

    chained = set()

    for timestamp, event_id, account, group in privileged:

        birth = created.get(account)

        if birth and 0 <= (timestamp - birth[0]).total_seconds() <= CHAIN_WINDOW:
            chained.add(account)
            alerts.append({
                "severity": "high",
                "alert_type": "backdoor_account",
                "service": LOG_SOURCE,
                "username": account,
                "group": group,
                "seconds_after_creation": int((timestamp - birth[0]).total_seconds()),
                "timestamp": timestamp,
                "event_ids": [birth[1], event_id],
                "recommended_action":
                "disable the account and audit what it did before removing it",
            })

    for timestamp, event_id, account, group in privileged:

        if account in chained:
            continue

        alerts.append({
            "severity": "high",
            "alert_type": "privileged_group_change",
            "service": LOG_SOURCE,
            "username": account,
            "group": group,
            "timestamp": timestamp,
            "event_ids": [event_id],
            "recommended_action":
            f"confirm this account was meant to be in '{group}'",
        })

    # --- privilege probing ---------------------------------------------------

    for username, entries in recon.items():
        entries.sort()
        window = densest(entries, RECON_WINDOW)
        severity, action = band(RECON_BANDS, len(window))

        if severity:
            alerts.append({
                "severity": severity,
                "alert_type": "privilege_recon",
                "service": LOG_SOURCE,
                "username": username,
                "attempts": len(window),
                "timestamp": window[-1][0],
                "event_ids": [e[1] for e in window],
                "recommended_action": action,
            })

    # --- su guessed wrong, then guessed right --------------------------------
    # Same shape as credential_compromise, which does this for logins: the
    # failures alone are somebody mistyping, and the success alone is somebody
    # working. The pair is a password that was guessed rather than known, and
    # until now it was invisible — su failures only ever fed the spray rule,
    # which drops them for having no rhost.
    #
    # Anchored on each success rather than on a densest window, and that is not
    # the tail-anchoring bug from bruteforce.within(): the success IS the
    # finding, and EVERY success in the file is examined, so a compromise in the
    # morning is found when the log ends at midnight. The window only bounds how
    # far back its own failures may be.

    for timestamp, event_id, account, actor in su_successes:

        # `0 <=` matters: su_failures holds the whole file by the time this
        # runs, so without a lower bound a failure AFTER the success would be
        # counted as evidence for it.
        recent = [
            e for e in su_failures.get(account, [])
            if 0 <= (timestamp - e[0]).total_seconds() <= SU_WINDOW
        ]

        severity, action = severity_band(SU_BANDS, len(recent))

        if severity is None:
            continue

        alerts.append({
            "severity": severity,
            "alert_type": "su_credential_compromise",
            "service": LOG_SOURCE,
            "username": account,
            "switched_by": actor,
            "failed_attempts": len(recent),
            "timestamp": timestamp,
            # the success is the moment of compromise, so it anchors the alert
            # and belongs in its own evidence
            "event_ids": [e[1] for e in recent] + [event_id],
            "recommended_action": action,
        })

    return alerts


LOG_SOURCE = "auth"


def densest(entries, seconds):
    """
    The densest run inside any `seconds` window, anywhere in the list.

    Same two-pointer scan as bruteforce.within() — anchoring on the last entry
    would only ever examine the tail of the log, which is how a 286-event
    attack went undetected against the AIT dataset.
    """

    best = []
    start = 0

    for end in range(len(entries)):
        while (entries[end][0] - entries[start][0]).total_seconds() > seconds:
            start += 1

        if end - start + 1 > len(best):
            best = entries[start:end + 1]

    return best


def band(bands, count):
    for threshold, severity, action in bands:
        if count >= threshold:
            return severity, action

    return None, None


if __name__ == "__main__":
    # python3 -m detectors.privilege_anomaly   (from the repo root)
    #
    # Covers the su correlation only; the other five findings are pinned by
    # test_detectors.py against the fixture.

    from datetime import datetime, timedelta

    from parser.event_schema import create_event

    BASE = datetime(2025, 10, 12, 4, 20)

    def su_failure(target, offset, actor="intern", service="su"):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="auth",
            event_type="service_auth_failure", username=target,
            source_ip=None,
            details={"pam_service": service, "ruser": actor,
                     "process": "su"})

    def su_success(target, offset, actor="intern", service="su"):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="auth",
            event_type="privilege_session_opened", username=actor,
            details={"pam_service": service, "target_user": target,
                     "process": "su"})

    def found(events):
        return sorted(
            (a["username"], a["severity"], a["failed_attempts"])
            for a in detect_privilege_anomaly(events)
            if a["alert_type"] == "su_credential_compromise")

    # three failures then a success: one whole `su` exhausted, then a hit
    guessed = [su_failure("root", i * 10) for i in range(3)] + [
        su_success("root", 40)]
    assert found(guessed) == [("root", "medium", 3)], found(guessed)

    # five is two full rounds — high, and the band must be reachable
    harder = [su_failure("root", i * 10) for i in range(6)] + [
        su_success("root", 70)]
    assert found(harder) == [("root", "high", 6)], found(harder)

    # the success itself is evidence, or the alert cites only the failures
    alert = next(a for a in detect_privilege_anomaly(guessed)
                 if a["alert_type"] == "su_credential_compromise")
    assert alert["event_ids"][-1] == guessed[-1]["id"], alert
    assert alert["timestamp"] == guessed[-1]["timestamp"], alert
    assert alert["switched_by"] == "intern", alert

    # --- benign: none of these may alert --------------------------------
    # failures with no success is somebody who gave up
    assert found([su_failure("root", i * 10) for i in range(6)]) == []

    # a clean su is a sysadmin
    assert found([su_success("analyst", 0)]) == []

    # two failures then a success is a mistyped password
    assert found([su_failure("root", 0), su_failure("root", 10),
                  su_success("root", 20)]) == []

    # failures against a DIFFERENT account must not be borrowed as evidence
    other = [su_failure("root", i * 10) for i in range(4)] + [
        su_success("analyst", 50)]
    assert found(other) == [], found(other)

    # failures that land AFTER the success are not evidence for it
    later = [su_success("root", 0)] + [su_failure("root", 60 + i * 10)
                                       for i in range(4)]
    assert found(later) == [], found(later)

    # ...nor are failures older than the window
    stale = [su_failure("root", -SU_WINDOW - 60 + i) for i in range(4)] + [
        su_success("root", 0)]
    assert found(stale) == [], found(stale)

    # sudo goes through sudo_auth_failure and must not be swept in here
    sudo = [create_event(
        timestamp=BASE + timedelta(seconds=i * 10), log_source="auth",
        event_type="service_auth_failure", username="intern",
        details={"pam_service": "sudo", "process": "sudo"})
        for i in range(4)] + [su_success("root", 50, service="sudo")]
    assert found(sudo) == [], found(sudo)

    print("OK  privilege_anomaly: su failures followed by a success raise "
          "medium at 3 / high at 5; mistypes, give-ups and sudo stay silent")
