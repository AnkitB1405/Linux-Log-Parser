"""
Regression check for the detection engine.

Pins the alert set produced by sample_logs/ssh_dataset_v1.txt, which was
verified by hand against the 11 scenarios in that file (11/11 detected,
0 false positives). Any change to a parser, a threshold or a time window
that moves this set is a behaviour change and should be deliberate.

Run from the repo root:  python3 test_detectors.py
"""

import collections
import importlib
import os
from datetime import datetime

from parser.envelope import _parse_bsd, set_reference_time
from parser.ssh_parser import identify_event
from parser.docker_parser import identify_event as identify_docker_event
from parser.web_parser import identify_event as identify_web_event
from parser.auth_parser import identify_event as identify_auth_event
from parser import audit_parser
from parser.event_schema import create_event
import config
from detectors.bruteforce import detect_bruteforce
from detectors.auth_anomaly import detect_auth_anomaly
from detectors.container_anomaly import detect_container_anomaly
from detectors.container_escape import detect_container_escape, assess
from detectors.registry import (run_detectors, rate_limit,
                                ALERT_CEILING, FLOOD_EVIDENCE)

DATASET = "sample_logs/ssh_dataset_v1.txt"
DOCKER_DATASET = "sample_logs/docker_events_v1.jsonl"
WEB_DATASET = "sample_logs/web_access_v1.log"
AUTH_DATASET = "sample_logs/auth_v1.log"
AUDIT_DATASET = "sample_logs/audit_v1.log"

# Captured from a real homelab `docker events` run. Service names and build
# labels are redacted; every event shape, sequence and command is untouched.
EXPECTED_DOCKER_EVENTS = 84

# (severity, container, command) — health-check execs must NOT appear here.
EXPECTED_CONTAINER_ALERTS = [
    ("high", "lp-web", "sh -c cat /etc/passwd"),
    ("medium", "lp-web", "ls /"),
]

# (alert_type, entity, severity) — entity is the source_ip, username or
# service the alert is about, whichever the detector keys on.
EXPECTED_ALERTS = [
    ("behavior_anomaly", "192.0.2.20", "medium"),
    ("behavior_anomaly", "198.51.100.55", "high"),
    ("behavior_anomaly", "203.0.113.40", "medium"),
    ("bruteforce", "198.51.100.10", "medium"),
    ("bruteforce", "198.51.100.11", "medium"),
    ("bruteforce", "203.0.113.40", "medium"),
    ("bruteforce", "203.0.113.90", "medium"),
    ("credential_compromise", "192.0.2.20", "medium"),
    ("root_bruteforce", "203.0.113.40", "high"),
    ("service_instability", "ssh", "high"),
    ("short_session", "engineer", "medium"),
    ("short_session", "user01", "medium"),
    ("short_session", "user02", "medium"),
    ("short_session", "user03", "medium"),
    ("slow_bruteforce", "192.0.2.20", "medium"),
    ("unauthorized_auth_method", "192.0.2.25", "high"),
    ("unauthorized_auth_method", "192.0.2.91", "high"),
    ("container_exec", "lp-web", "high"),
    ("container_exec", "lp-web", "medium"),
    ("web_scanning", "172.17.0.1", "high"),
    ("web_credential_compromise", "203.0.113.77", "high"),
    ("web_server_errors", "198.51.100.9", "medium"),
    ("credential_spray", "203.0.113.40", "high"),
    ("slow_bruteforce", "203.0.113.40", "high"),
    ("backdoor_account", "svc-backup", "high"),
    ("sensitive_command", "svc-backup", "high"),
    ("privilege_recon", "intern", "medium"),
    ("webshell_command", "www-data", "high"),
    ("webshell_command", "www-data", "high"),
    ("webshell_command", "www-data", "high"),
    ("webshell_command", "www-data", "high"),
    ("unexpected_shadow_read", "www-data", "high"),
]

EXPECTED_EVENT_TYPES = {
    "service_started": 7,
    "invalid_user": 3,
    "failed_login": 26,
    "multiple_auth_failures": 4,
    "successful_login": 7,
    "session_opened": 7,
    "connection_closed": 4,
    "service_stopped": 6,
    "container_created": 7,
    "container_started": 10,
    "container_stopped": 5,
    "container_restarted": 3,
    "container_killed": 5,
    "container_died": 10,
    "container_destroyed": 7,
    "container_attached": 5,
    "container_exec_created": 4,
    "container_exec_started": 4,
    "container_exec_died": 4,
    "network_connected": 10,
    "network_disconnected": 10,
    "http_request": 6,
    "http_not_found": 12,
    "http_auth_failure": 2,
    "http_client_error": 1,
    "http_server_error": 3,
    "http_error_log": 2,
    "cron_session_opened": 1,
    "cron_session_closed": 1,
    "sudo_command": 2,
    "sudo_auth_failure": 2,
    "sudo_pam_failure": 2,
    "sudo_denied": 1,
    "su_attempt": 1,
    "privilege_session_opened": 3,
    "privilege_session_closed": 3,
    "service_auth_failure": 12,
    "polkit_denied": 1,
    "account_created": 1,
    "account_deleted": 1,
    "password_changed": 1,
    "group_created": 1,
    "group_deleted": 1,
    "group_membership_added": 1,
    "group_membership_removed": 1,
    "group_shadow_synced": 1,
    "process_executed": 8,
    "audit_sensitive_file": 1,
}


def build_events():
    """Both sources merged, mirroring what main.py actually runs."""

    events, errors = [], []

    # Anchor year-less timestamps to the fixture's mtime, exactly as main.py
    # does — a test that reads the input differently from the pipeline stops
    # testing the pipeline.
    set_reference_time(datetime.fromtimestamp(os.path.getmtime(DATASET)))

    for path, parse in ((DATASET, identify_event),
                        (DOCKER_DATASET, identify_docker_event),
                        (WEB_DATASET, identify_web_event),
                        (AUTH_DATASET, identify_auth_event)):
        with open(path) as file:
            for line in file:
                try:
                    event = parse(line)
                    if event:
                        events.append(event)
                except Exception as e:
                    errors.append((line.strip(), str(e)))

    # auditd events span several lines; assemble them before parsing.
    with open(AUDIT_DATASET) as file:
        for _indices, group in audit_parser.group_records(file.readlines()):
            try:
                event = audit_parser.identify_event(group)
                if event:
                    events.append(event)
            except Exception as e:
                errors.append((group.splitlines()[0][:80], str(e)))

    return events, errors


def entity(alert):
    return (alert.get("source_ip") or alert.get("username")
            or alert.get("container") or alert.get("service"))


def check_escaped_quotes():
    """
    Attack payloads carry quotes; ordinary browsing does not.

    Apache escapes a quote inside the request field as \\". A naive
    `"[^"]*"` stops at the first one, which silently drops the request.
    Measured against 100,445 real lines from the AIT Log Data Set
    (Landauer et al., 2022): the naive form dropped 100 lines and every one
    was an attack — XSS and command injection. The parser was discarding
    exactly the traffic it exists to see.

    Line shape below is taken from that dataset.
    """

    # The request field as Apache writes it: the payload's own quotes escaped.
    request = r"""GET /forumdisplay.php?f=2&comma=\".system('id').\" HTTP/1.1"""
    agent = "Mozilla/5.00 (Nikto/2.1.5)"

    line = (f'192.168.10.81 - - [04/Mar/2020:18:02:09 +0000] '
            f'"{request}" 200 4512 "-" "{agent}"')

    event = identify_web_event(line)

    assert event is not None, "escaped quote in the request dropped the line"
    assert "system(" in event["details"]["path"], event["details"]
    assert event["details"]["scanner_agent"] == "nikto", event["details"]

    print("OK  escaped quotes in request fields parse (AIT regression)")


def check_timestamps():
    """
    Year-less BSD timestamps must resolve to a real year, and a December ->
    January span must not go backwards. Before the fix every event landed in
    1900 and that span produced a delta of about minus 365 days, which
    silently stopped every time-window detector from firing.
    """

    original = datetime.now()

    try:
        set_reference_time(datetime(2027, 1, 3, 9, 0))
        december = _parse_bsd("Dec 31 23:58:00")
        january = _parse_bsd("Jan  1 00:02:00")

        assert december.year == 2026, december
        assert january.year == 2027, january
        assert (january - december).total_seconds() == 240, "Dec->Jan went backwards"
    finally:
        set_reference_time(original)

    print("OK  year-less timestamps resolve, Dec->Jan span stays positive")


def check_escape_assessment():
    """
    The escape assessment, against the two HostConfig shapes captured from the
    homelab plus the real bind layouts of its running containers.

    These are configs, not events — the collector is what will attach them, so
    until it exists this pins the judgement rather than the pipeline.
    """

    captured_privileged = {
        "Privileged": True, "PidMode": "host", "NetworkMode": "bridge",
        "IpcMode": "private", "SecurityOpt": ["label=disable"], "CapAdd": None,
        "Binds": ["/var/run/docker.sock:/var/run/docker.sock", "/:/host:ro"],
    }
    captured_safe = {
        "Privileged": False, "PidMode": "", "NetworkMode": "bridge",
        "IpcMode": "private", "SecurityOpt": None, "CapAdd": None, "Binds": None,
    }

    assert assess(captured_privileged) == {
        "privileged", "pid_host", "docker_socket", "security_disabled"}
    assert assess(captured_safe) == set()

    # Real homelab bind layouts: ordinary data volumes must stay silent, or
    # the detector alerts on six of ten containers and gets switched off.
    quiet = [
        ["/docker/n8n:/home/node/.n8n"],
        ["/nas/photos:/usr/src/app/upload", "/etc/localtime:/etc/localtime:ro"],
        ["immich_model-cache:/cache"],
        ["/docker/openwebui:/app/backend/data"],
    ]
    for binds in quiet:
        assert assess({"Binds": binds}) == set(), binds

    # ...but the genuinely dangerous ones must not be
    assert assess({"Binds": ["/etc:/host-etc"]}) == {"sensitive_mount:/etc"}
    assert assess({"Binds": ["/:/host"]}) == {"sensitive_mount:/"}
    assert assess({"Binds": ["/etc:/host-etc:ro"]}) == set(), "ro mount should not raise"
    assert assess({"CapAdd": ["SYS_ADMIN"]}) == {"cap_sys_admin"}

    print("OK  escape assessment: 4 findings on the captured privileged config, "
          "0 on every real data-volume layout")


def check_docker():
    """The Docker path: JSON in, normalized events out, probes suppressed."""

    with open(DOCKER_DATASET) as file:
        events = [e for e in (identify_docker_event(l) for l in file) if e]

    assert len(events) == EXPECTED_DOCKER_EVENTS, (
        f"docker event count changed: {len(events)}")

    for event in events:
        assert event["log_source"] == "docker", event
        # Docker events carry no user or address; inventing either would be
        # worse than leaving them empty.
        assert event["username"] is None and event["source_ip"] is None, event
        # real epoch timestamps, unlike the BSD syslog path
        assert event["timestamp"].year > 2000, event

    # the attribute allowlist must hold: no compose/OCI build metadata leaks
    for event in events:
        leaked = [k for k in event["details"] if k.startswith(("com.docker", "org.opencontainers"))]
        assert not leaked, f"build metadata leaked into details: {leaked}"

    alerts = detect_container_anomaly(events)
    got = sorted((a["severity"], a["container"], a["command"]) for a in alerts)
    assert got == sorted(EXPECTED_CONTAINER_ALERTS), (
        f"container alert set changed\n  got: {got}")

    # Un-enriched events must produce NO escape alerts. `docker events`
    # carries none of these fields, and silence is the correct answer to
    # missing evidence — not an assumption that the container was safe.
    assert detect_container_escape(events) == [], (
        "escape detector fired without HostConfig enrichment")

    check_escape_assessment()

    # the probes must be seen and rejected, not simply absent
    execs = [e for e in events if e["event_type"] == "container_exec_created"]
    assert len(execs) > len(alerts), "no health-check exec in the fixture to suppress"
    print(f"OK  {len(events)} docker events, {len(alerts)} container alerts, "
          f"{len(execs) - len(alerts)} health-check execs suppressed")


def check_rate_limit():
    """
    Suppression must cut rows without destroying evidence.

    Both halves have cost real measurements. A per-type cap dropped the last
    20 of AIT's 70 distinct webshell commands and step recall fell 0.600 ->
    0.527; it dropped 1,752 of org-y's 1,802 distinct behaviour anomalies,
    every one a labelled attack, and step recall fell 0.300 -> 0.200. The cap
    is gone. Collapsing identical findings is what stops a real flood.
    """

    def alert(kind, ip, ids, severity="medium"):
        return {"severity": severity, "alert_type": kind, "source_ip": ip,
                "timestamp": datetime(2026, 8, 19, 10, 0), "event_ids": ids}

    def spread(kind, count, base, severity="medium"):
        return [alert(kind, f"10.{i // 65536}.{i // 256 % 256}.{i % 256}",
                      [base + i], severity) for i in range(count)]

    # nothing repeated, nothing near the ceiling: untouched
    small = spread("x", 10, 0)
    assert rate_limit(small) == small, "a group with no duplicates was altered"

    # the same finding 5,000 times is a flood -> one row plus a summary whose
    # evidence still reaches the 4,999 rows it replaced
    flood = [alert("short_session", "10.0.0.1", [i]) for i in range(5_000)]
    out = rate_limit(flood)
    kinds = collections.Counter(a["alert_type"] for a in out)
    assert kinds["short_session"] == 1, kinds
    assert kinds["alert_flood"] == 1, kinds
    summary = next(a for a in out if a["alert_type"] == "alert_flood")
    assert summary["suppressed"] == 4_999, summary
    assert 0 < len(summary["event_ids"]) <= FLOOD_EVIDENCE, summary

    # 70 DIFFERENT findings are not a flood of one thing. This was AIT's
    # webshell commands, and a cap of 50 deleted four attack steps' evidence.
    distinct = spread("webshell_command", 70, 1_000)
    assert len(rate_limit(distinct)) == 70, "distinct findings were suppressed"

    # neither are 1,802 of them beside 3,274 others. This was org-y.
    busy = spread("behavior_anomaly", 1_802, 5_000) + spread("other", 3_274, 20_000)
    out = rate_limit(busy)
    assert len(out) == 5_076, len(out)
    assert not any(a["alert_type"] == "alert_flood" for a in out), (
        "distinct findings on a large corpus were treated as a flood")

    # past the ceiling, output is bounded, highs are kept over monitors, and
    # the overflow still carries evidence
    runaway = (spread("runaway", 12_000, 100_000, "monitor")
               + spread("real", 5, 90_000, "high"))
    out = rate_limit(runaway)
    assert len(out) == ALERT_CEILING + 1, len(out)
    assert sum(1 for a in out if a["severity"] == "high") == 5, (
        "the ceiling dropped a high and kept monitors")
    overflow = next(a for a in out if a["alert_type"] == "alert_flood")
    assert overflow["service"] == "all detectors", overflow
    assert overflow["event_ids"], "the ceiling discarded evidence silently"

    print(f"OK  rate limit: 5,000 identical -> 1 row + evidence, 5,076 "
          f"distinct -> all kept, 12,005 -> {ALERT_CEILING} + overflow")


def check_site_policy():
    """
    Site policy applies to this site's logs and to nothing else.

    `unauthorized_auth_method` was the only false positive this engine
    produced, and it produced one on every corpus it was not written for — 1
    on AIT v2.1, 1 on org-x, 3 on org-y, 0 of them real — because
    SANCTIONED_AUTH_METHODS stated a local choice as a universal fact.

    The switch has to reach a detector that has ALREADY imported config, which
    is why these are read at call time. Note this cannot be checked by running
    config.py as a script: that creates a second module instance and the
    detectors keep reading the first.
    """

    login = create_event(
        timestamp=datetime(2026, 8, 19, 10, 0), log_source="ssh",
        event_type="successful_login", username="shadow", source_ip="10.0.0.5",
        details={"auth_method": "publickey"})

    # the allowlist gates a root login that SUCCEEDED, which is the thing
    # that is routine from a tailnet peer and alarming from anywhere else
    root = [create_event(
        timestamp=datetime(2026, 8, 19, 10, 0), log_source="ssh",
        event_type="successful_login", username="root",
        source_ip="100.112.185.127")]

    assert config.SANCTIONED_AUTH_METHODS == {"password"}, (
        "the homelab runs password auth only; that is the whole basis of the alert")
    assert len(detect_auth_anomaly([login])) == 1, "publickey stopped raising locally"

    # a tailnet peer logging in as root is expected here, so it is suppressed
    local_root = [a for a in detect_bruteforce(root)
                  if a["alert_type"] == "unknown_root_login"]
    assert local_root == [], f"allowlisted root IP raised anyway: {local_root}"

    config.foreign_logs()
    try:
        assert detect_auth_anomaly([login]) == [], (
            "foreign_logs() did not reach the detector — a value was bound at "
            "import instead of read at call time")
        # the other two go the opposite way: with no basis to trust an address,
        # nothing is suppressed
        assert [a for a in detect_bruteforce(root)
                if a["alert_type"] == "unknown_root_login"], (
            "a foreign log still trusted this site's root allowlist")
        assert config.EXPECTED_PRIVILEGE == {}
    finally:
        importlib.reload(config)

    assert config.SANCTIONED_AUTH_METHODS == {"password"}, "reload did not restore policy"
    print("OK  site policy: publickey raises here, is silent on a foreign log, "
          "and the root allowlist stops being trusted")


def main():
    events, errors = build_events()

    assert not errors, f"parser errors on a known-good dataset: {errors}"

    # --- event shape: every parser routes through create_event ---
    required = {
        "id", "timestamp", "log_source", "host",
        "event_type", "severity", "username", "source_ip", "details",
    }
    for event in events:
        missing = required - set(event)
        assert not missing, f"{event['event_type']} missing {missing}"
        assert event["log_source"] in ("ssh", "docker", "web", "auth", "audit"), event

    ids = [e["id"] for e in events]
    assert len(set(ids)) == len(ids), "event ids are not unique"

    counts = {}
    for event in events:
        counts[event["event_type"]] = counts.get(event["event_type"], 0) + 1
    assert counts == EXPECTED_EVENT_TYPES, f"event mix changed: {counts}"

    # --- detections ---
    alerts = run_detectors(events)
    got = sorted((a["alert_type"], entity(a), a["severity"]) for a in alerts)
    assert got == sorted(EXPECTED_ALERTS), (
        "alert set changed\n"
        f"  unexpected: {sorted(set(got) - set(EXPECTED_ALERTS))}\n"
        f"  missing:    {sorted(set(EXPECTED_ALERTS) - set(got))}"
    )

    # --- every alert is anchored in time and in evidence ---
    by_id = {e["id"]: e for e in events}
    for alert in alerts:
        assert alert.get("timestamp") is not None, f"no timestamp: {alert}"
        assert alert.get("event_ids"), f"no event_ids: {alert}"

        sources = [by_id[i] for i in alert["event_ids"]]
        assert all(i in by_id for i in alert["event_ids"]), f"dangling id: {alert}"
        # an alert must not claim to have fired before its own evidence
        assert alert["timestamp"] >= max(e["timestamp"] for e in sources), (
            f"alert predates its evidence: {alert}"
        )

    print(f"OK  {len(events)} events, {len(alerts)} alerts, {len(errors)} errors")
    print(f"OK  event shape normalized via create_event()")
    print(f"OK  all {len(alerts)} alerts carry timestamp + event_ids")

    check_escaped_quotes()
    check_timestamps()
    check_docker()
    check_rate_limit()
    check_site_policy()


if __name__ == "__main__":
    main()
