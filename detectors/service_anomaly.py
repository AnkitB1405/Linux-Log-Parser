"""
A service that will not stay up.

Keyed on the SERVICE, not on the log the events arrived in. `log_source` was
the key, which is one bucket per FILE: every container on the host shares the
single key `docker`, so three different containers each restarting once read as
one service restarting three times, while the one container actually flapping
was averaged into the same number. Nothing in the engine could tell those two
situations apart, and neither can an analyst reading "docker is unstable".

Why that bug was invisible until now: docker's lifecycle events were not read
here at all, so the only key ever used was `ssh` and the collapse never had
anything to collapse. Bringing the container stream in is what makes the key
matter, and the captured homelab fixture is the demonstration — seven
containers, six started once apiece by `compose up`, and `lp-web` killed and
restarted five times in eight seconds. Per service that is one alert naming
lp-web and silence on the other six.
"""

from detectors.bruteforce import band, within

WINDOW_SECONDS = 300

BANDS = [
    (5, "high", "investigate service immediately"),
    (3, "medium", "monitor service"),
]

# Where a source reports failure ITSELF, that beats inferring instability from
# start/stop density — and the density bands must then not run at all, because
# they are close to noise on this path.
#
# Measured 2026-11-21 on real org-y syslog, on a host where nothing was
# flapping: the density bands raised 9 alerts, 4 of them `high`, and named NONE
# of the 3 units that had actually failed. Two of the false ones were
# `user@0.service` and its runtime directory, which systemd starts and stops on
# every root login — six root logins in five minutes read as instability. That
# is false by construction, not by threshold, so no retuning fixes it.
#
# systemd states the thing directly: a unit that failed logs `Failed with
# result`, and one being restarted logs `restart counter is at N`. Those replace
# a tuned guess with a number the OS computed.
SELF_REPORTING = {"syslog"}

DECLARED_FAILURE = "service_failed"
RESTART_COUNTED = "service_restart_scheduled"

# One scheduled restart is systemd doing its job. Two means it did not help.
RESTART_MIN = 2

# Up/down transitions, per source.
#
# Docker spells one restart four ways: `kill` and `stop` are the API call that
# asked for it, `die` is the main process actually exiting, and `restart` wraps
# a die and a start. Counting all of them multiplies one restart by four, so
# only the authoritative pair is counted here — the same treatment auth_parser
# gives usermod's duplicate /etc/gshadow write and sudo's duplicate PAM line.
LIFECYCLE = {
    "service_started",      # systemd, via ssh_parser
    "service_stopped",
    "container_started",    # docker
    "container_died",
}


def identity(event):
    """
    What counts as one service, per source. No log carries a field called
    "service", and each names the thing differently:

      docker  the container NAME. Compose destroys and recreates containers, so
              the id changes on every `up` and an id-keyed bucket would split
              one service's history across every restart — the same reason
              config.EXPECTED_PRIVILEGE is keyed on name.
      ssh     the systemd unit. `Started ssh.service` is the only unit
              ssh_parser matches, so the source name IS the unit here; a second
              unit would first need its name captured into details.

    The host is deliberately not part of the key. One install only ever reads
    its own machine's log, so every event in a run came from the same host and
    adding it would only lengthen the key.
    """

    return event["details"].get("name") or event["log_source"]


def detect_service_anomaly(events):

    # (log_source, service) -> [(timestamp, event_id), ...]. The source is in
    # the key so a container named `ssh` cannot merge with sshd's own events.
    service_events = {}
    declared = {}          # key -> [(timestamp, event_id), ...] failures
    restarts = {}          # key -> (highest counter, timestamp, event_id)
    alerts = []

    for event in events:

        key = (event["log_source"], identity(event))
        kind = event["event_type"]
        stamp = (event["timestamp"], event["id"])

        if kind == DECLARED_FAILURE:
            declared.setdefault(key, []).append(stamp)

        elif kind == RESTART_COUNTED:
            count = event["details"].get("restart_count") or 0
            if count >= (restarts.get(key) or (0,))[0]:
                restarts[key] = (count, *stamp)

        elif kind in LIFECYCLE:
            service_events.setdefault(key, []).append(stamp)

    for key in set(service_events) | set(declared) | set(restarts):

        log_source, service = key
        failures = sorted(declared.get(key) or [])
        counted = restarts.get(key)

        count_alone = (counted or (0,))[0]

        # A declared failure is a finding on its own. A restart COUNTER is not:
        # `restart counter is at 1` is systemd restarting something once, which
        # is it working as intended — snapd does it routinely. Only a counter
        # that kept climbing says the restart did not help.
        if failures or count_alone >= RESTART_MIN:
            # The OS said so. Two or more scheduled restarts, or a failure that
            # recurred, is a service that is not coming back on its own.
            count = (counted or (0,))[0]
            repeated = len(failures) > 1 or count >= RESTART_MIN
            evidence = failures or [(counted[1], counted[2])]

            alerts.append({
                "severity": "high" if repeated else "medium",
                "alert_type": "service_failure",
                "service": service,
                "source": log_source,
                "failures": len(failures),
                "restart_count": count,
                "timestamp": max(e[0] for e in evidence),
                "event_ids": [e[1] for e in evidence],
                "recommended_action": ("service is failing to stay up — check "
                                       "its logs and exit status")
                if repeated else "service failed once — confirm it recovered",
            })
            continue

        if log_source in SELF_REPORTING:
            # This source would have told us. Silence means it stayed up, and
            # counting its start/stop density here is what produced the nine
            # false positives described above.
            continue

        entries = sorted(service_events.get(key) or [])
        # Densest window anywhere, not just the last one — see the note in
        # detectors/bruteforce.py:within(). A restart storm in the morning is
        # invisible to a window anchored on the evening's last event.
        recent = within(entries, WINDOW_SECONDS)
        severity, action = band(BANDS, len(recent))

        if not severity:
            continue

        alerts.append({
            "severity": severity,
            "alert_type": "service_instability",
            "service": service,
            "source": log_source,
            "events": len(recent),
            "timestamp": recent[-1][0],
            "event_ids": [e[1] for e in recent],
            "recommended_action": action,
        })

    return alerts


if __name__ == "__main__":
    # python3 -m detectors.service_anomaly   (from the repo root)

    from datetime import datetime, timedelta

    from parser.event_schema import create_event

    BASE = datetime(2026, 11, 20, 2, 0)

    def container(name, event_type, offset):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="docker",
            event_type=event_type, details={"name": name,
                                            "container_id": "deadbeef"})

    def unit(event_type, offset):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="ssh",
            event_type=event_type, host="Sentinel", details={})

    def found(events):
        return sorted((a["service"], a["severity"], a.get("events"))
                      for a in detect_service_anomaly(events))

    # --- the bug: one restart each across three containers ---------------
    # Six events, one bucket under the old key, and `docker` would have been
    # called unstable. Per container it is one up/down apiece: silence.
    calm = [container(name, kind, i * 10)
            for i, name in enumerate(("lp-a", "lp-b", "lp-c"))
            for kind in ("container_died", "container_started")]
    assert found(calm) == [], found(calm)

    # ...and the one container that really is flapping is still caught, with
    # its own name on the alert rather than the daemon's.
    flapping = calm + [container("lp-web", kind, 60 + i * 3)
                       for i in range(5)
                       for kind in ("container_died", "container_started")]
    assert found(flapping) == [("lp-web", "high", 10)], found(flapping)

    # the quiet containers must not be dragged in by the noisy one
    ids = {e["id"] for e in calm}
    evidence = set(detect_service_anomaly(flapping)[0]["event_ids"])
    assert not evidence & ids, "a calm container's events became lp-web's"

    # --- systemd side keeps working, and keeps its entity name -----------
    restarts = [unit(kind, i * 20) for i in range(3)
                for kind in ("service_stopped", "service_started")]
    assert found(restarts) == [("ssh", "high", 6)], found(restarts)
    assert found(restarts[:3]) == [("ssh", "medium", 3)], found(restarts[:3])
    assert found(restarts[:2]) == [], "two transitions is a restart, not a storm"

    # --- a container named after the unit must not merge with it ---------
    collision = restarts[:3] + [container("ssh", kind, 5)
                                for kind in ("container_died",
                                             "container_started")]
    assert found(collision) == [("ssh", "medium", 3)], found(collision)

    # kill/stop/restart are other spellings of one transition and are not
    # counted, or three restarts would read as twelve events
    noisy = [container("lp-web", kind, i * 5) for i in range(3)
             for kind in ("container_killed", "container_stopped",
                          "container_restarted")]
    assert found(noisy) == [], found(noisy)

    # --- systemd reports failure itself, so density must not run there ----
    def syslog_event(event_type, name, offset, **details):
        return create_event(
            timestamp=BASE + timedelta(seconds=offset), log_source="syslog",
            event_type=event_type, details={"name": name, **details})

    # user@0.service is started and stopped on EVERY root login. Six root
    # logins in five minutes used to read as `high` instability — false by
    # construction, which is why the density bands do not run on this source.
    logins = [syslog_event(kind, "User Manager for UID 0", i * 30)
              for i in range(3)
              for kind in ("service_stopped", "service_started")]
    assert found(logins) == [], found(logins)

    # a unit that actually failed is reported, on systemd's word not ours
    failed = logins + [syslog_event("service_failed", "lscpd.service", 200,
                                    result="exit-code")]
    assert found(failed) == [("lscpd.service", "medium", None)], found(failed)

    # `restart counter is at 1` is systemd restarting something once, which is
    # it working. Only a counter that kept climbing is a finding.
    once = [syslog_event("service_restart_scheduled", "snapd.service", 10,
                         restart_count=1)]
    assert found(once) == [], found(once)

    climbing = [syslog_event("service_restart_scheduled", "snapd.service", 10,
                             restart_count=3)]
    assert found(climbing) == [("snapd.service", "high", None)], found(climbing)

    # docker has no such signal, so density is still the best available there
    assert found(flapping) == [("lp-web", "high", 10)], found(flapping)

    print("OK  service_anomaly: systemd's own failure signal replaces density "
          "there (user@0.service silent, 3 real failures caught); docker and "
          "ssh keep density, lp-web's 5 restarts still raise high")
