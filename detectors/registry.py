"""
The detector list, in one place.

main.py runs these and test_detectors.py pins what they produce. Keeping two
copies of the list meant the test could silently stop covering a detector the
pipeline was running — which is exactly what happened to container_anomaly.
Adding a detector is now an import and a row, here only.
"""

from detectors.bruteforce import detect_bruteforce
from detectors.service_anomaly import detect_service_anomaly
from detectors.credential_compromise import detect_credential_compromise
from detectors.behavior import detect_behavior
from detectors.session_anomaly import detect_session_anomaly
from detectors.auth_anomaly import detect_auth_anomaly
from detectors.container_anomaly import detect_container_anomaly
from detectors.container_escape import detect_container_escape
from detectors.web_anomaly import detect_web_anomaly
from detectors.dns_anomaly import detect_dns_anomaly
from detectors.persistence import detect_persistence
from detectors.vpn_anomaly import detect_vpn_anomaly
from detectors.privilege_anomaly import detect_privilege_anomaly
from detectors.post_exploitation import detect_post_exploitation

DETECTORS = [
    detect_bruteforce,
    detect_service_anomaly,
    detect_credential_compromise,
    detect_behavior,
    detect_session_anomaly,
    detect_auth_anomaly,
    detect_container_anomaly,
    detect_container_escape,
    detect_web_anomaly,
    detect_dns_anomaly,
    detect_persistence,
    detect_vpn_anomaly,
    detect_privilege_anomaly,
    detect_post_exploitation,
]


# No single detector may drown out the rest. Measured on real production
# auth.log: session_anomaly emitted 318,116 alerts in one run, 98.5% of
# everything the engine said, burying 4,809 correct brute-force alerts.
#
# That flood was 318,116 copies of ONE finding, and collapsing identical
# content is what fixes it — org-y's 10.4M-line corpus now yields a single
# short_session alert where it once yielded 318,116.
#
# A per-type cap was tried on top of that and is gone, because on real data
# it only ever destroyed true positives. AIT's 70 distinct webshell commands
# lost their last 20 and step recall fell 0.600 -> 0.527. Org-y's 1,802
# distinct behaviour anomalies — every single one a labelled attack — lost
# 1,752, and dir_scan's only citation went with them: step recall 0.300 ->
# 0.200 from suppression alone. Volume is not a defect on a corpus that size,
# and a cap tight enough to catch a bad detector is tight enough to delete
# the findings of a good one.
#
# What remains is a ceiling on total output, set where it cannot touch a real
# result: org-y's full run is 5,076 alerts. It exists so a future detector
# cannot emit unbounded output, not to improve precision.
ALERT_CEILING = 10_000

SEVERITY_RANK = {"high": 0, "medium": 1, "monitor": 2}

# Fields that differ between two reports of the same finding. Everything else
# is content, and two alerts agreeing on all of it say the same thing twice.
VOLATILE_FIELDS = {"timestamp", "event_ids", "recommended_action"}

# Suppression may cut rows an analyst reads. It may NOT destroy evidence the
# engine already holds, so a summary row carries event ids from what was
# dropped, sampled across the whole group rather than taken off its front.
FLOOD_SAMPLE = 200          # alerts drawn from the dropped set
FLOOD_EVIDENCE = 2_000      # hard ceiling on ids one summary carries


def rank(alert):
    """Worst severity first, then earliest."""

    return (SEVERITY_RANK.get(alert["severity"], 9), alert["timestamp"])


def run_detectors(events):
    """Every detector over one merged event list, alerts concatenated."""

    alerts = []

    for detect in DETECTORS:
        alerts.extend(detect(events))

    return rate_limit(alerts)


def collapse(group):
    """One alert per distinct content, worst severity and earliest first."""

    group.sort(key=rank)

    distinct, seen = [], set()

    for alert in group:
        key = tuple(sorted(
            (field, str(value)) for field, value in alert.items()
            if field not in VOLATILE_FIELDS))

        if key not in seen:
            seen.add(key)
            distinct.append(alert)

    return distinct


def summarise(service, dropped, note):
    """
    One row standing in for everything suppressed, evidence included.

    The summary is itself a finding: a rule firing thousands of times means
    either an attack at a scale worth naming, or a rule that is wrong. Both
    are things an analyst needs told, and neither is served by ten thousand
    identical rows. It carries ids sampled across the whole dropped set, so
    nothing suppressed becomes unreachable.
    """

    stride = max(1, len(dropped) // FLOOD_SAMPLE)

    return {
        "severity": min(dropped, key=rank)["severity"],
        "alert_type": "alert_flood",
        "service": service,
        "suppressed": len(dropped),
        "timestamp": max(a["timestamp"] for a in dropped),
        "event_ids": [i for alert in dropped[::stride]
                      for i in (alert.get("event_ids") or [])][:FLOOD_EVIDENCE],
        "recommended_action": note,
    }


def rate_limit(alerts, ceiling=ALERT_CEILING):
    """Collapse repeated findings, then hold total output under the ceiling."""

    grouped = {}

    for alert in alerts:
        grouped.setdefault(alert["alert_type"], []).append(alert)

    kept = []

    for kind, group in grouped.items():

        distinct = collapse(group)
        kept.extend(distinct)

        if len(distinct) == len(group):
            continue

        surviving = {id(a) for a in distinct}

        kept.append(summarise(
            kind,
            [a for a in group if id(a) not in surviving],
            f"{kind} reported the same finding {len(group):,} times — confirm "
            f"an attack at that scale, or that the rule is not misfiring"))

    if len(kept) <= ceiling:
        return kept

    # Last resort. Severity ordering decides what survives, so this never
    # discards a `high` in favour of a `monitor`.
    kept.sort(key=rank)

    return kept[:ceiling] + [summarise(
        "all detectors",
        kept[ceiling:],
        f"{len(kept):,} alerts in one run is past the {ceiling:,} ceiling — "
        f"a detector is almost certainly misfiring; fix it rather than "
        f"reading this")]
