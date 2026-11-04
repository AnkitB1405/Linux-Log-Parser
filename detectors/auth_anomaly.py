"""
A successful login by a method this site does not use.

Not an intrusion *attempt* — a persistence indicator. The sanctioned methods
are site policy and live in config.py, because stating them as a universal
fact produced a false positive on every corpus this was not written for.
"""

import config


def detect_auth_anomaly(events):

    alerts = []

    for event in events:

        if event["event_type"] != "successful_login":
            continue

        method = event["details"].get("auth_method")
        sanctioned = config.SANCTIONED_AUTH_METHODS

        # Three ways this is not a finding: the site's policy is unknown, so
        # nothing can violate it; no method was captured, which is a parser gap
        # rather than an intrusion; or the method is one the site accepts.
        if sanctioned is None or method is None or method in sanctioned:
            continue

        alerts.append({
            "severity": "high",
            "alert_type": "unauthorized_auth_method",
            "service": event["log_source"],
            "username": event["username"],
            "source_ip": event["source_ip"],
            "auth_method": method,
            "timestamp": event["timestamp"],
            "event_ids": [event["id"]],
            "recommended_action":
            "inspect authorized_keys for this user and revoke unknown keys"
        })

    return alerts
