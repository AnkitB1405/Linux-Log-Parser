"""
Web attack patterns in Apache / Nginx access logs.

Four findings, all correlated per source address:

  scanning        someone enumerating paths that do not exist
  auth bruteforce repeated 401/403 against the same resource
  exploitation    repeated 5xx, i.e. requests the application could not survive
  payload         a request whose path or query carries an attack signature

The first three are counts over time: a single 404 is not an event worth
anyone's attention — a missing favicon produces one.

The fourth is different in kind, and is the one case where a *property of one
request* is the signal. Nothing legitimate asks for `/etc/passwd` via eleven
`../`, and no browser sends `UNION SELECT`. So its lowest band is a single
hit — but it is still windowed and banded, because one probe and two hundred
probes are different findings and an analyst needs them told apart.

SCOPE. This helps exactly where the attack is *in* the request. It does
nothing for the AIT corpora and is not meant to: there the webshell commands
arrive as ordinary POSTs to Horde's own `/mnemo/memo.php`, from the same
address as a real user, and no path or payload signature can separate those
from legitimate use. Measured on AIT v2.1: zero signature hits in 412,922
access lines, so zero effect on its precision either.
"""

import re
import urllib.parse

SCAN_WINDOW = 60
AUTH_WINDOW = 300
ERROR_WINDOW = 300
COMPROMISE_WINDOW = 600
PAYLOAD_WINDOW = 300

SCAN_BANDS = [
    (20, "high", "block_ip and review what was reachable"),
    (8, "medium", "monitor"),
]

AUTH_BANDS = [
    (10, "high", "block_ip and force a credential reset"),
    (5, "medium", "monitor"),
]

ERROR_MIN = 3

# One hit is already a finding, so the lower band is 1. The upper band is not
# "more certain" — it is "this is a campaign, not a stray probe".
PAYLOAD_BANDS = [
    (5, "high", "block_ip — sustained exploitation attempts against this app"),
    (1, "medium", "review the request and whether the application answered it"),
]

# Signature table, same shape as parser/ssh_parser.py's SSH_PATTERNS: adding a
# class of attack is adding a row, not editing control flow. Ordering is not
# load-bearing — every row is matched, and one request may hit several, which
# is correct: `?cmd=cat+/etc/passwd` is both traversal and command injection.
#
# Matched against the request path AND a percent-decoded copy of it, because
# every one of these arrives encoded about half the time.
#
# What is deliberately NOT here: a bare `/cgi-bin/` or `/phpinfo` request.
# Those are reconnaissance, which `web_scanning` already covers by volume, and
# as signatures they fire on scanner noise. `cgi_exec` therefore requires an
# actual script name after the slash. That one character removed the only
# signature hit in the whole of AIT v2.1.
SIGNATURES = [
    ("path_traversal", re.compile(
        r"\.\./|\.\.%2f|%2e%2e[/%]|/etc/(?:passwd|shadow)|\bfile://|/proc/self/",
        re.I)),
    ("sql_injection", re.compile(
        r"\bunion\b[\s+%0-9]*(?:\ball\b[\s+%]+)?\bselect\b"
        r"|\bselect\b.{0,60}\bfrom\b|information_schema"
        r"|\bsleep\s*\(|benchmark\s*\(|\bhashbytes\s*\("
        r"|\bmd5\s*\(\s*9{6}|\bor\b[\s+%]+1\s*=\s*1|[?&]sql="
        r"|waitfor[\s+%]+delay", re.I)),
    ("xss", re.compile(
        r"<\s*script|%3cscript|onerror\s*=|onload\s*=|javascript:"
        r"|alert\s*\(\s*document|<\s*svg|%3csvg|<\s*img[^>]*src", re.I)),
    # The keyword must be a PARAMETER NAME (`?cmd=`, `&vrc_cmd=`), never a path
    # segment. Accepting `/system/` too cost 13 false positives on
    # organization-x alone — `/api/system/options`, `/api/v2/cmdb/system/admin`
    # and friends are REST routes, not injection. Tightening it lost no attack
    # step: the one labelled line it stopped matching here
    # (`...?files[]=/etc/passwd`) is caught by path_traversal anyway.
    ("command_injection", re.compile(
        r"[?&][a-z_0-9]*(?:cmd|exec|command|shell_exec|system)="
        r"|\bwhoami\b|=phpinfo|phpinfo\s*\(|/bin/(?:sh|bash)"
        r"|\bcat[\s+%]+/etc|[;|`]\s*(?:id|ls|dir|uname|wget|curl)\b|\$\(",
        re.I)),
    ("java_deserialize", re.compile(
        r"java\.lang\.Runtime|ognl|\bT\(java\.|memberAccess"
        r"|%23_memberAccess|jndi:|\$\{.*\}|%24%7b", re.I)),
    # A parameter whose value is an absolute URL — remote file inclusion and
    # server-side request forgery.
    #
    # The lookahead drops any parameter whose name contains `redirect`, since
    # `?redirect_uri=https://...` is how OpenID Connect legitimately works and
    # every Keycloak login sends one. Naming `uri` in the alternation is not
    # enough to exclude it — `redirect_uri` still matches through `uri`, which
    # is what the self-check below caught. An open redirect to an attacker's
    # host is a real finding, but not one this signature can tell from a login.
    ("remote_include", re.compile(
        r"[?&](?![a-z_0-9]*redirect)"
        r"[a-z_0-9]*(?:url|uri|path|file|src|target|dest|proxy|callback"
        r"|page|template|load|next)[a-z_0-9]*=(?:https?%3a%2f%2f|https?://)",
        re.I)),
    ("cgi_exec", re.compile(r"^/cgi-bin/[^/?\s]", re.I)),
]


def signature_hits(details):
    """Every signature class the request matches. Usually none."""

    target = details.get("path") or details.get("raw_request")

    if not target:
        return ()

    # The decoded copy is appended rather than substituted — `%3cscript` and
    # `<script` both need to be findable, and decoding is only worth its cost
    # on a request that was actually encoded.
    if "%" in target or "+" in target:
        target += " " + urllib.parse.unquote_plus(target)

    return tuple(name for name, pattern in SIGNATURES if pattern.search(target))


def detect_web_anomaly(events):

    not_found = {}        # ip -> [(timestamp, event_id), ...]
    auth_failures = {}    # (username-or-path, ip) -> [...]
    auth_by_ip = {}
    server_errors = {}
    scanners = {}         # ip -> the tool that named itself
    successes = {}        # ip -> [(timestamp, event_id), ...]
    payloads = {}         # (ip, signature) -> [(timestamp, event_id), ...]
    answered = set()      # (ip, signature) pairs the application 2xx'd

    alerts = []

    for event in events:

        if event["log_source"] != "web":
            continue

        ip = event["source_ip"]

        if not ip:
            continue

        entry = (event["timestamp"], event["id"])
        details = event["details"]
        event_type = event["event_type"]

        for name in signature_hits(details):
            payloads.setdefault((ip, name), []).append(entry)

            # A 200 on `?cmd=id` means it worked. That is the difference
            # between an attempt and an incident, and the only thing in this
            # detector that is not a count.
            if 200 <= details.get("status", 0) < 300:
                answered.add((ip, name))

        if details.get("scanner_agent"):
            # Carries its own timestamp and event id, not just the tool name.
            # A scanner whose requests all return 200 appears here with no 404s
            # at all, and the alert still needs a time and evidence to cite.
            scanners.setdefault(ip, (details["scanner_agent"],) + entry)

        if event_type == "http_not_found":
            not_found.setdefault(ip, []).append(entry)

        elif event_type == "http_auth_failure":
            auth_by_ip.setdefault(ip, []).append(entry)
            auth_failures.setdefault((details.get("path"), ip), []).append(entry)

        elif event_type == "http_server_error":
            server_errors.setdefault(ip, []).append(entry)

        elif event_type == "http_request":
            successes.setdefault(ip, []).append((entry, details.get("path")))

    # --- scanning -----------------------------------------------------------
    # A self-identifying tool is decisive on its own: nothing legitimate sends
    # "Nikto" as its user agent. Volume alone still counts, because a scanner
    # that changed its agent still generates the same 404 pattern.

    for ip in set(not_found) | set(scanners):
        entries = sorted(not_found.get(ip, []))
        recent = within(entries, SCAN_WINDOW) if entries else []
        found = scanners.get(ip)
        tool = found[0] if found else None
        severity, action = band(SCAN_BANDS, len(recent))

        if tool:
            severity = "high"
            action = f"block_ip — {tool} identified itself in the user agent"

        if not severity:
            continue

        # Evidence is the 404 burst where there is one, otherwise the single
        # request that named the tool. Reading entries[-1] when a scanner had
        # produced no 404s at all crashed on real production logs — every one
        # of that IP's requests returned 200.
        evidence = recent or ([found[1:]] if found else [])

        alerts.append({
            "severity": severity,
            "alert_type": "web_scanning",
            "service": "web",
            "source_ip": ip,
            "not_found": len(recent),
            "scanner": tool,
            "timestamp": max(e[0] for e in evidence),
            "event_ids": [e[1] for e in evidence],
            "recommended_action": action,
        })

    # --- credential attack against a web resource ---------------------------

    for ip, entries in auth_by_ip.items():
        entries.sort()
        recent = within(entries, AUTH_WINDOW)
        severity, action = band(AUTH_BANDS, len(recent))

        if severity:
            alerts.append({
                "severity": severity,
                "alert_type": "web_auth_bruteforce",
                "service": "web",
                "source_ip": ip,
                "failures": len(recent),
                "timestamp": recent[-1][0],
                "event_ids": [e[1] for e in recent],
                "recommended_action": action,
            })

        # Failures followed by a success from the same address is the web
        # equivalent of credential_compromise — and the more urgent finding,
        # so it is reported regardless of whether the burst hit a band.
        latest = entries[-1][0]

        for (entry, path) in successes.get(ip, []):
            if 0 <= (entry[0] - latest).total_seconds() <= COMPROMISE_WINDOW:
                alerts.append({
                    "severity": "high",
                    "alert_type": "web_credential_compromise",
                    "service": "web",
                    "source_ip": ip,
                    "path": path,
                    "failures": len(entries),
                    "timestamp": entry[0],
                    "event_ids": [e[1] for e in entries] + [entry[1]],
                    "recommended_action": "verify this session and reset the credential",
                })
                break

    # --- application errors under repetition --------------------------------

    for ip, entries in server_errors.items():
        entries.sort()
        recent = within(entries, ERROR_WINDOW)

        if len(recent) >= ERROR_MIN:
            alerts.append({
                "severity": "medium",
                "alert_type": "web_server_errors",
                "service": "web",
                "source_ip": ip,
                "errors": len(recent),
                "timestamp": recent[-1][0],
                "event_ids": [e[1] for e in recent],
                "recommended_action":
                "repeated 5xx from one address — check whether input is breaking the app",
            })

    # --- attack signature in the path or query ------------------------------

    for (ip, name), entries in payloads.items():
        entries.sort()
        recent = within(entries, PAYLOAD_WINDOW)
        severity, action = band(PAYLOAD_BANDS, len(recent))

        if not severity:
            continue

        if (ip, name) in answered:
            severity = "high"
            action = ("block_ip and treat as compromise — the application "
                      "answered one of these with 2xx")

        # The window decides the SEVERITY; it does not decide the evidence.
        # Every hit is cited, because registry.py's rule — suppression may cut
        # rows an analyst reads but may not destroy evidence the engine already
        # holds — applies inside a detector too.
        #
        # This is not cosmetic. Citing only the densest window lost two whole
        # attack steps on organization-x: `file_inclusion` is 5 requests and
        # `shell_execution` is 2, each days apart from the bursts that set the
        # band, so both fell outside the window their own alert was built from
        # and the step read as undetected. Same alert, same count, same
        # severity — only the evidence list was truncated, and truncating it
        # threw away the only record that those two attacks happened.
        alerts.append({
            "severity": severity,
            "alert_type": "web_attack_payload",
            "service": "web",
            "source_ip": ip,
            "signature": name,
            "attempts": len(recent),          # densest window — sets the band
            "total_attempts": len(entries),   # everything cited below
            "answered": (ip, name) in answered,
            "timestamp": entries[-1][0],
            "event_ids": [e[1] for e in entries],
            "recommended_action": action,
        })

    return alerts


def within(entries, seconds):
    """
    The densest run of entries inside any `seconds` window, anywhere in the
    list. `entries` must be sorted.

    This used to anchor on the most recent entry, which meant only the tail of
    the log was ever examined — the same bug detectors/bruteforce.py fixed, and
    for the same reason: in a batch run the burst is almost never last. On the
    organization-x corpus the whole exploitation campaign sits weeks before the
    final request in the file, so every window computed from the tail was
    empty. Two pointers, so this stays linear.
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
    # python3 -m detectors.web_anomaly   (from the repo root)
    #
    # The one thing worth pinning: a signature fires on the request that
    # carries it, the bands stay mutually exclusive, and ordinary traffic —
    # including an asset whose name contains `select2` and an OIDC redirect
    # whose parameter value really is an absolute URL — raises nothing.
    from parser import web_parser

    def line(stamp, request, status, agent="Mozilla/5.0"):
        return (f'10.0.0.9 - - [19/Aug/2026:{stamp} +0000] '
                f'"{request}" {status} 512 "-" "{agent}"')

    BENIGN = [
        line("10:00:00", "GET /index.html HTTP/1.1", 200),
        line("10:00:01", "POST /login HTTP/1.1", 200),
        # Reads like SQL, is a bundled jQuery plugin.
        line("10:00:02",
             "GET /plugins/select2/js/select2.min.js HTTP/1.1", 200),
        # Reads like remote file inclusion, is OpenID Connect.
        line("10:00:03",
             "GET /auth?client_id=console&redirect_uri=https%3A%2F%2Fsite%2Fcb"
             " HTTP/1.1", 302),
    ]

    ATTACK = [
        # Five inside the window -> the upper band on count alone.
        line("10:01:00", "GET /a?f=../../../../etc/passwd HTTP/1.1", 404),
        line("10:01:05", "GET /b?f=..%2f..%2f..%2fetc%2fpasswd HTTP/1.1", 404),
        line("10:01:10", "GET /c?f=/etc/shadow HTTP/1.1", 404),
        line("10:01:15", "GET /d?f=file:///etc/passwd HTTP/1.1", 404),
        line("10:01:20", "GET /e?f=..%2F..%2Fproc/self/environ HTTP/1.1", 404),
        # Two -> the lower band.
        line("10:02:00",
             "GET /s?q=%3Cscript%3Ealert(document.domain)%3C/script%3E"
             " HTTP/1.1", 404),
        line("10:02:10", "GET /t?q=<svg onload=alert(1)> HTTP/1.1", 404),
        # One, but the application answered it.
        line("10:03:00",
             "GET /r?id=1+UNION+SELECT+1,2,3--+ HTTP/1.1", 200),
    ]

    benign = [web_parser.identify_event(text) for text in BENIGN]
    attack = [web_parser.identify_event(text) for text in ATTACK]

    assert all(benign) and all(attack), "a fixture line failed to parse"

    benign_ids = {event["id"] for event in benign}
    found = {
        alert["signature"]: alert
        for alert in detect_web_anomaly(benign + attack)
        if alert["alert_type"] == "web_attack_payload"
    }

    assert detect_web_anomaly(benign) == [], \
        "ordinary traffic raised an alert"

    assert set(found) == {"path_traversal", "xss", "sql_injection"}, \
        f"wrong signature set: {sorted(found)}"

    assert found["path_traversal"]["severity"] == "high", "count band"
    assert found["path_traversal"]["attempts"] == 5
    # Banded on the window, but every hit cited — the two xss probes are 10s
    # apart and both must appear, not just the one the window closed on.
    assert len(found["xss"]["event_ids"]) == 2, "evidence was truncated"
    assert found["xss"]["severity"] == "medium", "bands are not exclusive"
    assert found["sql_injection"]["severity"] == "high", "2xx must escalate"
    assert found["sql_injection"]["answered"] is True

    for name, alert in found.items():
        assert not benign_ids & set(alert["event_ids"]), \
            f"{name} cited a benign request"
        assert alert["timestamp"] and alert["recommended_action"]

    print(f"ok — {len(found)} signatures, no benign request cited")
