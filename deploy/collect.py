#!/usr/bin/env python3
"""
Collect this machine's own logs into a directory the pipeline can read.

    python3 deploy/collect.py                  # see what it finds, write nothing
    python3 deploy/collect.py --out live/      # copy what it can read into live/
    python3 deploy/collect.py --out live/ --run

WHY THIS IS A SEPARATE SCRIPT AND NOT PART OF main.py

`main.py` reads committed fixtures so its result is reproducible: the test
suite pins 442 events and 41 alerts, and a pipeline that read whatever today's
machine happened to log could not be pinned to anything. So collection is a
step you run deliberately, and it writes somewhere else.

WHAT IT DOES AND DOES NOT DO

It finds the logs, reports which of them this machine actually has, and copies
the readable ones. It does not install anything, does not enable auditd rules,
and does not need root to be useful — it reports what it cannot read rather
than failing, because on most systems a normal user can read some of these and
not others.

Use `deploy/install.sh` first if you want the sources that need configuring
(auditd rules, Docker event capture) to exist at all.
"""

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# (name the pipeline uses, candidate paths, journalctl fallback, note)
#
# Candidates are tried in order and the first readable one wins. The fallbacks
# exist because a distro either keeps a file or keeps a journal, rarely both:
# Kali ships no /var/log/auth.log at all, which is the whole reason
# parser/log_source.py exists.
SOURCES = [
    ("auth", ["/var/log/auth.log", "/var/log/secure"],
     ["journalctl", "-t", "sshd", "-t", "sudo", "-t", "su", "-t", "CRON",
      "-o", "short", "--no-pager"],
     "sshd, sudo, su, cron, every PAM consumer — read by both the ssh and "
     "auth parsers"),

    ("syslog", ["/var/log/syslog", "/var/log/messages"],
     ["journalctl", "-o", "short", "--no-pager"],
     "systemd units, kernel, cron COMMANDS, networking"),

    ("web", ["/var/log/apache2/access.log", "/var/log/nginx/access.log",
             "/var/log/httpd/access_log"],
     None,
     "Apache or Nginx access log"),

    ("web-error", ["/var/log/apache2/error.log", "/var/log/nginx/error.log",
                   "/var/log/httpd/error_log"],
     None,
     "Apache or Nginx error log"),

    ("audit", ["/var/log/audit/audit.log"],
     None,
     "auditd — the only source that sees what happens AFTER a break-in. "
     "Needs rules: see deploy/install.sh"),

    ("dns", ["/var/log/dnsmasq.log"],
     ["journalctl", "-t", "dnsmasq", "-o", "short", "--no-pager"],
     "dnsmasq queries — DNS exfiltration and reverse sweeps"),

    ("mail", ["/var/log/exim4/mainlog", "/var/log/mail.log"],
     None,
     "Exim transactions, Dovecot IMAP"),

    ("vpn", ["/var/log/openvpn.log", "/var/log/openvpn/openvpn.log"],
     ["journalctl", "-u", "openvpn", "-u", "openvpn-server@server",
      "-o", "short", "--no-pager"],
     "OpenVPN sessions — a known account arriving from a new address"),

    ("suricata", ["/var/log/suricata/eve.json"],
     None,
     "Suricata IDS alerts"),
]

# Docker is its own case: `docker events` is an in-memory stream that is lost
# on daemon restart, so there is no file to copy. See deploy/install.sh, which
# sets up a unit that writes it to one continuously.
DOCKER_CAPTURE = "/var/log/docker-events.jsonl"


def readable(path):
    return os.path.isfile(path) and os.access(path, os.R_OK)


def journal_available(command):
    """True if journalctl exists AND this user gets more than an empty reply."""

    if not command or not shutil.which("journalctl"):
        return False

    try:
        probe = subprocess.run(command + ["-n", "1"], capture_output=True,
                               text=True, timeout=20)
    except (subprocess.SubprocessError, OSError):
        return False

    if probe.returncode != 0:
        return False

    # journalctl prints its own markers even with nothing to show, so an
    # otherwise-empty reply means this user cannot see the unit's messages.
    body = [line for line in probe.stdout.splitlines()
            if line.strip() and not (line.startswith("-- ") and line.endswith(" --"))]

    return bool(body)


def survey():
    """What this machine has, before anything is copied."""

    found = []

    for name, paths, fallback, note in SOURCES:
        existing = [p for p in paths if os.path.isfile(p)]
        pick = next((p for p in paths if readable(p)), None)

        if pick:
            found.append((name, "file", pick, note))
        elif journal_available(fallback):
            found.append((name, "journal", " ".join(fallback[:4]) + " …", note))
        elif existing:
            found.append((name, "denied", existing[0], note))
        else:
            found.append((name, "absent", paths[0], note))

    if readable(DOCKER_CAPTURE):
        found.append(("docker", "file", DOCKER_CAPTURE,
                      "container lifecycle and exec"))
    elif shutil.which("docker"):
        found.append(("docker", "absent", DOCKER_CAPTURE,
                      "docker is installed but nothing is capturing its event "
                      "stream — see deploy/install.sh"))

    return found


def harvest(found, out):
    """Copy or capture everything readable into `out`. Returns what landed."""

    os.makedirs(out, exist_ok=True)
    written = []

    for name, kind, where, _note in found:

        target = os.path.join(out, f"{name}.log")

        if kind == "file":
            try:
                shutil.copy2(where, target)
            except OSError as problem:
                print(f"  !! {name}: {problem}")
                continue

        elif kind == "journal":
            command = next(f for n, _p, f, _x in SOURCES if n == name)
            try:
                with open(target, "w") as handle:
                    subprocess.run(command, stdout=handle, timeout=300,
                                   check=True)
            except (subprocess.SubprocessError, OSError) as problem:
                print(f"  !! {name}: {problem}")
                continue

        else:
            continue

        written.append((name, target, os.path.getsize(target)))

    return written


def main():
    parser = argparse.ArgumentParser(
        description="Collect this machine's logs for the Log Parser pipeline.")
    parser.add_argument("--out", metavar="DIR",
                        help="write the collected logs here (default: survey only)")
    parser.add_argument("--run", action="store_true",
                        help="after collecting, score the result with evaluate.py")
    args = parser.parse_args()

    found = survey()

    print("\n  SOURCES ON THIS MACHINE\n")
    print(f"  {'source':<11}{'status':<9}{'where':<44}")
    print("  " + "-" * 72)

    for name, kind, where, note in found:
        mark = {"file": "ok", "journal": "journal", "denied": "no perm",
                "absent": "absent"}[kind]
        print(f"  {name:<11}{mark:<9}{where[:42]:<44}")
        if kind in ("denied", "absent"):
            print(f"  {'':<20}{note[:60]}")

    usable = [f for f in found if f[1] in ("file", "journal")]
    denied = [f for f in found if f[1] == "denied"]

    print(f"\n  {len(usable)} of {len(found)} sources readable here.")

    if denied:
        print(f"  {len(denied)} exist but need permission — re-run with sudo "
              f"to include them.")

    if not args.out:
        print("\n  Nothing written. Pass --out DIR to collect.\n")
        return 0

    print(f"\n  COLLECTING INTO {args.out}\n")
    written = harvest(usable, args.out)

    for name, target, size in written:
        print(f"  {name:<11}{size / 1024:>10,.0f} KB  {target}")

    total = sum(size for _n, _t, size in written)
    print(f"\n  {len(written)} file(s), {total / 1024 / 1024:.1f} MB total.")

    if not written:
        print("  Nothing was readable. Try sudo, or run deploy/install.sh "
              "first.\n")
        return 1

    print("\n  Next:\n")
    print(f"    python3 evaluate.py {args.out.rstrip('/')}"
          f"      # score it (needs labels to report precision)")
    print(f"    python3 main.py                  # the pinned fixture run")
    print(f"    python3 dashboard.py             # rebuild outputs/dashboard.html\n")

    if args.run:
        print("  Scoring...\n")
        return subprocess.call([sys.executable, "evaluate.py",
                                args.out.rstrip("/")], cwd=ROOT)

    return 0


if __name__ == "__main__":
    sys.exit(main())
