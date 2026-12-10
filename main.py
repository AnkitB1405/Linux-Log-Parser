import os
import sys
from datetime import datetime

from parser.ssh_parser import identify_event as parse_ssh, set_reference_time
from parser.docker_parser import identify_event as parse_docker
from parser.web_parser import identify_event as parse_web
from parser.auth_parser import identify_event as parse_auth
from parser.dns_parser import identify_event as parse_dns
from parser.syslog_parser import identify_event as parse_syslog
from parser.mail_parser import identify_event as parse_mail
from parser.suricata_parser import identify_event as parse_suricata
from parser.vpn_parser import identify_event as parse_vpn
from parser import audit_parser
from parser.log_source import detect_platform, detect_ssh_log, read_lines

from detectors.registry import DETECTORS

from outputs.persistence import save
from outputs.stats import generate_statistics

SSH_DATASET = "sample_logs/ssh_dataset_v1.txt"
DOCKER_DATASET = "sample_logs/docker_events_v1.jsonl"
WEB_DATASET = "sample_logs/web_access_v1.log"
AUTH_DATASET = "sample_logs/auth_v1.log"
AUDIT_DATASET = "sample_logs/audit_v1.log"
DNS_DATASET = "sample_logs/dns_v1.log"
SYSLOG_DATASET = "sample_logs/syslog_v1.log"
MAIL_DATASET = "sample_logs/mail_v1.log"
SURICATA_DATASET = "sample_logs/suricata_eve_v1.jsonl"
VPN_DATASET = "sample_logs/vpn_v1.log"

def sources():
    """
    (label, lines, parser) for every log this run should read.

    `--live` swaps the SSH fixture for whatever this machine actually keeps,
    detected at runtime. Docker always reads the captured fixture: Docker holds
    its event log in memory and loses it on daemon restart, so a live path
    needs a collector writing that file continuously — not built yet.
    """

    if "--live" in sys.argv:
        platform, _ = detect_platform()
        kind, target = detect_ssh_log()

        if kind is None:
            raise SystemExit(f"no readable SSH log found on {platform}")

        print(f"reading live SSH log on {platform}")
        yield "ssh", list(read_lines(kind, target)), parse_ssh

    else:
        # Year-less BSD timestamps are anchored to the file's own mtime, so an
        # archived log is read in the year it was written, not this one.
        set_reference_time(datetime.fromtimestamp(os.path.getmtime(SSH_DATASET)))

        with open(SSH_DATASET) as file:
            yield "ssh", file.readlines(), parse_ssh

    with open(DOCKER_DATASET) as file:
        yield "docker", file.readlines(), parse_docker

    with open(WEB_DATASET) as file:
        yield "web", file.readlines(), parse_web

    with open(AUTH_DATASET) as file:
        yield "auth", file.readlines(), parse_auth

    with open(DNS_DATASET) as file:
        yield "dns", file.readlines(), parse_dns

    with open(SYSLOG_DATASET) as file:
        yield "syslog", file.readlines(), parse_syslog

    with open(MAIL_DATASET) as file:
        yield "mail", file.readlines(), parse_mail

    with open(SURICATA_DATASET) as file:
        yield "suricata", file.readlines(), parse_suricata

    with open(VPN_DATASET) as file:
        yield "vpn", file.readlines(), parse_vpn

    # auditd spreads one event over several lines, so the groups are assembled
    # here and handed over as the units to parse. collect_events needs no
    # special case: it still calls the parser once per item.
    with open(AUDIT_DATASET) as file:
        groups = [text for _indices, text in audit_parser.group_records(file.readlines())]
        yield "audit", groups, audit_parser.identify_event


def collect_events():
    """Parse every source into one normalized event list."""

    events = []
    errors = []

    for label, lines, parse in sources():
        parsed = 0

        for line in lines:
            try:
                event = parse(line)

                if event:
                    events.append(event)
                    parsed += 1

            except Exception as e:
                errors.append({
                    "source": label,
                    "line": line.strip(),
                    "error": str(e)
                })

        print(f"  {label:<8} {parsed} events from {len(lines)} lines")

    return events, errors


if __name__ == "__main__":
    # Importable: test_detectors.py reads sources() so the test and the
    # pipeline cannot drift over which logs are read. An earlier version kept
    # two lists and the test silently stopped covering four of nine parsers.

    print("\nSources:\n")
    events, errors = collect_events()

    all_alerts = []

    print("\nAlerts:\n")

    # Every detector filters by event_type, so each only sees the events it cares
    # about and sources can be merged freely.
    for detect in DETECTORS:
        for alert in detect(events):
            print(alert)
            all_alerts.append(alert)

    statistics = generate_statistics(events, all_alerts)

    save("events", events)
    save("alerts", all_alerts)
    save("statistics", statistics)

    print("\nErrors\n")

    for error in errors:
        print(error)
