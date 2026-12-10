"""
Measure the engine against the AIT Log Data Set's published labels.

    python3 fetch_ait.py get mail.cup.com ait/
    python3 evaluate.py ait/

Every "it works" result before this was circular: the fixtures were written
alongside the parsers, so they agree by construction. AIT ships line-aligned
labels naming which attack step produced each line, which makes it the first
external ground truth this project has had.

WHAT THIS MEASURES, AND WHY IT IS SPLIT THREE WAYS

A single recall number hides the thing you most need to know, so recall is
reported at two stages:

    labelled  ->  parsed  ->  cited by an alert

A labelled attack line that no parser consumed is a *coverage* ceiling — no
detector could ever have caught it, and the fix is a new parser. A line that
was parsed but no alert cited is a *detection* miss, and the fix is a detector.
Conflating them produces one bad number that tells you nothing about what to
do next.

Recall is likewise reported at two granularities, and the coarser one is the
headline. STEP recall asks: did any alert cite at least one line of this attack
step — i.e. did we notice it happened? EVENT recall asks what fraction of its
lines were cited as evidence.

Event recall is misleading on its own. A single correct alert saying "this
address is scanning you" is a complete detection of a 26,000-line nikto sweep,
but it only cites the events inside its densest window, so event recall reads
0.011 for an attack that was unambiguously caught. Step recall reads 1.

Precision is likewise reported at two levels. Event-level precision (what
fraction of cited events were attack lines) flatters a detector that cites
a thousand events in one alert. Alert-level precision — what fraction of alerts
cited at least one attack line — is what an analyst actually experiences, and
is the honest headline.

METHODOLOGY

This script only measures. It does not tune. Thresholds and windows live in the
detectors, and changing them to improve these numbers and then reporting only
the improved figures is circular validation laundered through a respectable
dataset. Tune against one or two datasets, hold the rest back, and report both.
"""

import collections
import json
import re
import os
import sys
from datetime import datetime

import config
from detectors.registry import run_detectors
from outputs.persistence import save
from parser import (audit_parser, auth_parser, dns_parser, envelope,
                    mail_parser, ssh_parser, suricata_parser, vpn_parser,
                    web_parser)

# Which parsers are offered each file. A file may be offered to several: this
# is how the claim that ssh_parser and auth_parser are disjoint gets tested —
# each returns None for the other's lines, and a line claimed twice shows up as
# a duplicate-event error rather than passing silently.
ROUTES = [
    ("auth.log", [ssh_parser.identify_event, auth_parser.identify_event]),
    ("dnsmasq.log", [dns_parser.identify_event]),
    ("eve.json", [suricata_parser.identify_event]),
    ("eve-sample.json", [suricata_parser.identify_event]),
    # AIT also ships mail.info, byte-identical to mail.log (same stream, a
    # different rsyslog facility filter). Routing both would double every
    # mail event, so it is deliberately absent.
    ("mainlog", [mail_parser.identify_event]),
    ("mail.log", [mail_parser.identify_event]),
    ("openvpn.log", [vpn_parser.identify_event]),
    ("-access.log", [web_parser.identify_event]),
    ("-error.log", [web_parser.identify_event]),
    ("access.log", [web_parser.identify_event]),
    ("error.log", [web_parser.identify_event]),
]

# auditd spreads one event across several lines joined by msg=audit(epoch:serial),
# so these files are grouped before parsing and an event's truth is the UNION of
# its lines' labels. Getting AIT's audit data also needs the nested-zip path in
# fetch_ait.py — each host keeps it as a 542 MB to 1.1 GB audit.zip holding a
# single 4.3 GB deflate stream, which cannot be seeked into.
GROUPED = {
    "audit.log": (audit_parser.group_records, audit_parser.identify_event),
}

# AIT v1.1 was captured in March 2020. Year-less BSD timestamps have to be
# anchored there, not to today, or every delta spans six years.
CAPTURED = datetime(2020, 3, 6)

BENIGN = {"0", ""}


# Rotated logs are the norm in production: access.log.2, auth.log.1,
# error.log.3.gz. Routing on the bare name missed every one of them — AIT
# v2.1 keeps its 67 MB Apache log as `...-access.log.2`, so three attack steps
# worth 1.2 million labelled lines read as coverage 0.0 until this was fixed.
ROTATION = re.compile(r"(?:\.\d+)?(?:\.gz|\.bz2|\.xz)?$")


def unrotated(name):
    """`...-access.log.2` -> `...-access.log`."""

    return ROTATION.sub("", name)


def parsers_for(name):
    """Every parser offered the given file, longest route match first."""

    bare = unrotated(name)

    for suffix, parsers in sorted(ROUTES, key=lambda r: -len(r[0])):
        if bare.endswith(suffix):
            return parsers

    return []


def read_labels(path, line_count=None):
    """
    Label sets per log line, in either format AIT has used.

    v1.1 is dense CSV — one row per log line, `0,0` meaning benign:

        0,0
        hydra,hydra

    v2.1 is sparse JSON Lines, carrying only the labelled lines, each with a
    1-based line number and the rules that fired:

        {"line": 349, "labels": ["escalate"], "rules": {...}}

    The sparse form is detected from the first non-empty row and returned
    expanded, so callers index the result identically either way. Splitting
    those JSON rows on commas — which the dense reader would do — invents one
    "attack step" per comma: 411,865 of them on first run.
    """

    with open(path, errors="replace") as handle:
        raw = [line.rstrip("\n") for line in handle]

    first = next((row for row in raw if row.strip()), "")

    if first.lstrip().startswith("{"):
        marked = {}

        for row in raw:
            if not row.strip():
                continue

            try:
                entry = json.loads(row)
            except json.JSONDecodeError:
                continue

            marked[entry["line"] - 1] = set(entry.get("labels") or [])

        size = line_count if line_count is not None else max(marked, default=-1) + 1

        return [marked.get(index, set()) for index in range(size)]

    return [{v.strip() for v in row.split(",")} - BENIGN for row in raw]


def pair_files(directory):
    """
    (name, data path, label path or None) for every data file present.

    fetch_ait.py flattens paths, so `data/x/auth.log` lands as
    `data-x-auth.log` and its labels as `labels-x-auth.log`.
    """

    found = []

    for entry in sorted(os.listdir(directory)):
        if not entry.startswith("data-"):
            continue

        labels = os.path.join(directory, "labels-" + entry[len("data-"):])
        found.append((
            entry,
            os.path.join(directory, entry),
            labels if os.path.exists(labels) else None,
        ))

    return found


def build(directory):
    """
    Parse every routed file, keeping each event tied to its line's labels.

    Returns (events, truth, coverage) where truth maps event id -> label set
    and coverage counts labelled lines by attack step at each stage.
    """

    envelope.set_reference_time(CAPTURED)

    events = []
    truth = {}
    labelled = collections.Counter()   # attack step -> lines in the data
    parsed = collections.Counter()     # attack step -> lines that became events
    unrouted = collections.Counter()   # file -> labelled lines nothing reads
    claimed_twice = []

    for name, data_path, label_path in pair_files(directory):

        parsers = parsers_for(name)

        # The sparse label format carries only the labelled lines, so it needs
        # the data's line count to expand to the same length.
        with open(data_path, errors="replace") as handle:
            line_count = sum(1 for _ in handle)

        labels = read_labels(label_path, line_count) if label_path else None

        grouped = next((v for k, v in GROUPED.items()
                        if unrotated(name).endswith(k)), None)

        def labels_at(indices):
            """Union of the labels on the given line numbers."""

            found = set()

            for index in indices:
                if labels and index < len(labels):
                    found |= labels[index]

            return found

        def record(names, produced):
            """
            Count a unit of input and keep any event it produced tied to its
            labels. Shared by both paths below: one line per event, or several
            lines assembled into one.
            """

            for step in names:
                labelled[step] += 1

            if not produced:
                return

            event = produced[0]
            events.append(event)
            truth[event["id"]] = names

            for step in names:
                parsed[step] += 1

        if grouped:
            group_records, parse = grouped

            with open(data_path, errors="replace") as handle:
                raw = handle.readlines()

            for indices, text in group_records(raw):
                event = parse(text)
                record(labels_at(indices), [event] if event else [])

            continue

        with open(data_path, errors="replace") as handle:
            for index, line in enumerate(handle):

                line = line.rstrip("\n")

                if not line.strip():
                    continue

                names = labels_at([index])

                if not parsers:
                    # One per LINE, not one per label on it. Counting inside
                    # the label loop inflated this by however many labels each
                    # line carried.
                    for step in names:
                        labelled[step] += 1

                    unrouted[name] += 1
                    continue

                produced = [e for e in (p(line) for p in parsers) if e]

                if len(produced) > 1:
                    claimed_twice.append((name, line[:90]))

                record(names, produced)

    return events, truth, {
        "labelled": labelled,
        "parsed": parsed,
        "unrouted": unrouted,
        "claimed_twice": claimed_twice,
    }


def score(events, truth, alerts):
    """Per-detector and per-attack-step figures from one run."""

    attack_events = {i for i, names in truth.items() if names}

    # (step, event index) pairs, deduplicated. Counting one per (alert,
    # event) pair let two alerts citing the same line count it twice, and
    # per-step recall came out above 1.0 — 1.05 on org-y's brute force.
    cited_pairs = set()
    per_alert_type = collections.defaultdict(lambda: {
        "alerts": 0, "alerts_on_attack": 0, "events_cited": 0,
        "attack_events_cited": 0, "severity": collections.Counter(),
    })

    cited_events = set()

    for alert in alerts:
        kind = per_alert_type[alert["alert_type"]]
        ids = alert.get("event_ids") or []
        hits = [i for i in ids if i in attack_events]

        kind["alerts"] += 1
        kind["alerts_on_attack"] += 1 if hits else 0
        kind["events_cited"] += len(ids)
        kind["attack_events_cited"] += len(hits)
        kind["severity"][alert["severity"]] += 1

        cited_events.update(ids)

        for i in hits:
            cited_pairs.update((step, i) for step in truth[i])

    cited_by_step = collections.Counter(step for step, _ in cited_pairs)

    return {
        "alert_types": {k: dict(v, severity=dict(v["severity"]))
                        for k, v in per_alert_type.items()},
        "cited_by_step": cited_by_step,
        "cited_events": len(cited_events),
        "cited_attack_events": len(cited_events & attack_events),
        "attack_events": len(attack_events),
    }


def ratio(hit, total):
    return round(hit / total, 3) if total else None


def report(events, truth, coverage, alerts, scored):
    """Printed table. The JSON written alongside carries the same figures."""

    bar = "=" * 78
    print(f"\n{bar}\nAIT EVALUATION\n{bar}")

    by_source = collections.Counter(e["log_source"] for e in events)
    print(f"\n  events parsed      {len(events):,}   {dict(by_source)}")
    print(f"  alerts raised      {len(alerts):,}")
    print(f"  labelled lines     {sum(coverage['labelled'].values()):,}")

    if coverage["claimed_twice"]:
        print(f"\n  !! {len(coverage['claimed_twice'])} lines claimed by more than one "
              f"parser — the parsers are not disjoint")
        for name, line in coverage["claimed_twice"][:3]:
            print(f"       {name}: {line}")

    if coverage["unrouted"]:
        print("\n  labelled lines in files NO parser reads (coverage ceiling):")
        for name, count in coverage["unrouted"].most_common():
            print(f"       {count:7,}  {name}")

    # --- recall, split by where it is lost --------------------------------
    print(f"\n  {'attack step':<26} {'labelled':>9} {'parsed':>8} "
          f"{'cited':>7} {'coverage':>9} {'recall':>7}")
    print("  " + "-" * 74)

    for step, total in coverage["labelled"].most_common():
        got_parsed = coverage["parsed"][step]
        cited = scored["cited_by_step"][step]
        print(f"  {step[:26]:<26} {total:>9,} {got_parsed:>8,} {cited:>7,} "
              f"{str(ratio(got_parsed, total)):>9} {str(ratio(cited, got_parsed)):>7}")

    print("\n  coverage = fraction of labelled lines a parser consumed  (fix: parsers)")
    print("  recall   = fraction of those a detector then cited        (fix: detectors)")

    # --- precision, per detector -----------------------------------------
    print(f"\n  {'alert type':<28} {'alerts':>7} {'on attack':>10} "
          f"{'alert prec':>11} {'evt prec':>9}")
    print("  " + "-" * 74)

    for kind, row in sorted(scored["alert_types"].items(),
                            key=lambda kv: -kv[1]["alerts"]):
        print(f"  {kind[:28]:<28} {row['alerts']:>7,} {row['alerts_on_attack']:>10,} "
              f"{str(ratio(row['alerts_on_attack'], row['alerts'])):>11} "
              f"{str(ratio(row['attack_events_cited'], row['events_cited'])):>9}")

    print("\n  alert prec = alerts citing at least one labelled attack line")
    print("               (what an analyst experiences)")
    print("  evt prec   = labelled fraction of all cited events")
    print("               (flattered by one alert citing many events)")

    steps = list(coverage["labelled"])
    detected = [s for s in steps if scored["cited_by_step"][s]]
    total_attack = scored["attack_events"]

    print(f"\n{bar}")
    print(f"  STEP RECALL   {len(detected)} of {len(steps)} attack steps raised an alert"
          f"   = {ratio(len(detected), len(steps))}")
    print(f"                detected: {', '.join(detected) or 'none'}")
    print(f"  EVENT RECALL  {scored['cited_attack_events']:,} of {total_attack:,} "
          f"attack lines cited as evidence = "
          f"{ratio(scored['cited_attack_events'], total_attack)}")
    print(f"                low by construction — one alert cites one window, "
          f"not every line")
    print(bar)


# Which corpus each directory holds, for the record written beside the
# numbers. Was hardcoded to v1.1, which mislabelled the other three.
DATASETS = {
    "ait": "AIT Log Data Set v1.1 (Landauer et al., 2022)",
    "ait2": "AIT Log Data Set v2.1 (Landauer et al., 2023)",
    "webx": "Web Server Log Dataset, organization-x (MIT)",
    "weby": "Web Server Log Dataset, organization-y (MIT)",
}


def main(directory):

    # None of these corpora are this site's machines, so none of this site's
    # policy applies to them. Without this the engine asserts the owner's
    # password-only rule against servers that chose key authentication, which
    # was the only false positive it produced on all three foreign datasets.
    config.foreign_logs()

    events, truth, coverage = build(directory)

    if not events:
        raise SystemExit(
            f"no events parsed from {directory!r} — run "
            f"`python3 fetch_ait.py get <host> {directory}` first")

    alerts = run_detectors(events)
    scored = score(events, truth, alerts)

    report(events, truth, coverage, alerts, scored)

    dataset = os.path.basename(directory.rstrip("/")) or "ait"

    save(f"evaluation-{dataset}", {
        "dataset_dir": dataset,
        "dataset": DATASETS.get(dataset, dataset),
        "generated": datetime.now().isoformat(timespec="seconds"),
        "events": len(events),
        "events_by_source": dict(collections.Counter(e["log_source"] for e in events)),
        "alerts": len(alerts),
        "labelled_lines": dict(coverage["labelled"]),
        "parsed_lines": dict(coverage["parsed"]),
        "unrouted_lines": dict(coverage["unrouted"]),
        "parsers_not_disjoint": len(coverage["claimed_twice"]),
        "per_step": {
            step: {
                "labelled": total,
                "parsed": coverage["parsed"][step],
                "cited": scored["cited_by_step"][step],
                "coverage": ratio(coverage["parsed"][step], total),
                "recall": ratio(scored["cited_by_step"][step], coverage["parsed"][step]),
            }
            for step, total in coverage["labelled"].items()
        },
        "per_alert_type": scored["alert_types"],
        "steps_total": len(coverage["labelled"]),
        "steps_detected": sorted(s for s in coverage["labelled"]
                                 if scored["cited_by_step"][s]),
        "step_recall": ratio(
            sum(1 for s in coverage["labelled"] if scored["cited_by_step"][s]),
            len(coverage["labelled"])),
        "event_recall": ratio(scored["cited_attack_events"], scored["attack_events"]),
    })
    print(f"\n  written to outputs/evaluation-{dataset}.json")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "ait")
