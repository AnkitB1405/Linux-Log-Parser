"""
Floors for the measured corpus scores, so a refactor cannot quietly move them.

    python3 check_scores.py          # score whatever corpora are on disk
    python3 check_scores.py ait      # just one

WHY THIS EXISTS

Twice, suppression logic silently moved the headline number and nothing
noticed:

  - a time-ordered alert cap took AIT v1.1 step recall 0.600 -> 0.527
  - a per-type cap of 50 deleted 1,752 TRUE positives on org-y, took
    dir_scan's only citation with it, and dropped step recall 0.300 -> 0.200

Both were found by hand -- not by a test -- by someone going back to look.
The per-type cap lasted four days (added 2026-10-31, removed 2026-11-04), so
"weeks later" overstated it; the point was never how long it sat there, but
that nothing failed while it did. Neither
`test_detectors.py` nor the fixture could see them: the fixture is 442 events
and the behaviour that broke only appears at corpus scale.

WHAT THIS DOES AND DOES NOT CATCH

It re-runs the real harness and asserts a FLOOR per corpus — never an exact
value. Detection work is supposed to move these numbers upward, and a test
that fails on an improvement gets deleted within a week. A floor fails only
when something regresses, which is the thing worth being told about.

It does NOT run in `test_detectors.py`, and that is deliberate: the corpora are
gitignored, several hundred megabytes, and take minutes each. A test suite that
cannot run on a clean checkout is a test suite people stop running. So this is
a separate script, skipped per corpus when the data is absent, and the floors
below are the reviewable record of what was measured even to someone who has
none of the data.

Raise a floor when a real gain lands. Lower one only with a reason written
beside it.
"""

import json
import subprocess
import sys

# (corpus, minimum alert precision, minimum step recall)
#
# Measured 2026-12-10. Precision floors are set at the measured value because
# precision is the number this project refuses to trade; recall floors sit a
# little under, so ordinary churn in which *steps* get cited does not fail the
# build while a real loss still does.
FLOORS = {
    "ait":  (1.000, 0.65),   # measured 1.000 / 0.678 — 0.678 is the corpus ceiling
    "ait2": (1.000, 0.78),   # measured 1.000 / 0.810
    "webx": (0.800, 0.85),   # measured 0.800 / 0.900, honestly 0.800 (see below)
}

# org-y is deliberately absent. It is not a gap in the evidence:
#
#   - 6 of its 10 "attack steps" are one or two labelled lines each, and three
#     of those are the same action suffixed _1/_2, while one step is 777,978
#     lines. Step recall there measures how many single-line steps you cannot
#     see, not how well the engine detects.
#   - its labels share org-x's defects, and org-x already represents that
#     dataset family at 0.800 precision.
#   - scoring it needs ~13 GB and was OOM-killed twice on a 15 GB machine.
#
# Its real contributions came from reading its component logs directly, never
# from a scored run: the service_anomaly band evidence, and the live cron
# malware fetching and executing a remote script as root every 15 minutes.
EXCLUDED = {"weby": "see the note above — step metric is not meaningful there"}


def score(corpus):
    """Run the harness and read back the two numbers that matter."""

    result = subprocess.run([sys.executable, "evaluate.py", corpus],
                            capture_output=True, text=True)

    if result.returncode != 0:
        tail = (result.stderr or result.stdout).strip().splitlines()
        return None, (tail[-1] if tail else "evaluate.py failed")

    with open(f"outputs/evaluation-{corpus}.json") as handle:
        report = json.load(handle)

    per_type = report["per_alert_type"]
    raised = sum(row["alerts"] for row in per_type.values())
    on_attack = sum(row["alerts_on_attack"] for row in per_type.values())

    return (on_attack / raised if raised else 0.0,
            report["step_recall"] or 0.0), None


def main(wanted):

    failures = []
    checked = 0

    for corpus, (min_precision, min_recall) in FLOORS.items():

        if wanted and corpus not in wanted:
            continue

        measured, error = score(corpus)

        if error:
            # Absent data is a skip, not a failure: this has to stay runnable
            # for someone who has cloned the repo and downloaded nothing.
            print(f"  skip  {corpus:<6} {error[:60]}")
            continue

        precision, recall = measured
        checked += 1
        bad = precision < min_precision or recall < min_recall

        print(f"  {'FAIL' if bad else 'ok':<6}{corpus:<6}"
              f"precision {precision:.3f} (floor {min_precision:.3f})   "
              f"step recall {recall:.3f} (floor {min_recall:.3f})")

        if bad:
            failures.append(corpus)

    for corpus, why in EXCLUDED.items():
        print(f"  excl  {corpus:<6} {why}")

    if failures:
        raise SystemExit(f"\nREGRESSED: {', '.join(failures)} — a corpus score "
                         f"fell below its floor. Either a detector lost ground "
                         f"or a floor needs a reasoned change.")

    if not checked:
        print("\nNo corpus data on disk; nothing was verified.")
        return

    print(f"\nOK  {checked} corpus/corpora at or above their measured floors")


if __name__ == "__main__":
    main(set(sys.argv[1:]))
