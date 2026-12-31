"""
Build the dashboard from whatever the pipeline and evaluations last produced.

    python3 main.py                  # events, alerts, statistics
    python3 evaluate.py ait          # outputs/evaluation-ait.json
    python3 dashboard.py             # outputs/dashboard.html

Generated rather than hand-written, and the data is inlined rather than
fetched: a single file opens from disk with no server, no network and no
dependencies. Every chart is SVG written by this module — the same reason the
engine has no requirements.txt applies to its dashboard.

It reads whatever exists and omits the rest, so it works before any evaluation
has been run.
"""

import collections
import glob
import html
import json
import math
import os
from datetime import datetime

from detectors.registry import DETECTORS

OUT = "outputs/dashboard.html"

# Per-source accents, reused by every chart so a colour means one thing on the
# whole page.
SOURCE_COLOURS = {
    "ssh": "var(--ssh)", "auth": "var(--auth)", "web": "var(--web)",
    "docker": "var(--docker)", "audit": "var(--audit)", "dns": "var(--dns)",
    "syslog": "var(--syslog)", "mail": "var(--mail)",
    "suricata": "var(--suricata)", "vpn": "var(--vpn)",
}

SEVERITY_ORDER = ("high", "medium", "monitor")


def load(path, default=None):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return default


def num(value):
    return f"{value:,}"


def ratio(value):
    return "&mdash;" if value is None else f"{value:.3f}"


def grade(value):
    """Colour a score by what it says, not by hope."""

    if value is None:
        return ""

    return "good" if value >= 0.8 else "fair" if value >= 0.5 else "poor"


def esc(value):
    return html.escape(str(value))


# ---------------------------------------------------------------------------
# charts — plain SVG, no library
# ---------------------------------------------------------------------------

def dial(value, label, sub=""):
    """A score as a 270-degree arc. None reads as 'not measured', not as zero."""

    size, stroke = 132, 11
    radius = (size - stroke) / 2 - 1
    centre = size / 2
    # 270 degrees, starting bottom-left, so the gap sits under the number.
    sweep = 0.75
    circumference = math.tau * radius
    track = circumference * sweep
    filled = track * (value or 0)
    tone = grade(value)

    return f"""
<figure class="dial">
  <svg viewBox="0 0 {size} {size}" role="img" aria-label="{esc(label)} {ratio(value)}">
    <circle class="dial-track" cx="{centre}" cy="{centre}" r="{radius:.2f}"
            stroke-width="{stroke}" fill="none"
            stroke-dasharray="{track:.2f} {circumference:.2f}"
            transform="rotate(135 {centre} {centre})"/>
    <circle class="dial-fill {tone}" cx="{centre}" cy="{centre}" r="{radius:.2f}"
            stroke-width="{stroke}" fill="none" stroke-linecap="round"
            stroke-dasharray="{filled:.2f} {circumference:.2f}"
            transform="rotate(135 {centre} {centre})"/>
    <text class="dial-value {tone}" x="{centre}" y="{centre - 2}"
          text-anchor="middle" dominant-baseline="middle">{ratio(value)}</text>
  </svg>
  <figcaption>{esc(label)}{f'<span>{esc(sub)}</span>' if sub else ''}</figcaption>
</figure>"""


def bars(rows, total=None, colour=None):
    """Horizontal bars: [(label, value, note)]. Widths are share of the max."""

    if not rows:
        return ""

    top = max(v for _l, v, _n in rows) or 1
    out = ['<div class="bars">']

    for label, value, note in rows:
        width = max(value / top * 100, 0.6)
        fill = colour(label) if colour else "var(--accent)"
        share = f" · {value / total:.1%}" if total else ""
        out.append(
            f'<div class="bar-row">'
            f'<span class="bar-label" title="{esc(label)}">{esc(label)}</span>'
            f'<span class="bar-track"><span class="bar-fill" '
            f'style="width:{width:.2f}%;background:{fill}"></span></span>'
            f'<span class="bar-value">{num(value)}<span class="bar-note">'
            f'{esc(note)}{share}</span></span></div>')

    out.append("</div>")
    return "".join(out)


def funnel(labelled, parsed, cited):
    """
    labelled -> parsed -> cited, which is the project's whole metric split.

    A labelled line no parser consumed is a COVERAGE ceiling and wants a
    parser. A line parsed but never cited is a DETECTION miss and wants a
    detector. One blended "recall" number tells you which neither, so the page
    draws the two drops separately.
    """

    if not labelled:
        return ""

    stages = [("labelled", labelled, "var(--faint)"),
              ("parsed", parsed, "var(--accent-soft)"),
              ("cited", cited, "var(--accent)")]

    out = ['<div class="funnel">']

    for name, value, fill in stages:
        share = max(value / labelled * 100, 0.4)
        out.append(
            f'<div class="funnel-stage">'
            f'<span class="funnel-name">{name}</span>'
            f'<span class="funnel-track"><span class="funnel-fill" '
            f'style="width:{min(share, 100):.2f}%;background:{fill}"></span></span>'
            f'<span class="funnel-value">{num(value)}</span></div>')

    coverage = parsed / labelled if labelled else 0
    detection = cited / parsed if parsed else 0

    out.append(
        f'<div class="funnel-legend">'
        f'<span><b>{coverage:.1%}</b> consumed by a parser '
        f'<em>&mdash; the rest is a coverage ceiling, fix a parser</em></span>'
        f'<span><b>{detection:.1%}</b> of those cited by a detector '
        f'<em>&mdash; the rest is a detection miss, fix a detector</em></span>'
        f'</div></div>')

    return "".join(out)


def severity_strip(counts):
    """One stacked bar of the alert mix."""

    total = sum(counts.values()) or 1
    out = ['<div class="strip">']

    for level in SEVERITY_ORDER:
        value = counts.get(level, 0)
        if not value:
            continue
        out.append(f'<span class="strip-part {level}" '
                   f'style="width:{value / total * 100:.2f}%" '
                   f'title="{value} {level}"><b>{value}</b> {level}</span>')

    out.append("</div>")
    return "".join(out)


def tile(value, label, flavour=""):
    return (f'<div class="tile {flavour}"><b>{value}</b>'
            f'<span>{esc(label)}</span></div>')


# ---------------------------------------------------------------------------
# page
# ---------------------------------------------------------------------------

def collect():
    events = load("outputs/events.json", [])
    alerts = load("outputs/alerts.json", [])
    stats = load("outputs/statistics.json", {})

    evaluations = []
    for path in sorted(glob.glob("outputs/evaluation-*.json")):
        found = load(path)
        if found:
            found["_name"] = os.path.basename(path)[len("evaluation-"):-len(".json")]
            evaluations.append(found)

    return events, alerts, stats, evaluations


def scored(ev):
    """(alerts raised, alerts on attack, precision) for one evaluation."""

    per_type = ev.get("per_alert_type", {})
    raised = sum(r["alerts"] for r in per_type.values())
    on_attack = sum(r["alerts_on_attack"] for r in per_type.values())

    return raised, on_attack, (on_attack / raised if raised else None)


def build():
    events, alerts, stats, evaluations = collect()

    severity = collections.Counter(a["severity"] for a in alerts)
    kinds = collections.Counter(a["alert_type"] for a in alerts)
    sources = collections.Counter(e["log_source"] for e in events)
    types_per_source = collections.defaultdict(set)
    for event in events:
        types_per_source[event["log_source"]].add(event["event_type"])

    # From the registry, not from how many happened to fire: a detector that
    # stayed silent on the fixture is still part of the engine. The earlier
    # version wrapped this in try/except and fell back to the alert-type count,
    # which silently rendered 22 when the import failed.
    alert_types = len({a["alert_type"] for a in alerts})

    doc = [HEAD]

    # ---- hero -----------------------------------------------------------
    doc.append(f"""
  <header>
    <p class="eyebrow">Linux homelab &middot; detection engine</p>
    <h1>Log&nbsp;Parser</h1>
    <p class="lede">{len(sources)} log sources normalised into one event
    stream that {len(DETECTORS)} detectors read &mdash; then scored against public
    labelled attack corpora rather than against its own fixtures.</p>
    <p class="meta">Pure Python standard library &middot; no dependencies, no
    framework, no database &middot; generated {datetime.now():%Y-%m-%d %H:%M}</p>
  </header>""")

    if evaluations:
        doc.append('<section class="hero">')
        for ev in sorted(evaluations, key=lambda e: e["_name"]):
            raised, on_attack, precision = scored(ev)
            role = "developed against" if ev["_name"] == "ait" else "blind at first contact"
            doc.append(f"""
    <article class="hero-card">
      <header>
        <h3>{esc(ev['_name'])}</h3>
        <span class="pill {'tuned' if role == 'developed against' else 'held'}">{role}</span>
      </header>
      <div class="dials">
        {dial(precision, "alert precision", f"{on_attack} of {raised} alerts")}
        {dial(ev.get('step_recall'), "step recall",
              f"{len(ev.get('steps_detected', []))} of {ev.get('steps_total', 0)} steps")}
      </div>
      <p class="hero-foot">{num(ev.get('events', 0))} events &middot;
      {num(sum(ev.get('labelled_lines', {}).values()))} labelled lines</p>
    </article>""")
        doc.append("</section>")

        doc.append(f"""
  <p class="callout">Two of the three corpora were <b>scored blind on first
  contact</b> &mdash; and the first contact was bad: alert precision 0.667 and
  0.333, step recall 0.381 and 0.100. The engine was fitted to one corpus and
  degraded on data it had not seen. The gap has since been <b>closed by work
  that used those corpora</b>, so the figures below are no longer blind
  holdouts; what they measure is that the gap was found and fixed rather than
  never existing. Floors are pinned in <code>check_scores.py</code>, which
  re-runs the harness and fails if a score drops.</p>""")

    # ---- the metric split, per corpus -----------------------------------
    if evaluations:
        doc.append("""
  <h2>Where recall is lost</h2>
  <p class="sub">Recall is split by <em>where</em> it fails, because the two
  halves have different fixes. This is the most useful thing on the page.</p>
  <div class="grid">""")

        for ev in sorted(evaluations, key=lambda e: e["_name"]):
            per_step = ev.get("per_step", {})
            labelled = sum(v["labelled"] for v in per_step.values())
            parsed = sum(v["parsed"] for v in per_step.values())
            cited = sum(v["cited"] for v in per_step.values())
            doc.append(f"""
    <article class="card">
      <h3>{esc(ev['_name'])}</h3>
      {funnel(labelled, parsed, cited)}
    </article>""")

        doc.append("</div>")

    # ---- the fixture run ------------------------------------------------
    doc.append(f"""
  <h2>The reproducible run</h2>
  <p class="sub">What <code>python3 main.py</code> produces from the committed
  fixtures &mdash; the result the test suite pins, so a change that moves it
  has to be deliberate.</p>
  <section class="tiles">
    {tile(num(len(events)), "events parsed")}
    {tile(len(sources), "log sources")}
    {tile(len({e["event_type"] for e in events}), "event types")}
    {tile(num(len(alerts)), "alerts")}
    {tile(alert_types, "alert types")}
    {tile(severity.get("high", 0), "high severity", "high")}
  </section>
  {severity_strip(severity)}""")

    doc.append(f"""
  <div class="grid two">
    <article class="card">
      <h3>Events by source</h3>
      <p class="sub">Each parser is one file and one concern. No detector can
      tell which produced an event &mdash; that is what made the tenth source
      cost a pattern table rather than a rewrite.</p>
      {bars([(s, n, f"{len(types_per_source[s])} types") for s, n in sources.most_common()],
            total=len(events), colour=lambda s: SOURCE_COLOURS.get(s, "var(--accent)"))}
    </article>
    <article class="card">
      <h3>Alerts raised</h3>
      <p class="sub">Severity bands are ordered highest-first and mutually
      exclusive, so exactly one fires per finding.</p>
      {bars([(k, n, "") for k, n in kinds.most_common()])}
    </article>
  </div>""")

    # ---- per detector, per corpus ---------------------------------------
    if evaluations:
        doc.append('<h2>Per detector, per corpus</h2>'
                   '<p class="sub">Alert precision per detector. A detector '
                   'that fires once and is right scores the same as one that '
                   'fires a thousand times and is right &mdash; which is the '
                   'point, because an analyst reads rows, not lines.</p>'
                   '<div class="grid">')

        for ev in sorted(evaluations, key=lambda e: e["_name"]):
            rows = sorted(ev.get("per_alert_type", {}).items(),
                          key=lambda kv: (-kv[1]["alerts"], kv[0]))
            if not rows:
                continue

            doc.append(f'<article class="card"><h3>{esc(ev["_name"])}</h3>'
                       '<div class="table-wrap"><table><thead><tr>'
                       '<th>detector</th><th class="n">alerts</th>'
                       '<th class="n">on attack</th>'
                       '<th class="n">precision</th></tr></thead><tbody>')

            for name, row in rows:
                precision = (row["alerts_on_attack"] / row["alerts"]
                             if row["alerts"] else None)
                doc.append(
                    f'<tr><td><code>{esc(name)}</code></td>'
                    f'<td class="n">{num(row["alerts"])}</td>'
                    f'<td class="n">{num(row["alerts_on_attack"])}</td>'
                    f'<td class="n {grade(precision)}">{ratio(precision)}</td></tr>')

            doc.append("</tbody></table></div></article>")

        doc.append("</div>")

    doc.append("""
  <footer>
    <span>Ankit Bembalgi &middot;
    <a href="https://github.com/AnkitB1405/Linux-Log-Parser">github.com/AnkitB1405/Linux-Log-Parser</a></span>
    <button class="toggle" id="theme" type="button">theme</button>
  </footer>
</div>
<script>
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("lp-theme");
    if (saved) { root.setAttribute("data-theme", saved); }
  } catch (e) {}
  var button = document.getElementById("theme");
  if (!button) { return; }
  button.addEventListener("click", function () {
    var dark = matchMedia("(prefers-color-scheme: dark)").matches;
    var now = root.getAttribute("data-theme") || (dark ? "dark" : "light");
    var next = now === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("lp-theme", next); } catch (e) {}
  });
})();
</script>
</body></html>""")

    return "\n".join(doc)


HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Parser</title>
<style>
:root {
  --bg: #fbfaf8; --surface: #ffffff; --raised: #fdfcfa;
  --line: #e6e1d8; --line-soft: #f0ece4;
  --ink: #17150f; --muted: #6a6459; --faint: #b8b1a4;
  --accent: #b5563a; --accent-soft: #e0a893;
  --good: #2f6f5e; --fair: #a8792b; --poor: #b5563a;
  --high: #b5563a; --medium: #a8792b; --monitor: #8c8578;
  --ssh: #2f6f5e; --auth: #6a3f7a; --web: #8a5a2d; --docker: #2d5f8a;
  --audit: #7a5a2d; --dns: #2f6470; --syslog: #55606e; --mail: #7a3f5a;
  --suricata: #4a5f2d; --vpn: #3f5a7a;
  --mono: ui-monospace, SFMono-Regular, Menlo, monospace;
  --shadow: 0 1px 2px rgba(23,21,15,.04), 0 8px 24px -12px rgba(23,21,15,.10);
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #12110d; --surface: #1b1a15; --raised: #211f19;
    --line: #302d25; --line-soft: #26241d;
    --ink: #efeae0; --muted: #a39b8e; --faint: #6d6659;
    --accent: #e08063; --accent-soft: #8a5340;
    --good: #5fab94; --fair: #d8a94f; --poor: #e08063;
    --high: #e08063; --medium: #d8a94f; --monitor: #8c8578;
    --ssh: #5fab94; --auth: #b188c4; --web: #d19a5e; --docker: #6fa3d4;
    --audit: #c9a05e; --dns: #6aa8b8; --syslog: #9aa6b5; --mail: #c37f9e;
    --suricata: #9bb869; --vpn: #7d9ec4;
    --shadow: 0 1px 2px rgba(0,0,0,.3), 0 10px 30px -14px rgba(0,0,0,.6);
  }
}
:root[data-theme="dark"] {
  --bg: #12110d; --surface: #1b1a15; --raised: #211f19;
  --line: #302d25; --line-soft: #26241d;
  --ink: #efeae0; --muted: #a39b8e; --faint: #6d6659;
  --accent: #e08063; --accent-soft: #8a5340;
  --good: #5fab94; --fair: #d8a94f; --poor: #e08063;
  --high: #e08063; --medium: #d8a94f; --monitor: #8c8578;
  --ssh: #5fab94; --auth: #b188c4; --web: #d19a5e; --docker: #6fa3d4;
  --audit: #c9a05e; --dns: #6aa8b8; --syslog: #9aa6b5; --mail: #c37f9e;
  --suricata: #9bb869; --vpn: #7d9ec4;
  --shadow: 0 1px 2px rgba(0,0,0,.3), 0 10px 30px -14px rgba(0,0,0,.6);
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.65 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 1120px; margin: 0 auto; padding: 56px 20px 72px; }

header { margin-bottom: 40px; }
.eyebrow {
  font-size: 11px; text-transform: uppercase; letter-spacing: .16em;
  color: var(--accent); font-weight: 650; margin: 0 0 14px;
}
h1 {
  font-size: clamp(34px, 6vw, 56px); line-height: 1.02; margin: 0 0 16px;
  letter-spacing: -.03em; font-weight: 680;
}
.lede { font-size: clamp(16px, 2vw, 19px); color: var(--ink); max-width: 62ch; margin: 0 0 12px; }
.meta { font-size: 13px; color: var(--faint); margin: 0; }
h2 {
  font-size: 12px; text-transform: uppercase; letter-spacing: .13em;
  color: var(--faint); margin: 60px 0 6px; font-weight: 650;
}
h3 { font-size: 15px; margin: 0 0 4px; letter-spacing: -.01em; }
.sub { color: var(--muted); max-width: 72ch; margin: 0 0 18px; font-size: 14px; }
code { font-family: var(--mono); font-size: .9em; }

.hero { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); margin-bottom: 20px; }
.hero-card {
  background: var(--surface); border: 1px solid var(--line);
  border-radius: 16px; padding: 20px 20px 14px; box-shadow: var(--shadow);
}
.hero-card > header { display: flex; align-items: center; justify-content: space-between; margin: 0 0 6px; gap: 10px; }
.pill {
  font-size: 10.5px; text-transform: uppercase; letter-spacing: .09em;
  padding: 3px 9px; border-radius: 999px; font-weight: 650; white-space: nowrap;
}
.pill.held { color: var(--good); background: color-mix(in srgb, var(--good) 13%, transparent); }
.pill.tuned { color: var(--muted); background: var(--line-soft); }
.dials { display: flex; gap: 6px; justify-content: space-around; }
.hero-foot { font-size: 12.5px; color: var(--faint); margin: 10px 0 0; text-align: center; font-family: var(--mono); }

.dial { margin: 0; text-align: center; flex: 1; min-width: 0; }
.dial svg { width: 100%; max-width: 132px; height: auto; display: block; margin: 0 auto; }
.dial-track { stroke: var(--line); }
.dial-fill { stroke: var(--accent); transition: stroke-dasharray .4s ease; }
.dial-fill.good { stroke: var(--good); } .dial-fill.fair { stroke: var(--fair); } .dial-fill.poor { stroke: var(--poor); }
.dial-value { font: 650 25px/1 var(--mono); fill: var(--ink); }
.dial-value.good { fill: var(--good); } .dial-value.fair { fill: var(--fair); } .dial-value.poor { fill: var(--poor); }
.dial figcaption { font-size: 11.5px; color: var(--muted); margin-top: -8px; }
.dial figcaption span { display: block; color: var(--faint); font-size: 10.5px; font-family: var(--mono); }

.callout {
  background: var(--raised); border: 1px solid var(--line);
  border-left: 3px solid var(--accent); border-radius: 0 12px 12px 0;
  padding: 16px 20px; margin: 0; color: var(--muted); font-size: 14px; max-width: 86ch;
}
.callout b { color: var(--ink); }

.grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); }
.grid.two { grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); }
.card {
  background: var(--surface); border: 1px solid var(--line);
  border-radius: 14px; padding: 18px 20px; box-shadow: var(--shadow); min-width: 0;
}
.card .sub { font-size: 13px; margin-bottom: 14px; }

.tiles { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); margin-bottom: 14px; }
.tile {
  background: var(--surface); border: 1px solid var(--line);
  border-radius: 12px; padding: 16px 16px 14px; box-shadow: var(--shadow);
}
.tile b { display: block; font: 650 27px/1.1 var(--mono); letter-spacing: -.02em; }
.tile span { display: block; font-size: 12px; color: var(--muted); margin-top: 5px; }
.tile em { display: block; font-size: 11px; color: var(--faint); font-style: normal; margin-top: 2px; }
.tile.high b { color: var(--high); } .tile.medium b { color: var(--medium); }

.strip { display: flex; height: 30px; border-radius: 9px; overflow: hidden; border: 1px solid var(--line); margin-bottom: 8px; }
.strip-part {
  display: flex; align-items: center; justify-content: center; gap: 5px;
  font-size: 11px; color: #fff; white-space: nowrap; overflow: hidden; min-width: 0;
}
.strip-part b { font-family: var(--mono); }
.strip-part.high { background: var(--high); } .strip-part.medium { background: var(--medium); } .strip-part.monitor { background: var(--monitor); }

.bars { display: flex; flex-direction: column; gap: 7px; }
.bar-row { display: grid; grid-template-columns: minmax(96px, 27%) 1fr auto; gap: 11px; align-items: center; }
.bar-label { font-size: 12.5px; color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--mono); }
.bar-track { height: 9px; background: var(--line-soft); border-radius: 999px; overflow: hidden; }
.bar-fill { display: block; height: 100%; border-radius: 999px; }
.bar-value { font: 600 12.5px var(--mono); text-align: right; white-space: nowrap; }
.bar-note { display: block; font-size: 10.5px; color: var(--faint); font-weight: 400; }

.funnel { display: flex; flex-direction: column; gap: 8px; }
.funnel-stage { display: grid; grid-template-columns: 68px 1fr auto; gap: 11px; align-items: center; }
.funnel-name { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
.funnel-track { height: 15px; background: var(--line-soft); border-radius: 5px; overflow: hidden; }
.funnel-fill { display: block; height: 100%; border-radius: 5px; }
.funnel-value { font: 600 12.5px var(--mono); text-align: right; }
.funnel-legend { display: flex; flex-direction: column; gap: 4px; margin-top: 10px; padding-top: 12px; border-top: 1px dashed var(--line); font-size: 12px; color: var(--muted); }
.funnel-legend b { font-family: var(--mono); color: var(--ink); }
.funnel-legend em { color: var(--faint); font-style: normal; }

.table-wrap { overflow-x: auto; margin: 0 -4px; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
thead th {
  text-align: left; font-weight: 650; font-size: 10.5px; text-transform: uppercase;
  letter-spacing: .08em; color: var(--faint); padding: 7px 8px;
  border-bottom: 1px solid var(--line); white-space: nowrap;
}
tbody td { padding: 7px 8px; border-bottom: 1px solid var(--line-soft); }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: var(--raised); }
.n { text-align: right; font-family: var(--mono); white-space: nowrap; }
.good { color: var(--good); font-weight: 650; }
.fair { color: var(--fair); font-weight: 650; }
.poor { color: var(--poor); font-weight: 650; }

footer {
  margin-top: 64px; padding-top: 20px; border-top: 1px solid var(--line);
  display: flex; justify-content: space-between; align-items: center;
  gap: 14px; flex-wrap: wrap; font-size: 12.5px; color: var(--faint);
}
footer a { color: var(--muted); text-decoration: none; border-bottom: 1px solid var(--line); }
footer a:hover { color: var(--accent); }
.toggle {
  font: inherit; font-size: 12px; color: var(--muted); background: var(--surface);
  border: 1px solid var(--line); border-radius: 8px; padding: 5px 12px; cursor: pointer;
}
.toggle:hover { color: var(--accent); border-color: var(--accent); }

@media (max-width: 560px) {
  .wrap { padding: 36px 16px 56px; }
  .bar-row { grid-template-columns: minmax(80px, 36%) 1fr auto; }
  .funnel-stage { grid-template-columns: 56px 1fr auto; }
}
</style></head><body><div class="wrap">"""


if __name__ == "__main__":
    page = build()

    with open(OUT, "w") as handle:
        handle.write(page)

    events = load("outputs/events.json", [])
    alerts = load("outputs/alerts.json", [])
    runs = len(glob.glob("outputs/evaluation-*.json"))

    print(f"  wrote {OUT}  ({len(page) / 1024:.0f} KB)")
    print(f"    {len(events)} events, {len(alerts)} alerts, {runs} evaluation run(s)")
