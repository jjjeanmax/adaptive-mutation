"""Check what the public Elastic visit table can support. No event payloads are used."""
import argparse
import json
from pathlib import Path
import re
from urllib.request import urlopen


SOURCE = "https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection"
HEADERS = ["Host role", "Cumulative alerting time", "Visits", "Recorded prevention"]
DENIALS = {"Individual actions denied": True, "No behavior denies": False}
HERE = Path(__file__).parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def extract(html):
    """Project just the host summary and the denominator for one peak hour."""
    tables = [t for t in re.findall(r"<table\b[^>]*>(.*?)</table>", html, re.S)
              if HEADERS[1] in t]
    require(len(tables) == 1, "expected one host summary")
    rows = []
    for line in re.findall(r"<tr\b[^>]*>(.*?)</tr>", tables[0], re.S):
        cells = re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", line, re.S)
        rows.append([" ".join(re.sub(r"<[^>]*>", " ", c).split()) for c in cells])
    require(rows and rows[0] == HEADERS, "changed schema, recheck task and phase fields")
    hosts = []
    for _, span, visits, prevention in rows[1:]:
        duration = re.fullmatch(r"(?:(\d+)h )?(\d+)m", span)
        require(duration and int(duration[2]) < 60 and prevention in DENIALS, "host row")
        hosts.append([60 * int(duration[1] or 0) + int(duration[2]), int(visits), DENIALS[prevention]])
    text = " ".join(re.sub(r"<[^>]*>", " ", html.split("</article>")[0]).split())
    for clause in ("four suspected agentic attack sessions", "gap between consecutive alerts exceeded 30 minutes",
                   "30 visits accounted for 36 hours and 54 minutes", "No host isolation was recorded"):
        require(clause in text, "study scope changed")
    peak = re.search(r"At the peak hour on one IIS host, ([\d,]+) of ([\d,]+) behavior alerts carried an ID", text)
    require(peak, "peak hour missing")
    return {"columns": rows[0], "hosts": hosts,
            "peak_hour": [int(v.replace(",", "")) for v in peak.groups()]}


def audit(data):
    require(data["columns"] == HEADERS, "recheck eligibility after schema change")
    hosts = data["hosts"]
    require(len(hosts) == 8, "eight host rows")
    for minutes, visits, denied in hosts:
        require(type(minutes) is int and minutes >= 0 and type(visits) is int and visits > 0
                and type(denied) is bool, "host counts")
    require(sum(h[1] for h in hosts) == 30 and sum(h[0] for h in hosts) == 2214,
            "reported totals disagree")
    marked, total = data["peak_hour"]
    require(type(marked) is int and type(total) is int and 0 <= marked <= total and total > 0,
            "peak counts")
    groups = {}
    for value, name in ((True, "denial_recorded"), (False, "no_denial_recorded")):
        selected = [h for h in hosts if h[2] == value]
        groups[name] = dict(hosts=len(selected), visits=sum(h[1] for h in selected),
                            minutes=sum(h[0] for h in selected))
    # Conditional on each recorded denial belonging to a counted visit,
    # it can occur in just one or in every visit to the corresponding host.
    denied = groups["denial_recorded"]
    # A tag in the current record is a necessary, not sufficient, condition
    # only for a policy that explicitly requires that tag in that record.
    return dict(by_host_status=groups,
                conditional_visits_with_recorded_denial=[denied["hosts"], denied["visits"]],
                one_peak_hour=dict(alerts=total, missing_tag=total-marked,
                                   explicit_tag_only_ceiling=[marked, total]),
                task_phase_accuracy=None, timely_phase_accuracy=None, protective_effect=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "aggregates.json").read_text(encoding="utf-8"))
    if args.online:
        with urlopen(SOURCE, timeout=30) as response:
            public = extract(response.read(4_000_000).decode("utf-8"))
        require(public == saved, "public summaries changed")
    print(json.dumps(audit(saved), indent=2))


if __name__ == "__main__":
    main()
