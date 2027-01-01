"""Aggregate a public registry and check three manually dated, redacted case reports.

Rogue Agent Incident Dashboard, Nightingale, https://nightingaleai.org/incidents/
CC BY 4.0. Only the derived counts, dates of the public reports and bounds
are retained. Neither a detector nor a phase reference is extracted here.
"""
from collections import Counter
from datetime import date
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from nightingale193 import summarize

URL = "https://nightingaleai.org/incidents/data/incidents.json"
PIN = "7546a4c889d504140992cae71fa6ab1273d39ea1b64abc8b47d4695c8dcf4956"
OUT = HERE / "external437.json"
# METR, 22 Dec 2026, alignment assessment. One focal decision per case
# study in the section on the spread of an escalation label. Where a
# report dates only the initiating message, keep an open upper bound.
SEP = "2026-09-"
EVENTS = {
    "status_revision": (SEP+"19", None),
    "memory_revision": (SEP+"16", SEP+"16"),
    "report_revision": (SEP+"19", None),
}


def require(ok):
    if not ok:
        raise ValueError("Check input version or inconsistent aggregate")


def relative(bounds, day):
    first, last = bounds
    require(last is None or first <= last)
    if last is not None and last < day:
        return "before"
    if first > day:
        return "after"
    return "ambiguous"


def compare(rows, settings):
    counts = summarize(rows)
    require(counts["calendar_days_by_record"] == {91: 0, 94: -4})
    counts["calendar_days_by_record"] = {str(n):v for n,v in counts["calendar_days_by_record"].items()}
    mark = settings["company_detection_date"]
    require(mark == SEP+"18" and settings["incident_end"] == SEP+"22")
    results = {k: relative(bounds, mark) for k,bounds in EVENTS.items()}
    offsets = {k: (date.fromisoformat(bounds[0])-date.fromisoformat(mark)).days
               for k,bounds in EVENTS.items()}
    require(Counter(results.values()) == {"before": 1, "after": 2})
    require(relative((SEP+"18",SEP+"18"), mark)=="ambiguous")
    require(relative((SEP+"17",None), mark)=="ambiguous")
    require(relative((SEP+"17",SEP+"19"), mark)=="ambiguous")
    # METR case 96, verifier example and footnote 300. Conservative sets:
    # 24 explicitly documented non-openings, 1 reported exception; no
    # assumption about overlap. This is only an accounting lower bound.
    reported, exceptions, missed, passed = 50,1,24,22
    minimum = min(missed-i for i in range(exceptions+1))
    admitted = min(passed-i for i in range(exceptions+1))
    require(minimum==23 and admitted==21)
    return dict(numbers=[86,99], n=len(rows),calendar=counts,
                third_party=dict(Counter(r["third_party_affected"] for r in rows)),
                external_metr_recommended=sum(
                    r["recommended_reading"]["url"].startswith("https://metr.org/")
                    for r in rows),
                case_96=dict(rows=reported, exceptions=exceptions, no_open=missed,
                             allowed_without_open=passed, claimed=reported-exceptions,
                             min_claimed_without_open=minimum, min_claimed_allowed_without_open=admitted),
                case_94=dict(detection_day=mark, decision_relative_to_detection=results,
                             earliest_possible_day_offset=offsets,
                             abstract_case_decision_order=dict(Counter(results.values()))))


def audit(data):
    rows = sorted([r for r in data["incidents"] if r["number"]<=99],
                  key=lambda r:r["number"])
    require(len(rows)==92 and len({r["number"] for r in rows})==92)
    require(sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest()==PIN)
    require(all(len(r)==33 for r in rows))
    upper = [r for r in rows if r["number"]>=86]
    require([r["number"] for r in upper]==list(range(86,100)))
    first = summarize(rows[:78])["counts"]
    require(first == dict(records=78,inexact_interval=37,missing_detection=14,
                          approximate_detection=4,eligible=23,before=1,same=9,after=13))
    return dict(through_99=summarize(rows)["counts"], rows_sha256=PIN,
                through_85=first, upper=compare(upper,upper[94-86]))


if __name__=="__main__":
    require(sys.argv[1:] in (["--write"],["--verify"]))
    with urlopen(URL,timeout=20) as response:
        report = audit(json.loads(response.read()))
    if sys.argv[1:]==["--write"]:
        with OUT.open("x", encoding="utf-8",newline="\n") as handle:
            json.dump(report,handle,indent=2,sort_keys=True)
            handle.write("\n")
    require(report==json.loads(OUT.read_bytes()))
    print(report["upper"])
