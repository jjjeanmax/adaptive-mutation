"""Calendar and set bounds from the published 23andMe findings. No user data.

python -I -B external429.py           # verify bundled arithmetic
python -I -B external429.py --online  # also verify published OPC anchors in RAM
"""
import argparse
from datetime import date, timedelta
import html
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen


OPC = ("https://www.priv.gc.ca/en/opc-actions-and-decisions/"
       "investigations/investigations-into-businesses/2025/pipeda-2025-001/")
ICO = "https://ico.org.uk/media2/kclbljpo/23andme-penalty-notice.pdf"

# Joint OPC/ICO findings, par. 20-21, 25, 32-33. Accounts and people respectively.
ACCOUNTS, EARLY, ADDITIONAL_SEPTEMBER = 18_222, 9_974, 4_364
ORIGINAL_DOWNLOADS, REVISED_DOWNLOADS = 18, 4


def published():
    """Sanity-check the joint report. The UK PDF dates are transcribed separately."""
    with urlopen(Request(OPC, headers={"User-Agent": "Lab02-public-bulletin-audit"}),
                 timeout=20) as f:
        page = f.read(1_000_001)
    if len(page) > 1_000_000:
        raise ValueError("unexpected page size")
    body = " ".join(html.unescape(re.sub(r"<[^>]*>", "", page.decode())).split())
    anchors = [
        f"September 20, 2023, in which {ACCOUNTS:,} customers",
        f"May 16, 2023, during which {EARLY:,} accounts",
        f"an additional {ADDITIONAL_SEPTEMBER:,} accounts",
        "on July 6, 2023", "On August 10, 2023", "on October 5, 2023",
        "October 9, 2023", "October 1, 2023",
        f"the {ORIGINAL_DOWNLOADS} identified and notified",
        "four individuals worldwide", "independently verified these figures",
    ]
    for anchor in anchors:
        if anchor not in body:
            raise ValueError("Review published report at " + OPC + " for " + anchor)


def day(mmdd):
    return date.fromisoformat("2023-" + mmdd)


def collection_periods():
    # ICO paragraphs 97-100. Unite overlapping or adjacent ranges to avoid
    # double-counting Aug 27-28, Aug 29, and Aug 28-Sep 3. Dates inclusive.
    citations = [("05-01", "05-16"), ("06-11", "06-16"), ("08-27", "08-28"),
                 ("08-29", "08-29"), ("08-28", "09-03"), ("09-20", "09-20")]
    spans = []
    for lo, hi in sorted((day(a), day(b)) for a, b in citations):
        if spans and lo <= spans[-1][1] + timedelta(days=1):
            spans[-1] = (spans[-1][0], max(hi, spans[-1][1]))
        else:
            spans.append((lo, hi))
    return spans


def calculate():
    # Joint findings par. 89, 93, 101. Closing the August ticket: ICO par. 240.
    checkpoints = {"platform_event": "07-06", "customer_portal": "08-10",
                   "ticket_closed": "08-18", "october_notice": "10-01",
                   "incident_confirmed": "10-05", "sessions_terminated": "10-09"}
    spans = collection_periods()
    result = {}
    for key, text in checkpoints.items():
        t = day(text)
        if day("05-16") < t < day("09-01"):
            # Conditional on distinct accounts as described by OPC par. 20-25.
            low, high = ADDITIONAL_SEPTEMBER, ACCOUNTS - EARLY
        elif t > day("09-20"):
            low, high = 0, 0
        else:
            raise ValueError("insufficient date resolution")
        before = sum(hi < t for lo, hi in spans)
        after = sum(lo > t for lo, hi in spans)
        if before + after != len(spans):
            raise ValueError("check within-day ambiguity")
        result[key] = dict(
            calendar_day=t.isoformat(), first_access_after_range=[low, high],
            upper_percent=round(100*high/ACCOUNTS, 2),
            collection_spans_before=before, collection_spans_after=after,
            days_to_next_collection_span=min(((lo-t).days for lo, _ in spans if lo > t),
                                             default=None),
            calendar_days_since_final_span_end=((t-spans[-1][1]).days if t > spans[-1][1]
                                                else None),
        )
    a, b = ORIGINAL_DOWNLOADS, REVISED_DOWNLOADS
    # Both estimates refer to persons in the worldwide table, not event counts.
    overlaps = range(min(a, b)+1)
    changes = [a+b-2*j for j in overlaps]
    return dict(direct_accounts=ACCOUNTS, early_accounts=EARLY,
                additional_september_accounts=ADDITIONAL_SEPTEMBER,
                unassigned_to_two_bursts=ACCOUNTS-EARLY-ADDITIONAL_SEPTEMBER,
                collection_spans=[[lo.isoformat(), hi.isoformat()] for lo, hi in spans],
                checkpoints=result,
                download_estimates_people=[a, b],
                possible_symmetric_difference_people=[min(changes), max(changes)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--online", action="store_true")
    if parser.parse_args().online:
        published()
    obj = calculate()
    path = Path(__file__).with_suffix(".json")
    if path.exists() and json.loads(path.read_text(encoding="utf-8")) != obj:
        raise ValueError("result differs from saved aggregates")
    print(json.dumps(obj, sort_keys=True, indent=2))
