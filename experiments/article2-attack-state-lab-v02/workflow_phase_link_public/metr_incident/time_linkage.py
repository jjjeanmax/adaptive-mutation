"""Check time-only linkage of three published timelines, using UTC metadata only."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.request import urlopen

import pymupdf

if __package__:
    from . import audit
else:
    import audit


REPORT_URL = (
    "https://cdn.openai.com/pdf/67869394-cb91-4c12-888c-5cbd85c7814c/"
    "OpenAI-Hugging-Face%20Incident-Technical-Report.pdf"
)
REPORT_SHA256 = "dd635cf6e5f39f0e1f646f08c36549090d77156ed89cbd3d733ed496648cae9c"
TOLERANCES_MIN = (0, 1, 2, 5, 10, 15, 30, 60)


def report_minutes():
    with urlopen(REPORT_URL, timeout=30) as reply:
        raw = reply.read(1_000_001)
    if sha256(raw).hexdigest() != REPORT_SHA256:
        raise ValueError("Check the report revision and the layout of its time column")
    dates = []
    counts = []
    with pymupdf.open(stream=raw, filetype="pdf") as doc:
        for index in range(31, 38):
            page = doc[index]
            column = pymupdf.Rect(0, 0, 130, page.rect.height)
            words = page.get_text("words", clip=column)
            text = " ".join(word[4] for word in words)
            stamps = re.findall(r"2026-\d\d-\d\d\s+\d\d:\d\d", text)
            counts.append(len(stamps))
            dates.extend(datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc) for s in stamps)
    if counts != [10, 12, 12, 11, 10, 9, 5] or dates != sorted(dates):
        raise ValueError("Unexpected extraction of UTC times from section X")
    return dates, counts


def overlap(offsets, agents, milestones, tolerance_min):
    margin = tolerance_min * 60
    candidates = []
    near_milestone = []
    for stamp in offsets:
        # Use the same displayed run endpoints as audit.py and extend both
        # sides of the report's one-minute time bin by the chosen margin.
        left, right = stamp - margin, stamp + 60 + margin
        count = sum(run["start"] < right and left <= run["end"] for run in agents)
        candidates.append(count)
        if any(abs(stamp - marker) <= margin for marker in milestones):
            near_milestone.append(count)
    return {
        "tolerance_minutes": tolerance_min,
        "rows_no_run": candidates.count(0),
        "rows_one_run": candidates.count(1),
        "rows_multiple_runs": sum(n > 1 for n in candidates),
        "max_candidate_runs": max(candidates),
        "rows_near_hf_milestone": len(near_milestone),
        "min_candidate_runs_in_near_rows": min(near_milestone, default=None),
    }


def summarize():
    dates, counts = report_minutes()
    chart, _, epoch = audit.study_timeline(audit.read_pinned(audit.METR_URL, audit.METR_SHA256))
    end = datetime.fromisoformat(chart["windowEnd"])
    markers, _ = audit.victim_milestones(audit.read_pinned(audit.HF_URL, audit.HF_SHA256), epoch.year)
    milestones = [(start - epoch).total_seconds() for start, _, unit, _ in markers if unit == "minute"]
    # Preserve distinct event rows in the same minute and use one fixed
    # denominator across all tolerances, regardless of observed overlaps.
    offsets = [(stamp - epoch).total_seconds() for stamp in dates if epoch <= stamp < end]
    return {
        "source_sha256": {"report": REPORT_SHA256, "chart": audit.METR_SHA256, "victim": audit.HF_SHA256},
        "report_rows_pages_32_to_38": counts,
        "report_rows": len(dates),
        "distinct_minutes": len(set(dates)),
        "metr_window_utc": [chart["windowStart"], chart["windowEnd"]],
        "metr_runs": len(chart["agents"]),
        "report_rows_in_window": len(offsets),
        "distinct_minutes_in_window": len(set(offsets)),
        "hf_minute_milestones": len(milestones),
        "hf_excluded_day_milestones": len(markers) - len(milestones),
        "sensitivity": [overlap(offsets, chart["agents"], milestones, t) for t in TOLERANCES_MIN],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare with the published aggregate")
    args = parser.parse_args()
    result = summarize()
    if args.check and result != json.loads(Path(__file__).with_suffix(".json").read_bytes()):
        raise SystemExit("Time linkage result differs from the saved aggregate")
    print(json.dumps(result, indent=2, allow_nan=False))
