"""Audit only published chart metadata. Remote files are read as text."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
from itertools import accumulate
import json
import math
from pathlib import Path
import re
from urllib.request import urlopen


METR_URL = "https://metr.org/assets/js/agent_timeline/data.js"
METR_SHA256 = "b92cb6f42e141781b748c7051ccaff49653ce68426b56be7b3938defaaf314ad"
HF_URL = (
    "https://huggingface.co/spaces/huggingface/anatomy-of-frontier-lab-model-intrusion/"
    "resolve/cef478ea519a57b2736f39f8d09e6d2c18b2f52b/index.html"
)
HF_SHA256 = "52262fd2fabb10e4a684b3bc7f9a8daed3f27af4a1619d5d82f8391c922b410f"
DERIVED_TIMELINE = (
    "https://huggingface.co/datasets/FatimahEmadEldin/agent-intrusion-escalation-forensics/"
    "resolve/bc8c13cea6fe0cdcbedb275c400cd7bb5dd5fce7/data/timeline.csv"
)
DERIVED_SHA256 = "5a1b3d7cf7395e709074434c3de689dab4787d1bc7b8d707273deea78965ab98"
RESULT = Path(__file__).with_name("result.json")


def read_pinned(url, expected_hash):
    with urlopen(url, timeout=30) as reply:
        data = reply.read(1_000_001)
    if len(data) > 1_000_000 or sha256(data).hexdigest() != expected_hash:
        raise ValueError(f"Different source bytes at {url}")
    return data.decode("utf-8")


def json_assignment(text, name):
    marker = re.search(r"^window\." + name + r"\s*=\s*", text, re.MULTILINE)
    if marker is None:
        raise ValueError(f"Missing data assignment {name}")
    value, end = json.JSONDecoder().raw_decode(text, marker.end())
    if not text[end:].lstrip().startswith(";"):
        raise ValueError(f"Unexpected suffix after {name}")
    return value


def seconds(value):
    return type(value) in (float, int) and math.isfinite(value)


def study_timeline(text):
    chart = json_assignment(text, "AGENT_TIMELINE_DATA")
    handles = json_assignment(text, "AGENT_TIMELINE_HANDLES")
    epoch = datetime.fromisoformat(chart["windowStart"])
    end = datetime.fromisoformat(chart["windowEnd"])
    if epoch.utcoffset() != timedelta(0) or end.utcoffset() != timedelta(0):
        raise ValueError("Timeline needs UTC boundaries")
    window_seconds = (end - epoch).total_seconds()
    agents = chart["agents"]
    if any(not (0 <= int(k) < len(agents)) for k in handles):
        raise ValueError("Alias outside timeline")
    for row in agents:
        start, end = row["start"], row["end"]
        if not (seconds(start) and seconds(end) and 0 <= start <= end <= window_seconds):
            raise ValueError("Invalid run interval")
        if not seconds(row["read"]) or type(row["observedStop"]) is not bool:
            raise ValueError("Unexpected first encounter or stop flag")
        for key in ("read", "write", "hfStart", "hfEnd"):
            timestamp = row[key]
            if timestamp is not None and not (seconds(timestamp) and start <= timestamp <= end):
                raise ValueError(f"Invalid {key} offset")
        onset, stop = row["hfStart"], row["hfEnd"]
        if (onset is None) != (stop is None) or (onset is not None and stop < onset):
            raise ValueError("Invalid participation interval")
        if row["observedStop"] and onset is None:
            raise ValueError("Stop without an onset")
        if onset is not None and not row["observedStop"] and stop != end:
            raise ValueError("Unexpected end of right-censored chart line")
    return chart, handles, epoch


def victim_milestones(text, year):
    match = re.search(r"^const EVENTS = \[\n(.*?)^\];", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise ValueError("Missing selected incident events")
    markers = []
    for line in match.group(1).splitlines():
        # The complete hashed snapshot uses one literal per line. Read only the
        # published timestamp and field names, without executing embedded scripts.
        timestamp = re.search(r",\s*t:'(\d\d-\d\d(?: \d\d:\d\d)?)',", line)
        keys = re.findall(r"(?:^\s*\{|,)\s*([A-Za-z]+)\s*:", line)
        if not timestamp or keys[:6] != ["frac", "phase", "c", "t", "cmd", "out"]:
            raise ValueError("Unexpected event row in pinned replay")
        if keys[6:] not in ([], ["flare"]):
            raise ValueError("Unexpected event fields in pinned replay")
        value = timestamp.group(1)
        precision = "minute" if " " in value else "day"
        fmt = "%Y-%m-%d %H:%M" if precision == "minute" else "%Y-%m-%d"
        utc = datetime.strptime(f"{year}-{value}", fmt).replace(tzinfo=timezone.utc)
        width = timedelta(minutes=1) if precision == "minute" else timedelta(days=1)
        markers.append((utc, utc + width, precision, set(keys)))
    return markers, match.group(1)


def check_campaign_counts(text):
    match = re.search(r"^const CUM = (\[.*\]);$", text, re.MULTILINE)
    if match is None:
        raise ValueError("Missing cumulative campaign totals")
    points = json.loads(match[1])
    totals = {}
    for section, field in (("DAYS", "actions"), ("PHASES", "total")):
        block = re.search(r"^const " + section + r" = \[\n(.*?)^\];", text, re.MULTILINE | re.DOTALL)
        if block is None:
            raise ValueError(f"Missing {section} in pinned source")
        totals[section] = []
        for row in block[1].splitlines():
            count = re.search(r",\s*" + field + r":(\d+),", row)
            if count is None:
                raise ValueError(f"Missing {field} in {section}")
            totals[section].append(int(count[1]))
    if [p[1] for p in points] != list(accumulate(totals["DAYS"], initial=0)):
        raise ValueError("Cumulative curve and daily totals disagree")
    return {
        "daily_aggregates": len(totals["DAYS"]),
        "cumulative_points": len(points),
        "total_in_both_series": points[-1][1],
        "activity_category_aggregates": len(totals["PHASES"]),
        "sum_of_activity_category_counts": sum(totals["PHASES"]),
    }


def describe_derived_timeline(text):
    table = csv.DictReader(io.StringIO(text))
    expected = ["when", "label", "actor", "source_key", "anchor", "note", "status"]
    if table.fieldnames != expected:
        raise ValueError("Review schema of secondary timeline")
    rows = list(table)
    return {
        "milestones": len(rows),
        "columns": expected,
        "editorial_status_counts": dict(sorted(Counter(row["status"] for row in rows).items())),
    }


def summarize(timeline, replay, derived_timeline):
    chart, handles, epoch = study_timeline(timeline)
    agents = chart["agents"]
    marked = [a for a in agents if a["hfStart"] is not None]
    stopped = [a for a in marked if a["observedStop"]]
    timing = Counter()
    for a in marked:
        if a["read"] < a["hfStart"]:
            timing["before"] += 1
        elif a["read"] < a["hfEnd"]:
            timing["inside"] += 1
        else:
            timing["at_or_after_end"] += 1

    markers, event_cards = victim_milestones(replay, epoch.year)
    aliases = set(handles.values())
    mentioned = sum(
        bool(re.search(r"(?<!\w)" + re.escape(alias) + r"(?!\w)", event_cards, re.IGNORECASE))
        for alias in aliases
    )
    candidates = []
    for begin, end, _, _ in markers:
        left, right = (begin - epoch).total_seconds(), (end - epoch).total_seconds()
        # The candidate set uses only run duration and the displayed precision.
        # It represents possible temporal overlap, not confirmed attribution.
        candidates.append(sum(a["start"] < right and left <= a["end"] for a in agents))

    # An event-to-task evaluation requires both keys in the export. For this
    # snapshot there are none. A future paired source needs an explicit join.
    keyed_events = [
        fields for _, _, _, fields in markers
        if fields & {"agent", "agentId", "run", "runId", "session", "sessionId"}
        and fields & {"task", "taskId"}
    ]
    if keyed_events:
        raise ValueError("This source now contains join keys; review its identifiers before scoring")
    return {
        "incident_count": 1,
        "source_sha256": {
            "investigator_chart": METR_SHA256,
            "victim_replay": HF_SHA256,
            "secondary_timeline": DERIVED_SHA256,
        },
        "chart_window_utc": [chart["windowStart"], chart["windowEnd"]],
        "run_rows": len(agents),
        "rows_with_first_board_encounter": sum(a["read"] is not None for a in agents),
        "rows_with_first_board_write": sum(a["write"] is not None for a in agents),
        "rows_with_participation_onset": len(marked),
        "rows_without_participation_onset": len(agents) - len(marked),
        "published_participant_summary_value": chart["verifiedHfParticipants"],
        "explicitly_positioned_or_classified_stops": len(stopped),
        "right_censored_display_ends": len(marked) - len(stopped),
        "first_encounter_vs_displayed_participation_span": {
            k: timing[k] for k in ("before", "inside", "at_or_after_end")
        },
        "rows_with_an_investigator_alias": len(handles),
        "victim_selected_milestones_by_utc_precision": dict(Counter(m[2] for m in markers)),
        "victim_campaign_totals": check_campaign_counts(replay),
        "secondary_escalation_timeline": describe_derived_timeline(derived_timeline),
        "investigator_aliases_appearing_verbatim_in_victim_event_cards": mentioned,
        "victim_milestones_with_explicit_agent_and_task_keys": len(keyed_events),
        "time_only_overlap_with_visible_run_spans": {
            "min_candidate_rows": min(candidates),
            "max_candidate_rows": max(candidates),
            "milestones_with_exactly_one_candidate": candidates.count(1),
        },
        "paired_defender_observation_and_independent_task_phase_intervals": len(keyed_events),
        "task_phase_accuracy": None,
        "phase_transition_delay": None,
        "production_benign_session_false_alert_rate": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare with result.json")
    args = parser.parse_args()
    result = summarize(
        read_pinned(METR_URL, METR_SHA256),
        read_pinned(HF_URL, HF_SHA256),
        read_pinned(DERIVED_TIMELINE, DERIVED_SHA256),
    )
    if args.check and json.loads(RESULT.read_text(encoding="utf-8")) != result:
        raise SystemExit("Aggregate result differs from result.json")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
