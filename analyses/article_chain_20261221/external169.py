"""Audit of assignment linkage on paired Cobalt/Darshan records from ALCF Theta.

The input is public, preselected and retrospective. No incident labels, arrival
times, individual read intervals, predictions or requests to live systems.
"""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tarfile
from typing import NamedTuple

BASE = Path(__file__).resolve().parent
SOURCE = "https://doi.org/10.5281/zenodo.10890074"
PIN = "19a6d1fd9dd0a2a762091decec836d17f5c8b72517b0e261454ff8f60a7d1a29"
YEAR = "FiveDatasetGeneration/processed_datasets/theta2022_all.yaml"
YEAR_PIN = "6c423875189b2572872819ab8689a811d4fa9ac0405c678b3f1dfc3cc37dfc4b"
PLOT = re.compile(r"FiveDatasetGeneration/time_plots/(\d+)\.svg")


def require(ok):
    if not ok:
        raise ValueError("unexpected record or data revision")


def stamp(raw):
    # Reproduce the notebook's numerical conversion of a naive pandas Timestamp.
    return int(datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


class Job(NamedTuple):
    key: int
    queued: int
    start: int
    end: int
    requested: int
    first: int
    stop: int


def year_table(raw):
    """Parse only the fixed fields of the pinned export, without YAML execution."""
    require(sha256(raw).hexdigest() == YEAR_PIN)
    data, _ = raw.decode("utf-8").split("\npreload:")
    head, *entries = data.split("\n- category: ")
    require(head == "---\njobs:")
    jobs = {}
    for entry in entries:
        fields = re.findall(r"^  (\w+): (.+)$", entry, re.MULTILINE)
        nested = re.findall(r"^  (?:- |  )(\w+): (.+)$", entry, re.MULTILINE)
        f, sub = dict(fields), dict(nested)
        require(len(f) == len(fields) and len(sub) == len(nested))
        require(f["runsCount"] == "1" and sub["id"] == "0")
        j = Job(int(f["id"]), stamp(f["submissionTime"].strip("'")),
                stamp(f["startTime"].strip("'")), stamp(f["endTime"].strip("'")),
                int(f["walltimeSeconds"]), int(sub["dStartTime"]), int(sub["dEndTime"])+1)
        require(j.key not in jobs and j.queued < j.start < j.end and j.first < j.stop
                and j.requested > 0 and j.queued < j.first)
        jobs[j.key] = j
    require(len(jobs) == 5083)
    return jobs


def probe(jobs):
    """Candidate filter uses only reservation start and duration requested at submission.

    'first' is the query time, supplied retrospectively by Darshan. Retain all
    reservations until requested expiry. Score without admitting completion time.
    """
    starts = sorted((j.start, j.key, j.requested) for j in jobs)
    require(len({j.key for j in jobs}) == len(jobs))
    live = {}
    k = 0
    c = Counter(n=len(jobs))
    for j in sorted(jobs, key=lambda x:x.first):
        t = j.first
        while k < len(starts) and starts[k][0] < t:
            start, key, duration = starts[k]
            live[key] = (start, start+duration)
            k += 1
        live = {key:v for key,v in live.items() if t < v[1]}
        c["with_id"] += int(j.key in live)
        c["peak_candidates"] = max(c["peak_candidates"], len(live))
        if not live:
            c["none"] += 1
            continue
        if len(live) == 1:
            c["single"] += 1
            c["single_correct"] += int(j.key in live)
        else:
            c["multiple"] += 1
        latest = max(v[0] for v in live.values())
        options = [key for key,v in live.items() if v[0] == latest]
        if len(options) > 1:
            c["latest_tied"] += 1
        elif options[0] == j.key:
            c["latest_correct"] += 1
        else:
            c["latest_wrong"] += 1
    require(c["single"] + c["multiple"] + c["none"] == c["n"])
    require(c["latest_tied"] + c["latest_correct"] + c["latest_wrong"] + c["none"] == c["n"])
    return c


def bounds(jobs):
    c = Counter(n=len(jobs))
    for j in jobs:
        c["start_before_first"] += int(j.start < j.first)
        c["whole_span_inside"] += int(j.start <= j.first < j.stop <= j.end)
        c["first_before_start"] += int(j.first < j.start)
        c["stop_after_end"] += int(j.stop > j.end)
        c["stop_after_requested"] += int(j.stop > j.start + j.requested)
        c["release_before_end"] += int(j.stop < j.end)
        c["released_while_reservation_active_s"] += max(0, j.end - max(j.start, j.stop))
        c["prework_s"] += max(0, min(j.first,j.end) - j.start)
        c["reservation_s"] += j.end - j.start
    return c


def invert(x, start, end):
    """Accept an integer second only when the plotted coordinate matches exactly."""
    require(start < end)
    scale = 1740/(end-start)
    def draw(t):
        return t*scale + 30 - scale*start
    t = start + round((x-30)/scale)
    require(draw(t) == x and draw(t-1) < x < draw(t+1))
    return t


def plot_table(key, raw):
    text = raw.decode("utf-8")
    info = re.findall(r">(\d+) - Run from (.*?) to (.*?) \(.*?-- (\d+) darshan",text)
    require(len(info) == 1)
    job, begin, end, size = info[0]
    start, stop = stamp(begin), stamp(end)
    path = re.findall(r'<path d="M([^,]+),(\d+) L([^,]+),(\d+)" [^>]+stroke-width="4"', text)
    require(int(job) == key and len(path) == int(size))
    spans = []
    for pos,(x1,y1,x2,y2) in enumerate(path):
        require(int(y1) == 48 + 6*pos and y1 == y2)
        a,b = (invert(float(x), start, stop) for x in (x1,x2))
        require(a < b)
        spans.append((a,b))
    return start, stop, spans


def occupied(spans):
    """Grouped transitions. End at t never overlaps a new start at t."""
    delta = Counter()
    for a,b in spans:
        require(a < b)
        delta[a] += 1
        delta[b] -= 1
    require(bool(delta))
    c = Counter(records=len(spans),envelope_s=max(delta)-min(delta))
    prev = min(delta)
    n = 0
    for t,change in sorted(delta.items()):
        c["busy_s"] += (t-prev)*int(n > 0)
        c["parallel_s"] += (t-prev)*int(n > 1)
        c["gaps"] += int(n == 0 and prev < t)
        n += change
        c["peak"] = max(n,c["peak"])
        prev = t
    require(n == 0)
    c["gap_s"] = c["envelope_s"] - c["busy_s"]
    c["same_bounds"] = sum(v for v in Counter(spans).values() if v > 1)
    c["same_start"] = sum(v for v in Counter(a for a,_ in spans).values() if v > 1)
    return c


def aggregate(spans_by_key):
    out = Counter(jobs=len(spans_by_key))
    for spans in spans_by_key.values():
        counts = occupied(spans)
        out["jobs_with_gaps"] += int(counts["gap_s"] > 0)
        out["jobs_with_parallel"] += int(counts["parallel_s"] > 0)
        out["jobs_with_same_bounds"] += int(counts["same_bounds"] > 0)
        out["max_parallel"] = max(out["max_parallel"],counts.pop("peak"))
        out.update(counts)
    return out


def audit(path):
    with path.open("rb") as stream:
        require(sha256(stream.read()).hexdigest() == PIN)
        stream.seek(0)
        with tarfile.open(fileobj=stream,mode="r:gz") as archive:
            jobs = year_table(archive.extractfile(YEAR).read())
            plots = {}
            common = {}
            for entry in archive:
                m = PLOT.fullmatch(entry.name)
                if m is None:
                    continue
                key = int(m[1])
                require(key not in plots and entry.isfile())
                a,b,spans = plot_table(key, archive.extractfile(entry).read())
                plots[key] = spans
                if key in jobs:
                    j = jobs[key]
                    require((a,b,min(x for x,_ in spans),max(y for _,y in spans)) ==
                            (j.start,j.end,j.first,j.stop))
                    common[key] = spans
    require(len(plots)==31 and len(common)==13)
    rows = list(jobs.values())
    # Retrospective sensitivity only. Extend every end and advance every start.
    broadened = {i:[(a-1,b+1) for a,b in spans] for i,spans in plots.items()}
    return dict(source=SOURCE,sha256=PIN,year_sha256=YEAR_PIN,
                assignment=probe(rows),bounds=bounds(rows),plots=aggregate(plots),
                plots_in_year=aggregate(common),incident_validation=None,
                plus_minus_one_s=aggregate(broadened),
                plus_minus_one_in_year=aggregate({i:broadened[i] for i in common}),
                per_read_accuracy=None,decision_latency=None)


if __name__ == "__main__":
    result = audit(Path(sys.argv[1]))
    target = BASE / "external169.json"
    if sys.argv[2:] == ["--write"]:
        with target.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write("\n")
    else:
        require(len(sys.argv)==2 and json.loads(target.read_text("utf-8"))==result)
    print(json.dumps(result,indent=2,sort_keys=True))
