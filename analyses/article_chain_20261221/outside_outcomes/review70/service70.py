"""Passive analysis of UCI 498. No ticket, staff or requester values are exported."""
from collections import Counter, defaultdict, namedtuple
import csv
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

URL = "https://archive.ics.uci.edu/static/public/498/incident+management+process+enriched+event+log.zip"
SOURCE = "incident_event_log.csv"
ZIP_SHA = "6294e29a311647306bfdfc85783f7df66517c197b9cd49aa5ee36ba9c525d1d6"
CSV_SHA = "fd184bbfd62329cfe093e99da2ea7071905f2ead91900b448eb2635870821bef"
Event = namedtuple("Event", "minute version state user group rejects reassigned resolution closed")


def verify(ok):
    if not ok:
        raise ValueError("unrecognized data or inconsistent calculation")


def read_zip(raw):
    verify(hashlib.sha256(raw).hexdigest() == ZIP_SHA)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        data = archive.read(SOURCE)
    verify(hashlib.sha256(data).hexdigest() == CSV_SHA)
    return data


def minute(value):
    if value == "?":
        return None
    d, t = value.split()
    day, month, year = map(int, d.split("/"))
    h, m = map(int, t.split(":"))
    return datetime(year, month, day, h, m).toordinal()*1440 + h*60 + m


def parse(data):
    cases = defaultdict(list)
    with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig", newline="") as file:
        for row in csv.DictReader(file):
            cases[row["number"]].append(Event(
                minute(row["sys_updated_at"]), int(row["sys_mod_count"]), row["incident_state"],
                row["assigned_to"], row["assignment_group"], int(row["reopen_count"]),
                int(row["reassignment_count"]), minute(row["resolved_at"]), minute(row["closed_at"])))
    return cases


def assignment(row):
    return None if "?" in (row.group,row.user) else (row.group,row.user)


def observation(prior, target):
    if not prior:
        return "absent"
    if assignment(prior) is None or assignment(target) is None:
        return "unknown"
    if assignment(prior) == assignment(target):
        return "same"
    return "different"


def analyze(cases):
    stats = Counter()
    groups = defaultdict(Counter)
    waits = []
    for rows in cases.values():
        stats["tickets"] += 1
        stats["events"] += len(rows)
        stats["closure_constant"] += len({x.closed for x in rows}) == 1
        stats["resolution_constant"] += len({x.resolution for x in rows}) == 1
        if len({x.version for x in rows}) != len(rows):
            stats["duplicate_version"] += 1
            continue
        seq = sorted(rows, key=lambda x:x.version)
        start = seq[0].minute
        stats["closure_future"] += seq[0].closed > start
        stats["resolution_future"] += seq[0].resolution is not None and seq[0].resolution > start
        if any(x.minute > y.minute or x.rejects > y.rejects for x,y in zip(seq,seq[1:])):
            stats["conflict"] += 1
            continue
        j = next((i for i,x in enumerate(seq) if x.state == "Resolved"), None)
        if j is None:
            stats["no_resolved"] += 1
            continue
        target = seq[j]
        verify(target.rejects == 0)
        stats["evaluated"] += 1
        history = [x for x in seq[:j] if x.minute < target.minute]
        # Never use the final resolution date, closure date or later review in the input.
        same_minute = len(history) < j
        prior = history[-1] if history else None
        original = next((x for x in history if assignment(x)), None)
        current = observation(prior, target)
        initial = observation(original, target) if prior and assignment(prior) else current
        rejection = next((x for x in seq[j+1:] if x.rejects > target.rejects), None)
        rejected = rejection is not None
        complete = all(x.version == i for i,x in enumerate(seq))
        stats["same_minute"] += same_minute
        stats["continuous"] += complete
        stats["rejected"] += rejected
        if rejected:
            verify(rejection.minute > target.minute)
            waits.append(rejection.minute - target.minute)
            stats["resumed_active"] += rejection.state == "Active"
            stats["revisited"] += any(x.state=="Resolved" and x.version>rejection.version for x in seq)
            stats["more_than_once"] += seq[-1].rejects > 1
        groups["prior"][current] += 1
        if rejected:
            groups["rejected_by_prior"][current] += 1
        if current in ("same", "different"):
            verify(initial in ("same", "different"))
            for key, include in (("paired", True), ("continuous_no_tie", complete and not same_minute)):
                if include:
                    groups[key][initial + "_" + current] += 1
        if rejected:
            after = next((x for x in seq[j+1:] if x.version>=rejection.version and x.state=="Resolved"), None)
            groups["next_resolution"][observation(target, after) if after else "not_seen"] += 1
    waits.sort()
    return dict(counts=dict(stats), groups={k:dict(v) for k,v in groups.items()},
                rejection_minutes=dict(minimum=waits[0],median=waits[(len(waits)-1)//2],
                                       maximum=waits[-1],over_hour=sum(t>60 for t in waits)))


if __name__ == "__main__":
    result = analyze(parse(read_zip(Path(sys.argv[1]).read_bytes())))
    verify(result == json.loads(Path(__file__).with_name("results.json").read_bytes()))
    print(json.dumps(result, indent=2))
