"""Read bounded public CI metadata in memory, retain only summary statistics."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median
import sys
from urllib.error import HTTPError, URLError
from urllib.request import urlopen
import zlib

BASE = "https://firefox-ci-tc.services.mozilla.com/api/queue/v1/"
GROUPS = ("eGRmEwo3SimC2v85R-Fslw", "Ku4HB4wbRuarWOr90T2Fcw")
LIMIT = 2 * 1024**2
DELAYS = (1, 10, 50, 100, 249, 250)
ID = re.compile(r"[A-Za-z0-9_-]{22}")
META = re.compile(rb"^\[taskcluster (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z)\] (.*)$")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def millis(stamp):
    check(type(stamp) is str and stamp.endswith("Z"), "utc")
    delta = datetime.fromisoformat(stamp) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    check(delta.microseconds % 1000 == 0, "timestamp precision")
    return (delta.days*86400 + delta.seconds)*1000 + delta.microseconds//1000


def fetch(url, limit):
    with urlopen(url, timeout=16) as response:
        raw = response.read(limit + 1)
        if raw[:2] == b"\x1f\x8b":
            z = zlib.decompressobj(31)
            data = z.decompress(raw, limit + 1)
            return data[:limit], not z.eof or len(data) > limit
        return raw[:limit], len(raw) > limit


def group_ids(gid):
    check(gid in GROUPS, "group")
    raw, capped = fetch(BASE + "task-group/" + gid + "/list?limit=24", LIMIT)
    check(not capped, "oversize group")
    group = json.loads(raw)["tasks"]
    check(len(group) == 24, "cohort count")
    ids = []
    statuses = []
    for item in group:
        status = item["status"]
        tid = status["taskId"]
        check(status["taskGroupId"] == gid and item["task"]["taskGroupId"] == gid
              and ID.fullmatch(tid) and tid not in ids, "invalid binding")
        ids.append(tid)
        statuses.append(status)
    return ids, statuses


def markers(data, capped, tid):
    tags = {}
    if capped:
        data = data.rpartition(b"\n")[0]
    for line in data.splitlines():
        # Retain no command text, application output, names or worker identities.
        if not line.startswith(b"[taskcluster "):
            continue
        found = META.fullmatch(line)
        if not found:
            continue
        value = found[2]
        if value.startswith(b"Task ID: "):
            if "id" in tags or value.split()[2:3] != [tid.encode("ascii")]:
                if "C" in tags:
                    tags.pop("E", None)
                    tags["end_invalid"] = True
                    break
                return "bad_id", {}
            tags["id"] = True
        elif value == b"=== Task Starting ===":
            if "id" not in tags:
                return "missing_id", {}
            if "B" in tags:
                if "C" not in tags:
                    return "repeated_start", {}
                tags.pop("E", None)
                tags["end_invalid"] = True
                break
            tags["B"] = millis(found[1].decode("ascii"))
        elif value.startswith(b"Executing command ") and "C" not in tags:
            if "B" not in tags or "E" in tags:
                return "out_of_order", {}
            tags["C"] = millis(found[1].decode("ascii"))
        elif value == b"=== Task Finished ===":
            if "E" in tags:
                tags.pop("E")
                tags["end_invalid"] = True
                break
            tags["E"] = millis(found[1].decode("ascii"))
    for name in ("id", "B", "C"):
        if name not in tags:
            return "missing_" + name, tags
    if tags["C"] < tags["B"]:
        return "reversed", tags
    return "usable", tags


def observations(gid):
    ids, statuses = group_ids(gid)
    rows = []
    for pos, (tid, status) in enumerate(zip(ids, statuses, strict=True), 1):
        row = dict(pos=pos)
        rows.append(row)
        attempts = [run for run in status["runs"] if run["runId"] == 0]
        if len(attempts) != 1:
            row["issue"] = "missing_run"
            continue
        run, = attempts
        for key, name in (("P", "scheduled"), ("S", "started"), ("R", "resolved")):
            if run.get(name):
                row[key] = millis(run[name])
        try:
            url = BASE + "task/" + tid + "/runs/0/artifacts/public/logs/live_backing.log"
            data, row["capped"] = fetch(url, LIMIT)
            row["issue"], tags = markers(data, row["capped"], tid)
            row.update(tags)
        except HTTPError as exc:
            row["issue"] = "http_" + str(exc.code)
        except (URLError, TimeoutError, OSError, zlib.error):
            row["issue"] = "transport"
        if pos % 8 == 0:
            print(gid, pos, flush=True)
    return ids, rows


def summary(values):
    if not values:
        return {"n": 0}
    return dict(n=len(values), low=min(values), median=median(values), high=max(values))


def aggregate(gid, ids, rows):
    items = [r for r in rows if r["issue"] == "usable"]
    end = [r for r in rows if "C" in r and "E" in r and r["C"] <= r["E"]]
    result = dict(group=gid, n=len(rows), coverage=Counter(r["issue"] for r in rows),
                  capped=sum(r.get("capped", False) for r in rows), ends=len(end),
                  selection=sha256(json.dumps(ids).encode()).hexdigest(),
                  start_pairs=sha256(json.dumps([(r["pos"], r["B"], r["C"]) for r in items]).encode()).hexdigest())
    gaps = [r["C"]-r["B"] for r in items]
    result["lead_ms"] = summary(gaps)
    result["sensitivity"] = {}
    for d in DELAYS:
        counts = {}
        for label, offset in (("nominal", 0), ("lower", -1), ("upper", 1)):
            for loss in (False, True):
                hits = sum(d < min(250, gap + offset) and (not loss or r["pos"] % 4 != 0) for r, gap in zip(items, gaps, strict=True))
                counts[label + ("_lost" if loss else "")] = hits
        result["sensitivity"][str(d)] = counts
    for earlier, later in ("PB", "PC", "SB", "SC", "ER"):
        pool = end if earlier == "E" else items
        delta = [r[later]-r[earlier] for r in pool if earlier in r and later in r]
        threshold = 250 if earlier == "E" else 0
        result[earlier+later] = dict(**summary(delta), above=sum(x>threshold for x in delta),
            lower=sum(x>threshold+1000 for x in delta), upper=sum(x>threshold-1000 for x in delta))
    delta = [r["C"] - r["S"] for r in items if "S" in r]
    result["premature_at_1ms"] = dict(n=len(delta), nominal=sum(x>1 for x in delta),
                                      lower=sum(x>1001 for x in delta), upper=sum(x>-999 for x in delta))
    return result


def main():
    here = Path(__file__).with_name("results379.json")
    write = sys.argv[1:] == ["--write"]
    check(not write or not here.exists(), "preserve existing results")
    results = [aggregate(group, *observations(group)) for group in GROUPS]
    if write:
        with here.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(results, out, sort_keys=True, indent=2)
            out.write("\n")
    else:
        check(results == json.loads(here.read_text("utf8")), "source changed")
    print([x["coverage"] for x in results])


if __name__ == "__main__":
    main()
