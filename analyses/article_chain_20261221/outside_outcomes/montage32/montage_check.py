"""Verify object reuse in archived Montage workflows. Downloads are JSON data only."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
import json
from pathlib import Path
import re
from time import sleep
from urllib.error import URLError
from urllib.request import urlopen


HERE = Path(__file__).parent
PILOT = "dss-05d"
REVISION = "a811db7b2b4427d23a36adfaafc28b3fd2e42620"
BASE = f"https://raw.githubusercontent.com/wfcommons/WfInstances/{REVISION}/pegasus/montage/"
ROLES = ("mImgtbl", "mAdd")
CHECKS = ("equal_nonempty", "products", "duration", "graph_edge", "producer", "viewer")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def role(task):
    return task["name"].split("_ID")[0]


def photos(paths):
    return {f for f in paths if f.endswith(".fits") and not f.endswith("_area.fits")}


def index(rows):
    keyed = {x["id"]: x for x in rows}
    require(len(keyed) == len(rows), "duplicate ID")
    return keyed


def inspect(workflow, serial, groups):
    spec, run = workflow["specification"], workflow["execution"]
    tasks = index(spec["tasks"])
    executions = index(run["tasks"])
    sizes = {k: v.get("sizeInBytes", 0) for k, v in index(spec["files"]).items()}
    targets = [[k for k, t in tasks.items() if role(t) == r] for r in ROLES]
    writers, readers = defaultdict(set), defaultdict(set)
    for k, t in tasks.items():
        for path in t["outputFiles"]:
            writers[path].add(k)
        for path in t["inputFiles"]:
            readers[path].add(k)

    def edge(u, v):
        return u in tasks[v]["parents"] and v in tasks[u]["children"]

    def duration(k):
        return executions.get(k, {}).get("runtimeInSeconds") or 0

    # Candidate pairs depend on the input-output link only, not success.
    links = defaultdict(set)
    tables = {}
    for u in targets[0]:
        out = [p for p in tasks[u]["outputFiles"] if p.endswith(".tbl")]
        if len(out) == 1:
            tables[u] = out[0]
            for v in readers[out[0]]:
                if role(tasks[v]) == ROLES[1]:
                    links[u].add(v)
                    links[v].add(u)
    counts = dict(tasks=len(tasks), files=len(sizes), executed=len(executions),
                  workflow_start=bool(run.get("executedAt")),
                  task_starts=sum(bool(x.get("startedAt") or x.get("startTime"))
                                  for x in executions.values()),
                  task_ends=sum(bool(x.get("finishedAt") or x.get("endTime"))
                                for x in executions.values()),
                  runtime_count=sum(duration(k) > 0 for k in tasks),
                  run_fields=sorted({key for x in executions.values() for key in x}))
    for name, keys in zip(ROLES, targets):
        counts[name] = len(keys)
        counts[name+"_zero"] = sum(not links[k] for k in keys)
        counts[name+"_multiple"] = sum(len(links[k]) > 1 for k in keys)
    blocks = []
    used = Counter()
    for u in sorted(targets[0]):
        if len(links[u]) != 1:
            continue
        v, = links[u]
        if len(links[v]) != 1:
            continue
        table = tables[u]
        a, b = [photos(tasks[k]["inputFiles"]) for k in (u, v)]
        valid = {f for f in a & b if (sizes.get(f) or 0) > 0}
        used.update(valid)
        mosaics = photos(tasks[v]["outputFiles"])
        viewers = {w for output in mosaics for w in readers[output]
                   if role(tasks[w]) == "mViewer" and edge(v, w)}
        producers = [f for f in valid if len(writers[f]) == 1 and
                     all(edge(next(iter(writers[f])), k) for k in (u, v))]
        checks = dict(equal_nonempty=bool(valid) and a == b == valid,
                      products=(sizes.get(table) or 0) > 0 and writers[table] == {u}
                      and len(mosaics) == 1 and all((sizes.get(f) or 0) > 0
                                                   and writers[f] == {v} for f in mosaics),
                      duration=all(duration(k) > 0 for k in (u, v)),
                      graph_edge=edge(u, v), producer=len(producers) == len(valid),
                      viewer=bool(viewers))
        counters = []
        for i, k in enumerate((u, v)):
            inputs = tasks[k]["inputFiles"]
            require(all(type(sizes.get(f)) is int and sizes[f] >= 0 for f in inputs),
                    "no byte count for an input")
            total = sum(sizes[f] for f in inputs)
            digit = re.search(r"_ID(\d+)$", tasks[k]["name"])
            require(digit, "no numeric suffix")
            guesses = (int(digit[1]) % 2 == 0, len(inputs) >= 8,
                       any(f.endswith("_area.fits") for f in inputs))
            counters.append(dict(seconds=duration(k), inputs=len(inputs), bytes=total,
                                 zero_inputs=sum(sizes[f] == 0 for f in inputs),
                                 correct=[int(g == i) for g in guesses]))
            for f in valid:
                values = ((serial, f), sizes[f], len(inputs), total)
                for bins, val in zip(groups, values):
                    bins[val][i] += 1
        blocks.append(dict(shared=len(valid), table_only=len(a-b), mosaic_only=len(b-a),
                           missing_size=len(a & b)-len(valid), shared_bytes=sum(sizes[f] for f in valid),
                           viewer_count=len(viewers),
                           viewer_positive=sum(duration(w) > 0 for w in viewers),
                           table_bytes=sizes.get(table),
                           mosaic_bytes=sum(sizes[f] for f in mosaics),
                           checks=checks, sides=counters))
    counts.update(blocks=blocks, repeated=sum(n > 1 for n in used.values()),
                  unique=len(used))
    return counts


def fetch(item):
    key, (size, digest) = item
    require(re.fullmatch(r"(dss|2mass)-[0-9]+d", key) and 0 < size < 20_000_000, "source")
    for retry in range(3):
        try:
            with urlopen(BASE + f"montage-chameleon-{key}-001.json", timeout=60) as f:
                data = f.read(size+1)
            break
        except (URLError, TimeoutError):
            if retry == 2:
                raise
            sleep(2**retry)
    git_object = b"blob %d\0" % size + data
    require(len(data) == size and sha1(git_object).hexdigest() == digest, "Git blob mismatch")
    return data


def collect(sources):
    result = {}
    with ThreadPoolExecutor(3) as pool:
        for name, keys in (("pilot", [PILOT]), ("control", sorted(set(sources) - {PILOT}))):
            groups = [defaultdict(lambda: [0, 0]) for _ in range(4)]
            runs = {}
            payloads = pool.map(fetch, [(k, sources[k]) for k in keys])
            for key, raw in zip(keys, payloads):
                runs[key] = inspect(json.loads(raw)["workflow"], key, groups)
            errors = {label: sum(min(x) for x in data.values()) for label, data in
                      zip(("object", "object_bytes", "input_count", "input_bytes"), groups)}
            result[name] = dict(runs=runs, min_errors=errors)
    return result


def summarize(series):
    runs = list(series["runs"].values())
    blocks = [b for r in runs for b in r["blocks"]]
    require(all(set(b["checks"]) == set(CHECKS) for b in blocks), "incomplete checks")
    ok = [r for r in runs if len(r["blocks"]) == r["mImgtbl"] == r["mAdd"] > 0
          and all(all(b["checks"].values()) for b in r["blocks"])]
    paired = sum(b["shared"] for b in blocks)
    require(series["min_errors"]["object"] == series["min_errors"]["object_bytes"] == paired,
            "object counts do not reconcile")
    return dict(runs=len(runs), complete_runs=len(ok), blocks=len(blocks),
                valid_blocks=sum(all(b["checks"].values()) for b in blocks),
                failures={k: sum(not b["checks"][k] for b in blocks) for k in CHECKS},
                shared=paired, shared_bytes=sum(b["shared_bytes"] for b in blocks),
                times=[sum(r[k] for r in runs) for k in ("workflow_start", "task_starts",
                                                          "task_ends", "runtime_count")],
                min_errors=series["min_errors"],
                correct_tasks=[sum(s["correct"][i] for b in blocks for s in b["sides"])
                               for i in range(3)],
                **{k: sum(r[k] for r in runs) for k in ("tasks", "files", "mImgtbl", "mAdd",
                                                       "unique", "repeated")})


def read(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="recompute from all pinned sources")
    parser.add_argument("--refresh", action="store_true", help="replace local aggregates after recomputing")
    args = parser.parse_args()
    sources = read("sources.json")
    require(len(sources) == 17 and PILOT in sources, "incomplete source list")
    if args.refresh or args.online:
        computed = collect(sources)
        if args.refresh:
            for series in computed.values():
                summarize(series)
            (HERE / "aggregates.json").write_text(json.dumps(computed, indent=2) + "\n", encoding="utf-8")
    saved = read("aggregates.json")
    if args.online:
        require(computed == saved, "saved counts differ")
    for name in ("pilot", "control"):
        print(name, json.dumps(summarize(saved[name]), indent=2))


if __name__ == "__main__":
    main()
