"""Reproduce the two public Prow cohorts. Read metadata in memory, print aggregates only."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hashlib import sha256
import json
import re
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


ROOT = "https://storage.googleapis.com/storage/v1/b/kubernetes-ci-logs/o"
CASES = (
    (145357, "8150971952", "2138370359731163136",
     "12410e1198e123e7aa5f6e6cf6f61030fbd29301a2545a87dfa4c0085fcc7f91"),
    (145502, "8201419396", "2138286479539965952",
     "6a529f13ffb69306ace5abb1890de92f33b412f704abbbd76a566013fd2d1aef"),
)
FILES = ("prowjob.json", "started.json", "finished.json", "podinfo.json")
SLICES = (5, 60, 300, 600)


def check(ok, error):
    if not ok:
        raise ValueError(error)


def raw(url):
    req = Request(url, headers={"User-Agent": "Lab02-metadata-review"})
    with urlopen(req, timeout=30) as resp:
        data = resp.read(4_000_001)
    check(len(data) <= 4_000_000, "oversize response")
    return data.decode("utf8")


def millis(t):
    dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
    check(dt.tzinfo is not None, "UTC offset missing")
    return round(dt.timestamp() * 1000)


def commands(pr, issue):
    page = raw(f"https://github.com/kubernetes/kubernetes/pull/{pr}")
    times = r'datetime="([^"]+)"'
    out = {}
    for m in re.finditer(r'<p dir="auto">/(ok-to-test|retest)</p>', page):
        prefix, suffix = page[:m.start()], page[m.end():]
        ref = re.findall(r'issuecomment-(\d+)', prefix)[-1]
        if ref not in (issue, "8224627683"):
            continue
        out[m[1]] = millis(re.findall(times, prefix)[-1])
        if ref == issue:
            check(m[1] == "ok-to-test" and "I will not" in prefix
                  and 'data-name="needs-ok-to-test"' in prefix, "missing initial restriction")
            label = re.search(times, suffix)
            check(0 < suffix.find('data-name="ok-to-test"')
                  < suffix.find('data-name="needs-ok-to-test"') < label.start(),
                  "label change not located")
            out["label"] = millis(label[1])
    check("label" in out and ("retest" in out) == (pr == 145502), "missing command")
    revision_links = set(re.findall(
        rf'href="/kubernetes/kubernetes/(?:pull/{pr}/commits|commit)/([a-f0-9]{{40}})"', page))
    return out, revision_links


def listing(prefix):
    args = {"prefix": prefix, "delimiter": "/", "fields": "prefixes,nextPageToken"}
    result = json.loads(raw(ROOT + "?" + urlencode(args)))
    check(not result.get("nextPageToken"), "truncated listing")
    return result.get("prefixes", [])


def record(path):
    pr, job, build = path.rstrip("/").split("/")[-3:]
    check(re.fullmatch(r"pull-kubernetes-[a-z0-9-]+", job) and build.isdigit(), "path")
    def obj(name, query):
        check(name in FILES, "unexpected file")
        return json.loads(raw(ROOT + "/" + quote(path + name, safe="") + "?" + query))

    p, start, end, podinfo = (obj(f, "alt=media") for f in FILES)
    pod = podinfo["pod"]
    status, meta = p["status"], p["metadata"]
    pull, = p["spec"]["refs"]["pulls"]
    sha = pull["sha"]
    fields = pod["metadata"]["labels"]
    check(int(pr) == pull["number"] and pr == fields["prow.k8s.io/refs.pull"] == start["pull"]
          and build == status["build_id"] == fields["prow.k8s.io/build-id"]
          and meta["name"] == fields["prow.k8s.io/id"]
          and meta["labels"]["event-GUID"] == fields["event-GUID"]
          and job == p["spec"]["job"] == fields["prow.k8s.io/job"]
          and (pr + ":" + sha) in start["repos"]["kubernetes/kubernetes"].split(","),
          "identity mismatch")
    check(end["result"].lower() == status["state"] and end["passed"] == (status["state"] == "success"),
          "result mismatch")
    check(end.get("revision") in (sha, None), "revision mismatch")
    info = pod["status"]
    containers = [c for c in info.get("containerStatuses", []) if c["name"] == "test"]
    scheduled, = [c["status"] for c in info["conditions"] if c["type"] == "PodScheduled"]
    begin = finish = None
    if containers:
        c, = containers
        x = c["state"]["terminated"]
        check(scheduled == "True" and c["restartCount"] == 0 and x["exitCode"] == 0
              and status["state"] == "success", "cannot establish successful test")
        begin, finish = millis(x["startedAt"]), millis(x["finishedAt"])
        check(begin < finish, "invalid container interval")
    else:
        check(scheduled == "False" and info["phase"] == "Pending"
              and status["state"] == "error", "inconclusive container state")
    def created(name):
        data = obj(name, "fields=timeCreated,updated")
        check(data["timeCreated"] == data["updated"], "marker updated")
        return millis(data["timeCreated"])

    return dict(job=job, sha=sha, build=build, event=fields["event-GUID"],
                reporter=start.get("metadata", {}).get("uploader") == "crier",
                retry=fields.get("prow.k8s.io/retest") == "true",
                issued=millis(meta["creationTimestamp"]), ready=millis(status["pendingTime"]),
                start=start["timestamp"] * 1000, end=end["timestamp"] * 1000,
                seen_start=created("started.json"), seen_end=created("finished.json"),
                complete=millis(status["completionTime"]), revision=end.get("revision") == sha,
                begin=begin, finish=finish)


def limits(values):
    nums = list(values)
    return [min(nums), max(nums)] if nums else []


def report(batch, origin):
    running = [r for r in batch if r["begin"] is not None]
    out = dict(assigned=len(batch), tests=len(running),
               finish_revision_matches=sum(r["revision"] for r in batch),
               start_from_crier=sum(r["reporter"] for r in batch),
               tests_with_start_from_crier=sum(r["reporter"] for r in running),
               error_without_scheduling=len(batch)-len(running))
    for k in ("issued", "ready", "start", "seen_start", "begin", "finish", "end", "seen_end", "complete"):
        out[k+"_ms"] = limits(r[k]-origin for r in batch if r[k] is not None)
    out["test_minus_start_ms"] = limits(r["begin"]-r["start"] for r in running)
    out["test_minus_available_start_ms"] = limits(r["begin"]-r["seen_start"] for r in running)
    out["start_available_by_test"] = sum(r["seen_start"] <= r["begin"] for r in running)
    out["start_over_1s_before_test"] = sum(r["seen_start"]+1000 < r["begin"] for r in running)
    # Replay once per attempt when its marker appears in the object store.
    # The observer does not consult the end marker or future container state here.
    out["notice"] = {}
    for rule in ("any", "exclude_crier"):
        picks = [r for r in batch if rule == "any" or not r["reporter"]]
        out["notice"][rule] = {
            "issued": len(picks),
            "no_execution": sum(r["begin"] is None for r in picks),
            "before_execution_ms": {
                str(d): sum(r["begin"] is not None and r["seen_start"] + d < r["begin"]
                            for r in picks) for d in (0, 1000, 5000, 30000)
            },
        }
    out["publication_minus_start_ms"] = limits(r["seen_start"]-r["start"] for r in running)
    out["test_end_to_published_ms"] = limits(r["seen_end"]-r["finish"] for r in running)
    out["end_to_published_ms"] = limits(r["seen_end"]-r["end"] for r in running)
    out["finish_equals_end"] = sum(r["finish"] == r["end"] for r in running)
    out["no_test_start_publication_lag_ms"] = [r["seen_start"]-r["start"] for r in batch
                                              if r["begin"] is None]
    out["slices_by_seconds"] = {}
    for s in SLICES:
        now = origin + 1000*s
        active = {r["build"] for r in running if r["begin"] <= now < r["finish"]}
        q = dict(test_active=len(active), test_finished=sum(r["finish"] <= now for r in running))
        for key, a, b in (("job", "issued", "complete"), ("file_clock", "start", "end"),
                          ("published", "seen_start", "seen_end")):
            selected = {r["build"] for r in batch if r[a] <= now < r[b]}
            q[key] = dict(active=len(selected), extra=len(selected-active), missed=len(active-selected))
        out["slices_by_seconds"][str(s)] = q
    return out


def collect(case, pool):
    pr, issue, last, expected = case
    cmd, links = commands(pr, issue)
    names = listing(f"pr-logs/pull/{pr}/")
    paths = sorted(s for group in pool.map(listing, names) for s in group
                   if int(s.split("/")[-2]) <= int(last))
    check(sha256("\n".join(paths).encode()).hexdigest() == expected, "public cohort changed")
    rows = sorted(pool.map(record, paths), key=lambda r: r["issued"])
    check(len({r["build"] for r in rows}) == len(rows), "duplicate attempt")
    check(all(r["sha"] in links for r in rows), "revision missing in public request")
    events = list(dict.fromkeys(r["event"] for r in rows))
    groups = [[r for r in rows if r["event"] == e] for e in events]
    a, b, *extra = groups
    check(len(extra) == int("retest" in cmd) and not any(r["retry"] for r in a+b), "cohort")
    check(len({r["sha"] for r in a}) == len({r["sha"] for r in b}) == 1
          and a[0]["sha"] != b[0]["sha"], "revision grouping")
    check(len(a) == len(b) == len({r["job"] for r in a})
          and {r["job"] for r in a} == {r["job"] for r in b}, "different jobs")
    check(cmd["ok-to-test"] <= cmd["label"] <= rows[0]["issued"], "order")
    out = dict(approval_to_label_ms=cmd["label"]-cmd["ok-to-test"], github_sha_matches=len(rows),
               first_from_command=report(a, cmd["ok-to-test"]),
               changed_from_first_creation=report(b, b[0]["issued"]))
    def matches(left, right):
        return [sum(tuple(r[k] for k in keys) == tuple(s[k] for k in keys)
                    for r in left for s in right)
                for keys in (("job",), ("job", "sha"), ("job", "sha", "build"))]
    out["stale_matches_changed"] = matches(a, b)
    if extra:
        retry, = extra[0]
        prev, = [r for r in b if r["job"] == retry["job"]]
        check(retry["retry"] and prev["sha"] == retry["sha"]
              and prev["complete"] < cmd["retest"] <= retry["issued"], "retry order")
        out["stale_matches_retry"] = matches(b, extra[0])
        out["previous_from_creation"] = report([prev], prev["issued"])
        out["retry_from_command"] = report([retry], cmd["retest"])
    return out


if __name__ == "__main__":
    with ThreadPoolExecutor(5) as pool:
        results = [collect(c, pool) for c in CASES]
    print(json.dumps(results, indent=2, sort_keys=True))
