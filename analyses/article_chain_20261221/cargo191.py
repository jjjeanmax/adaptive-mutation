"""Replay PLAN191 using index, manifest and GitHub metadata only (Python 3.11+).

records() and merge_checks() read the frozen aggregate file without network access.
Run with --verify to recompute from public metadata and compare to that file.
"""
import argparse
import hashlib
import json
from datetime import datetime
from functools import lru_cache
from pathlib import Path
import tomllib
from urllib.request import Request, urlopen

REPORT = Path(__file__).with_suffix(".json")
API = "https://api.github.com/repos/droundy/"
RAW = "https://raw.githubusercontent.com/"
# Branch tip, index commit and index file SHA-256. Freeze the candidate set before comparison.
PINS = {
    "arrayref": ("main", "f8d0299d863922db6c409d08098941e833b70d69",
                 "4a222bd7d5627124b7f00fafac6d8a88bc2c830e",
                 "de1233a1fb6a343b49f8aebe1c2803f88f56eb4efb20055d4c93efcd9fdd5c62"),
    "internment": ("master", "5a4cd850656f86fee6e8bca6c9155d68dacf6118",
                   "f85c66c7396c86ab8a9c10d75dcf775fa3ad1b36",
                   "f2f31eb567534de0fc95c6ec2d9274bc0e14e11cb3ad7312d1f4be54e81985fd"),
    "append-only-vec": ("main", "f69f8879f4b93dcae7350e9dae6c88af1f5db403",
                        "156bffa3dbbc3748e84822b9adf7f440b4d013d9",
                        "ee329e6b9148c76432b7e92a74cd2a2232af8bafa8799506f919139d81c879cd"),
}
REPEAT = ("9f3412daab60c455796e37da2a9f627da538618c",
          "d3c3145031d2cca0f98729dc2d6df9786c9d977e80e9332ee2c597839525491b")
# Labels are for audit only, never used to select the comparison manifest.
INCIDENTS = {"arrayref": ("0.3.10", "2026-08-20T07:15:00Z"),
             "internment": ("0.8.7", "2026-08-20T07:34:07Z"),
             "append-only-vec": ("0.1.9", "2026-08-20T07:37:49Z")}


def records():
    return json.loads(REPORT.read_text(encoding="utf-8"))["records"]


def merge_checks():
    return json.loads(REPORT.read_text(encoding="utf-8"))["merge_checks"]


def read(url):
    request = Request(url, headers={"User-Agent": "Lab02 academic historical event metadata"})
    with urlopen(request, timeout=30) as response:
        return response.read()


def api(name, path):
    return json.loads(read(API + name + "/" + path))


def seconds(later, earlier):
    return int((datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds())


def index(name, revision, digest):
    path = f"{name[:2]}/{name[2:4]}/{name}"
    raw = read(f"{RAW}rust-lang/crates.io-index-archive/{revision}/{path}")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{name} index digest mismatch")
    rows = [json.loads(line) for line in raw.splitlines()]
    if any(row["name"] != name for row in rows):
        raise ValueError("Mixed package index")
    return rows


def observations(name):
    rows = index(name, *PINS[name][2:])
    version, when = INCIDENTS[name]
    current, = [r for r in rows if (r["vers"], r["pubtime"]) == (version, when)]
    previous, = latest(rows, lambda r: r["pubtime"], when)
    if previous != rows[rows.index(current) - 1]:
        raise ValueError("Index and chronology disagree")
    yield "prior", previous
    yield "incident", current
    if name == "append-only-vec":
        repeat, = [r for r in index(name, *REPEAT) if r["vers"] == version]
        if repeat["pubtime"] != "2026-10-18T20:56:52Z" or repeat["cksum"] == current["cksum"]:
            raise ValueError("Unexpected October release")
        yield "repeat", repeat


def latest(rows, stamp, cutoff):
    # All timestamps are UTC ISO at whole-second precision. Never break ties by API order.
    best = max(stamp(r) for r in rows if stamp(r) < cutoff)
    return [r for r in rows if stamp(r) == best]


def history(name):
    branch, tip, *_ = PINS[name]
    revisions = []
    page = 1
    while True:
        batch = api(name, f"commits?sha={tip}&path=Cargo.toml&per_page=100&page={page}")
        for item in batch:
            c = item["commit"]
            revisions.append((c["committer"]["date"], item["sha"], c["tree"]["sha"]))
        if len(batch) < 100:
            break
        page += 1
    res = api(name, f"actions/runs?event=push&branch={branch}&per_page=100")
    runs = res["workflow_runs"]
    if len(runs) != res["total_count"]:
        raise ValueError("Incomplete run history")
    return revisions, [r for r in runs if r["created_at"] < "2026-12-26T00:00:00Z"
                       and r["event"] == "push" and r["head_branch"] == branch]


@lru_cache(maxsize=None)
def manifest(name, revision):
    raw = read(f"{RAW}droundy/{name}/{revision}/Cargo.toml")
    return hashlib.sha256(raw).hexdigest(), tomllib.loads(raw.decode("utf-8"))


def composition(doc):
    result = set()
    for table in (doc, *doc.get("target", {}).values()):
        for section, kind in (("dependencies", "normal"), ("build-dependencies", "build")):
            for alias, spec in table.get(section, {}).items():
                if isinstance(spec, dict) and spec.get("workspace"):
                    raise ValueError("Workspace inheritance requires separate review")
                package = spec.get("package", alias) if isinstance(spec, dict) else alias
                result.add((kind, package, alias))
    return result


def indexed_composition(item):
    return {(d["kind"], d.get("package") or d["name"], d["name"])
            for d in item["deps"] if d["kind"] != "dev"}


def compare(item, revision, runs):
    name, published = item["name"], item["pubtime"]
    committed, sha, tree = revision
    digest, doc = manifest(name, sha)
    expected = composition(doc)
    observed = indexed_composition(item)
    matched = [r for r in runs if r["head_commit"]["tree_id"] == tree]
    created = min((r["created_at"] for r in matched), default=None)
    return dict(name=name, version=item["vers"], published_at=published,
                revision=sha, tree=tree, manifest_sha256=digest, commit_at=committed,
                declared_version=doc["package"]["version"], name_match=doc["package"]["name"] == name,
                version_match=doc["package"]["version"] == item["vers"],
                composition_match=expected == observed, declared_count=len(expected),
                published_count=len(observed), extra=len(observed - expected), missing=len(expected - observed),
                ci_created_at=created, ci_lead_s=seconds(published, created) if created else None,
                ci_ids=sorted(r["id"] for r in matched if r["created_at"] == created))


def check_merge(name, item, runs, selected):
    pr = api(name, "pulls/19")
    merged = pr["merge_commit_sha"]
    change = api(name, "git/commits/" + merged)
    parent, side = change["parents"]
    if (side["sha"] != selected["revision"] or change["tree"]["sha"] != selected["tree"]
            or pr["merged_at"] >= item["pubtime"]):
        raise ValueError("Unexpected merge")
    result = []
    for stage, commit in (("before", parent["sha"]), ("after", merged)):
        run, = [r for r in runs if r["head_sha"] == commit]
        rev = (run["head_commit"]["timestamp"], commit, run["head_commit"]["tree_id"])
        row = compare(item, rev, runs)
        if stage == "after":
            if row["manifest_sha256"] != selected["manifest_sha256"] or row["tree"] != selected["tree"]:
                raise ValueError("Inconsistent merge tree")
            jobs = api(name, f"actions/runs/{run['id']}/jobs?per_page=100")
            if len(jobs["jobs"]) != jobs["total_count"]:
                raise ValueError("Incomplete job list")
            row["jobs"] = jobs["total_count"]
            row["first_job_at"] = min(j["started_at"] for j in jobs["jobs"])
            row["jobs_started_before_publication"] = sum(
                j["started_at"] < item["pubtime"] for j in jobs["jobs"])
        result.append(dict(stage=stage, merged_at=pr["merged_at"], **row))
    return result


def compute():
    result = dict(records=[], merge_checks=[])
    for name in PINS:
        revisions, runs = history(name)
        for role, item in observations(name):
            rev, = latest(revisions, lambda r: r[0], item["pubtime"])
            row = compare(item, rev, runs)
            result["records"].append(dict(id=f"{name}_{role}", **row))
            if role == "repeat":
                result["merge_checks"] = check_merge(name, item, runs, row)
    return result


def summary(rows):
    """Audit the available facts. The role marks a sampling group, not a phase."""
    expected_ids = {f"{name}_{role}" for name in PINS for role in ("prior", "incident")}
    expected_ids.add("append-only-vec_repeat")
    if {r["id"] for r in rows} != expected_ids or len(rows) != len(expected_ids):
        raise ValueError("Unexpected sample")
    for r in rows:
        if (r["declared_count"] - r["missing"] != r["published_count"] - r["extra"]
                or r["composition_match"] != (r["missing"] == r["extra"] == 0)):
            raise ValueError("Inconsistent composition")
    totals = {}
    for group in ("prior", "incident", "repeat", "all"):
        sample = [r for r in rows if group == "all" or r["id"].endswith("_" + group)]
        totals[group] = dict(events=len(sample),
                             distinct_keys=len({(r["name"], r["version"]) for r in sample}),
                             name=sum(r["name_match"] for r in sample),
                             version=sum(r["version_match"] for r in sample),
                             composition=sum(r["composition_match"] for r in sample),
                             different=sum(r["version_match"] != r["composition_match"] for r in sample),
                             prior_ci=sum((r["ci_lead_s"] or 0) > 0 for r in sample))
    return totals


def fixed_reference():
    """Post-hoc contrast only. October manifests were not available in August."""
    name = "append-only-vec"
    events = dict(observations(name))
    pair = [events[k] for k in ("incident", "repeat")]
    first, second = map(indexed_composition, pair)
    if pair[0]["vers"] != pair[1]["vers"]:
        raise ValueError("Versions differ")
    result = {"common": len(first & second), "union": len(first | second)}
    for row in merge_checks():
        digest, doc = manifest(name, row["revision"])
        if digest != row["manifest_sha256"]:
            raise ValueError("Manifest hash mismatch")
        expected = composition(doc)
        result[row["stage"]] = {
            "version": [d["vers"] == doc["package"]["version"] for d in pair],
            "composition": [first == expected, second == expected],
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="compare against the frozen results")
    mode.add_argument("--summary", action="store_true", help="count stored flags without network access")
    mode.add_argument("--pair", action="store_true", help="post-hoc comparison with October metadata")
    options = parser.parse_args()
    if options.summary:
        print(json.dumps(summary(records()), indent=2))
        return
    if options.pair:
        print(json.dumps(fixed_reference(), indent=2))
        return
    result = compute()
    if options.verify:
        if result != json.loads(REPORT.read_text(encoding="utf-8")):
            raise SystemExit("Public metadata differ from frozen result. Review required.")
        print("Verified", len(result["records"]), "publications and two merge snapshots.")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
