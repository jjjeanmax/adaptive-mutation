"""Passive comparison of release assignments, CI jobs and registry metadata.

Use only open JSON metadata in memory. No package contents, workflow logs,
credentials, repository checkout or installation. See EXTERNAL448.md.
"""
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.request import Request, urlopen

DAY = "2026-07-11"
GH = "https://api.github.com/repos/jscrambler/jscrambler/"
REG = "https://registry.npmjs.org/"
CLI = "jscrambler"
HELPERS = ("grunt-jscrambler", "gulp-jscrambler", "jscrambler-metro-plugin",
           "jscrambler-webpack-plugin")
PACKAGES = (CLI,) + HELPERS

# Review labels taken from the incident owner's advisory and postmortem.
# They are used for scoring only, after building the release-time observations.
AFFECTED = {(CLI, v) for v in ("8.14.0", "8.16.0", "8.17.0", "8.18.0", "8.20.0")}
AFFECTED.update(zip(HELPERS, ("8.5.2", "8.6.2", "9.0.2", "8.6.2"), strict=True))
SAFE = {(CLI, "8.15.0"), (CLI, "8.22.0")}
SAFE.update(zip(HELPERS, ("8.5.3", "8.6.3", "9.0.3", "8.6.3"), strict=True))


def check(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(url):
    req = Request(url, headers={"User-Agent": "Lab02-public-metadata-review"})
    with urlopen(req, timeout=20) as r:
        data = r.read(2_000_001)
        check(r.status == 200 and r.url == url and len(data) <= 2_000_000, "metadata")
    return json.loads(data)


def ms(s):
    check(s.startswith(DAY+"T") and s.endswith("Z"), "UTC date")
    t = datetime.fromisoformat(s)
    return ((t.hour*60 + t.minute)*60 + t.second)*1000 + t.microsecond//1000


def observe():
    registry = {}
    for package in PACKAGES:
        obj = fetch(REG+package)
        check(obj["name"] == package, "registry name")
        for version, t in obj["time"].items():
            if version not in ("created", "modified") and t.startswith(DAY):
                registry[package, version] = ms(t)
    check(Counter(p for p, _ in registry) == {CLI: 7, **dict.fromkeys(HELPERS, 3)}, "day")
    day_runs = fetch(GH+"actions/runs?created="+DAY+"&per_page=100")
    check(len(day_runs["workflow_runs"]) == day_runs["total_count"] < 100, "pagination")
    assignment = {}
    groups = []
    for no in (324, 325, 326):
        pr = fetch(GH+"pulls/"+str(no))
        opened, merged, revised = map(ms, (pr["created_at"], pr["merged_at"], pr["updated_at"]))
        check(opened < merged <= revised and pr["merged"], "PR")
        # Use the dated release plan, never the current tags or npm removals.
        names = re.findall(r"^## ([a-z-]+)@([0-9.]+)$", pr["body"].replace("\r", ""), re.M)
        names = [tuple(x) for x in names]
        check(len(names) == len(PACKAGES) and {p for p, _ in names} == set(PACKAGES), "plan")
        version = dict(names)[CLI]
        check(pr["body"].count("jscrambler@"+version) == 5, "dependency links")
        run, = (r for r in day_runs["workflow_runs"]
                if r["head_sha"] == pr["merge_commit_sha"] and r["name"] == "Release"
                and r["event"] == "push" and r["head_branch"] == "master")
        raw = fetch(GH+f"actions/runs/{run['id']}/jobs?filter=all")
        check(raw["total_count"] == len(raw["jobs"]) == run["run_attempt"], "attempts")
        jobs = []
        for j in sorted(raw["jobs"], key=lambda x: x["run_attempt"]):
            check(j["head_sha"] == pr["merge_commit_sha"] and j["name"] == "Release"
                  and j["run_attempt"] == len(jobs)+1 and j["run_id"] == run["id"], "job key")
            start, end = ms(j["started_at"]), ms(j["completed_at"])
            check(max(revised, ms(run["created_at"])) < start < end, "job interval")
            check(not jobs or jobs[-1][1] < start, "job order")
            jobs.append((start, end, j["conclusion"]))
        group = (opened, merged, revised, (CLI, version), jobs, ms(run["created_at"]))
        for key in names:
            check(key not in assignment and key in registry, "one assignment")
            assignment[key] = group
        groups.append((group, names))
    return registry, assignment, groups


def decide(key, active_plans, prior, lost=False):
    """Conditional on seeing the proposed package name and version by cutoff.

    Future job completion, execution outcome and registry labels are inaccessible.
    """
    if key not in active_plans:
        return True, True
    opened, root = active_plans[key]
    return False, key[0] != CLI and not lost and root in prior and prior[root] < opened


def early_plans(groups, registry):
    # Decide at queue creation +250 ms, without a proposed npm request.
    # The target is an externally affected dependency, not job failure.
    out = []
    for (opened, merged, revised, root, jobs, queued), names in groups:
        deadline = queued + 250
        check(max(merged, revised) < deadline < jobs[0][0], "plan clock")
        known = {k for k, t in registry.items() if t < opened and t < deadline}
        occupied = root in known
        out.append((occupied, jobs[0][0] - deadline, [k for k in names if k != root]))
    return out


def evaluate(registry, assignment, groups):
    plans = early_plans(groups, registry)
    observations = {}
    for lead in (250, 5000, 30000):
        for lost in (False, True) if lead == 250 else (False,):
            group = str(lead)+("_without_root_history" if lost else "")
            rows = {}
            for key, t in registry.items():
                cutoff = t-lead
                prior = {k: v for k, v in registry.items() if v < cutoff}
                active = {k: (opened, root)
                          for k, (opened, merged, revised, root, jobs, _) in assignment.items()
                          if max(merged, revised) < cutoff and
                          any(start < cutoff <= end for start, end, _ in jobs)}
                rows[key] = decide(key, active, prior, lost)
            observations[group] = rows
    check(SAFE.isdisjoint(AFFECTED) and SAFE | AFFECTED <= set(registry), "labels")
    labels = {"affected": AFFECTED, "safe": SAFE,
              "unadjudicated": set(registry).difference(SAFE, AFFECTED)}
    scored = {name: {label: [sum(rows[k][i] for k in keys) for i in range(2)]
                     for label, keys in labels.items()} for name, rows in observations.items()}
    job_effects = []
    leads = []
    collisions = []
    for group, names in groups:
        opened, merged, _, root, jobs, _ = group
        if registry[root] < opened:
            collisions.append([opened-registry[root], merged-registry[root],
                               min(registry[k] for k in names if k != root)-registry[root]])
        for start, end, conclusion in jobs:
            during = [k for k in names if start < registry[k] < end]
            job_effects.append([conclusion, len(during), len(AFFECTED.intersection(during)),
                                len(SAFE.intersection(during))])
            leads.extend(registry[k]-start for k in during)
    check(len(collisions) == 1 and len(leads) == 14, "interval check")
    canonical = json.dumps([sorted(registry.items()), groups], separators=(",", ":"))
    return {"day_utc": DAY, "metadata_digest": sha256(canonical.encode()).hexdigest(),
            "plan_warning_lead_affected_safe": [
                [alarm, lead, len(AFFECTED.intersection(keys)), len(SAFE.intersection(keys))]
                for alarm, lead, keys in plans],
            "registrations": len(registry), "jobs": job_effects,
            "labels": {label: len(v) for label, v in labels.items()},
            "min_registry_after_job_ms": min(leads), "collision_leads_ms": collisions[0],
            "warning_counts": scored, "rules": ["no_job", "no_job_or_occupied"]}


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--verify"]), "usage: external448.py [--verify]")
    summary = evaluate(*observe())
    if sys.argv[1:]:
        check(summary == json.loads(Path(__file__).with_suffix(".json").read_text("utf-8")),
              "aggregate mismatch")
    print(json.dumps(summary, indent=2, sort_keys=True))
