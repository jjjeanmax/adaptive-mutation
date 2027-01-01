"""Recount only public registry and repository metadata, no package downloads."""
import argparse
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.request import Request, urlopen

OUT = Path(__file__).with_name("external451.json")
# Maintainer's table, discussion 251, clean version and affected endpoints.
LABELS = [
    ("airport-data", "0.7.3", "0.7.4", "0.7.8"),
    ("airports", "0.6.1", "0.6.2", "0.6.6"),
    ("airspace", "0.8.0", "0.8.1", "0.8.5"),
    ("airspace-data", "0.5.2", "0.5.3", "0.5.7"),
    ("airway-data", "0.5.3", "0.5.4", "0.5.8"),
    ("airways", "0.4.1", "0.4.2", "0.4.6"),
    ("fix-data", "0.6.3", "0.6.4", "0.6.8"),
    ("fixes", "0.3.1", "0.3.2", "0.3.6"),
    ("flight-math", "0.5.3", "0.5.4", "0.5.8"),
    ("flightplan", "0.5.1", "0.5.2", "0.5.6"),
    ("geo", "0.4.3", "0.4.4", "0.4.8"),
    ("icao-registry", "0.5.1", "0.5.2", "0.5.6"),
    ("icao-registry-data", "0.8.3", "0.8.4", "0.8.8"),
    ("mcp", "0.9.0", "0.9.1", "0.9.5"),
    ("navaid-data", "0.6.3", "0.6.4", "0.6.8"),
    ("navaids", "0.4.1", "0.4.2", "0.4.6"),
    ("notams", "0.3.5", "0.3.6", "0.3.10"),
    ("procedure-data", "0.7.2", "0.7.3", "0.7.7"),
    ("procedures", "0.5.1", "0.5.2", "0.5.6"),
    ("types", "0.8.0", "0.8.1", "0.8.5"),
    ("units", "0.4.2", "0.4.3", "0.4.7"),
    ("weather", "0.5.5", "0.5.6", "0.5.10"),
]


def require(condition):
    if not condition:
        raise ValueError("Check upstream metadata or definition of the cohort")


def get(url):
    with urlopen(Request(url, headers={"User-Agent": "lab02-metadata-check"}), timeout=30) as r:
        return json.load(r)


def epoch(s):
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    require(d.tzinfo is not None)
    return int(round(d.timestamp() * 1000))


def digest(records):
    return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()


def changes(base, number, project):
    link = base + "pulls/" + str(number)
    pr = get(link)
    files = get(link + "/files?per_page=100")
    require(pr["merged"] and pr["merged_by"]["type"] == "User")
    require(pr["base"]["ref"] == ("main" if project else "master"))
    require(pr["changed_files"] == len(files))
    if project:
        require(pr["merged_by"]["login"] == pr["base"]["repo"]["owner"]["login"])
    affected = {}
    for entry in files:
        path = entry["filename"]
        if project:
            if not path.endswith("/package.json"):
                continue
            key = path.split("/")[-2]
        else:
            if path != "package.json":
                continue
            key = "intercom-client"
        versions = re.findall(r'^\+\s*"version"\s*:\s*"([^"]+)"', entry["patch"], re.M)
        require(key not in affected and len(versions) <= 1)
        affected[key] = versions[0] if versions else None
    return (number, epoch(pr["merged_at"]) + 1000, pr["merge_commit_sha"],
            pr["user"]["type"] == "Bot", affected)


def sample(row):
    name, clean, first, last = row
    prefix, lower = first.rsplit(".", 1)
    require(last == prefix + "." + str(int(lower) + 4))
    versions = [clean] + [prefix + "." + str(int(lower) + j) for j in range(5)]
    meta = get("https://registry.npmjs.org/@squawk%2f" + name)
    require(meta["name"] == "@squawk/" + name)
    return [(name, v, epoch(meta["time"][v]), v == clean,
             meta["versions"][v]["gitHead"] if v == clean else None) for v in versions]


def intercom():
    base = "https://api.github.com/repos/intercom/intercom-node/"
    prs = [changes(base, n, False) for n in (507, 510, 511)]
    meta = get("https://registry.npmjs.org/intercom-client")
    require(meta["name"] == "intercom-client")
    registry = {v: epoch(t) for v, t in meta["time"].items() if v.startswith("7.0.")
                and "2026-01-13" <= t < "2026-05-01"}
    require(set(registry) == {"7.0.1", "7.0.2", "7.0.3", "7.0.4"})
    releases = []
    for page in range(1, 21):
        batch = get(base + "releases?per_page=100&page=" + str(page))
        releases.extend(batch)
        if len(batch) < 100:
            break
    else:
        raise ValueError("Check release pagination")
    released = {r["tag_name"][1:]: epoch(r["published_at"]) + 1000 for r in releases
                if r["tag_name"].startswith("v7.0.") and r["published_at"]
                and r["published_at"] < "2026-05-01"}
    lead = []
    prior = []
    for _, merged, sha, bot, files in prs:
        v = files["intercom-client"]
        require(meta["versions"][v]["gitHead"] == sha)
        t = registry[v]
        require(merged < released[v] - 1000 and released[v] < t - 250)
        lead.append(t - merged)
        prior.append(t - released[v])
    require("7.0.4" not in released)
    return {"controls": len(lead), "automatic_prs": sum(r[3] for r in prs),
            "controls_prior_release": len(prior), "affected": 1,
            "affected_prior_release": 0, "min_merge_lead_ms": min(lead),
            "max_merge_lead_ms": max(lead), "min_release_lead_ms": min(prior),
            "max_release_lead_ms": max(prior),
            "metadata_sha256": digest([prs, registry, released])}


def squawk():
    base = "https://api.github.com/repos/neilcochran/squawk/"
    prs = [changes(base, n, True) for n in (189, 215, 217, 221, 246)]
    require(all(p[3] for p in prs))
    require(len(set(row[0] for row in LABELS)) == len(LABELS) == 22)
    dependency_change = prs[-1][4]
    covered = {row[0] for row in LABELS if row[0] in dependency_change}
    require(not any(dependency_change[k] for k in covered))
    with ThreadPoolExecutor(max_workers=4) as pool:
        events = [e for batch in pool.map(sample, LABELS) for e in batch]
    require(len(set(e[:2] for e in events)) == 132)
    stats = {"packages_in_dependency_change": len(covered)}
    for clean in (True, False):
        group = [e for e in events if e[3] == clean]
        gaps, exact, loose = [], [], []
        for key, version, registered, _, head in group:
            matches = [(pr, registered - t, sha, files[key]) for pr, t, sha, _, files in prs
                       if key in files and 250 < registered - t <= 7200000]
            if clean:
                require(any(head == sha for _, _, sha, _ in matches))
            if matches:
                gaps.append(min(m[1] for m in matches))
            loose.append({m[0] for m in matches})
            exact.append({m[0] for m in matches if m[3] == version})
        stats["controls" if clean else "affected"] = {
            "events": len(group), "packages": len(set(e[0] for e in group)),
            "merged_prs": sorted(set().union(*loose)),
            "any": sum(map(bool, loose)), "exact": sum(map(bool, exact)),
            "min_lead_ms": min(gaps), "max_lead_ms": max(gaps),
            "any_limit_5min": sum(g <= 300000 for g in gaps),
            "any_limit_15min": sum(g <= 900000 for g in gaps)}
    stats["metadata_sha256"] = digest([prs, events])
    return stats


def validate(data):
    a = data["intercom"]
    require(a["controls_prior_release"] == a["controls"] == 3 and a["affected"] == 1)
    require(a["affected_prior_release"] == 0 and a["automatic_prs"] == 2)
    require(a["min_release_lead_ms"] > 250 and a["min_merge_lead_ms"] > 250)
    require(data["squawk"]["affected"]["any"] == 5 * data["squawk"]["packages_in_dependency_change"])
    require(data["squawk"]["controls"]["exact"] == 22 and data["squawk"]["affected"]["exact"] == 0)
    for k, n in [("controls", 22), ("affected", 110)]:
        g = data["squawk"][k]
        require(g["events"] == n and g["packages"] == 22)
        require(0 <= g["exact"] <= g["any"] <= n)
        require(0 <= g["any_limit_5min"] <= g["any_limit_15min"] <= g["any"])
        require(250 < g["min_lead_ms"] <= g["max_lead_ms"] <= 7200000)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true", help="refresh public aggregates")
    mode.add_argument("--verify", action="store_true", help="compare with upstream")
    opts = parser.parse_args()
    saved = json.loads(OUT.read_text(encoding="utf-8")) if not opts.collect else None
    result = ({"intercom": intercom(), "squawk": squawk()}
              if opts.collect or opts.verify else saved)
    validate(result)
    if opts.verify:
        require(result == saved)
    if opts.collect:
        OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("OK", "public metadata" if opts.collect or opts.verify else "aggregate checks only")
