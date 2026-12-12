"""Reconstruct version-specific maintainer evidence in the public timeline of issue 536."""

import argparse
import base64
import json
import re
from datetime import datetime, timedelta
from urllib.error import HTTPError
from urllib.parse import urlparse

if __package__:
    from .audit import HERE, PACKAGE, SOURCES, check, read_metadata
else:
    from audit import HERE, PACKAGE, SOURCES, check, read_metadata


REPO = "https://api.github.com/repos/faisalman/ua-parser-js"
ISSUE_EVENTS = REPO + "/issues/536/events"
DAY = "2021-10-22"
# The six target operations, disclosed by the prior incident audit. No outcome labels here.
VERSIONS = ("0.7.29", "0.8.0", "1.0.0", "0.7.30", "0.8.1", "1.0.1")


def pages(read):
    seen = set()
    page = 1
    while True:
        rows = read(f"{ISSUE_EVENTS}?per_page=100&page={page}")
        check(isinstance(rows, list) and len(rows) <= 100, "invalid issue events page")
        for row in rows:
            check(row["id"] not in seen, "event pagination changed during audit")
            seen.add(row["id"])
            yield row
        if len(rows) < 100:
            return
        page += 1


def manifest_at(sha, read):
    try:
        obj = read(f"{REPO}/contents/package.json?ref={sha}")
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    check(obj["type"] == "file" and obj["path"] == "package.json"
          and obj["encoding"] == "base64", "unexpected contents document")
    manifest = json.loads(base64.b64decode(obj["content"]))
    if not isinstance(manifest.get("name"), str) or not isinstance(manifest.get("version"), str):
        return None
    return manifest["name"], manifest["version"]


def owner_references(events, owner, read):
    references = []
    same_day_reference_count = 0
    for event in events:
        if event["event"] != "referenced" or event["created_at"][:10] != DAY:
            continue
        same_day_reference_count += 1
        actor = event.get("actor") or {}
        if actor.get("id") != owner["id"] or actor.get("login") != owner["login"]:
            continue
        sha = event["commit_id"]
        check(re.fullmatch(r"[a-f0-9]{40}", sha), "malformed referenced commit")
        commit_url = urlparse(event["commit_url"])
        expected = urlparse(REPO + "/commits/" + sha)
        if commit_url != expected:
            continue
        references.append({
            "event_id": event["id"], "created_at": event["created_at"],
            "sha": sha, "manifest": manifest_at(sha, read),
        })
    return same_day_reference_count, references


def score_release(version, publication, registry_sha, references):
    published = datetime.fromisoformat(publication)
    check(publication.startswith(DAY + "T") and publication.endswith("Z"), "unexpected publication date")
    preceding = []
    for ref in references:
        lower = datetime.fromisoformat(ref["created_at"])
        # GitHub only reports seconds. Exclude same-second references.
        if lower + timedelta(seconds=1) <= published:
            preceding.append(ref)
    matching = [ref for ref in preceding if ref["manifest"] == (PACKAGE, version)]
    shas = {ref["sha"] for ref in matching}
    complete = all(ref["manifest"] is not None for ref in preceding)
    status = "unknown"
    evidence = None
    sha_match = None
    if len(shas) == 1 and complete:
        ref = min(matching, key=lambda x: (x["created_at"], x["event_id"]))
        delta = published - datetime.fromisoformat(ref["created_at"])
        status = "version_preparation_observed"
        evidence = {
            "github_event_id": ref["event_id"], "github_created_utc": ref["created_at"],
            "commit": ref["sha"], "nominal_lead_ms": delta // timedelta(milliseconds=1),
        }
        sha_match = None if registry_sha is None else registry_sha == ref["sha"]
    return {
        "version": version, "npm_published_utc": publication, "result": status,
        "prior_owner_references": len(preceding), "prior_manifests_complete": complete,
        "matching_commits": len(shas), "evidence": evidence,
        "registry_githead_available": registry_sha is not None,
        "postpublication_githead_match": sha_match,
    }


def collect(read):
    repo = read(REPO)
    check(repo["full_name"] == "faisalman/ua-parser-js"
          and repo["owner"]["login"] == "faisalman", "wrong project or owner")
    registry = read(SOURCES["registry"])
    check(registry["name"] == PACKAGE, "wrong registry package")
    issue = read(REPO + "/issues/536")
    check(issue["number"] == 536 and issue["created_at"][:10] == DAY, "wrong issue or date")
    count, references = owner_references(pages(read), repo["owner"], read)
    publications = []
    for version in VERSIONS:
        manifest = registry["versions"].get(version, {})
        item = score_release(version, registry["time"][version], manifest.get("gitHead"), references)
        item["issue_created_before_release"] = (
            datetime.fromisoformat(issue["created_at"]) + timedelta(seconds=1)
            <= datetime.fromisoformat(item["npm_published_utc"])
        )
        publications.append(item)
    return {
        "day_utc": DAY, "issue": ISSUE_EVENTS, "issue_created_utc": issue["created_at"], "package": PACKAGE,
        "same_day_referenced_events": count, "same_repo_owner_references": len(references),
        "releases": publications,
        "observed_releases": sum(item["result"] == "version_preparation_observed" for item in publications),
        "unknown_releases": sum(item["result"] == "unknown" for item in publications),
        "observer_delivery_time_measured": False, "independently_labeled_phase_intervals": 0,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true", help="compare results with the frozen extract")
    args = cli.parse_args()
    audit = collect(read_metadata)
    if args.verify:
        check(audit == json.loads((HERE / "intent_result.json").read_bytes()), "published evidence differs")
    print(json.dumps(audit, indent=2, allow_nan=False))
