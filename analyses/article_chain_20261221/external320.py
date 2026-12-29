"""Time-limited owner evidence for the eight releases in EXTERNAL319 (Python 3.11+)."""

import json
import tomllib
from datetime import datetime
from urllib.error import HTTPError
from urllib.request import urlopen

from external319 import CASES, collect, sign

REPOS = {"litellm": "BerriAI/litellm", "telnyx": "team-telnyx/telnyx-python"}
GITHUB = "https://api.github.com/repos/"
# Historical anchors found retrospectively. This is not a real-time search.
DEPLOYMENTS = (4123302559, 4139197645)
# Post-hoc cross-check only. These revision prefixes came from the vendor audit.
AUDIT = {4131892119: "1998c4f3703f", 4139197645: "38d477507dad"}


def seconds(date):
    return int(datetime.fromisoformat(date).timestamp())


def github(project, path):
    with urlopen(GITHUB + REPOS[project] + "/" + path, timeout=30) as response:
        return json.load(response)


def releases(project, version):
    for tag in (version, "v" + version):
        try:
            row = github(project, "releases/tags/" + tag)
        except HTTPError as exc:
            if exc.code != 404:
                raise
            continue
        if row["tag_name"] != tag:
            raise ValueError("Unexpected release tag")
        if not (row["draft"] or row["prerelease"]) and row["published_at"]:
            yield max(seconds(row[k]) for k in ("created_at", "published_at"))


def manifest(sha):
    src = "https://raw.githubusercontent.com/BerriAI/litellm/" + sha + "/pyproject.toml"
    with urlopen(src, timeout=30) as response:
        package = tomllib.load(response)["tool"]["poetry"]
    if package["name"] != "litellm":
        raise ValueError("Unexpected package")
    return package["version"]


def owner_merges():
    # Current default-branch history selects candidates only. Cutoffs use merged_at.
    history = github("litellm", "commits?path=pyproject.toml&since=2026-03-14T00:00:00Z"
                     "&until=2026-03-24T23:59:59Z&per_page=100")
    if len(history) >= 100:
        raise ValueError("Check pagination")
    previous = None
    for commit in reversed(history):
        sha = commit["sha"]
        version = manifest(sha)
        if version != previous and version in CASES["litellm"][1]:
            for pull in github("litellm", "commits/" + sha + "/pulls?per_page=100"):
                if (pull.get("merged_at") and pull["base"]["ref"] == "main"
                        and pull["base"]["repo"]["full_name"].lower() == "berriai/litellm"
                        and manifest(pull["merge_commit_sha"]) == version):
                    yield version, seconds(pull["merged_at"])
        previous = version


def deployment_versions(anchors=DEPLOYMENTS):
    # Standalone evidence of a manifest, without using future merge/approval status.
    for anchor in anchors:
        record = github("litellm", "deployments/" + str(anchor))
        if record["id"] != anchor or record["production_environment"] is not False:
            raise ValueError("Check archived deployment")
        if anchors is AUDIT and not record["sha"].startswith(AUDIT[anchor]):
            raise ValueError("Reference revision changed")
        yield manifest(record["sha"]), seconds(record["created_at"])


def lead(times, start):
    first = min(times, default=None)
    return "-" if first is None else start - first


def main():
    rows = collect()
    merges = list(owner_merges())
    deployments = list(deployment_versions())
    print("Seconds before first and third PyPI event. Negative means later.")
    print("project version | release | merge | deployment")
    for project, (_, versions) in CASES.items():
        for version in versions:
            _, elapsed, start = sign(rows[project, version])
            sources = [list(releases(project, version))]
            if project == "litellm":
                sources += [[t for v, t in records if v == version]
                            for records in (merges, deployments)]
            print(project, version, [(lead(times, start), lead(times, start + elapsed[-1]))
                                     for times in sources])
    for version, timestamp in deployment_versions(AUDIT):
        _, elapsed, start = sign(rows["litellm", version])
        print("Vendor reference only", version, start - timestamp, start + elapsed[-1] - timestamp)


if __name__ == "__main__":
    main()
